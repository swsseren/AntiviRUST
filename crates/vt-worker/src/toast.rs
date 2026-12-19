use std::{
    fmt,
    sync::{Mutex, mpsc},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use shared::{
    Digest, RequestId, format_hex_lower, is_nonzero_request_id, parse_request_id_hex,
    parse_sha256_hex,
};
use windows::{
    Data::Xml::Dom::XmlDocument,
    Foundation::TypedEventHandler,
    UI::Notifications::{ToastActivatedEventArgs, ToastNotification, ToastNotificationManager},
    Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    },
    core::{HSTRING, IInspectable, Interface},
};

use crate::quota::QuotaSnapshot;

pub const LABEL_TRUST_HASH: &str = "Bu Hash'e Güven";
pub const LABEL_LAN_ONLY: &str = "Sadece LAN / Localhost";
pub const LABEL_FREEZE_UPLOAD: &str = "Dondur ve VT'ye Yükle";
pub const LABEL_CONFIRM_UPLOAD: &str = "Yüklemeyi Onayla";
pub const LABEL_CANCEL_UPLOAD: &str = "İptal";
pub const DEFAULT_AUMID: &str = "AntiviRUST.VTWorker";
const MAX_ACTIVATION_ARGS_LEN: usize = 160;
const MAX_CONFIRM_ARGS_LEN: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmUploadContext {
    pub request_id: RequestId,
    pub sha256: Digest,
    pub confirm_nonce: RequestId,
    pub pid: u32,
    pub creation_time: u64,
    pub file_size: i64,
    pub file_name: String,
    pub quota: Option<QuotaSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastAction {
    TrustHash,
    LanOnly,
    FreezeAndRequestUpload,
}

impl ToastAction {
    fn wire_value(self) -> &'static str {
        match self {
            Self::TrustHash => "trust",
            Self::LanOnly => "lan",
            Self::FreezeAndRequestUpload => "upload",
        }
    }

    fn from_wire(s: &str) -> Option<Self> {
        match s {
            "trust" => Some(Self::TrustHash),
            "lan" => Some(Self::LanOnly),
            "upload" => Some(Self::FreezeAndRequestUpload),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ToastError {
    Length,
    Characters,
    Format,
    Version,
    Action,
    RequestIdMismatch,
    HashMismatch,
    NonceMismatch,
}

impl fmt::Display for ToastError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => f.write_str("activation argument length invalid"),
            Self::Characters => f.write_str("activation argument contains forbidden characters"),
            Self::Format => {
                f.write_str("activation argument malformed or contains unexpected fields")
            }
            Self::Version => f.write_str("activation argument version mismatch"),
            Self::Action => f.write_str("activation action rejected"),
            Self::RequestIdMismatch => f.write_str("activation request_id mismatch"),
            Self::HashMismatch => f.write_str("activation sha256 mismatch"),
            Self::NonceMismatch => {
                f.write_str("activation confirmation nonce missing, reused, or mismatched")
            }
        }
    }
}

impl std::error::Error for ToastError {}

pub trait ToastPresenter {
    fn present_unknown_hash(
        &self,
        request_id: &RequestId,
        sha256: &Digest,
        timeout: Duration,
    ) -> Result<Option<ToastAction>>;

    fn present_confirm_upload(&self, ctx: &ConfirmUploadContext, timeout: Duration)
    -> Result<bool>;
}

pub struct DryRunToast;

impl ToastPresenter for DryRunToast {
    fn present_unknown_hash(
        &self,
        request_id: &RequestId,
        sha256: &Digest,
        _timeout: Duration,
    ) -> Result<Option<ToastAction>> {
        let _xml = build_toast_xml(request_id, sha256);
        let _ = (
            LABEL_TRUST_HASH,
            LABEL_LAN_ONLY,
            LABEL_FREEZE_UPLOAD,
            format_hex_lower(sha256),
        );
        Ok(None)
    }

    fn present_confirm_upload(
        &self,
        ctx: &ConfirmUploadContext,
        _timeout: Duration,
    ) -> Result<bool> {
        let _xml = build_confirm_upload_xml(ctx);
        let _ = (LABEL_CONFIRM_UPLOAD, LABEL_CANCEL_UPLOAD);
        Ok(false)
    }
}

pub struct WindowsToast {
    aumid: String,
}

impl WindowsToast {
    pub fn new(aumid: String) -> Self {
        Self { aumid }
    }
}

struct RoInitGuard {
    should_uninit: bool,
}

impl RoInitGuard {
    fn init() -> Result<Self> {
        // SAFETY: Initializes WinRT MTA for this thread; balances only when not RPC_E_CHANGED_MODE.
        match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
            Ok(()) => Ok(Self {
                should_uninit: true,
            }),
            Err(err) if err.code() == RPC_E_CHANGED_MODE => Ok(Self {
                should_uninit: false,
            }),
            Err(err) => Err(err).context("RoInitialize"),
        }
    }
}

impl Drop for RoInitGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Balances a successful RoInitialize on this thread.
            unsafe { RoUninitialize() };
        }
    }
}

impl WindowsToast {
    fn show_toast_and_wait(&self, xml: &str, timeout: Duration) -> Result<Option<String>> {
        let _ro = RoInitGuard::init()?;
        let doc = XmlDocument::new().context("XmlDocument::new")?;
        doc.LoadXml(&HSTRING::from(xml))
            .context("XmlDocument::LoadXml")?;

        let toast =
            ToastNotification::CreateToastNotification(&doc).context("CreateToastNotification")?;
        let (tx, rx) = mpsc::sync_channel::<String>(1);
        let sender_slot = Mutex::new(Some(tx));
        let handler =
            TypedEventHandler::<ToastNotification, IInspectable>::new(move |_sender, args| {
                if let Some(insp) = args.as_ref()
                    && let Ok(act) = insp.cast::<ToastActivatedEventArgs>()
                    && let Ok(raw) = act.Arguments()
                    && let Ok(mut guard) = sender_slot.lock()
                    && let Some(channel) = guard.take()
                {
                    let _ = channel.try_send(raw.to_string());
                }
                Ok(())
            });
        let token = toast
            .Activated(&handler)
            .context("ToastNotification::Activated")?;
        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(
            self.aumid.as_str(),
        ))
        .context("CreateToastNotifierWithId")?;
        notifier.Show(&toast).context("ToastNotifier::Show")?;

        let wait_res = rx.recv_timeout(timeout);
        let _ = toast.RemoveActivated(token);

        match wait_res {
            Ok(raw_args) => Ok(Some(raw_args)),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                bail!("toast activation channel disconnected")
            }
        }
    }
}

impl ToastPresenter for WindowsToast {
    fn present_unknown_hash(
        &self,
        request_id: &RequestId,
        sha256: &Digest,
        timeout: Duration,
    ) -> Result<Option<ToastAction>> {
        let xml = build_toast_xml(request_id, sha256);
        let Some(raw_args) = self.show_toast_and_wait(&xml, timeout)? else {
            return Ok(None);
        };
        let parsed = parse_activation_args(&raw_args, request_id, sha256)
            .map_err(|e| anyhow::anyhow!("rejected toast activation: {e}"))?;
        Ok(Some(parsed))
    }

    fn present_confirm_upload(
        &self,
        ctx: &ConfirmUploadContext,
        timeout: Duration,
    ) -> Result<bool> {
        if !is_nonzero_request_id(&ctx.request_id)
            || !is_nonzero_request_id(&ctx.confirm_nonce)
            || ctx.confirm_nonce == ctx.request_id
            || ctx.pid == 0
            || ctx.pid == 4
            || ctx.creation_time == 0
            || ctx.file_size < 0
        {
            bail!("invalid confirmation toast context");
        }
        let xml = build_confirm_upload_xml(ctx);
        let Some(raw_args) = self.show_toast_and_wait(&xml, timeout)? else {
            return Ok(false);
        };
        parse_confirm_upload_args(&raw_args, &ctx.request_id, &ctx.sha256, &ctx.confirm_nonce)
            .map_err(|e| anyhow::anyhow!("rejected confirmation toast activation: {e}"))
    }
}

pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

pub fn format_activation_args(
    action: ToastAction,
    request_id: &RequestId,
    sha256: &Digest,
) -> String {
    format!(
        "v=2&action={}&rid={}&sha={}",
        action.wire_value(),
        format_hex_lower(request_id),
        format_hex_lower(sha256)
    )
}

pub fn build_toast_xml(request_id: &RequestId, sha256: &Digest) -> String {
    let sha_hex = format_hex_lower(sha256);
    let short_sha = &sha_hex[..16];
    let trust_args = escape_xml(&format_activation_args(
        ToastAction::TrustHash,
        request_id,
        sha256,
    ));
    let lan_args = escape_xml(&format_activation_args(
        ToastAction::LanOnly,
        request_id,
        sha256,
    ));
    let upload_args = escape_xml(&format_activation_args(
        ToastAction::FreezeAndRequestUpload,
        request_id,
        sha256,
    ));
    let title = escape_xml("AntiviRUST: Bilinmeyen dosya özeti");
    let body = escape_xml(&format!(
        "SHA-256: {short_sha}... (yalnızca bu özet için tek kullanımlık karar)"
    ));
    let btn_trust = escape_xml(LABEL_TRUST_HASH);
    let btn_lan = escape_xml(LABEL_LAN_ONLY);
    let btn_upload = escape_xml(LABEL_FREEZE_UPLOAD);

    format!(
        "<toast activationType=\"foreground\"><visual><binding template=\"ToastGeneric\"><text>{title}</text><text>{body}</text></binding></visual><actions><action content=\"{btn_trust}\" activationType=\"foreground\" arguments=\"{trust_args}\"/><action content=\"{btn_lan}\" activationType=\"foreground\" arguments=\"{lan_args}\"/><action content=\"{btn_upload}\" activationType=\"foreground\" arguments=\"{upload_args}\"/></actions></toast>"
    )
}

pub fn format_confirm_upload_args(
    confirmed: bool,
    request_id: &RequestId,
    sha256: &Digest,
    confirm_nonce: &RequestId,
) -> String {
    let act = if confirmed {
        "confirm_upload"
    } else {
        "cancel_upload"
    };
    format!(
        "v=2&action={act}&rid={}&sha={}&nonce={}",
        format_hex_lower(request_id),
        format_hex_lower(sha256),
        format_hex_lower(confirm_nonce)
    )
}

pub fn sanitize_display_basename(raw: &str) -> String {
    let base = raw.rsplit(['\\', '/']).next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "bilinmiyor".to_string()
    } else {
        cleaned
    }
}

pub fn build_confirm_upload_xml(ctx: &ConfirmUploadContext) -> String {
    let sha_hex = format_hex_lower(&ctx.sha256);
    let display_name = sanitize_display_basename(&ctx.file_name);
    let quota_note = match ctx.quota {
        Some(q) => format!(
            "Kota: {}/{} dk, {}/{} gün (yükleme 1 hak kullanır).",
            q.minute_used, q.minute_limit, q.day_used, q.day_limit
        ),
        None => "Kota: VT yüklemesi 1 istek hakkı kullanır.".to_string(),
    };
    let confirm_args = escape_xml(&format_confirm_upload_args(
        true,
        &ctx.request_id,
        &ctx.sha256,
        &ctx.confirm_nonce,
    ));
    let cancel_args = escape_xml(&format_confirm_upload_args(
        false,
        &ctx.request_id,
        &ctx.sha256,
        &ctx.confirm_nonce,
    ));
    let title = escape_xml("AntiviRUST: Dondurulmuş dosya yükleme onayı");
    let body = escape_xml(&format!(
        "Dosya: {display_name} | PID {} ({} bayt) | SHA-256: {sha_hex} | {quota_note} Süreç donduruldu. Gerçek VT yüklemesi Faz 3'te devre dışıdır.",
        ctx.pid, ctx.file_size
    ));
    let btn_confirm = escape_xml(LABEL_CONFIRM_UPLOAD);
    let btn_cancel = escape_xml(LABEL_CANCEL_UPLOAD);

    format!(
        "<toast activationType=\"foreground\"><visual><binding template=\"ToastGeneric\"><text>{title}</text><text>{body}</text></binding></visual><actions><action content=\"{btn_confirm}\" activationType=\"foreground\" arguments=\"{confirm_args}\"/><action content=\"{btn_cancel}\" activationType=\"foreground\" arguments=\"{cancel_args}\"/></actions></toast>"
    )
}

pub fn parse_confirm_upload_args(
    raw: &str,
    expected_rid: &RequestId,
    expected_sha: &Digest,
    expected_nonce: &RequestId,
) -> Result<bool, ToastError> {
    if !is_nonzero_request_id(expected_nonce) || *expected_nonce == *expected_rid {
        return Err(ToastError::NonceMismatch);
    }
    if raw.is_empty() || raw.len() > MAX_CONFIRM_ARGS_LEN {
        return Err(ToastError::Length);
    }
    if !raw.is_ascii()
        || raw.bytes().any(|b| {
            b <= 0x20 || b >= 0x7f || matches!(b, b';' | b'|' | b'"' | b'\'' | b'<' | b'>')
        })
    {
        return Err(ToastError::Characters);
    }

    let mut version: Option<&str> = None;
    let mut action: Option<&str> = None;
    let mut rid: Option<&str> = None;
    let mut sha: Option<&str> = None;
    let mut nonce: Option<&str> = None;

    for pair in raw.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(ToastError::Format);
        };
        if v.is_empty() || v.contains('=') {
            return Err(ToastError::Format);
        }
        match k {
            "v" if version.is_none() => version = Some(v),
            "action" if action.is_none() => action = Some(v),
            "rid" if rid.is_none() => rid = Some(v),
            "sha" if sha.is_none() => sha = Some(v),
            "nonce" if nonce.is_none() => nonce = Some(v),
            _ => return Err(ToastError::Format),
        }
    }

    if version != Some("2") {
        return Err(ToastError::Version);
    }
    let confirmed = match action {
        Some("confirm_upload") => true,
        Some("cancel_upload") => false,
        _ => return Err(ToastError::Action),
    };
    let rid_str = rid.ok_or(ToastError::Format)?;
    if !rid_str
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ToastError::RequestIdMismatch);
    }
    let parsed_rid = parse_request_id_hex(rid_str).map_err(|_| ToastError::RequestIdMismatch)?;
    if parsed_rid != *expected_rid {
        return Err(ToastError::RequestIdMismatch);
    }
    let sha_str = sha.ok_or(ToastError::Format)?;
    if !sha_str
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ToastError::HashMismatch);
    }
    let parsed_sha = parse_sha256_hex(sha_str).map_err(|_| ToastError::HashMismatch)?;
    if parsed_sha != *expected_sha {
        return Err(ToastError::HashMismatch);
    }
    let nonce_str = nonce.ok_or(ToastError::Format)?;
    if !nonce_str
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ToastError::NonceMismatch);
    }
    let parsed_nonce = parse_request_id_hex(nonce_str).map_err(|_| ToastError::NonceMismatch)?;
    if parsed_nonce != *expected_nonce || parsed_nonce == parsed_rid {
        return Err(ToastError::NonceMismatch);
    }
    Ok(confirmed)
}

pub fn parse_activation_args(
    raw: &str,
    expected_rid: &RequestId,
    expected_sha: &Digest,
) -> Result<ToastAction, ToastError> {
    if raw.is_empty() || raw.len() > MAX_ACTIVATION_ARGS_LEN {
        return Err(ToastError::Length);
    }
    if !raw.is_ascii()
        || raw.bytes().any(|b| {
            b <= 0x20 || b >= 0x7f || matches!(b, b';' | b'|' | b'"' | b'\'' | b'<' | b'>')
        })
    {
        return Err(ToastError::Characters);
    }

    let mut version: Option<&str> = None;
    let mut action: Option<&str> = None;
    let mut rid: Option<&str> = None;
    let mut sha: Option<&str> = None;

    for pair in raw.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(ToastError::Format);
        };
        if v.is_empty() || v.contains('=') {
            return Err(ToastError::Format);
        }
        match k {
            "v" if version.is_none() => version = Some(v),
            "action" if action.is_none() => action = Some(v),
            "rid" if rid.is_none() => rid = Some(v),
            "sha" if sha.is_none() => sha = Some(v),
            _ => return Err(ToastError::Format),
        }
    }

    if version != Some("2") {
        return Err(ToastError::Version);
    }
    let parsed_action = action
        .and_then(ToastAction::from_wire)
        .ok_or(ToastError::Action)?;
    let rid_str = rid.ok_or(ToastError::Format)?;
    if !rid_str
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ToastError::RequestIdMismatch);
    }
    let parsed_rid = parse_request_id_hex(rid_str).map_err(|_| ToastError::RequestIdMismatch)?;
    if parsed_rid != *expected_rid {
        return Err(ToastError::RequestIdMismatch);
    }

    let sha_str = sha.ok_or(ToastError::Format)?;
    if !sha_str
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ToastError::HashMismatch);
    }
    let parsed_sha = parse_sha256_hex(sha_str).map_err(|_| ToastError::HashMismatch)?;
    if parsed_sha != *expected_sha {
        return Err(ToastError::HashMismatch);
    }
    Ok(parsed_action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_xml_contains_exact_turkish_labels_and_escaped_args() {
        let rid = [0x12u8; 16];
        let sha = [0x34u8; 32];
        let xml = build_toast_xml(&rid, &sha);
        assert!(xml.contains(&escape_xml(LABEL_TRUST_HASH)));
        assert!(xml.contains(&escape_xml(LABEL_LAN_ONLY)));
        assert!(xml.contains(&escape_xml(LABEL_FREEZE_UPLOAD)));
        assert!(xml.contains("v=2&amp;action=trust&amp;rid="));
        assert!(xml.contains("v=2&amp;action=lan&amp;rid="));
        assert!(xml.contains("v=2&amp;action=upload&amp;rid="));
    }

    #[test]
    fn activation_parser_binds_exact_request_and_hash_and_rejects_raw_input()
    -> Result<(), ToastError> {
        let rid = [0x1au8; 16];
        let sha = [0x2bu8; 32];
        let wrong_rid = [0xffu8; 16];
        let wrong_sha = [0xeeu8; 32];

        for action in [
            ToastAction::TrustHash,
            ToastAction::LanOnly,
            ToastAction::FreezeAndRequestUpload,
        ] {
            let args = format_activation_args(action, &rid, &sha);
            assert_eq!(parse_activation_args(&args, &rid, &sha)?, action);
            assert_eq!(
                parse_activation_args(&args, &wrong_rid, &sha),
                Err(ToastError::RequestIdMismatch)
            );
            assert_eq!(
                parse_activation_args(&args, &rid, &wrong_sha),
                Err(ToastError::HashMismatch)
            );
        }

        let extra = format!(
            "{}&cmd=calc.exe",
            format_activation_args(ToastAction::TrustHash, &rid, &sha)
        );
        assert_eq!(
            parse_activation_args(&extra, &rid, &sha),
            Err(ToastError::Format)
        );
        assert_eq!(
            parse_activation_args("powershell -enc AAAA", &rid, &sha),
            Err(ToastError::Characters)
        );
        assert_eq!(
            parse_activation_args(
                &format!(
                    "v=1&action=trust&rid={}&sha={}",
                    format_hex_lower(&rid),
                    format_hex_lower(&sha)
                ),
                &rid,
                &sha
            ),
            Err(ToastError::Version)
        );
        Ok(())
    }

    #[test]
    fn confirm_upload_toast_requires_distinct_nonce_and_rejects_first_button_replay()
    -> Result<(), ToastError> {
        let rid = [0x1au8; 16];
        let sha = [0x2bu8; 32];
        let nonce = [0x3cu8; 16];
        let wrong_nonce = [0x4du8; 16];
        let ctx = ConfirmUploadContext {
            request_id: rid,
            sha256: sha,
            confirm_nonce: nonce,
            pid: 4242,
            creation_time: 100_000,
            file_size: 2048,
            file_name: r"C:\Users\dev\Downloads\app<1>.exe".to_string(),
            quota: Some(QuotaSnapshot {
                tokens_milli: 3_000,
                minute_used: 1,
                day_used: 12,
                minute_limit: 4,
                day_limit: 500,
            }),
        };
        let xml = build_confirm_upload_xml(&ctx);
        assert!(xml.contains(&escape_xml(LABEL_CONFIRM_UPLOAD)));
        assert!(xml.contains(&escape_xml(LABEL_CANCEL_UPLOAD)));
        assert!(xml.contains("Dosya: app&lt;1&gt;.exe"));
        assert!(!xml.contains(r"C:\Users\dev\Downloads"));
        assert!(xml.contains(&format!("SHA-256: {}", format_hex_lower(&sha))));
        assert!(xml.contains("Kota: 1/4 dk, 12/500 gün"));
        assert!(xml.contains("v=2&amp;action=confirm_upload&amp;rid="));
        assert!(xml.contains("v=2&amp;action=cancel_upload&amp;rid="));
        assert_eq!(sanitize_display_basename(""), "bilinmiyor");
        assert_eq!(sanitize_display_basename(r"C:\Temp\"), "bilinmiyor");
        assert_eq!(
            sanitize_display_basename("C:/Temp/foo\r\n\u{202e}bar.exe"),
            "foobar.exe"
        );

        let ok_args = format_confirm_upload_args(true, &rid, &sha, &nonce);
        let cancel_args = format_confirm_upload_args(false, &rid, &sha, &nonce);
        assert!(parse_confirm_upload_args(&ok_args, &rid, &sha, &nonce)?);
        assert!(!parse_confirm_upload_args(
            &cancel_args,
            &rid,
            &sha,
            &nonce
        )?);
        assert_eq!(
            parse_confirm_upload_args(&ok_args, &rid, &sha, &wrong_nonce),
            Err(ToastError::NonceMismatch)
        );
        assert_eq!(
            parse_confirm_upload_args(&ok_args, &rid, &sha, &rid),
            Err(ToastError::NonceMismatch)
        );
        // First toast button args must never satisfy confirm_upload parser (and vice versa).
        let first_btn = format_activation_args(ToastAction::FreezeAndRequestUpload, &rid, &sha);
        assert_eq!(
            parse_confirm_upload_args(&first_btn, &rid, &sha, &nonce),
            Err(ToastError::Action)
        );
        assert_eq!(
            parse_activation_args(&ok_args, &rid, &sha),
            Err(ToastError::Length)
        );
        let extra = format!("{ok_args}&extra=1");
        assert_eq!(
            parse_confirm_upload_args(&extra, &rid, &sha, &nonce),
            Err(ToastError::Format)
        );
        Ok(())
    }
}
