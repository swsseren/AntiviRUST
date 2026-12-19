use std::{
    ffi::c_void, fmt, fs::OpenOptions, io::BufReader, os::windows::fs::OpenOptionsExt, path::Path,
    ptr,
};

use anyhow::{Context, Result};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256};
use shared::{Digest, RequestId, format_hex_lower};
use windows::{
    Win32::{
        Networking::WinHttp::{
            WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2,
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3, WINHTTP_OPTION_REDIRECT_POLICY,
            WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_OPTION_SECURE_PROTOCOLS,
            WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_RETRY_AFTER, WINHTTP_QUERY_STATUS_CODE,
            WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
            WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
            WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        },
        Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ},
    },
    core::{HSTRING, PCWSTR},
};

use crate::{
    dpapi, peer_auth,
    quota::{QuotaError, RequestKind},
    store::{CacheRecord, CachedVerdict, Store, UploadApprovalQuery},
    toast,
};

pub const VT_HOST: &str = "www.virustotal.com";
pub const VT_PORT: u16 = 443;
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const TIMEOUT_MS: i32 = 10_000;
pub const CACHE_TTL_MS: i64 = 86_400_000;
pub const NEGATIVE_CACHE_TTL_MS: i64 = 3_600_000;
const USER_AGENT: &str = "AntiviRUST-VTWorker/0.2";
const MAX_RETRY_AFTER_SECS: u64 = 3_600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub retry_after_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtError {
    OfflineDryRun,
    InvalidPath,
    RedirectRefused,
    ResponseTooLarge,
    Quota(QuotaError),
    Transport(String),
    MalformedResponse,
    UploadDisabledDryRun,
    UploadApprovalDenied,
    MissingFreezeEvidence,
    FileReverifyFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreezeEvidence {
    pub request_id: RequestId,
    pub sha256: Digest,
    pub pid: u32,
    pub creation_time: u64,
    pub frozen_verified: bool,
}

impl fmt::Display for VtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OfflineDryRun => f.write_str("offline dry-run mode forbids egress"),
            Self::InvalidPath => f.write_str("invalid VT object path"),
            Self::RedirectRefused => f.write_str("redirect refused"),
            Self::ResponseTooLarge => f.write_str("response exceeded maximum allowed size"),
            Self::Quota(err) => write!(f, "quota denied: {err}"),
            Self::Transport(msg) => write!(f, "http transport failed: {msg}"),
            Self::MalformedResponse => f.write_str("invalid VT response body"),
            Self::UploadDisabledDryRun => {
                f.write_str("POST uploads are disabled in phase 3 dry-run")
            }
            Self::UploadApprovalDenied => {
                f.write_str("upload approval missing, mismatched, expired, or replayed")
            }
            Self::MissingFreezeEvidence => {
                f.write_str("verified suspension evidence required before upload gate")
            }
            Self::FileReverifyFailed => f.write_str("file verification failed before upload"),
        }
    }
}

impl std::error::Error for VtError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtOutcome {
    Clean { positives: i64, total: i64 },
    Malicious { positives: i64, total: i64 },
    Unknown,
    RateLimited { retry_after_secs: Option<u64> },
    OfflineDeferred,
}

pub trait HttpTransport {
    fn get_file_report(&self, path: &str, api_key: &[u8]) -> Result<HttpResponse, VtError>;
}

struct OwnedWinHttp(*mut c_void);

impl Drop for OwnedWinHttp {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: OwnedWinHttp exclusively owns a non-null HINTERNET handle.
            let _ = unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

pub struct WinHttpTransport;

impl HttpTransport for WinHttpTransport {
    fn get_file_report(&self, path: &str, api_key: &[u8]) -> Result<HttpResponse, VtError> {
        if !is_allowed_get_path(path) {
            return Err(VtError::InvalidPath);
        }
        dpapi::validate_api_key(api_key).map_err(|e| VtError::Transport(e.to_string()))?;

        let agent = HSTRING::from(USER_AGENT);
        // SAFETY: `agent` is NUL-terminated; NO_PROXY prevents silent proxy redirection.
        let session_raw = unsafe {
            WinHttpOpen(
                &agent,
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        };
        if session_raw.is_null() {
            return Err(VtError::Transport("WinHttpOpen failed".into()));
        }
        let session = OwnedWinHttp(session_raw);

        // SAFETY: `session.0` is a valid WinHTTP session handle and timeouts are bounded.
        unsafe { WinHttpSetTimeouts(session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS) }
            .map_err(|e| VtError::Transport(format!("WinHttpSetTimeouts: {e}")))?;

        let protocols: u32 =
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        let protocol_bytes = protocols.to_ne_bytes();
        // SAFETY: `session.0` is valid and `protocol_bytes` is a live 4-byte DWORD slice.
        unsafe {
            WinHttpSetOption(
                Some(session.0.cast_const()),
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                Some(&protocol_bytes),
            )
        }
        .map_err(|e| VtError::Transport(format!("TLS protocol option: {e}")))?;

        let host = HSTRING::from(VT_HOST);
        // SAFETY: Connects strictly to pinned origin www.virustotal.com:443.
        let connect_raw = unsafe { WinHttpConnect(session.0, &host, VT_PORT, 0) };
        if connect_raw.is_null() {
            return Err(VtError::Transport("WinHttpConnect failed".into()));
        }
        let connect = OwnedWinHttp(connect_raw);

        let verb = HSTRING::from("GET");
        let obj = HSTRING::from(path);
        // SAFETY: Strict HTTPS request (WINHTTP_FLAG_SECURE), no TLS ignore flags ever set.
        let req_raw = unsafe {
            WinHttpOpenRequest(
                connect.0,
                &verb,
                &obj,
                PCWSTR::null(),
                PCWSTR::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if req_raw.is_null() {
            return Err(VtError::Transport("WinHttpOpenRequest failed".into()));
        }
        let req = OwnedWinHttp(req_raw);

        let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        let redirect_bytes = redirect_policy.to_ne_bytes();
        // SAFETY: Disables all HTTP redirects synchronously on `req.0`.
        unsafe {
            WinHttpSetOption(
                Some(req.0.cast_const()),
                WINHTTP_OPTION_REDIRECT_POLICY,
                Some(&redirect_bytes),
            )
        }
        .map_err(|e| VtError::Transport(format!("redirect policy: {e}")))?;

        let mut header_bytes = Vec::with_capacity(64 + api_key.len());
        header_bytes.extend_from_slice(b"Accept: application/json\r\nx-apikey: ");
        header_bytes.extend_from_slice(api_key);
        header_bytes.extend_from_slice(b"\r\n");
        let mut headers_w: Vec<u16> = header_bytes.iter().map(|&b| u16::from(b)).collect();
        dpapi::zeroize_bytes(&mut header_bytes);

        // SAFETY: `req.0` and `headers_w` remain live during synchronous send.
        let send_res = unsafe { WinHttpSendRequest(req.0, Some(&headers_w), None, 0, 0, 0) };
        dpapi::zeroize_u16(&mut headers_w);
        send_res.map_err(|e| VtError::Transport(format!("WinHttpSendRequest: {e}")))?;

        // SAFETY: `req.0` is valid after WinHttpSendRequest.
        unsafe { WinHttpReceiveResponse(req.0, ptr::null_mut()) }
            .map_err(|e| VtError::Transport(format!("WinHttpReceiveResponse: {e}")))?;

        let mut status_code = 0u32;
        let mut status_len = size_of::<u32>() as u32;
        let mut idx = 0u32;
        // SAFETY: `status_code` matches `status_len` for numeric status code query.
        unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(ptr::from_mut(&mut status_code).cast()),
                &mut status_len,
                &mut idx,
            )
        }
        .map_err(|e| VtError::Transport(format!("WinHttpQueryHeaders(status): {e}")))?;

        if (300..=399).contains(&status_code) {
            return Err(VtError::RedirectRefused);
        }

        let retry_after_secs = if status_code == 429 {
            let mut secs = 0u32;
            let mut secs_len = size_of::<u32>() as u32;
            let mut retry_idx = 0u32;
            // SAFETY: Optional numeric header query into `secs`.
            let r = unsafe {
                WinHttpQueryHeaders(
                    req.0,
                    WINHTTP_QUERY_RETRY_AFTER | WINHTTP_QUERY_FLAG_NUMBER,
                    PCWSTR::null(),
                    Some(ptr::from_mut(&mut secs).cast()),
                    &mut secs_len,
                    &mut retry_idx,
                )
            };
            r.ok().map(|()| u64::from(secs).min(MAX_RETRY_AFTER_SECS))
        } else {
            None
        };

        let mut body = Vec::new();
        loop {
            let mut avail = 0u32;
            // SAFETY: `req.0` is valid and `avail` is writable.
            unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) }
                .map_err(|e| VtError::Transport(format!("WinHttpQueryDataAvailable: {e}")))?;
            if avail == 0 {
                break;
            }
            let remaining = MAX_RESPONSE_BYTES.saturating_sub(body.len());
            if remaining == 0 {
                return Err(VtError::ResponseTooLarge);
            }
            let to_read = (avail as usize).min(remaining + 1).min(8192) as u32;
            let mut chunk = vec![0u8; to_read as usize];
            let mut read = 0u32;
            // SAFETY: `chunk` has `to_read` writable bytes for WinHttpReadData.
            unsafe { WinHttpReadData(req.0, chunk.as_mut_ptr().cast(), to_read, &mut read) }
                .map_err(|e| VtError::Transport(format!("WinHttpReadData: {e}")))?;
            if read == 0 {
                break;
            }
            let got = read as usize;
            if body.len().saturating_add(got) > MAX_RESPONSE_BYTES {
                return Err(VtError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk[..got]);
        }

        Ok(HttpResponse {
            status: u16::try_from(status_code).unwrap_or(0),
            body,
            retry_after_secs,
        })
    }
}

pub fn build_lookup_path(sha256: &Digest) -> String {
    format!("/api/v3/files/{}", format_hex_lower(sha256))
}

pub fn is_allowed_get_path(path: &str) -> bool {
    let Some(hex_part) = path.strip_prefix("/api/v3/files/") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn lookup_file<T: HttpTransport>(
    transport: &T,
    store: &Store,
    sha256: &Digest,
    online: bool,
    now_ms: i64,
    api_key: &[u8],
) -> Result<VtOutcome, VtError> {
    lookup_with_kind(
        transport,
        store,
        sha256,
        online,
        now_ms,
        api_key,
        RequestKind::Get,
    )
}

pub fn retry_file<T: HttpTransport>(
    transport: &T,
    store: &Store,
    sha256: &Digest,
    online: bool,
    now_ms: i64,
    api_key: &[u8],
) -> Result<VtOutcome, VtError> {
    lookup_with_kind(
        transport,
        store,
        sha256,
        online,
        now_ms,
        api_key,
        RequestKind::Retry,
    )
}

fn lookup_with_kind<T: HttpTransport>(
    transport: &T,
    store: &Store,
    sha256: &Digest,
    online: bool,
    now_ms: i64,
    api_key: &[u8],
    kind: RequestKind,
) -> Result<VtOutcome, VtError> {
    if !online {
        return Ok(VtOutcome::OfflineDeferred);
    }
    let path = build_lookup_path(sha256);
    if !is_allowed_get_path(&path) {
        return Err(VtError::InvalidPath);
    }
    let quota_res = store
        .try_consume_quota(now_ms, kind)
        .map_err(|e| VtError::Transport(e.to_string()))?;
    if let Err(qerr) = quota_res {
        return match qerr {
            QuotaError::ClockRollback => Err(VtError::Quota(qerr)),
            _ => Ok(VtOutcome::RateLimited {
                retry_after_secs: Some(60),
            }),
        };
    }

    let resp = transport.get_file_report(&path, api_key)?;
    if (300..=399).contains(&resp.status) {
        return Err(VtError::RedirectRefused);
    }
    if resp.body.len() > MAX_RESPONSE_BYTES {
        return Err(VtError::ResponseTooLarge);
    }

    let outcome = match resp.status {
        200 => parse_vt_report(&resp.body)?,
        404 => VtOutcome::Unknown,
        429 => VtOutcome::RateLimited {
            retry_after_secs: resp.retry_after_secs.or(Some(60)),
        },
        code => return Err(VtError::Transport(format!("unexpected HTTP status {code}"))),
    };

    let maybe_cache = match outcome {
        VtOutcome::Clean { positives, total } => Some(CacheRecord {
            verdict: CachedVerdict::Clean,
            positives,
            total,
            checked_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(CACHE_TTL_MS),
        }),
        VtOutcome::Malicious { positives, total } => Some(CacheRecord {
            verdict: CachedVerdict::Malicious,
            positives,
            total,
            checked_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(CACHE_TTL_MS),
        }),
        VtOutcome::Unknown => Some(CacheRecord {
            verdict: CachedVerdict::Unknown,
            positives: 0,
            total: 0,
            checked_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(NEGATIVE_CACHE_TTL_MS),
        }),
        VtOutcome::RateLimited { .. } | VtOutcome::OfflineDeferred => None,
    };
    if let Some(rec) = maybe_cache {
        store
            .put_cache(sha256, rec)
            .map_err(|e| VtError::Transport(format!("cache write failed: {e}")))?;
    }
    Ok(outcome)
}

pub fn parse_vt_report(body: &[u8]) -> Result<VtOutcome, VtError> {
    if body.is_empty() || body.len() > MAX_RESPONSE_BYTES {
        return Err(VtError::MalformedResponse);
    }
    let val: Value = serde_json::from_slice(body).map_err(|_| VtError::MalformedResponse)?;
    let stats = val
        .get("data")
        .and_then(|d| d.get("attributes"))
        .and_then(|a| a.get("last_analysis_stats"))
        .ok_or(VtError::MalformedResponse)?;
    let malicious = stats
        .get("malicious")
        .and_then(Value::as_i64)
        .ok_or(VtError::MalformedResponse)?;
    let suspicious = stats.get("suspicious").and_then(Value::as_i64).unwrap_or(0);
    let harmless = stats.get("harmless").and_then(Value::as_i64).unwrap_or(0);
    let undetected = stats.get("undetected").and_then(Value::as_i64).unwrap_or(0);
    if malicious < 0 || suspicious < 0 || harmless < 0 || undetected < 0 {
        return Err(VtError::MalformedResponse);
    }
    let positives = malicious.saturating_add(suspicious);
    let total = positives
        .saturating_add(harmless)
        .saturating_add(undetected);
    if positives > 0 {
        Ok(VtOutcome::Malicious { positives, total })
    } else {
        Ok(VtOutcome::Clean {
            positives: 0,
            total,
        })
    }
}

fn validate_freeze_evidence(
    freeze: Option<&FreezeEvidence>,
    request_id: &RequestId,
    expected_sha256: &Digest,
) -> Result<FreezeEvidence, VtError> {
    let Some(ev) = freeze else {
        return Err(VtError::MissingFreezeEvidence);
    };
    if !ev.frozen_verified
        || !shared::is_nonzero_request_id(&ev.request_id)
        || ev.pid == 0
        || ev.pid == 4
        || ev.creation_time == 0
        || ev.request_id != *request_id
        || ev.sha256 != *expected_sha256
    {
        return Err(VtError::MissingFreezeEvidence);
    }
    Ok(*ev)
}

pub(crate) struct VerifiedFrozenImage {
    pub file_size: i64,
    pub file_name: String,
}

pub(crate) trait FrozenProcessHandle {
    fn image_path(&self) -> &Path;
    fn confirm_unchanged(&self, expected_creation_time: u64) -> Result<()>;
}

pub(crate) trait FrozenImageVerifier {
    type Handle: FrozenProcessHandle;
    fn open(&self, pid: u32, expected_creation_time: u64) -> Result<Self::Handle>;
}

pub(crate) struct OsFrozenImageVerifier;

impl FrozenProcessHandle for peer_auth::FrozenProcessRef {
    fn image_path(&self) -> &Path {
        &self.path
    }

    fn confirm_unchanged(&self, expected_creation_time: u64) -> Result<()> {
        peer_auth::FrozenProcessRef::confirm_unchanged(self, expected_creation_time)
    }
}

impl FrozenImageVerifier for OsFrozenImageVerifier {
    type Handle = peer_auth::FrozenProcessRef;

    fn open(&self, pid: u32, expected_creation_time: u64) -> Result<Self::Handle> {
        peer_auth::open_frozen_process_image(pid, expected_creation_time)
    }
}

pub(crate) fn paths_match_exact_ci(a: &Path, b: &Path) -> bool {
    let (Some(a_str), Some(b_str)) = (a.to_str(), b.to_str()) else {
        return false;
    };
    a_str.eq_ignore_ascii_case(b_str)
}

pub(crate) fn verify_live_frozen_image<V: FrozenImageVerifier>(
    verifier: &V,
    pid: u32,
    expected_creation_time: u64,
    expected_sha256: &Digest,
    expected_path: Option<&Path>,
) -> Result<VerifiedFrozenImage, VtError> {
    let proc_ref = verifier
        .open(pid, expected_creation_time)
        .map_err(|_| VtError::MissingFreezeEvidence)?;
    let os_path = proc_ref.image_path();
    let target_path = match expected_path {
        Some(cli_path) => {
            dpapi::validate_local_file_path(cli_path, true)
                .map_err(|_| VtError::FileReverifyFailed)?;
            if !paths_match_exact_ci(cli_path, os_path) {
                return Err(VtError::FileReverifyFailed);
            }
            cli_path
        }
        None => os_path,
    };
    let (actual_hash, actual_size) =
        reverify_local_file(target_path).map_err(|_| VtError::FileReverifyFailed)?;
    if actual_hash != *expected_sha256 {
        return Err(VtError::FileReverifyFailed);
    }
    proc_ref
        .confirm_unchanged(expected_creation_time)
        .map_err(|_| VtError::MissingFreezeEvidence)?;
    let file_name = os_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(toast::sanitize_display_basename)
        .ok_or(VtError::FileReverifyFailed)?;
    Ok(VerifiedFrozenImage {
        file_size: actual_size,
        file_name,
    })
}

struct UploadGateRequest<'a> {
    online: bool,
    request_id: &'a RequestId,
    expected_sha256: &'a Digest,
    file_path: &'a Path,
    now_ms: i64,
}

/// Side-effect-free upload gate check: validates online opt-in, persisted
/// verified freeze evidence, live OS process identity and exact image path,
/// reverified disk hash/size/handle, unconsumed approval bound to the frozen
/// process identity, and quota availability without mutating approval or quota
/// records. Always returns an error in Phase 3 dry-run mode (live POST
/// remains disabled).
pub fn check_upload_gate(
    store: &Store,
    online: bool,
    request_id: &RequestId,
    expected_sha256: &Digest,
    file_path: &Path,
    now_ms: i64,
) -> Result<(), VtError> {
    let req = UploadGateRequest {
        online,
        request_id,
        expected_sha256,
        file_path,
        now_ms,
    };
    check_upload_gate_using(store, &OsFrozenImageVerifier, &req)
}

fn check_upload_gate_using<V: FrozenImageVerifier>(
    store: &Store,
    verifier: &V,
    req: &UploadGateRequest<'_>,
) -> Result<(), VtError> {
    if !req.online {
        return Err(VtError::OfflineDryRun);
    }
    let persisted = store
        .get_fresh_freeze_evidence(req.request_id, req.expected_sha256, req.now_ms)
        .map_err(|_| VtError::MissingFreezeEvidence)?
        .map(|rec| FreezeEvidence {
            request_id: rec.request_id,
            sha256: rec.sha256,
            pid: rec.pid,
            creation_time: rec.creation_time,
            frozen_verified: true,
        });
    check_upload_gate_with_verifier(store, verifier, req, persisted.as_ref())
}

fn check_upload_gate_with_verifier<V: FrozenImageVerifier>(
    store: &Store,
    verifier: &V,
    req: &UploadGateRequest<'_>,
    freeze: Option<&FreezeEvidence>,
) -> Result<(), VtError> {
    if !req.online {
        return Err(VtError::OfflineDryRun);
    }
    let ev = validate_freeze_evidence(freeze, req.request_id, req.expected_sha256)?;
    let verified = verify_live_frozen_image(
        verifier,
        ev.pid,
        ev.creation_time,
        req.expected_sha256,
        Some(req.file_path),
    )?;
    let query = UploadApprovalQuery {
        request_id: *req.request_id,
        sha256: *req.expected_sha256,
        file_size: verified.file_size,
        pid: ev.pid,
        creation_time: ev.creation_time,
    };
    let approved = store
        .peek_upload_approval(&query, req.now_ms)
        .map_err(|_| VtError::UploadApprovalDenied)?;
    if !approved {
        return Err(VtError::UploadApprovalDenied);
    }
    let quota_res = store
        .check_quota_available(req.now_ms)
        .map_err(|e| VtError::Transport(e.to_string()))?;
    if let Err(qerr) = quota_res {
        return Err(VtError::Quota(qerr));
    }
    Err(VtError::UploadDisabledDryRun)
}

#[cfg(test)]
pub fn request_upload_post(
    store: &Store,
    online: bool,
    request_id: &RequestId,
    expected_sha256: &Digest,
    file_path: &Path,
    freeze: Option<&FreezeEvidence>,
    now_ms: i64,
) -> Result<(), VtError> {
    if !online {
        return Err(VtError::OfflineDryRun);
    }
    let ev = validate_freeze_evidence(freeze, request_id, expected_sha256)?;
    let (actual_hash, actual_size) =
        reverify_local_file(file_path).map_err(|_| VtError::FileReverifyFailed)?;
    if actual_hash != *expected_sha256 {
        return Err(VtError::FileReverifyFailed);
    }
    let query = UploadApprovalQuery {
        request_id: *request_id,
        sha256: *expected_sha256,
        file_size: actual_size,
        pid: ev.pid,
        creation_time: ev.creation_time,
    };
    let approved = store
        .consume_upload_approval(&query, now_ms)
        .map_err(|_| VtError::UploadApprovalDenied)?;
    if !approved {
        return Err(VtError::UploadApprovalDenied);
    }
    let quota_res = store
        .try_consume_quota(now_ms, RequestKind::Upload)
        .map_err(|e| VtError::Transport(e.to_string()))?;
    if let Err(qerr) = quota_res {
        return Err(VtError::Quota(qerr));
    }
    Err(VtError::UploadDisabledDryRun)
}

pub(crate) fn reverify_local_file(path: &Path) -> Result<(Digest, i64)> {
    dpapi::validate_local_file_path(path, true)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .context("open upload candidate")?;
    dpapi::verify_open_disk_handle(&file, path)?;
    let meta = file.metadata()?;
    let size = i64::try_from(meta.len()).context("file size overflow")?;
    let mut reader = BufReader::with_capacity(65_536, file);
    let mut hasher = Sha256::new();
    std::io::copy(&mut reader, &mut hasher)?;
    Ok((hasher.finalize().into(), size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{FreezeEvidenceRecord, UploadApproval};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockTransport {
        calls: AtomicUsize,
        reply: Result<HttpResponse, VtError>,
    }

    impl MockTransport {
        fn new(reply: Result<HttpResponse, VtError>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                reply,
            }
        }
    }

    impl HttpTransport for MockTransport {
        fn get_file_report(&self, path: &str, _api_key: &[u8]) -> Result<HttpResponse, VtError> {
            assert!(is_allowed_get_path(path));
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.reply.clone()
        }
    }

    #[test]
    fn offline_mode_makes_zero_calls_and_spends_no_quota() -> Result<()> {
        let store = Store::open_in_memory()?;
        let mock = MockTransport::new(Ok(HttpResponse {
            status: 200,
            body: br#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"harmless":5,"undetected":10}}}}"#.to_vec(),
            retry_after_secs: None,
        }));
        let digest = [0x11; 32];
        let outcome = lookup_file(&mock, &store, &digest, false, 10_000, b"aaaaaaaaaaaaaaaa")?;
        assert_eq!(outcome, VtOutcome::OfflineDeferred);
        assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.inspect_quota(10_000)?.day_used, 0);
        Ok(())
    }

    #[test]
    fn handles_200_404_429_redirect_oversize_and_retry_quota() -> Result<()> {
        let store = Store::open_in_memory()?;
        let key = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let digest = [0x22; 32];

        let ok_mal = MockTransport::new(Ok(HttpResponse {
            status: 200,
            body: br#"{"data":{"attributes":{"last_analysis_stats":{"malicious":3,"suspicious":1,"harmless":20,"undetected":40}}}}"#.to_vec(),
            retry_after_secs: None,
        }));
        assert_eq!(
            lookup_file(&ok_mal, &store, &digest, true, 100_000, key)?,
            VtOutcome::Malicious {
                positives: 4,
                total: 64
            }
        );

        let not_found = MockTransport::new(Ok(HttpResponse {
            status: 404,
            body: Vec::new(),
            retry_after_secs: None,
        }));
        assert_eq!(
            retry_file(&not_found, &store, &digest, true, 101_000, key)?,
            VtOutcome::Unknown
        );

        let limited = MockTransport::new(Ok(HttpResponse {
            status: 429,
            body: Vec::new(),
            retry_after_secs: Some(120),
        }));
        assert_eq!(
            lookup_file(&limited, &store, &digest, true, 102_000, key)?,
            VtOutcome::RateLimited {
                retry_after_secs: Some(120)
            }
        );

        let redir = MockTransport::new(Ok(HttpResponse {
            status: 302,
            body: Vec::new(),
            retry_after_secs: None,
        }));
        assert_eq!(
            lookup_file(&redir, &store, &digest, true, 103_000, key),
            Err(VtError::RedirectRefused)
        );

        let big = MockTransport::new(Ok(HttpResponse {
            status: 200,
            body: vec![b'a'; MAX_RESPONSE_BYTES + 1],
            retry_after_secs: None,
        }));
        assert_eq!(store.inspect_quota(104_000)?.minute_used, 4);
        assert_eq!(
            lookup_file(&big, &store, &digest, true, 104_000, key),
            Ok(VtOutcome::RateLimited {
                retry_after_secs: Some(60)
            })
        );
        assert_eq!(big.calls.load(Ordering::SeqCst), 0);

        let store2 = Store::open_in_memory()?;
        assert_eq!(
            lookup_file(&big, &store2, &digest, true, 104_000, key),
            Err(VtError::ResponseTooLarge)
        );
        Ok(())
    }

    #[test]
    fn path_allowlist_blocks_injection_and_post_requires_approval() -> Result<()> {
        let h = [0xab; 32];
        assert!(is_allowed_get_path(&build_lookup_path(&h)));
        for bad in [
            "/api/v3/files",
            "/api/v3/files/../../users",
            "/api/v3/files/abc?x=1",
            "https://evil.example/api/v3/files/",
        ] {
            assert!(!is_allowed_get_path(bad));
        }

        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir =
            std::env::temp_dir().join(format!("vt_worker_upload_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let _guard = TempDirGuard(dir.clone());
        let sample = dir.join("sample.bin");
        std::fs::write(&sample, b"hello world")?;
        let actual_hash: Digest = Sha256::digest(b"hello world").into();
        let store = Store::open_in_memory()?;
        let rid = [5u8; 16];
        let valid_freeze = FreezeEvidence {
            request_id: rid,
            sha256: actual_hash,
            pid: 4242,
            creation_time: 1000,
            frozen_verified: true,
        };

        assert_eq!(
            request_upload_post(
                &store,
                false,
                &rid,
                &actual_hash,
                &sample,
                Some(&valid_freeze),
                10_000
            ),
            Err(VtError::OfflineDryRun)
        );
        let missing_mock = MockFrozenVerifier {
            expected_pid: 9999,
            expected_created: 1000,
            image_path: sample.clone(),
            fail_open: true,
            fail_confirm: false,
        };
        // Missing, unverified, zero-PID, and mismatched freeze proofs must fail closed.
        assert_eq!(
            check_upload_gate_using(
                &store,
                &missing_mock,
                &UploadGateRequest {
                    online: true,
                    request_id: &rid,
                    expected_sha256: &actual_hash,
                    file_path: &sample,
                    now_ms: 10_000,
                },
            ),
            Err(VtError::MissingFreezeEvidence)
        );
        assert_eq!(
            request_upload_post(&store, true, &rid, &actual_hash, &sample, None, 10_000),
            Err(VtError::MissingFreezeEvidence)
        );
        assert_eq!(
            request_upload_post(
                &store,
                true,
                &rid,
                &actual_hash,
                &sample,
                Some(&FreezeEvidence {
                    frozen_verified: false,
                    ..valid_freeze
                }),
                10_000
            ),
            Err(VtError::MissingFreezeEvidence)
        );
        assert_eq!(
            request_upload_post(
                &store,
                true,
                &rid,
                &actual_hash,
                &sample,
                Some(&FreezeEvidence {
                    pid: 0,
                    ..valid_freeze
                }),
                10_000
            ),
            Err(VtError::MissingFreezeEvidence)
        );
        assert_eq!(
            request_upload_post(
                &store,
                true,
                &rid,
                &actual_hash,
                &sample,
                Some(&valid_freeze),
                10_000
            ),
            Err(VtError::UploadApprovalDenied)
        );

        struct MockFrozenHandle {
            path: std::path::PathBuf,
            fail_confirm: bool,
        }
        impl FrozenProcessHandle for MockFrozenHandle {
            fn image_path(&self) -> &Path {
                &self.path
            }
            fn confirm_unchanged(&self, _expected_creation_time: u64) -> Result<()> {
                anyhow::ensure!(!self.fail_confirm, "simulated identity drift");
                Ok(())
            }
        }
        struct MockFrozenVerifier {
            expected_pid: u32,
            expected_created: u64,
            image_path: std::path::PathBuf,
            fail_open: bool,
            fail_confirm: bool,
        }
        impl FrozenImageVerifier for MockFrozenVerifier {
            type Handle = MockFrozenHandle;
            fn open(&self, pid: u32, expected_creation_time: u64) -> Result<Self::Handle> {
                anyhow::ensure!(
                    !self.fail_open
                        && pid == self.expected_pid
                        && expected_creation_time == self.expected_created,
                    "simulated exited or reused pid"
                );
                Ok(MockFrozenHandle {
                    path: self.image_path.clone(),
                    fail_confirm: self.fail_confirm,
                })
            }
        }

        let live_mock = MockFrozenVerifier {
            expected_pid: 4242,
            expected_created: 1000,
            image_path: sample.clone(),
            fail_open: false,
            fail_confirm: false,
        };
        let gate_req = UploadGateRequest {
            online: true,
            request_id: &rid,
            expected_sha256: &actual_hash,
            file_path: &sample,
            now_ms: 10_000,
        };

        store.record_freeze_evidence(FreezeEvidenceRecord {
            request_id: rid,
            sha256: actual_hash,
            pid: 4242,
            creation_time: 1000,
            verified_at_ms: 8_000,
            expires_at_ms: 20_000,
        })?;
        // Persisted freeze without second approval fails closed at UploadApprovalDenied.
        assert_eq!(
            check_upload_gate_using(&store, &live_mock, &gate_req),
            Err(VtError::UploadApprovalDenied)
        );
        // Expired or rolled-back persisted freeze fails closed.
        assert_eq!(
            check_upload_gate_using(
                &store,
                &live_mock,
                &UploadGateRequest {
                    now_ms: 7_999,
                    ..gate_req
                },
            ),
            Err(VtError::MissingFreezeEvidence)
        );
        assert_eq!(
            check_upload_gate_using(
                &store,
                &live_mock,
                &UploadGateRequest {
                    now_ms: 20_001,
                    ..gate_req
                },
            ),
            Err(VtError::MissingFreezeEvidence)
        );

        let nonce = [0x55u8; 16];
        store.record_upload_approval(UploadApproval {
            request_id: rid,
            sha256: actual_hash,
            file_size: 11,
            pid: 4242,
            creation_time: 1000,
            confirm_nonce: nonce,
            approved_at_ms: 9_000,
            expires_at_ms: 20_000,
        })?;
        let good_query = UploadApprovalQuery {
            request_id: rid,
            sha256: actual_hash,
            file_size: 11,
            pid: 4242,
            creation_time: 1000,
        };
        // Side-effect-free check reads persisted freeze_evidence and leaves approval/quota untouched.
        assert_eq!(
            check_upload_gate_using(&store, &live_mock, &gate_req),
            Err(VtError::UploadDisabledDryRun)
        );
        assert!(store.peek_upload_approval(&good_query, 10_000)?);
        assert_eq!(store.inspect_quota(10_000)?.day_used, 0);

        // Mocked exited/missing PID check fails closed without calling live OpenProcess.
        let exited_gate_mock = MockFrozenVerifier {
            expected_pid: 4242,
            expected_created: 1000,
            image_path: sample.clone(),
            fail_open: true,
            fail_confirm: false,
        };
        assert_eq!(
            check_upload_gate_using(&store, &exited_gate_mock, &gate_req),
            Err(VtError::MissingFreezeEvidence)
        );
        // Same-digest copy at another path must be rejected against the live OS image path.
        let copy_path = dir.join("copy.bin");
        std::fs::write(&copy_path, b"hello world")?;
        assert_eq!(
            check_upload_gate_using(
                &store,
                &live_mock,
                &UploadGateRequest {
                    file_path: &copy_path,
                    ..gate_req
                },
            ),
            Err(VtError::FileReverifyFailed)
        );
        // Exited/reused PID and mid-hash identity drift must fail closed.
        let exited_mock = MockFrozenVerifier {
            fail_open: true,
            ..MockFrozenVerifier {
                expected_pid: 4242,
                expected_created: 1000,
                image_path: sample.clone(),
                fail_open: false,
                fail_confirm: false,
            }
        };
        assert_eq!(
            check_upload_gate_using(&store, &exited_mock, &gate_req),
            Err(VtError::MissingFreezeEvidence)
        );
        let drift_mock = MockFrozenVerifier {
            fail_confirm: true,
            ..MockFrozenVerifier {
                expected_pid: 4242,
                expected_created: 1000,
                image_path: sample.clone(),
                fail_open: false,
                fail_confirm: false,
            }
        };
        assert_eq!(
            check_upload_gate_using(&store, &drift_mock, &gate_req),
            Err(VtError::MissingFreezeEvidence)
        );
        // Wrong PID/creation_time fails closed against live verifier and bound approval.
        assert_eq!(
            check_upload_gate_with_verifier(
                &store,
                &MockFrozenVerifier {
                    expected_pid: 4243,
                    expected_created: 1000,
                    image_path: sample.clone(),
                    fail_open: false,
                    fail_confirm: false,
                },
                &gate_req,
                Some(&FreezeEvidence {
                    pid: 4243,
                    ..valid_freeze
                }),
            ),
            Err(VtError::UploadApprovalDenied)
        );
        // Case-insensitive match on the exact image path succeeds up to dry-run block.
        let upper_name = dir.join("SAMPLE.BIN");
        assert_eq!(
            check_upload_gate_using(
                &store,
                &live_mock,
                &UploadGateRequest {
                    file_path: &upper_name,
                    ..gate_req
                },
            ),
            Err(VtError::UploadDisabledDryRun)
        );
        // Modified file on disk fails closed before approval check.
        std::fs::write(&sample, b"tampered!!!")?;
        assert_eq!(
            check_upload_gate_using(&store, &live_mock, &gate_req),
            Err(VtError::FileReverifyFailed)
        );
        std::fs::write(&sample, b"hello world")?;

        // Even with valid freeze proof, approval, and verified disk hash, Phase 3 keeps POST disabled.
        assert_eq!(
            request_upload_post(
                &store,
                true,
                &rid,
                &actual_hash,
                &sample,
                Some(&valid_freeze),
                10_000
            ),
            Err(VtError::UploadDisabledDryRun)
        );
        assert!(!store.peek_upload_approval(&good_query, 10_000)?);
        assert_eq!(store.inspect_quota(10_000)?.day_used, 1);
        Ok(())
    }

    #[test]
    fn verify_live_frozen_image_rejects_same_basename_other_dir_and_bad_paths() -> Result<()> {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        struct MockHandle {
            path: std::path::PathBuf,
        }
        impl FrozenProcessHandle for MockHandle {
            fn image_path(&self) -> &Path {
                &self.path
            }
            fn confirm_unchanged(&self, _expected_creation_time: u64) -> Result<()> {
                Ok(())
            }
        }
        struct MockVerifier {
            path: std::path::PathBuf,
        }
        impl FrozenImageVerifier for MockVerifier {
            type Handle = MockHandle;
            fn open(&self, pid: u32, expected_creation_time: u64) -> Result<Self::Handle> {
                anyhow::ensure!(pid == 8080 && expected_creation_time == 22_000);
                Ok(MockHandle {
                    path: self.path.clone(),
                })
            }
        }

        let root = std::env::temp_dir().join(format!("vt_worker_phase4_vt_{}", std::process::id()));
        let dir_a = root.join("dir_a");
        let dir_b = root.join("dir_b");
        std::fs::create_dir_all(&dir_a)?;
        std::fs::create_dir_all(&dir_b)?;
        let _guard = TempDirGuard(root);
        let real_file = dir_a.join("sample.bin");
        let decoy_file = dir_b.join("sample.bin");
        let bytes = b"identical-content-across-dirs";
        std::fs::write(&real_file, bytes)?;
        std::fs::write(&decoy_file, bytes)?;
        let sha: Digest = Sha256::digest(bytes).into();
        let verifier = MockVerifier {
            path: real_file.clone(),
        };

        // Exact canonical path (ASCII case-insensitive) passes and returns sanitized basename.
        let ok = verify_live_frozen_image(&verifier, 8080, 22_000, &sha, Some(&real_file))?;
        assert_eq!(ok.file_size, i64::try_from(bytes.len())?);
        assert_eq!(ok.file_name, "sample.bin");
        let upper = dir_a.join("SAMPLE.BIN");
        assert!(verify_live_frozen_image(&verifier, 8080, 22_000, &sha, Some(&upper)).is_ok());

        // Same basename, size, and SHA-256 in a different directory must fail closed.
        assert_eq!(
            verify_live_frozen_image(&verifier, 8080, 22_000, &sha, Some(&decoy_file)).err(),
            Some(VtError::FileReverifyFailed)
        );
        // Ambiguous, relative, UNC, traversal, and ADS paths must fail closed.
        for bad in [
            r"sample.bin",
            r"\\server\share\sample.bin",
            r"C:\tmp\..\sample.bin",
            r"C:\tmp\sample.bin:ads",
        ] {
            assert_eq!(
                verify_live_frozen_image(&verifier, 8080, 22_000, &sha, Some(Path::new(bad))).err(),
                Some(VtError::FileReverifyFailed),
                "expected rejection for {bad}"
            );
        }
        Ok(())
    }
}
