mod dpapi;
mod ipc;
mod peer_auth;
mod quota;
mod store;
mod toast;
mod vt;
mod worker;

use std::{
    collections::HashSet,
    io::Write,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use shared::{AckStatus, Digest, Message, VerdictStatus};
use windows::Win32::System::{
    LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
    Threading::{
        ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy,
        SetProcessMitigationPolicy,
    },
};

struct FileKeyProvider {
    path: Option<PathBuf>,
}

impl worker::KeyProvider for FileKeyProvider {
    fn load_key(&self) -> Result<dpapi::SecretBytes> {
        let path = self
            .path
            .as_deref()
            .context("--key-file required for online GET lookups")?;
        dpapi::load_encrypted_key(path)
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn log(event: &str, data: serde_json::Value) {
    let _ = writeln!(
        std::io::stdout().lock(),
        "{}",
        json!({"time_ms": now_ms(), "dry_run": true, "event": event, "data": data})
    );
}

fn lock_worker_process() -> Result<()> {
    // SAFETY: Documented DLL search flag takes no caller-owned memory.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .context("SetDefaultDllDirectories")?;
    let flags = 1u32;
    for policy in [
        ProcessDynamicCodePolicy,
        ProcessExtensionPointDisablePolicy,
        ProcessSignaturePolicy,
    ] {
        // SAFETY: Each mitigation policy reads exactly one aligned DWORD synchronously.
        unsafe {
            SetProcessMitigationPolicy(policy, std::ptr::from_ref(&flags).cast(), size_of::<u32>())
        }
        .with_context(|| format!("mitigation {policy:?}"))?;
    }
    Ok(())
}

fn reject_secret_flag(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    matches!(
        key,
        "--key" | "--api-key" | "--vt-key" | "--token" | "--secret" | "--password"
    )
}

fn main() -> Result<()> {
    peer_auth::ensure_worker_non_elevated()?;
    lock_worker_process()?;

    let mut args = std::env::args_os().skip(1);
    let mut setup_key = false;
    let mut run_ipc = false;
    let mut inspect_quota = false;
    let mut check_upload_gate = false;
    let mut once = false;
    let mut online = false;
    let mut retry_once = false;
    let mut enable_toast = false;
    let mut key_file: Option<PathBuf> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut upload_req_id: Option<shared::RequestId> = None;
    let mut upload_sha: Option<Digest> = None;
    let mut upload_file: Option<PathBuf> = None;
    let mut core_signers: HashSet<Digest> = HashSet::new();
    let mut server_sids: HashSet<String> = HashSet::new();
    let mut ipc_timeout_ms: u32 = 15_000;
    let mut toast_timeout_ms: u64 = 10_000;
    let mut has_flags = false;

    while let Some(arg) = args.next() {
        has_flags = true;
        let arg_str = arg.to_str().unwrap_or("");
        if reject_secret_flag(arg_str) {
            bail!("secrets via command-line arguments are forbidden; use --setup-key");
        }
        let mut value = || args.next().context("missing option value");
        match arg_str {
            "--setup-key" => setup_key = true,
            "--run" => run_ipc = true,
            "--inspect-quota" => inspect_quota = true,
            "--check-upload-gate" => check_upload_gate = true,
            "--once" => once = true,
            "--online" => online = true,
            "--dry-run" => online = false,
            "--retry-once" => retry_once = true,
            "--toast" => enable_toast = true,
            "--key-file" => key_file = Some(PathBuf::from(value()?)),
            "--db" => db_path = Some(PathBuf::from(value()?)),
            "--request-id" => {
                let s = value()?;
                upload_req_id = Some(
                    shared::parse_request_id_hex(s.to_str().context("invalid request id")?)
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                );
            }
            "--sha256" => {
                let s = value()?;
                upload_sha = Some(
                    shared::parse_sha256_hex(s.to_str().context("invalid sha256")?)
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                );
            }
            "--file" => upload_file = Some(PathBuf::from(value()?)),
            "--core-signer" => {
                let mut pin = [0u8; 32];
                hex::decode_to_slice(value()?.to_str().context("invalid hex")?, &mut pin)?;
                core_signers.insert(pin);
            }
            "--server-sid" => {
                let s = value()?
                    .to_str()
                    .context("invalid server SID encoding")?
                    .to_string();
                ensure!(
                    shared::is_restricted_allowed_sid(&s),
                    "server SID rejected by restrictive policy"
                );
                server_sids.insert(s);
            }
            "--ipc-timeout-ms" => {
                let parsed: u32 = value()?
                    .to_str()
                    .context("invalid timeout")?
                    .parse()
                    .context("invalid timeout integer")?;
                ipc_timeout_ms = parsed.clamp(1_000, 120_000);
            }
            "--toast-timeout-ms" => {
                let parsed: u64 = value()?
                    .to_str()
                    .context("invalid toast timeout")?
                    .parse()
                    .context("invalid toast timeout integer")?;
                toast_timeout_ms = parsed.clamp(1_000, 120_000);
            }
            _ => bail!(
                "usage: vt-worker [--setup-key --key-file PATH | --inspect-quota --db PATH | --check-upload-gate --db PATH --request-id HEX --sha256 HEX --file PATH | --run --db PATH --core-signer CERT_SHA256 [--server-sid SID] [--key-file PATH] [--online | --dry-run] [--retry-once] [--toast] [--toast-timeout-ms MS] [--ipc-timeout-ms MS] [--once]]"
            ),
        }
    }

    if !has_flags {
        println!("AntiviRUST worker: non-elevated token, offline preflight only");
        return Ok(());
    }

    let mode_count = u8::from(setup_key)
        + u8::from(run_ipc)
        + u8::from(inspect_quota)
        + u8::from(check_upload_gate);
    ensure!(
        mode_count == 1,
        "choose exactly one of --setup-key, --inspect-quota, --check-upload-gate, or --run"
    );

    if setup_key {
        let path = key_file.context("--setup-key requires --key-file PATH")?;
        let secret = dpapi::read_hidden_console_key()?;
        dpapi::save_encrypted_key(&path, &secret)?;
        log("dpapi_key_saved", json!({"scope": "current_user"}));
        return Ok(());
    }

    let db = db_path.context("--db PATH required")?;
    let store = store::Store::open(&db)?;

    if inspect_quota {
        let snap = store.inspect_quota(now_ms())?;
        log(
            "quota_status",
            json!({
                "tokens_milli": snap.tokens_milli,
                "minute_used": snap.minute_used,
                "minute_limit": snap.minute_limit,
                "day_used": snap.day_used,
                "day_limit": snap.day_limit,
            }),
        );
        return Ok(());
    }

    if check_upload_gate {
        let rid = upload_req_id.context("--check-upload-gate requires --request-id HEX")?;
        let sha = upload_sha.context("--check-upload-gate requires --sha256 HEX")?;
        let file = upload_file.context("--check-upload-gate requires --file PATH")?;
        // Side-effect-free check: never consumes approval or quota and never sends POST.
        let gate_res = vt::check_upload_gate(&store, online, &rid, &sha, &file, now_ms());
        let reason = gate_res.err().map_or_else(
            || "upload disabled in phase 3 dry-run".to_string(),
            |e| e.to_string(),
        );
        log(
            "upload_gate_check",
            json!({
                "request_id": shared::format_hex_lower(&rid),
                "sha256": shared::format_hex_lower(&sha),
                "allowed": false,
                "reason": reason,
            }),
        );
        bail!("upload gate denied: {reason}");
    }

    ensure!(
        !core_signers.is_empty(),
        "--run requires at least one --core-signer pin"
    );
    if enable_toast {
        ensure!(
            toast_timeout_ms < u64::from(ipc_timeout_ms),
            "--toast-timeout-ms must be strictly less than --ipc-timeout-ms"
        );
    }
    if online {
        ensure!(
            key_file.is_some(),
            "--online requires --key-file PATH (DPAPI encrypted)"
        );
    }
    if server_sids.is_empty() {
        server_sids.insert("S-1-5-18".to_string());
        server_sids.insert(peer_auth::current_user_sid()?);
    }

    let keys = FileKeyProvider { path: key_file };
    let transport = vt::WinHttpTransport;
    let dry_toast = toast::DryRunToast;
    let win_toast = toast::WindowsToast::new(toast::DEFAULT_AUMID.to_string());
    let toast_timeout = Duration::from_millis(toast_timeout_ms);
    let session_cfg = SessionConfig {
        store: &store,
        transport: &transport,
        win_toast: &win_toast,
        dry_toast: &dry_toast,
        keys: &keys,
        online,
        retry_once,
        enable_toast,
        toast_timeout,
        ipc_timeout_ms,
        once,
    };

    loop {
        let client = match ipc::PipeClient::connect_and_authenticate(
            &server_sids,
            &core_signers,
            ipc_timeout_ms,
        ) {
            Ok(c) => c,
            Err(err) => {
                if once {
                    return Err(err);
                }
                log("ipc_connect_retry", json!({"error": err.to_string()}));
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        log(
            "ipc_server_authenticated",
            json!({
                "pid": client.server().pid,
                "path": client.server().canonical_path,
                "signer_sha256": hex::encode(client.server().signer_sha256),
                "user_sid": client.server().user_sid,
                "vt_egress_mode": if online { "get_only" } else { "offline_dry_run" },
            }),
        );

        match run_worker_session(&client, &session_cfg) {
            Ok(()) if once => return Ok(()),
            Ok(()) => {}
            Err(err) => {
                if once {
                    return Err(err);
                }
                log("ipc_disconnected", json!({"error": err.to_string()}));
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

struct SessionConfig<'a> {
    store: &'a store::Store,
    transport: &'a vt::WinHttpTransport,
    win_toast: &'a toast::WindowsToast,
    dry_toast: &'a toast::DryRunToast,
    keys: &'a FileKeyProvider,
    online: bool,
    retry_once: bool,
    enable_toast: bool,
    toast_timeout: Duration,
    ipc_timeout_ms: u32,
    once: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadFollowup {
    Confirmed { pid: u32, creation_time: u64 },
    Rejected,
}

fn classify_upload_followup(
    reply: Message,
    expected_rid: shared::RequestId,
    expected_sha: Digest,
) -> Result<UploadFollowup> {
    match reply {
        Message::FreezeConfirmed {
            request_id,
            sha256,
            pid,
            creation_time,
        } if request_id == expected_rid && sha256 == expected_sha => {
            Ok(UploadFollowup::Confirmed { pid, creation_time })
        }
        Message::ActionAck {
            request_id,
            sha256,
            status: AckStatus::RejectedState,
        } if request_id == expected_rid && sha256 == expected_sha => Ok(UploadFollowup::Rejected),
        _ => bail!("unexpected follow-up frame after DecisionRequestUpload"),
    }
}

struct VerifiedFreeze {
    canonical_path: PathBuf,
    file_size: i64,
    file_name: String,
}

fn verify_and_record_freeze(
    cfg: &SessionConfig<'_>,
    request_id: shared::RequestId,
    sha256: Digest,
    pid: u32,
    creation_time: u64,
    server_pid: u32,
) -> Result<VerifiedFreeze> {
    peer_auth::validate_freeze_target_identity(pid, creation_time, std::process::id(), server_pid)?;
    let proc_ref = peer_auth::open_frozen_process_image(pid, creation_time)?;
    let (actual_hash, actual_size) = vt::reverify_local_file(&proc_ref.path)?;
    ensure!(actual_hash == sha256, "frozen process disk hash mismatch");
    proc_ref.confirm_unchanged(creation_time)?;
    let canonical_path = proc_ref.path;
    let file_name = toast::sanitize_display_basename(
        canonical_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(""),
    );
    let verified_ms = now_ms();
    cfg.store
        .record_freeze_evidence(store::FreezeEvidenceRecord {
            request_id,
            sha256,
            pid,
            creation_time,
            verified_at_ms: verified_ms,
            expires_at_ms: verified_ms.saturating_add(store::FREEZE_EVIDENCE_TTL_MS),
        })?;
    Ok(VerifiedFreeze {
        canonical_path,
        file_size: actual_size,
        file_name,
    })
}

fn handle_upload_freeze_reply(
    client: &ipc::PipeClient,
    cfg: &SessionConfig<'_>,
    request_id: shared::RequestId,
    sha256: Digest,
) -> Result<()> {
    let reply = client.read_frame(cfg.ipc_timeout_ms)?;
    let followup = classify_upload_followup(reply, request_id, sha256)?;
    let (pid, creation_time) = match followup {
        UploadFollowup::Rejected => {
            log(
                "freeze_not_confirmed",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "sha256": shared::format_hex_lower(&sha256),
                    "status": "rejected_state",
                    "upload_auto_disabled": true,
                }),
            );
            return Ok(());
        }
        UploadFollowup::Confirmed { pid, creation_time } => (pid, creation_time),
    };

    let verified = match verify_and_record_freeze(
        cfg,
        request_id,
        sha256,
        pid,
        creation_time,
        client.server().pid,
    ) {
        Ok(info) => info,
        Err(err) => {
            log(
                "freeze_verification_failed",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "sha256": shared::format_hex_lower(&sha256),
                    "pid": pid,
                    "creation_time": creation_time,
                    "error": err.to_string(),
                    "upload_auto_disabled": true,
                }),
            );
            return Ok(());
        }
    };
    log(
        "freeze_evidence_recorded",
        json!({
            "request_id": shared::format_hex_lower(&request_id),
            "sha256": shared::format_hex_lower(&sha256),
            "pid": pid,
            "creation_time": creation_time,
            "file_size": verified.file_size,
            "upload_auto_disabled": true,
        }),
    );

    if cfg.online && cfg.enable_toast {
        let confirm_nonce = match peer_auth::generate_distinct_nonce(&request_id) {
            Ok(n) => n,
            Err(err) => {
                log(
                    "upload_second_confirm",
                    json!({
                        "request_id": shared::format_hex_lower(&request_id),
                        "status": "nonce_error",
                        "error": err.to_string(),
                        "upload_auto_disabled": true,
                    }),
                );
                return Ok(());
            }
        };
        let engine = worker::WorkerEngine {
            store: cfg.store,
            transport: cfg.transport,
            toast: cfg.win_toast,
            keys: cfg.keys,
            online: cfg.online,
            retry_once: cfg.retry_once,
            toast_enabled: true,
            toast_timeout: cfg.toast_timeout,
        };
        let ctx = toast::ConfirmUploadContext {
            request_id,
            sha256,
            confirm_nonce,
            pid,
            creation_time,
            file_size: verified.file_size,
            file_name: verified.file_name,
            quota: None,
        };
        match engine.confirm_frozen_upload(&ctx, &verified.canonical_path, now_ms) {
            Ok(worker::ConfirmUploadOutcome::ApprovedDryRun) => log(
                "upload_second_confirm",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "sha256": shared::format_hex_lower(&sha256),
                    "status": "approved_dry_run",
                    "upload_auto_disabled": true,
                }),
            ),
            Ok(worker::ConfirmUploadOutcome::DeclinedOrTimedOut) => log(
                "upload_second_confirm",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "sha256": shared::format_hex_lower(&sha256),
                    "status": "declined_or_timeout",
                    "upload_auto_disabled": true,
                }),
            ),
            Ok(worker::ConfirmUploadOutcome::SkippedOfflineOrNoToast) => log(
                "upload_second_confirm",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "sha256": shared::format_hex_lower(&sha256),
                    "status": "skipped",
                    "upload_auto_disabled": true,
                }),
            ),
            Err(err) => log(
                "upload_second_confirm",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "sha256": shared::format_hex_lower(&sha256),
                    "status": "error",
                    "error": err.to_string(),
                    "upload_auto_disabled": true,
                }),
            ),
        }
    }
    Ok(())
}

fn run_worker_session(client: &ipc::PipeClient, cfg: &SessionConfig<'_>) -> Result<()> {
    loop {
        let incoming = client.read_frame(cfg.ipc_timeout_ms)?;
        let (request_id, sha256) = match incoming {
            Message::Lookup { request_id, sha256 } => (request_id, sha256),
            _ => bail!("unexpected frame from core-guard"),
        };
        let eval = if cfg.enable_toast {
            let engine = worker::WorkerEngine {
                store: cfg.store,
                transport: cfg.transport,
                toast: cfg.win_toast,
                keys: cfg.keys,
                online: cfg.online,
                retry_once: cfg.retry_once,
                toast_enabled: true,
                toast_timeout: cfg.toast_timeout,
            };
            engine.evaluate_lookup_scoped(request_id, sha256, now_ms())?
        } else {
            let engine = worker::WorkerEngine {
                store: cfg.store,
                transport: cfg.transport,
                toast: cfg.dry_toast,
                keys: cfg.keys,
                online: cfg.online,
                retry_once: cfg.retry_once,
                toast_enabled: false,
                toast_timeout: cfg.toast_timeout,
            };
            engine.evaluate_lookup_scoped(request_id, sha256, now_ms())?
        };
        let verdict = eval.verdict;

        // Send Verdict and wait for core-guard ACK before showing blocking Toast UI.
        client.write_frame(verdict, cfg.ipc_timeout_ms)?;
        let verdict_ack = client.read_frame(cfg.ipc_timeout_ms)?;
        let accepted = matches!(
            verdict_ack,
            Message::ActionAck {
                request_id: ack_rid,
                sha256: ack_sha,
                status: AckStatus::AcceptedDryRun,
            } if ack_rid == request_id && ack_sha == sha256
        );
        log(
            "lookup_handled",
            json!({
                "request_id": shared::format_hex_lower(&request_id),
                "sha256": shared::format_hex_lower(&sha256),
                "verdict_ack": accepted,
                "allow_scope": eval.allow_scope.map(|s| match s {
                    store::AllowScope::TrustHash => "trust_hash",
                    store::AllowScope::LanOnly => "lan_only",
                }),
                "vt_egress_mode": if cfg.online { "get_only" } else { "offline_dry_run" },
                "phase3_action": "inert",
            }),
        );

        let is_unknown = matches!(
            verdict,
            Message::Verdict {
                status: VerdictStatus::Unknown,
                ..
            }
        );
        if accepted && is_unknown {
            let is_lan_replay = eval.allow_scope == Some(store::AllowScope::LanOnly);
            let decision = if is_lan_replay {
                let engine = worker::WorkerEngine {
                    store: cfg.store,
                    transport: cfg.transport,
                    toast: cfg.dry_toast,
                    keys: cfg.keys,
                    online: cfg.online,
                    retry_once: cfg.retry_once,
                    toast_enabled: false,
                    toast_timeout: cfg.toast_timeout,
                };
                Some(engine.consume_lan_only_replay(request_id, sha256, now_ms())?)
            } else if cfg.enable_toast {
                let engine = worker::WorkerEngine {
                    store: cfg.store,
                    transport: cfg.transport,
                    toast: cfg.win_toast,
                    keys: cfg.keys,
                    online: cfg.online,
                    retry_once: cfg.retry_once,
                    toast_enabled: true,
                    toast_timeout: cfg.toast_timeout,
                };
                engine.prompt_decision(request_id, sha256, now_ms)?
            } else {
                None
            };
            // Always send an explicit closing decision frame to keep the pipe synchronized.
            let frame = decision.unwrap_or(Message::DecisionDeferred { request_id, sha256 });
            client.write_frame(frame, cfg.ipc_timeout_ms)?;
            let decision_ack = client.read_frame(cfg.ipc_timeout_ms)?;
            let decision_accepted = matches!(
                decision_ack,
                Message::ActionAck {
                    request_id: ack_rid,
                    sha256: ack_sha,
                    status: AckStatus::AcceptedDryRun,
                } if ack_rid == request_id && ack_sha == sha256
            );
            if decision_accepted && !is_lan_replay {
                if matches!(frame, Message::DecisionRequestUpload { .. }) {
                    handle_upload_freeze_reply(client, cfg, request_id, sha256)?;
                } else {
                    let engine = worker::WorkerEngine {
                        store: cfg.store,
                        transport: cfg.transport,
                        toast: cfg.dry_toast,
                        keys: cfg.keys,
                        online: cfg.online,
                        retry_once: cfg.retry_once,
                        toast_enabled: false,
                        toast_timeout: cfg.toast_timeout,
                    };
                    engine.commit_allowlist_decision(frame, now_ms())?;
                }
            }
            log(
                "decision_sent",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "deferred": matches!(frame, Message::DecisionDeferred { .. }),
                    "lan_only_replayed": is_lan_replay,
                    "decision_ack": decision_accepted,
                    "phase3_action": "inert",
                }),
            );
        }

        if cfg.once {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_secret_cli_flags() {
        for flag in [
            "--key",
            "--api-key",
            "--vt-key",
            "--token",
            "--secret",
            "--password",
            "--api-key=secret",
            "--password=value",
        ] {
            assert!(reject_secret_flag(flag));
        }
        assert!(!reject_secret_flag("--key-file"));
    }

    #[test]
    fn upload_followup_classifier_rejects_mismatched_or_unexpected_frames() -> Result<()> {
        let rid = [0x11u8; 16];
        let sha = [0x22u8; 32];
        assert_eq!(
            classify_upload_followup(
                Message::FreezeConfirmed {
                    request_id: rid,
                    sha256: sha,
                    pid: 5_000,
                    creation_time: 90_000,
                },
                rid,
                sha,
            )?,
            UploadFollowup::Confirmed {
                pid: 5_000,
                creation_time: 90_000,
            }
        );
        assert_eq!(
            classify_upload_followup(
                Message::ActionAck {
                    request_id: rid,
                    sha256: sha,
                    status: AckStatus::RejectedState,
                },
                rid,
                sha,
            )?,
            UploadFollowup::Rejected
        );
        assert!(
            classify_upload_followup(
                Message::FreezeConfirmed {
                    request_id: [0x99u8; 16],
                    sha256: sha,
                    pid: 5_000,
                    creation_time: 90_000,
                },
                rid,
                sha,
            )
            .is_err()
        );
        assert!(
            classify_upload_followup(
                Message::FreezeConfirmed {
                    request_id: rid,
                    sha256: [0x99u8; 32],
                    pid: 5_000,
                    creation_time: 90_000,
                },
                rid,
                sha,
            )
            .is_err()
        );
        assert!(
            classify_upload_followup(
                Message::ActionAck {
                    request_id: rid,
                    sha256: sha,
                    status: AckStatus::AcceptedDryRun,
                },
                rid,
                sha,
            )
            .is_err()
        );
        assert!(
            classify_upload_followup(
                Message::Lookup {
                    request_id: rid,
                    sha256: sha,
                },
                rid,
                sha,
            )
            .is_err()
        );
        Ok(())
    }
}
