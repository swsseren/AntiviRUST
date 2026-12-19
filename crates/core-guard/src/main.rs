mod containment;
mod events;
mod firewall;
mod hardening;
mod image;
mod indicator;
mod ipc;
mod network;
mod peer_auth;
mod pending;
mod persistence;
mod policy;
mod processes;
mod recovery;

use anyhow::{Context, Result, bail, ensure};
use policy::Config;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_ATTEMPTED_TRACKED: usize = 4_096;
const ACCEPT_POLL_SLICE_MS: u32 = 250;
static DRY_RUN_MODE: AtomicBool = AtomicBool::new(true);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn log(event: &str, data: Value) {
    let time = now_ms();
    let dry_run = DRY_RUN_MODE.load(Ordering::Relaxed);
    let _ = writeln!(
        std::io::stdout().lock(),
        "{}",
        json!({"time_ms":time,"dry_run":dry_run,"event":event,"data":data})
    );
}

fn resolve_execution_gate(
    live_requested: bool,
    privileged_opt_in: bool,
    caller_elevated: bool,
) -> Result<containment::ExecutionGate> {
    if live_requested {
        ensure!(
            privileged_opt_in,
            "--live-actions requires separate --confirm-privileged-containment opt-in"
        );
        ensure!(
            caller_elevated,
            "--live-actions requires an elevated local process token"
        );
        return Ok(containment::ExecutionGate {
            dry_run: false,
            privileged_opt_in: true,
            caller_elevated: true,
        });
    }
    Ok(containment::ExecutionGate::default())
}

fn log_containment_outcome(event: &str, trigger: &str, outcome: &containment::ContainmentOutcome) {
    match outcome {
        containment::ContainmentOutcome::Refused(reason) => log(
            event,
            json!({
                "trigger": trigger,
                "status": "refused",
                "reason": reason.label(),
                "detail": format!("{reason:?}"),
            }),
        ),
        containment::ContainmentOutcome::DryRunPlanned {
            trigger: t,
            identity,
            firewall_rule,
        } => log(
            event,
            json!({
                "trigger": t.label(),
                "status": "dry_run_planned",
                "pid": identity.pid,
                "creation_time": identity.creation_time,
                "path": identity.path,
                "sha256": shared::format_hex_lower(&identity.sha256),
                "firewall_rule": firewall_rule,
            }),
        ),
        containment::ContainmentOutcome::Contained {
            record,
            freeze_proof,
        } => log(
            event,
            json!({
                "trigger": record.trigger.label(),
                "status": "contained",
                "pid": record.pid,
                "creation_time": record.creation_time,
                "path": record.path,
                "sha256": shared::format_hex_lower(&record.sha256),
                "firewall_rule": record.firewall_rule,
                "request_id": record.request_id.map(|r| shared::format_hex_lower(&r)),
                "suspended_at_ms": record.suspended_at_ms,
                "rollback_pending": record.rollback_pending,
                "freeze_verified": freeze_proof.as_ref().is_some_and(|p| p.suspended_verified),
                "freeze_request_id": freeze_proof.as_ref().map(|p| shared::format_hex_lower(&p.request_id)),
                "freeze_pid": freeze_proof.as_ref().map(|p| p.pid),
                "freeze_creation_time": freeze_proof.as_ref().map(|p| p.creation_time),
                "freeze_path": freeze_proof.as_ref().map(|p| &p.path),
                "freeze_sha256": freeze_proof.as_ref().map(|p| shared::format_hex_lower(&p.sha256)),
                "upload_auto_disabled": true,
            }),
        ),
        containment::ContainmentOutcome::FirewallLanOnlyPlanned {
            identity,
            firewall_rule,
        } => log(
            event,
            json!({
                "trigger": trigger,
                "status": "lan_only_dry_run_planned",
                "pid": identity.pid,
                "creation_time": identity.creation_time,
                "path": identity.path,
                "sha256": shared::format_hex_lower(&identity.sha256),
                "firewall_rule": firewall_rule,
            }),
        ),
        containment::ContainmentOutcome::FirewallLanOnlyApplied {
            identity,
            firewall_rule,
        } => log(
            event,
            json!({
                "trigger": trigger,
                "status": "lan_only_applied",
                "pid": identity.pid,
                "creation_time": identity.creation_time,
                "path": identity.path,
                "sha256": shared::format_hex_lower(&identity.sha256),
                "firewall_rule": firewall_rule,
            }),
        ),
        containment::ContainmentOutcome::RolledBack { reason, resumed } => log(
            event,
            json!({
                "trigger": trigger,
                "status": "rolled_back",
                "reason": reason,
                "resumed": resumed,
            }),
        ),
    }
}

struct EventDispatchCtx<'a> {
    config: &'a Config,
    sys_root: &'a Path,
    gate: containment::ExecutionGate,
    worker_pid: Option<u32>,
    trusted_hashes: &'a mut HashSet<shared::Digest>,
    lan_only_hashes: &'a mut HashSet<shared::Digest>,
}

fn record_lan_only_if_applied(
    outcome: &containment::ContainmentOutcome,
    sha256: shared::Digest,
    lan_only_hashes: &mut HashSet<shared::Digest>,
) -> bool {
    if matches!(
        outcome,
        containment::ContainmentOutcome::FirewallLanOnlyApplied { .. }
    ) {
        lan_only_hashes.insert(sha256);
        return true;
    }
    false
}

fn should_skip_unsigned_network_flow(
    sha256: shared::Digest,
    known_code: bool,
    trusted_hashes: &HashSet<shared::Digest>,
    lan_only_hashes: &HashSet<shared::Digest>,
) -> bool {
    !known_code && (trusted_hashes.contains(&sha256) || lan_only_hashes.contains(&sha256))
}

fn record_ipc_net_deliveries(
    pending_keys: &[(u32, u64, shared::Digest)],
    sent_keys: &mut HashSet<(u32, u64, shared::Digest)>,
    exchange_succeeded: bool,
) {
    if !exchange_succeeded {
        return;
    }
    for &key in pending_keys {
        if sent_keys.len() >= MAX_ATTEMPTED_TRACKED {
            break;
        }
        sent_keys.insert(key);
    }
}

fn handle_upload_freeze_request(
    request_id: shared::RequestId,
    sha256: shared::Digest,
    process: Option<processes::ProcessContext>,
    coordinator: &mut containment::ContainmentCoordinator<
        containment::WinProcessController,
        firewall::WinFirewallBackend,
    >,
    ctx: &EventDispatchCtx<'_>,
) -> Option<containment::FreezeProof> {
    let Some(proc_ctx) = process else {
        log(
            "upload_freeze_outcome",
            json!({
                "status": "refused",
                "reason": "missing_process_context",
                "request_id": shared::format_hex_lower(&request_id),
                "sha256": shared::format_hex_lower(&sha256),
                "upload_auto_disabled": true,
            }),
        );
        return None;
    };
    let req = containment::ContainmentRequest {
        trigger: containment::ThreatTrigger::ExplicitUserUploadFreeze,
        expected_pid: proc_ctx.pid,
        expected_creation_time: proc_ctx.creation_time,
        expected_path: proc_ctx.path,
        expected_sha256: Some(sha256),
        self_pid: std::process::id(),
        worker_pid: ctx.worker_pid,
        has_external_tcp_flow: proc_ctx.has_external_tcp,
        ipc_authenticated: true,
        request_id: Some(request_id),
        request_id_valid: true,
        trusted_hash: ctx.trusted_hashes.contains(&sha256),
        trusted_dev_tool: proc_ctx.trusted_dev_tool,
        vt_malicious: false,
        user_requested_upload: true,
    };
    let outcome =
        coordinator.execute_containment(&req, ctx.config, ctx.sys_root, ctx.gate, now_ms());
    log_containment_outcome(
        "upload_freeze_outcome",
        "explicit_user_upload_freeze",
        &outcome,
    );
    match outcome {
        containment::ContainmentOutcome::Contained {
            freeze_proof: Some(proof),
            ..
        } if proof.suspended_verified
            && proof.request_id == request_id
            && proof.sha256 == sha256 =>
        {
            Some(proof)
        }
        _ => None,
    }
}

fn handle_ipc_event(
    ev: ipc::ReceivedEvent,
    coordinator: &mut containment::ContainmentCoordinator<
        containment::WinProcessController,
        firewall::WinFirewallBackend,
    >,
    ctx: &mut EventDispatchCtx<'_>,
) {
    let self_pid = std::process::id();
    match ev {
        ipc::ReceivedEvent::MaliciousVerdict {
            request_id,
            sha256,
            process,
        } => {
            let Some(proc_ctx) = process else {
                log(
                    "malicious_containment_outcome",
                    json!({
                        "status": "refused",
                        "reason": "missing_process_context",
                        "request_id": shared::format_hex_lower(&request_id),
                        "sha256": shared::format_hex_lower(&sha256),
                    }),
                );
                return;
            };
            let req = containment::ContainmentRequest {
                trigger: containment::ThreatTrigger::VerifiedMaliciousVerdict,
                expected_pid: proc_ctx.pid,
                expected_creation_time: proc_ctx.creation_time,
                expected_path: proc_ctx.path,
                expected_sha256: Some(sha256),
                self_pid,
                worker_pid: ctx.worker_pid,
                has_external_tcp_flow: proc_ctx.has_external_tcp,
                ipc_authenticated: true,
                request_id: Some(request_id),
                request_id_valid: true,
                trusted_hash: ctx.trusted_hashes.contains(&sha256),
                trusted_dev_tool: proc_ctx.trusted_dev_tool,
                vt_malicious: true,
                user_requested_upload: false,
            };
            let outcome =
                coordinator.execute_containment(&req, ctx.config, ctx.sys_root, ctx.gate, now_ms());
            log_containment_outcome(
                "malicious_containment_outcome",
                "verified_malicious_verdict",
                &outcome,
            );
        }
        ipc::ReceivedEvent::UserDecision {
            request_id,
            sha256,
            decision,
            process,
        } => match decision {
            ipc::UserDecisionKind::TrustHash => {
                let was_lan_only = ctx.lan_only_hashes.remove(&sha256);
                ctx.trusted_hashes.insert(sha256);
                log(
                    "user_decision_applied",
                    json!({
                        "decision": "trust_hash",
                        "request_id": shared::format_hex_lower(&request_id),
                        "sha256": shared::format_hex_lower(&sha256),
                        "behavior_alerts_active": true,
                        "previous_lan_only_cleared": was_lan_only,
                    }),
                );
            }
            ipc::UserDecisionKind::LanOnly => {
                let Some(proc_ctx) = process else {
                    log(
                        "firewall_lan_only_outcome",
                        json!({
                            "status": "refused",
                            "reason": "missing_process_context",
                            "request_id": shared::format_hex_lower(&request_id),
                            "sha256": shared::format_hex_lower(&sha256),
                            "trusted_hash": false,
                            "lan_only_recorded": false,
                        }),
                    );
                    return;
                };
                let req = containment::LanOnlyRequest {
                    expected_pid: proc_ctx.pid,
                    expected_creation_time: proc_ctx.creation_time,
                    expected_path: proc_ctx.path,
                    expected_sha256: Some(sha256),
                    self_pid,
                    worker_pid: ctx.worker_pid,
                    ipc_authenticated: true,
                    request_id: Some(request_id),
                    request_id_valid: true,
                };
                let outcome =
                    coordinator.apply_lan_only_choice(&req, ctx.config, ctx.sys_root, ctx.gate);
                // Record LanOnly suppression only after the firewall rule is actually applied.
                let recorded = record_lan_only_if_applied(&outcome, sha256, ctx.lan_only_hashes);
                if recorded {
                    ctx.trusted_hashes.remove(&sha256);
                }
                log_containment_outcome("firewall_lan_only_outcome", "user_lan_only", &outcome);
                if !recorded {
                    log(
                        "lan_only_not_suppressed",
                        json!({
                            "request_id": shared::format_hex_lower(&request_id),
                            "sha256": shared::format_hex_lower(&sha256),
                            "reason": "rule_not_applied_live",
                        }),
                    );
                }
            }
            ipc::UserDecisionKind::RequestUpload => {
                log(
                    "upload_freeze_skipped",
                    json!({
                        "status": "handled_inline",
                        "request_id": shared::format_hex_lower(&request_id),
                        "sha256": shared::format_hex_lower(&sha256),
                        "upload_auto_disabled": true,
                    }),
                );
            }
            ipc::UserDecisionKind::Deferred => {
                log(
                    "decision_deferred",
                    json!({
                        "request_id": shared::format_hex_lower(&request_id),
                        "sha256": shared::format_hex_lower(&sha256),
                    }),
                );
            }
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryMode {
    Plan,
    Quarantine,
    Restore,
    Status,
}

#[derive(Default)]
struct RecoveryCliArgs {
    mode: Option<RecoveryMode>,
    recovery_dir: Option<PathBuf>,
    entry_id: Option<recovery::EntryId>,
    dest: Option<PathBuf>,
    trusted_sha256: Option<shared::Digest>,
    expected_signer: Option<shared::Digest>,
    reconcile_interrupted: bool,
    confirm_offline_recovery: bool,
}

impl RecoveryCliArgs {
    fn has_any_recovery_flag(&self) -> bool {
        self.mode.is_some()
            || self.recovery_dir.is_some()
            || self.entry_id.is_some()
            || self.dest.is_some()
            || self.trusted_sha256.is_some()
            || self.expected_signer.is_some()
            || self.reconcile_interrupted
            || self.confirm_offline_recovery
    }

    fn set_mode(&mut self, mode: RecoveryMode) -> Result<()> {
        ensure!(
            self.mode.is_none(),
            "at most one recovery mode flag may be specified"
        );
        self.mode = Some(mode);
        Ok(())
    }
}

fn validate_recovery_flags(
    rec: &RecoveryCliArgs,
    roots: &[PathBuf],
    non_recovery_active: bool,
) -> Result<()> {
    let Some(mode) = rec.mode else {
        ensure!(
            !rec.has_any_recovery_flag(),
            "recovery options require a recovery mode flag"
        );
        return Ok(());
    };
    ensure!(
        !non_recovery_active,
        "recovery modes cannot be combined with live, IPC, inspect, cleanup, or once flags"
    );
    match mode {
        RecoveryMode::Plan => {
            ensure!(
                !roots.is_empty(),
                "--recovery-plan requires at least one --watch directory"
            );
            ensure!(
                rec.recovery_dir.is_none()
                    && rec.entry_id.is_none()
                    && rec.dest.is_none()
                    && rec.trusted_sha256.is_none()
                    && rec.expected_signer.is_none()
                    && !rec.reconcile_interrupted
                    && !rec.confirm_offline_recovery,
                "--recovery-plan accepts only --watch directories"
            );
        }
        RecoveryMode::Quarantine => {
            ensure!(
                rec.recovery_dir.is_some() && !roots.is_empty(),
                "--quarantine-isolated requires --recovery-dir and at least one --watch directory"
            );
            ensure!(
                rec.confirm_offline_recovery,
                "--quarantine-isolated requires separate --confirm-offline-recovery"
            );
            ensure!(
                rec.entry_id.is_none()
                    && rec.dest.is_none()
                    && rec.trusted_sha256.is_none()
                    && rec.expected_signer.is_none()
                    && !rec.reconcile_interrupted,
                "unsupported flag combined with --quarantine-isolated"
            );
        }
        RecoveryMode::Restore => {
            ensure!(
                rec.recovery_dir.is_some() && rec.entry_id.is_some() && rec.dest.is_some(),
                "--restore-isolated requires --recovery-dir, --entry-id, and --dest"
            );
            ensure!(
                rec.trusted_sha256.is_some() || rec.expected_signer.is_some(),
                "--restore-isolated requires --trusted-sha256 or --expected-signer"
            );
            ensure!(
                rec.confirm_offline_recovery,
                "--restore-isolated requires separate --confirm-offline-recovery"
            );
            ensure!(
                roots.is_empty() && !rec.reconcile_interrupted,
                "unsupported flag combined with --restore-isolated"
            );
        }
        RecoveryMode::Status => {
            ensure!(
                rec.recovery_dir.is_some(),
                "--recovery-status requires --recovery-dir"
            );
            ensure!(
                roots.is_empty()
                    && rec.entry_id.is_none()
                    && rec.dest.is_none()
                    && rec.trusted_sha256.is_none()
                    && rec.expected_signer.is_none(),
                "unsupported flag combined with --recovery-status"
            );
            if rec.reconcile_interrupted {
                ensure!(
                    rec.confirm_offline_recovery,
                    "--reconcile-interrupted requires separate --confirm-offline-recovery"
                );
            } else {
                ensure!(
                    !rec.confirm_offline_recovery,
                    "--confirm-offline-recovery is only used with --reconcile-interrupted"
                );
            }
        }
    }
    Ok(())
}

fn run_recovery_command(rec: &RecoveryCliArgs, roots: &[PathBuf]) -> Result<()> {
    let Some(mode) = rec.mode else {
        return Ok(());
    };
    let mut backend = recovery::WinRecoveryBackend;
    match mode {
        RecoveryMode::Plan => {
            let report = recovery::build_recovery_plan(&backend, roots);
            log("recovery_plan", report.to_json());
        }
        RecoveryMode::Quarantine => {
            let recovery_dir = rec
                .recovery_dir
                .clone()
                .context("--recovery-dir required")?;
            let report = recovery::quarantine_isolated(
                &mut backend,
                &recovery::QuarantineOptions {
                    recovery_dir,
                    watch_dirs: roots.to_vec(),
                    confirm_offline_recovery: rec.confirm_offline_recovery,
                },
            )?;
            log("recovery_quarantine_report", report.to_json());
        }
        RecoveryMode::Restore => {
            let recovery_dir = rec
                .recovery_dir
                .clone()
                .context("--recovery-dir required")?;
            let entry_id = rec.entry_id.context("--entry-id required")?;
            let destination = rec.dest.clone().context("--dest required")?;
            let report = recovery::restore_isolated(
                &mut backend,
                &recovery::RestoreOptions {
                    recovery_dir,
                    entry_id,
                    destination,
                    trusted_sha256: rec.trusted_sha256,
                    expected_signer: rec.expected_signer,
                    confirm_offline_recovery: rec.confirm_offline_recovery,
                },
            )?;
            log("recovery_restore_report", report.to_json());
        }
        RecoveryMode::Status => {
            let recovery_dir = rec
                .recovery_dir
                .as_deref()
                .context("--recovery-dir required")?;
            let report = recovery::recovery_status(
                &mut backend,
                recovery_dir,
                rec.reconcile_interrupted,
                rec.confirm_offline_recovery,
            )?;
            log("recovery_status_report", report.to_json());
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    hardening::lock()?;
    let mut config = Config::default();
    let mut once = false;
    let mut roots = Vec::new();
    let mut inspect = None;
    let mut ipc_server = false;
    let mut cleanup = false;
    let mut live_requested = false;
    let mut privileged_opt_in = false;
    let mut worker_signers: HashSet<shared::Digest> = HashSet::new();
    let mut peer_sid: Option<String> = None;
    let mut ipc_timeout_ms: u32 = 15_000;
    let mut ipc_timeout_set = false;
    let mut rec = RecoveryCliArgs::default();
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().context("missing option value");
        match arg.to_str() {
            Some("--once") => once = true,
            Some("--watch") => roots.push(PathBuf::from(value()?)),
            Some("--inspect") => inspect = Some(PathBuf::from(value()?)),
            Some("--ipc-server") => ipc_server = true,
            Some("--cleanup") => cleanup = true,
            Some("--live-actions") => live_requested = true,
            Some("--confirm-privileged-containment") => privileged_opt_in = true,
            Some("--recovery-plan") => rec.set_mode(RecoveryMode::Plan)?,
            Some("--quarantine-isolated") => rec.set_mode(RecoveryMode::Quarantine)?,
            Some("--restore-isolated") => rec.set_mode(RecoveryMode::Restore)?,
            Some("--recovery-status") => rec.set_mode(RecoveryMode::Status)?,
            Some("--reconcile-interrupted") => rec.reconcile_interrupted = true,
            Some("--confirm-offline-recovery") => rec.confirm_offline_recovery = true,
            Some("--recovery-dir") => rec.recovery_dir = Some(PathBuf::from(value()?)),
            Some("--entry-id") => {
                let raw = value()?;
                let s = raw.to_str().context("invalid entry id encoding")?;
                rec.entry_id = Some(recovery::parse_nonzero_entry_id(s)?);
            }
            Some("--dest") => rec.dest = Some(PathBuf::from(value()?)),
            Some("--trusted-sha256") => {
                let raw = value()?;
                let s = raw.to_str().context("invalid trusted SHA-256 encoding")?;
                rec.trusted_sha256 = Some(shared::parse_sha256_hex(s)?);
            }
            Some("--expected-signer") => {
                let raw = value()?;
                let s = raw.to_str().context("invalid expected signer encoding")?;
                rec.expected_signer = Some(shared::parse_sha256_hex(s)?);
            }
            Some("--peer-sid") => {
                let s = value()?
                    .to_str()
                    .context("invalid peer SID encoding")?
                    .to_string();
                ensure!(
                    shared::is_restricted_allowed_sid(&s),
                    "peer SID rejected by restrictive ACL policy"
                );
                peer_sid = Some(s);
            }
            Some("--ipc-timeout-ms") => {
                let parsed: u32 = value()?
                    .to_str()
                    .context("invalid timeout")?
                    .parse()
                    .context("invalid timeout integer")?;
                ipc_timeout_ms = parsed.clamp(1_000, 120_000);
                ipc_timeout_set = true;
            }
            Some("--signer" | "--tool" | "--worker-signer") => {
                let mut pin = [0; 32];
                hex::decode_to_slice(value()?.to_str().context("invalid hex")?, &mut pin)?;
                if arg == "--signer" {
                    config.signers.insert(pin);
                } else if arg == "--tool" {
                    config.tools.insert(pin);
                } else {
                    worker_signers.insert(pin);
                }
            }
            _ => bail!(
                "usage: core-guard [--once] [--watch DIR] [--inspect FILE] [--signer CERT_SHA256] [--tool EXE_SHA256] [--ipc-server --worker-signer CERT_SHA256 [--peer-sid SID] [--ipc-timeout-ms MS]] [--cleanup] [--live-actions --confirm-privileged-containment] | [--recovery-plan --watch DIR] | [--quarantine-isolated --recovery-dir DIR --watch DIR --confirm-offline-recovery] | [--restore-isolated --recovery-dir DIR --entry-id HEX32 --dest FILE (--trusted-sha256 HEX64 | --expected-signer HEX64) --confirm-offline-recovery] | [--recovery-status --recovery-dir DIR [--reconcile-interrupted --confirm-offline-recovery]]"
            ),
        }
    }

    let non_recovery_active = once
        || inspect.is_some()
        || ipc_server
        || cleanup
        || live_requested
        || privileged_opt_in
        || !config.signers.is_empty()
        || !config.tools.is_empty()
        || !worker_signers.is_empty()
        || peer_sid.is_some()
        || ipc_timeout_set;
    validate_recovery_flags(&rec, &roots, non_recovery_active)?;

    let caller_elevated = peer_auth::is_current_process_elevated().unwrap_or(false);
    let gate = resolve_execution_gate(live_requested, privileged_opt_in, caller_elevated)?;
    DRY_RUN_MODE.store(gate.dry_run, Ordering::Relaxed);
    if privileged_opt_in && !live_requested {
        log(
            "live_actions_inactive",
            json!({"reason": "--live-actions not supplied; staying in dry_run=true"}),
        );
    }

    if cleanup {
        let mut fw = firewall::WinFirewallBackend;
        let report = firewall::cleanup_owned_rules(&mut fw, gate)?;
        log(
            "firewall_cleanup_report",
            json!({
                "prefix": shared::FIREWALL_PREFIX,
                "inspected_candidates": report.inspected_candidates,
                "planned_removals": report.planned_removals,
                "removed_rules": report.removed_rules,
                "skipped_unowned": report.skipped_unowned,
                "errors": report.errors,
            }),
        );
        return Ok(());
    }

    let exe = std::env::current_exe()?;
    for path in [exe.clone(), exe.with_file_name("vt-worker.exe")] {
        match image::inspect(&path) {
            Ok(info) => log(
                "binary_check",
                json!({"path":path,"signature":info.signature.label(),"sha256":hex::encode(info.hash),"pinned":!info.known_code && config.pinned(&info.signature),"known_code":info.known_code}),
            ),
            Err(e) => log(
                "binary_unverified",
                json!({"path":path,"error":e.to_string()}),
            ),
        }
    }
    if rec.mode.is_some() {
        return run_recovery_command(&rec, &roots);
    }
    if let Some(path) = inspect {
        let info = image::inspect(&path)?;
        log(
            "inspect",
            json!({"path":path,"sha256":hex::encode(info.hash),"signature":info.signature.label(),"decision":if info.known_code {"grenam_code_match"} else {config.decide(&path,&info.signature,false)}}),
        );
        return Ok(());
    }
    for root in &roots {
        image::local(root)?;
        ensure!(root.is_dir(), "invalid watch directory");
    }

    let mut ipc_server_state = if ipc_server {
        ensure!(
            !worker_signers.is_empty(),
            "--ipc-server requires at least one --worker-signer pin"
        );
        let allowed_sid = match peer_sid {
            Some(s) => s,
            None => peer_auth::current_user_sid()?,
        };
        let server = ipc::PipeServer::create_restricted(&allowed_sid, ipc_timeout_ms)?;
        log(
            "ipc_server_listening",
            json!({"pipe":shared::PIPE_NAME,"allowed_sid":allowed_sid}),
        );
        Some((server, allowed_sid))
    } else {
        None
    };
    let mut active_peer: Option<peer_auth::AuthenticatedPeer> = None;
    let mut pending_table = pending::PendingTable::default();
    let mut trusted_hashes: HashSet<shared::Digest> = HashSet::new();
    let mut lan_only_hashes: HashSet<shared::Digest> = HashSet::new();
    let mut attempted_net_containment: HashSet<(u32, u64)> = HashSet::new();
    let mut ipc_sent_net_reviews: HashSet<(u32, u64, shared::Digest)> = HashSet::new();
    let mut attempted_tamper_containment: HashSet<(u32, u64)> = HashSet::new();
    let mut coordinator = containment::ContainmentCoordinator::new(
        containment::WinProcessController::new(),
        firewall::WinFirewallBackend,
    );
    let sys_root = policy::system_root();
    let self_pid = std::process::id();

    let mut monitor = persistence::Monitor::new(roots);
    let mut processes = processes::Tracker::default();
    let mut net_tracker = network::NetworkTracker::default();
    let net_provider = network::WinNetworkProvider;
    let mut feed = events::Feed::open()
        .map_err(|e| log("sysmon_unavailable", json!({"error":e.to_string()})))
        .ok();
    loop {
        monitor.poll();
        let (dirs, mut reviews) = processes.poll_with_reviews(&config)?;
        monitor.ground(dirs);
        if let Some(source) = &feed {
            match source.poll_with_reviews(&monitor) {
                Ok(mut ev_reviews) => reviews.append(&mut ev_reviews),
                Err(e) => {
                    log("sysmon_error", json!({"error":e.to_string()}));
                    feed = None;
                }
            }
        }

        if gate.allows_live_action() {
            for res in coordinator.retry_pending_rule_removals() {
                match res {
                    Ok(rule) => log("containment_rule_cleanup_retried", json!({"rule": rule})),
                    Err(e) => log(
                        "containment_rule_cleanup_retry_failed",
                        json!({"error": e.to_string()}),
                    ),
                }
            }
            for res in coordinator.retry_pending_rollbacks() {
                match res {
                    Ok((pid, creation_time)) => log(
                        "containment_rollback_retried",
                        json!({"pid": pid, "creation_time": creation_time, "resumed": true}),
                    ),
                    Err(e) => log(
                        "containment_rollback_retry_failed",
                        json!({"error": e.to_string()}),
                    ),
                }
            }
        }

        let active_map = processes.active_snapshot();
        let pid_starts = processes.pid_start_times();
        attempted_net_containment.retain(|(pid, start)| {
            active_map
                .get(pid)
                .is_some_and(|p| p.creation_time == *start)
        });
        ipc_sent_net_reviews.retain(|(pid, start, _)| {
            active_map
                .get(pid)
                .is_some_and(|p| p.creation_time == *start)
        });
        attempted_tamper_containment.retain(|(pid, start)| {
            active_map
                .get(pid)
                .is_some_and(|p| p.creation_time == *start)
        });

        let net_delta = net_tracker.observe(&net_provider, &pid_starts);
        for err in net_delta.errors {
            log("network_table_error", json!({"error": err}));
        }
        for bind in net_delta.new_udp_binds {
            let proc_info = active_map.get(&bind.pid);
            log(
                "network_udp_bind",
                json!({
                    "pid": bind.pid,
                    "creation_time": proc_info.map(|p| p.creation_time),
                    "path": proc_info.map(|p| &p.path),
                    "local_addr": bind.local_addr.to_string(),
                    "local_port": bind.local_port,
                    "remote_peer": "not_inferred_from_local_bind",
                }),
            );
        }
        for conn in net_delta.new_external_tcp {
            let proc_info = active_map.get(&conn.pid);
            log(
                "network_external_tcp",
                json!({
                    "pid": conn.pid,
                    "creation_time": proc_info.map(|p| p.creation_time),
                    "path": proc_info.map(|p| &p.path),
                    "signature_status": proc_info.map(|p| p.signature_status),
                    "local_addr": conn.local_addr.to_string(),
                    "local_port": conn.local_port,
                    "remote_addr": conn.remote_addr.to_string(),
                    "remote_port": conn.remote_port,
                    "state": conn.state().label(),
                }),
            );
        }

        let worker_pid = active_peer.as_ref().map(|p| p.pid);
        for candidate in &mut reviews {
            if let Some(ref mut proc_ctx) = candidate.process
                && net_delta.external_tcp_pids.contains(&proc_ctx.pid)
            {
                proc_ctx.has_external_tcp = true;
            }
        }

        // Check newly observed confirmed signed-app digest tampering immediately.
        for (&pid, proc_snap) in &active_map {
            if proc_snap.signature_status != "bad_digest" {
                continue;
            }
            let key = (pid, proc_snap.creation_time);
            if attempted_tamper_containment.contains(&key)
                || attempted_tamper_containment.len() >= MAX_ATTEMPTED_TRACKED
            {
                continue;
            }
            attempted_tamper_containment.insert(key);
            let req = containment::ContainmentRequest {
                trigger: containment::ThreatTrigger::ConfirmedDigestTamper,
                expected_pid: proc_snap.pid,
                expected_creation_time: proc_snap.creation_time,
                expected_path: proc_snap.path.clone(),
                expected_sha256: proc_snap.sha256,
                self_pid,
                worker_pid,
                has_external_tcp_flow: net_delta.external_tcp_pids.contains(&pid),
                ipc_authenticated: false,
                request_id: None,
                request_id_valid: false,
                trusted_hash: proc_snap
                    .sha256
                    .is_some_and(|h| trusted_hashes.contains(&h)),
                trusted_dev_tool: proc_snap.trusted_dev_tool,
                vt_malicious: false,
                user_requested_upload: false,
            };
            let outcome = coordinator.execute_containment(&req, &config, &sys_root, gate, now_ms());
            log_containment_outcome("containment_outcome", "confirmed_digest_tamper", &outcome);
        }

        // Check unsigned risky Temp/AppData/Downloads/Public processes making external TCP flows.
        let mut pending_net_ipc_keys: Vec<(u32, u64, shared::Digest)> = Vec::new();
        for pid in &net_delta.external_tcp_pids {
            let Some(proc_snap) = active_map.get(pid) else {
                continue;
            };
            let Some(sha256) = proc_snap.sha256 else {
                continue;
            };
            let risky = policy::is_risky_network_path(&proc_snap.path);
            if proc_snap.signature_status != "unsigned" || !risky || proc_snap.trusted_signer {
                continue;
            }
            if should_skip_unsigned_network_flow(
                sha256,
                proc_snap.known_code,
                &trusted_hashes,
                &lan_only_hashes,
            ) {
                continue;
            }
            let key = (*pid, proc_snap.creation_time);
            if !attempted_net_containment.contains(&key)
                && attempted_net_containment.len() < MAX_ATTEMPTED_TRACKED
            {
                attempted_net_containment.insert(key);
                let req = containment::ContainmentRequest {
                    trigger: containment::ThreatTrigger::UnsignedRiskyExternalFlow,
                    expected_pid: proc_snap.pid,
                    expected_creation_time: proc_snap.creation_time,
                    expected_path: proc_snap.path.clone(),
                    expected_sha256: Some(sha256),
                    self_pid,
                    worker_pid,
                    has_external_tcp_flow: true,
                    ipc_authenticated: false,
                    request_id: None,
                    request_id_valid: false,
                    trusted_hash: trusted_hashes.contains(&sha256),
                    trusted_dev_tool: proc_snap.trusted_dev_tool,
                    vt_malicious: false,
                    user_requested_upload: false,
                };
                let outcome =
                    coordinator.execute_containment(&req, &config, &sys_root, gate, now_ms());
                log_containment_outcome(
                    "containment_outcome",
                    "unsigned_risky_external_flow",
                    &outcome,
                );
            }
            // Queue for IPC until an authenticated exchange succeeds (survives worker disconnects).
            let ipc_key = (*pid, proc_snap.creation_time, sha256);
            if !ipc_sent_net_reviews.contains(&ipc_key) {
                pending_net_ipc_keys.push(ipc_key);
                reviews.push(processes::ReviewCandidate {
                    sha256,
                    source: "network_external_tcp",
                    process: Some(processes::ProcessContext {
                        pid: proc_snap.pid,
                        creation_time: proc_snap.creation_time,
                        path: proc_snap.path.clone(),
                        trusted_dev_tool: proc_snap.trusted_dev_tool,
                        has_external_tcp: true,
                    }),
                });
            }
        }

        if let Some((server, allowed_sid)) = &mut ipc_server_state {
            if active_peer.is_none() {
                let wait_ms = if once {
                    ipc_timeout_ms
                } else {
                    ACCEPT_POLL_SLICE_MS
                };
                match server.try_accept_and_authenticate(allowed_sid, &worker_signers, wait_ms) {
                    Ok(Some(peer)) => {
                        log(
                            "ipc_peer_authenticated",
                            json!({"pid":peer.pid,"path":peer.canonical_path,"signer_sha256":hex::encode(peer.signer_sha256),"user_sid":peer.user_sid}),
                        );
                        active_peer = Some(peer);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        log("ipc_accept_error", json!({"error": e.to_string()}));
                    }
                }
            }

            let mut disconnect_peer = false;
            if let Some(peer) = active_peer.as_ref() {
                let current_worker_pid = Some(peer.pid);
                let mut seen_keys = HashSet::new();
                reviews.retain(|c| {
                    let proc_key = c.process.as_ref().map(|p| (p.pid, p.creation_time));
                    seen_keys.insert((c.sha256, proc_key))
                });
                if !reviews.is_empty() {
                    let mut dispatch = EventDispatchCtx {
                        config: &config,
                        sys_root: &sys_root,
                        gate,
                        worker_pid: current_worker_pid,
                        trusted_hashes: &mut trusted_hashes,
                        lan_only_hashes: &mut lan_only_hashes,
                    };
                    let exchange_res = server.exchange_reviews(
                        peer,
                        &mut pending_table,
                        &reviews,
                        ipc_timeout_ms,
                        now_ms,
                        |request_id, sha256, proc_ctx| {
                            handle_upload_freeze_request(
                                request_id,
                                sha256,
                                proc_ctx,
                                &mut coordinator,
                                &dispatch,
                            )
                        },
                    );
                    match exchange_res {
                        Ok(events) => {
                            record_ipc_net_deliveries(
                                &pending_net_ipc_keys,
                                &mut ipc_sent_net_reviews,
                                true,
                            );
                            for ev in events {
                                handle_ipc_event(ev, &mut coordinator, &mut dispatch);
                            }
                        }
                        Err(e) => {
                            record_ipc_net_deliveries(
                                &pending_net_ipc_keys,
                                &mut ipc_sent_net_reviews,
                                false,
                            );
                            log("ipc_exchange_error", json!({"error":e.to_string()}));
                            disconnect_peer = true;
                        }
                    }
                }
            }
            if disconnect_peer {
                server.disconnect();
                active_peer = None;
            }
        }
        if once {
            if coordinator.active_suspensions() > 0 {
                log(
                    "exit_active_suspensions",
                    json!({"count": coordinator.active_suspensions()}),
                );
            }
            if coordinator.pending_rule_removals() > 0 {
                log(
                    "exit_pending_rule_removals",
                    json!({"count": coordinator.pending_rule_removals()}),
                );
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_gate_requires_all_explicit_privileged_controls() {
        let default_gate = resolve_execution_gate(false, false, false);
        assert!(default_gate.is_ok_and(|g| !g.allows_live_action() && g.dry_run));

        let opt_in_only = resolve_execution_gate(false, true, true);
        assert!(opt_in_only.is_ok_and(|g| !g.allows_live_action() && g.dry_run));

        assert!(resolve_execution_gate(true, false, true).is_err());
        assert!(resolve_execution_gate(true, true, false).is_err());
        let allowed = resolve_execution_gate(true, true, true);
        assert!(allowed.is_ok_and(|g| g.allows_live_action() && !g.dry_run));
    }

    #[test]
    fn lan_only_suppression_requires_live_apply_and_known_code_is_never_skipped() {
        let sha = [0x55; 32];
        let mut lan_only = HashSet::new();
        let mut trusted = HashSet::new();
        let id = containment::TargetIdentity {
            pid: 3333,
            creation_time: 10,
            path: PathBuf::from(r"C:\Users\dev\Downloads\app.exe"),
            sha256: sha,
        };

        // Dry-run planned, refusal, and rollback must NOT suppress subsequent checks.
        assert!(!record_lan_only_if_applied(
            &containment::ContainmentOutcome::FirewallLanOnlyPlanned {
                identity: id.clone(),
                firewall_rule: "AntiviRUST_Block_app.exe_00000000".into(),
            },
            sha,
            &mut lan_only
        ));
        assert!(!record_lan_only_if_applied(
            &containment::ContainmentOutcome::Refused(containment::RefusalReason::MissingEvidence),
            sha,
            &mut lan_only
        ));
        assert!(!record_lan_only_if_applied(
            &containment::ContainmentOutcome::RolledBack {
                reason: "fw err".into(),
                resumed: false,
            },
            sha,
            &mut lan_only
        ));
        assert!(lan_only.is_empty());

        // Only FirewallLanOnlyApplied records suppression, and known_code still bypasses it.
        assert!(record_lan_only_if_applied(
            &containment::ContainmentOutcome::FirewallLanOnlyApplied {
                identity: id,
                firewall_rule: "AntiviRUST_Block_app.exe_00000000".into(),
            },
            sha,
            &mut lan_only
        ));
        assert!(should_skip_unsigned_network_flow(
            sha, false, &trusted, &lan_only
        ));
        assert!(!should_skip_unsigned_network_flow(
            sha, true, &trusted, &lan_only
        ));

        trusted.insert(sha);
        assert!(should_skip_unsigned_network_flow(
            sha, false, &trusted, &lan_only
        ));
        assert!(!should_skip_unsigned_network_flow(
            sha, true, &trusted, &lan_only
        ));
    }

    #[test]
    fn failed_ipc_exchange_keeps_network_review_eligible_for_requeue() {
        let key = (4444u32, 999u64, [0x77; 32]);
        let mut sent = HashSet::new();
        record_ipc_net_deliveries(&[key], &mut sent, false);
        assert!(sent.is_empty());
        record_ipc_net_deliveries(&[key], &mut sent, true);
        assert!(sent.contains(&key));
    }

    #[test]
    fn recovery_cli_flags_fail_closed_on_missing_or_conflicting_options() {
        let watch = vec![PathBuf::from(r"D:\lab\watch")];
        let rec_dir = Some(PathBuf::from(r"D:\lab\recovery"));

        let orphan = RecoveryCliArgs {
            confirm_offline_recovery: true,
            ..Default::default()
        };
        assert!(validate_recovery_flags(&orphan, &[], false).is_err());

        let plan_ok = RecoveryCliArgs {
            mode: Some(RecoveryMode::Plan),
            ..Default::default()
        };
        assert!(validate_recovery_flags(&plan_ok, &watch, false).is_ok());
        assert!(validate_recovery_flags(&plan_ok, &watch, true).is_err());
        assert!(validate_recovery_flags(&plan_ok, &[], false).is_err());

        let q_no_confirm = RecoveryCliArgs {
            mode: Some(RecoveryMode::Quarantine),
            recovery_dir: rec_dir.clone(),
            ..Default::default()
        };
        assert!(validate_recovery_flags(&q_no_confirm, &watch, false).is_err());
        let q_ok = RecoveryCliArgs {
            confirm_offline_recovery: true,
            ..q_no_confirm
        };
        assert!(validate_recovery_flags(&q_ok, &watch, false).is_ok());
        assert!(validate_recovery_flags(&q_ok, &watch, true).is_err());

        let r_no_anchor = RecoveryCliArgs {
            mode: Some(RecoveryMode::Restore),
            recovery_dir: rec_dir.clone(),
            entry_id: Some([1u8; 16]),
            dest: Some(PathBuf::from(r"D:\lab\clean\a.exe")),
            confirm_offline_recovery: true,
            ..Default::default()
        };
        assert!(validate_recovery_flags(&r_no_anchor, &[], false).is_err());
        let r_ok = RecoveryCliArgs {
            trusted_sha256: Some([2u8; 32]),
            ..r_no_anchor
        };
        assert!(validate_recovery_flags(&r_ok, &[], false).is_ok());

        let status_bad = RecoveryCliArgs {
            mode: Some(RecoveryMode::Status),
            recovery_dir: rec_dir.clone(),
            confirm_offline_recovery: true,
            ..Default::default()
        };
        assert!(validate_recovery_flags(&status_bad, &[], false).is_err());
        let reconcile_ok = RecoveryCliArgs {
            reconcile_interrupted: true,
            ..status_bad
        };
        assert!(validate_recovery_flags(&reconcile_ok, &[], false).is_ok());
        let status_ok = RecoveryCliArgs {
            mode: Some(RecoveryMode::Status),
            recovery_dir: rec_dir,
            ..Default::default()
        };
        assert!(validate_recovery_flags(&status_ok, &[], false).is_ok());
    }
}
