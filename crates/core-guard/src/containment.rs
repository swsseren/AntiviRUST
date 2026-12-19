use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use anyhow::{Context, Result, bail, ensure};
use shared::{Digest, RequestId};
use windows::{
    Win32::{
        Foundation::{HANDLE, NTSTATUS},
        System::{
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME},
        },
    },
    core::{HSTRING, PCSTR},
};

use crate::{
    firewall::{self, FirewallBackend},
    image::{self, Signature},
    policy::{self, Config},
    processes::{self, OwnedHandle},
};

const MAX_SUSPENDED_RECORDS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionGate {
    pub dry_run: bool,
    pub privileged_opt_in: bool,
    pub caller_elevated: bool,
}

impl Default for ExecutionGate {
    fn default() -> Self {
        Self {
            dry_run: true,
            privileged_opt_in: false,
            caller_elevated: false,
        }
    }
}

impl ExecutionGate {
    pub fn allows_live_action(self) -> bool {
        !self.dry_run && self.privileged_opt_in && self.caller_elevated
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatTrigger {
    UnsignedRiskyExternalFlow,
    VerifiedMaliciousVerdict,
    ConfirmedDigestTamper,
    ExplicitUserUploadFreeze,
}

impl ThreatTrigger {
    pub fn label(self) -> &'static str {
        match self {
            Self::UnsignedRiskyExternalFlow => "unsigned_risky_external_flow",
            Self::VerifiedMaliciousVerdict => "verified_malicious_verdict",
            Self::ConfirmedDigestTamper => "confirmed_digest_tamper",
            Self::ExplicitUserUploadFreeze => "explicit_user_upload_freeze",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetIdentity {
    pub pid: u32,
    pub creation_time: u64,
    pub path: PathBuf,
    pub sha256: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProcessIdentity {
    pub pid: u32,
    pub creation_time: u64,
    pub path: PathBuf,
    pub alive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedSignature {
    Valid { pinned: bool },
    BadDigest,
    Unsigned,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageEvidence {
    pub sha256: Digest,
    pub signature: VerifiedSignature,
    pub known_code: bool,
}

#[derive(Debug, Clone)]
pub struct ContainmentRequest {
    pub trigger: ThreatTrigger,
    pub expected_pid: u32,
    pub expected_creation_time: u64,
    pub expected_path: PathBuf,
    pub expected_sha256: Option<Digest>,
    pub self_pid: u32,
    pub worker_pid: Option<u32>,
    pub has_external_tcp_flow: bool,
    pub ipc_authenticated: bool,
    pub request_id: Option<RequestId>,
    pub request_id_valid: bool,
    pub trusted_hash: bool,
    pub trusted_dev_tool: bool,
    pub vt_malicious: bool,
    pub user_requested_upload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalReason {
    InvalidOrSelfPid,
    MissingEvidence,
    AmbiguousPath,
    ProtectedTarget(&'static str),
    TrustedTarget,
    UnauthenticatedEvidence,
    TriggerRequirementsNotMet,
    IdentityMismatch,
    HashMismatch,
    CapacityReached,
}

impl RefusalReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::InvalidOrSelfPid => "invalid_or_self_pid",
            Self::MissingEvidence => "missing_evidence",
            Self::AmbiguousPath => "ambiguous_path",
            Self::ProtectedTarget(_) => "protected_target",
            Self::TrustedTarget => "trusted_target",
            Self::UnauthenticatedEvidence => "unauthenticated_evidence",
            Self::TriggerRequirementsNotMet => "trigger_requirements_not_met",
            Self::IdentityMismatch => "identity_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::CapacityReached => "capacity_reached",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendedRecord {
    pub pid: u32,
    pub creation_time: u64,
    pub path: PathBuf,
    pub sha256: Digest,
    pub trigger: ThreatTrigger,
    pub firewall_rule: Option<String>,
    pub request_id: Option<RequestId>,
    pub suspended_at_ms: u64,
    pub rollback_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreezeProof {
    pub request_id: RequestId,
    pub pid: u32,
    pub creation_time: u64,
    pub path: PathBuf,
    pub sha256: Digest,
    pub suspended_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainmentOutcome {
    Refused(RefusalReason),
    DryRunPlanned {
        trigger: ThreatTrigger,
        identity: TargetIdentity,
        firewall_rule: String,
    },
    Contained {
        record: SuspendedRecord,
        freeze_proof: Option<FreezeProof>,
    },
    FirewallLanOnlyPlanned {
        identity: TargetIdentity,
        firewall_rule: String,
    },
    FirewallLanOnlyApplied {
        identity: TargetIdentity,
        firewall_rule: String,
    },
    RolledBack {
        reason: String,
        resumed: bool,
    },
}

pub trait ProcessController {
    fn inspect_identity(&self, pid: u32) -> Result<LiveProcessIdentity>;
    fn inspect_image(&self, path: &Path, config: &Config) -> Result<ImageEvidence>;
    fn suspend_verified(&mut self, expected: &TargetIdentity, config: &Config) -> Result<()>;
    fn resume_verified(&mut self, expected: &TargetIdentity) -> Result<()>;
}

type NtProcessFn = unsafe extern "system" fn(HANDLE) -> NTSTATUS;

struct NtProcessApi {
    _module: usize,
    suspend: NtProcessFn,
    resume: NtProcessFn,
}

fn load_nt_proc(
    module: windows::Win32::Foundation::HMODULE,
    name: &'static [u8],
) -> Result<NtProcessFn> {
    // SAFETY: Caller supplies a NUL-terminated static ASCII export name from System32\ntdll.dll.
    let sym = unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) }
        .context("missing ntdll process control export")?;
    ensure!(
        size_of::<NtProcessFn>() == size_of::<usize>(),
        "function pointer size mismatch"
    );
    // SAFETY: GetProcAddress returns a valid extern "system" pointer matching NtSuspendProcess/NtResumeProcess.
    Ok(unsafe { std::mem::transmute_copy::<_, NtProcessFn>(&sym) })
}

fn nt_api() -> Result<&'static NtProcessApi> {
    static API: OnceLock<Result<NtProcessApi, String>> = OnceLock::new();
    let res = API.get_or_init(|| {
        let dll = HSTRING::from("ntdll.dll");
        // SAFETY: Strictly resolves Microsoft system ntdll.dll from System32 only.
        let module = unsafe { LoadLibraryExW(&dll, None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(|e| format!("LoadLibraryExW(ntdll.dll): {e}"))?;
        let init = || -> Result<NtProcessApi> {
            Ok(NtProcessApi {
                _module: module.0 as usize,
                suspend: load_nt_proc(module, b"NtSuspendProcess\0")?,
                resume: load_nt_proc(module, b"NtResumeProcess\0")?,
            })
        };
        init().map_err(|e| e.to_string())
    });
    res.as_ref().map_err(|e| anyhow::anyhow!("{e}"))
}

pub struct WinProcessController {
    held: HashMap<(u32, u64), OwnedHandle>,
}

impl Default for WinProcessController {
    fn default() -> Self {
        Self::new()
    }
}

impl WinProcessController {
    pub fn new() -> Self {
        Self {
            held: HashMap::new(),
        }
    }

    fn verify_handle_matches(handle: HANDLE, expected: &TargetIdentity) -> Result<()> {
        let (created, path, alive) = processes::query_live_identity(handle)?;
        ensure!(alive && created > 0, "target process is no longer alive");
        ensure!(
            created == expected.creation_time
                && policy::paths_equal_normalized(&path, &expected.path),
            "target process identity changed (possible PID reuse)"
        );
        Ok(())
    }
}

impl ProcessController for WinProcessController {
    fn inspect_identity(&self, pid: u32) -> Result<LiveProcessIdentity> {
        let handle = processes::open_limited_process(pid)?;
        let (creation_time, path, alive) = processes::query_live_identity(handle.0)?;
        Ok(LiveProcessIdentity {
            pid,
            creation_time,
            path,
            alive,
        })
    }

    fn inspect_image(&self, path: &Path, config: &Config) -> Result<ImageEvidence> {
        let info = image::inspect(path)?;
        let signature = match &info.signature {
            Signature::Valid(_) => VerifiedSignature::Valid {
                pinned: config.pinned(&info.signature),
            },
            Signature::BadDigest => VerifiedSignature::BadDigest,
            Signature::Unsigned => VerifiedSignature::Unsigned,
            Signature::Unknown(_) => VerifiedSignature::Unknown,
        };
        Ok(ImageEvidence {
            sha256: info.hash,
            signature,
            known_code: info.known_code,
        })
    }

    fn suspend_verified(&mut self, expected: &TargetIdentity, _config: &Config) -> Result<()> {
        ensure!(
            expected.pid != 0 && expected.pid != 4 && expected.pid != std::process::id(),
            "refusing to suspend invalid or self PID"
        );
        ensure!(
            expected.creation_time > 0,
            "refusing to suspend without creation time"
        );
        let api = nt_api()?;
        // Request ONLY suspend/resume + limited query rights; never memory access or debug privilege.
        let rights = PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION;
        // SAFETY: Opens target with least privilege needed for identity check and suspension only.
        let raw_handle = unsafe { OpenProcess(rights, false, expected.pid) }
            .context("OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION)")?;
        let handle = OwnedHandle(raw_handle);

        Self::verify_handle_matches(handle.0, expected)?;
        let recheck = image::inspect(&expected.path)?;
        ensure!(
            recheck.hash == expected.sha256,
            "disk executable hash changed before suspension"
        );
        Self::verify_handle_matches(handle.0, expected)?;

        // SAFETY: `handle.0` was just revalidated against PID/start-time/path/hash immediately before call.
        let status = unsafe { (api.suspend)(handle.0) };
        if !status.is_ok() {
            bail!("NtSuspendProcess failed with NTSTATUS {:#x}", status.0);
        }
        if self.held.len() < MAX_SUSPENDED_RECORDS {
            self.held
                .insert((expected.pid, expected.creation_time), handle);
        }
        Ok(())
    }

    fn resume_verified(&mut self, expected: &TargetIdentity) -> Result<()> {
        let api = nt_api()?;
        let key = (expected.pid, expected.creation_time);
        let fresh_handle = if self.held.contains_key(&key) {
            None
        } else {
            let rights = PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION;
            // SAFETY: Re-opens target solely for identity check and safe targeted resume.
            let raw = unsafe { OpenProcess(rights, false, expected.pid) }
                .context("OpenProcess(resume)")?;
            Some(OwnedHandle(raw))
        };
        let handle = match self.held.get(&key).or(fresh_handle.as_ref()) {
            Some(h) => h,
            None => bail!("no process handle available for resume"),
        };
        // Keep any held handle in `self.held` until both identity verification and resume succeed.
        Self::verify_handle_matches(handle.0, expected)?;
        // SAFETY: `handle.0` matches exact `(pid, creation_time, path)` prior to NtResumeProcess.
        let status = unsafe { (api.resume)(handle.0) };
        if !status.is_ok() {
            bail!("NtResumeProcess failed with NTSTATUS {:#x}", status.0);
        }
        self.held.remove(&key);
        Ok(())
    }
}

pub fn evaluate_and_revalidate(
    req: &ContainmentRequest,
    controller: &impl ProcessController,
    config: &Config,
    sys_root: &Path,
) -> std::result::Result<TargetIdentity, RefusalReason> {
    if req.expected_pid == 0
        || req.expected_pid == 4
        || req.expected_pid == req.self_pid
        || req.worker_pid == Some(req.expected_pid)
    {
        return Err(RefusalReason::InvalidOrSelfPid);
    }
    let Some(expected_sha256) = req.expected_sha256 else {
        return Err(RefusalReason::MissingEvidence);
    };
    if req.expected_creation_time == 0 {
        return Err(RefusalReason::MissingEvidence);
    }
    if !policy::is_strict_local_file_path(&req.expected_path) {
        return Err(RefusalReason::AmbiguousPath);
    }
    if let Some(reason) = policy::is_protected_process_path(&req.expected_path, sys_root) {
        return Err(RefusalReason::ProtectedTarget(reason));
    }

    match req.trigger {
        ThreatTrigger::UnsignedRiskyExternalFlow => {
            if !req.has_external_tcp_flow || !policy::is_risky_network_path(&req.expected_path) {
                return Err(RefusalReason::TriggerRequirementsNotMet);
            }
        }
        ThreatTrigger::VerifiedMaliciousVerdict => {
            if !req.ipc_authenticated || !req.request_id_valid || req.request_id.is_none() {
                return Err(RefusalReason::UnauthenticatedEvidence);
            }
            if !req.vt_malicious {
                return Err(RefusalReason::TriggerRequirementsNotMet);
            }
        }
        ThreatTrigger::ConfirmedDigestTamper => {}
        ThreatTrigger::ExplicitUserUploadFreeze => {
            if !req.ipc_authenticated || !req.request_id_valid || req.request_id.is_none() {
                return Err(RefusalReason::UnauthenticatedEvidence);
            }
            if !req.user_requested_upload {
                return Err(RefusalReason::TriggerRequirementsNotMet);
            }
        }
    }

    let before = controller
        .inspect_identity(req.expected_pid)
        .map_err(|_| RefusalReason::MissingEvidence)?;
    if !before.alive
        || before.pid != req.expected_pid
        || before.creation_time == 0
        || before.creation_time != req.expected_creation_time
        || !policy::paths_equal_normalized(&before.path, &req.expected_path)
    {
        return Err(RefusalReason::IdentityMismatch);
    }
    if !policy::is_strict_local_file_path(&before.path) {
        return Err(RefusalReason::AmbiguousPath);
    }
    if let Some(reason) = policy::is_protected_process_path(&before.path, sys_root) {
        return Err(RefusalReason::ProtectedTarget(reason));
    }

    let img = controller
        .inspect_image(&before.path, config)
        .map_err(|_| RefusalReason::MissingEvidence)?;
    if img.sha256 != expected_sha256 {
        return Err(RefusalReason::HashMismatch);
    }

    match (req.trigger, img.signature) {
        (_, VerifiedSignature::Valid { pinned: true }) => {
            return Err(RefusalReason::TrustedTarget);
        }
        (ThreatTrigger::UnsignedRiskyExternalFlow, VerifiedSignature::Unsigned) => {}
        (ThreatTrigger::UnsignedRiskyExternalFlow, _) => {
            return Err(RefusalReason::TriggerRequirementsNotMet);
        }
        (ThreatTrigger::ConfirmedDigestTamper, VerifiedSignature::BadDigest) => {}
        (ThreatTrigger::ConfirmedDigestTamper, _) => {
            return Err(RefusalReason::TriggerRequirementsNotMet);
        }
        (ThreatTrigger::VerifiedMaliciousVerdict, VerifiedSignature::Unknown)
        | (ThreatTrigger::ExplicitUserUploadFreeze, VerifiedSignature::Unknown) => {
            return Err(RefusalReason::MissingEvidence);
        }
        (ThreatTrigger::VerifiedMaliciousVerdict, _)
        | (ThreatTrigger::ExplicitUserUploadFreeze, _) => {}
    }
    if matches!(
        req.trigger,
        ThreatTrigger::UnsignedRiskyExternalFlow | ThreatTrigger::ExplicitUserUploadFreeze
    ) && !img.known_code
        && (req.trusted_hash || req.trusted_dev_tool)
    {
        return Err(RefusalReason::TrustedTarget);
    }

    let after = controller
        .inspect_identity(req.expected_pid)
        .map_err(|_| RefusalReason::MissingEvidence)?;
    if !after.alive
        || after.pid != req.expected_pid
        || after.creation_time != req.expected_creation_time
        || !policy::paths_equal_normalized(&after.path, &before.path)
    {
        return Err(RefusalReason::IdentityMismatch);
    }

    Ok(TargetIdentity {
        pid: req.expected_pid,
        creation_time: after.creation_time,
        path: after.path,
        sha256: img.sha256,
    })
}

pub struct ContainmentCoordinator<P: ProcessController, F: FirewallBackend> {
    pub controller: P,
    pub firewall: F,
    ledger: HashMap<(u32, u64), SuspendedRecord>,
    pending_rule_removals: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct LanOnlyRequest {
    pub expected_pid: u32,
    pub expected_creation_time: u64,
    pub expected_path: PathBuf,
    pub expected_sha256: Option<Digest>,
    pub self_pid: u32,
    pub worker_pid: Option<u32>,
    pub ipc_authenticated: bool,
    pub request_id: Option<RequestId>,
    pub request_id_valid: bool,
}

impl<P: ProcessController, F: FirewallBackend> ContainmentCoordinator<P, F> {
    pub fn new(controller: P, firewall: F) -> Self {
        Self {
            controller,
            firewall,
            ledger: HashMap::new(),
            pending_rule_removals: BTreeSet::new(),
        }
    }

    pub fn active_suspensions(&self) -> usize {
        self.ledger.len()
    }

    pub fn pending_rule_removals(&self) -> usize {
        self.pending_rule_removals.len()
    }

    fn queue_pending_rule_removal(&mut self, rule_name: String) {
        if self.pending_rule_removals.len() < MAX_SUSPENDED_RECORDS {
            self.pending_rule_removals.insert(rule_name);
        }
    }

    pub fn execute_containment(
        &mut self,
        req: &ContainmentRequest,
        config: &Config,
        sys_root: &Path,
        gate: ExecutionGate,
        now_ms: u64,
    ) -> ContainmentOutcome {
        let identity = match evaluate_and_revalidate(req, &self.controller, config, sys_root) {
            Ok(id) => id,
            Err(reason) => return ContainmentOutcome::Refused(reason),
        };
        let rule_spec = match firewall::build_lan_only_rule(&identity.path, identity.sha256) {
            Ok(spec) => spec,
            Err(_) => return ContainmentOutcome::Refused(RefusalReason::AmbiguousPath),
        };

        if !gate.allows_live_action() {
            return ContainmentOutcome::DryRunPlanned {
                trigger: req.trigger,
                identity,
                firewall_rule: rule_spec.name,
            };
        }
        // Prevent double-suspending an already-tracked target (NtSuspendProcess increments a counter).
        if let Some(existing) = self.ledger.get(&(identity.pid, identity.creation_time)) {
            if existing.sha256 != identity.sha256
                || !policy::paths_equal_normalized(&existing.path, &identity.path)
            {
                return ContainmentOutcome::Refused(RefusalReason::IdentityMismatch);
            }
            if existing.rollback_pending {
                return ContainmentOutcome::RolledBack {
                    reason: "target already suspended in ledger pending rollback".to_string(),
                    resumed: false,
                };
            }
            let rule_verified = existing.firewall_rule.as_deref().is_some_and(|rule_name| {
                rule_name == rule_spec.name
                    && self
                        .firewall
                        .inspect_rule_ownership(rule_name)
                        .is_ok_and(|opt| opt.is_some_and(|m| firewall::is_owned_rule(&m)))
            });
            if !rule_verified {
                return ContainmentOutcome::Refused(RefusalReason::MissingEvidence);
            }
            let live_ok = self
                .controller
                .inspect_identity(identity.pid)
                .is_ok_and(|live| {
                    live.alive
                        && live.pid == identity.pid
                        && live.creation_time == identity.creation_time
                        && policy::paths_equal_normalized(&live.path, &identity.path)
                });
            if !live_ok {
                return ContainmentOutcome::Refused(RefusalReason::IdentityMismatch);
            }
            let freeze_proof = req
                .request_id
                .filter(shared::is_nonzero_request_id)
                .map(|rid| FreezeProof {
                    request_id: rid,
                    pid: identity.pid,
                    creation_time: identity.creation_time,
                    path: identity.path.clone(),
                    sha256: identity.sha256,
                    suspended_verified: true,
                });
            return ContainmentOutcome::Contained {
                record: existing.clone(),
                freeze_proof,
            };
        }
        if self.ledger.len() >= MAX_SUSPENDED_RECORDS {
            return ContainmentOutcome::Refused(RefusalReason::CapacityReached);
        }

        if let Err(err) = self.controller.suspend_verified(&identity, config) {
            return ContainmentOutcome::RolledBack {
                reason: format!("suspend failed: {err}"),
                resumed: false,
            };
        }

        // Apply outbound LAN-only block rule; on failure, roll back suspension safely.
        if let Err(err) = self.firewall.upsert_owned_rule(&rule_spec) {
            let resumed = self.controller.resume_verified(&identity).is_ok();
            if !resumed {
                self.ledger.insert(
                    (identity.pid, identity.creation_time),
                    SuspendedRecord {
                        pid: identity.pid,
                        creation_time: identity.creation_time,
                        path: identity.path.clone(),
                        sha256: identity.sha256,
                        trigger: req.trigger,
                        firewall_rule: None,
                        request_id: req.request_id,
                        suspended_at_ms: now_ms,
                        rollback_pending: true,
                    },
                );
            }
            return ContainmentOutcome::RolledBack {
                reason: format!("firewall apply failed: {err}"),
                resumed,
            };
        }
        self.pending_rule_removals.remove(&rule_spec.name);

        // Final post-action identity verification; roll back both rule and suspension if drifted.
        let post_ok = self
            .controller
            .inspect_identity(identity.pid)
            .is_ok_and(|after| {
                after.alive
                    && after.pid == identity.pid
                    && after.creation_time == identity.creation_time
                    && policy::paths_equal_normalized(&after.path, &identity.path)
            });
        if !post_ok {
            let remove_res = self.firewall.remove_owned_rule(&rule_spec.name);
            let rule_removed = matches!(remove_res, Ok(true));
            let rule_error = remove_res.is_err();
            let resumed = self.controller.resume_verified(&identity).is_ok();
            if !resumed {
                self.ledger.insert(
                    (identity.pid, identity.creation_time),
                    SuspendedRecord {
                        pid: identity.pid,
                        creation_time: identity.creation_time,
                        path: identity.path.clone(),
                        sha256: identity.sha256,
                        trigger: req.trigger,
                        firewall_rule: (!rule_removed).then_some(rule_spec.name),
                        request_id: req.request_id,
                        suspended_at_ms: now_ms,
                        rollback_pending: true,
                    },
                );
            } else if rule_error {
                self.queue_pending_rule_removal(rule_spec.name);
            }
            let reason = if rule_removed {
                "post-containment identity verification failed"
            } else {
                "post-containment identity verification failed (firewall rule cleanup pending)"
            };
            return ContainmentOutcome::RolledBack {
                reason: reason.to_string(),
                resumed,
            };
        }

        let record = SuspendedRecord {
            pid: identity.pid,
            creation_time: identity.creation_time,
            path: identity.path.clone(),
            sha256: identity.sha256,
            trigger: req.trigger,
            firewall_rule: Some(rule_spec.name),
            request_id: req.request_id,
            suspended_at_ms: now_ms,
            rollback_pending: false,
        };
        let freeze_proof = req
            .request_id
            .filter(shared::is_nonzero_request_id)
            .map(|rid| FreezeProof {
                request_id: rid,
                pid: identity.pid,
                creation_time: identity.creation_time,
                path: identity.path.clone(),
                sha256: identity.sha256,
                suspended_verified: true,
            });
        self.ledger
            .insert((identity.pid, identity.creation_time), record.clone());
        ContainmentOutcome::Contained {
            record,
            freeze_proof,
        }
    }

    pub fn apply_lan_only_choice(
        &mut self,
        req: &LanOnlyRequest,
        config: &Config,
        sys_root: &Path,
        gate: ExecutionGate,
    ) -> ContainmentOutcome {
        if !req.ipc_authenticated || !req.request_id_valid || req.request_id.is_none() {
            return ContainmentOutcome::Refused(RefusalReason::UnauthenticatedEvidence);
        }
        if req.expected_pid == 0
            || req.expected_pid == 4
            || req.expected_pid == req.self_pid
            || req.worker_pid == Some(req.expected_pid)
        {
            return ContainmentOutcome::Refused(RefusalReason::InvalidOrSelfPid);
        }
        let Some(expected_sha256) = req.expected_sha256 else {
            return ContainmentOutcome::Refused(RefusalReason::MissingEvidence);
        };
        if req.expected_creation_time == 0 {
            return ContainmentOutcome::Refused(RefusalReason::MissingEvidence);
        }
        if !policy::is_strict_local_file_path(&req.expected_path) {
            return ContainmentOutcome::Refused(RefusalReason::AmbiguousPath);
        }
        if let Some(reason) = policy::is_protected_process_path(&req.expected_path, sys_root) {
            return ContainmentOutcome::Refused(RefusalReason::ProtectedTarget(reason));
        }

        let live = match self.controller.inspect_identity(req.expected_pid) {
            Ok(id) => id,
            Err(_) => return ContainmentOutcome::Refused(RefusalReason::MissingEvidence),
        };
        if !live.alive
            || live.pid != req.expected_pid
            || live.creation_time == 0
            || live.creation_time != req.expected_creation_time
            || !policy::paths_equal_normalized(&live.path, &req.expected_path)
        {
            return ContainmentOutcome::Refused(RefusalReason::IdentityMismatch);
        }
        if !policy::is_strict_local_file_path(&live.path) {
            return ContainmentOutcome::Refused(RefusalReason::AmbiguousPath);
        }
        if let Some(reason) = policy::is_protected_process_path(&live.path, sys_root) {
            return ContainmentOutcome::Refused(RefusalReason::ProtectedTarget(reason));
        }
        let img = match self.controller.inspect_image(&live.path, config) {
            Ok(i) => i,
            Err(_) => return ContainmentOutcome::Refused(RefusalReason::MissingEvidence),
        };
        if img.sha256 != expected_sha256 {
            return ContainmentOutcome::Refused(RefusalReason::HashMismatch);
        }
        match img.signature {
            VerifiedSignature::Valid { pinned: true } => {
                return ContainmentOutcome::Refused(RefusalReason::TrustedTarget);
            }
            VerifiedSignature::BadDigest => {
                return ContainmentOutcome::Refused(RefusalReason::TriggerRequirementsNotMet);
            }
            VerifiedSignature::Unknown => {
                return ContainmentOutcome::Refused(RefusalReason::MissingEvidence);
            }
            VerifiedSignature::Valid { pinned: false } | VerifiedSignature::Unsigned => {}
        }
        // Re-verify process identity after disk hashing to reject PID reuse before rule creation.
        let after = match self.controller.inspect_identity(req.expected_pid) {
            Ok(id) => id,
            Err(_) => return ContainmentOutcome::Refused(RefusalReason::MissingEvidence),
        };
        if !after.alive
            || after.pid != req.expected_pid
            || after.creation_time != req.expected_creation_time
            || !policy::paths_equal_normalized(&after.path, &live.path)
        {
            return ContainmentOutcome::Refused(RefusalReason::IdentityMismatch);
        }
        let identity = TargetIdentity {
            pid: req.expected_pid,
            creation_time: after.creation_time,
            path: after.path,
            sha256: img.sha256,
        };
        let rule_spec = match firewall::build_lan_only_rule(&identity.path, identity.sha256) {
            Ok(spec) => spec,
            Err(_) => return ContainmentOutcome::Refused(RefusalReason::AmbiguousPath),
        };

        if !gate.allows_live_action() {
            return ContainmentOutcome::FirewallLanOnlyPlanned {
                identity,
                firewall_rule: rule_spec.name,
            };
        }
        match self.firewall.upsert_owned_rule(&rule_spec) {
            Ok(()) => {
                self.pending_rule_removals.remove(&rule_spec.name);
                ContainmentOutcome::FirewallLanOnlyApplied {
                    identity,
                    firewall_rule: rule_spec.name,
                }
            }
            Err(err) => ContainmentOutcome::RolledBack {
                reason: format!("lan-only rule failed: {err}"),
                resumed: false,
            },
        }
    }

    pub fn resume_and_rollback(&mut self, pid: u32, creation_time: u64) -> Result<bool> {
        let Some(record) = self.ledger.get(&(pid, creation_time)).cloned() else {
            return Ok(false);
        };
        let target = TargetIdentity {
            pid: record.pid,
            creation_time: record.creation_time,
            path: record.path.clone(),
            sha256: record.sha256,
        };
        self.controller.resume_verified(&target)?;
        // Process is resumed; drop from ledger before rule cleanup so we never double-resume.
        self.ledger.remove(&(pid, creation_time));
        if let Some(rule_name) = record.firewall_rule.as_deref() {
            match self.firewall.remove_owned_rule(rule_name) {
                Ok(_) => {
                    self.pending_rule_removals.remove(rule_name);
                }
                Err(err) => {
                    self.queue_pending_rule_removal(rule_name.to_string());
                    return Err(
                        err.context("process resumed; firewall rule removal queued for retry")
                    );
                }
            }
        }
        Ok(true)
    }

    pub fn retry_pending_rule_removals(&mut self) -> Vec<Result<String>> {
        let names: Vec<String> = self.pending_rule_removals.iter().cloned().collect();
        let mut results = Vec::new();
        for name in names {
            match self.firewall.remove_owned_rule(&name) {
                Ok(_) => {
                    self.pending_rule_removals.remove(&name);
                    results.push(Ok(name));
                }
                Err(err) => results.push(Err(err.context(format!("rule {name}")))),
            }
        }
        results
    }

    pub fn retry_pending_rollbacks(&mut self) -> Vec<Result<(u32, u64)>> {
        let keys: Vec<(u32, u64)> = self
            .ledger
            .iter()
            .filter_map(|(&key, rec)| rec.rollback_pending.then_some(key))
            .collect();
        let mut results = Vec::new();
        for (pid, created) in keys {
            match self.resume_and_rollback(pid, created) {
                Ok(_) => results.push(Ok((pid, created))),
                Err(err) => results.push(Err(err)),
            }
        }
        results
    }

    #[cfg(test)]
    pub fn rollback_all(&mut self) -> Vec<Result<(u32, u64)>> {
        let keys: Vec<(u32, u64)> = self.ledger.keys().copied().collect();
        let mut results = Vec::new();
        for (pid, created) in keys {
            match self.resume_and_rollback(pid, created) {
                Ok(_) => results.push(Ok((pid, created))),
                Err(err) => results.push(Err(err)),
            }
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::RuleOwnershipMeta;
    use std::collections::{BTreeMap, VecDeque};

    struct MockController {
        identities: VecDeque<Result<LiveProcessIdentity>>,
        image: Result<ImageEvidence>,
        suspend_result: Result<()>,
        resume_result: Result<()>,
        suspend_calls: usize,
        resume_calls: usize,
    }

    impl MockController {
        fn ok(id: LiveProcessIdentity, image: ImageEvidence) -> Self {
            let mut ids = VecDeque::new();
            ids.push_back(Ok(id.clone()));
            ids.push_back(Ok(id.clone()));
            ids.push_back(Ok(id));
            Self {
                identities: ids,
                image: Ok(image),
                suspend_result: Ok(()),
                resume_result: Ok(()),
                suspend_calls: 0,
                resume_calls: 0,
            }
        }
    }

    impl ProcessController for MockController {
        fn inspect_identity(&self, pid: u32) -> Result<LiveProcessIdentity> {
            // Tests mutate through a RefCell wrapper below when sequence changes are needed.
            let _ = pid;
            match self.identities.front() {
                Some(Ok(v)) => Ok(v.clone()),
                Some(Err(e)) => bail!("{e}"),
                None => bail!("missing identity"),
            }
        }

        fn inspect_image(&self, _path: &Path, _config: &Config) -> Result<ImageEvidence> {
            match &self.image {
                Ok(v) => Ok(v.clone()),
                Err(e) => bail!("{e}"),
            }
        }

        fn suspend_verified(&mut self, _expected: &TargetIdentity, _config: &Config) -> Result<()> {
            self.suspend_calls += 1;
            match &self.suspend_result {
                Ok(()) => Ok(()),
                Err(e) => bail!("{e}"),
            }
        }

        fn resume_verified(&mut self, _expected: &TargetIdentity) -> Result<()> {
            self.resume_calls += 1;
            match &self.resume_result {
                Ok(()) => Ok(()),
                Err(e) => bail!("{e}"),
            }
        }
    }

    struct MockFirewall {
        fail_upsert: bool,
        rules: BTreeMap<String, RuleOwnershipMeta>,
        upsert_calls: usize,
        remove_calls: usize,
    }

    impl FirewallBackend for MockFirewall {
        fn upsert_owned_rule(&mut self, spec: &firewall::RuleSpec) -> Result<()> {
            self.upsert_calls += 1;
            if self.fail_upsert {
                bail!("simulated firewall failure");
            }
            self.rules.insert(
                spec.name.clone(),
                RuleOwnershipMeta {
                    name: spec.name.clone(),
                    grouping: spec.grouping.clone(),
                    description: spec.description.clone(),
                    direction_outbound: true,
                    action_block: true,
                },
            );
            Ok(())
        }

        fn inspect_rule_ownership(&self, name: &str) -> Result<Option<RuleOwnershipMeta>> {
            Ok(self.rules.get(name).cloned())
        }

        fn remove_owned_rule(&mut self, name: &str) -> Result<bool> {
            self.remove_calls += 1;
            Ok(self.rules.remove(name).is_some())
        }

        fn list_candidate_rule_names(&self) -> Result<Vec<String>> {
            Ok(self.rules.keys().cloned().collect())
        }
    }

    fn base_request() -> ContainmentRequest {
        ContainmentRequest {
            trigger: ThreatTrigger::UnsignedRiskyExternalFlow,
            expected_pid: 2222,
            expected_creation_time: 1000,
            expected_path: PathBuf::from(r"C:\Users\dev\Downloads\dropper.exe"),
            expected_sha256: Some([0xaa; 32]),
            self_pid: 1111,
            worker_pid: Some(1112),
            has_external_tcp_flow: true,
            ipc_authenticated: false,
            request_id: None,
            request_id_valid: false,
            trusted_hash: false,
            trusted_dev_tool: false,
            vt_malicious: false,
            user_requested_upload: false,
        }
    }

    fn live_gate() -> ExecutionGate {
        ExecutionGate {
            dry_run: false,
            privileged_opt_in: true,
            caller_elevated: true,
        }
    }

    #[test]
    fn dry_run_and_missing_opt_in_never_execute_live_actions() {
        let req = base_request();
        let ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        let fw = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(ctrl, fw);
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");

        for gate in [
            ExecutionGate::default(),
            ExecutionGate {
                dry_run: false,
                privileged_opt_in: false,
                caller_elevated: true,
            },
            ExecutionGate {
                dry_run: false,
                privileged_opt_in: true,
                caller_elevated: false,
            },
        ] {
            let outcome = coord.execute_containment(&req, &cfg, sys_root, gate, 5000);
            assert!(matches!(outcome, ContainmentOutcome::DryRunPlanned { .. }));
        }
        assert_eq!(coord.controller.suspend_calls, 0);
        assert_eq!(coord.firewall.upsert_calls, 0);
    }

    #[test]
    fn refuses_protected_targets_self_worker_trusted_missing_and_mismatches() {
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");
        let base = base_request();

        let protected_paths = [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\System32\notepad.exe",
            r"C:\Program Files\AntiviRUST\core-guard.exe",
            r"C:\Program Files\AntiviRUST\vt-worker.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
            r"C:\Program Files (x86)\EasyAntiCheat\EasyAntiCheat.exe",
            r"C:\Program Files\Riot Vanguard\vgc.exe",
            r"C:\Program Files (x86)\Steam\steamapps\common\Game\game.exe",
            r"C:\Users\dev\Downloads\steam.exe",
            r"C:\Users\dev\Downloads\MsMpEng.exe",
        ];
        for p in protected_paths {
            let mut r = base.clone();
            r.expected_path = PathBuf::from(p);
            let ctrl = MockController::ok(
                LiveProcessIdentity {
                    pid: r.expected_pid,
                    creation_time: r.expected_creation_time,
                    path: r.expected_path.clone(),
                    alive: true,
                },
                ImageEvidence {
                    sha256: [0xaa; 32],
                    signature: VerifiedSignature::Unsigned,
                    known_code: false,
                },
            );
            assert!(
                matches!(
                    evaluate_and_revalidate(&r, &ctrl, &cfg, sys_root),
                    Err(RefusalReason::ProtectedTarget(_))
                ),
                "must refuse protected path {p}"
            );
        }

        // Self / worker / system PIDs refused.
        for pid in [0, 4, base.self_pid, 1112] {
            let mut r = base.clone();
            r.expected_pid = pid;
            let ctrl = MockController::ok(
                LiveProcessIdentity {
                    pid,
                    creation_time: 1000,
                    path: base.expected_path.clone(),
                    alive: true,
                },
                ImageEvidence {
                    sha256: [0xaa; 32],
                    signature: VerifiedSignature::Unsigned,
                    known_code: false,
                },
            );
            assert_eq!(
                evaluate_and_revalidate(&r, &ctrl, &cfg, sys_root),
                Err(RefusalReason::InvalidOrSelfPid)
            );
        }

        // Missing hash / start time / PID reuse / hash mismatch / trusted hash refused.
        let mut no_hash = base.clone();
        no_hash.expected_sha256 = None;
        let ok_ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: base.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        assert_eq!(
            evaluate_and_revalidate(&no_hash, &ok_ctrl, &cfg, sys_root),
            Err(RefusalReason::MissingEvidence)
        );

        let reused_ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 2000,
                path: base.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        assert_eq!(
            evaluate_and_revalidate(&base, &reused_ctrl, &cfg, sys_root),
            Err(RefusalReason::IdentityMismatch)
        );

        let tampered_hash_ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: base.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xbb; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        assert_eq!(
            evaluate_and_revalidate(&base, &tampered_hash_ctrl, &cfg, sys_root),
            Err(RefusalReason::HashMismatch)
        );

        let mut trusted = base.clone();
        trusted.trusted_hash = true;
        assert_eq!(
            evaluate_and_revalidate(&trusted, &ok_ctrl, &cfg, sys_root),
            Err(RefusalReason::TrustedTarget)
        );

        // Malicious verdict without authenticated request_id fails closed.
        let mut unauth_mal = base;
        unauth_mal.trigger = ThreatTrigger::VerifiedMaliciousVerdict;
        unauth_mal.vt_malicious = true;
        assert_eq!(
            evaluate_and_revalidate(&unauth_mal, &ok_ctrl, &cfg, sys_root),
            Err(RefusalReason::UnauthenticatedEvidence)
        );
    }

    #[test]
    fn firewall_failure_rolls_back_suspension_and_rollback_all_resumes_safely() -> Result<()> {
        let req = base_request();
        let ctrl_fail = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        let fw_fail = MockFirewall {
            fail_upsert: true,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord_fail = ContainmentCoordinator::new(ctrl_fail, fw_fail);
        let outcome = coord_fail.execute_containment(
            &req,
            &Config::default(),
            Path::new(r"C:\Windows"),
            live_gate(),
            10_000,
        );
        assert!(matches!(
            outcome,
            ContainmentOutcome::RolledBack { resumed: true, .. }
        ));
        assert_eq!(coord_fail.controller.suspend_calls, 1);
        assert_eq!(coord_fail.controller.resume_calls, 1);
        assert_eq!(coord_fail.active_suspensions(), 0);

        // Happy path with verified upload freeze proof and clean rollback.
        let mut upload_req = req;
        upload_req.trigger = ThreatTrigger::ExplicitUserUploadFreeze;
        upload_req.ipc_authenticated = true;
        upload_req.request_id = Some([7u8; 16]);
        upload_req.request_id_valid = true;
        upload_req.user_requested_upload = true;

        let ctrl_ok = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: upload_req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        let fw_ok = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord_ok = ContainmentCoordinator::new(ctrl_ok, fw_ok);
        let contained = coord_ok.execute_containment(
            &upload_req,
            &Config::default(),
            Path::new(r"C:\Windows"),
            live_gate(),
            11_000,
        );
        match contained {
            ContainmentOutcome::Contained { freeze_proof, .. } => {
                assert!(freeze_proof.is_some_and(|p| p.suspended_verified));
            }
            other => bail!("expected Contained outcome, got {other:?}"),
        }
        assert_eq!(coord_ok.active_suspensions(), 1);
        let rb = coord_ok.rollback_all();
        assert_eq!(rb.len(), 1);
        assert!(rb[0].is_ok());
        assert_eq!(coord_ok.active_suspensions(), 0);
        assert_eq!(coord_ok.controller.resume_calls, 1);
        assert_eq!(coord_ok.firewall.remove_calls, 1);
        Ok(())
    }

    struct SequenceController {
        identities: std::cell::RefCell<VecDeque<Result<LiveProcessIdentity>>>,
        image: ImageEvidence,
    }

    impl ProcessController for SequenceController {
        fn inspect_identity(&self, _pid: u32) -> Result<LiveProcessIdentity> {
            match self.identities.borrow_mut().pop_front() {
                Some(res) => res,
                None => bail!("no identity queued"),
            }
        }

        fn inspect_image(&self, _path: &Path, _config: &Config) -> Result<ImageEvidence> {
            Ok(self.image.clone())
        }

        fn suspend_verified(&mut self, _expected: &TargetIdentity, _config: &Config) -> Result<()> {
            Ok(())
        }

        fn resume_verified(&mut self, _expected: &TargetIdentity) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn toctou_identity_drift_between_before_and_after_is_rejected() {
        let req = base_request();
        let mut queue = VecDeque::new();
        queue.push_back(Ok(LiveProcessIdentity {
            pid: 2222,
            creation_time: 1000,
            path: req.expected_path.clone(),
            alive: true,
        }));
        queue.push_back(Ok(LiveProcessIdentity {
            pid: 2222,
            creation_time: 1001,
            path: req.expected_path.clone(),
            alive: true,
        }));
        let ctrl = SequenceController {
            identities: std::cell::RefCell::new(queue),
            image: ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        };
        assert_eq!(
            evaluate_and_revalidate(&req, &ctrl, &Config::default(), Path::new(r"C:\Windows")),
            Err(RefusalReason::IdentityMismatch)
        );
    }

    struct PostCheckSequenceController {
        identities: std::cell::RefCell<VecDeque<Result<LiveProcessIdentity>>>,
        image: ImageEvidence,
        fail_resume_once: std::cell::Cell<bool>,
        resume_calls: usize,
    }

    impl ProcessController for PostCheckSequenceController {
        fn inspect_identity(&self, _pid: u32) -> Result<LiveProcessIdentity> {
            match self.identities.borrow_mut().pop_front() {
                Some(res) => res,
                None => bail!("no identity queued"),
            }
        }

        fn inspect_image(&self, _path: &Path, _config: &Config) -> Result<ImageEvidence> {
            Ok(self.image.clone())
        }

        fn suspend_verified(&mut self, _expected: &TargetIdentity, _config: &Config) -> Result<()> {
            Ok(())
        }

        fn resume_verified(&mut self, _expected: &TargetIdentity) -> Result<()> {
            self.resume_calls += 1;
            if self.fail_resume_once.replace(false) {
                bail!("transient resume failure");
            }
            Ok(())
        }
    }

    #[test]
    fn post_check_and_resume_failure_retains_ledger_record_for_rollback_all() {
        let req = base_request();
        let good = LiveProcessIdentity {
            pid: 2222,
            creation_time: 1000,
            path: req.expected_path.clone(),
            alive: true,
        };
        let drifted = LiveProcessIdentity {
            pid: 2222,
            creation_time: 9999,
            path: req.expected_path.clone(),
            alive: true,
        };
        let mut queue = VecDeque::new();
        queue.push_back(Ok(good.clone()));
        queue.push_back(Ok(good));
        queue.push_back(Ok(drifted));
        let ctrl = PostCheckSequenceController {
            identities: std::cell::RefCell::new(queue),
            image: ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
            fail_resume_once: std::cell::Cell::new(true),
            resume_calls: 0,
        };
        let fw = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(ctrl, fw);
        let outcome = coord.execute_containment(
            &req,
            &Config::default(),
            Path::new(r"C:\Windows"),
            live_gate(),
            12_000,
        );
        assert!(matches!(
            outcome,
            ContainmentOutcome::RolledBack { resumed: false, .. }
        ));
        assert_eq!(coord.firewall.remove_calls, 1);
        assert_eq!(coord.active_suspensions(), 1);
        let retry = coord.rollback_all();
        assert_eq!(retry.len(), 1);
        assert!(retry[0].is_ok());
        assert_eq!(coord.active_suspensions(), 0);
        assert_eq!(coord.controller.resume_calls, 2);
    }

    #[test]
    fn firewall_failure_with_resume_failure_retains_ledger_record() {
        let req = base_request();
        let ctrl = MockController {
            identities: VecDeque::from([Ok(LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: req.expected_path.clone(),
                alive: true,
            })]),
            image: Ok(ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            }),
            suspend_result: Ok(()),
            resume_result: Err(anyhow::anyhow!("resume failed")),
            suspend_calls: 0,
            resume_calls: 0,
        };
        let fw = MockFirewall {
            fail_upsert: true,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(ctrl, fw);
        let outcome = coord.execute_containment(
            &req,
            &Config::default(),
            Path::new(r"C:\Windows"),
            live_gate(),
            13_000,
        );
        assert!(matches!(
            outcome,
            ContainmentOutcome::RolledBack { resumed: false, .. }
        ));
        assert_eq!(coord.active_suspensions(), 1);
        assert_eq!(coord.controller.resume_calls, 1);

        // Second containment request must not double-suspend a rollback-pending target.
        let repeat = coord.execute_containment(
            &req,
            &Config::default(),
            Path::new(r"C:\Windows"),
            live_gate(),
            13_500,
        );
        assert!(matches!(
            repeat,
            ContainmentOutcome::RolledBack { resumed: false, .. }
        ));
        assert_eq!(coord.controller.suspend_calls, 1);

        // Once resume recovers, retry_pending_rollbacks clears the stranded record.
        coord.controller.resume_result = Ok(());
        let retried = coord.retry_pending_rollbacks();
        assert_eq!(retried.len(), 1);
        assert!(retried[0].is_ok());
        assert_eq!(coord.active_suspensions(), 0);
        assert_eq!(coord.controller.resume_calls, 2);
    }

    #[test]
    fn repeated_containment_never_double_suspends_and_lan_only_rejects_toctou_drift() {
        let req = base_request();
        let ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        let fw = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(ctrl, fw);
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");

        assert!(matches!(
            coord.execute_containment(&req, &cfg, sys_root, live_gate(), 20_000),
            ContainmentOutcome::Contained {
                freeze_proof: None,
                ..
            }
        ));
        assert_eq!(coord.controller.suspend_calls, 1);
        assert_eq!(coord.firewall.upsert_calls, 1);

        // Healthy contained record is untouched by retry_pending_rollbacks.
        assert!(coord.retry_pending_rollbacks().is_empty());
        assert_eq!(coord.active_suspensions(), 1);

        // Follow-up malicious/upload trigger must reuse the existing suspension without double-suspend.
        let mut upload_req = req;
        upload_req.trigger = ThreatTrigger::ExplicitUserUploadFreeze;
        upload_req.ipc_authenticated = true;
        upload_req.request_id = Some([9u8; 16]);
        upload_req.request_id_valid = true;
        upload_req.user_requested_upload = true;
        assert!(matches!(
            coord.execute_containment(&upload_req, &cfg, sys_root, live_gate(), 20_500),
            ContainmentOutcome::Contained {
                freeze_proof: Some(FreezeProof {
                    suspended_verified: true,
                    ..
                }),
                ..
            }
        ));
        assert_eq!(coord.controller.suspend_calls, 1);
        assert_eq!(coord.firewall.upsert_calls, 1);

        // apply_lan_only_choice rejects PID reuse between pre-hash and post-hash identity checks.
        let mut queue = VecDeque::new();
        queue.push_back(Ok(LiveProcessIdentity {
            pid: 2222,
            creation_time: 1000,
            path: upload_req.expected_path.clone(),
            alive: true,
        }));
        queue.push_back(Ok(LiveProcessIdentity {
            pid: 2222,
            creation_time: 1001,
            path: upload_req.expected_path.clone(),
            alive: true,
        }));
        let drift_ctrl = SequenceController {
            identities: std::cell::RefCell::new(queue),
            image: ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        };
        let fw_lan = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut drift_coord = ContainmentCoordinator::new(drift_ctrl, fw_lan);
        let lan_req = LanOnlyRequest {
            expected_pid: 2222,
            expected_creation_time: 1000,
            expected_path: upload_req.expected_path,
            expected_sha256: Some([0xaa; 32]),
            self_pid: 1111,
            worker_pid: Some(1112),
            ipc_authenticated: true,
            request_id: Some([0x44u8; 16]),
            request_id_valid: true,
        };
        assert_eq!(
            drift_coord.apply_lan_only_choice(&lan_req, &cfg, sys_root, live_gate()),
            ContainmentOutcome::Refused(RefusalReason::IdentityMismatch)
        );
        assert_eq!(drift_coord.firewall.upsert_calls, 0);
    }

    #[test]
    fn digest_tamper_lan_only_and_known_code_cannot_hide_behind_trust_hash() {
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");

        // ConfirmedDigestTamper ignores trusted_hash, requires BadDigest, still protects Windows.
        let mut tamper_req = base_request();
        tamper_req.trigger = ThreatTrigger::ConfirmedDigestTamper;
        tamper_req.trusted_hash = true;
        tamper_req.has_external_tcp_flow = false;
        let bad_digest_ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: tamper_req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::BadDigest,
                known_code: false,
            },
        );
        assert!(evaluate_and_revalidate(&tamper_req, &bad_digest_ctrl, &cfg, sys_root).is_ok());

        let unsigned_ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: tamper_req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        assert_eq!(
            evaluate_and_revalidate(&tamper_req, &unsigned_ctrl, &cfg, sys_root),
            Err(RefusalReason::TriggerRequirementsNotMet)
        );

        let mut win_tamper = tamper_req;
        win_tamper.expected_path = PathBuf::from(r"C:\Windows\System32\notepad.exe");
        assert_eq!(
            evaluate_and_revalidate(&win_tamper, &bad_digest_ctrl, &cfg, sys_root),
            Err(RefusalReason::ProtectedTarget("windows_os"))
        );

        // known_code overrides trusted_hash and trusted_dev_tool on UnsignedRiskyExternalFlow.
        let mut known_req = base_request();
        known_req.trusted_hash = true;
        known_req.trusted_dev_tool = true;
        let known_ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: known_req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: true,
            },
        );
        assert!(evaluate_and_revalidate(&known_req, &known_ctrl, &cfg, sys_root).is_ok());

        // apply_lan_only_choice enforces auth, dry-run, live apply, and failure reporting.
        let fw = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(
            MockController::ok(
                LiveProcessIdentity {
                    pid: 2222,
                    creation_time: 1000,
                    path: known_req.expected_path.clone(),
                    alive: true,
                },
                ImageEvidence {
                    sha256: [0xaa; 32],
                    signature: VerifiedSignature::Unsigned,
                    known_code: false,
                },
            ),
            fw,
        );
        let mut lan_req = LanOnlyRequest {
            expected_pid: 2222,
            expected_creation_time: 1000,
            expected_path: known_req.expected_path.clone(),
            expected_sha256: Some([0xaa; 32]),
            self_pid: 1111,
            worker_pid: Some(1112),
            ipc_authenticated: false,
            request_id: Some([8u8; 16]),
            request_id_valid: true,
        };
        assert_eq!(
            coord.apply_lan_only_choice(&lan_req, &cfg, sys_root, live_gate()),
            ContainmentOutcome::Refused(RefusalReason::UnauthenticatedEvidence)
        );
        lan_req.ipc_authenticated = true;
        assert!(matches!(
            coord.apply_lan_only_choice(&lan_req, &cfg, sys_root, ExecutionGate::default()),
            ContainmentOutcome::FirewallLanOnlyPlanned { .. }
        ));
        assert_eq!(coord.firewall.upsert_calls, 0);
        assert!(matches!(
            coord.apply_lan_only_choice(&lan_req, &cfg, sys_root, live_gate()),
            ContainmentOutcome::FirewallLanOnlyApplied { .. }
        ));
        assert_eq!(coord.firewall.upsert_calls, 1);

        coord.firewall.fail_upsert = true;
        assert!(matches!(
            coord.apply_lan_only_choice(&lan_req, &cfg, sys_root, live_gate()),
            ContainmentOutcome::RolledBack { resumed: false, .. }
        ));

        // Pinned, tampered, and unknown signatures are rejected for LanOnly choice.
        coord.firewall.fail_upsert = false;
        for (sig, expected) in [
            (
                VerifiedSignature::Valid { pinned: true },
                RefusalReason::TrustedTarget,
            ),
            (
                VerifiedSignature::BadDigest,
                RefusalReason::TriggerRequirementsNotMet,
            ),
            (VerifiedSignature::Unknown, RefusalReason::MissingEvidence),
        ] {
            coord.controller.image = Ok(ImageEvidence {
                sha256: [0xaa; 32],
                signature: sig,
                known_code: false,
            });
            assert_eq!(
                coord.apply_lan_only_choice(&lan_req, &cfg, sys_root, live_gate()),
                ContainmentOutcome::Refused(expected)
            );
        }
    }

    struct ToggleRemoveFirewall {
        fail_remove: bool,
        rules: BTreeMap<String, RuleOwnershipMeta>,
        remove_calls: usize,
    }

    impl FirewallBackend for ToggleRemoveFirewall {
        fn upsert_owned_rule(&mut self, spec: &firewall::RuleSpec) -> Result<()> {
            self.rules.insert(
                spec.name.clone(),
                RuleOwnershipMeta {
                    name: spec.name.clone(),
                    grouping: spec.grouping.clone(),
                    description: spec.description.clone(),
                    direction_outbound: true,
                    action_block: true,
                },
            );
            Ok(())
        }

        fn inspect_rule_ownership(&self, name: &str) -> Result<Option<RuleOwnershipMeta>> {
            Ok(self.rules.get(name).cloned())
        }

        fn remove_owned_rule(&mut self, name: &str) -> Result<bool> {
            self.remove_calls += 1;
            if self.fail_remove {
                bail!("simulated rule removal failure");
            }
            Ok(self.rules.remove(name).is_some())
        }

        fn list_candidate_rule_names(&self) -> Result<Vec<String>> {
            Ok(self.rules.keys().cloned().collect())
        }
    }

    #[test]
    fn rule_removal_failure_is_reported_and_retried_without_double_resume() {
        let req = base_request();
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");
        let ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        let fw = ToggleRemoveFirewall {
            fail_remove: true,
            rules: BTreeMap::new(),
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(ctrl, fw);
        assert!(matches!(
            coord.execute_containment(&req, &cfg, sys_root, live_gate(), 30_000),
            ContainmentOutcome::Contained { .. }
        ));
        assert_eq!(coord.active_suspensions(), 1);
        assert_eq!(coord.pending_rule_removals(), 0);

        let rb = coord.resume_and_rollback(2222, 1000);
        assert!(rb.is_err());
        assert_eq!(coord.active_suspensions(), 0);
        assert_eq!(coord.controller.resume_calls, 1);
        assert_eq!(coord.pending_rule_removals(), 1);

        // Retrying removes the queued firewall rule without calling resume_verified again.
        coord.firewall.fail_remove = false;
        let retried = coord.retry_pending_rule_removals();
        assert_eq!(retried.len(), 1);
        assert!(retried[0].is_ok());
        assert_eq!(coord.pending_rule_removals(), 0);
        assert_eq!(coord.controller.resume_calls, 1);
        assert!(coord.firewall.rules.is_empty());
    }

    #[test]
    fn post_check_rule_error_queues_cleanup_and_reapply_clears_stale_entry() {
        let req = base_request();
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");
        let good = LiveProcessIdentity {
            pid: 2222,
            creation_time: 1000,
            path: req.expected_path.clone(),
            alive: true,
        };
        let drifted = LiveProcessIdentity {
            pid: 2222,
            creation_time: 9999,
            path: req.expected_path.clone(),
            alive: true,
        };
        let ctrl = PostCheckSequenceController {
            identities: std::cell::RefCell::new(VecDeque::from([
                Ok(good.clone()),
                Ok(good.clone()),
                Ok(drifted),
                Ok(good.clone()),
                Ok(good.clone()),
                Ok(good),
            ])),
            image: ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
            fail_resume_once: std::cell::Cell::new(false),
            resume_calls: 0,
        };
        let fw = ToggleRemoveFirewall {
            fail_remove: true,
            rules: BTreeMap::new(),
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(ctrl, fw);
        let outcome = coord.execute_containment(&req, &cfg, sys_root, live_gate(), 40_000);
        assert!(matches!(
            outcome,
            ContainmentOutcome::RolledBack { resumed: true, .. }
        ));
        assert_eq!(coord.active_suspensions(), 0);
        assert_eq!(coord.pending_rule_removals(), 1);

        // Re-applying the same rule clears the stale pending removal entry.
        let reapplied = coord.execute_containment(&req, &cfg, sys_root, live_gate(), 40_500);
        assert!(matches!(reapplied, ContainmentOutcome::Contained { .. }));
        assert_eq!(coord.pending_rule_removals(), 0);
    }

    #[test]
    fn mismatched_live_pid_is_refused_in_revalidation_and_lan_only() {
        let req = base_request();
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");
        let wrong_pid_ctrl = MockController::ok(
            LiveProcessIdentity {
                pid: 7777,
                creation_time: 1000,
                path: req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        assert_eq!(
            evaluate_and_revalidate(&req, &wrong_pid_ctrl, &cfg, sys_root),
            Err(RefusalReason::IdentityMismatch)
        );
        let fw = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(wrong_pid_ctrl, fw);
        let lan_req = LanOnlyRequest {
            expected_pid: 2222,
            expected_creation_time: 1000,
            expected_path: req.expected_path,
            expected_sha256: Some([0xaa; 32]),
            self_pid: 1111,
            worker_pid: Some(1112),
            ipc_authenticated: true,
            request_id: Some([0x55u8; 16]),
            request_id_valid: true,
        };
        assert_eq!(
            coord.apply_lan_only_choice(&lan_req, &cfg, sys_root, live_gate()),
            ContainmentOutcome::Refused(RefusalReason::IdentityMismatch)
        );
        assert_eq!(coord.firewall.upsert_calls, 0);
    }

    #[test]
    fn repeat_containment_revalidates_live_identity_and_owned_rule() {
        let req = base_request();
        let cfg = Config::default();
        let sys_root = Path::new(r"C:\Windows");
        let good = LiveProcessIdentity {
            pid: 2222,
            creation_time: 1000,
            path: req.expected_path.clone(),
            alive: true,
        };
        let drifted = LiveProcessIdentity {
            pid: 2222,
            creation_time: 9999,
            path: req.expected_path.clone(),
            alive: true,
        };
        let ctrl = PostCheckSequenceController {
            identities: std::cell::RefCell::new(VecDeque::from([
                Ok(good.clone()),
                Ok(good.clone()),
                Ok(good.clone()),
                Ok(good.clone()),
                Ok(good.clone()),
                Ok(drifted),
            ])),
            image: ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
            fail_resume_once: std::cell::Cell::new(false),
            resume_calls: 0,
        };
        let fw = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord = ContainmentCoordinator::new(ctrl, fw);
        assert!(matches!(
            coord.execute_containment(&req, &cfg, sys_root, live_gate(), 50_000),
            ContainmentOutcome::Contained {
                freeze_proof: None,
                ..
            }
        ));

        let mut upload_req = req.clone();
        upload_req.trigger = ThreatTrigger::ExplicitUserUploadFreeze;
        upload_req.ipc_authenticated = true;
        upload_req.request_id = Some([0x66u8; 16]);
        upload_req.request_id_valid = true;
        upload_req.user_requested_upload = true;

        // Live identity drift during duplicate-ledger check refuses without FreezeProof.
        assert_eq!(
            coord.execute_containment(&upload_req, &cfg, sys_root, live_gate(), 50_100),
            ContainmentOutcome::Refused(RefusalReason::IdentityMismatch)
        );
        assert_eq!(coord.active_suspensions(), 1);

        // Missing or unowned firewall rule refuses without FreezeProof.
        let ctrl2 = MockController::ok(
            good,
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::Unsigned,
                known_code: false,
            },
        );
        let fw2 = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord2 = ContainmentCoordinator::new(ctrl2, fw2);
        assert!(matches!(
            coord2.execute_containment(&req, &cfg, sys_root, live_gate(), 51_000),
            ContainmentOutcome::Contained { .. }
        ));
        coord2.firewall.rules.clear();
        assert_eq!(
            coord2.execute_containment(&upload_req, &cfg, sys_root, live_gate(), 51_100),
            ContainmentOutcome::Refused(RefusalReason::MissingEvidence)
        );
        if let Ok(spec) = firewall::build_lan_only_rule(&req.expected_path, [0xaa; 32]) {
            coord2.firewall.rules.insert(
                spec.name.clone(),
                RuleOwnershipMeta {
                    name: spec.name,
                    grouping: "Spoofed".into(),
                    description: "unowned".into(),
                    direction_outbound: true,
                    action_block: true,
                },
            );
            assert_eq!(
                coord2.execute_containment(&upload_req, &cfg, sys_root, live_gate(), 51_200),
                ContainmentOutcome::Refused(RefusalReason::MissingEvidence)
            );
        }

        // Zero request_id never yields FreezeProof even when contained.
        let mut zero_req = req;
        zero_req.trigger = ThreatTrigger::ConfirmedDigestTamper;
        zero_req.request_id = Some([0u8; 16]);
        let ctrl3 = MockController::ok(
            LiveProcessIdentity {
                pid: 2222,
                creation_time: 1000,
                path: zero_req.expected_path.clone(),
                alive: true,
            },
            ImageEvidence {
                sha256: [0xaa; 32],
                signature: VerifiedSignature::BadDigest,
                known_code: false,
            },
        );
        let fw3 = MockFirewall {
            fail_upsert: false,
            rules: BTreeMap::new(),
            upsert_calls: 0,
            remove_calls: 0,
        };
        let mut coord3 = ContainmentCoordinator::new(ctrl3, fw3);
        assert!(matches!(
            coord3.execute_containment(&zero_req, &cfg, sys_root, live_gate(), 52_000),
            ContainmentOutcome::Contained {
                freeze_proof: None,
                ..
            }
        ));
    }
}
