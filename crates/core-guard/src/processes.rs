use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ffi::OsString,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde_json::json;
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, FILETIME, HANDLE,
        },
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Threading::{
                GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_NAME_FORMAT,
                PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
            },
        },
    },
    core::PWSTR,
};

use crate::{
    image::{self, Signature},
    policy::{self, Config, PolicyAssessment},
};

const MAX_TRACKED_ACTIVE: usize = 4096;
const STILL_ACTIVE_CODE: u32 = 259;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessContext {
    pub pid: u32,
    pub creation_time: u64,
    pub path: PathBuf,
    pub trusted_dev_tool: bool,
    pub has_external_tcp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveProcessSnapshot {
    pub pid: u32,
    pub creation_time: u64,
    pub path: PathBuf,
    pub sha256: Option<shared::Digest>,
    pub signature_status: &'static str,
    pub trusted_signer: bool,
    pub trusted_dev_tool: bool,
    pub known_code: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewCandidate {
    pub sha256: shared::Digest,
    pub source: &'static str,
    pub process: Option<ProcessContext>,
}

pub(crate) struct OwnedHandle(pub(crate) HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedHandle exclusively owns a valid Win32 handle obtained from snapshot/OpenProcess.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

#[derive(Debug, Clone)]
struct RawProcess {
    pid: u32,
    ppid: u32,
    exe_name: String,
    creation_time: Option<u64>,
    path: Option<PathBuf>,
    query_error: Option<String>,
}

#[derive(Debug, Clone)]
struct ProcessRecord {
    creation_time: u64,
    path: PathBuf,
    sha256: Option<shared::Digest>,
    signature_status: &'static str,
    trusted_signer: bool,
    trusted_dev_tool: bool,
    known_code: bool,
}

#[derive(Debug, Default)]
pub struct Tracker {
    active: HashMap<u32, ProcessRecord>,
    inaccessible: HashMap<u32, String>,
}

impl Tracker {
    pub fn active_snapshot(&self) -> HashMap<u32, ActiveProcessSnapshot> {
        self.active
            .iter()
            .map(|(&pid, r)| {
                (
                    pid,
                    ActiveProcessSnapshot {
                        pid,
                        creation_time: r.creation_time,
                        path: r.path.clone(),
                        sha256: r.sha256,
                        signature_status: r.signature_status,
                        trusted_signer: r.trusted_signer,
                        trusted_dev_tool: r.trusted_dev_tool,
                        known_code: r.known_code,
                    },
                )
            })
            .collect()
    }

    pub fn pid_start_times(&self) -> HashMap<u32, u64> {
        self.active
            .iter()
            .map(|(&pid, r)| (pid, r.creation_time))
            .collect()
    }
    pub fn poll_with_reviews(
        &mut self,
        config: &Config,
    ) -> Result<(Vec<PathBuf>, Vec<ReviewCandidate>)> {
        let snapshot = snapshot_processes()?;
        let live_pids: HashSet<u32> = snapshot.iter().map(|p| p.pid).collect();

        self.active.retain(|pid, _| live_pids.contains(pid));
        self.inaccessible.retain(|pid, _| live_pids.contains(pid));

        let by_pid: HashMap<u32, &RawProcess> = snapshot.iter().map(|p| (p.pid, p)).collect();
        let mut dirs = BTreeSet::new();
        let mut reviews = Vec::new();

        for proc_info in &snapshot {
            if let Some(path) = &proc_info.path
                && let Some(parent_dir) = path.parent()
                && image::local(parent_dir).is_ok()
            {
                dirs.insert(parent_dir.to_path_buf());
            }

            let Some(creation_time) = proc_info.creation_time else {
                if let Some(err) = &proc_info.query_error
                    && self.record_inaccessible_transition(proc_info.pid, &proc_info.exe_name)
                {
                    let critical_name = policy::is_critical_name(Path::new(&proc_info.exe_name));
                    crate::log(
                        "process_inaccessible",
                        json!({
                            "pid": proc_info.pid,
                            "ppid": proc_info.ppid,
                            "exe_name": proc_info.exe_name,
                            "critical_name": critical_name,
                            "error": err,
                        }),
                    );
                }
                continue;
            };

            let Some(path) = &proc_info.path else {
                continue;
            };

            if let Some(existing) = self.active.get(&proc_info.pid)
                && existing.creation_time == creation_time
            {
                continue;
            }

            let inspected = image::inspect(path);
            let allow_dev_parent = matches!(
                &inspected,
                Ok(cached) if !cached.known_code && matches!(cached.signature, Signature::Unsigned)
            );
            let parent_check =
                Self::verify_parent(config, proc_info, creation_time, &by_pid, allow_dev_parent);

            let mut record = ProcessRecord {
                creation_time,
                path: path.clone(),
                sha256: None,
                signature_status: "unknown",
                trusted_signer: false,
                trusted_dev_tool: false,
                known_code: false,
            };

            match inspected {
                Ok(cached) => {
                    let sig = cached.signature;
                    let assessment = config
                        .evaluate(path, &sig, parent_check.trusted_dev_parent)
                        .with_indicator(cached.known_code);
                    let alerts = policy::detect_behavior_alerts(
                        parent_check.parent_path.as_deref(),
                        path,
                        parent_check.parent_reused,
                        assessment,
                    );
                    let trusted_signer = !cached.known_code && config.pinned(&sig);
                    let trusted_dev_tool = assessment.decision == "conditional_dev";
                    record.sha256 = Some(cached.hash);
                    record.signature_status = match sig {
                        Signature::Valid(_) if trusted_signer => "valid_pinned",
                        Signature::Valid(_) => "valid_unpinned",
                        Signature::BadDigest => "bad_digest",
                        Signature::Unsigned => "unsigned",
                        Signature::Unknown(_) => "unknown",
                    };
                    record.trusted_signer = trusted_signer;
                    record.trusted_dev_tool = trusted_dev_tool;
                    record.known_code = cached.known_code;

                    crate::log(
                        "process_observed",
                        json!({
                            "pid": proc_info.pid,
                            "ppid": proc_info.ppid,
                            "creation_time": creation_time,
                            "path": path,
                            "sha256": hex::encode(cached.hash),
                            "known_code": cached.known_code,
                            "signature": sig.label(),
                            "decision": assessment.decision,
                            "severity": assessment.severity,
                            "protected_system": assessment.protected_system,
                            "impostor": assessment.impostor,
                            "needs_review": assessment.needs_review,
                            "parent_path": parent_check.parent_path,
                            "parent_reused": parent_check.parent_reused,
                            "behavior_alerts": alerts,
                        }),
                    );

                    log_behavior_alert_if_any(proc_info, path, &parent_check, assessment, &alerts);
                    if assessment.needs_review {
                        reviews.push(ReviewCandidate {
                            sha256: cached.hash,
                            source: "process_observed",
                            process: Some(ProcessContext {
                                pid: proc_info.pid,
                                creation_time,
                                path: path.clone(),
                                trusted_dev_tool,
                                has_external_tcp: false,
                            }),
                        });
                    }
                }
                Err(err) => {
                    let sig = Signature::Unknown(-1);
                    let assessment = config.evaluate(path, &sig, parent_check.trusted_dev_parent);
                    let alerts = policy::detect_behavior_alerts(
                        parent_check.parent_path.as_deref(),
                        path,
                        parent_check.parent_reused,
                        assessment,
                    );
                    crate::log(
                        "process_unverified",
                        json!({
                            "pid": proc_info.pid,
                            "ppid": proc_info.ppid,
                            "creation_time": creation_time,
                            "path": path,
                            "error": err.to_string(),
                            "decision": assessment.decision,
                            "severity": assessment.severity,
                            "protected_system": assessment.protected_system,
                            "impostor": assessment.impostor,
                            "needs_review": true,
                            "parent_path": parent_check.parent_path,
                            "parent_reused": parent_check.parent_reused,
                            "behavior_alerts": alerts,
                        }),
                    );
                    log_behavior_alert_if_any(proc_info, path, &parent_check, assessment, &alerts);
                }
            }

            self.record_active_record(proc_info.pid, record);
        }

        Ok((dirs.into_iter().collect(), reviews))
    }

    fn record_inaccessible_transition(&mut self, pid: u32, exe_name: &str) -> bool {
        self.active.remove(&pid);
        let already_logged = self
            .inaccessible
            .get(&pid)
            .is_some_and(|prev| prev == exe_name);
        if already_logged {
            return false;
        }
        if self.inaccessible.len() < MAX_TRACKED_ACTIVE || self.inaccessible.contains_key(&pid) {
            self.inaccessible.insert(pid, exe_name.to_string());
        }
        true
    }

    #[cfg(test)]
    fn record_active_transition(&mut self, pid: u32, creation_time: u64) {
        self.record_active_record(
            pid,
            ProcessRecord {
                creation_time,
                path: PathBuf::new(),
                sha256: None,
                signature_status: "unknown",
                trusted_signer: false,
                trusted_dev_tool: false,
                known_code: false,
            },
        );
    }

    fn record_active_record(&mut self, pid: u32, record: ProcessRecord) {
        self.inaccessible.remove(&pid);
        if self.active.len() < MAX_TRACKED_ACTIVE || self.active.contains_key(&pid) {
            self.active.insert(pid, record);
        }
    }

    fn verify_parent(
        config: &Config,
        child: &RawProcess,
        child_created: u64,
        by_pid: &HashMap<u32, &RawProcess>,
        allow_dev_parent: bool,
    ) -> ParentCheck {
        let ppid = child.ppid;
        if ppid == 0 || ppid == child.pid {
            return ParentCheck::default();
        }

        let Some(parent) = by_pid.get(&ppid) else {
            return ParentCheck::default();
        };
        let (Some(parent_created), Some(parent_path)) = (parent.creation_time, &parent.path) else {
            return ParentCheck::default();
        };
        let Some((parent_reused, older_valid)) =
            evaluate_parent_timestamps(parent_created, child_created)
        else {
            return ParentCheck::default();
        };
        if parent_reused {
            return ParentCheck {
                parent_path: Some(parent_path.clone()),
                parent_reused: true,
                trusted_dev_parent: false,
            };
        }

        let mut live_reused = false;
        let trusted_dev_parent = if allow_dev_parent
            && older_valid
            && !config.tools.is_empty()
            && child.path.as_deref().is_some_and(policy::is_dev_build_path)
            && policy::is_allowed_tool_name(parent_path)
        {
            match verify_live_parent_and_inspect(
                config,
                ppid,
                parent_created,
                parent_path,
                child_created,
            ) {
                ParentTrustResult::Trusted => true,
                ParentTrustResult::Rejected { reused } => {
                    live_reused = reused;
                    false
                }
            }
        } else {
            false
        };

        ParentCheck {
            parent_path: Some(parent_path.clone()),
            parent_reused: live_reused,
            trusted_dev_parent,
        }
    }
}

#[derive(Debug, Default)]
struct ParentCheck {
    parent_path: Option<PathBuf>,
    parent_reused: bool,
    trusted_dev_parent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentLiveStatus {
    Matches,
    Expired,
    Reused,
}

enum ParentTrustResult {
    Trusted,
    Rejected { reused: bool },
}

fn log_behavior_alert_if_any(
    proc_info: &RawProcess,
    path: &Path,
    parent_check: &ParentCheck,
    assessment: PolicyAssessment,
    alerts: &[&'static str],
) {
    if alerts.is_empty() {
        return;
    }
    crate::log(
        "process_behavior_alert",
        json!({
            "severity": if assessment.severity == "high" { "high" } else { "medium" },
            "pid": proc_info.pid,
            "ppid": proc_info.ppid,
            "path": path,
            "parent_path": parent_check.parent_path,
            "decision": assessment.decision,
            "alerts": alerts,
        }),
    );
}

fn is_parent_signature_acceptable(sig: &Signature) -> bool {
    !matches!(sig, Signature::BadDigest | Signature::Unknown(_))
}

fn exit_status_is_alive(exit_time: u64, exit_code: u32) -> bool {
    exit_time == 0 && exit_code == STILL_ACTIVE_CODE
}

fn check_parent_identity(
    expected_created: u64,
    expected_path: &Path,
    live: Option<(u64, &Path, bool)>,
) -> ParentLiveStatus {
    let Some((live_created, live_path, alive)) = live else {
        return ParentLiveStatus::Expired;
    };
    if live_created == 0 || expected_created == 0 {
        return ParentLiveStatus::Expired;
    }
    if live_created != expected_created || !policy::paths_equal_normalized(expected_path, live_path)
    {
        return ParentLiveStatus::Reused;
    }
    if !alive {
        return ParentLiveStatus::Expired;
    }
    ParentLiveStatus::Matches
}

fn verify_live_parent_and_inspect(
    config: &Config,
    ppid: u32,
    expected_created: u64,
    expected_path: &Path,
    child_created: u64,
) -> ParentTrustResult {
    let Ok(handle) = open_limited_process(ppid) else {
        return ParentTrustResult::Rejected { reused: false };
    };
    let Ok((before_created, before_path, before_alive)) = query_live_identity(handle.0) else {
        return ParentTrustResult::Rejected { reused: false };
    };
    match check_parent_identity(
        expected_created,
        expected_path,
        Some((before_created, &before_path, before_alive)),
    ) {
        ParentLiveStatus::Matches => {}
        ParentLiveStatus::Expired => return ParentTrustResult::Rejected { reused: false },
        ParentLiveStatus::Reused => return ParentTrustResult::Rejected { reused: true },
    }

    let Ok(item) = image::inspect(&before_path) else {
        return ParentTrustResult::Rejected { reused: false };
    };
    if item.known_code || !is_parent_signature_acceptable(&item.signature) {
        return ParentTrustResult::Rejected { reused: false };
    }

    let Ok((after_created, after_path, after_alive)) = query_live_identity(handle.0) else {
        return ParentTrustResult::Rejected { reused: false };
    };
    match check_parent_identity(
        expected_created,
        &before_path,
        Some((after_created, &after_path, after_alive)),
    ) {
        ParentLiveStatus::Matches => {}
        ParentLiveStatus::Expired => return ParentTrustResult::Rejected { reused: false },
        ParentLiveStatus::Reused => return ParentTrustResult::Rejected { reused: true },
    }

    if config.is_trusted_parent_tool(&after_path, &item.hash, after_created, child_created) {
        ParentTrustResult::Trusted
    } else {
        ParentTrustResult::Rejected { reused: false }
    }
}

fn evaluate_parent_timestamps(parent_created: u64, child_created: u64) -> Option<(bool, bool)> {
    if parent_created == 0 || child_created == 0 {
        return None;
    }
    if parent_created > child_created {
        Some((true, false))
    } else {
        Some((false, parent_created < child_created))
    }
}

fn snapshot_processes() -> Result<Vec<RawProcess>> {
    // SAFETY: TH32CS_SNAPPROCESS with pid 0 takes a read-only snapshot of system processes.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .context("CreateToolhelp32Snapshot")?;
    let snap = OwnedHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>())
            .context("PROCESSENTRY32W size overflow")?,
        ..Default::default()
    };
    let mut results = Vec::new();

    // SAFETY: `snap.0` is a valid ToolHelp snapshot handle and `entry` has `dwSize` initialized.
    if let Err(err) = unsafe { Process32FirstW(snap.0, &mut entry) } {
        if err.code() == ERROR_NO_MORE_FILES.into() {
            return Ok(results);
        }
        return Err(err).context("Process32FirstW");
    }

    loop {
        let pid = entry.th32ProcessID;
        let ppid = entry.th32ParentProcessID;
        let exe_name = utf16_z_to_string(&entry.szExeFile);

        if pid != 0 && pid != 4 {
            match query_limited_process(pid) {
                Ok((creation_time, path)) => results.push(RawProcess {
                    pid,
                    ppid,
                    exe_name,
                    creation_time: Some(creation_time),
                    path: Some(path),
                    query_error: None,
                }),
                Err(err) => results.push(RawProcess {
                    pid,
                    ppid,
                    exe_name,
                    creation_time: None,
                    path: None,
                    query_error: Some(err.to_string()),
                }),
            }
        }

        // SAFETY: `snap.0` is a valid snapshot handle and `entry` is properly sized.
        match unsafe { Process32NextW(snap.0, &mut entry) } {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_NO_MORE_FILES.into() => break,
            Err(err) => return Err(err).context("Process32NextW"),
        }
    }

    Ok(results)
}

pub(crate) fn open_limited_process(pid: u32) -> Result<OwnedHandle> {
    // SAFETY: Requesting only PROCESS_QUERY_LIMITED_INFORMATION (no VM read, no suspend/write).
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .context("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)")?;
    Ok(OwnedHandle(handle))
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn query_process_times(handle: HANDLE) -> Result<(u64, u64)> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is a valid process handle with PROCESS_QUERY_LIMITED_INFORMATION and all four FILETIME outputs are writable stack structs.
    unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
        .context("GetProcessTimes")?;
    Ok((filetime_to_u64(creation), filetime_to_u64(exit)))
}

fn is_process_alive(handle: HANDLE, exit_time: u64) -> bool {
    let mut exit_code = 0u32;
    // SAFETY: `handle` is a valid process handle with PROCESS_QUERY_LIMITED_INFORMATION and `exit_code` is a writable stack u32.
    unsafe { GetExitCodeProcess(handle, &mut exit_code) }.is_ok()
        && exit_status_is_alive(exit_time, exit_code)
}

pub(crate) fn query_live_identity(handle: HANDLE) -> Result<(u64, PathBuf, bool)> {
    let (creation_time, exit_time) = query_process_times(handle)?;
    let path = query_process_image_path(handle)?;
    let alive = is_process_alive(handle, exit_time);
    Ok((creation_time, path, alive))
}

fn query_limited_process(pid: u32) -> Result<(u64, PathBuf)> {
    let handle = open_limited_process(pid)?;
    let (creation_time, _exit_time) = query_process_times(handle.0)?;
    let path = query_process_image_path(handle.0)?;
    Ok((creation_time, path))
}

fn query_process_image_path(handle: HANDLE) -> Result<PathBuf> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        let mut len = u32::try_from(buf.len()).context("buffer length overflow")?;
        // SAFETY: `handle` is a valid process handle with QUERY_LIMITED_INFORMATION; `buf` has `len` u16 elements.
        match unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        } {
            Ok(()) => {
                let written = len as usize;
                if written == 0 || written > buf.len() {
                    anyhow::bail!("QueryFullProcessImageNameW returned invalid length");
                }
                let os = OsString::from_wide(&buf[..written]);
                return Ok(PathBuf::from(os));
            }
            Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.into() && cap < 32768 => {
                cap *= 2;
            }
            Err(err) => return Err(err).context("QueryFullProcessImageNameW"),
        }
    }
}

fn utf16_z_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_reuse_guard_rejects_newer_parent_pid() {
        assert_eq!(evaluate_parent_timestamps(100, 200), Some((false, true)));
        assert_eq!(evaluate_parent_timestamps(200, 200), Some((false, false)));
        assert_eq!(evaluate_parent_timestamps(300, 200), Some((true, false)));
        assert_eq!(evaluate_parent_timestamps(0, 200), None);
    }

    #[test]
    fn limited_query_reads_own_identity() -> Result<()> {
        let (started, path) = query_limited_process(std::process::id())?;
        assert!(started > 0);
        assert_eq!(
            path.canonicalize()?,
            std::env::current_exe()?.canonicalize()?
        );
        Ok(())
    }

    #[test]
    fn parent_live_identity_rejects_expired_and_reused_parents() {
        let cargo = Path::new(r"C:\Users\dev\.cargo\bin\cargo.exe");
        let cargo_upper = Path::new(r"c:\users\dev\.cargo\bin\CARGO.EXE");
        let other = Path::new(r"C:\Users\dev\.cargo\bin\rustc.exe");
        let unnormalized = Path::new(r"C:\Users\dev\.cargo\bin\.\cargo.exe");

        assert_eq!(
            check_parent_identity(100, cargo, Some((100, cargo, true))),
            ParentLiveStatus::Matches
        );
        assert_eq!(
            check_parent_identity(100, cargo, Some((100, cargo_upper, true))),
            ParentLiveStatus::Matches
        );
        assert_eq!(
            check_parent_identity(100, cargo, None),
            ParentLiveStatus::Expired
        );
        assert_eq!(
            check_parent_identity(100, cargo, Some((100, cargo, false))),
            ParentLiveStatus::Expired
        );
        assert_eq!(
            check_parent_identity(0, cargo, Some((100, cargo, true))),
            ParentLiveStatus::Expired
        );
        assert_eq!(
            check_parent_identity(100, cargo, Some((0, cargo, true))),
            ParentLiveStatus::Expired
        );
        assert_eq!(
            check_parent_identity(100, cargo, Some((150, cargo, true))),
            ParentLiveStatus::Reused
        );
        assert_eq!(
            check_parent_identity(100, cargo, Some((90, cargo, true))),
            ParentLiveStatus::Reused
        );
        assert_eq!(
            check_parent_identity(100, cargo, Some((100, other, true))),
            ParentLiveStatus::Reused
        );
        assert_eq!(
            check_parent_identity(100, cargo, Some((100, unnormalized, true))),
            ParentLiveStatus::Reused
        );
    }

    #[test]
    fn parent_signature_filter_rejects_bad_digest_and_unknown() {
        assert!(is_parent_signature_acceptable(&Signature::Valid([1u8; 32])));
        assert!(is_parent_signature_acceptable(&Signature::Unsigned));
        assert!(!is_parent_signature_acceptable(&Signature::BadDigest));
        assert!(!is_parent_signature_acceptable(&Signature::Unknown(-1)));
    }

    #[test]
    fn pid_transitions_clear_stale_state_between_active_and_inaccessible() {
        let mut tracker = Tracker::default();
        assert!(tracker.record_inaccessible_transition(42, "svchost.exe"));
        assert!(!tracker.active.contains_key(&42));
        assert_eq!(
            tracker.inaccessible.get(&42).map(String::as_str),
            Some("svchost.exe")
        );

        tracker.record_active_transition(42, 200);
        assert!(!tracker.inaccessible.contains_key(&42));
        assert_eq!(tracker.active.get(&42).map(|r| r.creation_time), Some(200));

        assert!(tracker.record_inaccessible_transition(42, "svchost.exe"));
        assert!(!tracker.active.contains_key(&42));
        assert_eq!(
            tracker.inaccessible.get(&42).map(String::as_str),
            Some("svchost.exe")
        );
        assert!(!tracker.record_inaccessible_transition(42, "svchost.exe"));

        assert!(tracker.record_inaccessible_transition(42, "lsass.exe"));
        assert_eq!(
            tracker.inaccessible.get(&42).map(String::as_str),
            Some("lsass.exe")
        );
        assert!(!tracker.record_inaccessible_transition(42, "lsass.exe"));
    }

    #[test]
    fn inaccessible_tracking_respects_capacity_limit() {
        let mut tracker = Tracker::default();
        for i in 0..MAX_TRACKED_ACTIVE {
            assert!(tracker.record_inaccessible_transition(i as u32, "proc.exe"));
        }
        assert_eq!(tracker.inaccessible.len(), MAX_TRACKED_ACTIVE);

        let overflow_pid = MAX_TRACKED_ACTIVE as u32 + 1;
        tracker.active.insert(
            overflow_pid,
            ProcessRecord {
                creation_time: 500,
                path: PathBuf::new(),
                sha256: None,
                signature_status: "unknown",
                trusted_signer: false,
                trusted_dev_tool: false,
                known_code: false,
            },
        );
        assert!(tracker.record_inaccessible_transition(overflow_pid, "new.exe"));
        assert_eq!(tracker.inaccessible.len(), MAX_TRACKED_ACTIVE);
        assert!(!tracker.inaccessible.contains_key(&overflow_pid));
        assert!(!tracker.active.contains_key(&overflow_pid));

        assert!(tracker.record_inaccessible_transition(0, "updated.exe"));
        assert_eq!(tracker.inaccessible.len(), MAX_TRACKED_ACTIVE);
        assert_eq!(
            tracker.inaccessible.get(&0).map(String::as_str),
            Some("updated.exe")
        );
    }

    #[test]
    fn exit_status_requires_zero_exit_time_and_still_active_code() {
        assert!(exit_status_is_alive(0, STILL_ACTIVE_CODE));
        assert!(!exit_status_is_alive(1, STILL_ACTIVE_CODE));
        assert!(!exit_status_is_alive(0, 0));
        assert!(!exit_status_is_alive(500, 0));
    }
}
