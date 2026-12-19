use std::{
    collections::HashSet,
    fs::OpenOptions,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
};

use anyhow::{Context, Result, ensure};
use shared::{
    Digest, MAX_PRIVILEGES_COUNT, SECURITY_MANDATORY_MEDIUM_RID, WORKER_EXE_NAME, WorkerTokenError,
    check_standard_worker_token, is_exact_protected_exe, is_restricted_allowed_sid,
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL, LUID, LocalFree},
        Security::{
            Authorization::ConvertSidToStringSidW, GetSidSubAuthority, GetSidSubAuthorityCount,
            GetTokenInformation, IsValidSid, LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, PSID,
            SE_PRIVILEGE_ENABLED, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL,
            TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenIntegrityLevel,
            TokenPrivileges, TokenUser,
        },
        Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_TYPE_DISK, GetFileType,
        },
        System::{
            Pipes::GetNamedPipeClientProcessId,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{PCWSTR, PWSTR},
};

use crate::{
    image::{self, Signature},
    indicator,
    processes::{self, OwnedHandle},
};

const MAX_TOKEN_INFO_BYTES: usize = 65_536;

struct OwnedToken(HANDLE);

impl Drop for OwnedToken {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedToken exclusively owns a valid token handle from OpenProcessToken.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct OwnedSidString(PWSTR);

impl Drop for OwnedSidString {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: OwnedSidString holds a buffer allocated by ConvertSidToStringSidW.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0.cast()))) };
        }
    }
}

pub struct AuthenticatedPeer {
    pub pid: u32,
    pub creation_time: u64,
    pub canonical_path: String,
    pub signer_sha256: Digest,
    pub user_sid: String,
    handle: OwnedHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAuthError {
    InvalidPid,
    EmptyPinList,
    InvalidPath,
    PidReuse,
    ProcessExited,
    UnsignedOrInvalidSignature,
    UnpinnedSigner,
    ElevatedToken,
    HighIntegrity,
    SidMismatch,
    DangerousPrivilege,
    UnexpectedEnabledPrivilege,
}

pub fn current_user_sid() -> Result<String> {
    let mut token = HANDLE::default();
    // SAFETY: Pseudo-handle targets this process and `token` is a live out-parameter.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .context("OpenProcessToken(self)")?;
    let token = OwnedToken(token);
    query_token_user_sid(token.0)
}

pub fn is_current_process_elevated() -> Result<bool> {
    let mut token = HANDLE::default();
    // SAFETY: Pseudo-handle targets this process and `token` is a live out-parameter.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .context("OpenProcessToken(self)")?;
    let token = OwnedToken(token);
    query_token_elevated(token.0)
}

pub fn authenticate_worker_pipe(
    pipe: HANDLE,
    allowed_peer_sid: &str,
    pinned_signers: &HashSet<Digest>,
) -> Result<AuthenticatedPeer> {
    ensure!(!pinned_signers.is_empty(), "worker signer pin list empty");
    ensure!(
        is_restricted_allowed_sid(allowed_peer_sid),
        "allowed peer SID rejected"
    );

    let peer_pid = query_pipe_client_pid(pipe)?;
    let self_pid = std::process::id();
    ensure!(
        peer_pid != 0 && peer_pid != 4 && peer_pid != self_pid,
        "invalid pipe peer PID"
    );

    let proc_handle = processes::open_limited_process(peer_pid)?;
    let (before_created, before_path, before_alive) =
        processes::query_live_identity(proc_handle.0)?;
    let before_str = before_path
        .to_str()
        .context("non-Unicode peer executable path")?;
    ensure!(before_alive && before_created > 0, "peer process not alive");
    ensure!(
        is_exact_protected_exe(before_str, WORKER_EXE_NAME),
        "peer executable outside protected install path"
    );

    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&before_path)
        .context("open peer executable")?;
    let file_handle = HANDLE(file.as_raw_handle());
    // SAFETY: `file_handle` is an open handle owned by `file`.
    let file_type = unsafe { GetFileType(file_handle) };
    ensure!(file_type == FILE_TYPE_DISK, "peer image is not a disk file");
    let meta = file.metadata().context("peer image metadata")?;
    ensure!(
        meta.is_file() && meta.file_attributes() & image::DISALLOWED_ATTRS == 0,
        "peer image has disallowed attributes"
    );
    let final_path = image::final_local_path(&file).context("peer final local path")?;
    let final_str = final_path
        .to_str()
        .context("non-Unicode peer final path")?
        .to_string();
    ensure!(
        is_exact_protected_exe(&final_str, WORKER_EXE_NAME)
            && before_str.eq_ignore_ascii_case(&final_str),
        "peer final path mismatch"
    );

    let sig = image::verify_open_file(&file, &final_path);
    let signer_sha256 = check_signature_pin(&sig, pinned_signers)
        .map_err(|e| anyhow::anyhow!("peer signature rejected: {e:?}"))?;
    ensure!(
        !indicator::matches(&mut file, meta.len()).context("peer indicator check")?,
        "peer matched blocked code indicator"
    );

    let mut raw_token = HANDLE::default();
    // SAFETY: `proc_handle.0` is a live process handle with PROCESS_QUERY_LIMITED_INFORMATION.
    unsafe { OpenProcessToken(proc_handle.0, TOKEN_QUERY, &mut raw_token) }
        .context("OpenProcessToken(peer)")?;
    let token = OwnedToken(raw_token);

    let is_elevated = query_token_elevated(token.0)?;
    let integrity_rid = query_token_integrity_rid(token.0)?;
    let user_sid = query_token_user_sid(token.0)?;
    let privileges = query_token_privileges(token.0)?;
    let priv_refs: Vec<(&str, bool)> = privileges
        .iter()
        .map(|(name, enabled)| (name.as_str(), *enabled))
        .collect();
    check_token_policy(
        is_elevated,
        integrity_rid,
        &user_sid,
        allowed_peer_sid,
        &priv_refs,
    )
    .map_err(|e| anyhow::anyhow!("peer token rejected: {e:?}"))?;

    let (after_created, after_path, after_alive) = processes::query_live_identity(proc_handle.0)?;
    let after_str = after_path
        .to_str()
        .context("non-Unicode peer path on recheck")?;
    let peer_pid_after = query_pipe_client_pid(pipe)?;
    ensure!(peer_pid_after == peer_pid, "pipe peer PID changed");
    check_peer_snapshot(&PeerSnapshot {
        peer_pid,
        self_pid,
        before_created,
        after_created,
        before_alive,
        after_alive,
        before_path: &final_str,
        after_path: after_str,
        exe_name: WORKER_EXE_NAME,
    })
    .map_err(|e| anyhow::anyhow!("peer identity changed: {e:?}"))?;

    Ok(AuthenticatedPeer {
        pid: peer_pid,
        creation_time: after_created,
        canonical_path: final_str,
        signer_sha256,
        user_sid,
        handle: proc_handle,
    })
}

pub fn verify_peer_unchanged(pipe: HANDLE, peer: &AuthenticatedPeer) -> Result<()> {
    let live_pid = query_pipe_client_pid(pipe)?;
    ensure!(live_pid == peer.pid, "pipe peer PID mismatch");
    let (live_created, live_path, live_alive) = processes::query_live_identity(peer.handle.0)?;
    let live_str = live_path
        .to_str()
        .context("non-Unicode peer path on verify")?;
    check_peer_snapshot(&PeerSnapshot {
        peer_pid: live_pid,
        self_pid: std::process::id(),
        before_created: peer.creation_time,
        after_created: live_created,
        before_alive: true,
        after_alive: live_alive,
        before_path: &peer.canonical_path,
        after_path: live_str,
        exe_name: WORKER_EXE_NAME,
    })
    .map_err(|e| anyhow::anyhow!("peer re-verification failed: {e:?}"))
}

fn query_pipe_client_pid(pipe: HANDLE) -> Result<u32> {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a live connected named pipe handle and `pid` is a writable stack u32.
    unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) }
        .context("GetNamedPipeClientProcessId")?;
    Ok(pid)
}

fn read_token_info_buf(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<(Vec<u64>, usize)> {
    let mut needed = 0u32;
    // SAFETY: Size probe passes None buffer with length 0 and valid output length pointer.
    let first = unsafe { GetTokenInformation(token, class, None, 0, &mut needed) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(err).context("GetTokenInformation(size)");
    }
    let len = needed as usize;
    ensure!(
        (1..=MAX_TOKEN_INFO_BYTES).contains(&len),
        "token information size out of bounds"
    );
    let mut buf = vec![0u64; len.div_ceil(8)];
    // SAFETY: `buf` is 8-byte aligned and holds at least `len` writable bytes.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }
    .context("GetTokenInformation(data)")?;
    Ok((buf, (needed as usize).min(len)))
}

fn query_token_elevated(token: HANDLE) -> Result<bool> {
    let mut info = TOKEN_ELEVATION::default();
    let mut used = 0u32;
    // SAFETY: `info` is a live stack struct matching `size_of::<TOKEN_ELEVATION>()`.
    unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut info).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut used,
        )
    }
    .context("GetTokenInformation(TokenElevation)")?;
    ensure!(
        used as usize == size_of::<TOKEN_ELEVATION>(),
        "invalid TOKEN_ELEVATION size"
    );
    Ok(info.TokenIsElevated != 0)
}

fn query_token_integrity_rid(token: HANDLE) -> Result<u32> {
    let (buf, byte_len) = read_token_info_buf(token, TokenIntegrityLevel)?;
    ensure!(
        byte_len >= size_of::<TOKEN_MANDATORY_LABEL>(),
        "truncated TOKEN_MANDATORY_LABEL"
    );
    // SAFETY: `buf` is 8-byte aligned and at least `size_of::<TOKEN_MANDATORY_LABEL>()` bytes.
    let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    // SAFETY: `sid` points into `buf` which remains live for the duration of this check.
    let sid_valid = unsafe { IsValidSid(sid) }.as_bool();
    ensure!(sid_valid, "invalid integrity SID");
    // SAFETY: `sid` was validated by IsValidSid.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    ensure!(!count_ptr.is_null(), "null integrity subauthority count");
    // SAFETY: `count_ptr` is non-null and points into the validated SID.
    let count = unsafe { *count_ptr };
    ensure!(count > 0, "empty integrity SID");
    // SAFETY: `sid` is valid and `count - 1` is in range.
    let rid_ptr = unsafe { GetSidSubAuthority(sid, u32::from(count - 1)) };
    ensure!(!rid_ptr.is_null(), "null integrity RID pointer");
    // SAFETY: `rid_ptr` is non-null and points into the validated SID.
    Ok(unsafe { *rid_ptr })
}

fn query_token_user_sid(token: HANDLE) -> Result<String> {
    let (buf, byte_len) = read_token_info_buf(token, TokenUser)?;
    ensure!(byte_len >= size_of::<TOKEN_USER>(), "truncated TOKEN_USER");
    // SAFETY: `buf` is 8-byte aligned and holds a live TOKEN_USER struct.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    sid_to_string(user.User.Sid)
}

fn sid_to_string(sid: PSID) -> Result<String> {
    // SAFETY: Caller supplies a SID inside a live buffer.
    ensure!(unsafe { IsValidSid(sid) }.as_bool(), "invalid SID");
    let mut raw = PWSTR::null();
    // SAFETY: `sid` is valid and `raw` receives a LocalAlloc'd NUL-terminated UTF-16 string.
    unsafe { ConvertSidToStringSidW(sid, &mut raw) }.context("ConvertSidToStringSidW")?;
    let owned = OwnedSidString(raw);
    ensure!(!owned.0.0.is_null(), "null SID string");
    // SAFETY: `owned.0` was allocated by ConvertSidToStringSidW and is NUL-terminated.
    let s = unsafe { owned.0.to_string() }.context("decode SID string")?;
    Ok(s)
}

fn query_token_privileges(token: HANDLE) -> Result<Vec<(String, bool)>> {
    let (buf, byte_len) = read_token_info_buf(token, TokenPrivileges)?;
    ensure!(
        byte_len >= size_of::<u32>(),
        "truncated TOKEN_PRIVILEGES header"
    );
    let base = buf.as_ptr().cast::<u8>();
    // SAFETY: `buf` is 8-byte aligned and contains at least a u32 PrivilegeCount.
    let count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
    ensure!(count <= MAX_PRIVILEGES_COUNT, "privilege count exceeded");
    let offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
    let entry_size = size_of::<LUID_AND_ATTRIBUTES>();
    let needed = offset
        .checked_add(
            count
                .checked_mul(entry_size)
                .context("privilege size overflow")?,
        )
        .context("privilege offset overflow")?;
    ensure!(byte_len >= needed, "truncated TOKEN_PRIVILEGES entries");

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        // SAFETY: Bounds were verified against `byte_len` above; `read_unaligned` avoids alignment assumptions.
        let entry = unsafe {
            std::ptr::read_unaligned(
                base.add(offset + idx * entry_size)
                    .cast::<LUID_AND_ATTRIBUTES>(),
            )
        };
        let name = lookup_privilege_name(&entry.Luid)?;
        let enabled = (entry.Attributes.0 & SE_PRIVILEGE_ENABLED.0) != 0;
        out.push((name, enabled));
    }
    Ok(out)
}

fn lookup_privilege_name(luid: &LUID) -> Result<String> {
    let mut buf = [0u16; 128];
    let mut len = buf.len() as u32;
    // SAFETY: `luid` is a live reference and `buf` holds `len` writable UTF-16 code units.
    unsafe {
        LookupPrivilegeNameW(
            PCWSTR::null(),
            luid,
            Some(PWSTR(buf.as_mut_ptr())),
            &mut len,
        )
    }
    .context("LookupPrivilegeNameW")?;
    let written = (len as usize).min(buf.len());
    ensure!(written > 0, "empty privilege name");
    Ok(String::from_utf16_lossy(&buf[..written]))
}

pub fn check_signature_pin(
    sig: &Signature,
    pins: &HashSet<Digest>,
) -> Result<Digest, PeerAuthError> {
    if pins.is_empty() {
        return Err(PeerAuthError::EmptyPinList);
    }
    match sig {
        Signature::Valid(leaf) if pins.contains(leaf) => Ok(*leaf),
        Signature::Valid(_) => Err(PeerAuthError::UnpinnedSigner),
        Signature::BadDigest | Signature::Unsigned | Signature::Unknown(_) => {
            Err(PeerAuthError::UnsignedOrInvalidSignature)
        }
    }
}

pub fn check_token_policy(
    is_elevated: bool,
    integrity_rid: u32,
    user_sid: &str,
    expected_sid: &str,
    privileges: &[(&str, bool)],
) -> Result<(), PeerAuthError> {
    if is_elevated {
        return Err(PeerAuthError::ElevatedToken);
    }
    if integrity_rid > SECURITY_MANDATORY_MEDIUM_RID {
        return Err(PeerAuthError::HighIntegrity);
    }
    if !is_restricted_allowed_sid(expected_sid) || !user_sid.eq_ignore_ascii_case(expected_sid) {
        return Err(PeerAuthError::SidMismatch);
    }
    check_standard_worker_token(is_elevated, integrity_rid, privileges).map_err(|e| match e {
        WorkerTokenError::ElevatedToken => PeerAuthError::ElevatedToken,
        WorkerTokenError::HighIntegrity => PeerAuthError::HighIntegrity,
        WorkerTokenError::DangerousPrivilege => PeerAuthError::DangerousPrivilege,
        WorkerTokenError::UnexpectedEnabledPrivilege => PeerAuthError::UnexpectedEnabledPrivilege,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct PeerSnapshot<'a> {
    pub peer_pid: u32,
    pub self_pid: u32,
    pub before_created: u64,
    pub after_created: u64,
    pub before_alive: bool,
    pub after_alive: bool,
    pub before_path: &'a str,
    pub after_path: &'a str,
    pub exe_name: &'a str,
}

pub fn check_peer_snapshot(snap: &PeerSnapshot<'_>) -> Result<(), PeerAuthError> {
    if snap.peer_pid == 0 || snap.peer_pid == 4 || snap.peer_pid == snap.self_pid {
        return Err(PeerAuthError::InvalidPid);
    }
    if !snap.before_alive
        || !snap.after_alive
        || snap.before_created == 0
        || snap.after_created == 0
    {
        return Err(PeerAuthError::ProcessExited);
    }
    if !is_exact_protected_exe(snap.before_path, snap.exe_name)
        || !is_exact_protected_exe(snap.after_path, snap.exe_name)
    {
        return Err(PeerAuthError::InvalidPath);
    }
    if snap.before_created != snap.after_created
        || !snap.before_path.eq_ignore_ascii_case(snap.after_path)
    {
        return Err(PeerAuthError::PidReuse);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_pin_fails_closed_for_empty_unsigned_and_unpinned() {
        let cert_a = [1u8; 32];
        let cert_b = [2u8; 32];
        let empty = HashSet::new();
        assert_eq!(
            check_signature_pin(&Signature::Valid(cert_a), &empty),
            Err(PeerAuthError::EmptyPinList)
        );
        let mut pins = HashSet::new();
        pins.insert(cert_a);
        assert_eq!(
            check_signature_pin(&Signature::Valid(cert_a), &pins),
            Ok(cert_a)
        );
        assert_eq!(
            check_signature_pin(&Signature::Valid(cert_b), &pins),
            Err(PeerAuthError::UnpinnedSigner)
        );
        assert_eq!(
            check_signature_pin(&Signature::Unsigned, &pins),
            Err(PeerAuthError::UnsignedOrInvalidSignature)
        );
        assert_eq!(
            check_signature_pin(&Signature::BadDigest, &pins),
            Err(PeerAuthError::UnsignedOrInvalidSignature)
        );
    }

    #[test]
    fn token_policy_rejects_elevation_high_integrity_sid_and_privileges() {
        let user = "S-1-5-21-100-200-300-1001";
        let other = "S-1-5-21-100-200-300-1002";
        assert_eq!(
            check_token_policy(
                false,
                SECURITY_MANDATORY_MEDIUM_RID,
                user,
                user,
                &[
                    ("SeChangeNotifyPrivilege", true),
                    ("SeShutdownPrivilege", false)
                ]
            ),
            Ok(())
        );
        assert_eq!(
            check_token_policy(true, 0x2000, user, user, &[]),
            Err(PeerAuthError::ElevatedToken)
        );
        assert_eq!(
            check_token_policy(false, 0x3000, user, user, &[]),
            Err(PeerAuthError::HighIntegrity)
        );
        assert_eq!(
            check_token_policy(false, 0x2100, user, user, &[]),
            Err(PeerAuthError::HighIntegrity)
        );
        assert_eq!(
            check_token_policy(false, 0x2000, other, user, &[]),
            Err(PeerAuthError::SidMismatch)
        );
        assert_eq!(
            check_token_policy(false, 0x2000, user, user, &[("SeDebugPrivilege", false)]),
            Err(PeerAuthError::DangerousPrivilege)
        );
        assert_eq!(
            check_token_policy(
                false,
                0x2000,
                user,
                user,
                &[("SeIncreaseWorkingSetPrivilege", true)]
            ),
            Err(PeerAuthError::UnexpectedEnabledPrivilege)
        );
    }

    #[test]
    fn peer_snapshot_rejects_pid_reuse_spoofed_path_and_exit() {
        let valid = r"C:\Program Files\AntiviRUST\vt-worker.exe";
        let base = PeerSnapshot {
            peer_pid: 1200,
            self_pid: 999,
            before_created: 50,
            after_created: 50,
            before_alive: true,
            after_alive: true,
            before_path: valid,
            after_path: valid,
            exe_name: WORKER_EXE_NAME,
        };
        assert_eq!(check_peer_snapshot(&base), Ok(()));
        assert_eq!(
            check_peer_snapshot(&PeerSnapshot {
                peer_pid: 999,
                ..base
            }),
            Err(PeerAuthError::InvalidPid)
        );
        assert_eq!(
            check_peer_snapshot(&PeerSnapshot {
                after_created: 51,
                ..base
            }),
            Err(PeerAuthError::PidReuse)
        );
        assert_eq!(
            check_peer_snapshot(&PeerSnapshot {
                after_alive: false,
                ..base
            }),
            Err(PeerAuthError::ProcessExited)
        );
        assert_eq!(
            check_peer_snapshot(&PeerSnapshot {
                before_path: r"C:\Temp\vt-worker.exe",
                after_path: r"C:\Temp\vt-worker.exe",
                ..base
            }),
            Err(PeerAuthError::InvalidPath)
        );
    }

    #[test]
    fn reads_current_user_sid() -> Result<()> {
        let sid = current_user_sid()?;
        assert!(sid.starts_with("S-1-"));
        Ok(())
    }
}
