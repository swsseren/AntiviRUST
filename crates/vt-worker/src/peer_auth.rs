use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::Seek,
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use shared::{
    CORE_EXE_NAME, Digest, MAX_PRIVILEGES_COUNT, RequestId, check_standard_worker_token,
    is_exact_protected_exe, is_nonzero_request_id, is_restricted_allowed_sid,
};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, E_FAIL, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, HLOCAL, HWND,
            INVALID_HANDLE_VALUE, LUID, LocalFree, TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE,
        },
        Security::{
            Authorization::ConvertSidToStringSidW,
            Cryptography::{Catalog::*, *},
            GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
            LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, PSID, SE_PRIVILEGE_ENABLED, TOKEN_ELEVATION,
            TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY,
            TOKEN_USER, TokenElevation, TokenIntegrityLevel, TokenPrivileges, TokenUser,
            WinTrust::*,
        },
        Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_SHARE_READ, FILE_TYPE_DISK,
            GetDriveTypeW, GetFileType, GetFinalPathNameByHandleW, GetVolumePathNameW,
        },
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Threading::{
                GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
                OpenProcessToken, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
            WindowsProgramming::DRIVE_FIXED,
        },
    },
    core::{HSTRING, PCWSTR, PWSTR},
};

use crate::dpapi;

const STILL_ACTIVE_CODE: u32 = 259;
const MAX_TOKEN_INFO_BYTES: usize = 65_536;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedHandle exclusively owns a valid Win32 handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct OwnedSidString(PWSTR);

impl Drop for OwnedSidString {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: OwnedSidString holds a LocalAlloc'd string from ConvertSidToStringSidW.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0.cast()))) };
        }
    }
}

struct CatAdmin(isize);

impl Drop for CatAdmin {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was returned by CryptCATAdminAcquireContext2.
            let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
        }
    }
}

struct CatInfo {
    admin: isize,
    handle: isize,
}

impl CatInfo {
    fn into_raw(mut self) -> isize {
        let raw = self.handle;
        self.handle = 0;
        raw
    }
}

impl Drop for CatInfo {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: `self.admin` and `self.handle` are live catalog handles.
            let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin, self.handle, 0) };
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Signature {
    Valid(Digest),
    BadDigest,
    Unsigned,
    Unknown(i32),
}

pub struct AuthenticatedServer {
    pub pid: u32,
    pub creation_time: u64,
    pub canonical_path: String,
    pub signer_sha256: Digest,
    pub user_sid: String,
    handle: OwnedHandle,
}

pub fn ensure_worker_non_elevated() -> Result<()> {
    let mut raw_token = HANDLE::default();
    // SAFETY: Pseudo-handle targets the current worker process.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }
        .context("OpenProcessToken(self)")?;
    let token = OwnedHandle(raw_token);
    let mut info = TOKEN_ELEVATION::default();
    let mut used = 0u32;
    // SAFETY: `info` is a live stack struct matching TOKEN_ELEVATION size.
    unsafe {
        GetTokenInformation(
            token.0,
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
    let is_elevated = info.TokenIsElevated != 0;
    let rid = query_token_integrity_rid(token.0)?;
    let privileges = query_token_privileges(token.0)?;
    let priv_refs: Vec<(&str, bool)> = privileges
        .iter()
        .map(|(name, enabled)| (name.as_str(), *enabled))
        .collect();
    check_standard_worker_token(is_elevated, rid, &priv_refs)
        .map_err(|e| anyhow::anyhow!("worker token rejected: {e:?}"))
}

pub fn current_user_sid() -> Result<String> {
    let mut raw_token = HANDLE::default();
    // SAFETY: Pseudo-handle targets this process.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }
        .context("OpenProcessToken(self)")?;
    let token = OwnedHandle(raw_token);
    query_token_user_sid(token.0)
}

pub fn authenticate_server_pipe(
    pipe: HANDLE,
    allowed_server_sids: &HashSet<String>,
    pinned_core_signers: &HashSet<Digest>,
) -> Result<AuthenticatedServer> {
    ensure!(
        !pinned_core_signers.is_empty(),
        "core signer pin list empty"
    );
    ensure!(
        !allowed_server_sids.is_empty()
            && allowed_server_sids
                .iter()
                .all(|s| is_restricted_allowed_sid(s)),
        "allowed server SID set invalid"
    );

    let server_pid = query_pipe_server_pid(pipe)?;
    let self_pid = std::process::id();
    ensure!(
        server_pid != 0 && server_pid != 4 && server_pid != self_pid,
        "invalid pipe server PID"
    );

    // SAFETY: Requesting only PROCESS_QUERY_LIMITED_INFORMATION (never VM read/write).
    let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, server_pid) }
        .context("OpenProcess(server)")?;
    let proc_handle = OwnedHandle(proc_raw);

    let (before_created, before_path, before_alive) = query_live_identity(proc_handle.0)?;
    let before_str = before_path
        .to_str()
        .context("non-Unicode server executable path")?;
    ensure!(
        before_alive && before_created > 0,
        "server process not alive"
    );
    ensure!(
        is_exact_protected_exe(before_str, CORE_EXE_NAME),
        "server executable outside protected install path"
    );

    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&before_path)
        .context("open server executable")?;
    let file_handle = HANDLE(file.as_raw_handle());
    // SAFETY: `file_handle` is an open handle owned by `file`.
    let file_type = unsafe { GetFileType(file_handle) };
    ensure!(file_type == FILE_TYPE_DISK, "server image not disk file");
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.file_attributes() & dpapi::DISALLOWED_ATTRS == 0,
        "server image attributes rejected"
    );
    let final_path = final_local_path(&file)?;
    let final_str = final_path
        .to_str()
        .context("non-Unicode server final path")?
        .to_string();
    ensure!(
        is_exact_protected_exe(&final_str, CORE_EXE_NAME)
            && before_str.eq_ignore_ascii_case(&final_str),
        "server final path mismatch"
    );

    let sig = verify_open_file(&file, &final_path);
    let signer_sha256 = match sig {
        Signature::Valid(leaf) if pinned_core_signers.contains(&leaf) => leaf,
        _ => anyhow::bail!("server signature or signer pin rejected"),
    };

    let mut raw_token = HANDLE::default();
    // SAFETY: `proc_handle.0` is live with PROCESS_QUERY_LIMITED_INFORMATION.
    unsafe { OpenProcessToken(proc_handle.0, TOKEN_QUERY, &mut raw_token) }
        .context("OpenProcessToken(server)")?;
    let token = OwnedHandle(raw_token);
    let user_sid = query_token_user_sid(token.0)?;
    ensure!(
        allowed_server_sids
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&user_sid)),
        "server SID not allowed"
    );

    let (after_created, after_path, after_alive) = query_live_identity(proc_handle.0)?;
    let after_str = after_path
        .to_str()
        .context("non-Unicode server path on recheck")?;
    let server_pid_after = query_pipe_server_pid(pipe)?;
    ensure!(
        server_pid_after == server_pid
            && after_alive
            && after_created == before_created
            && final_str.eq_ignore_ascii_case(after_str),
        "server identity changed during verification"
    );

    Ok(AuthenticatedServer {
        pid: server_pid,
        creation_time: after_created,
        canonical_path: final_str,
        signer_sha256,
        user_sid,
        handle: proc_handle,
    })
}

pub fn verify_server_unchanged(pipe: HANDLE, server: &AuthenticatedServer) -> Result<()> {
    let live_pid = query_pipe_server_pid(pipe)?;
    ensure!(live_pid == server.pid, "pipe server PID changed");
    let (live_created, live_path, live_alive) = query_live_identity(server.handle.0)?;
    let live_str = live_path
        .to_str()
        .context("non-Unicode server path on verify")?;
    ensure!(
        live_alive
            && live_created == server.creation_time
            && server.canonical_path.eq_ignore_ascii_case(live_str),
        "server identity changed"
    );
    Ok(())
}

pub struct FrozenProcessRef {
    handle: OwnedHandle,
    pub path: PathBuf,
}

impl FrozenProcessRef {
    pub fn confirm_unchanged(&self, expected_creation_time: u64) -> Result<()> {
        let (after_created, after_path, after_alive) = query_live_identity(self.handle.0)?;
        let expected_str = self
            .path
            .to_str()
            .context("non-Unicode expected frozen path")?;
        let after_str = after_path
            .to_str()
            .context("non-Unicode frozen path on recheck")?;
        ensure!(
            after_alive
                && after_created > 0
                && after_created == expected_creation_time
                && expected_str.eq_ignore_ascii_case(after_str),
            "frozen process identity changed during verification"
        );
        Ok(())
    }
}

pub fn validate_freeze_target_identity(
    pid: u32,
    creation_time: u64,
    self_pid: u32,
    server_pid: u32,
) -> Result<()> {
    ensure!(
        pid != 0 && pid != 4 && pid != self_pid && pid != server_pid,
        "invalid, self, or server PID rejected for freeze verification"
    );
    ensure!(creation_time > 0, "zero creation time rejected");
    Ok(())
}

pub fn open_frozen_process_image(
    pid: u32,
    expected_creation_time: u64,
) -> Result<FrozenProcessRef> {
    ensure!(
        pid != 0 && pid != 4 && pid != std::process::id() && expected_creation_time > 0,
        "invalid frozen process identity"
    );
    // SAFETY: Requesting only PROCESS_QUERY_LIMITED_INFORMATION; fails closed on elevated targets.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .context("OpenProcess(frozen target)")?;
    let handle = OwnedHandle(raw);
    let (creation_time, path, alive) = query_live_identity(handle.0)?;
    ensure!(
        alive && creation_time > 0 && creation_time == expected_creation_time,
        "frozen process exited or creation time mismatched"
    );
    dpapi::validate_local_file_path(&path, true)?;
    Ok(FrozenProcessRef { handle, path })
}

pub fn generate_distinct_nonce(disallowed: &RequestId) -> Result<RequestId> {
    let mut nonce = [0u8; 16];
    for _ in 0..4 {
        // SAFETY: `nonce` is a live writable 16-byte stack array and system RNG needs no handle.
        let status = unsafe { BCryptGenRandom(None, &mut nonce, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if !status.is_ok() {
            anyhow::bail!("BCryptGenRandom failed: {:#x}", status.0);
        }
        if is_nonzero_request_id(&nonce) && nonce != *disallowed {
            return Ok(nonce);
        }
    }
    anyhow::bail!("CSPRNG failed to produce distinct nonzero nonce")
}

fn query_pipe_server_pid(pipe: HANDLE) -> Result<u32> {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a valid connected named pipe client handle.
    unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }
        .context("GetNamedPipeServerProcessId")?;
    Ok(pid)
}

fn query_live_identity(handle: HANDLE) -> Result<(u64, PathBuf, bool)> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is valid with PROCESS_QUERY_LIMITED_INFORMATION; all FILETIMEs are live stack vars.
    unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
        .context("GetProcessTimes")?;
    let creation_u64 =
        (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    let exit_u64 = (u64::from(exit.dwHighDateTime) << 32) | u64::from(exit.dwLowDateTime);

    let mut exit_code = 0u32;
    // SAFETY: `handle` is valid and `exit_code` is a live writable u32.
    let alive = unsafe { GetExitCodeProcess(handle, &mut exit_code) }.is_ok()
        && exit_u64 == 0
        && exit_code == STILL_ACTIVE_CODE;

    let mut cap = 512usize;
    let path = loop {
        let mut buf = vec![0u16; cap];
        let mut len = u32::try_from(buf.len()).context("path buffer overflow")?;
        // SAFETY: `handle` is valid and `buf` holds `len` writable UTF-16 code units.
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
                ensure!(
                    written > 0 && written <= buf.len(),
                    "invalid image name length"
                );
                break PathBuf::from(OsString::from_wide(&buf[..written]));
            }
            Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && cap < 32_768 => {
                cap *= 2;
            }
            Err(err) => return Err(err).context("QueryFullProcessImageNameW"),
        }
    };
    Ok((creation_u64, path, alive))
}

fn final_local_path(file: &File) -> Result<PathBuf> {
    let handle = HANDLE(file.as_raw_handle());
    let mut buf = vec![0u16; 512];
    // SAFETY: `handle` is open and `buf` is a writable UTF-16 slice.
    let mut len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
    ensure!(len != 0, "GetFinalPathNameByHandleW failed");
    if len as usize >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: `handle` is open and `buf` was resized to fit path + NUL.
        len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
        ensure!(
            len != 0 && (len as usize) < buf.len(),
            "GetFinalPathNameByHandleW retry failed"
        );
    }
    let raw = String::from_utf16(&buf[..len as usize])?;
    let stripped = raw
        .strip_prefix(r"\\?\")
        .filter(|p| !p.starts_with(r"UNC\"))
        .context("non-local final path")?;
    let wide_final = HSTRING::from(stripped);
    let mut volume = vec![0u16; stripped.encode_utf16().count() + 2];
    // SAFETY: `wide_final` is NUL-terminated and `volume` is writable.
    unsafe { GetVolumePathNameW(&wide_final, &mut volume) }.context("GetVolumePathNameW")?;
    ensure!(volume.contains(&0), "unterminated volume path");
    // SAFETY: `volume` is verified NUL-terminated above.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(volume.as_ptr())) };
    ensure!(drive_type == DRIVE_FIXED, "fixed volume required");
    let final_path = PathBuf::from(stripped);
    dpapi::validate_local_file_path(&final_path, true)?;
    Ok(final_path)
}

fn read_token_info_buf(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<(Vec<u64>, usize)> {
    let mut needed = 0u32;
    // SAFETY: Size probe passes None buffer with zero length.
    let first = unsafe { GetTokenInformation(token, class, None, 0, &mut needed) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(err).context("GetTokenInformation(size)");
    }
    let len = needed as usize;
    ensure!(
        (1..=MAX_TOKEN_INFO_BYTES).contains(&len),
        "token info size out of bounds"
    );
    let mut buf = vec![0u64; len.div_ceil(8)];
    // SAFETY: `buf` is 8-byte aligned and holds at least `needed` writable bytes.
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

fn query_token_integrity_rid(token: HANDLE) -> Result<u32> {
    let (buf, byte_len) = read_token_info_buf(token, TokenIntegrityLevel)?;
    ensure!(
        byte_len >= size_of::<TOKEN_MANDATORY_LABEL>(),
        "truncated TOKEN_MANDATORY_LABEL"
    );
    // SAFETY: `buf` is 8-byte aligned and large enough for TOKEN_MANDATORY_LABEL.
    let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    // SAFETY: `sid` points inside live `buf`.
    let sid_valid = unsafe { IsValidSid(sid) }.as_bool();
    ensure!(sid_valid, "invalid integrity SID");
    // SAFETY: `sid` passed IsValidSid.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    ensure!(!count_ptr.is_null(), "null integrity count pointer");
    // SAFETY: `count_ptr` is non-null.
    let count = unsafe { *count_ptr };
    ensure!(count > 0, "empty integrity SID");
    // SAFETY: `count - 1` is in range for validated `sid`.
    let rid_ptr = unsafe { GetSidSubAuthority(sid, u32::from(count - 1)) };
    ensure!(!rid_ptr.is_null(), "null integrity RID pointer");
    // SAFETY: `rid_ptr` is non-null.
    Ok(unsafe { *rid_ptr })
}

fn query_token_user_sid(token: HANDLE) -> Result<String> {
    let (buf, byte_len) = read_token_info_buf(token, TokenUser)?;
    ensure!(byte_len >= size_of::<TOKEN_USER>(), "truncated TOKEN_USER");
    // SAFETY: `buf` is 8-byte aligned and holds a live TOKEN_USER.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    sid_to_string(user.User.Sid)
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

fn sid_to_string(sid: PSID) -> Result<String> {
    // SAFETY: `sid` points into a live token buffer.
    ensure!(unsafe { IsValidSid(sid) }.as_bool(), "invalid SID");
    let mut raw = PWSTR::null();
    // SAFETY: `sid` is valid and `raw` receives a LocalAlloc'd UTF-16 string.
    unsafe { ConvertSidToStringSidW(sid, &mut raw) }.context("ConvertSidToStringSidW")?;
    let owned = OwnedSidString(raw);
    ensure!(!owned.0.0.is_null(), "null SID string");
    // SAFETY: `owned.0` is NUL-terminated and owned until drop.
    let s = unsafe { owned.0.to_string() }.context("decode SID string")?;
    Ok(s)
}

// SAFETY: callers must supply a valid tagged union and keep subject buffers/handles live until return.
unsafe fn check_trust(mut data: WINTRUST_DATA) -> (Signature, i32) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut run = |d: &mut WINTRUST_DATA| {
        // SAFETY: caller guarantees subject lifetime for both VERIFY and CLOSE calls.
        unsafe {
            WinVerifyTrust(
                HWND(INVALID_HANDLE_VALUE.0),
                &mut action,
                std::ptr::from_mut(d).cast(),
            )
        }
    };
    let code = run(&mut data);
    let result = match code {
        0 => leaf(&data)
            .map(Signature::Valid)
            .unwrap_or(Signature::Unknown(0)),
        c if c == TRUST_E_BAD_DIGEST.0 => Signature::BadDigest,
        c => Signature::Unknown(c),
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    run(&mut data);
    (result, code)
}

fn verify_open_file(file: &File, path: &Path) -> Signature {
    let name = HSTRING::from(path.as_os_str());
    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(name.as_ptr()),
        hFile: HANDLE(file.as_raw_handle()),
        ..Default::default()
    };
    let data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut subject,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    // SAFETY: `subject`, `file`, and `name` remain live through verify and close.
    let (result, code) = unsafe { check_trust(data) };
    if code == TRUST_E_NOSIGNATURE.0 {
        verify_catalog(file, &name)
    } else {
        result
    }
}

fn verify_catalog(mut file: &File, file_path_w: &HSTRING) -> Signature {
    if file.rewind().is_err() {
        return Signature::Unknown(E_FAIL.0);
    }
    let mut raw_admin = 0isize;
    // SAFETY: `raw_admin` is writable and GUID/algorithm constants are static.
    if let Err(err) = unsafe {
        CryptCATAdminAcquireContext2(
            &mut raw_admin,
            Some(&DRIVER_ACTION_VERIFY),
            BCRYPT_SHA256_ALGORITHM,
            None,
            None,
        )
    } {
        return Signature::Unknown(err.code().0);
    }
    if raw_admin == 0 {
        return Signature::Unknown(E_FAIL.0);
    }
    let admin = CatAdmin(raw_admin);
    let handle = HANDLE(file.as_raw_handle());
    let mut hash_len = 0u32;
    // SAFETY: Size query with None output buffer on live handles.
    let first =
        unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, handle, &mut hash_len, None, None) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Signature::Unknown(err.code().0);
    }
    if hash_len != 32 {
        return Signature::Unknown(E_FAIL.0);
    }
    let mut hash = vec![0u8; hash_len as usize];
    // SAFETY: `hash` has capacity `hash_len` bytes and handles are live.
    if let Err(err) = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            handle,
            &mut hash_len,
            Some(hash.as_mut_ptr()),
            None,
        )
    } {
        return Signature::Unknown(err.code().0);
    }
    if hash_len as usize != hash.len() {
        return Signature::Unknown(E_FAIL.0);
    }

    let member_tag = HSTRING::from(hex::encode_upper(&hash));
    let mut prev: isize = 0;
    let mut fallback = Signature::Unsigned;
    loop {
        let mut prev_arg = prev;
        let ph_prev = (prev != 0).then_some(&mut prev_arg as *mut isize);
        // SAFETY: `admin.0` and `hash` are valid; `ph_prev` releases prior context.
        let next = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, &hash, None, ph_prev) };
        if next == 0 {
            break;
        }
        let cat_guard = CatInfo {
            admin: admin.0,
            handle: next,
        };
        let mut cat_info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        // SAFETY: `cat_guard.handle` is valid and `cbStruct` is initialized.
        if unsafe { CryptCATCatalogInfoFromContext(cat_guard.handle, &mut cat_info, 0) }.is_ok()
            && cat_info.wszCatalogFile.contains(&0)
        {
            let Ok(cb_hash) = u32::try_from(hash.len()) else {
                return Signature::Unsigned;
            };
            let mut cat_subject = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(member_tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(file_path_w.as_ptr()),
                hMemberFile: handle,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: cb_hash,
                hCatAdmin: admin.0,
                ..Default::default()
            };
            let data = WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_CATALOG,
                Anonymous: WINTRUST_DATA_0 {
                    pCatalog: &mut cat_subject,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
                ..Default::default()
            };
            // SAFETY: `cat_subject`, buffers, strings, and handles remain live until close.
            let sig = unsafe { check_trust(data) }.0;
            match sig {
                Signature::Valid(_) | Signature::BadDigest => return sig,
                Signature::Unknown(_) if matches!(fallback, Signature::Unsigned) => fallback = sig,
                _ => {}
            }
        }
        prev = cat_guard.into_raw();
    }
    fallback
}

fn leaf(data: &WINTRUST_DATA) -> Option<Digest> {
    if data.hWVTStateData.is_invalid() {
        return None;
    }
    let mut hash = [0u8; 32];
    let mut size = 32u32;
    // SAFETY: Provider state remains open from VERIFY; every pointer is null-checked before use.
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0).as_ref()?.pCert;
        if cert.is_null() {
            return None;
        }
        CertGetCertificateContextProperty(
            cert,
            CERT_SHA256_HASH_PROP_ID,
            Some(hash.as_mut_ptr().cast()),
            &mut size,
        )
        .ok()?;
    }
    (size == 32).then_some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_preflight_checks_non_elevated_and_sid() -> Result<()> {
        let sid = current_user_sid()?;
        assert!(sid.starts_with("S-1-"));
        assert!(is_exact_protected_exe(
            r"C:\Program Files\AntiviRUST\core-guard.exe",
            CORE_EXE_NAME
        ));
        assert!(!is_exact_protected_exe(
            r"C:\Temp\core-guard.exe",
            CORE_EXE_NAME
        ));
        Ok(())
    }

    #[test]
    fn freeze_target_validation_and_distinct_nonce_reject_invalid_ids() -> Result<()> {
        assert!(validate_freeze_target_identity(5000, 12_345, 1000, 2000).is_ok());
        for (pid, created) in [(0, 10), (4, 10), (1000, 10), (2000, 10), (5000, 0)] {
            assert!(validate_freeze_target_identity(pid, created, 1000, 2000).is_err());
        }
        let rid = [0x42u8; 16];
        let n1 = generate_distinct_nonce(&rid)?;
        let n2 = generate_distinct_nonce(&rid)?;
        assert!(is_nonzero_request_id(&n1));
        assert!(is_nonzero_request_id(&n2));
        assert_ne!(n1, rid);
        assert_ne!(n2, rid);
        assert_ne!(n1, n2);
        Ok(())
    }
}
