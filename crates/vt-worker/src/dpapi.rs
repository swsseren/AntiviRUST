use std::{
    ffi::c_void,
    fmt,
    fs::OpenOptions,
    io::{Read, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf},
    sync::atomic::{Ordering, compiler_fence},
};

use anyhow::{Context, Result, bail, ensure};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
            FileDispositionInfo, FileRenameInfo, GetDriveTypeW, GetFileType,
            GetFinalPathNameByHandleW, SetFileInformationByHandle,
        },
        System::{
            Console::{
                CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
                SetConsoleMode,
            },
            WindowsProgramming::DRIVE_FIXED,
        },
    },
    core::{HSTRING, PCWSTR},
};

const DPAPI_ENTROPY: &[u8] = b"AntiviRUST.VT.ApiKey.v2";
const MAX_KEY_LEN: usize = 256;
const MIN_KEY_LEN: usize = 16;
const MAX_KEY_BLOB_BYTES: usize = 16_384;
const FILE_READ_ATTRIBUTES_ACCESS: u32 = 0x0080;
const FILE_RW_DELETE_ACCESS: u32 = 0x8000_0000 | 0x4000_0000 | 0x0001_0000;
const MAX_TEMP_CREATE_ATTEMPTS: usize = 8;
// Win32 FILE_RENAME_INFO layout: DWORD flags/ReplaceIfExists, HANDLE RootDirectory,
// DWORD FileNameLength, followed immediately by UTF-16LE FileName bytes.
const RENAME_OFFSET_FLAGS: usize = 0;
const RENAME_OFFSET_ROOT_DIR: usize = size_of::<usize>();
const RENAME_OFFSET_NAME_LEN: usize = size_of::<usize>() * 2;
const RENAME_OFFSET_FILE_NAME: usize = RENAME_OFFSET_NAME_LEN + size_of::<u32>();
const RENAME_MIN_STRUCT_SIZE: usize =
    (RENAME_OFFSET_FILE_NAME + size_of::<u16>()).next_multiple_of(size_of::<usize>());
pub(crate) const DISALLOWED_ATTRS: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;

struct TempKeyGuard {
    file: Option<std::fs::File>,
    committed: bool,
}

impl Drop for TempKeyGuard {
    fn drop(&mut self) {
        if !self.committed
            && let Some(file) = self.file.take()
        {
            mark_handle_delete_on_close(&file);
            drop(file);
        }
    }
}

pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid mutable reference to an initialized byte inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_u16(buf: &mut [u16]) {
    for w in buf {
        // SAFETY: `w` is a valid mutable reference to an initialized u16 inside `buf`.
        unsafe { std::ptr::write_volatile(w, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        let mut s = Self { inner: bytes };
        if let Err(err) = validate_api_key(&s.inner) {
            zeroize_bytes(&mut s.inner);
            return Err(err);
        }
        Ok(s)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.inner
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.inner);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

struct OwnedCryptBuffer(*mut u8, usize);

impl Drop for OwnedCryptBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            if self.1 > 0 {
                // SAFETY: `self.0` points to `self.1` valid writable bytes allocated by DPAPI.
                let slice = unsafe { std::slice::from_raw_parts_mut(self.0, self.1) };
                zeroize_bytes(slice);
            }
            // SAFETY: `self.0` was allocated by CryptProtectData / CryptUnprotectData via LocalAlloc.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.cast()))) };
        }
    }
}

struct ConsoleModeGuard {
    handle: windows::Win32::Foundation::HANDLE,
    original: CONSOLE_MODE,
}

impl Drop for ConsoleModeGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the original console mode on the inherited stdin handle.
        let _ = unsafe { SetConsoleMode(self.handle, self.original) };
    }
}

pub fn validate_api_key(bytes: &[u8]) -> Result<()> {
    ensure!(
        (MIN_KEY_LEN..=MAX_KEY_LEN).contains(&bytes.len()),
        "API key length must be between {MIN_KEY_LEN} and {MAX_KEY_LEN} bytes"
    );
    ensure!(
        bytes.iter().all(|&b| (0x21..=0x7e).contains(&b)),
        "API key must contain only printable non-space ASCII characters"
    );
    Ok(())
}

pub fn looks_like_plaintext_key(blob: &[u8], secret: &[u8]) -> bool {
    if secret.is_empty() {
        return false;
    }
    blob == secret || blob.windows(secret.len()).any(|w| w == secret)
}

pub fn read_hidden_console_key() -> Result<SecretBytes> {
    // SAFETY: Standard handle query requires no caller-owned buffers.
    let stdin_handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) }.context("GetStdHandle(stdin)")?;
    let mut original = CONSOLE_MODE::default();
    // SAFETY: `stdin_handle` is valid and `original` is a writable stack output.
    unsafe { GetConsoleMode(stdin_handle, &mut original) }
        .context("stdin must be an interactive console for hidden key entry")?;

    let hidden = CONSOLE_MODE(original.0 & !ENABLE_ECHO_INPUT.0);
    // SAFETY: Disabling echo on the interactive console handle with RAII restore.
    unsafe { SetConsoleMode(stdin_handle, hidden) }.context("disable console echo")?;
    let _guard = ConsoleModeGuard {
        handle: stdin_handle,
        original,
    };

    let _ = write!(
        std::io::stderr().lock(),
        "Enter VirusTotal API key (hidden): "
    );
    let _ = std::io::stderr().flush();

    let mut raw = Vec::with_capacity(MAX_KEY_LEN + 2);
    let mut byte = [0u8; 1];
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    loop {
        let n = match locked.read(&mut byte) {
            Ok(n) => n,
            Err(err) => {
                zeroize_bytes(&mut raw);
                zeroize_bytes(&mut byte);
                return Err(err).context("read console key input");
            }
        };
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        if byte[0] == b'\r' {
            continue;
        }
        if raw.len() >= MAX_KEY_LEN {
            zeroize_bytes(&mut raw);
            zeroize_bytes(&mut byte);
            bail!("API key input exceeded maximum length");
        }
        raw.push(byte[0]);
    }
    zeroize_bytes(&mut byte);
    let _ = writeln!(std::io::stderr().lock());
    SecretBytes::new(raw)
}

pub fn protect_user_dpapi(secret: &[u8]) -> Result<Vec<u8>> {
    validate_api_key(secret)?;
    let mut input_copy = secret.to_vec();
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input_copy.len()).context("secret too large")?,
        pbData: input_copy.as_mut_ptr(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy_copy.len()).context("entropy too large")?,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: Current-user DPAPI (no LOCAL_MACHINE flag), UI forbidden, all buffers live synchronously.
    let res = unsafe {
        CryptProtectData(
            &data_in,
            PCWSTR::null(),
            Some(&entropy),
            None::<*const c_void>,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    zeroize_bytes(&mut input_copy);
    zeroize_bytes(&mut entropy_copy);
    res.context("CryptProtectData")?;

    ensure!(
        !out.pbData.is_null() && (1..=MAX_KEY_BLOB_BYTES).contains(&(out.cbData as usize)),
        "DPAPI output buffer invalid"
    );
    let owned = OwnedCryptBuffer(out.pbData, out.cbData as usize);
    // SAFETY: `owned.0` holds `owned.1` valid bytes returned by CryptProtectData.
    let blob = unsafe { std::slice::from_raw_parts(owned.0, owned.1) }.to_vec();
    ensure!(
        !looks_like_plaintext_key(&blob, secret),
        "refusing plaintext key blob"
    );
    Ok(blob)
}

pub fn unprotect_user_dpapi(blob: &[u8]) -> Result<SecretBytes> {
    ensure!(
        (1..=MAX_KEY_BLOB_BYTES).contains(&blob.len()),
        "encrypted key blob size out of bounds"
    );
    let mut blob_copy = blob.to_vec();
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(blob_copy.len()).context("blob too large")?,
        pbData: blob_copy.as_mut_ptr(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy_copy.len()).context("entropy too large")?,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `data_in`, `entropy`, and `out` are live through CryptUnprotectData; UI forbidden.
    let res = unsafe {
        CryptUnprotectData(
            &data_in,
            None,
            Some(&entropy),
            None::<*const c_void>,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    zeroize_bytes(&mut blob_copy);
    zeroize_bytes(&mut entropy_copy);
    res.context("CryptUnprotectData")?;

    ensure!(
        !out.pbData.is_null() && (1..=MAX_KEY_LEN).contains(&(out.cbData as usize)),
        "decrypted key size out of bounds"
    );
    let owned = OwnedCryptBuffer(out.pbData, out.cbData as usize);
    // SAFETY: `owned.0` holds `owned.1` valid bytes returned by CryptUnprotectData.
    let plain = unsafe { std::slice::from_raw_parts(owned.0, owned.1) }.to_vec();
    SecretBytes::new(plain)
}

pub fn validate_local_file_path(path: &Path, must_exist: bool) -> Result<()> {
    let s = path.to_str().context("non-Unicode path")?;
    let b = s.as_bytes();
    ensure!(
        b.len() >= 4
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && b[2] == b'\\'
            && !s[2..].contains([':', '/', '\0'])
            && !b.iter().any(|&ch| ch < 0x20)
            && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "strict absolute local path required"
    );
    let root = format!("{}:\\", b[0].to_ascii_uppercase() as char);
    let drive_w = HSTRING::from(root.as_str());
    // SAFETY: `drive_w` is a live NUL-terminated UTF-16 drive root.
    let drive_type = unsafe { GetDriveTypeW(&drive_w) };
    ensure!(drive_type == DRIVE_FIXED, "fixed local drive required");

    let mut partial = PathBuf::from(&root);
    for comp in path.components() {
        if let Component::Normal(name) = comp {
            partial.push(name);
            if std::fs::symlink_metadata(&partial).is_ok() || must_exist || partial != path {
                let meta = std::fs::symlink_metadata(&partial)
                    .with_context(|| format!("inspect path component {}", partial.display()))?;
                ensure!(
                    meta.file_attributes() & DISALLOWED_ATTRS == 0,
                    "reparse or offline path rejected"
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn check_regular_file_attrs(is_file: bool, attrs: u32) -> Result<()> {
    ensure!(
        is_file && attrs & DISALLOWED_ATTRS == 0,
        "regular non-reparse local file required"
    );
    Ok(())
}

pub(crate) fn validate_local_leaf_name(path: &Path) -> Result<&str> {
    let raw = path.to_str().context("invalid local filename")?;
    let bytes = raw.as_bytes();
    ensure!(
        bytes.len() >= 4
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && !raw[2..].contains([':', '/', '\0'])
            && !bytes.iter().any(|&ch| ch < 0x20),
        "invalid local filename"
    );
    for seg in raw[3..].split('\\') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "invalid local filename"
        );
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid local filename")?;
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.ends_with(['.', ' '])
            && !name.contains(['/', '\\', ':', '\0'])
            && !name.bytes().any(|b| b < 0x20),
        "invalid local filename"
    );
    Ok(name)
}

fn unique_temp_name(file_name: &str, pid: u32, nonce: &[u8; 16]) -> String {
    format!(".{file_name}.tmp.{pid}.{}", shared::format_hex_lower(nonce))
}

fn ensure_target_absent(probe: std::result::Result<(), std::io::ErrorKind>) -> Result<()> {
    match probe {
        Ok(()) => bail!("key file target already exists; refusing to overwrite"),
        Err(std::io::ErrorKind::NotFound) => Ok(()),
        Err(kind) => bail!("failed to inspect key file target ({kind:?})"),
    }
}

fn build_rename_info_buffer(target: &Path) -> Result<(Vec<u64>, u32)> {
    let target_str = target.to_str().context("non-Unicode rename target")?;
    let utf16: Vec<u16> = target_str.encode_utf16().collect();
    ensure!(
        !utf16.is_empty() && !utf16.contains(&0),
        "invalid rename target"
    );
    let name_bytes = utf16
        .len()
        .checked_mul(size_of::<u16>())
        .context("rename target byte length overflow")?;
    let name_bytes_u32 = u32::try_from(name_bytes).context("rename target too long")?;
    let alloc_bytes = RENAME_OFFSET_FILE_NAME
        .checked_add(name_bytes)
        .and_then(|n| n.checked_add(size_of::<u16>()))
        .context("rename info allocation overflow")?;
    let info_bytes = RENAME_OFFSET_FILE_NAME
        .checked_add(name_bytes)
        .context("rename info size overflow")?
        .max(RENAME_MIN_STRUCT_SIZE);
    let info_size_u32 = u32::try_from(info_bytes).context("rename info too large")?;
    let mut buf = vec![0u64; alloc_bytes.div_ceil(size_of::<u64>())];
    let base = buf.as_mut_ptr().cast::<u8>();
    let zero_flags = 0u32.to_ne_bytes();
    let null_root = 0usize.to_ne_bytes();
    let len_bytes = name_bytes_u32.to_ne_bytes();
    // SAFETY: `buf` is zero-initialized and covers all fixed offsets + `name_bytes` + trailing NUL.
    unsafe {
        std::ptr::copy_nonoverlapping(
            zero_flags.as_ptr(),
            base.add(RENAME_OFFSET_FLAGS),
            zero_flags.len(),
        );
        std::ptr::copy_nonoverlapping(
            null_root.as_ptr(),
            base.add(RENAME_OFFSET_ROOT_DIR),
            null_root.len(),
        );
        std::ptr::copy_nonoverlapping(
            len_bytes.as_ptr(),
            base.add(RENAME_OFFSET_NAME_LEN),
            len_bytes.len(),
        );
        std::ptr::copy_nonoverlapping(
            utf16.as_ptr().cast::<u8>(),
            base.add(RENAME_OFFSET_FILE_NAME),
            name_bytes,
        );
    }
    Ok((buf, info_size_u32))
}

fn mark_handle_delete_on_close(file: &std::fs::File) {
    // Win32 FILE_DISPOSITION_INFO is a single BOOLEAN byte (TRUE = 1).
    let delete_flag: u8 = 1;
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is open with DELETE access and `delete_flag` matches FILE_DISPOSITION_INFO.
    let _ = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            std::ptr::from_ref(&delete_flag).cast(),
            size_of::<u8>() as u32,
        )
    };
}

fn publish_handle_no_replace(file: &std::fs::File, final_target: &Path) -> Result<()> {
    let (buf, info_size) = build_rename_info_buffer(final_target)?;
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is open with DELETE access; `buf` holds a valid FILE_RENAME_INFO with
    // ReplaceIfExists=0 and RootDirectory=NULL and stays live for the duration of this call.
    unsafe { SetFileInformationByHandle(handle, FileRenameInfo, buf.as_ptr().cast(), info_size) }
        .context("commit encrypted key file without overwriting")
}

fn normalize_final_local_path(file: &std::fs::File, expected: &Path) -> Result<PathBuf> {
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is an open file or directory handle owned by `file`.
    let file_type = unsafe { GetFileType(handle) };
    ensure!(file_type == FILE_TYPE_DISK, "disk entry required");
    let mut buf = vec![0u16; 512];
    // SAFETY: `handle` is open and `buf` is a writable UTF-16 slice.
    let mut len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
    ensure!(len != 0, "GetFinalPathNameByHandleW failed");
    if len as usize >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: `buf` was resized to hold the full normalized path plus NUL.
        len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
        ensure!(
            len != 0 && (len as usize) < buf.len(),
            "GetFinalPathNameByHandleW retry failed"
        );
    }
    let raw = String::from_utf16(&buf[..len as usize]).context("decode final path")?;
    let final_str = raw
        .strip_prefix(r"\\?\")
        .filter(|p| !p.starts_with(r"UNC\"))
        .context("non-local final path")?;
    let expected_str = expected.to_str().context("non-Unicode expected path")?;
    ensure!(
        final_str.eq_ignore_ascii_case(expected_str),
        "opened file resolved to an unexpected final path"
    );
    Ok(PathBuf::from(final_str))
}

pub(crate) fn verify_open_disk_handle(file: &std::fs::File, expected: &Path) -> Result<()> {
    let meta = file.metadata().context("open file metadata")?;
    check_regular_file_attrs(meta.is_file(), meta.file_attributes())?;
    let _ = normalize_final_local_path(file, expected)?;
    Ok(())
}

pub(crate) fn open_and_verify_disk_dir(dir: &Path) -> Result<(std::fs::File, PathBuf)> {
    // Share read/write only (no FILE_SHARE_DELETE) so the parent directory cannot be swapped or removed.
    let dir_file = OpenOptions::new()
        .read(true)
        .access_mode(FILE_READ_ATTRIBUTES_ACCESS)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(dir)
        .with_context(|| format!("open directory {}", dir.display()))?;
    let meta = dir_file.metadata().context("open directory metadata")?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & DISALLOWED_ATTRS == 0,
        "regular non-reparse local directory required"
    );
    let final_dir = normalize_final_local_path(&dir_file, dir)?;
    Ok((dir_file, final_dir))
}

pub(crate) fn verify_existing_regular_local_file(path: &Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("inspect {}", path.display())),
    };
    check_regular_file_attrs(meta.is_file(), meta.file_attributes())?;
    let file = OpenOptions::new()
        .read(true)
        .access_mode(FILE_READ_ATTRIBUTES_ACCESS)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .with_context(|| format!("open existing file {}", path.display()))?;
    verify_open_disk_handle(&file, path)
}

pub fn save_encrypted_key(path: &Path, secret: &SecretBytes) -> Result<()> {
    validate_local_file_path(path, false)?;
    let file_name = validate_local_leaf_name(path)?;
    let parent = path
        .parent()
        .context("key file requires parent directory")?;
    let (_parent_guard, final_parent) = open_and_verify_disk_dir(parent)?;
    let final_target = final_parent.join(file_name);
    let probe = std::fs::symlink_metadata(&final_target)
        .map(|_| ())
        .map_err(|e| e.kind());
    ensure_target_absent(probe)?;

    let blob = protect_user_dpapi(secret.as_bytes())?;
    ensure!(
        !looks_like_plaintext_key(&blob, secret.as_bytes()),
        "DPAPI output contains plaintext key"
    );

    let mut created = None;
    for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let nonce = crate::peer_auth::generate_distinct_nonce(&[0u8; 16])?;
        let tmp_path = final_parent.join(unique_temp_name(file_name, std::process::id(), &nonce));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .access_mode(FILE_RW_DELETE_ACCESS)
            .share_mode(0)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&tmp_path)
        {
            Ok(file) => {
                created = Some((file, tmp_path));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err).context("create temporary key file"),
        }
    }
    let (tmp, tmp_path) = created.context("failed to create unique temporary key file")?;
    let mut guard = TempKeyGuard {
        file: Some(tmp),
        committed: false,
    };
    let Some(tmp_file) = guard.file.as_mut() else {
        bail!("temporary key handle missing");
    };
    verify_open_disk_handle(tmp_file, &tmp_path)?;
    tmp_file
        .write_all(&blob)
        .context("write encrypted key blob")?;
    tmp_file.sync_all().context("sync encrypted key blob")?;
    publish_handle_no_replace(tmp_file, &final_target)?;
    guard.committed = true;
    Ok(())
}

pub fn load_encrypted_key(path: &Path) -> Result<SecretBytes> {
    validate_local_file_path(path, true)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .context("open encrypted key file")?;
    verify_open_disk_handle(&file, path)?;
    let meta = file.metadata().context("key file metadata")?;
    ensure!(
        (1..=MAX_KEY_BLOB_BYTES as u64).contains(&meta.len()),
        "invalid encrypted key file"
    );
    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut bounded = file.take((MAX_KEY_BLOB_BYTES + 1) as u64);
    bounded
        .read_to_end(&mut buf)
        .context("read encrypted key")?;
    ensure!(buf.len() <= MAX_KEY_BLOB_BYTES, "encrypted key too large");
    unprotect_user_dpapi(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redacts_debug_and_rejects_bad_keys() -> Result<()> {
        assert!(SecretBytes::new(b"short".to_vec()).is_err());
        assert!(SecretBytes::new(b"has space inside key 1234".to_vec()).is_err());
        assert!(SecretBytes::new(b"key_with_newline\n12345".to_vec()).is_err());

        let secret = SecretBytes::new(b"0123456789abcdef0123456789abcdef".to_vec())?;
        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert!(looks_like_plaintext_key(
            secret.as_bytes(),
            secret.as_bytes()
        ));
        Ok(())
    }

    #[test]
    fn zeroize_clears_buffer() {
        let mut data = vec![0x5au8; 32];
        zeroize_bytes(&mut data);
        assert!(data.iter().all(|&b| b == 0));

        let mut wide = vec![0x1234u16; 16];
        zeroize_u16(&mut wide);
        assert!(wide.iter().all(|&w| w == 0));
    }

    #[test]
    fn dpapi_roundtrip_hides_plaintext() -> Result<()> {
        let sample = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let secret = SecretBytes::new(sample.to_vec())?;
        let blob = protect_user_dpapi(secret.as_bytes())?;
        assert!(!looks_like_plaintext_key(&blob, sample));
        let recovered = unprotect_user_dpapi(&blob)?;
        assert_eq!(recovered.as_bytes(), sample);
        Ok(())
    }

    #[test]
    fn rejects_unc_relative_and_ads_key_paths() {
        for bad in [
            r"relative\key.bin",
            r"\\server\share\key.bin",
            r"C:\tmp\key.bin:ads",
            r"C:\tmp\..\key.bin",
            r"C:/tmp/key.bin",
        ] {
            assert!(validate_local_file_path(Path::new(bad), false).is_err());
        }
    }

    #[test]
    fn temp_name_leaf_target_and_attr_guards_fail_closed() -> Result<()> {
        let n1 = [0x01u8; 16];
        let n2 = [0x02u8; 16];
        let t1 = unique_temp_name("vt.key", 4242, &n1);
        let t2 = unique_temp_name("vt.key", 4242, &n2);
        assert_ne!(t1, t2);
        assert!(t1.starts_with(".vt.key.tmp.4242."));
        assert_eq!(t1.len(), ".vt.key.tmp.4242.".len() + 32);

        for (good, expected_leaf) in [
            (r"C:\dir\vt.key", "vt.key"),
            (r"C:\vt.key", "vt.key"),
            (r"c:\Program Files\AntiviRUST\worker.db", "worker.db"),
            (r"D:\data\sub\.vt.key", ".vt.key"),
            (r"C:\dir\dosya adı.key", "dosya adı.key"),
            (r"C:\dir\şifre.key", "şifre.key"),
        ] {
            assert_eq!(
                validate_local_leaf_name(Path::new(good))?,
                expected_leaf,
                "good: {good:?}"
            );
        }
        for bad in [
            "",
            ".",
            "..",
            "bad.",
            "bad ",
            "bad:ads",
            "bad\nname",
            "a/b",
            r"a\b",
            r"a/b\c",
            r"a\b/c",
            r"relative\vt.key",
            "vt.key",
            "C:vt.key",
            r"C:dir\vt.key",
            r"\\server\share\vt.key",
            r"\\?\C:\dir\vt.key",
            "C:/dir/vt.key",
            r"C:\dir/vt.key",
            r"C:/dir\vt.key",
            r"C:\dir\sub/vt.key",
            r"C:\dir\..\vt.key",
            r"C:\dir\..",
            r"C:\dir\.\vt.key",
            r"C:\dir\.",
            r"..\vt.key",
            "../vt.key",
            r".\vt.key",
            "./vt.key",
            r"C:\",
            r"C:\dir\",
            r"C:\dir\vt.key\",
            r"C:\dir\vt.key/",
            r"C:\dir\\vt.key",
            r"C:\\dir\vt.key",
            r"C:\dir\vt.key:ads",
            r"C:\dir\vt.key:ads:$DATA",
            r"C:\dir:ads\vt.key",
            r"C:\dir\bad.",
            r"C:\dir\bad ",
            "C:\\dir\\bad\nname",
            "C:\\dir\\bad\0name",
        ] {
            assert!(
                validate_local_leaf_name(Path::new(bad)).is_err(),
                "bad: {bad:?}"
            );
        }

        assert!(ensure_target_absent(Err(std::io::ErrorKind::NotFound)).is_ok());
        assert!(ensure_target_absent(Ok(())).is_err());
        assert!(ensure_target_absent(Err(std::io::ErrorKind::PermissionDenied)).is_err());

        assert!(check_regular_file_attrs(true, 0x20).is_ok());
        assert!(check_regular_file_attrs(false, 0x10).is_err());
        for bad_attr in [
            FILE_ATTRIBUTE_REPARSE_POINT.0,
            FILE_ATTRIBUTE_OFFLINE.0,
            FILE_ATTRIBUTE_RECALL_ON_OPEN.0,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0,
        ] {
            assert!(check_regular_file_attrs(true, bad_attr).is_err());
        }
        Ok(())
    }

    #[test]
    fn rename_and_disposition_info_abi_layout_disables_replace() -> Result<()> {
        assert_eq!(size_of::<u8>(), 1);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(RENAME_OFFSET_FLAGS, 0);
            assert_eq!(RENAME_OFFSET_ROOT_DIR, 8);
            assert_eq!(RENAME_OFFSET_NAME_LEN, 16);
            assert_eq!(RENAME_OFFSET_FILE_NAME, 20);
            assert_eq!(RENAME_MIN_STRUCT_SIZE, 24);
        }
        let target = Path::new(r"C:\AntiviRUST\vt.key");
        let expected_utf16: Vec<u16> = r"C:\AntiviRUST\vt.key".encode_utf16().collect();
        let (buf, info_size) = build_rename_info_buffer(target)?;
        let raw_len = buf.len() * size_of::<u64>();
        assert!(raw_len >= RENAME_OFFSET_FILE_NAME + expected_utf16.len() * 2 + 2);
        assert!(info_size as usize >= RENAME_OFFSET_FILE_NAME + expected_utf16.len() * 2);
        // SAFETY: `buf` holds `raw_len` initialized bytes covering all inspected offsets.
        unsafe {
            let raw = buf.as_ptr().cast::<u8>();
            let flags = std::ptr::read_unaligned(raw.add(RENAME_OFFSET_FLAGS).cast::<u32>());
            let root = std::ptr::read_unaligned(raw.add(RENAME_OFFSET_ROOT_DIR).cast::<usize>());
            let name_len = std::ptr::read_unaligned(raw.add(RENAME_OFFSET_NAME_LEN).cast::<u32>());
            assert_eq!(flags, 0);
            assert_eq!(root, 0);
            assert_eq!(name_len as usize, expected_utf16.len() * 2);
            let name_ptr = raw.add(RENAME_OFFSET_FILE_NAME);
            let mut decoded = Vec::with_capacity(expected_utf16.len());
            for i in 0..expected_utf16.len() {
                let lo = *name_ptr.add(i * 2);
                let hi = *name_ptr.add(i * 2 + 1);
                decoded.push(u16::from_le_bytes([lo, hi]));
            }
            assert_eq!(decoded, expected_utf16);
            assert_eq!(*name_ptr.add(expected_utf16.len() * 2), 0);
            assert_eq!(*name_ptr.add(expected_utf16.len() * 2 + 1), 0);
        }
        assert!(build_rename_info_buffer(Path::new("")).is_err());
        assert!(build_rename_info_buffer(Path::new("a\0b")).is_err());
        Ok(())
    }
}
