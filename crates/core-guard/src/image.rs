use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read, Seek},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf},
};

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use windows::{
    Win32::{
        Foundation::*,
        Security::{
            Cryptography::{Catalog::*, *},
            WinTrust::*,
        },
        Storage::FileSystem::*,
        System::WindowsProgramming::DRIVE_FIXED,
    },
    core::{HSTRING, PCWSTR},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Signature {
    Valid(shared::Digest),
    BadDigest,
    Unsigned,
    Unknown(i32),
}

impl Signature {
    pub fn label(&self) -> String {
        match self {
            Self::Valid(h) => format!("valid:{}", hex::encode(h)),
            Self::BadDigest => "bad_digest".into(),
            Self::Unsigned => "unsigned".into(),
            Self::Unknown(code) => format!("unverified:{code:#x}"),
        }
    }
}

#[derive(Debug)]
pub struct Image {
    pub hash: shared::Digest,
    pub signature: Signature,
    pub known_code: bool,
}

pub(crate) const DISALLOWED_ATTRS: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;

pub fn local(path: &Path) -> Result<()> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("invalid Unicode"))?;
    let b = s.as_bytes();
    ensure!(
        b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/')
            && !s[2..].contains([':', '\0']),
        "absolute local path required"
    );
    let root = format!("{}:\\", b[0].to_ascii_uppercase() as char);
    let drive = HSTRING::from(root.as_str());
    ensure!(
        // SAFETY: `drive` is a live NUL-terminated drive root string.
        unsafe { GetDriveTypeW(&drive) } == DRIVE_FIXED,
        "fixed drive required"
    );
    ensure!(
        !path.components().any(|c| matches!(c, Component::ParentDir)),
        "parent traversal"
    );
    let mut part = PathBuf::from(&root);
    for c in path.components() {
        if let Component::Normal(name) = c {
            part.push(name);
            let flags = part.symlink_metadata()?.file_attributes();
            ensure!(flags & DISALLOWED_ATTRS == 0, "offline or reparse path");
        }
    }
    Ok(())
}

pub(crate) fn final_local_path(file: &File) -> Result<PathBuf> {
    let handle = HANDLE(file.as_raw_handle());
    let mut buf = vec![0u16; 512];
    // SAFETY: `handle` is an open file handle and `buf` is a writable UTF-16 slice.
    let mut len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
    if len == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if len as usize >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: `handle` is open and `buf` was resized to hold the full path plus NUL.
        len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
        if len == 0 || len as usize >= buf.len() {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let raw = String::from_utf16(&buf[..len as usize])?;
    let stripped = raw
        .strip_prefix(r"\\?\")
        .filter(|p| !p.starts_with(r"UNC\"))
        .ok_or_else(|| anyhow::anyhow!("non-local or network final path"))?;
    let wide_final = HSTRING::from(stripped);
    let mut volume = vec![0u16; stripped.encode_utf16().count() + 2];
    // SAFETY: `wide_final` is NUL-terminated and `volume` is a writable UTF-16 buffer.
    unsafe { GetVolumePathNameW(&wide_final, &mut volume)? };
    ensure!(volume.contains(&0), "unterminated volume path");
    ensure!(
        // SAFETY: `volume` is NUL-terminated as verified above.
        unsafe { GetDriveTypeW(PCWSTR(volume.as_ptr())) } == DRIVE_FIXED,
        "fixed local volume required"
    );
    let final_path = PathBuf::from(stripped);
    local(&final_path)?;
    Ok(final_path)
}

pub fn inspect(path: &Path) -> Result<Image> {
    inspect_bounded(path, u64::MAX)
}

pub fn inspect_bounded(path: &Path, max_bytes: u64) -> Result<Image> {
    local(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let handle = HANDLE(file.as_raw_handle());
    ensure!(
        // SAFETY: `handle` is an open file handle owned by `file`.
        unsafe { GetFileType(handle) } == FILE_TYPE_DISK,
        "disk file required"
    );
    let meta = file.metadata()?;
    ensure!(meta.len() <= max_bytes, "file exceeds inspection limit");
    ensure!(
        meta.is_file() && meta.file_attributes() & DISALLOWED_ATTRS == 0,
        "regular local file required"
    );
    let final_path = final_local_path(&file)?;
    ensure!(
        path == final_path
            || path
                .as_os_str()
                .eq_ignore_ascii_case(final_path.as_os_str()),
        "path changed or resolved through an alias"
    );
    let hash = stream(&file)?;
    let known_code = crate::indicator::matches(&mut file, meta.len())?;
    file.rewind()?;
    let signature = verify(&file, &final_path);
    if known_code {
        crate::log(
            "grenam_code_match",
            serde_json::json!({
                "severity": "red",
                "path": final_path,
                "sha256": hex::encode(hash),
                "text_sha256": crate::indicator::TEXT_SHA256,
                "signature": signature.label(),
            }),
        );
    }
    Ok(Image {
        hash,
        signature,
        known_code,
    })
}

fn stream(input: impl Read) -> Result<shared::Digest> {
    let mut reader = BufReader::with_capacity(65536, input);
    let mut hash = Sha256::new();
    std::io::copy(&mut reader, &mut hash)?;
    Ok(hash.finalize().into())
}

// Keep provider state inside one call. No pointer may escape its subject.
//
// SAFETY: callers must supply a valid tagged union and keep the subject,
// referenced strings, buffers, file and catalog handles live until return.
unsafe fn check_trust(mut data: WINTRUST_DATA) -> (Signature, i32) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut run = |d: &mut WINTRUST_DATA| {
        // SAFETY: the caller guarantees the subject lifetime for both actions.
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

struct CatAdmin(isize);

impl Drop for CatAdmin {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was acquired from `CryptCATAdminAcquireContext2` and not yet released.
            unsafe {
                let _ = CryptCATAdminReleaseContext(self.0, 0);
            }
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
            // SAFETY: `self.admin` and `self.handle` are live handles from `CryptCATAdminEnumCatalogFromHash`.
            unsafe {
                let _ = CryptCATAdminReleaseCatalogContext(self.admin, self.handle, 0);
            }
        }
    }
}

pub(crate) fn verify_open_file(file: &File, path: &Path) -> Signature {
    verify(file, path)
}

fn verify(file: &File, path: &Path) -> Signature {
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
    // SAFETY: subject, file and name remain live through verification and close.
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
    // SAFETY: `raw_admin` is a valid out-pointer and `DRIVER_ACTION_VERIFY` / `BCRYPT_SHA256_ALGORITHM` are static.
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
    // SAFETY: `admin.0` and `handle` are valid; `None` queries the required SHA-256 hash size.
    if let Err(err) =
        // SAFETY: The open handles and writable length are valid for this size query.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(admin.0, handle, &mut hash_len, None, None)
        }
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Signature::Unknown(err.code().0);
    }
    if hash_len != 32 {
        return Signature::Unknown(E_FAIL.0);
    }
    let mut hash = vec![0u8; hash_len as usize];
    // SAFETY: `admin.0` and `handle` are valid, and `hash` has capacity `hash_len` bytes.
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
        // SAFETY: `admin.0` and `hash` are valid; `ph_prev` transfers the prior context back for release.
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
        // SAFETY: `cat_guard.handle` is a valid catalog context and `cbStruct` is initialized.
        if unsafe { CryptCATCatalogInfoFromContext(cat_guard.handle, &mut cat_info, 0) }.is_ok()
            && cat_info.wszCatalogFile.contains(&0)
        {
            let sig = verify_catalog_entry(
                admin.0,
                &cat_info,
                &member_tag,
                file_path_w,
                handle,
                &mut hash,
            );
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

fn verify_catalog_entry(
    admin: isize,
    cat_info: &CATALOG_INFO,
    member_tag: &HSTRING,
    file_path_w: &HSTRING,
    handle: HANDLE,
    hash: &mut [u8],
) -> Signature {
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
        hCatAdmin: admin,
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
    // SAFETY: cat_subject and its buffers, strings and borrowed handles
    // remain live until both WinVerifyTrust calls have returned.
    unsafe { check_trust(data) }.0
}

fn leaf(data: &WINTRUST_DATA) -> Option<shared::Digest> {
    if data.hWVTStateData.is_invalid() {
        return None;
    }
    let mut hash = [0u8; 32];
    let mut size = 32u32;
    // SAFETY: Provider state from successful VERIFY remains open. Each borrowed
    // pointer is checked before use. Only the fixed-size digest escapes.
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

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Result<Self> {
            let dir =
                std::env::temp_dir().join(format!("core_guard_image_{tag}_{}", std::process::id()));
            std::fs::create_dir(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn known_digest() -> Result<()> {
        assert_eq!(
            hex::encode(stream(&b"abc"[..])?),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[test]
    fn reject_network_and_streams() {
        for p in [r"\\host\share\a.exe", r"C:\a.exe:stream", r"..\a.exe"] {
            assert!(local(Path::new(p)).is_err());
        }
    }

    #[test]
    fn inspect_unsigned_and_share_lock() -> Result<()> {
        let dir = TempDirGuard::new("unsigned")?;
        let exe_copy = dir.0.join("unsigned_test.exe");
        std::fs::copy(std::env::current_exe()?, &exe_copy)?;

        assert!(inspect_bounded(&exe_copy, 1).is_err());
        let inspected = inspect(&exe_copy)?;
        assert_eq!(inspected.hash, stream(&File::open(&exe_copy)?)?);
        assert_eq!(inspected.signature, Signature::Unsigned);
        assert_eq!(final_local_path(&File::open(&exe_copy)?)?, exe_copy);

        let non_pe = dir.0.join("sample.bin");
        std::fs::write(&non_pe, b"abc")?;
        let non_pe_img = inspect(&non_pe)?;
        assert_eq!(
            hex::encode(non_pe_img.hash),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(!matches!(non_pe_img.signature, Signature::Valid(_)));

        let locked = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&exe_copy)?;
        assert!(OpenOptions::new().write(true).open(&exe_copy).is_err());
        drop(locked);
        Ok(())
    }

    #[test]
    fn offline_windows_binary_check() -> Result<()> {
        let path = crate::policy::system_root().join(r"System32\find.exe");
        let clean = inspect(&path)?;
        assert!(matches!(clean.signature, Signature::Valid(_)));
        assert!(!clean.known_code);
        Ok(())
    }
}
