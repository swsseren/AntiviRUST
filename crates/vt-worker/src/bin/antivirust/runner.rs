use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io::{Read, Seek},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest as Sha2Digest, Sha256};
use shared::{
    CORE_EXE_NAME, Digest, MAX_PRIVILEGES_COUNT, check_standard_worker_token,
    is_exact_protected_exe,
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, LUID},
        Security::{
            GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
            LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, SE_PRIVILEGE_ENABLED, TOKEN_ELEVATION,
            TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY,
            TokenElevation, TokenIntegrityLevel, TokenPrivileges,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
            FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_TYPE_PIPE, GetDriveTypeW,
            GetFileType, GetFinalPathNameByHandleW, GetVolumePathNameW,
        },
        System::{
            Console::{GetStdHandle, STD_ERROR_HANDLE},
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject, TerminateJobObject,
            },
            LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
            Threading::{
                CREATE_NO_WINDOW, GetCurrentProcess, OpenProcessToken, ProcessDynamicCodePolicy,
                ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy,
                SetProcessMitigationPolicy,
            },
            WindowsProgramming::DRIVE_FIXED,
        },
    },
    core::{HSTRING, PCWSTR, PWSTR},
};

use super::model::{
    GuardMode, MAX_LINE_BYTES, ParsedEvent, is_bidi_or_zero_width, parse_guard_event_line,
    sanitize_display_text,
};

pub const MAX_STDOUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_STDERR_BYTES: usize = 16 * 1024;
pub const MAX_EVENTS_PER_RUN: usize = 2_000;
pub const MAX_GUARD_BINARY_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RUN_DURATION: Duration = Duration::from_secs(90);

const FILE_READ_ATTRIBUTES_ACCESS: u32 = 0x0080;
const MAX_TOKEN_INFO_BYTES: usize = 65_536;
const DISALLOWED_ATTRS: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;

const RESERVED_DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedHandle exclusively owns a valid Win32 handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct OwnedJob(usize);

impl OwnedJob {
    fn create_kill_on_close() -> Result<Self> {
        // SAFETY: Anonymous job object with default security attributes.
        let job = unsafe { CreateJobObjectW(None, None) }.context("CreateJobObjectW")?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `job` is valid and `info` matches JOBOBJECT_EXTENDED_LIMIT_INFORMATION size.
        if let Err(err) = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } {
            // SAFETY: `job` is owned and not yet transferred to OwnedJob.
            let _ = unsafe { CloseHandle(job) };
            return Err(err).context("SetInformationJobObject");
        }
        Ok(Self(job.0 as usize))
    }

    fn assign(&self, process_handle: HANDLE) -> Result<()> {
        let job = HANDLE(self.0 as *mut std::ffi::c_void);
        // SAFETY: `job` is a live job handle and `process_handle` is a live child process handle.
        unsafe { AssignProcessToJobObject(job, process_handle) }.context("AssignProcessToJobObject")
    }

    fn terminate(&self) {
        let job = HANDLE(self.0 as *mut std::ffi::c_void);
        if !job.is_invalid() {
            // SAFETY: Kernel job termination is thread-safe on a live owned job handle.
            let _ = unsafe { TerminateJobObject(job, 1) };
        }
    }
}

impl Drop for OwnedJob {
    fn drop(&mut self) {
        let job = HANDLE(self.0 as *mut std::ffi::c_void);
        if !job.is_invalid() {
            // SAFETY: OwnedJob exclusively owns this Win32 job object handle.
            let _ = unsafe { CloseHandle(job) };
        }
    }
}

pub fn ensure_standard_user_token() -> Result<()> {
    let mut raw_token = HANDLE::default();
    // SAFETY: Pseudo-handle targets the current process.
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
        "geçersiz TOKEN_ELEVATION boyutu"
    );
    let rid = query_token_integrity_rid(token.0)?;
    let privileges = query_token_privileges(token.0)?;
    let priv_refs: Vec<(&str, bool)> = privileges
        .iter()
        .map(|(name, enabled)| (name.as_str(), *enabled))
        .collect();
    check_standard_worker_token(info.TokenIsElevated != 0, rid, &priv_refs)
        .map_err(|e| anyhow::anyhow!("standart kullanıcı belirteci doğrulanamadı: {e:?}"))
}

pub fn lock_process_mitigations() -> Result<()> {
    // SAFETY: Documented DLL search flag takes no caller-owned storage.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .context("SetDefaultDllDirectories")?;
    let flags = 1u32;
    for policy in [
        ProcessDynamicCodePolicy,
        ProcessExtensionPointDisablePolicy,
        ProcessSignaturePolicy,
    ] {
        // SAFETY: Each selected policy reads exactly one aligned DWORD synchronously.
        unsafe {
            SetProcessMitigationPolicy(policy, std::ptr::from_ref(&flags).cast(), size_of::<u32>())
        }
        .with_context(|| format!("mitigation {policy:?}"))?;
    }
    Ok(())
}

pub fn is_stderr_piped() -> bool {
    // SAFETY: Standard handle query takes no caller-owned buffers.
    let Ok(handle) = (unsafe { GetStdHandle(STD_ERROR_HANDLE) }) else {
        return false;
    };
    if handle.is_invalid() {
        return false;
    }
    // SAFETY: `handle` is the live standard error handle reported by GetStdHandle.
    unsafe { GetFileType(handle) == FILE_TYPE_PIPE }
}

fn read_token_info_buf(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<(Vec<u64>, usize)> {
    let mut needed = 0u32;
    // SAFETY: Size probe passes None buffer with zero byte count.
    let first = unsafe { GetTokenInformation(token, class, None, 0, &mut needed) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(err).context("GetTokenInformation(size)");
    }
    let len = needed as usize;
    ensure!(
        (1..=MAX_TOKEN_INFO_BYTES).contains(&len),
        "belirteç bilgisi boyutu sınır dışı"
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
        "eksik TOKEN_MANDATORY_LABEL"
    );
    // SAFETY: `buf` is 8-byte aligned and contains at least TOKEN_MANDATORY_LABEL.
    let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    // SAFETY: `sid` points inside live `buf`.
    let sid_valid = unsafe { IsValidSid(sid) }.as_bool();
    ensure!(sid_valid, "geçersiz integrity SID");
    // SAFETY: `sid` passed IsValidSid.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    ensure!(!count_ptr.is_null(), "boş integrity count");
    // SAFETY: `count_ptr` is non-null.
    let count = unsafe { *count_ptr };
    ensure!(count > 0, "boş integrity SID");
    // SAFETY: `count - 1` is in range for validated `sid`.
    let rid_ptr = unsafe { GetSidSubAuthority(sid, u32::from(count - 1)) };
    ensure!(!rid_ptr.is_null(), "boş integrity RID");
    // SAFETY: `rid_ptr` is non-null.
    Ok(unsafe { *rid_ptr })
}

fn query_token_privileges(token: HANDLE) -> Result<Vec<(String, bool)>> {
    let (buf, byte_len) = read_token_info_buf(token, TokenPrivileges)?;
    ensure!(
        byte_len >= size_of::<u32>(),
        "eksik TOKEN_PRIVILEGES başlığı"
    );
    let base = buf.as_ptr().cast::<u8>();
    // SAFETY: `buf` is 8-byte aligned and holds at least a u32 count.
    let count = unsafe { std::ptr::read_unaligned(base.cast::<u32>()) } as usize;
    ensure!(count <= MAX_PRIVILEGES_COUNT, "ayrıcalık sayısı aşıldı");
    let offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
    let entry_size = size_of::<LUID_AND_ATTRIBUTES>();
    let needed = offset
        .checked_add(count.checked_mul(entry_size).context("ayrıcalık taşması")?)
        .context("ayrıcalık ofset taşması")?;
    ensure!(byte_len >= needed, "eksik TOKEN_PRIVILEGES girdisi");

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        // SAFETY: Bounds were verified against `byte_len`; unaligned read avoids alignment assumptions.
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
    // SAFETY: `luid` is live and `buf` holds `len` writable UTF-16 code units.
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
    ensure!(written > 0, "boş ayrıcalık adı");
    Ok(String::from_utf16_lossy(&buf[..written]))
}

pub fn validate_local_path_syntax(raw: &str) -> Result<String> {
    ensure!(!raw.is_empty(), "klasör yolu boş olamaz");
    ensure!(
        !raw.chars()
            .any(|c| c.is_control() || is_bidi_or_zero_width(c)),
        "yol kontrol veya gizli yön karakteri içeremez"
    );
    ensure!(
        !raw.starts_with(r"\\") && !raw.contains('/'),
        "UNC veya ileri eğik çizgi içeren yollar reddedilir"
    );
    let bytes = raw.as_bytes();
    ensure!(
        bytes.len() >= 4 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\',
        "yerel mutlak alt klasör yolu gerekli (ör. D:\\Klasor)"
    );
    let no_trail = raw.strip_suffix('\\').unwrap_or(raw);
    ensure!(
        no_trail.len() >= 4,
        "sürücü kökü doğrudan taranamaz; bir alt klasör seçin"
    );
    let rest = &no_trail[3..];
    ensure!(
        !rest.contains([':', '*', '?', '"', '<', '>', '|']),
        "yolda geçersiz veya ADS karakteri var"
    );
    for seg in rest.split('\\') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "yolda boş veya gezinme (..) bölümü olamaz"
        );
        ensure!(
            !seg.ends_with(['.', ' ']),
            "yol bölümü nokta veya boşlukla bitemez"
        );
        ensure!(!is_dos_short_name(seg), "8.3 kısa yol adları reddedilir");
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_lowercase();
        ensure!(
            !RESERVED_DEVICE_NAMES.contains(&stem.as_str()),
            "ayrılmış Windows aygıt adı reddedilir"
        );
    }
    Ok(no_trail.to_string())
}

fn is_dos_short_name(seg: &str) -> bool {
    let (stem, ext) = match seg.split_once('.') {
        Some((s, e)) => (s, Some(e)),
        None => (seg, None),
    };
    if stem.len() > 8 || ext.is_some_and(|e| e.len() > 3 || e.contains('.')) {
        return false;
    }
    let Some((prefix, digits)) = stem.rsplit_once('~') else {
        return false;
    };
    !prefix.is_empty()
        && !digits.is_empty()
        && digits.len() <= 4
        && digits.bytes().any(|b| b.is_ascii_digit())
        && digits.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check_fixed_drive_and_segments(normalized: &str) -> Result<()> {
    let drive_char = normalized
        .as_bytes()
        .first()
        .context("geçersiz sürücü")?
        .to_ascii_uppercase() as char;
    let root = format!("{drive_char}:\\");
    let root_w = HSTRING::from(root.as_str());
    // SAFETY: `root_w` is a live NUL-terminated drive root string.
    let dtype = unsafe { GetDriveTypeW(&root_w) };
    ensure!(
        dtype == DRIVE_FIXED,
        "yalnızca sabit yerel disk desteklenir"
    );

    let mut cur = PathBuf::from(&root);
    for seg in normalized[3..].split('\\') {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur)
            .with_context(|| format!("yol segmenti okunamadı: {}", cur.display()))?;
        ensure!(
            meta.file_attributes() & DISALLOWED_ATTRS == 0,
            "reparse/offline/bulut bağlantı segmenti reddedildi"
        );
    }
    Ok(())
}

fn final_local_path_for_file(file: &File) -> Result<PathBuf> {
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is an open handle owned by `file`.
    let file_type = unsafe { GetFileType(handle) };
    ensure!(file_type == FILE_TYPE_DISK, "disk nesnesi gerekli");
    let mut buf = vec![0u16; 512];
    // SAFETY: `handle` is open and `buf` is a writable UTF-16 slice.
    let mut len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
    ensure!(len != 0, "GetFinalPathNameByHandleW başarısız");
    if len as usize >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: `handle` is open and `buf` is resized to fit path + NUL.
        len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
        ensure!(
            len != 0 && (len as usize) < buf.len(),
            "GetFinalPathNameByHandleW yeniden boyutlandırma başarısız"
        );
    }
    let raw = String::from_utf16(&buf[..len as usize]).context("nihai yol UTF-16 hatası")?;
    let stripped = raw
        .strip_prefix(r"\\?\")
        .filter(|p| !p.starts_with(r"UNC\"))
        .context("ağ veya yerel olmayan nihai yol reddedildi")?;
    let wide_final = HSTRING::from(stripped);
    let mut volume = vec![0u16; stripped.encode_utf16().count() + 2];
    // SAFETY: `wide_final` is NUL-terminated and `volume` is writable.
    unsafe { GetVolumePathNameW(&wide_final, &mut volume) }.context("GetVolumePathNameW")?;
    ensure!(volume.contains(&0), "sonlanmayan birim yolu");
    // SAFETY: `volume` contains a NUL terminator as verified above.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(volume.as_ptr())) };
    ensure!(drive_type == DRIVE_FIXED, "nihai birim sabit disk değil");
    Ok(PathBuf::from(stripped))
}

pub fn validate_local_watch_dir(raw: &str) -> Result<PathBuf> {
    let normalized = validate_local_path_syntax(raw)?;
    check_fixed_drive_and_segments(&normalized)?;
    let path = PathBuf::from(&normalized);
    let dir_file = OpenOptions::new()
        .read(true)
        .access_mode(FILE_READ_ATTRIBUTES_ACCESS)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&path)
        .context("klasör açılamadı veya mevcut değil")?;
    let meta = dir_file
        .metadata()
        .context("klasör öznitelikleri okunamadı")?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & DISALLOWED_ATTRS == 0,
        "normal yerel klasör gerekli (reparse/offline reddedildi)"
    );
    let final_path = final_local_path_for_file(&dir_file)?;
    let final_str = final_path.to_str().context("geçersiz nihai yol")?;
    ensure!(
        final_str.eq_ignore_ascii_case(&normalized),
        "klasör farklı bir konuma/bağlantıya çözümlendi"
    );
    Ok(final_path)
}

pub fn build_allowlisted_args(mode: GuardMode, validated_dir: &Path) -> Result<Vec<OsString>> {
    let dir_str = validated_dir.to_str().context("geçersiz dizin")?;
    let clean = validate_local_path_syntax(dir_str)?;
    let flag = match mode {
        GuardMode::OnceWatch => "--once",
        GuardMode::RecoveryPlanWatch => "--recovery-plan",
    };
    Ok(vec![
        OsString::from(flag),
        OsString::from("--watch"),
        OsString::from(clean),
    ])
}

pub struct VerifiedSibling {
    pub path: PathBuf,
    pub parent: PathBuf,
    pub sha256: Digest,
    pub sha256_hex: String,
    pub trust_label: String,
    pub _read_lock: File,
}

pub fn verify_sibling_core_guard(session_pin: Option<&Digest>) -> Result<VerifiedSibling> {
    let self_exe = std::env::current_exe().context("current_exe alınamadı")?;
    let parent = self_exe
        .parent()
        .context("uygulama üst dizini yok")?
        .to_path_buf();
    let candidate = parent.join(CORE_EXE_NAME);
    let cand_str = candidate
        .to_str()
        .context("kardeş ikili yolu geçersiz Unicode")?;
    let normalized = validate_local_path_syntax(cand_str)?;
    check_fixed_drive_and_segments(&normalized)?;

    // Keep FILE_SHARE_READ lock held while spawning to prevent swap/rename TOCTOU.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&normalized)
        .context("kardeş core-guard.exe açılamadı")?;
    let meta = file
        .metadata()
        .context("core-guard.exe meta verisi okunamadı")?;
    ensure!(
        meta.is_file() && meta.file_attributes() & DISALLOWED_ATTRS == 0,
        "core-guard.exe normal yerel dosya değil"
    );
    ensure!(
        (1..=MAX_GUARD_BINARY_BYTES).contains(&meta.len()),
        "core-guard.exe boyutu geçersiz"
    );
    let final_path = final_local_path_for_file(&file)?;
    let final_str = final_path
        .to_str()
        .context("core-guard.exe nihai yolu geçersiz")?;
    ensure!(
        final_str.eq_ignore_ascii_case(&normalized),
        "core-guard.exe bağlantı üzerinden çözümlendi"
    );

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).context("core-guard.exe okunamadı")?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        ensure!(
            total <= MAX_GUARD_BINARY_BYTES,
            "core-guard.exe boyut sınırı"
        );
        hasher.update(&buf[..n]);
    }
    let sha256: Digest = hasher.finalize().into();
    file.rewind().context("core-guard.exe konum sıfırlama")?;

    if let Some(pin) = session_pin {
        ensure!(
            &sha256 == pin,
            "güvenlik hatası: core-guard.exe oturum sırasında değişti!"
        );
    }

    let trust_label = if is_exact_protected_exe(final_str, CORE_EXE_NAME) {
        "Korumalı kurulum yolu (oturum SHA-256 sabitli)".to_string()
    } else {
        "Geliştirme güven sınırı (imzasız olabilir; oturum SHA-256 sabitli)".to_string()
    };

    Ok(VerifiedSibling {
        sha256_hex: shared::format_hex_lower(&sha256),
        path: final_path,
        parent,
        sha256,
        trust_label,
        _read_lock: file,
    })
}

pub enum WorkerEvent {
    SiblingVerified {
        sha256: Digest,
        sha256_hex: String,
        trust_label: String,
    },
    Parsed(ParsedEvent),
    ParseWarning(String),
    Finished {
        cancelled: bool,
        error: Option<String>,
        truncated_stream: bool,
    },
}

pub struct ActiveRun {
    cancel: Arc<AtomicBool>,
    job: Arc<Mutex<Option<OwnedJob>>>,
    started_at: Instant,
    thread: Option<JoinHandle<()>>,
}

fn terminate_job(job_slot: &Mutex<Option<OwnedJob>>) {
    if let Ok(guard) = job_slot.lock()
        && let Some(j) = guard.as_ref()
    {
        j.terminate();
    }
}

impl ActiveRun {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
        terminate_job(&self.job);
    }

    pub fn timed_out(&self) -> bool {
        self.started_at.elapsed() >= MAX_RUN_DURATION
    }

    pub fn join(&mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }

    pub fn cancel_and_join(&mut self) {
        self.cancel();
        self.join();
    }
}

pub fn spawn_guard_run<F>(
    mode: GuardMode,
    validated_dir: PathBuf,
    session_pin: Option<Digest>,
    tx: mpsc::Sender<WorkerEvent>,
    notify_ui: F,
) -> ActiveRun
where
    F: Fn() + Send + 'static,
{
    let cancel = Arc::new(AtomicBool::new(false));
    let job_slot: Arc<Mutex<Option<OwnedJob>>> = Arc::new(Mutex::new(None));
    let cancel_bg = Arc::clone(&cancel);
    let job_bg = Arc::clone(&job_slot);

    let handle = thread::spawn(move || {
        let send = |ev: WorkerEvent| {
            let _ = tx.send(ev);
            notify_ui();
        };

        let result = run_guard_worker(
            mode,
            &validated_dir,
            session_pin.as_ref(),
            &cancel_bg,
            &job_bg,
            &send,
        );

        let cancelled = cancel_bg.load(Ordering::Acquire);
        match result {
            Ok(truncated) => send(WorkerEvent::Finished {
                cancelled,
                error: None,
                truncated_stream: truncated,
            }),
            Err(err) => send(WorkerEvent::Finished {
                cancelled,
                error: if cancelled {
                    None
                } else {
                    Some(err.to_string())
                },
                truncated_stream: false,
            }),
        }
    });

    ActiveRun {
        cancel,
        job: job_slot,
        started_at: Instant::now(),
        thread: Some(handle),
    }
}

fn run_guard_worker<F>(
    mode: GuardMode,
    validated_dir: &Path,
    session_pin: Option<&Digest>,
    cancel: &AtomicBool,
    job_slot: &Mutex<Option<OwnedJob>>,
    send: &F,
) -> Result<bool>
where
    F: Fn(WorkerEvent),
{
    if cancel.load(Ordering::Acquire) {
        return Ok(false);
    }

    let sibling = verify_sibling_core_guard(session_pin)?;
    send(WorkerEvent::SiblingVerified {
        sha256: sibling.sha256,
        sha256_hex: sibling.sha256_hex.clone(),
        trust_label: sibling.trust_label.clone(),
    });

    let args = build_allowlisted_args(mode, validated_dir)?;
    let job = OwnedJob::create_kill_on_close()?;

    let mut cmd = Command::new(&sibling.path);
    cmd.args(args)
        .current_dir(&sibling.parent)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW.0);

    // Note: std::process::Command leaves a brief window before Job assignment; assign failure kills child immediately.
    let mut child = cmd.spawn().context("core-guard.exe başlatılamadı")?;
    drop(sibling._read_lock);

    let child_handle = HANDLE(child.as_raw_handle());
    if let Err(err) = job.assign(child_handle) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    if let Ok(mut guard) = job_slot.lock() {
        *guard = Some(job);
    } else {
        job.terminate();
        let _ = child.wait();
        bail!("iş nesnesi kilidi bozuldu");
    }

    if cancel.load(Ordering::Acquire) {
        terminate_job(job_slot);
        let _ = child.wait();
        return Ok(false);
    }

    let stderr_handle = child.stderr.take().map(|mut err_pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let mut limited = (&mut err_pipe).take(MAX_STDERR_BYTES as u64);
            let _ = limited.read_to_end(&mut buf);
            buf
        })
    });

    let mut total_bytes = 0usize;
    let mut events_sent = 0usize;
    let mut truncated = false;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BoundedLineReader::new(stdout, MAX_LINE_BYTES);
        while !cancel.load(Ordering::Acquire) {
            match reader.next_line(MAX_STDOUT_BYTES.saturating_sub(total_bytes))? {
                LineRead::Eof => break,
                LineRead::Truncated => {
                    truncated = true;
                    break;
                }
                LineRead::Line(line) => {
                    total_bytes = total_bytes.saturating_add(line.len().saturating_add(1));
                    if line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    if events_sent >= MAX_EVENTS_PER_RUN {
                        truncated = true;
                        break;
                    }
                    match parse_guard_event_line(&line) {
                        Ok(parsed) => {
                            let dry_ok = parsed.dry_run_ok;
                            send(WorkerEvent::Parsed(parsed));
                            events_sent = events_sent.saturating_add(1);
                            if !dry_ok {
                                terminate_job(job_slot);
                                break;
                            }
                        }
                        Err(err) => {
                            send(WorkerEvent::ParseWarning(format!(
                                "JSON satırı atlandı: {}",
                                sanitize_display_text(&err.to_string(), 160)
                            )));
                        }
                    }
                }
            }
        }
    }

    if truncated || cancel.load(Ordering::Acquire) {
        terminate_job(job_slot);
    }

    let status = child.wait().context("core-guard.exe çıkışı beklenemedi")?;
    if let Ok(mut guard) = job_slot.lock() {
        guard.take();
    }

    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !cancel.load(Ordering::Acquire) && !truncated && !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        let cleaned = sanitize_display_text(stderr_text.trim(), 320);
        if cleaned.is_empty() {
            bail!("core-guard.exe hata kodu ile çıktı: {status}");
        }
        bail!("core-guard.exe hata kodu ({status}): {cleaned}");
    }

    Ok(truncated)
}

enum LineRead {
    Line(Vec<u8>),
    Truncated,
    Eof,
}

struct BoundedLineReader<R> {
    inner: R,
    max_line: usize,
    chunk: Vec<u8>,
    pos: usize,
    end: usize,
}

impl<R: Read> BoundedLineReader<R> {
    fn new(inner: R, max_line: usize) -> Self {
        Self {
            inner,
            max_line,
            chunk: vec![0u8; 8_192],
            pos: 0,
            end: 0,
        }
    }

    fn next_line(&mut self, remaining_budget: usize) -> Result<LineRead> {
        let mut out = Vec::new();
        let cap = self.max_line.min(remaining_budget);
        if cap == 0 {
            return Ok(LineRead::Truncated);
        }
        loop {
            if self.pos >= self.end {
                self.pos = 0;
                self.end = self
                    .inner
                    .read(&mut self.chunk)
                    .context("borudan okuma hatası")?;
                if self.end == 0 {
                    if out.is_empty() {
                        return Ok(LineRead::Eof);
                    }
                    return Ok(LineRead::Line(out));
                }
            }
            let slice = &self.chunk[self.pos..self.end];
            if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
                if out.len().saturating_add(nl) > cap {
                    return Ok(LineRead::Truncated);
                }
                out.extend_from_slice(&slice[..nl]);
                if out.last() == Some(&b'\r') {
                    out.pop();
                }
                self.pos += nl + 1;
                return Ok(LineRead::Line(out));
            }
            if out.len().saturating_add(slice.len()) > cap {
                return Ok(LineRead::Truncated);
            }
            out.extend_from_slice(slice);
            self.pos = self.end;
        }
    }
}

pub fn format_os_path(path: &OsStr) -> String {
    sanitize_display_text(&path.to_string_lossy(), 260)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlisted_args_only_permit_two_readonly_modes() -> Result<()> {
        let dir = Path::new(r"D:\lab\watch");
        let a1 = build_allowlisted_args(GuardMode::OnceWatch, dir)?;
        assert_eq!(
            a1,
            vec![
                OsString::from("--once"),
                OsString::from("--watch"),
                OsString::from(r"D:\lab\watch")
            ]
        );
        let a2 = build_allowlisted_args(GuardMode::RecoveryPlanWatch, dir)?;
        assert_eq!(
            a2,
            vec![
                OsString::from("--recovery-plan"),
                OsString::from("--watch"),
                OsString::from(r"D:\lab\watch")
            ]
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_unc_traversal_ads_short_and_reserved_paths() {
        for bad in [
            "",
            "   ",
            r"relative\dir",
            r"\\server\share\dir",
            r"\\?\C:\lab",
            r"C:\",
            r"C:/lab/watch",
            r"C:\lab\..\secret",
            r"C:\lab\.\watch",
            r"C:\lab\file:ads",
            r"C:\lab\PROGRA~1",
            r"C:\lab\NUL",
            r"C:\lab\COM1.txt",
            r"C:\lab\bad*name",
            "C:\\lab\\bidi\u{202E}dir",
            "C:\\lab\\ctrl\nname",
            r"C:\lab\trail.",
            r"C:\lab\trail ",
        ] {
            assert!(
                validate_local_path_syntax(bad).is_err(),
                "expected rejection for: {bad:?}"
            );
        }
        assert!(validate_local_path_syntax(r"C:\Kullanıcılar\Belgeler").is_ok());
        assert!(validate_local_path_syntax(r"D:\lab\ornek\").is_ok());
    }

    #[test]
    fn path_validation_does_not_trim_whitespace_and_preserves_valid_turkish_paths() -> Result<()> {
        for bad in [
            " C:\\lab\\watch",
            "\tC:\\lab\\watch",
            "C:\\lab\\watch\t",
            "C:\\lab\\watch\n",
            "C:\\lab\\watch\r\n",
            r"C:\lab\watch\ ",
            r"C:\lab\trail \sub",
            r"C:\lab\watch\\",
            r"C:\lab\trail. ",
            r"C:\lab\trail .",
        ] {
            assert!(
                validate_local_path_syntax(bad).is_err(),
                "expected rejection without trimming for: {bad:?}"
            );
        }
        assert_eq!(
            validate_local_path_syntax(r"C:\Kullanıcılar\Belgeler")?,
            r"C:\Kullanıcılar\Belgeler"
        );
        assert_eq!(
            validate_local_path_syntax(r"D:\lab\ornek\")?,
            r"D:\lab\ornek"
        );
        assert_eq!(
            validate_local_path_syntax(r"D:\Kullanıcılar\Örnek Klasör\")?,
            r"D:\Kullanıcılar\Örnek Klasör"
        );
        Ok(())
    }

    #[test]
    fn bounded_line_reader_enforces_line_and_total_caps() -> Result<()> {
        let data = b"{\"a\":1}\r\n{\"b\":2}\n";
        let mut r = BoundedLineReader::new(&data[..], 32);
        match r.next_line(64)? {
            LineRead::Line(l) => assert_eq!(l, br#"{"a":1}"#),
            _ => bail!("expected line 1"),
        }
        match r.next_line(64)? {
            LineRead::Line(l) => assert_eq!(l, br#"{"b":2}"#),
            _ => bail!("expected line 2"),
        }
        assert!(matches!(r.next_line(64)?, LineRead::Eof));

        let huge = [b'x'; 128];
        let mut r2 = BoundedLineReader::new(&huge[..], 32);
        assert!(matches!(r2.next_line(64)?, LineRead::Truncated));

        let small = b"hello\nworld\n";
        let mut r3 = BoundedLineReader::new(&small[..], 32);
        assert!(matches!(r3.next_line(3)?, LineRead::Truncated));
        Ok(())
    }
}
