use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    path::{Path, PathBuf},
    ptr,
    sync::OnceLock,
};

use anyhow::{Context, Result, bail, ensure};
use shared::{Digest, RequestId, format_hex_lower, is_nonzero_request_id, parse_request_id_hex};
use windows::{
    Win32::{
        Foundation::HMODULE,
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
    },
    core::{HSTRING, PCSTR},
};

use crate::{
    dpapi,
    quota::{
        self, BucketState, DAY_LIMIT, DAY_WINDOW_MS, MINUTE_LIMIT, MINUTE_WINDOW_MS, QuotaError,
        QuotaSnapshot, RequestKind, TOKEN_BUCKET_CAPACITY_MILLI,
    },
};

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;
const BUSY_TIMEOUT_MS: c_int = 5_000;
const MAX_STORED_EVENTS: usize = 2_000;
pub const FREEZE_EVIDENCE_TTL_MS: i64 = 300_000;

enum Sqlite3 {}
enum Sqlite3Stmt {}

type DestructorFn = Option<unsafe extern "system" fn(*mut c_void)>;
type OpenV2Fn =
    unsafe extern "system" fn(*const c_char, *mut *mut Sqlite3, c_int, *const c_char) -> c_int;
type CloseV2Fn = unsafe extern "system" fn(*mut Sqlite3) -> c_int;
type BusyTimeoutFn = unsafe extern "system" fn(*mut Sqlite3, c_int) -> c_int;
type ExecFn = unsafe extern "system" fn(
    *mut Sqlite3,
    *const c_char,
    Option<
        unsafe extern "system" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
    >,
    *mut c_void,
    *mut *mut c_char,
) -> c_int;
type PrepareV2Fn = unsafe extern "system" fn(
    *mut Sqlite3,
    *const c_char,
    c_int,
    *mut *mut Sqlite3Stmt,
    *mut *const c_char,
) -> c_int;
type FinalizeFn = unsafe extern "system" fn(*mut Sqlite3Stmt) -> c_int;
type StepFn = unsafe extern "system" fn(*mut Sqlite3Stmt) -> c_int;
type BindTextFn =
    unsafe extern "system" fn(*mut Sqlite3Stmt, c_int, *const c_char, c_int, DestructorFn) -> c_int;
type BindInt64Fn = unsafe extern "system" fn(*mut Sqlite3Stmt, c_int, i64) -> c_int;
type ColTextFn = unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> *const u8;
type ColBytesFn = unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> c_int;
type ColInt64Fn = unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> i64;
type ErrMsgFn = unsafe extern "system" fn(*mut Sqlite3) -> *const c_char;

struct WinSqliteApi {
    _module: usize,
    open_v2: OpenV2Fn,
    close_v2: CloseV2Fn,
    busy_timeout: BusyTimeoutFn,
    exec: ExecFn,
    prepare_v2: PrepareV2Fn,
    finalize: FinalizeFn,
    step: StepFn,
    bind_text: BindTextFn,
    bind_int64: BindInt64Fn,
    col_text: ColTextFn,
    col_bytes: ColBytesFn,
    col_int64: ColInt64Fn,
    errmsg: ErrMsgFn,
}

fn load_proc<T: Copy>(module: HMODULE, name: &'static [u8]) -> Result<T> {
    // SAFETY: Caller passes NUL-terminated static ASCII symbol names and matching function pointer type `T`.
    let sym = unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) }
        .context("missing winsqlite3 symbol")?;
    ensure!(
        size_of::<T>() == size_of::<usize>(),
        "function pointer size mismatch"
    );
    // SAFETY: Win32 GetProcAddress returns a valid extern "system" function pointer matching `T`.
    Ok(unsafe { std::mem::transmute_copy::<_, T>(&sym) })
}

fn sqlite_api() -> Result<&'static WinSqliteApi> {
    static API: OnceLock<Result<WinSqliteApi, String>> = OnceLock::new();
    let init = API.get_or_init(|| {
        let dll = HSTRING::from("winsqlite3.dll");
        // SAFETY: Strictly loads Microsoft-signed winsqlite3.dll from System32 only.
        let module = unsafe { LoadLibraryExW(&dll, None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(|e| format!("LoadLibraryExW(winsqlite3.dll): {e}"))?;
        let load = || -> Result<WinSqliteApi> {
            Ok(WinSqliteApi {
                _module: module.0 as usize,
                open_v2: load_proc(module, b"sqlite3_open_v2\0")?,
                close_v2: load_proc(module, b"sqlite3_close_v2\0")?,
                busy_timeout: load_proc(module, b"sqlite3_busy_timeout\0")?,
                exec: load_proc(module, b"sqlite3_exec\0")?,
                prepare_v2: load_proc(module, b"sqlite3_prepare_v2\0")?,
                finalize: load_proc(module, b"sqlite3_finalize\0")?,
                step: load_proc(module, b"sqlite3_step\0")?,
                bind_text: load_proc(module, b"sqlite3_bind_text\0")?,
                bind_int64: load_proc(module, b"sqlite3_bind_int64\0")?,
                col_text: load_proc(module, b"sqlite3_column_text\0")?,
                col_bytes: load_proc(module, b"sqlite3_column_bytes\0")?,
                col_int64: load_proc(module, b"sqlite3_column_int64\0")?,
                errmsg: load_proc(module, b"sqlite3_errmsg\0")?,
            })
        };
        load().map_err(|e| e.to_string())
    });
    init.as_ref().map_err(|e| anyhow::anyhow!("{e}"))
}

struct StmtGuard {
    api: &'static WinSqliteApi,
    stmt: *mut Sqlite3Stmt,
}

impl Drop for StmtGuard {
    fn drop(&mut self) {
        if !self.stmt.is_null() {
            // SAFETY: StmtGuard exclusively owns a valid prepared statement handle.
            let _ = unsafe { (self.api.finalize)(self.stmt) };
        }
    }
}

struct TxGuard<'a> {
    store: &'a Store,
    active: bool,
}

impl<'a> TxGuard<'a> {
    fn begin_immediate(store: &'a Store) -> Result<Self> {
        store.exec("BEGIN IMMEDIATE;")?;
        Ok(Self {
            store,
            active: true,
        })
    }

    fn commit(mut self) -> Result<()> {
        self.store.exec("COMMIT;")?;
        self.active = false;
        Ok(())
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.store.exec("ROLLBACK;");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowScope {
    TrustHash,
    LanOnly,
}

impl AllowScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::TrustHash => "trust_hash",
            Self::LanOnly => "lan_only",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "trust_hash" => Some(Self::TrustHash),
            "lan_only" => Some(Self::LanOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedVerdict {
    Clean,
    Malicious,
    Unknown,
}

impl CachedVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Malicious => "malicious",
            Self::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "clean" => Some(Self::Clean),
            "malicious" => Some(Self::Malicious),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheRecord {
    pub verdict: CachedVerdict,
    pub positives: i64,
    pub total: i64,
    pub checked_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreezeEvidenceRecord {
    pub request_id: RequestId,
    pub sha256: Digest,
    pub pid: u32,
    pub creation_time: u64,
    pub verified_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadApproval {
    pub request_id: RequestId,
    pub sha256: Digest,
    pub file_size: i64,
    pub pid: u32,
    pub creation_time: u64,
    pub confirm_nonce: RequestId,
    pub approved_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadApprovalQuery {
    pub request_id: RequestId,
    pub sha256: Digest,
    pub file_size: i64,
    pub pid: u32,
    pub creation_time: u64,
}

pub struct Store {
    api: &'static WinSqliteApi,
    db: *mut Sqlite3,
    _parent_guard: Option<std::fs::File>,
}

impl Drop for Store {
    fn drop(&mut self) {
        if !self.db.is_null() {
            // SAFETY: Store exclusively owns a valid sqlite3 database connection.
            let _ = unsafe { (self.api.close_v2)(self.db) };
        }
    }
}

fn sqlite_sidecar_paths(db_path: &Path) -> Result<[PathBuf; 3]> {
    let base = db_path.to_str().context("non-Unicode DB path")?;
    Ok([
        PathBuf::from(format!("{base}-wal")),
        PathBuf::from(format!("{base}-shm")),
        PathBuf::from(format!("{base}-journal")),
    ])
}

fn guard_sqlite_target(path: &Path) -> Result<(std::fs::File, PathBuf)> {
    dpapi::validate_local_file_path(path, false)?;
    let file_name = dpapi::validate_local_leaf_name(path)?;
    let parent = path.parent().context("DB path requires parent directory")?;
    let (parent_guard, final_parent) = dpapi::open_and_verify_disk_dir(parent)?;
    let final_db = final_parent.join(file_name);
    dpapi::verify_existing_regular_local_file(&final_db)?;
    for sidecar in sqlite_sidecar_paths(&final_db)? {
        dpapi::validate_local_file_path(&sidecar, false)?;
        dpapi::verify_existing_regular_local_file(&sidecar)?;
    }
    Ok((parent_guard, final_db))
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let (parent_guard, final_db) = guard_sqlite_target(path)?;
        let path_str = final_db.to_str().context("non-Unicode DB path")?;
        let store = Self::open_raw(path_str, false, Some(parent_guard))?;
        // Re-verify DB and sidecars after open/WAL setup while parent directory stays pinned.
        dpapi::verify_existing_regular_local_file(&final_db)?;
        for sidecar in sqlite_sidecar_paths(&final_db)? {
            dpapi::verify_existing_regular_local_file(&sidecar)?;
        }
        Ok(store)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        Self::open_raw(":memory:", true, None)
    }

    fn open_raw(
        target: &str,
        in_memory: bool,
        parent_guard: Option<std::fs::File>,
    ) -> Result<Self> {
        let api = sqlite_api()?;
        let c_target = CString::new(target).context("DB path contains NUL")?;
        let mut db: *mut Sqlite3 = ptr::null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        // SAFETY: `c_target` is NUL-terminated and `db` receives the opened handle.
        let rc = unsafe { (api.open_v2)(c_target.as_ptr(), &mut db, flags, ptr::null()) };
        if rc != SQLITE_OK || db.is_null() {
            if !db.is_null() {
                // SAFETY: Close partially opened sqlite3 handle on error.
                let _ = unsafe { (api.close_v2)(db) };
            }
            bail!("sqlite3_open_v2 failed with code {rc}");
        }
        let store = Self {
            api,
            db,
            _parent_guard: parent_guard,
        };
        // SAFETY: `store.db` is valid and busy timeout is bounded.
        unsafe { (api.busy_timeout)(store.db, BUSY_TIMEOUT_MS) };
        if !in_memory {
            store.exec("PRAGMA journal_mode = WAL;")?;
        }
        store.exec("PRAGMA synchronous = FULL;")?;
        store.exec("PRAGMA foreign_keys = ON;")?;
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        self.exec(
            "CREATE TABLE IF NOT EXISTS schema_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO schema_meta (id, version) VALUES (1, 3);
            CREATE TABLE IF NOT EXISTS cache (
                sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
                verdict TEXT NOT NULL CHECK (verdict IN ('clean', 'malicious', 'unknown')),
                positives INTEGER NOT NULL,
                total INTEGER NOT NULL,
                checked_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS allowlist (
                sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
                scope TEXT NOT NULL CHECK (scope IN ('trust_hash', 'lan_only')),
                added_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pending_approvals (
                request_id TEXT PRIMARY KEY CHECK (length(request_id) = 32),
                sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                state TEXT NOT NULL CHECK (state IN ('pending', 'consumed', 'expired')),
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS freeze_evidence (
                request_id TEXT PRIMARY KEY CHECK (length(request_id) = 32),
                sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                pid INTEGER NOT NULL CHECK (pid > 0 AND pid != 4),
                creation_time INTEGER NOT NULL CHECK (creation_time > 0),
                verified_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS upload_approvals (
                request_id TEXT PRIMARY KEY CHECK (length(request_id) = 32),
                sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                file_size INTEGER NOT NULL CHECK (file_size >= 0),
                pid INTEGER NOT NULL CHECK (pid > 0 AND pid != 4),
                creation_time INTEGER NOT NULL CHECK (creation_time > 0),
                confirm_nonce TEXT NOT NULL UNIQUE CHECK (length(confirm_nonce) = 32),
                approved_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                consumed INTEGER NOT NULL CHECK (consumed IN (0, 1))
            );
            CREATE TABLE IF NOT EXISTS quota_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                tokens_milli INTEGER NOT NULL,
                last_refill_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS quota_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ms INTEGER NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('get', 'retry', 'upload'))
            );",
        )?;
        self.migrate_upload_approvals_v3()
    }

    fn migrate_upload_approvals_v3(&self) -> Result<()> {
        let mut cols = Vec::new();
        {
            let stmt = self.prepare("PRAGMA table_info(upload_approvals);")?;
            while self.step_row(&stmt)? {
                cols.push(self.col_string(&stmt, 1)?);
            }
        }
        if !cols.iter().any(|c| c == "pid") {
            self.exec("ALTER TABLE upload_approvals ADD COLUMN pid INTEGER NOT NULL DEFAULT 0;")?;
        }
        if !cols.iter().any(|c| c == "creation_time") {
            self.exec(
                "ALTER TABLE upload_approvals ADD COLUMN creation_time INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        if !cols.iter().any(|c| c == "confirm_nonce") {
            self.exec(
                "ALTER TABLE upload_approvals ADD COLUMN confirm_nonce TEXT NOT NULL DEFAULT '';",
            )?;
        }
        self.exec(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_upload_approvals_confirm_nonce
             ON upload_approvals(confirm_nonce) WHERE length(confirm_nonce) = 32;
             UPDATE schema_meta SET version = 3 WHERE id = 1 AND version < 3;",
        )
    }

    fn last_error(&self) -> String {
        // SAFETY: `self.db` is valid; sqlite3_errmsg returns a NUL-terminated UTF-8 string.
        let ptr = unsafe { (self.api.errmsg)(self.db) };
        if ptr.is_null() {
            return "unknown sqlite error".into();
        }
        // SAFETY: `ptr` is non-null and NUL-terminated per SQLite contract.
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }

    fn exec(&self, sql: &str) -> Result<()> {
        let c_sql = CString::new(sql).context("SQL contains NUL")?;
        // SAFETY: `self.db` and `c_sql` are live; callback and error pointer are null.
        let rc = unsafe {
            (self.api.exec)(
                self.db,
                c_sql.as_ptr(),
                None,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK {
            bail!("sqlite3_exec failed ({rc}): {}", self.last_error());
        }
        Ok(())
    }

    fn prepare(&self, sql: &str) -> Result<StmtGuard> {
        let c_sql = CString::new(sql).context("SQL contains NUL")?;
        let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
        // SAFETY: `self.db` and `c_sql` are live; `stmt` receives the compiled statement handle.
        let rc = unsafe {
            (self.api.prepare_v2)(self.db, c_sql.as_ptr(), -1, &mut stmt, ptr::null_mut())
        };
        if rc != SQLITE_OK || stmt.is_null() {
            bail!("sqlite3_prepare_v2 failed ({rc}): {}", self.last_error());
        }
        Ok(StmtGuard {
            api: self.api,
            stmt,
        })
    }

    fn bind_text(&self, stmt: &StmtGuard, idx: c_int, value: &str) -> Result<()> {
        let len = c_int::try_from(value.len()).context("bind text too long")?;
        // SAFETY: `value` outlives `step` and `stmt` drop (SQLITE_STATIC = None).
        let rc = unsafe { (self.api.bind_text)(stmt.stmt, idx, value.as_ptr().cast(), len, None) };
        ensure!(rc == SQLITE_OK, "sqlite3_bind_text failed ({rc})");
        Ok(())
    }

    fn bind_i64(&self, stmt: &StmtGuard, idx: c_int, value: i64) -> Result<()> {
        // SAFETY: `stmt.stmt` is valid and `idx` is 1-based parameter index.
        let rc = unsafe { (self.api.bind_int64)(stmt.stmt, idx, value) };
        ensure!(rc == SQLITE_OK, "sqlite3_bind_int64 failed ({rc})");
        Ok(())
    }

    fn col_string(&self, stmt: &StmtGuard, col: c_int) -> Result<String> {
        // SAFETY: Caller invokes only after sqlite3_step returned SQLITE_ROW.
        let ptr = unsafe { (self.api.col_text)(stmt.stmt, col) };
        // SAFETY: Column byte length query on the current SQLITE_ROW.
        let len = unsafe { (self.api.col_bytes)(stmt.stmt, col) };
        if ptr.is_null() || len <= 0 {
            return Ok(String::new());
        }
        // SAFETY: `ptr` points to `len` valid UTF-8 bytes owned by the statement row.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    fn col_i64(&self, stmt: &StmtGuard, col: c_int) -> i64 {
        // SAFETY: Caller invokes only after sqlite3_step returned SQLITE_ROW.
        unsafe { (self.api.col_int64)(stmt.stmt, col) }
    }

    fn step_done(&self, stmt: &StmtGuard) -> Result<()> {
        // SAFETY: `stmt.stmt` is a live prepared statement.
        let rc = unsafe { (self.api.step)(stmt.stmt) };
        if rc != SQLITE_DONE {
            bail!("sqlite3_step expected DONE ({rc}): {}", self.last_error());
        }
        Ok(())
    }

    fn step_row(&self, stmt: &StmtGuard) -> Result<bool> {
        // SAFETY: `stmt.stmt` is a live prepared statement.
        let rc = unsafe { (self.api.step)(stmt.stmt) };
        match rc {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            _ => bail!("sqlite3_step failed ({rc}): {}", self.last_error()),
        }
    }

    pub fn put_allowlist(&self, sha256: &Digest, scope: AllowScope, now_ms: i64) -> Result<()> {
        let hex_hash = format_hex_lower(sha256);
        let stmt = self.prepare(
            "INSERT INTO allowlist (sha256, scope, added_at_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(sha256) DO UPDATE SET scope = excluded.scope, added_at_ms = excluded.added_at_ms;",
        )?;
        self.bind_text(&stmt, 1, &hex_hash)?;
        self.bind_text(&stmt, 2, scope.as_str())?;
        self.bind_i64(&stmt, 3, now_ms)?;
        self.step_done(&stmt)
    }

    pub fn get_allowlist(&self, sha256: &Digest) -> Result<Option<AllowScope>> {
        let hex_hash = format_hex_lower(sha256);
        let stmt = self.prepare("SELECT scope FROM allowlist WHERE sha256 = ?1;")?;
        self.bind_text(&stmt, 1, &hex_hash)?;
        if !self.step_row(&stmt)? {
            return Ok(None);
        }
        let s = self.col_string(&stmt, 0)?;
        Ok(AllowScope::parse(&s))
    }

    pub fn put_cache(&self, sha256: &Digest, record: CacheRecord) -> Result<()> {
        let hex_hash = format_hex_lower(sha256);
        let stmt = self.prepare(
            "INSERT INTO cache (sha256, verdict, positives, total, checked_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(sha256) DO UPDATE SET
               verdict = excluded.verdict,
               positives = excluded.positives,
               total = excluded.total,
               checked_at_ms = excluded.checked_at_ms,
               expires_at_ms = excluded.expires_at_ms;",
        )?;
        self.bind_text(&stmt, 1, &hex_hash)?;
        self.bind_text(&stmt, 2, record.verdict.as_str())?;
        self.bind_i64(&stmt, 3, record.positives)?;
        self.bind_i64(&stmt, 4, record.total)?;
        self.bind_i64(&stmt, 5, record.checked_at_ms)?;
        self.bind_i64(&stmt, 6, record.expires_at_ms)?;
        self.step_done(&stmt)
    }

    pub fn get_fresh_cache(&self, sha256: &Digest, now_ms: i64) -> Result<Option<CacheRecord>> {
        let hex_hash = format_hex_lower(sha256);
        let stmt = self.prepare(
            "SELECT verdict, positives, total, checked_at_ms, expires_at_ms
             FROM cache WHERE sha256 = ?1;",
        )?;
        self.bind_text(&stmt, 1, &hex_hash)?;
        if !self.step_row(&stmt)? {
            return Ok(None);
        }
        let verdict_s = self.col_string(&stmt, 0)?;
        let Some(verdict) = CachedVerdict::parse(&verdict_s) else {
            return Ok(None);
        };
        let checked_at_ms = self.col_i64(&stmt, 3);
        let expires_at_ms = self.col_i64(&stmt, 4);
        if now_ms < checked_at_ms || now_ms > expires_at_ms {
            return Ok(None);
        }
        Ok(Some(CacheRecord {
            verdict,
            positives: self.col_i64(&stmt, 1),
            total: self.col_i64(&stmt, 2),
            checked_at_ms,
            expires_at_ms,
        }))
    }

    pub fn register_pending(
        &self,
        request_id: &RequestId,
        sha256: &Digest,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<()> {
        ensure!(is_nonzero_request_id(request_id), "zero request id");
        let rid_hex = format_hex_lower(request_id);
        let sha_hex = format_hex_lower(sha256);
        let stmt = self.prepare(
            "INSERT INTO pending_approvals (request_id, sha256, state, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, 'pending', ?3, ?4);",
        )?;
        self.bind_text(&stmt, 1, &rid_hex)?;
        self.bind_text(&stmt, 2, &sha_hex)?;
        self.bind_i64(&stmt, 3, now_ms)?;
        self.bind_i64(&stmt, 4, now_ms.saturating_add(ttl_ms.max(1_000)))?;
        self.step_done(&stmt)
    }

    pub fn consume_pending(
        &self,
        request_id: &RequestId,
        sha256: &Digest,
        now_ms: i64,
    ) -> Result<bool> {
        let tx = TxGuard::begin_immediate(self)?;
        let rid_hex = format_hex_lower(request_id);
        let sha_hex = format_hex_lower(sha256);
        let found = {
            let stmt = self.prepare(
                "SELECT sha256, state, created_at_ms, expires_at_ms
                 FROM pending_approvals WHERE request_id = ?1;",
            )?;
            self.bind_text(&stmt, 1, &rid_hex)?;
            if !self.step_row(&stmt)? {
                None
            } else {
                Some((
                    self.col_string(&stmt, 0)?,
                    self.col_string(&stmt, 1)?,
                    self.col_i64(&stmt, 2),
                    self.col_i64(&stmt, 3),
                ))
            }
        };
        let Some((stored_sha, state, created_ms, expires_ms)) = found else {
            tx.commit()?;
            return Ok(false);
        };
        if state != "pending" || !stored_sha.eq_ignore_ascii_case(&sha_hex) {
            tx.commit()?;
            return Ok(false);
        }
        if now_ms < created_ms || now_ms > expires_ms {
            let exp = self
                .prepare("UPDATE pending_approvals SET state = 'expired' WHERE request_id = ?1;")?;
            self.bind_text(&exp, 1, &rid_hex)?;
            self.step_done(&exp)?;
            tx.commit()?;
            return Ok(false);
        }
        let upd =
            self.prepare("UPDATE pending_approvals SET state = 'consumed' WHERE request_id = ?1;")?;
        self.bind_text(&upd, 1, &rid_hex)?;
        self.step_done(&upd)?;
        tx.commit()?;
        Ok(true)
    }

    pub fn record_freeze_evidence(&self, record: FreezeEvidenceRecord) -> Result<()> {
        ensure!(is_nonzero_request_id(&record.request_id), "zero request id");
        ensure!(record.pid != 0 && record.pid != 4, "invalid freeze pid");
        ensure!(record.creation_time > 0, "zero freeze creation time");
        ensure!(
            record.expires_at_ms > record.verified_at_ms,
            "invalid freeze evidence window"
        );
        let created_i64 =
            i64::try_from(record.creation_time).context("creation_time out of i64 range")?;
        let rid_hex = format_hex_lower(&record.request_id);
        let sha_hex = format_hex_lower(&record.sha256);
        let stmt = self.prepare(
            "INSERT INTO freeze_evidence (request_id, sha256, pid, creation_time, verified_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
        )?;
        self.bind_text(&stmt, 1, &rid_hex)?;
        self.bind_text(&stmt, 2, &sha_hex)?;
        self.bind_i64(&stmt, 3, i64::from(record.pid))?;
        self.bind_i64(&stmt, 4, created_i64)?;
        self.bind_i64(&stmt, 5, record.verified_at_ms)?;
        self.bind_i64(&stmt, 6, record.expires_at_ms)?;
        self.step_done(&stmt)
    }

    pub fn get_fresh_freeze_evidence(
        &self,
        request_id: &RequestId,
        sha256: &Digest,
        now_ms: i64,
    ) -> Result<Option<FreezeEvidenceRecord>> {
        if !is_nonzero_request_id(request_id) {
            return Ok(None);
        }
        let rid_hex = format_hex_lower(request_id);
        let sha_hex = format_hex_lower(sha256);
        let stmt = self.prepare(
            "SELECT sha256, pid, creation_time, verified_at_ms, expires_at_ms
             FROM freeze_evidence WHERE request_id = ?1;",
        )?;
        self.bind_text(&stmt, 1, &rid_hex)?;
        if !self.step_row(&stmt)? {
            return Ok(None);
        }
        let stored_sha = self.col_string(&stmt, 0)?;
        let stored_pid = self.col_i64(&stmt, 1);
        let stored_created = self.col_i64(&stmt, 2);
        let verified_ms = self.col_i64(&stmt, 3);
        let expires_ms = self.col_i64(&stmt, 4);
        let (Ok(pid), Ok(creation_time)) =
            (u32::try_from(stored_pid), u64::try_from(stored_created))
        else {
            return Ok(None);
        };
        if !stored_sha.eq_ignore_ascii_case(&sha_hex)
            || pid == 0
            || pid == 4
            || creation_time == 0
            || now_ms < verified_ms
            || now_ms > expires_ms
        {
            return Ok(None);
        }
        Ok(Some(FreezeEvidenceRecord {
            request_id: *request_id,
            sha256: *sha256,
            pid,
            creation_time,
            verified_at_ms: verified_ms,
            expires_at_ms: expires_ms,
        }))
    }

    pub fn record_upload_approval(&self, approval: UploadApproval) -> Result<()> {
        ensure!(
            is_nonzero_request_id(&approval.request_id),
            "zero request id"
        );
        ensure!(
            is_nonzero_request_id(&approval.confirm_nonce),
            "zero confirmation nonce"
        );
        ensure!(
            approval.confirm_nonce != approval.request_id,
            "confirmation nonce must differ from request id"
        );
        ensure!(approval.file_size >= 0, "negative file size");
        ensure!(
            approval.pid != 0 && approval.pid != 4,
            "invalid approval pid"
        );
        ensure!(approval.creation_time > 0, "zero approval creation time");
        ensure!(
            approval.expires_at_ms > approval.approved_at_ms,
            "invalid upload approval window"
        );
        let created_i64 =
            i64::try_from(approval.creation_time).context("creation_time out of i64 range")?;
        let rid_hex = format_hex_lower(&approval.request_id);
        let sha_hex = format_hex_lower(&approval.sha256);
        let nonce_hex = format_hex_lower(&approval.confirm_nonce);
        let tx = TxGuard::begin_immediate(self)?;
        {
            let f_stmt = self.prepare(
                "SELECT sha256, pid, creation_time, verified_at_ms, expires_at_ms
                 FROM freeze_evidence WHERE request_id = ?1;",
            )?;
            self.bind_text(&f_stmt, 1, &rid_hex)?;
            ensure!(
                self.step_row(&f_stmt)?,
                "missing freeze evidence for upload approval"
            );
            let f_sha = self.col_string(&f_stmt, 0)?;
            let f_pid = self.col_i64(&f_stmt, 1);
            let f_created = self.col_i64(&f_stmt, 2);
            let f_verified = self.col_i64(&f_stmt, 3);
            let f_expires = self.col_i64(&f_stmt, 4);
            ensure!(
                f_sha.eq_ignore_ascii_case(&sha_hex)
                    && f_pid == i64::from(approval.pid)
                    && f_created == created_i64
                    && approval.approved_at_ms >= f_verified
                    && approval.approved_at_ms <= f_expires,
                "freeze evidence missing, mismatched, expired, or rolled back"
            );
        }
        {
            let p_stmt = self.prepare("SELECT 1 FROM pending_approvals WHERE request_id = ?1;")?;
            self.bind_text(&p_stmt, 1, &nonce_hex)?;
            ensure!(
                !self.step_row(&p_stmt)?,
                "confirmation nonce collides with existing pending request id"
            );
        }
        {
            let stmt = self.prepare(
                "INSERT INTO upload_approvals (
                    request_id, sha256, file_size, pid, creation_time,
                    confirm_nonce, approved_at_ms, expires_at_ms, consumed
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0);",
            )?;
            self.bind_text(&stmt, 1, &rid_hex)?;
            self.bind_text(&stmt, 2, &sha_hex)?;
            self.bind_i64(&stmt, 3, approval.file_size)?;
            self.bind_i64(&stmt, 4, i64::from(approval.pid))?;
            self.bind_i64(&stmt, 5, created_i64)?;
            self.bind_text(&stmt, 6, &nonce_hex)?;
            self.bind_i64(&stmt, 7, approval.approved_at_ms)?;
            self.bind_i64(&stmt, 8, approval.expires_at_ms)?;
            self.step_done(&stmt)?;
        }
        tx.commit()
    }

    pub fn peek_upload_approval(&self, query: &UploadApprovalQuery, now_ms: i64) -> Result<bool> {
        if !is_nonzero_request_id(&query.request_id)
            || query.pid == 0
            || query.pid == 4
            || query.creation_time == 0
            || query.file_size < 0
        {
            return Ok(false);
        }
        let Ok(created_i64) = i64::try_from(query.creation_time) else {
            return Ok(false);
        };
        let rid_hex = format_hex_lower(&query.request_id);
        let sha_hex = format_hex_lower(&query.sha256);
        let stmt = self.prepare(
            "SELECT sha256, file_size, pid, creation_time, confirm_nonce,
                    approved_at_ms, expires_at_ms, consumed
             FROM upload_approvals WHERE request_id = ?1;",
        )?;
        self.bind_text(&stmt, 1, &rid_hex)?;
        if !self.step_row(&stmt)? {
            return Ok(false);
        }
        let stored_sha = self.col_string(&stmt, 0)?;
        let stored_size = self.col_i64(&stmt, 1);
        let stored_pid = self.col_i64(&stmt, 2);
        let stored_created = self.col_i64(&stmt, 3);
        let stored_nonce = self.col_string(&stmt, 4)?;
        let approved_ms = self.col_i64(&stmt, 5);
        let expires_ms = self.col_i64(&stmt, 6);
        let consumed = self.col_i64(&stmt, 7);
        let nonce_valid = parse_request_id_hex(&stored_nonce).is_ok_and(|n| n != query.request_id);
        Ok(consumed == 0
            && nonce_valid
            && stored_sha.eq_ignore_ascii_case(&sha_hex)
            && stored_size == query.file_size
            && stored_pid == i64::from(query.pid)
            && stored_created == created_i64
            && now_ms >= approved_ms
            && now_ms <= expires_ms)
    }

    #[cfg(test)]
    pub fn consume_upload_approval(
        &self,
        query: &UploadApprovalQuery,
        now_ms: i64,
    ) -> Result<bool> {
        if !is_nonzero_request_id(&query.request_id)
            || query.pid == 0
            || query.pid == 4
            || query.creation_time == 0
            || query.file_size < 0
        {
            return Ok(false);
        }
        let Ok(created_i64) = i64::try_from(query.creation_time) else {
            return Ok(false);
        };
        let tx = TxGuard::begin_immediate(self)?;
        let rid_hex = format_hex_lower(&query.request_id);
        let sha_hex = format_hex_lower(&query.sha256);
        let row = {
            let stmt = self.prepare(
                "SELECT sha256, file_size, pid, creation_time, confirm_nonce,
                        approved_at_ms, expires_at_ms, consumed
                 FROM upload_approvals WHERE request_id = ?1;",
            )?;
            self.bind_text(&stmt, 1, &rid_hex)?;
            if !self.step_row(&stmt)? {
                None
            } else {
                Some((
                    self.col_string(&stmt, 0)?,
                    self.col_i64(&stmt, 1),
                    self.col_i64(&stmt, 2),
                    self.col_i64(&stmt, 3),
                    self.col_string(&stmt, 4)?,
                    self.col_i64(&stmt, 5),
                    self.col_i64(&stmt, 6),
                    self.col_i64(&stmt, 7),
                ))
            }
        };
        let Some((
            stored_sha,
            stored_size,
            stored_pid,
            stored_created,
            stored_nonce,
            approved_ms,
            expires_ms,
            consumed,
        )) = row
        else {
            tx.commit()?;
            return Ok(false);
        };
        let nonce_valid = parse_request_id_hex(&stored_nonce).is_ok_and(|n| n != query.request_id);
        if consumed != 0
            || !nonce_valid
            || !stored_sha.eq_ignore_ascii_case(&sha_hex)
            || stored_size != query.file_size
            || stored_pid != i64::from(query.pid)
            || stored_created != created_i64
            || now_ms < approved_ms
            || now_ms > expires_ms
        {
            tx.commit()?;
            return Ok(false);
        }
        {
            let upd =
                self.prepare("UPDATE upload_approvals SET consumed = 1 WHERE request_id = ?1;")?;
            self.bind_text(&upd, 1, &rid_hex)?;
            self.step_done(&upd)?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn try_consume_quota(
        &self,
        now_ms: i64,
        kind: RequestKind,
    ) -> Result<Result<QuotaSnapshot, QuotaError>> {
        let tx = TxGuard::begin_immediate(self)?;
        let state = self.load_or_init_bucket(now_ms)?;
        let events = self.load_recent_events()?;
        let outcome = quota::evaluate_and_consume(now_ms, state, &events);
        match outcome {
            Ok((next_state, snap)) => {
                let upd = self.prepare(
                    "UPDATE quota_state SET tokens_milli = ?1, last_refill_ms = ?2 WHERE id = 1;",
                )?;
                self.bind_i64(&upd, 1, next_state.tokens_milli)?;
                self.bind_i64(&upd, 2, next_state.last_refill_ms)?;
                self.step_done(&upd)?;

                let ins =
                    self.prepare("INSERT INTO quota_events (ts_ms, kind) VALUES (?1, ?2);")?;
                self.bind_i64(&ins, 1, now_ms)?;
                self.bind_text(&ins, 2, kind.as_str())?;
                self.step_done(&ins)?;

                let prune_before = now_ms.saturating_sub(DAY_WINDOW_MS);
                let del = self.prepare("DELETE FROM quota_events WHERE ts_ms <= ?1;")?;
                self.bind_i64(&del, 1, prune_before)?;
                self.step_done(&del)?;
                tx.commit()?;
                Ok(Ok(snap))
            }
            Err(qerr) => {
                tx.commit()?;
                Ok(Err(qerr))
            }
        }
    }

    pub fn check_quota_available(&self, now_ms: i64) -> Result<Result<QuotaSnapshot, QuotaError>> {
        let state = self
            .load_bucket_readonly()?
            .unwrap_or_else(|| BucketState::initial(now_ms));
        let events = self.load_recent_events()?;
        Ok(quota::evaluate_and_consume(now_ms, state, &events).map(|(_, snap)| snap))
    }

    pub fn inspect_quota(&self, now_ms: i64) -> Result<QuotaSnapshot> {
        let state = self
            .load_bucket_readonly()?
            .unwrap_or_else(|| BucketState::initial(now_ms));
        let events = self.load_recent_events()?;
        if events.iter().any(|&ts| ts > now_ms) {
            bail!("system clock rollback detected in quota history");
        }
        let refilled = quota::refill_bucket(state, now_ms).context("quota clock rollback")?;
        let minute_cutoff = now_ms.saturating_sub(MINUTE_WINDOW_MS);
        let day_cutoff = now_ms.saturating_sub(DAY_WINDOW_MS);
        let minute_used = events.iter().filter(|&&ts| ts > minute_cutoff).count();
        let day_used = events.iter().filter(|&&ts| ts > day_cutoff).count();
        Ok(QuotaSnapshot {
            tokens_milli: refilled.tokens_milli,
            minute_used,
            day_used,
            minute_limit: MINUTE_LIMIT,
            day_limit: DAY_LIMIT,
        })
    }

    fn load_bucket_readonly(&self) -> Result<Option<BucketState>> {
        let stmt =
            self.prepare("SELECT tokens_milli, last_refill_ms FROM quota_state WHERE id = 1;")?;
        if self.step_row(&stmt)? {
            Ok(Some(BucketState {
                tokens_milli: self.col_i64(&stmt, 0),
                last_refill_ms: self.col_i64(&stmt, 1),
            }))
        } else {
            Ok(None)
        }
    }

    fn load_or_init_bucket(&self, now_ms: i64) -> Result<BucketState> {
        if let Some(state) = self.load_bucket_readonly()? {
            return Ok(state);
        }
        let init = BucketState::initial(now_ms);
        let ins = self.prepare(
            "INSERT OR IGNORE INTO quota_state (id, tokens_milli, last_refill_ms) VALUES (1, ?1, ?2);",
        )?;
        self.bind_i64(&ins, 1, TOKEN_BUCKET_CAPACITY_MILLI)?;
        self.bind_i64(&ins, 2, init.last_refill_ms)?;
        self.step_done(&ins)?;
        Ok(init)
    }

    fn load_recent_events(&self) -> Result<Vec<i64>> {
        let stmt = self.prepare("SELECT ts_ms FROM quota_events ORDER BY ts_ms DESC LIMIT ?1;")?;
        self.bind_i64(&stmt, 1, MAX_STORED_EVENTS as i64)?;
        let mut out = Vec::new();
        while self.step_row(&stmt)? {
            out.push(self.col_i64(&stmt, 0));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_allowlist_pending_and_upload_approval_are_exact_sha256_single_use() -> Result<()> {
        let store = Store::open_in_memory()?;
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let rid = [3u8; 16];

        assert_eq!(store.get_allowlist(&h1)?, None);
        store.put_allowlist(&h1, AllowScope::TrustHash, 1_000)?;
        assert_eq!(store.get_allowlist(&h1)?, Some(AllowScope::TrustHash));
        assert_eq!(store.get_allowlist(&h2)?, None);

        store.put_cache(
            &h2,
            CacheRecord {
                verdict: CachedVerdict::Clean,
                positives: 0,
                total: 70,
                checked_at_ms: 1_000,
                expires_at_ms: 5_000,
            },
        )?;
        assert_eq!(
            store.get_fresh_cache(&h2, 4_000)?.map(|r| r.verdict),
            Some(CachedVerdict::Clean)
        );
        assert_eq!(store.get_fresh_cache(&h2, 5_001)?, None);
        assert_eq!(store.get_fresh_cache(&h2, 999)?, None);

        store.register_pending(&rid, &h2, 2_000, 10_000)?;
        assert!(!store.consume_pending(&rid, &h1, 2_500)?);
        assert!(store.consume_pending(&rid, &h2, 2_500)?);
        assert!(!store.consume_pending(&rid, &h2, 2_600)?);

        let upload_rid = [4u8; 16];
        let nonce = [0x44u8; 16];
        store.record_freeze_evidence(FreezeEvidenceRecord {
            request_id: upload_rid,
            sha256: h2,
            pid: 5_000,
            creation_time: 10_000,
            verified_at_ms: 900,
            expires_at_ms: 10_000,
        })?;
        store.record_upload_approval(UploadApproval {
            request_id: upload_rid,
            sha256: h2,
            file_size: 1024,
            pid: 5_000,
            creation_time: 10_000,
            confirm_nonce: nonce,
            approved_at_ms: 1_000,
            expires_at_ms: 9_000,
        })?;
        let good_q = UploadApprovalQuery {
            request_id: upload_rid,
            sha256: h2,
            file_size: 1024,
            pid: 5_000,
            creation_time: 10_000,
        };
        assert!(!store.consume_upload_approval(
            &UploadApprovalQuery {
                sha256: h1,
                ..good_q
            },
            2_000
        )?);
        assert!(!store.consume_upload_approval(
            &UploadApprovalQuery {
                file_size: 2048,
                ..good_q
            },
            2_000
        )?);
        assert!(!store.consume_upload_approval(
            &UploadApprovalQuery {
                pid: 5_001,
                ..good_q
            },
            2_000
        )?);
        assert!(!store.consume_upload_approval(
            &UploadApprovalQuery {
                creation_time: 10_001,
                ..good_q
            },
            2_000
        )?);
        assert!(!store.consume_upload_approval(&good_q, 9_001)?);
        assert!(!store.consume_upload_approval(&good_q, 999)?);
        assert!(store.consume_upload_approval(&good_q, 2_000)?);
        assert!(!store.consume_upload_approval(&good_q, 2_100)?);
        Ok(())
    }

    #[test]
    fn freeze_evidence_and_v2_migration_fail_closed() -> Result<()> {
        let store = Store::open_in_memory()?;
        let rid = [0x51u8; 16];
        let rid2 = [0x52u8; 16];
        let pending_rid = [0x53u8; 16];
        let sha = [0x61u8; 32];
        let nonce = [0x71u8; 16];

        assert!(
            store
                .record_freeze_evidence(FreezeEvidenceRecord {
                    request_id: rid,
                    sha256: sha,
                    pid: 0,
                    creation_time: 100,
                    verified_at_ms: 1_000,
                    expires_at_ms: 5_000,
                })
                .is_err()
        );
        assert!(
            store
                .record_upload_approval(UploadApproval {
                    request_id: rid,
                    sha256: sha,
                    file_size: 10,
                    pid: 4_000,
                    creation_time: 100,
                    confirm_nonce: nonce,
                    approved_at_ms: 1_000,
                    expires_at_ms: 5_000,
                })
                .is_err()
        );

        let rec = FreezeEvidenceRecord {
            request_id: rid,
            sha256: sha,
            pid: 4_000,
            creation_time: 100,
            verified_at_ms: 1_000,
            expires_at_ms: 5_000,
        };
        store.record_freeze_evidence(rec)?;
        // Duplicate/replayed freeze evidence fails closed.
        assert!(store.record_freeze_evidence(rec).is_err());
        assert_eq!(store.get_fresh_freeze_evidence(&rid, &sha, 999)?, None);
        assert_eq!(store.get_fresh_freeze_evidence(&rid, &sha, 5_001)?, None);
        assert_eq!(
            store.get_fresh_freeze_evidence(&rid, &sha, 2_000)?,
            Some(rec)
        );

        // Nonce equal to request_id or an existing pending request_id is rejected.
        assert!(
            store
                .record_upload_approval(UploadApproval {
                    request_id: rid,
                    sha256: sha,
                    file_size: 10,
                    pid: 4_000,
                    creation_time: 100,
                    confirm_nonce: rid,
                    approved_at_ms: 2_000,
                    expires_at_ms: 6_000,
                })
                .is_err()
        );
        store.register_pending(&pending_rid, &sha, 1_000, 10_000)?;
        assert!(
            store
                .record_upload_approval(UploadApproval {
                    request_id: rid,
                    sha256: sha,
                    file_size: 10,
                    pid: 4_000,
                    creation_time: 100,
                    confirm_nonce: pending_rid,
                    approved_at_ms: 2_000,
                    expires_at_ms: 6_000,
                })
                .is_err()
        );
        store.record_upload_approval(UploadApproval {
            request_id: rid,
            sha256: sha,
            file_size: 10,
            pid: 4_000,
            creation_time: 100,
            confirm_nonce: nonce,
            approved_at_ms: 2_000,
            expires_at_ms: 6_000,
        })?;
        // Reusing the same confirmation nonce for another request_id fails closed.
        store.record_freeze_evidence(FreezeEvidenceRecord {
            request_id: rid2,
            ..rec
        })?;
        assert!(
            store
                .record_upload_approval(UploadApproval {
                    request_id: rid2,
                    sha256: sha,
                    file_size: 10,
                    pid: 4_000,
                    creation_time: 100,
                    confirm_nonce: nonce,
                    approved_at_ms: 2_000,
                    expires_at_ms: 6_000,
                })
                .is_err()
        );

        // Legacy v2 upload_approvals row without pid/creation_time/confirm_nonce migrates and fails closed.
        let legacy = Store::open_raw(":memory:", true, None)?;
        legacy.exec("DROP TABLE upload_approvals;")?;
        legacy.exec(
            "CREATE TABLE upload_approvals (
                request_id TEXT PRIMARY KEY CHECK (length(request_id) = 32),
                sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                file_size INTEGER NOT NULL CHECK (file_size >= 0),
                approved_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                consumed INTEGER NOT NULL CHECK (consumed IN (0, 1))
            );
            UPDATE schema_meta SET version = 2 WHERE id = 1;",
        )?;
        let rid_hex = format_hex_lower(&rid);
        let sha_hex = format_hex_lower(&sha);
        legacy.exec(&format!(
            "INSERT INTO upload_approvals (request_id, sha256, file_size, approved_at_ms, expires_at_ms, consumed)
             VALUES ('{rid_hex}', '{sha_hex}', 10, 1000, 9000, 0);"
        ))?;
        legacy.init_schema()?;
        assert!(!legacy.peek_upload_approval(
            &UploadApprovalQuery {
                request_id: rid,
                sha256: sha,
                file_size: 10,
                pid: 4_000,
                creation_time: 100,
            },
            2_000
        )?);
        Ok(())
    }

    #[test]
    fn sqlite_quota_counts_retries_uploads_and_blocks_rollback() -> Result<()> {
        let store = Store::open_in_memory()?;
        let t0 = 200_000i64;
        assert!(store.try_consume_quota(t0, RequestKind::Get)?.is_ok());
        assert!(
            store
                .try_consume_quota(t0 + 500, RequestKind::Retry)?
                .is_ok()
        );
        assert!(
            store
                .try_consume_quota(t0 + 1_000, RequestKind::Upload)?
                .is_ok()
        );
        assert!(
            store
                .try_consume_quota(t0 + 1_500, RequestKind::Get)?
                .is_ok()
        );
        assert_eq!(
            store.try_consume_quota(t0 + 2_000, RequestKind::Get)?,
            Err(QuotaError::MinuteWindowExceeded)
        );
        assert_eq!(
            store.try_consume_quota(t0, RequestKind::Get)?,
            Err(QuotaError::ClockRollback)
        );
        Ok(())
    }

    #[test]
    fn sqlite_sidecar_paths_and_invalid_targets_fail_closed() -> Result<()> {
        let sidecars = sqlite_sidecar_paths(Path::new(r"C:\AntiviRUST\worker.db"))?;
        assert_eq!(
            sidecars,
            [
                PathBuf::from(r"C:\AntiviRUST\worker.db-wal"),
                PathBuf::from(r"C:\AntiviRUST\worker.db-shm"),
                PathBuf::from(r"C:\AntiviRUST\worker.db-journal"),
            ]
        );
        for bad in [
            r"relative\worker.db",
            r"\\server\share\worker.db",
            r"C:\tmp\worker.db:ads",
            r"C:\tmp\..\worker.db",
            r"C:/tmp/worker.db",
        ] {
            assert!(guard_sqlite_target(Path::new(bad)).is_err(), "bad: {bad}");
        }
        Ok(())
    }
}
