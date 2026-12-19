use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsString,
    os::windows::{ffi::OsStringExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use windows::{
    Win32::{
        Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT,
        },
        System::{
            Com::CoTaskMemFree,
            Registry::{
                HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
                KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SAM_FLAGS, REG_SZ, RegCloseKey, RegEnumValueW,
                RegOpenKeyExW,
            },
        },
        UI::Shell::{
            FOLDERID_CommonStartup, FOLDERID_Startup, KNOWN_FOLDER_FLAG, SHGetKnownFolderPath,
        },
    },
    core::{HSTRING, PWSTR},
};

use crate::image;

const MAX_DIR_ENTRIES: usize = 10_000;
const MAX_REG_VALUE_BYTES: usize = 65_536;
const REG_NAME_BUF_UNITS: usize = 16_384;
const INITIAL_REG_DATA_CAP: usize = 1024;
const MAX_GROUND_ALERTS: usize = 2_048;
const MAX_GROUND_INSPECTIONS_PER_SCAN: usize = 16;
const MAX_GROUND_INSPECT_BYTES: u64 = 64 * 1024 * 1024;
const DISALLOWED_FILE_ATTRS: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;

struct OwnedHKey(HKEY);

impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedHKey exclusively owns an open registry handle from RegOpenKeyExW.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RegEntryKey {
    hive: &'static str,
    view: &'static str,
    subkey: &'static str,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RegEntryVal {
    reg_type: u32,
    value_len: usize,
    value_sha256: String,
    target_exe: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct StartupEntryKey {
    scope: &'static str,
    file_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupEntryVal {
    len: u64,
    modified: u64,
    attributes: u32,
    target_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundRenamerMatch {
    pub dir: PathBuf,
    pub visible: PathBuf,
    pub hidden: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileHint {
    len: u64,
    modified: u64,
    created: u64,
    attributes: u32,
}

impl FileHint {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            len: meta.len(),
            modified: meta.last_write_time(),
            created: meta.creation_time(),
            attributes: meta.file_attributes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GroundPairKey {
    dir_norm: String,
    visible_name: String,
    hidden_name: String,
}

impl GroundPairKey {
    fn from_pair(dir_norm: String, visible: &Path, hidden: &Path) -> Self {
        Self {
            dir_norm,
            visible_name: visible
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default(),
            hidden_name: hidden
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GroundPairState {
    visible: FileHint,
    hidden: FileHint,
}

struct GroundPairObservation {
    matched: GroundRenamerMatch,
    visible_hint: FileHint,
    hidden_hint: FileHint,
}

#[derive(Debug)]
enum FileEvidence {
    Inspected {
        path: PathBuf,
        sha256: String,
        signature: String,
        signature_status: &'static str,
        signer_sha256: Option<String>,
        known_code: bool,
        size_bytes: u64,
        attributes: u32,
    },
    Unavailable {
        path: PathBuf,
        reason: String,
        size_bytes: u64,
        attributes: u32,
    },
}

impl FileEvidence {
    fn sha256(&self) -> Option<&str> {
        match self {
            Self::Inspected { sha256, .. } => Some(sha256.as_str()),
            Self::Unavailable { .. } => None,
        }
    }

    fn is_available(&self) -> bool {
        matches!(self, Self::Inspected { .. })
    }

    fn to_json(&self) -> Value {
        match self {
            Self::Inspected {
                path,
                sha256,
                signature,
                signature_status,
                signer_sha256,
                known_code,
                size_bytes,
                attributes,
            } => json!({
                "path": path,
                "evidence": "available",
                "sha256": sha256,
                "signature": signature,
                "signature_status": signature_status,
                "signer_sha256": signer_sha256,
                "known_code": known_code,
                "size_bytes": size_bytes,
                "attributes": attributes,
            }),
            Self::Unavailable {
                path,
                reason,
                size_bytes,
                attributes,
            } => json!({
                "path": path,
                "evidence": "unavailable",
                "sha256": null,
                "signature": null,
                "signature_status": "unavailable",
                "signer_sha256": null,
                "known_code": null,
                "reason": reason,
                "size_bytes": size_bytes,
                "attributes": attributes,
            }),
        }
    }
}

#[derive(Debug)]
pub struct Monitor {
    roots: Vec<PathBuf>,
    startup_dirs: Vec<(&'static str, PathBuf)>,
    known_image_dirs: HashSet<PathBuf>,
    reg_snapshot: BTreeMap<RegEntryKey, RegEntryVal>,
    reg_initialized: bool,
    startup_snapshot: BTreeMap<StartupEntryKey, StartupEntryVal>,
    startup_initialized: bool,
    ground_alerts: HashMap<GroundPairKey, GroundPairState>,
}

impl Monitor {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        let startup_dirs = discover_startup_dirs();
        Self {
            roots,
            startup_dirs,
            known_image_dirs: HashSet::new(),
            reg_snapshot: BTreeMap::new(),
            reg_initialized: false,
            startup_snapshot: BTreeMap::new(),
            startup_initialized: false,
            ground_alerts: HashMap::new(),
        }
    }

    pub fn poll(&mut self) {
        self.poll_registry();
        self.poll_startup();

        let watch_dirs: Vec<PathBuf> = self
            .roots
            .iter()
            .cloned()
            .chain(self.startup_dirs.iter().map(|(_, p)| p.clone()))
            .collect();
        self.scan_ground_dirs(&watch_dirs);
    }

    pub fn ground(&mut self, dirs: Vec<PathBuf>) {
        self.known_image_dirs = dirs.iter().cloned().collect();
        self.scan_ground_dirs(&dirs);
    }

    pub fn is_monitored_file(&self, path: &Path) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        let parent_norm = normalize_dir_lower(parent);
        self.roots
            .iter()
            .chain(self.startup_dirs.iter().map(|(_, p)| p))
            .chain(self.known_image_dirs.iter())
            .any(|d| normalize_dir_lower(d) == parent_norm)
    }

    pub fn is_monitored_registry_object(target_object: &str) -> bool {
        let lower = target_object.to_ascii_lowercase();
        lower.contains(r"\software\microsoft\windows\currentversion\run\")
            || lower.ends_with(r"\software\microsoft\windows\currentversion\run")
            || lower.contains(r"\software\microsoft\windows\currentversion\runonce\")
            || lower.ends_with(r"\software\microsoft\windows\currentversion\runonce")
            || lower.contains(r"\software\wow6432node\microsoft\windows\currentversion\run")
    }

    fn scan_ground_dirs(&mut self, dirs: &[PathBuf]) {
        for (event, data) in self.collect_ground_events(dirs) {
            crate::log(event, data);
        }
    }

    fn collect_ground_events(&mut self, dirs: &[PathBuf]) -> Vec<(&'static str, Value)> {
        let mut events = Vec::new();
        let mut seen = HashSet::new();
        let mut inspections_used = 0usize;
        let mut deferred_pairs = 0usize;
        let mut capacity_skipped = 0usize;

        for dir in dirs {
            let norm = normalize_dir_lower(dir);
            if !seen.insert(norm.clone()) {
                continue;
            }
            match detect_ground_renamer_observations(dir) {
                Ok(observations) => {
                    let observed: Vec<(GroundPairKey, GroundPairObservation)> = observations
                        .into_iter()
                        .map(|obs| {
                            let key = GroundPairKey::from_pair(
                                norm.clone(),
                                &obs.matched.visible,
                                &obs.matched.hidden,
                            );
                            (key, obs)
                        })
                        .collect();
                    let current_keys: HashSet<&GroundPairKey> =
                        observed.iter().map(|(key, _)| key).collect();
                    self.ground_alerts
                        .retain(|key, _| key.dir_norm != norm || current_keys.contains(key));

                    for (key, obs) in observed {
                        let state = GroundPairState {
                            visible: obs.visible_hint,
                            hidden: obs.hidden_hint,
                        };
                        let prev = self.ground_alerts.get(&key).copied();
                        if prev == Some(state) {
                            continue;
                        }
                        if prev.is_none() && self.ground_alerts.len() >= MAX_GROUND_ALERTS {
                            capacity_skipped += 1;
                            continue;
                        }
                        if inspections_used >= MAX_GROUND_INSPECTIONS_PER_SCAN {
                            deferred_pairs += 1;
                            continue;
                        }
                        inspections_used += 1;
                        let trigger = if prev.is_some() {
                            "changed"
                        } else {
                            "new_or_reappeared"
                        };
                        self.ground_alerts.insert(key, state);
                        events.push(("ground_renamer_alert", build_ground_alert(&obs, trigger)));
                    }
                }
                Err(err) => {
                    self.ground_alerts.retain(|key, _| key.dir_norm != norm);
                    events.push((
                        "ground_scan_skipped",
                        json!({
                            "directory": dir,
                            "reason": err.to_string(),
                        }),
                    ));
                }
            }
        }

        if deferred_pairs > 0 {
            events.push((
                "ground_inspection_budget_exceeded",
                json!({
                    "severity": "red",
                    "heuristic": "ground_renamer",
                    "limit": MAX_GROUND_INSPECTIONS_PER_SCAN,
                    "deferred_pairs": deferred_pairs,
                }),
            ));
        }
        if capacity_skipped > 0 {
            events.push((
                "ground_alert_capacity_reached",
                json!({
                    "severity": "red",
                    "heuristic": "ground_renamer",
                    "limit": MAX_GROUND_ALERTS,
                    "skipped_pairs": capacity_skipped,
                }),
            ));
        }
        events
    }

    fn poll_registry(&mut self) {
        let targets: [(
            HKEY,
            &'static str,
            &'static str,
            REG_SAM_FLAGS,
            &'static str,
        ); 8] = [
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_WOW64_64KEY,
                "64bit",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_WOW64_32KEY,
                "32bit",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                KEY_WOW64_64KEY,
                "64bit",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                KEY_WOW64_32KEY,
                "32bit",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_WOW64_64KEY,
                "64bit",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_WOW64_32KEY,
                "32bit",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                KEY_WOW64_64KEY,
                "64bit",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                KEY_WOW64_32KEY,
                "32bit",
            ),
        ];

        let mut current = BTreeMap::new();
        for (hive_handle, hive_name, subkey, view_flag, view_name) in targets {
            match read_run_key(hive_handle, hive_name, subkey, view_flag, view_name) {
                Ok(entries) => {
                    for (k, v) in entries {
                        current.insert(k, v);
                    }
                }
                Err(err) => {
                    // A read failure is not a deletion. Preserve this view until it is readable.
                    for (key, value) in &self.reg_snapshot {
                        if key.hive == hive_name && key.view == view_name && key.subkey == subkey {
                            current.insert(key.clone(), value.clone());
                        }
                    }
                    crate::log(
                        "persistence_reg_error",
                        json!({
                            "hive": hive_name,
                            "view": view_name,
                            "subkey": subkey,
                            "error": err.to_string(),
                        }),
                    );
                }
            }
        }

        if !self.reg_initialized {
            crate::log(
                "persistence_reg_baseline",
                json!({
                    "entry_count": current.len(),
                }),
            );
            for (k, v) in &current {
                log_reg_event("persistence_reg_entry", k, v);
            }
            self.reg_snapshot = current;
            self.reg_initialized = true;
            return;
        }

        for (k, v) in &current {
            match self.reg_snapshot.get(k) {
                None => log_reg_event("persistence_reg_added", k, v),
                Some(prev) if prev != v => log_reg_event("persistence_reg_modified", k, v),
                Some(_) => {}
            }
        }
        for (k, v) in &self.reg_snapshot {
            if !current.contains_key(k) {
                log_reg_event("persistence_reg_removed", k, v);
            }
        }

        self.reg_snapshot = current;
    }

    fn poll_startup(&mut self) {
        let mut current = BTreeMap::new();
        for (scope, dir) in &self.startup_dirs {
            if let Err(err) = image::local(dir) {
                for (key, value) in &self.startup_snapshot {
                    if key.scope == *scope {
                        current.insert(key.clone(), value.clone());
                    }
                }
                crate::log(
                    "startup_dir_skipped",
                    json!({
                        "scope": scope,
                        "directory": dir,
                        "reason": err.to_string(),
                    }),
                );
                continue;
            }
            match read_startup_dir(scope, dir) {
                Ok(entries) => {
                    for (k, v) in entries {
                        current.insert(k, v);
                    }
                }
                Err(err) => {
                    for (key, value) in &self.startup_snapshot {
                        if key.scope == *scope {
                            current.insert(key.clone(), value.clone());
                        }
                    }
                    crate::log(
                        "startup_dir_error",
                        json!({
                            "scope": scope,
                            "directory": dir,
                            "error": err.to_string(),
                        }),
                    );
                }
            }
        }

        if !self.startup_initialized {
            crate::log(
                "persistence_startup_baseline",
                json!({
                    "entry_count": current.len(),
                }),
            );
            for (k, v) in &current {
                log_startup_event("persistence_startup_entry", k, v);
            }
            self.startup_snapshot = current;
            self.startup_initialized = true;
            return;
        }

        for (k, v) in &current {
            match self.startup_snapshot.get(k) {
                None => log_startup_event("persistence_startup_added", k, v),
                Some(prev) if prev != v => log_startup_event("persistence_startup_modified", k, v),
                Some(_) => {}
            }
        }
        for (k, v) in &self.startup_snapshot {
            if !current.contains_key(k) {
                log_startup_event("persistence_startup_removed", k, v);
            }
        }

        self.startup_snapshot = current;
    }
}

fn log_reg_event(event: &str, k: &RegEntryKey, v: &RegEntryVal) {
    let target_sig = v
        .target_exe
        .as_deref()
        .and_then(|p| image::inspect(p).ok())
        .map(|info| info.signature.label());

    // Never log raw registry value contents (may contain tokens/passwords/secrets).
    crate::log(
        event,
        json!({
            "hive": k.hive,
            "view": k.view,
            "subkey": k.subkey,
            "name": k.name,
            "reg_type": v.reg_type,
            "value_len": v.value_len,
            "value_sha256": v.value_sha256,
            "target_exe": v.target_exe,
            "target_signature": target_sig,
        }),
    );
}

fn log_startup_event(event: &str, k: &StartupEntryKey, v: &StartupEntryVal) {
    let target_sig = v
        .target_path
        .as_deref()
        .and_then(|p| image::inspect(p).ok())
        .map(|info| info.signature.label());

    // Never log raw shortcut arguments (may contain tokens/passwords/secrets).
    crate::log(
        event,
        json!({
            "scope": k.scope,
            "file": k.file_name,
            "size": v.len,
            "attributes": v.attributes,
            "target_path": v.target_path,
            "target_signature": target_sig,
        }),
    );
}

fn signature_fields(sig: &image::Signature) -> (&'static str, Option<String>, String) {
    let status = match sig {
        image::Signature::Valid(_) => "valid",
        image::Signature::BadDigest => "bad_digest",
        image::Signature::Unsigned => "unsigned",
        image::Signature::Unknown(_) => "unknown",
    };
    let signer = match sig {
        image::Signature::Valid(digest) => Some(hex::encode(digest)),
        _ => None,
    };
    (status, signer, sig.label())
}

fn inspect_ground_file(path: &Path, hint: FileHint, max_bytes: u64) -> FileEvidence {
    if hint.len > max_bytes {
        return FileEvidence::Unavailable {
            path: path.to_path_buf(),
            reason: format!(
                "file size {} exceeds inspection limit {max_bytes}",
                hint.len
            ),
            size_bytes: hint.len,
            attributes: hint.attributes,
        };
    }
    match image::inspect_bounded(path, max_bytes) {
        Ok(info) => {
            let (signature_status, signer_sha256, signature) = signature_fields(&info.signature);
            FileEvidence::Inspected {
                path: path.to_path_buf(),
                sha256: hex::encode(info.hash),
                signature,
                signature_status,
                signer_sha256,
                known_code: info.known_code,
                size_bytes: hint.len,
                attributes: hint.attributes,
            }
        }
        Err(err) => FileEvidence::Unavailable {
            path: path.to_path_buf(),
            reason: err.to_string(),
            size_bytes: hint.len,
            attributes: hint.attributes,
        },
    }
}

fn build_ground_alert(obs: &GroundPairObservation, trigger: &'static str) -> Value {
    let visible_ev = inspect_ground_file(
        &obs.matched.visible,
        obs.visible_hint,
        MAX_GROUND_INSPECT_BYTES,
    );
    let hidden_ev = inspect_ground_file(
        &obs.matched.hidden,
        obs.hidden_hint,
        MAX_GROUND_INSPECT_BYTES,
    );
    let evidence_complete = visible_ev.is_available() && hidden_ev.is_available();
    let digests_match = match (visible_ev.sha256(), hidden_ev.sha256()) {
        (Some(vis), Some(hid)) => Some(vis == hid),
        _ => None,
    };

    json!({
        "severity": "red",
        "heuristic": "ground_renamer",
        "trigger": trigger,
        "directory": obs.matched.dir,
        "visible": obs.matched.visible,
        "hidden": obs.matched.hidden,
        "evidence_complete": evidence_complete,
        "digests_match": digests_match,
        "visible_evidence": visible_ev.to_json(),
        "hidden_evidence": hidden_ev.to_json(),
    })
}

fn detect_ground_renamer_observations(dir: &Path) -> Result<Vec<GroundPairObservation>> {
    image::local(dir)?;
    let dir_meta = std::fs::symlink_metadata(dir)?;
    ensure!(dir_meta.is_dir(), "directory required");
    ensure!(
        dir_meta.file_attributes() & DISALLOWED_FILE_ATTRS == 0,
        "reparse or offline directory skipped"
    );

    let mut visible_exes: BTreeMap<String, (PathBuf, FileHint)> = BTreeMap::new();
    let mut hidden_exes: BTreeMap<String, (PathBuf, FileHint)> = BTreeMap::new();

    for (idx, entry_res) in std::fs::read_dir(dir)?.enumerate() {
        if idx >= MAX_DIR_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let attrs = meta.file_attributes();
        if !meta.is_file() || (attrs & DISALLOWED_FILE_ATTRS) != 0 {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_ascii_lowercase()) else {
            continue;
        };
        if !name.ends_with(".exe") {
            continue;
        }
        let hint = FileHint::from_metadata(&meta);
        if (attrs & FILE_ATTRIBUTE_HIDDEN.0) != 0 {
            hidden_exes.insert(name, (path, hint));
        } else {
            visible_exes.insert(name, (path, hint));
        }
    }

    let mut matches = Vec::new();
    for (vis_name, (vis_path, vis_hint)) in visible_exes {
        let Some(stem) = vis_name.strip_suffix(".exe") else {
            continue;
        };
        if stem.is_empty() {
            continue;
        }
        let candidate_hidden = format!("g{vis_name}");
        if let Some((hid_path, hid_hint)) = hidden_exes.remove(&candidate_hidden) {
            matches.push(GroundPairObservation {
                matched: GroundRenamerMatch {
                    dir: dir.to_path_buf(),
                    visible: vis_path,
                    hidden: hid_path,
                },
                visible_hint: vis_hint,
                hidden_hint: hid_hint,
            });
        }
    }
    Ok(matches)
}

#[cfg(test)]
fn detect_ground_renamer_pairs(dir: &Path) -> Result<Vec<GroundRenamerMatch>> {
    Ok(detect_ground_renamer_observations(dir)?
        .into_iter()
        .map(|obs| obs.matched)
        .collect())
}

fn read_run_key(
    root: HKEY,
    hive_name: &'static str,
    subkey: &'static str,
    view_flag: REG_SAM_FLAGS,
    view_name: &'static str,
) -> Result<Vec<(RegEntryKey, RegEntryVal)>> {
    let mut hkey = HKEY::default();
    let subkey_w = HSTRING::from(subkey);
    // SAFETY: `subkey_w` is a live NUL-terminated UTF-16 string; read-only access requested.
    let status =
        unsafe { RegOpenKeyExW(root, &subkey_w, Some(0), KEY_READ | view_flag, &mut hkey) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    }
    if status != ERROR_SUCCESS {
        return Err(windows::core::Error::from_hresult(status.to_hresult()))
            .context("RegOpenKeyExW");
    }
    let hkey = OwnedHKey(hkey);

    enumerate_run_entries(hive_name, subkey, view_name, |index, name_buf, data_buf| {
        let mut name_len = u32::try_from(name_buf.len()).context("name buffer too large")?;
        let mut reg_type = 0u32;
        let (data_ptr, mut data_len) = match data_buf {
            Some(buf) => (
                Some(buf.as_mut_ptr()),
                u32::try_from(buf.len()).context("data buffer too large")?,
            ),
            None => (None, 0u32),
        };

        // SAFETY: `hkey.0` is an open read-only registry handle; `name_buf` and optional `data_buf` match reported capacities (`None` queries metadata without reading value data).
        let res = unsafe {
            RegEnumValueW(
                hkey.0,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut reg_type),
                data_ptr,
                Some(&mut data_len),
            )
        };
        Ok((res, name_len, reg_type, data_len))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegMoreDataAction {
    Grow(usize),
    Oversized,
}

fn classify_reg_enum_more_data(data_cap: usize, reported_len: u32) -> RegMoreDataAction {
    let Ok(needed) = usize::try_from(reported_len) else {
        return RegMoreDataAction::Oversized;
    };
    if data_cap >= MAX_REG_VALUE_BYTES || needed > MAX_REG_VALUE_BYTES {
        return RegMoreDataAction::Oversized;
    }
    let grown = needed
        .max(data_cap.saturating_mul(2))
        .clamp(1, MAX_REG_VALUE_BYTES);
    RegMoreDataAction::Grow(grown)
}

fn oversized_reg_entry_val(reg_type: u32, value_len: usize) -> RegEntryVal {
    RegEntryVal {
        reg_type,
        value_len,
        value_sha256: "oversized".to_string(),
        target_exe: None,
    }
}

fn enumerate_run_entries<F>(
    hive_name: &'static str,
    subkey: &'static str,
    view_name: &'static str,
    mut enum_value: F,
) -> Result<Vec<(RegEntryKey, RegEntryVal)>>
where
    F: FnMut(u32, &mut [u16], Option<&mut [u8]>) -> Result<(WIN32_ERROR, u32, u32, u32)>,
{
    let mut out = Vec::new();
    let mut index = 0u32;
    let mut name_buf = vec![0u16; REG_NAME_BUF_UNITS];
    let mut data_buf = vec![0u8; INITIAL_REG_DATA_CAP];

    loop {
        if usize::try_from(index).is_ok_and(|i| i >= MAX_DIR_ENTRIES) {
            crate::log(
                "persistence_reg_truncated",
                json!({
                    "hive": hive_name,
                    "view": view_name,
                    "subkey": subkey,
                    "limit": MAX_DIR_ENTRIES,
                }),
            );
            break;
        }

        let (res, name_len, reg_type, data_len) = enum_value(
            index,
            name_buf.as_mut_slice(),
            Some(data_buf.as_mut_slice()),
        )?;

        if res == ERROR_NO_MORE_ITEMS {
            break;
        }
        if res == ERROR_MORE_DATA {
            match classify_reg_enum_more_data(data_buf.len(), data_len) {
                RegMoreDataAction::Grow(next_cap) => {
                    data_buf.resize(next_cap, 0);
                    continue;
                }
                RegMoreDataAction::Oversized => {
                    let (meta_res, meta_name_len, meta_type, meta_data_len) =
                        enum_value(index, name_buf.as_mut_slice(), None)?;
                    if meta_res == ERROR_NO_MORE_ITEMS {
                        break;
                    }
                    if meta_res == ERROR_MORE_DATA {
                        crate::log(
                            "persistence_reg_value_skipped",
                            json!({
                                "hive": hive_name,
                                "view": view_name,
                                "subkey": subkey,
                                "index": index,
                                "reason": "metadata exceeded name buffer",
                            }),
                        );
                        let Some(next_index) = index.checked_add(1) else {
                            break;
                        };
                        index = next_index;
                        continue;
                    }
                    if meta_res != ERROR_SUCCESS {
                        return Err(windows::core::Error::from_hresult(meta_res.to_hresult()))
                            .context("RegEnumValueW(metadata)");
                    }
                    let name = decode_reg_name(&name_buf, meta_name_len)?;
                    let reported_len = usize::try_from(meta_data_len).unwrap_or(usize::MAX);
                    out.push((
                        RegEntryKey {
                            hive: hive_name,
                            view: view_name,
                            subkey,
                            name,
                        },
                        oversized_reg_entry_val(meta_type, reported_len),
                    ));
                    let Some(next_index) = index.checked_add(1) else {
                        break;
                    };
                    index = next_index;
                    continue;
                }
            }
        }
        if res != ERROR_SUCCESS {
            return Err(windows::core::Error::from_hresult(res.to_hresult()))
                .context("RegEnumValueW");
        }

        let (name, raw_bytes) = decode_reg_name_and_data(&name_buf, name_len, &data_buf, data_len)?;
        let used_len = raw_bytes.len();
        let value_sha256 = hex::encode(Sha256::digest(raw_bytes));

        let target_exe = if reg_type == REG_SZ.0 || reg_type == REG_EXPAND_SZ.0 {
            decode_utf16_bytes(raw_bytes).and_then(|cmd| extract_executable_path(&cmd))
        } else {
            None
        };

        out.push((
            RegEntryKey {
                hive: hive_name,
                view: view_name,
                subkey,
                name,
            },
            RegEntryVal {
                reg_type,
                value_len: used_len,
                value_sha256,
                target_exe,
            },
        ));
        let Some(next_index) = index.checked_add(1) else {
            break;
        };
        index = next_index;
    }

    Ok(out)
}

fn decode_reg_name(name_buf: &[u16], name_len: u32) -> Result<String> {
    let name_len = usize::try_from(name_len).context("registry name length overflow")?;
    let name_slice = name_buf
        .get(..name_len)
        .context("registry value name length exceeds buffer")?;
    Ok(String::from_utf16_lossy(name_slice))
}

fn decode_reg_name_and_data<'a>(
    name_buf: &[u16],
    name_len: u32,
    data_buf: &'a [u8],
    data_len: u32,
) -> Result<(String, &'a [u8])> {
    let name = decode_reg_name(name_buf, name_len)?;
    let data_len = usize::try_from(data_len).context("registry data length overflow")?;
    let data_slice = data_buf
        .get(..data_len)
        .context("registry value data length exceeds buffer")?;
    Ok((name, data_slice))
}

fn read_startup_dir(
    scope: &'static str,
    dir: &Path,
) -> Result<Vec<(StartupEntryKey, StartupEntryVal)>> {
    let mut entries = Vec::new();
    for (idx, entry_res) in std::fs::read_dir(dir)?.enumerate() {
        if idx >= MAX_DIR_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let attrs = meta.file_attributes();
        if meta.is_dir()
            || (attrs & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_OFFLINE.0)) != 0
        {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }

        // Never ask the shell to resolve untrusted shortcuts. Observe the file itself.
        let target_path = Some(path.clone());

        entries.push((
            StartupEntryKey { scope, file_name },
            StartupEntryVal {
                len: meta.len(),
                modified: meta.last_write_time(),
                attributes: attrs,
                target_path,
            },
        ));
    }
    Ok(entries)
}

fn discover_startup_dirs() -> Vec<(&'static str, PathBuf)> {
    let mut dirs = Vec::new();
    if let Some(p) = known_folder(&FOLDERID_Startup).or_else(|| {
        std::env::var_os("APPDATA")
            .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
    }) {
        dirs.push(("user_startup", p));
    }
    if let Some(p) = known_folder(&FOLDERID_CommonStartup).or_else(|| {
        std::env::var_os("ProgramData")
            .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
    }) {
        dirs.push(("common_startup", p));
    }
    dirs
}

fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
    // SAFETY: SHGetKnownFolderPath allocates a PWSTR freed immediately via CoTaskMemFree.
    let ptr = unsafe { SHGetKnownFolderPath(id, KNOWN_FOLDER_FLAG(0x4000), None) }.ok()?;
    let path = if ptr.is_null() {
        None
    } else {
        // SAFETY: `ptr` is a valid NUL-terminated UTF-16 string returned by SHGetKnownFolderPath.
        let slice = unsafe { ptr.as_wide() };
        Some(PathBuf::from(OsString::from_wide(slice)))
    };
    // SAFETY: `ptr` was allocated by SHGetKnownFolderPath using the COM task allocator.
    unsafe { CoTaskMemFree(Some(ptr.0.cast())) };
    path
}

fn decode_utf16_bytes(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16(&units[..end]).ok()
}

pub fn extract_executable_path(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let exe = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(idx) = lower.find(".exe") {
            let end = idx.checked_add(4)?;
            trimmed.get(..end)?
        } else {
            trimmed.split_whitespace().next()?
        }
    };
    let expanded = expand_env_prefixes(exe);
    let candidate = PathBuf::from(expanded);
    image::local(&candidate).ok()?;
    Some(candidate)
}

fn expand_env_prefixes(input: &str) -> String {
    let mut out = input.to_string();
    for var in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        let token = format!("%{var}%");
        if out
            .to_ascii_lowercase()
            .contains(&token.to_ascii_lowercase())
            && let Ok(val) = std::env::var(var)
        {
            out = replace_case_insensitive(&out, &token, &val);
        }
    }
    out
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower_h = haystack.to_ascii_lowercase();
    let lower_n = needle.to_ascii_lowercase();
    if let Some(pos) = lower_h.find(&lower_n)
        && let Some(prefix) = haystack.get(..pos)
        && let Some(suffix) = haystack.get(pos.saturating_add(needle.len())..)
    {
        let mut s = String::with_capacity(haystack.len().saturating_add(replacement.len()));
        s.push_str(prefix);
        s.push_str(replacement);
        s.push_str(suffix);
        s
    } else {
        haystack.to_string()
    }
}

fn normalize_dir_lower(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        io::Write,
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };
    use windows::Win32::Storage::FileSystem::SetFileAttributesW;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Result<Self> {
            let base = std::env::temp_dir();
            let pid = std::process::id();
            for _ in 0..64 {
                let nonce = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = base.join(format!("antivirust_{tag}_{pid}_{nonce}_{seq}"));
                match fs::create_dir(&dir) {
                    Ok(()) => return Ok(Self(dir)),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            anyhow::bail!("could not allocate unique temp test directory")
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.0)
                && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0
            {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    fn set_hidden(path: &Path) -> Result<()> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated and sets FILE_ATTRIBUTE_HIDDEN on our temporary test entry.
        unsafe { SetFileAttributesW(windows::core::PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_HIDDEN) }?;
        Ok(())
    }

    #[test]
    fn ground_renamer_detects_visible_and_hidden_pair_on_first_scan() -> Result<()> {
        let dir = TempDirGuard::new("ground")?;
        let visible = dir.path().join("foo.exe");
        let hidden = dir.path().join("gfoo.exe");
        File::create(&visible)?;
        File::create(&hidden)?;
        set_hidden(&hidden)?;

        let matches = detect_ground_renamer_pairs(dir.path())?;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].visible, visible);
        assert_eq!(matches[0].hidden, hidden);

        let mut monitor = Monitor::new(vec![dir.path().to_path_buf()]);
        let events = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "ground_renamer_alert");
        let key = GroundPairKey::from_pair(normalize_dir_lower(dir.path()), &visible, &hidden);
        assert!(monitor.ground_alerts.contains_key(&key));
        fs::remove_file(&hidden)?;
        let after_remove = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert!(after_remove.is_empty());
        assert!(monitor.ground_alerts.is_empty());
        Ok(())
    }

    #[test]
    fn ground_renamer_ignores_non_hidden_companion() -> Result<()> {
        let dir = TempDirGuard::new("ground_vis")?;
        File::create(dir.path().join("foo.exe"))?;
        File::create(dir.path().join("gfoo.exe"))?;

        let matches = detect_ground_renamer_pairs(dir.path())?;
        assert!(matches.is_empty());
        Ok(())
    }

    #[test]
    fn ground_renamer_emits_evidence_and_skips_unchanged_pair() -> Result<()> {
        let dir = TempDirGuard::new("ground_ev")?;
        let visible = dir.path().join("foo.exe");
        let hidden = dir.path().join("gfoo.exe");
        let vis_bytes = b"visible-body";
        let hid_bytes = b"hidden-body";
        fs::write(&visible, vis_bytes)?;
        fs::write(&hidden, hid_bytes)?;
        set_hidden(&hidden)?;

        let mut monitor = Monitor::new(vec![dir.path().to_path_buf()]);
        let events = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(events.len(), 1);
        let (event, data) = &events[0];
        assert_eq!(*event, "ground_renamer_alert");
        assert_eq!(data.get("severity").and_then(Value::as_str), Some("red"));
        assert_eq!(
            data.get("trigger").and_then(Value::as_str),
            Some("new_or_reappeared")
        );
        assert_eq!(
            data.get("evidence_complete").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            data.get("digests_match").and_then(Value::as_bool),
            Some(false)
        );

        let vis_ev = data
            .get("visible_evidence")
            .context("missing visible_evidence")?;
        let hid_ev = data
            .get("hidden_evidence")
            .context("missing hidden_evidence")?;
        assert_eq!(
            vis_ev.get("evidence").and_then(Value::as_str),
            Some("available")
        );
        assert_eq!(
            vis_ev.get("sha256").and_then(Value::as_str),
            Some(hex::encode(Sha256::digest(vis_bytes)).as_str())
        );
        assert_eq!(
            vis_ev.get("known_code").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            hid_ev.get("evidence").and_then(Value::as_str),
            Some("available")
        );
        assert_eq!(
            hid_ev.get("sha256").and_then(Value::as_str),
            Some(hex::encode(Sha256::digest(hid_bytes)).as_str())
        );
        for ev in [vis_ev, hid_ev] {
            assert!(matches!(
                ev.get("signature_status").and_then(Value::as_str),
                Some("unknown" | "unsigned")
            ));
        }

        assert!(
            monitor
                .collect_ground_events(std::slice::from_ref(&dir.0))
                .is_empty()
        );
        let alt_dir = PathBuf::from(format!(
            "{}\\",
            dir.path().to_string_lossy().to_ascii_uppercase()
        ));
        assert!(monitor.collect_ground_events(&[alt_dir]).is_empty());
        Ok(())
    }

    #[test]
    fn ground_renamer_realerts_on_changed_pair() -> Result<()> {
        let dir = TempDirGuard::new("ground_chg")?;
        let visible = dir.path().join("foo.exe");
        let hidden = dir.path().join("gfoo.exe");
        fs::write(&visible, b"vis-1")?;
        fs::write(&hidden, b"hid-1")?;
        set_hidden(&hidden)?;

        let mut monitor = Monitor::new(vec![dir.path().to_path_buf()]);
        let first = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(first.len(), 1);
        assert_eq!(
            first[0].1.get("trigger").and_then(Value::as_str),
            Some("new_or_reappeared")
        );

        let vis_v2 = b"vis-version-2";
        fs::write(&visible, vis_v2)?;
        let second = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].0, "ground_renamer_alert");
        assert_eq!(
            second[0].1.get("severity").and_then(Value::as_str),
            Some("red")
        );
        assert_eq!(
            second[0].1.get("trigger").and_then(Value::as_str),
            Some("changed")
        );
        assert_eq!(
            second[0]
                .1
                .get("visible_evidence")
                .and_then(|v| v.get("sha256"))
                .and_then(Value::as_str),
            Some(hex::encode(Sha256::digest(vis_v2)).as_str())
        );
        assert_eq!(
            second[0].1.get("digests_match").and_then(Value::as_bool),
            Some(false)
        );

        {
            let mut h = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&hidden)?;
            h.write_all(vis_v2)?;
        }
        let third = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(third.len(), 1);
        assert_eq!(
            third[0].1.get("trigger").and_then(Value::as_str),
            Some("changed")
        );
        assert_eq!(
            third[0].1.get("digests_match").and_then(Value::as_bool),
            Some(true)
        );
        Ok(())
    }

    #[test]
    fn ground_renamer_realerts_after_removal_and_reappearance() -> Result<()> {
        let dir = TempDirGuard::new("ground_reappear")?;
        let visible = dir.path().join("foo.exe");
        let hidden = dir.path().join("gfoo.exe");
        fs::write(&visible, b"pair-a")?;
        fs::write(&hidden, b"pair-b")?;
        set_hidden(&hidden)?;

        let mut monitor = Monitor::new(vec![dir.path().to_path_buf()]);
        assert_eq!(
            monitor
                .collect_ground_events(std::slice::from_ref(&dir.0))
                .len(),
            1
        );

        fs::remove_file(&hidden)?;
        assert!(
            monitor
                .collect_ground_events(std::slice::from_ref(&dir.0))
                .is_empty()
        );
        assert!(monitor.ground_alerts.is_empty());

        fs::write(&hidden, b"pair-b")?;
        set_hidden(&hidden)?;
        let reappeared = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(reappeared.len(), 1);
        assert_eq!(
            reappeared[0].1.get("severity").and_then(Value::as_str),
            Some("red")
        );
        assert_eq!(
            reappeared[0].1.get("trigger").and_then(Value::as_str),
            Some("new_or_reappeared")
        );
        Ok(())
    }

    #[test]
    fn ground_renamer_ignores_false_positives() -> Result<()> {
        let dir = TempDirGuard::new("ground_fp")?;
        let both_hid_v = dir.path().join("both.exe");
        let both_hid_h = dir.path().join("gboth.exe");
        fs::write(&both_hid_v, b"a")?;
        fs::write(&both_hid_h, b"b")?;
        set_hidden(&both_hid_v)?;
        set_hidden(&both_hid_h)?;

        fs::write(dir.path().join("text.exe"), b"a")?;
        let txt = dir.path().join("gtext.txt");
        fs::write(&txt, b"b")?;
        set_hidden(&txt)?;

        fs::write(dir.path().join("dirpair.exe"), b"a")?;
        let hid_dir = dir.path().join("gdirpair.exe");
        fs::create_dir(&hid_dir)?;
        set_hidden(&hid_dir)?;

        fs::write(dir.path().join(".exe"), b"a")?;
        let bare = dir.path().join("g.exe");
        fs::write(&bare, b"b")?;
        set_hidden(&bare)?;

        let only_hid = dir.path().join("gonly.exe");
        fs::write(&only_hid, b"b")?;
        set_hidden(&only_hid)?;

        fs::write(dir.path().join("wrong.exe"), b"a")?;
        let wrong_pfx = dir.path().join("hwrong.exe");
        fs::write(&wrong_pfx, b"b")?;
        set_hidden(&wrong_pfx)?;

        assert!(detect_ground_renamer_pairs(dir.path())?.is_empty());
        let mut monitor = Monitor::new(vec![dir.path().to_path_buf()]);
        assert!(
            monitor
                .collect_ground_events(std::slice::from_ref(&dir.0))
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn ground_renamer_retains_high_alert_when_hidden_is_inaccessible() -> Result<()> {
        let dir = TempDirGuard::new("ground_locked")?;
        let visible = dir.path().join("foo.exe");
        let hidden = dir.path().join("gfoo.exe");
        let vis_bytes = b"vis-ok";
        fs::write(&visible, vis_bytes)?;
        fs::write(&hidden, b"hid-locked")?;
        set_hidden(&hidden)?;

        let _lock = OpenOptions::new().read(true).share_mode(0).open(&hidden)?;
        let mut monitor = Monitor::new(vec![dir.path().to_path_buf()]);
        let events = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(events.len(), 1);
        let (event, data) = &events[0];
        assert_eq!(*event, "ground_renamer_alert");
        assert_eq!(data.get("severity").and_then(Value::as_str), Some("red"));
        assert_eq!(
            data.get("evidence_complete").and_then(Value::as_bool),
            Some(false)
        );
        assert!(data.get("digests_match").is_some_and(Value::is_null));

        let vis_ev = data
            .get("visible_evidence")
            .context("missing visible_evidence")?;
        let hid_ev = data
            .get("hidden_evidence")
            .context("missing hidden_evidence")?;
        assert_eq!(
            vis_ev.get("evidence").and_then(Value::as_str),
            Some("available")
        );
        assert_eq!(
            vis_ev.get("sha256").and_then(Value::as_str),
            Some(hex::encode(Sha256::digest(vis_bytes)).as_str())
        );
        assert_eq!(
            hid_ev.get("evidence").and_then(Value::as_str),
            Some("unavailable")
        );
        assert!(hid_ev.get("sha256").is_some_and(Value::is_null));
        assert!(hid_ev.get("signature").is_some_and(Value::is_null));
        assert_eq!(
            hid_ev.get("signature_status").and_then(Value::as_str),
            Some("unavailable")
        );
        assert!(
            hid_ev
                .get("reason")
                .and_then(Value::as_str)
                .is_some_and(|r| !r.is_empty())
        );
        Ok(())
    }

    #[test]
    fn ground_renamer_marks_oversized_file_unavailable_without_hashing() -> Result<()> {
        let dir = TempDirGuard::new("ground_size")?;
        let big = dir.path().join("big.exe");
        fs::write(&big, b"0123456789")?;
        let hint = FileHint::from_metadata(&fs::symlink_metadata(&big)?);

        let ev = inspect_ground_file(&big, hint, 4);
        assert!(!ev.is_available());
        assert_eq!(ev.sha256(), None);
        let json_val = ev.to_json();
        assert_eq!(
            json_val.get("evidence").and_then(Value::as_str),
            Some("unavailable")
        );
        assert_eq!(json_val.get("size_bytes").and_then(Value::as_u64), Some(10));
        assert!(
            json_val
                .get("reason")
                .and_then(Value::as_str)
                .is_some_and(|r| r.contains("exceeds inspection limit"))
        );
        Ok(())
    }

    #[test]
    fn ground_renamer_respects_per_scan_inspection_budget() -> Result<()> {
        let dir = TempDirGuard::new("ground_budget")?;
        for i in 0..=MAX_GROUND_INSPECTIONS_PER_SCAN {
            let visible = dir.path().join(format!("p{i:02}.exe"));
            let hidden = dir.path().join(format!("gp{i:02}.exe"));
            fs::write(&visible, format!("v{i:02}"))?;
            fs::write(&hidden, format!("h{i:02}"))?;
            set_hidden(&hidden)?;
        }

        let mut monitor = Monitor::new(vec![dir.path().to_path_buf()]);
        let first = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        let alert_count = first
            .iter()
            .filter(|(e, _)| *e == "ground_renamer_alert")
            .count();
        assert_eq!(alert_count, MAX_GROUND_INSPECTIONS_PER_SCAN);
        let budget_ev = first
            .iter()
            .find(|(e, _)| *e == "ground_inspection_budget_exceeded")
            .context("missing budget exceeded event")?;
        assert_eq!(
            budget_ev.1.get("severity").and_then(Value::as_str),
            Some("red")
        );
        assert_eq!(
            budget_ev.1.get("deferred_pairs").and_then(Value::as_u64),
            Some(1)
        );

        let second = monitor.collect_ground_events(std::slice::from_ref(&dir.0));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].0, "ground_renamer_alert");

        assert!(
            monitor
                .collect_ground_events(std::slice::from_ref(&dir.0))
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn ground_renamer_skips_invalid_dir_and_clears_stale_alert() -> Result<()> {
        let dir = TempDirGuard::new("ground_err")?;
        let sub = dir.path().join("sub");
        fs::create_dir(&sub)?;
        let visible = sub.join("foo.exe");
        let hidden = sub.join("gfoo.exe");
        fs::write(&visible, b"a")?;
        fs::write(&hidden, b"b")?;
        set_hidden(&hidden)?;

        let mut monitor = Monitor::new(vec![sub.clone()]);
        assert_eq!(
            monitor
                .collect_ground_events(std::slice::from_ref(&sub))
                .len(),
            1
        );

        fs::remove_file(&visible)?;
        fs::remove_file(&hidden)?;
        fs::remove_dir(&sub)?;

        let skipped = monitor.collect_ground_events(std::slice::from_ref(&sub));
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].0, "ground_scan_skipped");
        assert!(monitor.ground_alerts.is_empty());

        assert!(detect_ground_renamer_pairs(Path::new(r"\\host\share\folder")).is_err());
        Ok(())
    }

    #[test]
    fn malicious_registry_lengths_and_commands_do_not_panic() -> Result<()> {
        assert!(decode_reg_name_and_data(&[0x0041; 2], 3, &[1, 2], 2).is_err());
        assert!(decode_reg_name_and_data(&[0x0041; 2], u32::MAX, &[1, 2], 2).is_err());
        assert!(decode_reg_name_and_data(&[0x0041; 2], 2, &[1, 2], 3).is_err());
        assert!(decode_reg_name_and_data(&[0x0041; 2], 2, &[1, 2], u32::MAX).is_err());

        let (name, data) = decode_reg_name_and_data(&[0xD800, 0x0041], 2, &[1, 2, 3], 3)?;
        assert_eq!(name, "\u{FFFD}A");
        assert_eq!(data, &[1, 2, 3]);
        assert_eq!(decode_utf16_bytes(&[0x41]), None);
        assert_eq!(decode_utf16_bytes(&[0x00, 0xd8]), None);

        for bad in [
            "",
            "\"",
            "\"\"\"",
            "C:\\a.exe\0evil",
            r"\\host\share\evil.exe",
        ] {
            assert_eq!(extract_executable_path(bad), None);
        }
        assert_eq!(
            replace_case_insensitive("abc\u{00e9}%SYSTEMROOT%xyz", "%SystemRoot%", r"C:\Win"),
            "abc\u{00e9}C:\\Winxyz"
        );
        Ok(())
    }

    #[test]
    fn reg_more_data_classifies_growth_and_oversized_limits() {
        assert_eq!(
            classify_reg_enum_more_data(0, 0),
            RegMoreDataAction::Grow(1)
        );
        assert_eq!(
            classify_reg_enum_more_data(1024, 1500),
            RegMoreDataAction::Grow(2048)
        );
        assert_eq!(
            classify_reg_enum_more_data(1024, 10_000),
            RegMoreDataAction::Grow(10_000)
        );
        assert_eq!(
            classify_reg_enum_more_data(1024, 65_536),
            RegMoreDataAction::Grow(65_536)
        );
        assert_eq!(
            classify_reg_enum_more_data(1024, 65_537),
            RegMoreDataAction::Oversized
        );
        assert_eq!(
            classify_reg_enum_more_data(MAX_REG_VALUE_BYTES, 65_536),
            RegMoreDataAction::Oversized
        );
        assert_eq!(
            classify_reg_enum_more_data(MAX_REG_VALUE_BYTES, 0),
            RegMoreDataAction::Oversized
        );
        assert_eq!(
            classify_reg_enum_more_data(1024, u32::MAX),
            RegMoreDataAction::Oversized
        );

        let oversized = oversized_reg_entry_val(REG_SZ.0, 100_000);
        assert_eq!(oversized.reg_type, REG_SZ.0);
        assert_eq!(oversized.value_len, 100_000);
        assert_eq!(oversized.value_sha256, "oversized");
        assert_eq!(oversized.target_exe, None);
    }

    #[test]
    fn reg_enumeration_grows_below_limit_and_continues_past_oversized_entry() -> Result<()> {
        let write_name = |buf: &mut [u16], name: &str| -> Result<u32> {
            let units: Vec<u16> = name.encode_utf16().collect();
            let dst = buf
                .get_mut(..units.len())
                .context("test name buffer too small")?;
            dst.copy_from_slice(&units);
            u32::try_from(units.len()).context("test name len overflow")
        };

        let mut grown_retried = false;
        let mut saw_metadata_only = false;
        let mut max_seen_data_cap = 0usize;
        let oversized_len = u32::try_from(MAX_REG_VALUE_BYTES + 1)?;

        let entries = enumerate_run_entries(
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "64bit",
            |index, name_buf, data_buf| {
                if let Some(buf) = data_buf.as_ref() {
                    max_seen_data_cap = max_seen_data_cap.max(buf.len());
                }
                match index {
                    0 if !grown_retried => {
                        let buf = data_buf.context("expected data buffer on initial read")?;
                        assert_eq!(buf.len(), INITIAL_REG_DATA_CAP);
                        grown_retried = true;
                        Ok((ERROR_MORE_DATA, 0, 3, 2048))
                    }
                    0 => {
                        let buf = data_buf.context("expected resized data buffer on retry")?;
                        assert_eq!(buf.len(), 2048);
                        let name_len = write_name(name_buf, "Grown")?;
                        let payload = [1u8, 2, 3, 4];
                        buf.get_mut(..payload.len())
                            .context("test data buffer too small")?
                            .copy_from_slice(&payload);
                        Ok((ERROR_SUCCESS, name_len, 3, 4))
                    }
                    1 if data_buf.is_some() => Ok((ERROR_MORE_DATA, 0, REG_SZ.0, oversized_len)),
                    1 => {
                        saw_metadata_only = true;
                        let name_len = write_name(name_buf, "Huge")?;
                        Ok((ERROR_SUCCESS, name_len, REG_SZ.0, oversized_len))
                    }
                    2 => {
                        let buf = data_buf.context("expected data buffer for following entry")?;
                        assert_eq!(buf.len(), 2048);
                        let name_len = write_name(name_buf, "After")?;
                        let payload = [9u8, 8];
                        buf.get_mut(..payload.len())
                            .context("test data buffer too small")?
                            .copy_from_slice(&payload);
                        Ok((ERROR_SUCCESS, name_len, 3, 2))
                    }
                    _ => Ok((ERROR_NO_MORE_ITEMS, 0, 0, 0)),
                }
            },
        )?;

        assert!(grown_retried);
        assert!(saw_metadata_only);
        assert_eq!(max_seen_data_cap, 2048);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0.name, "Grown");
        assert_eq!(entries[0].1.value_len, 4);
        assert_eq!(
            entries[0].1.value_sha256,
            hex::encode(Sha256::digest([1u8, 2, 3, 4]))
        );
        assert_eq!(entries[1].0.name, "Huge");
        assert_eq!(entries[1].1.reg_type, REG_SZ.0);
        assert_eq!(entries[1].1.value_len, MAX_REG_VALUE_BYTES + 1);
        assert_eq!(entries[1].1.value_sha256, "oversized");
        assert_eq!(entries[1].1.target_exe, None);
        assert_eq!(entries[2].0.name, "After");
        assert_eq!(entries[2].1.value_len, 2);
        assert_eq!(
            entries[2].1.value_sha256,
            hex::encode(Sha256::digest([9u8, 8]))
        );
        Ok(())
    }

    #[test]
    fn reg_enumeration_skips_entry_still_more_data_at_cap() -> Result<()> {
        let cap_u32 = u32::try_from(MAX_REG_VALUE_BYTES)?;
        let mut saw_metadata_only = false;

        let entries = enumerate_run_entries(
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "64bit",
            |index, name_buf, data_buf| match index {
                0 if data_buf.is_some() => Ok((ERROR_MORE_DATA, 0, REG_SZ.0, cap_u32)),
                0 => {
                    saw_metadata_only = true;
                    let units: Vec<u16> = "AtCap".encode_utf16().collect();
                    name_buf
                        .get_mut(..units.len())
                        .context("test name buffer too small")?
                        .copy_from_slice(&units);
                    let name_len = u32::try_from(units.len())?;
                    Ok((ERROR_SUCCESS, name_len, REG_SZ.0, cap_u32))
                }
                _ => Ok((ERROR_NO_MORE_ITEMS, 0, 0, 0)),
            },
        )?;

        assert!(saw_metadata_only);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.name, "AtCap");
        assert_eq!(entries[0].1.value_len, MAX_REG_VALUE_BYTES);
        assert_eq!(entries[0].1.value_sha256, "oversized");
        assert_eq!(entries[0].1.target_exe, None);
        Ok(())
    }

    #[test]
    fn registry_target_detection_matches_run_keys() {
        assert!(Monitor::is_monitored_registry_object(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
        ));
        assert!(Monitor::is_monitored_registry_object(
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\Agent"
        ));
        assert!(!Monitor::is_monitored_registry_object(
            r"HKLM\Software\Vendor\Settings\Flag"
        ));
    }
}
