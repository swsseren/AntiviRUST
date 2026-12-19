use std::{
    collections::{BTreeMap, HashSet},
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest as Sha2Digest, Sha256};
use shared::{Digest, format_hex_lower, parse_hex_exact, parse_sha256_hex};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree, NTSTATUS},
        Security::{Authorization::ConvertSidToStringSidW, IsValidSid, PSECURITY_DESCRIPTOR, PSID},
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_TYPE_DISK, FileDispositionInfo, FileRenameInfo,
            GetFileInformationByHandle, GetFileType, SetFileInformationByHandle,
        },
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
    },
    core::{HSTRING, PCSTR, PWSTR},
};

use crate::{
    image::{self, Signature},
    indicator, pending, policy,
};

pub const JOURNAL_VERSION: u32 = 1;
pub const JOURNAL_FILE_NAME: &str = "recovery-journal.json";
pub const PAYLOADS_DIR_NAME: &str = "payloads";
pub const QUARANTINE_SUFFIX: &str = ".avrust_q";

const MAX_DIR_ENTRIES: usize = 10_000;
const MAX_DIR_SCAN_PAIRS: usize = 64;
const MAX_RECOVERY_ENTRIES: usize = 1_024;
const MAX_RECOVERY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TEMP_CREATE_ATTEMPTS: usize = 8;
const COPY_BUF_BYTES: usize = 65_536;

const FILE_READ_ATTRIBUTES_ACCESS: u32 = 0x0080;
const DELETE_ACCESS: u32 = 0x0001_0000;
const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
const FILE_RW_DELETE_ACCESS: u32 = 0x8000_0000 | 0x4000_0000 | DELETE_ACCESS;
const JOURNAL_BACKUP_PREFIX: &str = ".recovery-journal.bak.";
const SE_FILE_OBJECT: i32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;

// Win32 FILE_RENAME_INFO layout: ReplaceIfExists/Flags, HANDLE RootDirectory,
// DWORD FileNameLength, followed by UTF-16LE FileName bytes.
const RENAME_OFFSET_FLAGS: usize = 0;
const RENAME_OFFSET_ROOT_DIR: usize = size_of::<usize>();
const RENAME_OFFSET_NAME_LEN: usize = size_of::<usize>() * 2;
const RENAME_OFFSET_FILE_NAME: usize = RENAME_OFFSET_NAME_LEN + size_of::<u32>();
const RENAME_MIN_STRUCT_SIZE: usize =
    (RENAME_OFFSET_FILE_NAME + size_of::<u16>()).next_multiple_of(size_of::<usize>());

const FILE_STREAM_INFO_CLASS: u32 = 22;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const MAX_STREAM_INFO_BYTES: usize = 65_536;
const MAX_STREAM_ENTRIES: usize = 1_024;

const STARTUP_SEG_SEQ: &[&str] = &["microsoft", "windows", "start menu", "programs", "startup"];

const RESERVED_DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

pub type EntryId = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub link_count: u32,
    pub size_bytes: u64,
    pub attributes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    Valid(Digest),
    BadDigest,
    Unsigned,
    Unknown(i32),
}

impl SignatureKind {
    fn from_image_sig(sig: &Signature) -> Self {
        match *sig {
            Signature::Valid(d) => Self::Valid(d),
            Signature::BadDigest => Self::BadDigest,
            Signature::Unsigned => Self::Unsigned,
            Signature::Unknown(code) => Self::Unknown(code),
        }
    }

    pub fn status_label(self) -> &'static str {
        match self {
            Self::Valid(_) => "valid",
            Self::BadDigest => "bad_digest",
            Self::Unsigned => "unsigned",
            Self::Unknown(_) => "unknown",
        }
    }

    pub fn signer_digest(self) -> Option<Digest> {
        match self {
            Self::Valid(d) => Some(d),
            _ => None,
        }
    }

    fn from_journal_fields(status: &str, signer: Option<Digest>) -> Result<Self> {
        match status {
            "valid" => Ok(Self::Valid(
                signer.context("valid signature missing signer digest")?,
            )),
            "bad_digest" if signer.is_none() => Ok(Self::BadDigest),
            "unsigned" if signer.is_none() => Ok(Self::Unsigned),
            "unknown" if signer.is_none() => Ok(Self::Unknown(-1)),
            _ => bail!("invalid journal signature fields"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFileEvidence {
    pub path: PathBuf,
    pub sha256: Digest,
    pub identity: FileIdentity,
    pub signature: SignatureKind,
    pub known_code: bool,
}

impl VerifiedFileEvidence {
    fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "sha256": format_hex_lower(&self.sha256),
            "volume_serial": self.identity.volume_serial,
            "file_index": self.identity.file_index.to_string(),
            "link_count": self.identity.link_count,
            "size_bytes": self.identity.size_bytes,
            "attributes": self.identity.attributes,
            "signature_status": self.signature.status_label(),
            "signer_sha256": self.signature.signer_digest().map(|d| format_hex_lower(&d)),
            "known_code": self.known_code,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadVerification {
    pub sha256: Digest,
    pub identity: FileIdentity,
    pub signature: SignatureKind,
    pub known_code: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairCandidate {
    Regular {
        visible: PathBuf,
        hidden: PathBuf,
    },
    Suspicious {
        visible: PathBuf,
        hidden: PathBuf,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairRole {
    Visible,
    Hidden,
}

impl PairRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Visible => "visible",
            Self::Hidden => "hidden",
        }
    }

    fn from_label(s: &str) -> Result<Self> {
        match s {
            "visible" => Ok(Self::Visible),
            "hidden" => Ok(Self::Hidden),
            _ => bail!("invalid pair role"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairClassification {
    ConfirmedIndicatorMatch,
    NamePatternOnlyNeedsReview,
    AmbiguousRefused,
}

impl PairClassification {
    pub fn label(self) -> &'static str {
        match self {
            Self::ConfirmedIndicatorMatch => "confirmed_indicator_match",
            Self::NamePatternOnlyNeedsReview => "name_pattern_only_needs_review",
            Self::AmbiguousRefused => "ambiguous_refused",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    Preparing,
    Committed,
    RestorePreparing,
    Restored,
    Aborted,
    RestoreConflict,
}

impl EntryState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Committed => "committed",
            Self::RestorePreparing => "restore_preparing",
            Self::Restored => "restored",
            Self::Aborted => "aborted",
            Self::RestoreConflict => "restore_conflict",
        }
    }

    fn from_label(s: &str) -> Result<Self> {
        match s {
            "preparing" => Ok(Self::Preparing),
            "committed" => Ok(Self::Committed),
            "restore_preparing" => Ok(Self::RestorePreparing),
            "restored" => Ok(Self::Restored),
            "aborted" => Ok(Self::Aborted),
            "restore_conflict" => Ok(Self::RestoreConflict),
            _ => bail!("invalid journal entry state"),
        }
    }

    fn is_interrupted(self) -> bool {
        matches!(self, Self::Preparing | Self::RestorePreparing)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub entry_id: EntryId,
    pub pair_id: EntryId,
    pub role: PairRole,
    pub state: EntryState,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub source_path: PathBuf,
    pub source_sha256: Digest,
    pub source_volume_serial: u32,
    pub source_file_index: u64,
    pub source_size_bytes: u64,
    pub source_attributes: u32,
    pub source_signature_status: &'static str,
    pub source_signer_sha256: Option<Digest>,
    pub known_code: bool,
    pub payload_rel_path: String,
    pub restore_destination: Option<PathBuf>,
    pub restored_at_ms: Option<u64>,
    pub restore_trust_anchor: Option<String>,
    pub restore_expected_signer: Option<Digest>,
    pub note: Option<String>,
}

impl JournalEntry {
    fn to_json(&self) -> Value {
        json!({
            "entry_id": format_hex_lower(&self.entry_id),
            "pair_id": format_hex_lower(&self.pair_id),
            "role": self.role.label(),
            "state": self.state.label(),
            "created_at_ms": self.created_at_ms,
            "updated_at_ms": self.updated_at_ms,
            "source_path": self.source_path,
            "source_sha256": format_hex_lower(&self.source_sha256),
            "source_volume_serial": self.source_volume_serial,
            "source_file_index": self.source_file_index.to_string(),
            "source_size_bytes": self.source_size_bytes,
            "source_attributes": self.source_attributes,
            "source_signature_status": self.source_signature_status,
            "source_signer_sha256": self.source_signer_sha256.map(|d| format_hex_lower(&d)),
            "known_code": self.known_code,
            "payload_rel_path": self.payload_rel_path,
            "originals_preserved": true,
            "restore_destination": self.restore_destination,
            "restored_at_ms": self.restored_at_ms,
            "restore_trust_anchor": self.restore_trust_anchor,
            "restore_expected_signer": self.restore_expected_signer.map(|d| format_hex_lower(&d)),
            "note": self.note,
        })
    }

    fn from_json(v: &Value) -> Result<Self> {
        let obj = v.as_object().context("journal entry must be object")?;
        let entry_id = parse_nonzero_entry_id(req_str(obj, "entry_id")?)?;
        let pair_id = parse_nonzero_entry_id(req_str(obj, "pair_id")?)?;
        let role = PairRole::from_label(req_str(obj, "role")?)?;
        let state = EntryState::from_label(req_str(obj, "state")?)?;
        let created_at_ms = req_u64(obj, "created_at_ms")?;
        let updated_at_ms = req_u64(obj, "updated_at_ms")?;
        let source_path_str = req_str(obj, "source_path")?;
        let source_path = PathBuf::from(source_path_str);
        validate_strict_local_path(&source_path)?;
        let source_sha256 =
            parse_sha256_hex(req_str(obj, "source_sha256")?).context("invalid source_sha256")?;
        let source_volume_serial = u32::try_from(req_u64(obj, "source_volume_serial")?)
            .context("source_volume_serial overflow")?;
        let source_file_index: u64 = req_str(obj, "source_file_index")?
            .parse()
            .context("invalid source_file_index")?;
        let source_size_bytes = req_u64(obj, "source_size_bytes")?;
        ensure!(
            source_size_bytes <= MAX_RECOVERY_BYTES,
            "journal entry size exceeds limit"
        );
        let source_attributes = u32::try_from(req_u64(obj, "source_attributes")?)
            .context("source_attributes overflow")?;
        let sig_status_raw = req_str(obj, "source_signature_status")?;
        let source_signer_sha256 = opt_str(obj, "source_signer_sha256")?
            .map(parse_sha256_hex)
            .transpose()
            .context("invalid source_signer_sha256")?;
        let sig_kind = SignatureKind::from_journal_fields(sig_status_raw, source_signer_sha256)?;
        let known_code = obj
            .get("known_code")
            .and_then(Value::as_bool)
            .context("journal known_code must be boolean")?;
        let expected_rel = expected_payload_rel_path(&entry_id, role);
        let payload_rel_path = req_str(obj, "payload_rel_path")?;
        ensure!(
            payload_rel_path == expected_rel,
            "journal payload_rel_path mismatch"
        );
        let restore_destination = match opt_str(obj, "restore_destination")? {
            Some(s) => {
                let p = PathBuf::from(s);
                validate_strict_local_path(&p)?;
                Some(p)
            }
            None => None,
        };
        let restored_at_ms = opt_u64(obj, "restored_at_ms")?;
        let restore_trust_anchor = opt_str(obj, "restore_trust_anchor")?.map(str::to_owned);
        let restore_expected_signer = opt_str(obj, "restore_expected_signer")?
            .map(parse_sha256_hex)
            .transpose()
            .context("invalid restore_expected_signer")?;
        let note = opt_str(obj, "note")?.map(str::to_owned);
        Ok(Self {
            entry_id,
            pair_id,
            role,
            state,
            created_at_ms,
            updated_at_ms,
            source_path,
            source_sha256,
            source_volume_serial,
            source_file_index,
            source_size_bytes,
            source_attributes,
            source_signature_status: sig_kind.status_label(),
            source_signer_sha256,
            known_code,
            payload_rel_path: expected_rel,
            restore_destination,
            restored_at_ms,
            restore_trust_anchor,
            restore_expected_signer,
            note,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryJournal {
    pub version: u32,
    pub entries: Vec<JournalEntry>,
}

impl Default for RecoveryJournal {
    fn default() -> Self {
        Self {
            version: JOURNAL_VERSION,
            entries: Vec::new(),
        }
    }
}

impl RecoveryJournal {
    pub fn to_json(&self) -> Value {
        json!({
            "version": self.version,
            "entries": self.entries.iter().map(JournalEntry::to_json).collect::<Vec<_>>(),
        })
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= MAX_JOURNAL_BYTES,
            "journal exceeds size limit"
        );
        let val: Value = serde_json::from_slice(bytes).context("parse recovery journal")?;
        let obj = val.as_object().context("journal root must be object")?;
        let version = u32::try_from(req_u64(obj, "version")?).context("journal version invalid")?;
        ensure!(
            version == JOURNAL_VERSION,
            "unsupported recovery journal version"
        );
        let arr = obj
            .get("entries")
            .and_then(Value::as_array)
            .context("journal entries must be array")?;
        ensure!(
            arr.len() <= MAX_RECOVERY_ENTRIES,
            "journal entry count exceeds limit"
        );
        let mut entries = Vec::with_capacity(arr.len());
        let mut seen = HashSet::new();
        for item in arr {
            let entry = JournalEntry::from_json(item)?;
            ensure!(seen.insert(entry.entry_id), "duplicate journal entry_id");
            entries.push(entry);
        }
        Ok(Self { version, entries })
    }

    fn has_interrupted(&self) -> bool {
        self.entries.iter().any(|e| e.state.is_interrupted())
    }

    fn has_committed_copy(&self, source_path: &Path, sha256: &Digest) -> bool {
        self.entries.iter().any(|e| {
            e.state == EntryState::Committed
                && e.source_sha256 == *sha256
                && policy::paths_equal_normalized(&e.source_path, source_path)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairPlanItem {
    pub directory: PathBuf,
    pub visible_path: PathBuf,
    pub hidden_path: PathBuf,
    pub classification: PairClassification,
    pub quarantine_eligible: bool,
    pub refusal_reason: Option<String>,
    pub visible_evidence: Option<VerifiedFileEvidence>,
    pub hidden_evidence: Option<VerifiedFileEvidence>,
}

impl PairPlanItem {
    pub fn to_json(&self) -> Value {
        json!({
            "directory": self.directory,
            "visible_path": self.visible_path,
            "hidden_path": self.hidden_path,
            "classification": self.classification.label(),
            "quarantine_eligible": self.quarantine_eligible,
            "refusal_reason": self.refusal_reason,
            "visible_evidence": self.visible_evidence.as_ref().map(VerifiedFileEvidence::to_json),
            "hidden_evidence": self.hidden_evidence.as_ref().map(VerifiedFileEvidence::to_json),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlanReport {
    pub pairs: Vec<PairPlanItem>,
    pub skipped_dirs: Vec<(PathBuf, String)>,
    pub truncated: bool,
}

impl RecoveryPlanReport {
    pub fn to_json(&self) -> Value {
        let skipped: Vec<Value> = self
            .skipped_dirs
            .iter()
            .map(|(dir, reason)| json!({"directory": dir, "reason": reason}))
            .collect();
        json!({
            "dry_run": true,
            "mode": "recovery_plan",
            "offline_only": true,
            "auto_execution": false,
            "originals_preserved": true,
            "process_manipulation": false,
            "pair_count": self.pairs.len(),
            "truncated": self.truncated,
            "skipped_dirs": skipped,
            "pairs": self.pairs.iter().map(PairPlanItem::to_json).collect::<Vec<_>>(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineItemOutcome {
    pub source_path: PathBuf,
    pub role: Option<PairRole>,
    pub entry_id: Option<EntryId>,
    pub payload_rel_path: Option<String>,
    pub status: &'static str,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReport {
    pub quarantined: usize,
    pub aborted: usize,
    pub skipped_existing: usize,
    pub refused_pairs: usize,
    pub truncated: bool,
    pub outcomes: Vec<QuarantineItemOutcome>,
}

impl QuarantineReport {
    pub fn to_json(&self) -> Value {
        let outcomes: Vec<Value> = self
            .outcomes
            .iter()
            .map(|o| {
                json!({
                    "source_path": o.source_path,
                    "role": o.role.map(PairRole::label),
                    "entry_id": o.entry_id.map(|id| format_hex_lower(&id)),
                    "payload_rel_path": o.payload_rel_path,
                    "status": o.status,
                    "reason": o.reason,
                    "originals_preserved": true,
                })
            })
            .collect();
        json!({
            "dry_run": true,
            "mode": "quarantine_isolated",
            "offline_only": true,
            "auto_execution": false,
            "originals_preserved": true,
            "process_manipulation": false,
            "quarantined": self.quarantined,
            "aborted": self.aborted,
            "skipped_existing": self.skipped_existing,
            "refused_pairs": self.refused_pairs,
            "truncated": self.truncated,
            "outcomes": outcomes,
        })
    }
}

#[derive(Debug, Clone)]
pub struct QuarantineOptions {
    pub recovery_dir: PathBuf,
    pub watch_dirs: Vec<PathBuf>,
    pub confirm_offline_recovery: bool,
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub recovery_dir: PathBuf,
    pub entry_id: EntryId,
    pub destination: PathBuf,
    pub trusted_sha256: Option<Digest>,
    pub expected_signer: Option<Digest>,
    pub confirm_offline_recovery: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub entry_id: EntryId,
    pub destination: PathBuf,
    pub sha256: Digest,
    pub trust_anchor: String,
    pub status: &'static str,
}

impl RestoreReport {
    pub fn to_json(&self) -> Value {
        json!({
            "dry_run": true,
            "mode": "restore_isolated",
            "offline_only": true,
            "auto_execution": false,
            "payload_preserved": true,
            "process_manipulation": false,
            "entry_id": format_hex_lower(&self.entry_id),
            "destination": self.destination,
            "sha256": format_hex_lower(&self.sha256),
            "trust_anchor": self.trust_anchor,
            "status": self.status,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    pub entry_count: usize,
    pub interrupted_count: usize,
    pub reconciled_count: usize,
    pub conflict_count: usize,
    pub entries: Vec<Value>,
}

impl StatusReport {
    pub fn to_json(&self) -> Value {
        json!({
            "dry_run": true,
            "mode": "recovery_status",
            "offline_only": true,
            "auto_execution": false,
            "originals_preserved": true,
            "process_manipulation": false,
            "entry_count": self.entry_count,
            "interrupted_count": self.interrupted_count,
            "reconciled_count": self.reconciled_count,
            "conflict_count": self.conflict_count,
            "entries": self.entries,
        })
    }
}

pub enum DestProbe {
    Vacant,
    Present {
        sha256: Option<Digest>,
        size_bytes: Option<u64>,
        signature: Option<SignatureKind>,
        known_code: Option<bool>,
        valid: bool,
    },
}

pub trait RecoveryBackend {
    fn is_elevated(&self) -> Result<bool>;
    fn now_ms(&self) -> u64;
    fn generate_id(&mut self) -> Result<EntryId>;
    fn system_root(&self) -> PathBuf;
    fn verify_recovery_dir_owner(&self, recovery_dir: &Path) -> Result<()>;
    fn scan_pair_candidates(&self, dir: &Path) -> Result<Vec<PairCandidate>>;
    fn inspect_file_verified(&self, path: &Path) -> Result<VerifiedFileEvidence>;
    fn prepare_recovery_dir(&mut self, recovery_dir: &Path) -> Result<()>;
    fn load_journal(&self, recovery_dir: &Path) -> Result<RecoveryJournal>;
    fn save_journal(&mut self, recovery_dir: &Path, journal: &RecoveryJournal) -> Result<()>;
    fn quarantine_copy_verified(
        &mut self,
        expected: &VerifiedFileEvidence,
        recovery_dir: &Path,
        payload_rel_path: &str,
    ) -> Result<()>;
    fn inspect_payload_verified(
        &self,
        recovery_dir: &Path,
        entry: &JournalEntry,
    ) -> Result<PayloadVerification>;
    fn probe_destination_parent(&self, dest: &Path) -> Result<bool>;
    fn probe_destination(&self, dest: &Path) -> Result<DestProbe>;
    fn restore_copy_verified(
        &mut self,
        recovery_dir: &Path,
        entry: &JournalEntry,
        dest: &Path,
        expected_signer: Option<Digest>,
    ) -> Result<()>;
}

pub fn parse_nonzero_entry_id(input: &str) -> Result<EntryId> {
    let id = parse_hex_exact::<16>(input).context("entry id must be 32 hex chars")?;
    ensure!(id.iter().any(|&b| b != 0), "zero entry id rejected");
    Ok(id)
}

pub fn expected_payload_rel_path(entry_id: &EntryId, role: PairRole) -> String {
    format!(
        "{PAYLOADS_DIR_NAME}/{}.{}{QUARANTINE_SUFFIX}",
        format_hex_lower(entry_id),
        role.label()
    )
}

fn is_reserved_windows_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_lowercase();
    RESERVED_DEVICE_NAMES.contains(&stem.as_str())
}

pub fn validate_strict_local_path(path: &Path) -> Result<()> {
    ensure!(
        policy::is_strict_local_file_path(path),
        "strict normalized absolute local path required"
    );
    let raw = path.to_str().context("non-Unicode path")?;
    ensure!(!raw.ends_with('\\'), "trailing backslash rejected");
    for seg in raw[3..].split('\\') {
        ensure!(
            !is_reserved_windows_name(seg),
            "reserved Windows device name rejected"
        );
    }
    Ok(())
}

fn lower_segments(path: &Path) -> Option<(u8, Vec<String>)> {
    validate_strict_local_path(path).ok()?;
    let raw = path.to_str()?;
    let drive = raw.as_bytes()[0].to_ascii_lowercase();
    let segs = raw[3..].split('\\').map(str::to_ascii_lowercase).collect();
    Some((drive, segs))
}

fn is_same_or_under(path: &Path, dir: &Path) -> bool {
    let (Some((pd, ps)), Some((dd, ds))) = (lower_segments(path), lower_segments(dir)) else {
        return false;
    };
    pd == dd && ps.len() >= ds.len() && ps[..ds.len()] == ds[..]
}

fn has_segment_seq(haystack: &[String], needle: &[&str]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|w| w.iter().zip(needle.iter()).all(|(a, b)| a == b))
}

fn is_forbidden_root_dir(segs: &[String], drive: u8, sys_root: &Path) -> bool {
    let Some(first) = segs.first().map(String::as_str) else {
        return true;
    };
    if matches!(
        first,
        "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "system volume information"
            | "$recycle.bin"
    ) {
        return true;
    }
    if first == "recovery"
        && let Some((sd, _)) = lower_segments(sys_root)
        && sd == drive
    {
        return true;
    }
    has_segment_seq(segs, STARTUP_SEG_SEQ)
}

pub fn validate_isolated_recovery_dir_path(
    recovery_dir: &Path,
    sys_root: &Path,
    source_dirs: &[PathBuf],
) -> Result<()> {
    validate_strict_local_path(recovery_dir)?;
    let (drive, segs) =
        lower_segments(recovery_dir).context("invalid isolated recovery directory")?;
    ensure!(
        !is_forbidden_root_dir(&segs, drive, sys_root),
        "recovery directory inside protected system/program path rejected"
    );
    let probe = recovery_dir.join("probe.exe");
    ensure!(
        policy::is_protected_process_path(&probe, sys_root).is_none(),
        "recovery directory rejected by protected path policy"
    );
    for src in source_dirs {
        ensure!(
            !is_same_or_under(recovery_dir, src) && !is_same_or_under(src, recovery_dir),
            "recovery directory must be isolated from source directories"
        );
    }
    Ok(())
}

pub fn validate_restore_destination_path(
    dest: &Path,
    recovery_dir: &Path,
    sys_root: &Path,
) -> Result<()> {
    validate_strict_local_path(dest)?;
    let (drive, segs) = lower_segments(dest).context("invalid restore destination")?;
    ensure!(
        segs.len() >= 2,
        "restore destination requires a parent directory"
    );
    ensure!(
        !is_same_or_under(dest, recovery_dir),
        "restore destination inside recovery directory rejected"
    );
    let parent_segs = &segs[..segs.len() - 1];
    ensure!(
        !is_forbidden_root_dir(parent_segs, drive, sys_root),
        "restore destination inside protected system/program path rejected"
    );
    if let Some(reason) = policy::is_protected_process_path(dest, sys_root) {
        bail!("restore destination rejected by protected path policy ({reason})");
    }
    Ok(())
}

fn trust_anchor_label(trusted_sha256: Option<Digest>, expected_signer: Option<Digest>) -> String {
    match (trusted_sha256.is_some(), expected_signer.is_some()) {
        (true, true) => "trusted_sha256+expected_signer".into(),
        (true, false) => "trusted_sha256".into(),
        (false, true) => "expected_signer".into(),
        (false, false) => "none".into(),
    }
}

fn validate_pair_evidence(
    vis: &VerifiedFileEvidence,
    hid: &VerifiedFileEvidence,
    sys_root: &Path,
) -> (PairClassification, bool, Option<String>) {
    if let Some(reason) = policy::is_protected_process_path(&vis.path, sys_root)
        .or_else(|| policy::is_protected_process_path(&hid.path, sys_root))
    {
        return (
            PairClassification::AmbiguousRefused,
            false,
            Some(format!("protected_target:{reason}")),
        );
    }
    if vis.identity.volume_serial == hid.identity.volume_serial
        && vis.identity.file_index == hid.identity.file_index
    {
        return (
            PairClassification::AmbiguousRefused,
            false,
            Some("aliased_pair_same_file_index".into()),
        );
    }
    for ev in [vis, hid] {
        if ev.identity.link_count != 1 {
            return (
                PairClassification::AmbiguousRefused,
                false,
                Some("hardlink_or_invalid_link_count".into()),
            );
        }
        if ev.identity.attributes & image::DISALLOWED_ATTRS != 0 {
            return (
                PairClassification::AmbiguousRefused,
                false,
                Some("disallowed_file_attributes".into()),
            );
        }
        if ev.identity.size_bytes > MAX_RECOVERY_BYTES {
            return (
                PairClassification::AmbiguousRefused,
                false,
                Some("file_exceeds_size_limit".into()),
            );
        }
    }
    if vis.known_code || hid.known_code {
        return (PairClassification::ConfirmedIndicatorMatch, true, None);
    }
    (
        PairClassification::NamePatternOnlyNeedsReview,
        false,
        Some("known_malicious_content_indicator_required".into()),
    )
}

pub fn build_recovery_plan(
    backend: &impl RecoveryBackend,
    watch_dirs: &[PathBuf],
) -> RecoveryPlanReport {
    let sys_root = backend.system_root();
    let mut pairs = Vec::new();
    let mut skipped_dirs = Vec::new();
    let mut seen_dirs = HashSet::new();
    let mut truncated = false;

    for dir in watch_dirs {
        let key = dir.to_string_lossy().to_ascii_lowercase();
        if !seen_dirs.insert(key) {
            continue;
        }
        if let Err(err) = validate_strict_local_path(dir) {
            skipped_dirs.push((dir.clone(), err.to_string()));
            continue;
        }
        let candidates = match backend.scan_pair_candidates(dir) {
            Ok(c) => c,
            Err(err) => {
                skipped_dirs.push((dir.clone(), err.to_string()));
                continue;
            }
        };
        for cand in candidates {
            if pairs.len() >= MAX_DIR_SCAN_PAIRS {
                truncated = true;
                break;
            }
            match cand {
                PairCandidate::Suspicious {
                    visible,
                    hidden,
                    reason,
                } => pairs.push(PairPlanItem {
                    directory: dir.clone(),
                    visible_path: visible,
                    hidden_path: hidden,
                    classification: PairClassification::AmbiguousRefused,
                    quarantine_eligible: false,
                    refusal_reason: Some(reason.into()),
                    visible_evidence: None,
                    hidden_evidence: None,
                }),
                PairCandidate::Regular { visible, hidden } => {
                    let vis_ev = backend.inspect_file_verified(&visible);
                    let hid_ev = backend.inspect_file_verified(&hidden);
                    match (vis_ev, hid_ev) {
                        (Ok(vis), Ok(hid)) => {
                            let (classification, eligible, reason) =
                                validate_pair_evidence(&vis, &hid, &sys_root);
                            pairs.push(PairPlanItem {
                                directory: dir.clone(),
                                visible_path: visible,
                                hidden_path: hidden,
                                classification,
                                quarantine_eligible: eligible,
                                refusal_reason: reason,
                                visible_evidence: Some(vis),
                                hidden_evidence: Some(hid),
                            });
                        }
                        (vis_res, hid_res) => {
                            let mut reasons = Vec::new();
                            let visible_evidence = match vis_res {
                                Ok(ev) => Some(ev),
                                Err(e) => {
                                    reasons.push(format!("visible:{e}"));
                                    None
                                }
                            };
                            let hidden_evidence = match hid_res {
                                Ok(ev) => Some(ev),
                                Err(e) => {
                                    reasons.push(format!("hidden:{e}"));
                                    None
                                }
                            };
                            pairs.push(PairPlanItem {
                                directory: dir.clone(),
                                visible_path: visible,
                                hidden_path: hidden,
                                classification: PairClassification::AmbiguousRefused,
                                quarantine_eligible: false,
                                refusal_reason: Some(reasons.join("; ")),
                                visible_evidence,
                                hidden_evidence,
                            });
                        }
                    }
                }
            }
        }
    }

    RecoveryPlanReport {
        pairs,
        skipped_dirs,
        truncated,
    }
}

pub fn quarantine_isolated(
    backend: &mut impl RecoveryBackend,
    opts: &QuarantineOptions,
) -> Result<QuarantineReport> {
    ensure!(
        !backend.is_elevated()?,
        "isolated quarantine requires a non-elevated user token"
    );
    ensure!(
        opts.confirm_offline_recovery,
        "--quarantine-isolated requires separate --confirm-offline-recovery"
    );
    ensure!(
        !opts.watch_dirs.is_empty(),
        "--quarantine-isolated requires at least one --watch directory"
    );
    let sys_root = backend.system_root();
    validate_isolated_recovery_dir_path(&opts.recovery_dir, &sys_root, &opts.watch_dirs)?;
    backend.verify_recovery_dir_owner(&opts.recovery_dir)?;
    backend.prepare_recovery_dir(&opts.recovery_dir)?;
    let mut journal = backend.load_journal(&opts.recovery_dir)?;
    ensure!(
        !journal.has_interrupted(),
        "interrupted journal entries require --recovery-status --reconcile-interrupted first"
    );

    let plan = build_recovery_plan(backend, &opts.watch_dirs);
    ensure!(
        plan.skipped_dirs.is_empty(),
        "one or more watch directories failed validation; refusing partial quarantine"
    );

    let mut report = QuarantineReport {
        quarantined: 0,
        aborted: 0,
        skipped_existing: 0,
        refused_pairs: 0,
        truncated: plan.truncated,
        outcomes: Vec::new(),
    };

    for pair in plan.pairs {
        if pair.classification != PairClassification::ConfirmedIndicatorMatch
            || !pair.quarantine_eligible
        {
            report.refused_pairs += 1;
            report.outcomes.push(QuarantineItemOutcome {
                source_path: pair.visible_path,
                role: None,
                entry_id: None,
                payload_rel_path: None,
                status: "refused",
                reason: pair.refusal_reason,
            });
            continue;
        }
        let (Some(vis), Some(hid)) = (pair.visible_evidence, pair.hidden_evidence) else {
            report.refused_pairs += 1;
            report.outcomes.push(QuarantineItemOutcome {
                source_path: pair.visible_path,
                role: None,
                entry_id: None,
                payload_rel_path: None,
                status: "refused",
                reason: Some("missing_verified_evidence".into()),
            });
            continue;
        };
        if is_same_or_under(&vis.path, &opts.recovery_dir)
            || is_same_or_under(&hid.path, &opts.recovery_dir)
        {
            report.refused_pairs += 1;
            report.outcomes.push(QuarantineItemOutcome {
                source_path: vis.path,
                role: None,
                entry_id: None,
                payload_rel_path: None,
                status: "refused",
                reason: Some("source_inside_recovery_dir".into()),
            });
            continue;
        }
        if journal.has_committed_copy(&vis.path, &vis.sha256)
            && journal.has_committed_copy(&hid.path, &hid.sha256)
        {
            report.skipped_existing += 2;
            continue;
        }
        ensure!(
            journal.entries.len().saturating_add(2) <= MAX_RECOVERY_ENTRIES,
            "recovery journal capacity reached"
        );
        let pair_id = backend.generate_id()?;
        for (role, ev) in [(PairRole::Visible, vis), (PairRole::Hidden, hid)] {
            if journal.has_committed_copy(&ev.path, &ev.sha256) {
                report.skipped_existing += 1;
                continue;
            }
            let entry_id = backend.generate_id()?;
            let rel_path = expected_payload_rel_path(&entry_id, role);
            let now = backend.now_ms();
            let entry = JournalEntry {
                entry_id,
                pair_id,
                role,
                state: EntryState::Preparing,
                created_at_ms: now,
                updated_at_ms: now,
                source_path: ev.path.clone(),
                source_sha256: ev.sha256,
                source_volume_serial: ev.identity.volume_serial,
                source_file_index: ev.identity.file_index,
                source_size_bytes: ev.identity.size_bytes,
                source_attributes: ev.identity.attributes,
                source_signature_status: ev.signature.status_label(),
                source_signer_sha256: ev.signature.signer_digest(),
                known_code: ev.known_code,
                payload_rel_path: rel_path.clone(),
                restore_destination: None,
                restored_at_ms: None,
                restore_trust_anchor: None,
                restore_expected_signer: None,
                note: None,
            };
            let idx = journal.entries.len();
            journal.entries.push(entry);
            backend.save_journal(&opts.recovery_dir, &journal)?;

            match backend.quarantine_copy_verified(&ev, &opts.recovery_dir, &rel_path) {
                Ok(()) => {
                    if let Some(slot) = journal.entries.get_mut(idx) {
                        slot.state = EntryState::Committed;
                        slot.updated_at_ms = backend.now_ms();
                    }
                    backend.save_journal(&opts.recovery_dir, &journal)?;
                    report.quarantined += 1;
                    report.outcomes.push(QuarantineItemOutcome {
                        source_path: ev.path,
                        role: Some(role),
                        entry_id: Some(entry_id),
                        payload_rel_path: Some(rel_path),
                        status: "quarantined_copy_verified",
                        reason: None,
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    if let Some(slot) = journal.entries.get_mut(idx) {
                        slot.state = EntryState::Aborted;
                        slot.updated_at_ms = backend.now_ms();
                        slot.note = Some(msg.clone());
                    }
                    backend.save_journal(&opts.recovery_dir, &journal)?;
                    report.aborted += 1;
                    report.outcomes.push(QuarantineItemOutcome {
                        source_path: ev.path,
                        role: Some(role),
                        entry_id: Some(entry_id),
                        payload_rel_path: Some(rel_path),
                        status: "aborted",
                        reason: Some(msg),
                    });
                }
            }
        }
    }

    Ok(report)
}

pub fn restore_isolated(
    backend: &mut impl RecoveryBackend,
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    ensure!(
        !backend.is_elevated()?,
        "isolated restore requires a non-elevated user token"
    );
    ensure!(
        opts.confirm_offline_recovery,
        "--restore-isolated requires separate --confirm-offline-recovery"
    );
    ensure!(
        opts.trusted_sha256.is_some() || opts.expected_signer.is_some(),
        "restore requires --trusted-sha256 or --expected-signer"
    );
    let sys_root = backend.system_root();
    validate_isolated_recovery_dir_path(&opts.recovery_dir, &sys_root, &[])?;
    validate_restore_destination_path(&opts.destination, &opts.recovery_dir, &sys_root)?;
    backend.verify_recovery_dir_owner(&opts.recovery_dir)?;
    backend.prepare_recovery_dir(&opts.recovery_dir)?;

    let mut journal = backend.load_journal(&opts.recovery_dir)?;
    ensure!(
        !journal.has_interrupted(),
        "interrupted journal entries require --recovery-status --reconcile-interrupted first"
    );
    let idx = journal
        .entries
        .iter()
        .position(|e| e.entry_id == opts.entry_id)
        .context("recovery entry id not found")?;
    let entry = journal
        .entries
        .get(idx)
        .cloned()
        .context("recovery entry missing")?;
    ensure!(
        entry.state == EntryState::Committed,
        "only committed entries can be restored (state={})",
        entry.state.label()
    );
    if let Some(trusted) = opts.trusted_sha256 {
        ensure!(
            trusted == entry.source_sha256,
            "trusted SHA-256 does not match journal entry"
        );
    }

    let verified = backend.inspect_payload_verified(&opts.recovery_dir, &entry)?;
    verify_restore_payload_policy(&entry, &verified, opts.trusted_sha256, opts.expected_signer)?;

    ensure!(
        !backend.probe_destination_parent(&opts.destination)?,
        "restore destination parent contains matching Ground/Renamer twin"
    );
    ensure!(
        matches!(
            backend.probe_destination(&opts.destination)?,
            DestProbe::Vacant
        ),
        "restore destination is not vacant; refusing overwrite"
    );

    let trust_anchor = trust_anchor_label(opts.trusted_sha256, opts.expected_signer);
    if let Some(slot) = journal.entries.get_mut(idx) {
        slot.state = EntryState::RestorePreparing;
        slot.restore_destination = Some(opts.destination.clone());
        slot.restore_trust_anchor = Some(trust_anchor.clone());
        slot.restore_expected_signer = opts.expected_signer;
        slot.updated_at_ms = backend.now_ms();
        slot.note = None;
    }
    backend.save_journal(&opts.recovery_dir, &journal)?;

    match backend.restore_copy_verified(
        &opts.recovery_dir,
        &entry,
        &opts.destination,
        opts.expected_signer,
    ) {
        Ok(()) => {
            if let Some(slot) = journal.entries.get_mut(idx) {
                slot.state = EntryState::Restored;
                slot.restored_at_ms = Some(backend.now_ms());
                slot.updated_at_ms = backend.now_ms();
            }
            backend.save_journal(&opts.recovery_dir, &journal)?;
            Ok(RestoreReport {
                entry_id: opts.entry_id,
                destination: opts.destination.clone(),
                sha256: verified.sha256,
                trust_anchor,
                status: "restored_verified",
            })
        }
        Err(err) => {
            let msg = err.to_string();
            let dest_state = backend.probe_destination(&opts.destination);
            if let Some(slot) = journal.entries.get_mut(idx) {
                slot.updated_at_ms = backend.now_ms();
                match dest_state {
                    Ok(DestProbe::Vacant) => {
                        slot.state = EntryState::Committed;
                        slot.restore_destination = None;
                        slot.restore_trust_anchor = None;
                        slot.restore_expected_signer = None;
                        slot.note = Some(format!("restore_rolled_back:{msg}"));
                    }
                    _ => {
                        slot.state = EntryState::RestoreConflict;
                        slot.note = Some(format!("restore_conflict:{msg}"));
                    }
                }
            }
            backend.save_journal(&opts.recovery_dir, &journal)?;
            Err(err)
        }
    }
}

fn verify_restore_payload_policy(
    entry: &JournalEntry,
    verified: &PayloadVerification,
    trusted_sha256: Option<Digest>,
    expected_signer: Option<Digest>,
) -> Result<()> {
    ensure!(
        verified.identity.link_count == 1,
        "payload hardlink or invalid link count rejected"
    );
    ensure!(
        verified.identity.attributes & image::DISALLOWED_ATTRS == 0,
        "payload disallowed attributes rejected"
    );
    ensure!(
        verified.identity.size_bytes == entry.source_size_bytes
            && verified.identity.size_bytes <= MAX_RECOVERY_BYTES,
        "payload size mismatch"
    );
    ensure!(
        verified.sha256 == entry.source_sha256,
        "payload SHA-256 mismatch"
    );
    ensure!(
        !verified.known_code,
        "refusing restore: payload matches known malicious content indicator"
    );
    match verified.signature {
        SignatureKind::BadDigest => bail!("refusing restore: payload signature bad_digest"),
        SignatureKind::Unknown(_) => bail!("refusing restore: payload signature uncertain"),
        SignatureKind::Unsigned | SignatureKind::Valid(_) => {}
    }
    if let Some(trusted) = trusted_sha256 {
        ensure!(
            verified.sha256 == trusted,
            "payload SHA-256 does not match --trusted-sha256"
        );
    }
    if let Some(expected) = expected_signer {
        match verified.signature {
            SignatureKind::Valid(actual) if actual == expected => {}
            _ => bail!("payload signer does not match --expected-signer"),
        }
    }
    Ok(())
}

fn verify_reconciled_destination(
    entry: &JournalEntry,
    recovery_dir: &Path,
    sys_root: &Path,
    probe: &DestProbe,
) -> std::result::Result<(), &'static str> {
    let dest = entry
        .restore_destination
        .as_deref()
        .ok_or("missing_restore_destination")?;
    if validate_restore_destination_path(dest, recovery_dir, sys_root).is_err() {
        return Err("invalid_or_protected_destination");
    }
    let DestProbe::Present {
        sha256: Some(actual_sha),
        size_bytes: Some(actual_size),
        signature: Some(sig),
        known_code: Some(false),
        valid: true,
    } = *probe
    else {
        return Err("destination_unverified_or_reinfected");
    };
    if actual_sha != entry.source_sha256 {
        return Err("destination_sha256_mismatch");
    }
    if actual_size != entry.source_size_bytes || actual_size > MAX_RECOVERY_BYTES {
        return Err("destination_size_mismatch");
    }
    if matches!(sig, SignatureKind::BadDigest | SignatureKind::Unknown(_)) {
        return Err("destination_signature_invalid_or_uncertain");
    }
    if entry
        .restore_trust_anchor
        .as_deref()
        .is_some_and(|a| a.contains("expected_signer"))
        && entry.restore_expected_signer.is_none()
    {
        return Err("missing_expected_signer_record");
    }
    if let Some(expected_signer) = entry.restore_expected_signer
        && !matches!(sig, SignatureKind::Valid(actual) if actual == expected_signer)
    {
        return Err("destination_signer_mismatch");
    }
    Ok(())
}

pub fn recovery_status(
    backend: &mut impl RecoveryBackend,
    recovery_dir: &Path,
    reconcile_interrupted: bool,
    confirm_offline_recovery: bool,
) -> Result<StatusReport> {
    let sys_root = backend.system_root();
    validate_isolated_recovery_dir_path(recovery_dir, &sys_root, &[])?;
    if reconcile_interrupted {
        ensure!(
            !backend.is_elevated()?,
            "journal reconciliation requires a non-elevated user token"
        );
        ensure!(
            confirm_offline_recovery,
            "--reconcile-interrupted requires separate --confirm-offline-recovery"
        );
    }
    backend.verify_recovery_dir_owner(recovery_dir)?;
    let mut journal = backend.load_journal(recovery_dir)?;
    let mut reconciled_count = 0usize;
    let mut dirty = false;

    if reconcile_interrupted {
        for idx in 0..journal.entries.len() {
            let Some(entry) = journal.entries.get(idx).cloned() else {
                continue;
            };
            match entry.state {
                EntryState::Preparing => {
                    if let Some(slot) = journal.entries.get_mut(idx) {
                        slot.state = EntryState::Aborted;
                        slot.updated_at_ms = backend.now_ms();
                        slot.note = Some("interrupted_before_commit".into());
                    }
                    reconciled_count += 1;
                    dirty = true;
                }
                EntryState::RestorePreparing => {
                    let probe = match entry.restore_destination.as_deref() {
                        Some(dest) => backend.probe_destination(dest),
                        None => Err(anyhow::anyhow!("missing restore_destination")),
                    };
                    if let Some(slot) = journal.entries.get_mut(idx) {
                        slot.updated_at_ms = backend.now_ms();
                        match probe {
                            Ok(DestProbe::Vacant) => {
                                slot.state = EntryState::Committed;
                                slot.restore_destination = None;
                                slot.restore_trust_anchor = None;
                                slot.restore_expected_signer = None;
                                slot.note = Some("reconciled_vacant_retryable".into());
                            }
                            Ok(ref present) => {
                                match verify_reconciled_destination(
                                    &entry,
                                    recovery_dir,
                                    &sys_root,
                                    present,
                                ) {
                                    Ok(()) => {
                                        slot.state = EntryState::Restored;
                                        slot.restored_at_ms = Some(backend.now_ms());
                                        slot.note = Some("reconciled_verified_destination".into());
                                    }
                                    Err(reason) => {
                                        slot.state = EntryState::RestoreConflict;
                                        slot.note = Some(format!("reconciled_conflict:{reason}"));
                                    }
                                }
                            }
                            Err(_) => {
                                slot.state = EntryState::RestoreConflict;
                                slot.note = Some("reconciled_destination_probe_error".into());
                            }
                        }
                    }
                    reconciled_count += 1;
                    dirty = true;
                }
                _ => {}
            }
        }
        if dirty {
            backend.prepare_recovery_dir(recovery_dir)?;
            backend.save_journal(recovery_dir, &journal)?;
        }
    }

    let mut interrupted_count = 0usize;
    let mut conflict_count = 0usize;
    let mut entries = Vec::with_capacity(journal.entries.len());
    for entry in &journal.entries {
        if entry.state.is_interrupted() {
            interrupted_count += 1;
        }
        if entry.state == EntryState::RestoreConflict {
            conflict_count += 1;
        }
        let payload_status = if matches!(entry.state, EntryState::Committed | EntryState::Restored)
        {
            match backend.inspect_payload_verified(recovery_dir, entry) {
                Ok(v)
                    if v.sha256 == entry.source_sha256
                        && v.identity.size_bytes == entry.source_size_bytes
                        && v.identity.link_count == 1 =>
                {
                    "verified"
                }
                Ok(_) => "integrity_mismatch",
                Err(_) => "unavailable_or_invalid",
            }
        } else {
            "not_applicable"
        };
        let mut obj = entry.to_json();
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "payload_status".into(),
                Value::String(payload_status.into()),
            );
        }
        entries.push(obj);
    }

    Ok(StatusReport {
        entry_count: journal.entries.len(),
        interrupted_count,
        reconciled_count,
        conflict_count,
        entries,
    })
}

fn req_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("journal missing string field {key}"))
}

fn opt_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .with_context(|| format!("journal field {key} must be string or null")),
    }
}

fn req_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<u64> {
    obj.get(key)
        .and_then(Value::as_u64)
        .with_context(|| format!("journal missing integer field {key}"))
}

fn opt_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<Option<u64>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .with_context(|| format!("journal field {key} must be integer or null")),
    }
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

type NtQueryInfoFileFn =
    unsafe extern "system" fn(HANDLE, *mut IoStatusBlock, *mut c_void, u32, u32) -> NTSTATUS;

struct NtQueryApi {
    _module: usize,
    query: NtQueryInfoFileFn,
}

fn nt_query_info_api() -> Result<&'static NtQueryApi> {
    static API: std::sync::OnceLock<Result<NtQueryApi, String>> = std::sync::OnceLock::new();
    let res = API.get_or_init(|| {
        let dll = HSTRING::from("ntdll.dll");
        // SAFETY: Strictly loads Microsoft system ntdll.dll from System32 only.
        let module = unsafe { LoadLibraryExW(&dll, None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(|e| format!("LoadLibraryExW(ntdll.dll): {e}"))?;
        let export = PCSTR(c"NtQueryInformationFile".as_ptr().cast());
        // SAFETY: Static NUL-terminated ASCII export name from System32\ntdll.dll.
        let sym = unsafe { GetProcAddress(module, export) }
            .ok_or_else(|| "missing NtQueryInformationFile export".to_string())?;
        if size_of::<NtQueryInfoFileFn>() != size_of::<usize>() {
            return Err("function pointer size mismatch".to_string());
        }
        // SAFETY: Export signature matches NtQueryInformationFile extern "system" prototype.
        let query = unsafe { std::mem::transmute_copy::<_, NtQueryInfoFileFn>(&sym) };
        Ok(NtQueryApi {
            _module: module.0 as usize,
            query,
        })
    });
    res.as_ref().map_err(|e| anyhow::anyhow!("{e}"))
}

fn validate_stream_info_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut offset = 0usize;
    let mut count = 0usize;
    loop {
        ensure!(count < MAX_STREAM_ENTRIES, "too many NTFS streams");
        count += 1;
        ensure!(
            offset <= bytes.len() && bytes.len() - offset >= 24,
            "truncated NTFS stream info"
        );
        let next_bytes: [u8; 4] = bytes
            .get(offset..offset + 4)
            .context("stream next offset slice")?
            .try_into()
            .context("stream next offset bytes")?;
        let len_bytes: [u8; 4] = bytes
            .get(offset + 4..offset + 8)
            .context("stream name len slice")?
            .try_into()
            .context("stream name len bytes")?;
        let next_offset = u32::from_le_bytes(next_bytes);
        let name_len = u32::from_le_bytes(len_bytes) as usize;
        ensure!(name_len.is_multiple_of(2), "odd NTFS stream name length");
        let name_start = offset.checked_add(24).context("stream offset overflow")?;
        let name_end = name_start
            .checked_add(name_len)
            .context("stream end overflow")?;
        ensure!(name_end <= bytes.len(), "truncated NTFS stream name");
        let name_slice = bytes
            .get(name_start..name_end)
            .context("stream name slice")?;
        let units: Vec<u16> = name_slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let name = String::from_utf16(&units).context("invalid UTF-16 stream name")?;
        ensure!(
            name.eq_ignore_ascii_case("::$DATA"),
            "alternate data stream rejected"
        );
        if next_offset == 0 {
            break;
        }
        ensure!(next_offset >= 24, "invalid NTFS stream offset advance");
        let next = offset
            .checked_add(next_offset as usize)
            .context("stream next overflow")?;
        ensure!(
            next > offset && next <= bytes.len(),
            "out-of-bounds NTFS stream offset"
        );
        offset = next;
    }
    Ok(())
}

fn reject_alternate_data_streams(file: &File) -> Result<()> {
    let api = nt_query_info_api()?;
    let handle = HANDLE(file.as_raw_handle());
    let mut cap_bytes = 4_096usize;
    loop {
        let mut buf = vec![0u64; cap_bytes.div_ceil(size_of::<u64>())];
        let buf_len = buf.len() * size_of::<u64>();
        let buf_len_u32 = u32::try_from(buf_len).context("stream buffer size overflow")?;
        let mut iosb = IoStatusBlock {
            status: 0,
            information: 0,
        };
        // SAFETY: `handle` is an open file handle; `iosb` and `buf` are live writable buffers of exact size.
        let status = unsafe {
            (api.query)(
                handle,
                &mut iosb,
                buf.as_mut_ptr().cast(),
                buf_len_u32,
                FILE_STREAM_INFO_CLASS,
            )
        };
        if status.0 == 0 {
            ensure!(
                iosb.status == 0,
                "NTFS stream query IO status failed: {:#x}",
                iosb.status
            );
            ensure!(
                iosb.information <= buf_len,
                "NTFS stream query returned out-of-bounds length"
            );
            // SAFETY: `buf` is initialized for `buf_len` bytes and `iosb.information <= buf_len`.
            let bytes =
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), iosb.information) };
            return validate_stream_info_bytes(bytes);
        }
        if status.0 == STATUS_BUFFER_OVERFLOW
            || status.0 == STATUS_INFO_LENGTH_MISMATCH
            || status.0 == STATUS_BUFFER_TOO_SMALL
        {
            ensure!(
                cap_bytes < MAX_STREAM_INFO_BYTES,
                "NTFS stream list exceeded limit"
            );
            cap_bytes = (cap_bytes.saturating_mul(2)).min(MAX_STREAM_INFO_BYTES);
            continue;
        }
        bail!(
            "NtQueryInformationFile(FileStreamInformation) failed: {:#x}",
            status.0
        );
    }
}

fn file_identity_from_handle(file: &File) -> Result<FileIdentity> {
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is a live open handle owned by `file`.
    let file_type = unsafe { GetFileType(handle) };
    ensure!(file_type == FILE_TYPE_DISK, "disk file required");
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is live and `info` is a writable stack struct.
    unsafe { GetFileInformationByHandle(handle, &mut info) }
        .context("GetFileInformationByHandle")?;
    let size_bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok(FileIdentity {
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
        link_count: info.nNumberOfLinks,
        size_bytes,
        attributes: info.dwFileAttributes,
    })
}

fn verify_open_regular_file(file: &File, expected_path: &Path) -> Result<FileIdentity> {
    let id = file_identity_from_handle(file)?;
    ensure!(
        id.attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0,
        "regular file required"
    );
    ensure!(
        id.attributes & image::DISALLOWED_ATTRS == 0,
        "reparse or offline file rejected"
    );
    ensure!(
        id.link_count == 1,
        "hardlink or invalid link count rejected"
    );
    ensure!(
        id.size_bytes <= MAX_RECOVERY_BYTES,
        "file exceeds size limit"
    );
    let final_path = image::final_local_path(file)?;
    ensure!(
        policy::paths_equal_normalized(&final_path, expected_path),
        "opened file resolved to unexpected path"
    );
    reject_alternate_data_streams(file)?;
    Ok(id)
}

type GetSecurityInfoFn = unsafe extern "system" fn(
    HANDLE,
    i32,
    u32,
    *mut PSID,
    *mut PSID,
    *mut *mut c_void,
    *mut *mut c_void,
    *mut PSECURITY_DESCRIPTOR,
) -> u32;

struct GetSecurityInfoApi {
    _module: usize,
    get_info: GetSecurityInfoFn,
}

fn get_security_info_api() -> Result<&'static GetSecurityInfoApi> {
    static API: std::sync::OnceLock<Result<GetSecurityInfoApi, String>> =
        std::sync::OnceLock::new();
    let res = API.get_or_init(|| {
        let dll = HSTRING::from("advapi32.dll");
        // SAFETY: Strictly loads Microsoft system advapi32.dll from System32 only.
        let module = unsafe { LoadLibraryExW(&dll, None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(|e| format!("LoadLibraryExW(advapi32.dll): {e}"))?;
        // SAFETY: Static NUL-terminated ASCII export name from System32\advapi32.dll.
        let sym = unsafe { GetProcAddress(module, PCSTR(c"GetSecurityInfo".as_ptr().cast())) }
            .ok_or_else(|| "missing GetSecurityInfo export".to_string())?;
        if size_of::<GetSecurityInfoFn>() != size_of::<usize>() {
            return Err("function pointer size mismatch".to_string());
        }
        // SAFETY: Export signature matches GetSecurityInfo extern "system" prototype.
        let get_info = unsafe { std::mem::transmute_copy::<_, GetSecurityInfoFn>(&sym) };
        Ok(GetSecurityInfoApi {
            _module: module.0 as usize,
            get_info,
        })
    });
    res.as_ref().map_err(|e| anyhow::anyhow!("{e}"))
}

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: Buffer was allocated by GetSecurityInfo via LocalAlloc.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

struct OwnedSidStr(PWSTR);

impl Drop for OwnedSidStr {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: Buffer was allocated by ConvertSidToStringSidW via LocalAlloc.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0.cast()))) };
        }
    }
}

fn query_handle_owner_sid(file: &File) -> Result<String> {
    let api = get_security_info_api()?;
    let handle = HANDLE(file.as_raw_handle());
    let mut owner_sid = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `handle` is open with READ_CONTROL; out pointers reference valid stack storage.
    let err = unsafe {
        (api.get_info)(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    ensure!(err == 0, "GetSecurityInfo failed: {err}");
    let owned_sd = OwnedSecurityDescriptor(sd);
    ensure!(!owned_sd.0.0.is_null(), "GetSecurityInfo returned null SD");
    ensure!(
        !owner_sid.0.is_null(),
        "GetSecurityInfo returned null owner SID"
    );
    // SAFETY: `owner_sid` is non-null and points inside `owned_sd`, which stays live through this check.
    let sid_valid = unsafe { IsValidSid(owner_sid) }.as_bool();
    ensure!(sid_valid, "invalid directory owner SID");
    let mut raw = PWSTR::null();
    // SAFETY: `owner_sid` is valid and `raw` receives a LocalAlloc UTF-16 SID string.
    unsafe { ConvertSidToStringSidW(owner_sid, &mut raw) }.context("ConvertSidToStringSidW")?;
    let owned_str = OwnedSidStr(raw);
    ensure!(!owned_str.0.0.is_null(), "null owner SID string");
    // SAFETY: `owned_str.0` is a valid NUL-terminated UTF-16 string from ConvertSidToStringSidW.
    unsafe { owned_str.0.to_string() }.context("decode owner SID string")
}

fn check_owner_sid_matches(owner_sid: &str, current_sid: &str) -> Result<()> {
    ensure!(
        shared::is_restricted_allowed_sid(current_sid),
        "current user SID rejected by policy"
    );
    ensure!(
        owner_sid != "S-1-5-18" && owner_sid != "S-1-5-32-544",
        "recovery directory must not be owned by SYSTEM or Administrators"
    );
    ensure!(
        owner_sid.eq_ignore_ascii_case(current_sid),
        "recovery directory owner SID does not match current user"
    );
    Ok(())
}

fn open_and_pin_dir_with_access(dir: &Path, access: u32) -> Result<(File, PathBuf)> {
    validate_strict_local_path(dir)?;
    image::local(dir)?;
    // Omit FILE_SHARE_DELETE so the directory cannot be replaced or removed while pinned.
    let file = OpenOptions::new()
        .read(true)
        .access_mode(access)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(dir)
        .with_context(|| format!("open directory {}", dir.display()))?;
    let id = file_identity_from_handle(&file)?;
    ensure!(
        id.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
        "directory required"
    );
    ensure!(
        id.attributes & image::DISALLOWED_ATTRS == 0,
        "reparse or offline directory rejected"
    );
    let final_dir = image::final_local_path(&file)?;
    ensure!(
        policy::paths_equal_normalized(&final_dir, dir),
        "directory resolved to unexpected path"
    );
    Ok((file, final_dir))
}

fn open_and_pin_dir(dir: &Path) -> Result<(File, PathBuf)> {
    open_and_pin_dir_with_access(dir, FILE_READ_ATTRIBUTES_ACCESS)
}

fn open_and_pin_owned_dir(dir: &Path) -> Result<(File, PathBuf)> {
    let (file, final_dir) =
        open_and_pin_dir_with_access(dir, FILE_READ_ATTRIBUTES_ACCESS | READ_CONTROL_ACCESS)?;
    let owner_sid = query_handle_owner_sid(&file)?;
    let current_sid = crate::peer_auth::current_user_sid()?;
    check_owner_sid_matches(&owner_sid, &current_sid)?;
    Ok((file, final_dir))
}

fn has_journal_backup(dir: &Path) -> Result<bool> {
    for (idx, entry_res) in fs::read_dir(dir)?.enumerate() {
        if idx >= MAX_DIR_ENTRIES {
            bail!("recovery directory exceeded scan limit");
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.to_ascii_lowercase().starts_with(JOURNAL_BACKUP_PREFIX))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

struct JournalBackupGuard {
    file: Option<File>,
    original_path: PathBuf,
    moved_to_backup: bool,
    committed: bool,
}

impl Drop for JournalBackupGuard {
    fn drop(&mut self) {
        let Some(file) = self.file.take() else {
            return;
        };
        if self.committed {
            mark_handle_delete_on_close(&file);
        } else if self.moved_to_backup {
            let _ = publish_handle(&file, &self.original_path, false);
        }
        drop(file);
    }
}

fn stream_sha256(file: &mut File, max_bytes: u64) -> Result<(Digest, u64)> {
    file.rewind()?;
    let mut buf = [0u8; COPY_BUF_BYTES];
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).context("file size overflow")?;
        ensure!(total <= max_bytes, "file exceeds size limit");
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize().into(), total))
}

fn build_rename_info_buffer(target: &Path, replace_if_exists: bool) -> Result<(Vec<u64>, u32)> {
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
    let flags = u32::from(replace_if_exists).to_ne_bytes();
    let null_root = 0usize.to_ne_bytes();
    let len_bytes = name_bytes_u32.to_ne_bytes();
    // SAFETY: `buf` is zero-initialized and covers all offsets plus `name_bytes` and trailing NUL.
    unsafe {
        std::ptr::copy_nonoverlapping(flags.as_ptr(), base.add(RENAME_OFFSET_FLAGS), flags.len());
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

fn mark_handle_delete_on_close(file: &File) {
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

fn publish_handle(file: &File, final_target: &Path, replace_if_exists: bool) -> Result<()> {
    let (buf, info_size) = build_rename_info_buffer(final_target, replace_if_exists)?;
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is open with DELETE access; `buf` holds a live FILE_RENAME_INFO struct.
    unsafe { SetFileInformationByHandle(handle, FileRenameInfo, buf.as_ptr().cast(), info_size) }
        .context("commit file via FileRenameInfo")
}

struct TempFileGuard {
    file: Option<File>,
    committed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.committed
            && let Some(file) = self.file.take()
        {
            mark_handle_delete_on_close(&file);
            drop(file);
        }
    }
}

fn create_unique_temp_file(dir: &Path, prefix: &str) -> Result<(TempFileGuard, PathBuf)> {
    for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let nonce = pending::generate_request_id()?;
        let name = format!(
            ".{prefix}.tmp.{}.{}",
            std::process::id(),
            format_hex_lower(&nonce)
        );
        let tmp_path = dir.join(name);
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
                return Ok((
                    TempFileGuard {
                        file: Some(file),
                        committed: false,
                    },
                    tmp_path,
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err).context("create unique temporary file"),
        }
    }
    bail!("failed to create unique temporary file")
}

fn ensure_vacant(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => bail!("target already exists; refusing overwrite"),
        Err(err) => Err(err).context("inspect target vacancy"),
    }
}

fn copy_stream_bounded(src: &mut File, dst: &mut File, expected_len: u64) -> Result<Digest> {
    src.rewind()?;
    dst.rewind()?;
    let mut buf = [0u8; COPY_BUF_BYTES];
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).context("copy size overflow")?;
        ensure!(
            total <= expected_len && total <= MAX_RECOVERY_BYTES,
            "file size changed during copy"
        );
        dst.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
    }
    ensure!(total == expected_len, "file truncated during copy");
    dst.sync_all()?;
    Ok(hasher.finalize().into())
}

fn inspect_open_handle(
    file: &mut File,
    expected_path: &Path,
) -> Result<(Digest, FileIdentity, SignatureKind, bool)> {
    let identity = verify_open_regular_file(file, expected_path)?;
    let (sha256, read_len) = stream_sha256(file, MAX_RECOVERY_BYTES)?;
    ensure!(
        read_len == identity.size_bytes,
        "size changed while hashing"
    );
    let known_code = indicator::matches(file, identity.size_bytes)?;
    file.rewind()?;
    let sig = SignatureKind::from_image_sig(&image::verify_open_file(file, expected_path));
    file.rewind()?;
    Ok((sha256, identity, sig, known_code))
}

fn has_matching_ground_twin(dir: &Path, file_name: &str) -> Result<bool> {
    let lower = file_name.to_ascii_lowercase();
    let twin = if let Some(rest) = lower.strip_prefix('g') {
        if rest.ends_with(".exe") && rest.len() > 4 {
            Some(rest.to_string())
        } else {
            None
        }
    } else if lower.ends_with(".exe") && lower.len() > 4 {
        Some(format!("g{lower}"))
    } else {
        None
    };
    let Some(twin_name) = twin else {
        return Ok(false);
    };
    for (idx, entry_res) in fs::read_dir(dir)?.enumerate() {
        if idx >= MAX_DIR_ENTRIES {
            bail!("destination directory exceeded scan limit");
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(&twin_name))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

struct CopySpec<'a> {
    src_path: &'a Path,
    src_require_owner: bool,
    expected_sha256: Digest,
    expected_size: u64,
    expected_file_id: Option<(u32, u64)>,
    dest_dir: &'a Path,
    dest_require_owner: bool,
    dest_path: &'a Path,
    temp_prefix: &'a str,
    enforce_clean_restore: Option<Option<Digest>>,
}

fn publish_verified_copy(spec: &CopySpec<'_>) -> Result<()> {
    let src_parent = spec
        .src_path
        .parent()
        .context("source path missing parent directory")?;
    let (_src_parent_guard, _) = if spec.src_require_owner {
        open_and_pin_owned_dir(src_parent)?
    } else {
        open_and_pin_dir(src_parent)?
    };
    let (_dst_parent_guard, final_dst_dir) = if spec.dest_require_owner {
        open_and_pin_owned_dir(spec.dest_dir)?
    } else {
        open_and_pin_dir(spec.dest_dir)?
    };
    let final_dest = final_dst_dir.join(
        spec.dest_path
            .file_name()
            .context("destination missing file name")?,
    );
    ensure_vacant(&final_dest)?;

    let mut src_file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(spec.src_path)
        .context("open source file")?;
    let (pre_sha, pre_id, pre_sig, pre_known) = inspect_open_handle(&mut src_file, spec.src_path)?;
    ensure!(
        pre_sha == spec.expected_sha256 && pre_id.size_bytes == spec.expected_size,
        "source digest or size changed before copy"
    );
    if let Some((vol, fidx)) = spec.expected_file_id {
        ensure!(
            pre_id.volume_serial == vol && pre_id.file_index == fidx,
            "source file identity changed before copy"
        );
    }
    if let Some(expected_signer) = spec.enforce_clean_restore {
        ensure!(!pre_known, "refusing restore: known malicious indicator");
        ensure!(
            !matches!(
                pre_sig,
                SignatureKind::BadDigest | SignatureKind::Unknown(_)
            ),
            "refusing restore: signature tampered or uncertain"
        );
        if let Some(signer) = expected_signer {
            ensure!(
                matches!(pre_sig, SignatureKind::Valid(actual) if actual == signer),
                "refusing restore: signer mismatch"
            );
        }
    }

    let (mut guard, tmp_path) = create_unique_temp_file(&final_dst_dir, spec.temp_prefix)?;
    let tmp_file = guard.file.as_mut().context("temporary handle missing")?;
    verify_open_regular_file(tmp_file, &tmp_path)?;
    let copied_sha = copy_stream_bounded(&mut src_file, tmp_file, spec.expected_size)?;
    ensure!(
        copied_sha == spec.expected_sha256,
        "copied SHA-256 mismatch"
    );

    let (tmp_sha, tmp_id, tmp_sig, tmp_known) = inspect_open_handle(tmp_file, &tmp_path)?;
    ensure!(
        tmp_sha == spec.expected_sha256 && tmp_id.size_bytes == spec.expected_size,
        "temporary file re-hash mismatch"
    );
    if let Some(expected_signer) = spec.enforce_clean_restore {
        ensure!(!tmp_known, "refusing restore: temporary indicator match");
        ensure!(
            !matches!(
                tmp_sig,
                SignatureKind::BadDigest | SignatureKind::Unknown(_)
            ),
            "refusing restore: temporary signature invalid"
        );
        if let Some(signer) = expected_signer {
            ensure!(
                matches!(tmp_sig, SignatureKind::Valid(actual) if actual == signer),
                "refusing restore: temporary signer mismatch"
            );
        }
    }

    let (post_sha, post_id, _, _) = inspect_open_handle(&mut src_file, spec.src_path)?;
    ensure!(
        post_sha == spec.expected_sha256
            && post_id.volume_serial == pre_id.volume_serial
            && post_id.file_index == pre_id.file_index
            && post_id.size_bytes == spec.expected_size,
        "source file changed during copy"
    );

    publish_handle(tmp_file, &final_dest, false)?;
    guard.committed = true;
    drop(guard);
    drop(src_file);

    let mut verified_file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&final_dest)
        .context("reopen published file")?;
    let (pub_sha, pub_id, pub_sig, pub_known) =
        inspect_open_handle(&mut verified_file, &final_dest)?;
    ensure!(
        pub_sha == spec.expected_sha256 && pub_id.size_bytes == spec.expected_size,
        "published file digest or size mismatch"
    );
    if let Some(expected_signer) = spec.enforce_clean_restore {
        ensure!(!pub_known, "published restore matched indicator");
        ensure!(
            !matches!(
                pub_sig,
                SignatureKind::BadDigest | SignatureKind::Unknown(_)
            ),
            "published restore signature invalid"
        );
        if let Some(signer) = expected_signer {
            ensure!(
                matches!(pub_sig, SignatureKind::Valid(actual) if actual == signer),
                "published restore signer mismatch"
            );
        }
    }
    Ok(())
}

pub struct WinRecoveryBackend;

impl WinRecoveryBackend {
    fn payload_path(recovery_dir: &Path, entry: &JournalEntry) -> Result<PathBuf> {
        let expected_rel = expected_payload_rel_path(&entry.entry_id, entry.role);
        ensure!(
            entry.payload_rel_path == expected_rel,
            "unexpected payload relative path"
        );
        let path = recovery_dir.join(PAYLOADS_DIR_NAME).join(format!(
            "{}.{}{QUARANTINE_SUFFIX}",
            format_hex_lower(&entry.entry_id),
            entry.role.label()
        ));
        validate_strict_local_path(&path)?;
        ensure!(
            is_same_or_under(&path, &recovery_dir.join(PAYLOADS_DIR_NAME)),
            "payload path escaped payloads directory"
        );
        Ok(path)
    }
}

impl RecoveryBackend for WinRecoveryBackend {
    fn is_elevated(&self) -> Result<bool> {
        crate::peer_auth::is_current_process_elevated()
    }

    fn now_ms(&self) -> u64 {
        crate::now_ms()
    }

    fn generate_id(&mut self) -> Result<EntryId> {
        pending::generate_request_id()
    }

    fn system_root(&self) -> PathBuf {
        policy::system_root()
    }

    fn verify_recovery_dir_owner(&self, recovery_dir: &Path) -> Result<()> {
        let _ = open_and_pin_owned_dir(recovery_dir)?;
        Ok(())
    }

    fn scan_pair_candidates(&self, dir: &Path) -> Result<Vec<PairCandidate>> {
        let (_dir_guard, final_dir) = open_and_pin_dir(dir)?;
        let mut visible: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut hidden: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut all_exe: BTreeMap<String, (PathBuf, bool, bool)> = BTreeMap::new();

        for (idx, entry_res) in fs::read_dir(&final_dir)?.enumerate() {
            if idx >= MAX_DIR_ENTRIES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_ascii_lowercase) else {
                continue;
            };
            if !name.ends_with(".exe") {
                continue;
            }
            let path = final_dir.join(entry.file_name());
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let attrs = meta.file_attributes();
            let clean = meta.is_file() && (attrs & image::DISALLOWED_ATTRS) == 0;
            let is_hidden = (attrs & FILE_ATTRIBUTE_HIDDEN.0) != 0;
            all_exe.insert(name.clone(), (path.clone(), is_hidden, clean));
            if clean {
                if is_hidden {
                    hidden.insert(name, path);
                } else {
                    visible.insert(name, path);
                }
            }
        }

        let mut out = Vec::new();
        let mut emitted = HashSet::new();
        for (vis_name, vis_path) in visible {
            let Some(stem) = vis_name.strip_suffix(".exe") else {
                continue;
            };
            if stem.is_empty() {
                continue;
            }
            let hid_name = format!("g{vis_name}");
            if let Some(hid_path) = hidden.remove(&hid_name) {
                emitted.insert((vis_name, hid_name));
                out.push(PairCandidate::Regular {
                    visible: vis_path,
                    hidden: hid_path,
                });
            } else if let Some((hid_path, hid_hidden, hid_clean)) = all_exe.get(&hid_name)
                && *hid_hidden
                && !*hid_clean
            {
                emitted.insert((vis_name, hid_name));
                out.push(PairCandidate::Suspicious {
                    visible: vis_path,
                    hidden: hid_path.clone(),
                    reason: "reparse_or_non_regular_hidden_member",
                });
            }
        }
        for (hid_name, hid_path) in hidden {
            let Some(vis_slice) = hid_name.strip_prefix('g') else {
                continue;
            };
            if !vis_slice.ends_with(".exe") || vis_slice.len() <= 4 {
                continue;
            }
            let vis_name = vis_slice.to_string();
            let pair_key = (vis_name.clone(), hid_name);
            if emitted.contains(&pair_key) {
                continue;
            }
            if let Some((vis_path, vis_hidden, vis_clean)) = all_exe.get(&vis_name)
                && !*vis_hidden
                && !*vis_clean
            {
                out.push(PairCandidate::Suspicious {
                    visible: vis_path.clone(),
                    hidden: hid_path,
                    reason: "reparse_or_non_regular_visible_member",
                });
            }
        }
        Ok(out)
    }

    fn inspect_file_verified(&self, path: &Path) -> Result<VerifiedFileEvidence> {
        validate_strict_local_path(path)?;
        image::local(path)?;
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
            .with_context(|| format!("open candidate {}", path.display()))?;
        let (sha256, identity, signature, known_code) = inspect_open_handle(&mut file, path)?;
        Ok(VerifiedFileEvidence {
            path: path.to_path_buf(),
            sha256,
            identity,
            signature,
            known_code,
        })
    }

    fn prepare_recovery_dir(&mut self, recovery_dir: &Path) -> Result<()> {
        let (_dir_guard, final_dir) = open_and_pin_owned_dir(recovery_dir)?;
        let payloads = final_dir.join(PAYLOADS_DIR_NAME);
        match fs::symlink_metadata(&payloads) {
            Ok(_) => {
                let _ = open_and_pin_owned_dir(&payloads)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&payloads).context("create payloads subdirectory")?;
                let _ = open_and_pin_owned_dir(&payloads)?;
            }
            Err(err) => return Err(err).context("inspect payloads subdirectory"),
        }
        Ok(())
    }

    fn load_journal(&self, recovery_dir: &Path) -> Result<RecoveryJournal> {
        let (_dir_guard, final_dir) = open_and_pin_owned_dir(recovery_dir)?;
        ensure!(
            !has_journal_backup(&final_dir)?,
            "interrupted journal backup detected; manual inspection required"
        );
        let journal_path = final_dir.join(JOURNAL_FILE_NAME);
        match fs::symlink_metadata(&journal_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RecoveryJournal::default());
            }
            Err(err) => return Err(err).context("inspect recovery journal"),
            Ok(_) => {}
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&journal_path)
            .context("open recovery journal")?;
        let id = verify_open_regular_file(&file, &journal_path)?;
        ensure!(id.size_bytes <= MAX_JOURNAL_BYTES, "journal too large");
        let mut bytes = Vec::with_capacity(id.size_bytes as usize);
        file.take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("read recovery journal")?;
        ensure!(bytes.len() as u64 <= MAX_JOURNAL_BYTES, "journal too large");
        RecoveryJournal::from_json_bytes(&bytes)
    }

    fn save_journal(&mut self, recovery_dir: &Path, journal: &RecoveryJournal) -> Result<()> {
        let (_dir_guard, final_dir) = open_and_pin_owned_dir(recovery_dir)?;
        ensure!(
            !has_journal_backup(&final_dir)?,
            "interrupted journal backup detected; refusing update"
        );
        let journal_path = final_dir.join(JOURNAL_FILE_NAME);
        let mut backup_guard = match fs::symlink_metadata(&journal_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err).context("inspect existing journal"),
            Ok(_) => {
                // Omit FILE_SHARE_DELETE so the existing journal cannot be swapped before rename.
                let existing = OpenOptions::new()
                    .read(true)
                    .access_mode(FILE_READ_ATTRIBUTES_ACCESS | DELETE_ACCESS)
                    .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                    .open(&journal_path)
                    .context("open existing journal for verification")?;
                let _ = verify_open_regular_file(&existing, &journal_path)?;
                Some(JournalBackupGuard {
                    file: Some(existing),
                    original_path: journal_path.clone(),
                    moved_to_backup: false,
                    committed: false,
                })
            }
        };
        let bytes = serde_json::to_vec_pretty(&journal.to_json()).context("serialize journal")?;
        ensure!(
            bytes.len() as u64 <= MAX_JOURNAL_BYTES,
            "serialized journal exceeds limit"
        );
        let (mut tmp_guard, tmp_path) = create_unique_temp_file(&final_dir, "recovery-journal")?;
        let tmp_file = tmp_guard
            .file
            .as_mut()
            .context("journal temp handle missing")?;
        tmp_file.write_all(&bytes).context("write journal temp")?;
        tmp_file.sync_all().context("sync journal temp")?;
        let tmp_id = verify_open_regular_file(tmp_file, &tmp_path)?;

        if let Some(bg) = backup_guard.as_mut() {
            let nonce = pending::generate_request_id()?;
            let bak_path = final_dir.join(format!(
                "{JOURNAL_BACKUP_PREFIX}{}.{}",
                std::process::id(),
                format_hex_lower(&nonce)
            ));
            ensure_vacant(&bak_path)?;
            let existing = bg
                .file
                .as_ref()
                .context("existing journal handle missing")?;
            publish_handle(existing, &bak_path, false)?;
            bg.moved_to_backup = true;
        }
        publish_handle(tmp_file, &journal_path, false)?;
        tmp_guard.committed = true;
        if let Some(bg) = backup_guard.as_mut() {
            bg.committed = true;
        }
        drop(tmp_guard);
        drop(backup_guard);

        let verify_file = OpenOptions::new()
            .read(true)
            .access_mode(FILE_READ_ATTRIBUTES_ACCESS)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&journal_path)
            .context("verify published journal")?;
        let verify_id = verify_open_regular_file(&verify_file, &journal_path)?;
        ensure!(
            verify_id.volume_serial == tmp_id.volume_serial
                && verify_id.file_index == tmp_id.file_index,
            "published journal identity mismatch"
        );
        Ok(())
    }

    fn quarantine_copy_verified(
        &mut self,
        expected: &VerifiedFileEvidence,
        recovery_dir: &Path,
        payload_rel_path: &str,
    ) -> Result<()> {
        let payloads_dir = recovery_dir.join(PAYLOADS_DIR_NAME);
        let dest_name = payload_rel_path
            .strip_prefix(&format!("{PAYLOADS_DIR_NAME}/"))
            .context("invalid payload relative path")?;
        ensure!(
            !dest_name.contains(['/', '\\', ':', '\0']) && dest_name.ends_with(QUARANTINE_SUFFIX),
            "invalid payload file name"
        );
        let dest_path = payloads_dir.join(dest_name);
        publish_verified_copy(&CopySpec {
            src_path: &expected.path,
            src_require_owner: false,
            expected_sha256: expected.sha256,
            expected_size: expected.identity.size_bytes,
            expected_file_id: Some((
                expected.identity.volume_serial,
                expected.identity.file_index,
            )),
            dest_dir: &payloads_dir,
            dest_require_owner: true,
            dest_path: &dest_path,
            temp_prefix: "payload",
            enforce_clean_restore: None,
        })
    }

    fn inspect_payload_verified(
        &self,
        recovery_dir: &Path,
        entry: &JournalEntry,
    ) -> Result<PayloadVerification> {
        let (_rec_guard, _) = open_and_pin_owned_dir(recovery_dir)?;
        let (_pay_guard, _) = open_and_pin_owned_dir(&recovery_dir.join(PAYLOADS_DIR_NAME))?;
        let payload_path = Self::payload_path(recovery_dir, entry)?;
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&payload_path)
            .context("open quarantine payload")?;
        let (sha256, identity, signature, known_code) =
            inspect_open_handle(&mut file, &payload_path)?;
        Ok(PayloadVerification {
            sha256,
            identity,
            signature,
            known_code,
        })
    }

    fn probe_destination_parent(&self, dest: &Path) -> Result<bool> {
        let parent = dest.parent().context("destination missing parent")?;
        let (_parent_guard, final_parent) = open_and_pin_dir(parent)?;
        let name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .context("destination missing leaf name")?;
        has_matching_ground_twin(&final_parent, name)
    }

    fn probe_destination(&self, dest: &Path) -> Result<DestProbe> {
        validate_strict_local_path(dest)?;
        let parent = dest.parent().context("destination missing parent")?;
        let (_parent_guard, _) = open_and_pin_dir(parent)?;
        match fs::symlink_metadata(dest) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(DestProbe::Vacant),
            Err(err) => Err(err).context("probe destination"),
            Ok(_) => match OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ.0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .open(dest)
            {
                Ok(mut file) => match inspect_open_handle(&mut file, dest) {
                    Ok((sha, id, sig, known_code)) => Ok(DestProbe::Present {
                        sha256: Some(sha),
                        size_bytes: Some(id.size_bytes),
                        signature: Some(sig),
                        known_code: Some(known_code),
                        valid: true,
                    }),
                    Err(_) => Ok(DestProbe::Present {
                        sha256: None,
                        size_bytes: None,
                        signature: None,
                        known_code: None,
                        valid: false,
                    }),
                },
                Err(_) => Ok(DestProbe::Present {
                    sha256: None,
                    size_bytes: None,
                    signature: None,
                    known_code: None,
                    valid: false,
                }),
            },
        }
    }

    fn restore_copy_verified(
        &mut self,
        recovery_dir: &Path,
        entry: &JournalEntry,
        dest: &Path,
        expected_signer: Option<Digest>,
    ) -> Result<()> {
        let (_rec_guard, _) = open_and_pin_owned_dir(recovery_dir)?;
        let (_pay_guard, _) = open_and_pin_owned_dir(&recovery_dir.join(PAYLOADS_DIR_NAME))?;
        let payload_path = Self::payload_path(recovery_dir, entry)?;
        let dest_parent = dest.parent().context("destination missing parent")?;
        publish_verified_copy(&CopySpec {
            src_path: &payload_path,
            src_require_owner: true,
            expected_sha256: entry.source_sha256,
            expected_size: entry.source_size_bytes,
            expected_file_id: None,
            dest_dir: dest_parent,
            dest_require_owner: false,
            dest_path: dest,
            temp_prefix: "restore",
            enforce_clean_restore: Some(expected_signer),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct MockRecoveryBackend {
        elevated: bool,
        owner_matches: bool,
        now: u64,
        next_id: u8,
        sys_root: PathBuf,
        candidates: HashMap<PathBuf, Vec<PairCandidate>>,
        files: HashMap<PathBuf, VerifiedFileEvidence>,
        journal: RecoveryJournal,
        payloads: HashMap<String, PayloadVerification>,
        dest_probes: HashMap<PathBuf, DestProbe>,
        dest_has_twin: bool,
        fail_quarantine_for: HashSet<PathBuf>,
        fail_restore: Option<String>,
        restore_failure_leaves_dest: Option<DestProbe>,
        quarantined_copies: Vec<(PathBuf, String)>,
        restored_copies: Vec<(String, PathBuf)>,
    }

    impl Default for MockRecoveryBackend {
        fn default() -> Self {
            Self {
                elevated: false,
                owner_matches: true,
                now: 1_000,
                next_id: 1,
                sys_root: PathBuf::from(r"C:\Windows"),
                candidates: HashMap::new(),
                files: HashMap::new(),
                journal: RecoveryJournal::default(),
                payloads: HashMap::new(),
                dest_probes: HashMap::new(),
                dest_has_twin: false,
                fail_quarantine_for: HashSet::new(),
                fail_restore: None,
                restore_failure_leaves_dest: None,
                quarantined_copies: Vec::new(),
                restored_copies: Vec::new(),
            }
        }
    }

    fn fake_evidence(path: &str, sha: u8, idx: u64, known_code: bool) -> VerifiedFileEvidence {
        VerifiedFileEvidence {
            path: PathBuf::from(path),
            sha256: [sha; 32],
            identity: FileIdentity {
                volume_serial: 0x1234,
                file_index: idx,
                link_count: 1,
                size_bytes: 512,
                attributes: 0x20,
            },
            signature: SignatureKind::Unsigned,
            known_code,
        }
    }

    impl RecoveryBackend for MockRecoveryBackend {
        fn is_elevated(&self) -> Result<bool> {
            Ok(self.elevated)
        }

        fn now_ms(&self) -> u64 {
            self.now
        }

        fn generate_id(&mut self) -> Result<EntryId> {
            let mut id = [0u8; 16];
            id[0] = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
            Ok(id)
        }

        fn system_root(&self) -> PathBuf {
            self.sys_root.clone()
        }

        fn verify_recovery_dir_owner(&self, _recovery_dir: &Path) -> Result<()> {
            ensure!(
                self.owner_matches,
                "recovery directory owner SID mismatch (mock)"
            );
            Ok(())
        }

        fn scan_pair_candidates(&self, dir: &Path) -> Result<Vec<PairCandidate>> {
            Ok(self.candidates.get(dir).cloned().unwrap_or_default())
        }

        fn inspect_file_verified(&self, path: &Path) -> Result<VerifiedFileEvidence> {
            self.files
                .get(path)
                .cloned()
                .context("mock file missing or unreadable")
        }

        fn prepare_recovery_dir(&mut self, _recovery_dir: &Path) -> Result<()> {
            Ok(())
        }

        fn load_journal(&self, _recovery_dir: &Path) -> Result<RecoveryJournal> {
            Ok(self.journal.clone())
        }

        fn save_journal(&mut self, _recovery_dir: &Path, journal: &RecoveryJournal) -> Result<()> {
            let encoded = serde_json::to_vec(&journal.to_json())?;
            self.journal = RecoveryJournal::from_json_bytes(&encoded)?;
            Ok(())
        }

        fn quarantine_copy_verified(
            &mut self,
            expected: &VerifiedFileEvidence,
            _recovery_dir: &Path,
            payload_rel_path: &str,
        ) -> Result<()> {
            if self.fail_quarantine_for.contains(&expected.path) {
                bail!("simulated hash mismatch during copy");
            }
            self.payloads.insert(
                payload_rel_path.to_string(),
                PayloadVerification {
                    sha256: expected.sha256,
                    identity: expected.identity,
                    signature: expected.signature,
                    known_code: expected.known_code,
                },
            );
            self.quarantined_copies
                .push((expected.path.clone(), payload_rel_path.to_string()));
            Ok(())
        }

        fn inspect_payload_verified(
            &self,
            _recovery_dir: &Path,
            entry: &JournalEntry,
        ) -> Result<PayloadVerification> {
            self.payloads
                .get(&entry.payload_rel_path)
                .cloned()
                .context("mock payload missing")
        }

        fn probe_destination_parent(&self, _dest: &Path) -> Result<bool> {
            Ok(self.dest_has_twin)
        }

        fn probe_destination(&self, dest: &Path) -> Result<DestProbe> {
            Ok(match self.dest_probes.get(dest) {
                Some(DestProbe::Present {
                    sha256,
                    size_bytes,
                    signature,
                    known_code,
                    valid,
                }) => DestProbe::Present {
                    sha256: *sha256,
                    size_bytes: *size_bytes,
                    signature: *signature,
                    known_code: *known_code,
                    valid: *valid,
                },
                _ => DestProbe::Vacant,
            })
        }

        fn restore_copy_verified(
            &mut self,
            _recovery_dir: &Path,
            entry: &JournalEntry,
            dest: &Path,
            expected_signer: Option<Digest>,
        ) -> Result<()> {
            if let Some(msg) = &self.fail_restore {
                if let Some(probe) = &self.restore_failure_leaves_dest {
                    let copied = match probe {
                        DestProbe::Vacant => DestProbe::Vacant,
                        DestProbe::Present {
                            sha256,
                            size_bytes,
                            signature,
                            known_code,
                            valid,
                        } => DestProbe::Present {
                            sha256: *sha256,
                            size_bytes: *size_bytes,
                            signature: *signature,
                            known_code: *known_code,
                            valid: *valid,
                        },
                    };
                    self.dest_probes.insert(dest.to_path_buf(), copied);
                }
                bail!("{msg}");
            }
            let sig = expected_signer.map_or(SignatureKind::Unsigned, SignatureKind::Valid);
            self.dest_probes.insert(
                dest.to_path_buf(),
                DestProbe::Present {
                    sha256: Some(entry.source_sha256),
                    size_bytes: Some(entry.source_size_bytes),
                    signature: Some(sig),
                    known_code: Some(false),
                    valid: true,
                },
            );
            self.restored_copies
                .push((entry.payload_rel_path.clone(), dest.to_path_buf()));
            Ok(())
        }
    }

    fn setup_pair(
        backend: &mut MockRecoveryBackend,
        dir: &str,
        vis: &str,
        hid: &str,
        vis_known: bool,
        hid_known: bool,
    ) {
        let vp = PathBuf::from(vis);
        let hp = PathBuf::from(hid);
        backend
            .files
            .insert(vp.clone(), fake_evidence(vis, 0x11, 100, vis_known));
        backend
            .files
            .insert(hp.clone(), fake_evidence(hid, 0x22, 101, hid_known));
        backend
            .candidates
            .entry(PathBuf::from(dir))
            .or_default()
            .push(PairCandidate::Regular {
                visible: vp,
                hidden: hp,
            });
    }

    #[test]
    fn name_pattern_only_is_never_auto_classified_or_quarantined() -> Result<()> {
        let mut backend = MockRecoveryBackend::default();
        setup_pair(
            &mut backend,
            r"D:\lab\watch",
            r"D:\lab\watch\app.exe",
            r"D:\lab\watch\gapp.exe",
            false,
            false,
        );
        let plan = build_recovery_plan(&backend, &[PathBuf::from(r"D:\lab\watch")]);
        assert_eq!(plan.pairs.len(), 1);
        assert_eq!(
            plan.pairs[0].classification,
            PairClassification::NamePatternOnlyNeedsReview
        );
        assert!(!plan.pairs[0].quarantine_eligible);

        let report = quarantine_isolated(
            &mut backend,
            &QuarantineOptions {
                recovery_dir: PathBuf::from(r"D:\lab\recovery"),
                watch_dirs: vec![PathBuf::from(r"D:\lab\watch")],
                confirm_offline_recovery: true,
            },
        )?;
        assert_eq!(report.quarantined, 0);
        assert_eq!(report.refused_pairs, 1);
        assert!(backend.quarantined_copies.is_empty());
        assert!(backend.journal.entries.is_empty());
        Ok(())
    }

    #[test]
    fn quarantine_enforces_gates_and_commits_with_fake_indicator() -> Result<()> {
        let mut backend = MockRecoveryBackend::default();
        setup_pair(
            &mut backend,
            r"D:\lab\watch",
            r"D:\lab\watch\app.exe",
            r"D:\lab\watch\gapp.exe",
            false,
            true,
        );
        let opts = QuarantineOptions {
            recovery_dir: PathBuf::from(r"D:\lab\recovery"),
            watch_dirs: vec![PathBuf::from(r"D:\lab\watch")],
            confirm_offline_recovery: false,
        };
        assert!(quarantine_isolated(&mut backend, &opts).is_err());

        backend.elevated = true;
        assert!(
            quarantine_isolated(
                &mut backend,
                &QuarantineOptions {
                    confirm_offline_recovery: true,
                    ..opts.clone()
                }
            )
            .is_err()
        );
        backend.elevated = false;
        backend.owner_matches = false;
        assert!(
            quarantine_isolated(
                &mut backend,
                &QuarantineOptions {
                    confirm_offline_recovery: true,
                    ..opts.clone()
                }
            )
            .is_err()
        );
        backend.owner_matches = true;

        let report = quarantine_isolated(
            &mut backend,
            &QuarantineOptions {
                confirm_offline_recovery: true,
                ..opts.clone()
            },
        )?;
        assert_eq!(report.quarantined, 2);
        assert_eq!(report.aborted, 0);
        assert!(!report.truncated);
        assert_eq!(backend.journal.entries.len(), 2);
        assert!(
            backend
                .journal
                .entries
                .iter()
                .all(|e| e.state == EntryState::Committed)
        );

        let repeat = quarantine_isolated(
            &mut backend,
            &QuarantineOptions {
                confirm_offline_recovery: true,
                ..opts
            },
        )?;
        assert_eq!(repeat.quarantined, 0);
        assert_eq!(repeat.skipped_existing, 2);
        Ok(())
    }

    #[test]
    fn quarantine_rollback_marks_aborted_on_copy_mismatch() -> Result<()> {
        let mut backend = MockRecoveryBackend::default();
        setup_pair(
            &mut backend,
            r"D:\lab\watch",
            r"D:\lab\watch\app.exe",
            r"D:\lab\watch\gapp.exe",
            true,
            true,
        );
        backend
            .fail_quarantine_for
            .insert(PathBuf::from(r"D:\lab\watch\gapp.exe"));
        let report = quarantine_isolated(
            &mut backend,
            &QuarantineOptions {
                recovery_dir: PathBuf::from(r"D:\lab\recovery"),
                watch_dirs: vec![PathBuf::from(r"D:\lab\watch")],
                confirm_offline_recovery: true,
            },
        )?;
        assert_eq!(report.quarantined, 1);
        assert_eq!(report.aborted, 1);
        assert_eq!(backend.journal.entries[0].state, EntryState::Committed);
        assert_eq!(backend.journal.entries[1].state, EntryState::Aborted);
        Ok(())
    }

    #[test]
    fn restore_enforces_trust_anchor_reinfection_vacancy_and_succeeds_clean() -> Result<()> {
        let signer = [0x99u8; 32];
        let mut backend = MockRecoveryBackend::default();
        let entry_id = [0x0au8; 16];
        let rel = expected_payload_rel_path(&entry_id, PairRole::Visible);
        backend.journal.entries.push(JournalEntry {
            entry_id,
            pair_id: [0x0bu8; 16],
            role: PairRole::Visible,
            state: EntryState::Committed,
            created_at_ms: 10,
            updated_at_ms: 10,
            source_path: PathBuf::from(r"D:\lab\watch\tool.exe"),
            source_sha256: [0x44u8; 32],
            source_volume_serial: 1,
            source_file_index: 5,
            source_size_bytes: 512,
            source_attributes: 0x20,
            source_signature_status: "valid",
            source_signer_sha256: Some(signer),
            known_code: false,
            payload_rel_path: rel.clone(),
            restore_destination: None,
            restored_at_ms: None,
            restore_trust_anchor: None,
            restore_expected_signer: None,
            note: None,
        });
        let base_payload = PayloadVerification {
            sha256: [0x44u8; 32],
            identity: FileIdentity {
                volume_serial: 1,
                file_index: 99,
                link_count: 1,
                size_bytes: 512,
                attributes: 0x20,
            },
            signature: SignatureKind::Valid(signer),
            known_code: false,
        };
        backend.payloads.insert(rel.clone(), base_payload.clone());

        let dest = PathBuf::from(r"D:\lab\clean\tool.exe");
        let rec_dir = PathBuf::from(r"D:\lab\recovery");

        // Missing trust anchor rejected.
        assert!(
            restore_isolated(
                &mut backend,
                &RestoreOptions {
                    recovery_dir: rec_dir.clone(),
                    entry_id,
                    destination: dest.clone(),
                    trusted_sha256: None,
                    expected_signer: None,
                    confirm_offline_recovery: true,
                }
            )
            .is_err()
        );

        // Wrong signer rejected.
        assert!(
            restore_isolated(
                &mut backend,
                &RestoreOptions {
                    recovery_dir: rec_dir.clone(),
                    entry_id,
                    destination: dest.clone(),
                    trusted_sha256: None,
                    expected_signer: Some([0x88u8; 32]),
                    confirm_offline_recovery: true,
                }
            )
            .is_err()
        );

        // Reinfection rejected even with matching hash and signer.
        backend.payloads.insert(
            rel.clone(),
            PayloadVerification {
                known_code: true,
                ..base_payload.clone()
            },
        );
        assert!(
            restore_isolated(
                &mut backend,
                &RestoreOptions {
                    recovery_dir: rec_dir.clone(),
                    entry_id,
                    destination: dest.clone(),
                    trusted_sha256: Some([0x44u8; 32]),
                    expected_signer: Some(signer),
                    confirm_offline_recovery: true,
                }
            )
            .is_err()
        );

        // Bad digest / uncertain signature rejected.
        for sig in [SignatureKind::BadDigest, SignatureKind::Unknown(-1)] {
            backend.payloads.insert(
                rel.clone(),
                PayloadVerification {
                    signature: sig,
                    ..base_payload.clone()
                },
            );
            assert!(
                restore_isolated(
                    &mut backend,
                    &RestoreOptions {
                        recovery_dir: rec_dir.clone(),
                        entry_id,
                        destination: dest.clone(),
                        trusted_sha256: Some([0x44u8; 32]),
                        expected_signer: None,
                        confirm_offline_recovery: true,
                    }
                )
                .is_err()
            );
        }

        // Restore valid clean payload, verify non-vacant, protected, and twin rejections first.
        backend.payloads.insert(rel.clone(), base_payload.clone());
        backend.dest_probes.insert(
            dest.clone(),
            DestProbe::Present {
                sha256: Some([0x11u8; 32]),
                size_bytes: Some(512),
                signature: Some(SignatureKind::Unsigned),
                known_code: Some(false),
                valid: true,
            },
        );
        assert!(
            restore_isolated(
                &mut backend,
                &RestoreOptions {
                    recovery_dir: rec_dir.clone(),
                    entry_id,
                    destination: dest.clone(),
                    trusted_sha256: Some([0x44u8; 32]),
                    expected_signer: Some(signer),
                    confirm_offline_recovery: true,
                }
            )
            .is_err()
        );
        backend.dest_probes.clear();

        backend.dest_has_twin = true;
        assert!(
            restore_isolated(
                &mut backend,
                &RestoreOptions {
                    recovery_dir: rec_dir.clone(),
                    entry_id,
                    destination: dest.clone(),
                    trusted_sha256: None,
                    expected_signer: Some(signer),
                    confirm_offline_recovery: true,
                }
            )
            .is_err()
        );
        backend.dest_has_twin = false;

        for bad_dest in [
            r"C:\Windows\System32\tool.exe",
            r"C:\Program Files\AntiviRUST\tool.exe",
            r"C:\Program Files (x86)\Steam\tool.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\tool.exe",
            r"C:\Program Files (x86)\EasyAntiCheat\tool.exe",
            r"D:\lab\recovery\payloads\tool.exe",
        ] {
            assert!(
                restore_isolated(
                    &mut backend,
                    &RestoreOptions {
                        recovery_dir: rec_dir.clone(),
                        entry_id,
                        destination: PathBuf::from(bad_dest),
                        trusted_sha256: Some([0x44u8; 32]),
                        expected_signer: Some(signer),
                        confirm_offline_recovery: true,
                    }
                )
                .is_err(),
                "must reject {bad_dest}"
            );
        }

        // Simulated restore write failure with vacant dest rolls back to Committed.
        backend.fail_restore = Some("rename collision".into());
        assert!(
            restore_isolated(
                &mut backend,
                &RestoreOptions {
                    recovery_dir: rec_dir.clone(),
                    entry_id,
                    destination: dest.clone(),
                    trusted_sha256: None,
                    expected_signer: Some(signer),
                    confirm_offline_recovery: true,
                }
            )
            .is_err()
        );
        assert_eq!(backend.journal.entries[0].state, EntryState::Committed);
        backend.fail_restore = None;

        // Hardlink payload rejected.
        backend.payloads.insert(
            rel.clone(),
            PayloadVerification {
                identity: FileIdentity {
                    link_count: 2,
                    ..base_payload.identity
                },
                ..base_payload.clone()
            },
        );
        assert!(
            restore_isolated(
                &mut backend,
                &RestoreOptions {
                    recovery_dir: rec_dir.clone(),
                    entry_id,
                    destination: dest.clone(),
                    trusted_sha256: Some([0x44u8; 32]),
                    expected_signer: None,
                    confirm_offline_recovery: true,
                }
            )
            .is_err()
        );

        // Safe success with validated signer + clean payload + vacant destination.
        backend.payloads.insert(rel, base_payload);
        let restored = restore_isolated(
            &mut backend,
            &RestoreOptions {
                recovery_dir: rec_dir,
                entry_id,
                destination: dest.clone(),
                trusted_sha256: None,
                expected_signer: Some(signer),
                confirm_offline_recovery: true,
            },
        )?;
        assert_eq!(restored.status, "restored_verified");
        assert_eq!(restored.destination, dest);
        assert_eq!(backend.journal.entries[0].state, EntryState::Restored);
        Ok(())
    }

    #[test]
    fn interrupted_journal_reconciles_safely_and_blocks_until_reconciled() -> Result<()> {
        let mut backend = MockRecoveryBackend::default();
        let rec_dir = PathBuf::from(r"D:\lab\recovery");
        let signer = [0x77u8; 32];
        let e1 = [0x01u8; 16];
        let e2 = [0x02u8; 16];
        let e3 = [0x03u8; 16];
        let e4 = [0x04u8; 16];
        let e5 = [0x05u8; 16];
        let e6 = [0x06u8; 16];
        let e7 = [0x07u8; 16];
        let make_entry = |id: EntryId,
                          state: EntryState,
                          dest: Option<&str>,
                          anchor: Option<&str>,
                          expected_signer: Option<Digest>| {
            JournalEntry {
                entry_id: id,
                pair_id: [0x10u8; 16],
                role: PairRole::Visible,
                state,
                created_at_ms: 1,
                updated_at_ms: 1,
                source_path: PathBuf::from(r"D:\lab\watch\x.exe"),
                source_sha256: [0x55u8; 32],
                source_volume_serial: 1,
                source_file_index: 2,
                source_size_bytes: 128,
                source_attributes: 0x20,
                source_signature_status: "unsigned",
                source_signer_sha256: None,
                known_code: false,
                payload_rel_path: expected_payload_rel_path(&id, PairRole::Visible),
                restore_destination: dest.map(PathBuf::from),
                restored_at_ms: None,
                restore_trust_anchor: anchor.map(str::to_owned),
                restore_expected_signer: expected_signer,
                note: None,
            }
        };
        backend
            .journal
            .entries
            .push(make_entry(e1, EntryState::Preparing, None, None, None));
        backend.journal.entries.push(make_entry(
            e2,
            EntryState::RestorePreparing,
            Some(r"D:\lab\out\ok.exe"),
            Some("trusted_sha256"),
            None,
        ));
        backend.journal.entries.push(make_entry(
            e3,
            EntryState::RestorePreparing,
            Some(r"D:\lab\out\bad.exe"),
            Some("trusted_sha256"),
            None,
        ));
        backend.journal.entries.push(make_entry(
            e4,
            EntryState::RestorePreparing,
            Some(r"D:\lab\out\reinfected.exe"),
            Some("trusted_sha256"),
            None,
        ));
        backend.journal.entries.push(make_entry(
            e5,
            EntryState::RestorePreparing,
            Some(r"D:\lab\out\badsig.exe"),
            Some("trusted_sha256"),
            None,
        ));
        backend.journal.entries.push(make_entry(
            e6,
            EntryState::RestorePreparing,
            Some(r"D:\lab\out\wrongsigner.exe"),
            Some("expected_signer"),
            Some(signer),
        ));
        backend.journal.entries.push(make_entry(
            e7,
            EntryState::RestorePreparing,
            Some(r"D:\lab\out\verified.exe"),
            Some("expected_signer"),
            Some(signer),
        ));
        backend.dest_probes.insert(
            PathBuf::from(r"D:\lab\out\bad.exe"),
            DestProbe::Present {
                sha256: Some([0xeeu8; 32]),
                size_bytes: Some(128),
                signature: Some(SignatureKind::Unsigned),
                known_code: Some(false),
                valid: true,
            },
        );
        backend.dest_probes.insert(
            PathBuf::from(r"D:\lab\out\reinfected.exe"),
            DestProbe::Present {
                sha256: Some([0x55u8; 32]),
                size_bytes: Some(128),
                signature: Some(SignatureKind::Unsigned),
                known_code: Some(true),
                valid: true,
            },
        );
        backend.dest_probes.insert(
            PathBuf::from(r"D:\lab\out\badsig.exe"),
            DestProbe::Present {
                sha256: Some([0x55u8; 32]),
                size_bytes: Some(128),
                signature: Some(SignatureKind::BadDigest),
                known_code: Some(false),
                valid: true,
            },
        );
        backend.dest_probes.insert(
            PathBuf::from(r"D:\lab\out\wrongsigner.exe"),
            DestProbe::Present {
                sha256: Some([0x55u8; 32]),
                size_bytes: Some(128),
                signature: Some(SignatureKind::Valid([0x88u8; 32])),
                known_code: Some(false),
                valid: true,
            },
        );
        backend.dest_probes.insert(
            PathBuf::from(r"D:\lab\out\verified.exe"),
            DestProbe::Present {
                sha256: Some([0x55u8; 32]),
                size_bytes: Some(128),
                signature: Some(SignatureKind::Valid(signer)),
                known_code: Some(false),
                valid: true,
            },
        );

        let status_before = recovery_status(&mut backend, &rec_dir, false, false)?;
        assert_eq!(status_before.interrupted_count, 7);
        assert_eq!(status_before.reconciled_count, 0);

        // Reconciliation requires separate confirmation, non-elevated caller, and matching owner.
        assert!(recovery_status(&mut backend, &rec_dir, true, false).is_err());
        backend.elevated = true;
        assert!(recovery_status(&mut backend, &rec_dir, true, true).is_err());
        backend.elevated = false;
        backend.owner_matches = false;
        assert!(recovery_status(&mut backend, &rec_dir, false, false).is_err());
        assert!(recovery_status(&mut backend, &rec_dir, true, true).is_err());
        backend.owner_matches = true;

        let reconciled = recovery_status(&mut backend, &rec_dir, true, true)?;
        assert_eq!(reconciled.reconciled_count, 7);
        assert_eq!(reconciled.interrupted_count, 0);
        assert_eq!(reconciled.conflict_count, 4);
        assert_eq!(backend.journal.entries[0].state, EntryState::Aborted);
        assert_eq!(backend.journal.entries[1].state, EntryState::Committed);
        assert_eq!(
            backend.journal.entries[2].state,
            EntryState::RestoreConflict
        );
        assert_eq!(
            backend.journal.entries[3].state,
            EntryState::RestoreConflict
        );
        assert_eq!(
            backend.journal.entries[4].state,
            EntryState::RestoreConflict
        );
        assert_eq!(
            backend.journal.entries[5].state,
            EntryState::RestoreConflict
        );
        assert_eq!(backend.journal.entries[6].state, EntryState::Restored);
        Ok(())
    }

    #[test]
    fn quarantine_report_surfaces_truncation_and_owner_sid_policy_fails_closed() -> Result<()> {
        let mut backend = MockRecoveryBackend::default();
        for i in 0..=MAX_DIR_SCAN_PAIRS {
            let vis = format!(r"D:\lab\watch\p{i:03}.exe");
            let hid = format!(r"D:\lab\watch\gp{i:03}.exe");
            setup_pair(&mut backend, r"D:\lab\watch", &vis, &hid, false, false);
        }
        let report = quarantine_isolated(
            &mut backend,
            &QuarantineOptions {
                recovery_dir: PathBuf::from(r"D:\lab\recovery"),
                watch_dirs: vec![PathBuf::from(r"D:\lab\watch")],
                confirm_offline_recovery: true,
            },
        )?;
        assert!(report.truncated);
        assert_eq!(report.to_json()["truncated"], json!(true));
        assert_eq!(report.quarantined, 0);
        assert_eq!(report.refused_pairs, MAX_DIR_SCAN_PAIRS);

        let user = "S-1-5-21-100-200-300-1001";
        let other = "S-1-5-21-100-200-300-1002";
        assert!(check_owner_sid_matches(user, user).is_ok());
        assert!(check_owner_sid_matches(other, user).is_err());
        assert!(check_owner_sid_matches("S-1-5-18", user).is_err());
        assert!(check_owner_sid_matches("S-1-5-32-544", user).is_err());
        assert!(check_owner_sid_matches(user, "S-1-1-0").is_err());

        // Missing expected signer record when trust anchor references expected_signer fails closed.
        let rec_dir = PathBuf::from(r"D:\lab\recovery");
        let bad_entry = JournalEntry {
            entry_id: [0x21u8; 16],
            pair_id: [0x22u8; 16],
            role: PairRole::Visible,
            state: EntryState::RestorePreparing,
            created_at_ms: 1,
            updated_at_ms: 1,
            source_path: PathBuf::from(r"D:\lab\watch\z.exe"),
            source_sha256: [0x33u8; 32],
            source_volume_serial: 1,
            source_file_index: 3,
            source_size_bytes: 64,
            source_attributes: 0x20,
            source_signature_status: "unsigned",
            source_signer_sha256: None,
            known_code: false,
            payload_rel_path: expected_payload_rel_path(&[0x21u8; 16], PairRole::Visible),
            restore_destination: Some(PathBuf::from(r"D:\lab\out\z.exe")),
            restored_at_ms: None,
            restore_trust_anchor: Some("expected_signer".into()),
            restore_expected_signer: None,
            note: None,
        };
        let probe = DestProbe::Present {
            sha256: Some([0x33u8; 32]),
            size_bytes: Some(64),
            signature: Some(SignatureKind::Valid([0x44u8; 32])),
            known_code: Some(false),
            valid: true,
        };
        assert_eq!(
            verify_reconciled_destination(&bad_entry, &rec_dir, Path::new(r"C:\Windows"), &probe),
            Err("missing_expected_signer_record")
        );
        Ok(())
    }

    #[test]
    fn stream_info_parser_rejects_ads_and_malformed_offsets() -> Result<()> {
        let make_stream = |next: u32, name: &str| -> Vec<u8> {
            let units: Vec<u16> = name.encode_utf16().collect();
            let len_bytes = (units.len() * 2) as u32;
            let mut out = vec![0u8; 24 + units.len() * 2];
            out[0..4].copy_from_slice(&next.to_le_bytes());
            out[4..8].copy_from_slice(&len_bytes.to_le_bytes());
            for (i, u) in units.iter().enumerate() {
                out[24 + i * 2..26 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            out
        };

        let clean = make_stream(0, "::$DATA");
        assert!(validate_stream_info_bytes(&clean).is_ok());
        assert!(validate_stream_info_bytes(&[]).is_ok());

        let first_len = clean.len() as u32;
        let mut with_ads = make_stream(first_len, "::$DATA");
        with_ads.extend_from_slice(&make_stream(0, ":hidden:$DATA"));
        assert!(validate_stream_info_bytes(&with_ads).is_err());

        let mut looping = make_stream(0, "::$DATA");
        looping[0..4].copy_from_slice(&24u32.to_le_bytes());
        assert!(validate_stream_info_bytes(&looping).is_err());

        assert!(validate_stream_info_bytes(&[0u8; 10]).is_err());
        Ok(())
    }

    #[test]
    fn path_validators_reject_escape_ads_reserved_and_protected_paths() {
        let sys = Path::new(r"C:\Windows");
        for bad in [
            r"relative\a.exe",
            r"\\server\share\a.exe",
            r"\\?\C:\dir\a.exe",
            r"C:\dir\..\a.exe",
            r"C:\dir\a.exe:ads",
            r"C:\dir\NUL.exe",
            r"C:\dir\CON",
            r"C:\dir\SHORT~1\a.exe",
            r"C:\dir\",
            r"C:/dir/a.exe",
        ] {
            assert!(
                validate_strict_local_path(Path::new(bad)).is_err(),
                "must reject {bad}"
            );
        }
        assert!(
            validate_isolated_recovery_dir_path(
                Path::new(r"D:\lab\recovery"),
                sys,
                &[PathBuf::from(r"D:\lab\watch")]
            )
            .is_ok()
        );
        for bad_rec in [
            r"C:\",
            r"C:\Windows\rec",
            r"C:\Program Files\AntiviRUST\rec",
            r"C:\Program Files\App\rec",
            r"C:\ProgramData\rec",
            r"D:\Steam\rec",
            r"D:\lab\watch\sub",
            r"D:\lab",
        ] {
            assert!(
                validate_isolated_recovery_dir_path(
                    Path::new(bad_rec),
                    sys,
                    &[PathBuf::from(r"D:\lab\watch")]
                )
                .is_err(),
                "must reject recovery dir {bad_rec}"
            );
        }
    }

    #[test]
    fn real_temp_handle_guard_rejects_hardlink_and_existing_target() -> Result<()> {
        struct TempGuard(PathBuf);
        impl Drop for TempGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let nonce = pending::generate_request_id()?;
        let raw_root = std::env::temp_dir().join(format!(
            "avrust_recovery_test_{}_{}",
            std::process::id(),
            format_hex_lower(&nonce)
        ));
        fs::create_dir(&raw_root)?;
        let _guard = TempGuard(raw_root.clone());
        let dir_handle = OpenOptions::new()
            .read(true)
            .access_mode(FILE_READ_ATTRIBUTES_ACCESS)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&raw_root)?;
        let root = image::final_local_path(&dir_handle)?;
        drop(dir_handle);

        let clean = root.join("clean.txt");
        fs::write(&clean, b"harmless-fixture")?;
        let backend = WinRecoveryBackend;
        let ev = backend.inspect_file_verified(&clean)?;
        assert!(!ev.known_code);
        assert_eq!(ev.identity.link_count, 1);

        let link = root.join("linked.txt");
        fs::hard_link(&clean, &link)?;
        assert!(backend.inspect_file_verified(&clean).is_err());
        assert!(ensure_vacant(&link).is_err());
        Ok(())
    }

    #[test]
    fn journal_rejects_tampered_payload_path_and_wrong_version() -> Result<()> {
        let id = [0x12u8; 16];
        let mut bad = json!({
            "version": 1,
            "entries": [{
                "entry_id": format_hex_lower(&id),
                "pair_id": format_hex_lower(&[0x34u8; 16]),
                "role": "visible",
                "state": "committed",
                "created_at_ms": 1,
                "updated_at_ms": 1,
                "source_path": r"D:\lab\watch\a.exe",
                "source_sha256": format_hex_lower(&[0x56u8; 32]),
                "source_volume_serial": 1,
                "source_file_index": "9",
                "source_size_bytes": 10,
                "source_attributes": 32,
                "source_signature_status": "unsigned",
                "source_signer_sha256": null,
                "known_code": true,
                "payload_rel_path": "../escape.exe",
                "restore_destination": null,
                "restored_at_ms": null,
                "restore_trust_anchor": null,
                "note": null
            }]
        });
        assert!(RecoveryJournal::from_json_bytes(&serde_json::to_vec(&bad)?).is_err());
        bad["version"] = json!(99);
        assert!(RecoveryJournal::from_json_bytes(&serde_json::to_vec(&bad)?).is_err());
        Ok(())
    }
}
