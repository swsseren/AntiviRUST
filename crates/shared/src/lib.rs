#![forbid(unsafe_code)]

pub const INSTALL_DIR: &str = r"C:\Program Files\AntiviRUST";
pub const FIREWALL_PREFIX: &str = "AntiviRUST_Block_";
pub const PIPE_NAME: &str = r"\\.\pipe\AntiviRUST_VT_v2";
pub const CORE_EXE_NAME: &str = "core-guard.exe";
pub const WORKER_EXE_NAME: &str = "vt-worker.exe";
pub const CORE_EXE_PATH: &str = r"C:\Program Files\AntiviRUST\core-guard.exe";
pub const WORKER_EXE_PATH: &str = r"C:\Program Files\AntiviRUST\vt-worker.exe";

pub const PROTOCOL_VERSION: u8 = 2;
pub const FRAME_SIZE: usize = 52;
pub const FREEZE_CONFIRMED_FRAME_SIZE: usize = 64;
pub const MAX_FRAME_SIZE: usize = 64;

pub type Digest = [u8; 32];
pub type RequestId = [u8; 16];

const OP_LOOKUP: u8 = 1;
const OP_ACTION_ACK: u8 = 2;
const OP_FREEZE_CONFIRMED: u8 = 3;
const OP_VERDICT: u8 = 10;
const OP_DECISION_TRUST_HASH: u8 = 11;
const OP_DECISION_LAN_ONLY: u8 = 12;
const OP_DECISION_REQUEST_UPLOAD: u8 = 13;
const OP_DECISION_DEFERRED: u8 = 14;
const FREEZE_CONFIRMED_STATUS: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VerdictStatus {
    Unknown = 1,
    Malicious = 2,
    Clean = 3,
    Allowlisted = 4,
    RateLimited = 5,
    Error = 6,
}

impl VerdictStatus {
    fn from_byte(b: u8) -> Result<Self, ProtocolError> {
        match b {
            1 => Ok(Self::Unknown),
            2 => Ok(Self::Malicious),
            3 => Ok(Self::Clean),
            4 => Ok(Self::Allowlisted),
            5 => Ok(Self::RateLimited),
            6 => Ok(Self::Error),
            _ => Err(ProtocolError::Status),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Malicious => "malicious",
            Self::Clean => "clean",
            Self::Allowlisted => "allowlisted",
            Self::RateLimited => "rate_limited",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AckStatus {
    AcceptedDryRun = 1,
    RejectedUnknownRequest = 2,
    RejectedHashMismatch = 3,
    RejectedExpired = 4,
    RejectedReplay = 5,
    RejectedState = 6,
}

impl AckStatus {
    fn from_byte(b: u8) -> Result<Self, ProtocolError> {
        match b {
            1 => Ok(Self::AcceptedDryRun),
            2 => Ok(Self::RejectedUnknownRequest),
            3 => Ok(Self::RejectedHashMismatch),
            4 => Ok(Self::RejectedExpired),
            5 => Ok(Self::RejectedReplay),
            6 => Ok(Self::RejectedState),
            _ => Err(ProtocolError::Status),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AcceptedDryRun => "accepted_dry_run",
            Self::RejectedUnknownRequest => "rejected_unknown_request",
            Self::RejectedHashMismatch => "rejected_hash_mismatch",
            Self::RejectedExpired => "rejected_expired",
            Self::RejectedReplay => "rejected_replay",
            Self::RejectedState => "rejected_state",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    Lookup {
        request_id: RequestId,
        sha256: Digest,
    },
    Verdict {
        request_id: RequestId,
        sha256: Digest,
        status: VerdictStatus,
    },
    DecisionTrustHash {
        request_id: RequestId,
        sha256: Digest,
    },
    DecisionLanOnly {
        request_id: RequestId,
        sha256: Digest,
    },
    DecisionRequestUpload {
        request_id: RequestId,
        sha256: Digest,
    },
    DecisionDeferred {
        request_id: RequestId,
        sha256: Digest,
    },
    ActionAck {
        request_id: RequestId,
        sha256: Digest,
        status: AckStatus,
    },
    FreezeConfirmed {
        request_id: RequestId,
        sha256: Digest,
        pid: u32,
        creation_time: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedFrame {
    buf: [u8; MAX_FRAME_SIZE],
    len: usize,
}

impl EncodedFrame {
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("invalid frame length")]
    Size,
    #[error("unsupported version")]
    Version,
    #[error("invalid opcode or direction")]
    Opcode,
    #[error("invalid status code")]
    Status,
    #[error("invalid reserved flags")]
    Flags,
    #[error("zero request id rejected")]
    RequestId,
    #[error("invalid process identity")]
    ProcessIdentity,
    #[error("invalid hex digest")]
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Core,
    Worker,
}

pub fn is_nonzero_request_id(id: &RequestId) -> bool {
    id.iter().any(|&b| b != 0)
}

impl Message {
    pub fn request_id(&self) -> RequestId {
        match *self {
            Self::Lookup { request_id, .. }
            | Self::Verdict { request_id, .. }
            | Self::DecisionTrustHash { request_id, .. }
            | Self::DecisionLanOnly { request_id, .. }
            | Self::DecisionRequestUpload { request_id, .. }
            | Self::DecisionDeferred { request_id, .. }
            | Self::ActionAck { request_id, .. }
            | Self::FreezeConfirmed { request_id, .. } => request_id,
        }
    }

    pub fn sha256(&self) -> Digest {
        match *self {
            Self::Lookup { sha256, .. }
            | Self::Verdict { sha256, .. }
            | Self::DecisionTrustHash { sha256, .. }
            | Self::DecisionLanOnly { sha256, .. }
            | Self::DecisionRequestUpload { sha256, .. }
            | Self::DecisionDeferred { sha256, .. }
            | Self::ActionAck { sha256, .. }
            | Self::FreezeConfirmed { sha256, .. } => sha256,
        }
    }

    pub fn encode(self) -> Result<[u8; FRAME_SIZE], ProtocolError> {
        let wire = self.encode_wire()?;
        if wire.len() != FRAME_SIZE {
            return Err(ProtocolError::Size);
        }
        wire.as_slice().try_into().map_err(|_| ProtocolError::Size)
    }

    pub fn encode_wire(self) -> Result<EncodedFrame, ProtocolError> {
        if let Self::FreezeConfirmed {
            request_id,
            sha256,
            pid,
            creation_time,
        } = self
        {
            if !is_nonzero_request_id(&request_id) {
                return Err(ProtocolError::RequestId);
            }
            if pid == 0 || pid == 4 || creation_time == 0 {
                return Err(ProtocolError::ProcessIdentity);
            }
            let mut buf = [0u8; MAX_FRAME_SIZE];
            buf[0] = PROTOCOL_VERSION;
            buf[1] = OP_FREEZE_CONFIRMED;
            buf[2] = FREEZE_CONFIRMED_STATUS;
            buf[3] = 0;
            buf[4..20].copy_from_slice(&request_id);
            buf[20..52].copy_from_slice(&sha256);
            buf[52..56].copy_from_slice(&pid.to_le_bytes());
            buf[56..64].copy_from_slice(&creation_time.to_le_bytes());
            return Ok(EncodedFrame {
                buf,
                len: FREEZE_CONFIRMED_FRAME_SIZE,
            });
        }
        let (op, status, request_id, sha256) = match self {
            Self::Lookup { request_id, sha256 } => (OP_LOOKUP, 0, request_id, sha256),
            Self::Verdict {
                request_id,
                sha256,
                status,
            } => (OP_VERDICT, status as u8, request_id, sha256),
            Self::DecisionTrustHash { request_id, sha256 } => {
                (OP_DECISION_TRUST_HASH, 0, request_id, sha256)
            }
            Self::DecisionLanOnly { request_id, sha256 } => {
                (OP_DECISION_LAN_ONLY, 0, request_id, sha256)
            }
            Self::DecisionRequestUpload { request_id, sha256 } => {
                (OP_DECISION_REQUEST_UPLOAD, 0, request_id, sha256)
            }
            Self::DecisionDeferred { request_id, sha256 } => {
                (OP_DECISION_DEFERRED, 0, request_id, sha256)
            }
            Self::ActionAck {
                request_id,
                sha256,
                status,
            } => (OP_ACTION_ACK, status as u8, request_id, sha256),
            Self::FreezeConfirmed { .. } => return Err(ProtocolError::Opcode),
        };
        if !is_nonzero_request_id(&request_id) {
            return Err(ProtocolError::RequestId);
        }
        let mut buf = [0u8; MAX_FRAME_SIZE];
        buf[0] = PROTOCOL_VERSION;
        buf[1] = op;
        buf[2] = status;
        buf[3] = 0;
        buf[4..20].copy_from_slice(&request_id);
        buf[20..52].copy_from_slice(&sha256);
        Ok(EncodedFrame {
            buf,
            len: FRAME_SIZE,
        })
    }

    pub fn decode(sender: Sender, bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != FRAME_SIZE && bytes.len() != FREEZE_CONFIRMED_FRAME_SIZE {
            return Err(ProtocolError::Size);
        }
        let version = bytes[0];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::Version);
        }
        let op = bytes[1];
        let status_byte = bytes[2];
        let flags = bytes[3];
        if flags != 0 {
            return Err(ProtocolError::Flags);
        }
        let request_id: RequestId = bytes[4..20].try_into().map_err(|_| ProtocolError::Size)?;
        if !is_nonzero_request_id(&request_id) {
            return Err(ProtocolError::RequestId);
        }
        let sha256: Digest = bytes[20..52].try_into().map_err(|_| ProtocolError::Size)?;

        let require_zero_status = || {
            if status_byte == 0 {
                Ok(())
            } else {
                Err(ProtocolError::Status)
            }
        };
        let require_size = |expected: usize| {
            if bytes.len() == expected {
                Ok(())
            } else {
                Err(ProtocolError::Size)
            }
        };

        match (sender, op) {
            (Sender::Core, OP_LOOKUP) => {
                require_size(FRAME_SIZE)?;
                require_zero_status()?;
                Ok(Self::Lookup { request_id, sha256 })
            }
            (Sender::Core, OP_ACTION_ACK) => {
                require_size(FRAME_SIZE)?;
                Ok(Self::ActionAck {
                    request_id,
                    sha256,
                    status: AckStatus::from_byte(status_byte)?,
                })
            }
            (Sender::Core, OP_FREEZE_CONFIRMED) => {
                require_size(FREEZE_CONFIRMED_FRAME_SIZE)?;
                if status_byte != FREEZE_CONFIRMED_STATUS {
                    return Err(ProtocolError::Status);
                }
                let pid =
                    u32::from_le_bytes(bytes[52..56].try_into().map_err(|_| ProtocolError::Size)?);
                let creation_time =
                    u64::from_le_bytes(bytes[56..64].try_into().map_err(|_| ProtocolError::Size)?);
                if pid == 0 || pid == 4 || creation_time == 0 {
                    return Err(ProtocolError::ProcessIdentity);
                }
                Ok(Self::FreezeConfirmed {
                    request_id,
                    sha256,
                    pid,
                    creation_time,
                })
            }
            (Sender::Worker, OP_VERDICT) => {
                require_size(FRAME_SIZE)?;
                Ok(Self::Verdict {
                    request_id,
                    sha256,
                    status: VerdictStatus::from_byte(status_byte)?,
                })
            }
            (Sender::Worker, OP_DECISION_TRUST_HASH) => {
                require_size(FRAME_SIZE)?;
                require_zero_status()?;
                Ok(Self::DecisionTrustHash { request_id, sha256 })
            }
            (Sender::Worker, OP_DECISION_LAN_ONLY) => {
                require_size(FRAME_SIZE)?;
                require_zero_status()?;
                Ok(Self::DecisionLanOnly { request_id, sha256 })
            }
            (Sender::Worker, OP_DECISION_REQUEST_UPLOAD) => {
                require_size(FRAME_SIZE)?;
                require_zero_status()?;
                Ok(Self::DecisionRequestUpload { request_id, sha256 })
            }
            (Sender::Worker, OP_DECISION_DEFERRED) => {
                require_size(FRAME_SIZE)?;
                require_zero_status()?;
                Ok(Self::DecisionDeferred { request_id, sha256 })
            }
            _ => Err(ProtocolError::Opcode),
        }
    }
}

pub fn format_hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn parse_hex_exact<const N: usize>(input: &str) -> Result<[u8; N], ProtocolError> {
    if input.len() != N * 2 || !input.is_ascii() {
        return Err(ProtocolError::Hex);
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; N];
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = decode_nibble(bytes[i * 2])?;
        let lo = decode_nibble(bytes[i * 2 + 1])?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn parse_sha256_hex(input: &str) -> Result<Digest, ProtocolError> {
    parse_hex_exact::<32>(input)
}

pub fn parse_request_id_hex(input: &str) -> Result<RequestId, ProtocolError> {
    let id = parse_hex_exact::<16>(input)?;
    if !is_nonzero_request_id(&id) {
        return Err(ProtocolError::RequestId);
    }
    Ok(id)
}

fn decode_nibble(b: u8) -> Result<u8, ProtocolError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProtocolError::Hex),
    }
}

/// Validates that `candidate` is the exact canonical absolute protected path
/// `C:\Program Files\AntiviRUST\<exe_name>` with no traversal, short names,
/// alternate data streams, forward slashes, or UNC prefixes.
pub fn is_exact_protected_exe(candidate: &str, exe_name: &str) -> bool {
    if !matches!(exe_name, CORE_EXE_NAME | WORKER_EXE_NAME) {
        return false;
    }
    let stripped = match candidate.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with(r"UNC\") && !rest.starts_with(r"\\") => rest,
        Some(_) => return false,
        None => candidate,
    };
    if !stripped.is_ascii() || stripped.bytes().any(|b| b < 0x20) {
        return false;
    }
    if stripped.contains(['/', '~', '*', '?', '"', '<', '>', '|']) {
        return false;
    }
    if stripped.as_bytes().get(2).is_none() || stripped[2..].contains(':') {
        return false;
    }
    if stripped.contains(r"\\") || stripped.ends_with(['.', ' ']) {
        return false;
    }
    let expected = format!(r"{INSTALL_DIR}\{exe_name}");
    stripped.eq_ignore_ascii_case(&expected)
}

/// Validates a Windows SID string for pipe DACL / token checks while rejecting
/// broad or anonymous identities (Everyone, Anonymous, Network, Authenticated
/// Users, Interactive, Null, World).
pub fn is_restricted_allowed_sid(sid: &str) -> bool {
    if sid.len() < 8 || sid.len() > 128 {
        return false;
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    if !rest.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return false;
    }
    if rest.starts_with('-') || rest.ends_with('-') || rest.contains("--") {
        return false;
    }
    if sid == "S-1-5-18" || sid == "S-1-5-32-544" {
        return true;
    }
    if let Some(domain_rest) = sid.strip_prefix("S-1-5-21-") {
        let parts: Vec<&str> = domain_rest.split('-').collect();
        return parts.len() == 4
            && parts.iter().all(|p| !p.is_empty() && p.len() <= 10)
            && parts.iter().all(|p| p.parse::<u32>().is_ok());
    }
    false
}

/// Builds a protected pipe DACL denying Network and Anonymous explicitly,
/// granting SYSTEM and Built-in Administrators full control, and granting only
/// read/write/attribute/control/synchronize rights (`0x0012019b`, excluding bit
/// `0x0004` `FILE_CREATE_PIPE_INSTANCE`) to `allowed_sid`.
pub fn build_pipe_sddl(allowed_sid: &str) -> Option<String> {
    if !is_restricted_allowed_sid(allowed_sid) {
        return None;
    }
    Some(format!(
        "D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;{allowed_sid})"
    ))
}

pub const MAX_PRIVILEGES_COUNT: usize = 1_024;
pub const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;
const DANGEROUS_PRIVILEGES: &[&str] = &[
    "SeDebugPrivilege",
    "SeTcbPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege",
    "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeCreateTokenPrivilege",
    "SeSecurityPrivilege",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerTokenError {
    ElevatedToken,
    HighIntegrity,
    DangerousPrivilege,
    UnexpectedEnabledPrivilege,
}

pub fn is_dangerous_privilege(name: &str) -> bool {
    DANGEROUS_PRIVILEGES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(name))
}

pub fn is_allowed_enabled_privilege(name: &str) -> bool {
    name.eq_ignore_ascii_case("SeChangeNotifyPrivilege")
}

/// Validates standard worker token invariants shared by both `core-guard`
/// (IPC peer check) and `vt-worker` (startup self-check). Fails closed on
/// elevation, integrity above Medium, any dangerous privilege (even disabled),
/// or any unexpected enabled privilege.
pub fn check_standard_worker_token(
    is_elevated: bool,
    integrity_rid: u32,
    privileges: &[(&str, bool)],
) -> Result<(), WorkerTokenError> {
    if is_elevated {
        return Err(WorkerTokenError::ElevatedToken);
    }
    if integrity_rid > SECURITY_MANDATORY_MEDIUM_RID {
        return Err(WorkerTokenError::HighIntegrity);
    }
    for &(name, enabled) in privileges {
        if is_dangerous_privilege(name) {
            return Err(WorkerTokenError::DangerousPrivilege);
        }
        if enabled && !is_allowed_enabled_privilege(name) {
            return Err(WorkerTokenError::UnexpectedEnabledPrivilege);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_frames() -> Result<(), ProtocolError> {
        let rid = [7u8; 16];
        let hash = [42u8; 32];
        let msg = Message::Lookup {
            request_id: rid,
            sha256: hash,
        };
        let mut bytes = msg.encode()?;
        assert_eq!(bytes.len(), FRAME_SIZE);
        assert!(bytes.len() <= MAX_FRAME_SIZE);
        assert_eq!(Message::decode(Sender::Core, &bytes), Ok(msg));
        assert_eq!(
            Message::decode(Sender::Worker, &bytes),
            Err(ProtocolError::Opcode)
        );
        assert_eq!(
            Message::decode(Sender::Core, &bytes[..FRAME_SIZE - 1]),
            Err(ProtocolError::Size)
        );

        let mut oversized = [0u8; FRAME_SIZE + 1];
        oversized[..FRAME_SIZE].copy_from_slice(&bytes);
        assert_eq!(
            Message::decode(Sender::Core, &oversized),
            Err(ProtocolError::Size)
        );

        // Legacy v1 frame (34 bytes) and version=1 header are both rejected.
        let mut legacy = [0u8; 34];
        legacy[0] = 1;
        legacy[1] = 1;
        assert_eq!(
            Message::decode(Sender::Core, &legacy),
            Err(ProtocolError::Size)
        );
        bytes[0] = 1;
        assert_eq!(
            Message::decode(Sender::Core, &bytes),
            Err(ProtocolError::Version)
        );
        bytes[0] = PROTOCOL_VERSION;

        // Reserved flags must be zero.
        bytes[3] = 1;
        assert_eq!(
            Message::decode(Sender::Core, &bytes),
            Err(ProtocolError::Flags)
        );
        bytes[3] = 0;

        // Lookup requires status byte 0.
        bytes[2] = 1;
        assert_eq!(
            Message::decode(Sender::Core, &bytes),
            Err(ProtocolError::Status)
        );
        bytes[2] = 0;

        // Zero request id rejected on both encode and decode.
        assert_eq!(
            (Message::Lookup {
                request_id: [0; 16],
                sha256: hash
            })
            .encode(),
            Err(ProtocolError::RequestId)
        );
        bytes[4..20].fill(0);
        assert_eq!(
            Message::decode(Sender::Core, &bytes),
            Err(ProtocolError::RequestId)
        );
        Ok(())
    }

    #[test]
    fn roundtrip_all_messages_and_directions() -> Result<(), ProtocolError> {
        let rid = [9u8; 16];
        let hash = [3u8; 32];
        let core_msgs = [
            Message::Lookup {
                request_id: rid,
                sha256: hash,
            },
            Message::ActionAck {
                request_id: rid,
                sha256: hash,
                status: AckStatus::AcceptedDryRun,
            },
        ];
        for m in core_msgs {
            let b = m.encode()?;
            assert_eq!(Message::decode(Sender::Core, &b), Ok(m));
            assert_eq!(
                Message::decode(Sender::Worker, &b),
                Err(ProtocolError::Opcode)
            );
        }

        let worker_msgs = [
            Message::Verdict {
                request_id: rid,
                sha256: hash,
                status: VerdictStatus::Unknown,
            },
            Message::Verdict {
                request_id: rid,
                sha256: hash,
                status: VerdictStatus::Malicious,
            },
            Message::DecisionTrustHash {
                request_id: rid,
                sha256: hash,
            },
            Message::DecisionLanOnly {
                request_id: rid,
                sha256: hash,
            },
            Message::DecisionRequestUpload {
                request_id: rid,
                sha256: hash,
            },
            Message::DecisionDeferred {
                request_id: rid,
                sha256: hash,
            },
        ];
        for m in worker_msgs {
            let b = m.encode()?;
            assert_eq!(Message::decode(Sender::Worker, &b), Ok(m));
            assert_eq!(
                Message::decode(Sender::Core, &b),
                Err(ProtocolError::Opcode)
            );
        }

        let mut bad_verdict = (Message::Verdict {
            request_id: rid,
            sha256: hash,
            status: VerdictStatus::Clean,
        })
        .encode()?;
        bad_verdict[2] = 99;
        assert_eq!(
            Message::decode(Sender::Worker, &bad_verdict),
            Err(ProtocolError::Status)
        );
        Ok(())
    }

    #[test]
    fn freeze_confirmed_frame_is_core_only_64_bytes_and_strict() -> Result<(), ProtocolError> {
        let rid = [0x15u8; 16];
        let hash = [0x26u8; 32];
        let msg = Message::FreezeConfirmed {
            request_id: rid,
            sha256: hash,
            pid: 4242,
            creation_time: 987_654_321_000,
        };
        assert_eq!(msg.encode(), Err(ProtocolError::Size));
        let wire = msg.encode_wire()?;
        assert_eq!(wire.len(), FREEZE_CONFIRMED_FRAME_SIZE);
        assert_eq!(Message::decode(Sender::Core, wire.as_slice()), Ok(msg));
        assert_eq!(
            Message::decode(Sender::Worker, wire.as_slice()),
            Err(ProtocolError::Opcode)
        );
        assert_eq!(
            Message::decode(Sender::Core, &wire.as_slice()[..FRAME_SIZE]),
            Err(ProtocolError::Size)
        );
        let mut oversized = [0u8; MAX_FRAME_SIZE + 1];
        oversized[..FREEZE_CONFIRMED_FRAME_SIZE].copy_from_slice(wire.as_slice());
        assert_eq!(
            Message::decode(Sender::Core, &oversized),
            Err(ProtocolError::Size)
        );

        let mut bad_status = [0u8; FREEZE_CONFIRMED_FRAME_SIZE];
        bad_status.copy_from_slice(wire.as_slice());
        bad_status[2] = 0;
        assert_eq!(
            Message::decode(Sender::Core, &bad_status),
            Err(ProtocolError::Status)
        );

        let mut bad_flags = [0u8; FREEZE_CONFIRMED_FRAME_SIZE];
        bad_flags.copy_from_slice(wire.as_slice());
        bad_flags[3] = 1;
        assert_eq!(
            Message::decode(Sender::Core, &bad_flags),
            Err(ProtocolError::Flags)
        );

        let mut bad_lookup_len = [0u8; FREEZE_CONFIRMED_FRAME_SIZE];
        bad_lookup_len[..FRAME_SIZE].copy_from_slice(
            &(Message::Lookup {
                request_id: rid,
                sha256: hash,
            })
            .encode()?,
        );
        assert_eq!(
            Message::decode(Sender::Core, &bad_lookup_len),
            Err(ProtocolError::Size)
        );

        for (pid, created) in [(0, 10), (4, 10), (4242, 0)] {
            assert_eq!(
                (Message::FreezeConfirmed {
                    request_id: rid,
                    sha256: hash,
                    pid,
                    creation_time: created,
                })
                .encode_wire(),
                Err(ProtocolError::ProcessIdentity)
            );
            let mut raw = [0u8; FREEZE_CONFIRMED_FRAME_SIZE];
            raw.copy_from_slice(wire.as_slice());
            raw[52..56].copy_from_slice(&pid.to_le_bytes());
            raw[56..64].copy_from_slice(&created.to_le_bytes());
            assert_eq!(
                Message::decode(Sender::Core, &raw),
                Err(ProtocolError::ProcessIdentity)
            );
        }

        let mut zero_rid = [0u8; FREEZE_CONFIRMED_FRAME_SIZE];
        zero_rid.copy_from_slice(wire.as_slice());
        zero_rid[4..20].fill(0);
        assert_eq!(
            Message::decode(Sender::Core, &zero_rid),
            Err(ProtocolError::RequestId)
        );
        Ok(())
    }

    #[test]
    fn hex_and_path_and_sddl_validation() -> Result<(), ProtocolError> {
        let digest = [0xab; 32];
        let hex_s = format_hex_lower(&digest);
        assert_eq!(parse_sha256_hex(&hex_s)?, digest);
        assert_eq!(parse_sha256_hex(&hex_s.to_ascii_uppercase())?, digest);
        assert!(parse_sha256_hex("abcd").is_err());
        assert!(parse_request_id_hex(&"0".repeat(32)).is_err());

        assert!(is_exact_protected_exe(
            r"C:\Program Files\AntiviRUST\vt-worker.exe",
            WORKER_EXE_NAME
        ));
        assert!(is_exact_protected_exe(
            r"\\?\c:\program files\antivirust\CORE-GUARD.EXE",
            CORE_EXE_NAME
        ));
        for bad in [
            r"C:\Program Files\AntiviRUST\other.exe",
            r"C:\Program Files\AntiviRUST\..\AntiviRUST\vt-worker.exe",
            r"C:\Program Files\AntiviRUST\vt-worker.exe:stream",
            r"C:\Program Files\AntiviRUST\vt-worker.exe ",
            r"C:\Program Files (x86)\AntiviRUST\vt-worker.exe",
            r"D:\Program Files\AntiviRUST\vt-worker.exe",
            r"C:\PROGRA~1\AntiviRUST\vt-worker.exe",
            r"\\?\UNC\server\share\vt-worker.exe",
            r"C:/Program Files/AntiviRUST/vt-worker.exe",
        ] {
            assert!(!is_exact_protected_exe(bad, WORKER_EXE_NAME), "bad: {bad}");
        }

        let user_sid = "S-1-5-21-123456789-234567890-345678901-1001";
        let sddl = build_pipe_sddl(user_sid);
        assert_eq!(
            sddl.as_deref(),
            Some(
                "D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;S-1-5-21-123456789-234567890-345678901-1001)"
            )
        );
        for bad_sid in [
            "S-1-1-0",
            "S-1-5-7",
            "S-1-5-2",
            "S-1-5-4",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-21-1-2-3-1001)(A;;GA;;;WD",
            "WD",
        ] {
            assert!(build_pipe_sddl(bad_sid).is_none(), "bad sid: {bad_sid}");
        }
        Ok(())
    }

    #[test]
    fn standard_worker_token_policy_fails_closed() {
        assert_eq!(
            check_standard_worker_token(
                false,
                SECURITY_MANDATORY_MEDIUM_RID,
                &[
                    ("SeChangeNotifyPrivilege", true),
                    ("sechangenotifyprivilege", true),
                    ("SeShutdownPrivilege", false),
                ],
            ),
            Ok(())
        );
        assert_eq!(
            check_standard_worker_token(true, SECURITY_MANDATORY_MEDIUM_RID, &[]),
            Err(WorkerTokenError::ElevatedToken)
        );
        assert_eq!(
            check_standard_worker_token(false, SECURITY_MANDATORY_MEDIUM_RID + 1, &[]),
            Err(WorkerTokenError::HighIntegrity)
        );
        assert_eq!(
            check_standard_worker_token(false, 0x3000, &[]),
            Err(WorkerTokenError::HighIntegrity)
        );
        for danger in DANGEROUS_PRIVILEGES {
            assert_eq!(
                check_standard_worker_token(
                    false,
                    SECURITY_MANDATORY_MEDIUM_RID,
                    &[(danger, false)],
                ),
                Err(WorkerTokenError::DangerousPrivilege),
                "danger: {danger}"
            );
            assert_eq!(
                check_standard_worker_token(
                    false,
                    SECURITY_MANDATORY_MEDIUM_RID,
                    &[(&danger.to_ascii_lowercase(), true)],
                ),
                Err(WorkerTokenError::DangerousPrivilege),
                "danger lower: {danger}"
            );
        }
        assert_eq!(
            check_standard_worker_token(
                false,
                SECURITY_MANDATORY_MEDIUM_RID,
                &[("SeIncreaseWorkingSetPrivilege", true)],
            ),
            Err(WorkerTokenError::UnexpectedEnabledPrivilege)
        );
    }
}
