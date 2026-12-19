use std::collections::{HashMap, VecDeque};

use anyhow::{Result, bail};
use shared::{AckStatus, Digest, RequestId, VerdictStatus, is_nonzero_request_id};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};

pub const DEFAULT_TTL_MS: u64 = 120_000;
pub const MAX_PENDING: usize = 256;
pub const MAX_HISTORY: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryState {
    AwaitingVerdict,
    AwaitingDecision,
}

use crate::processes::ProcessContext;

#[derive(Debug, Clone)]
struct PendingEntry {
    sha256: Digest,
    created_ms: u64,
    expires_ms: u64,
    state: EntryState,
    process: Option<ProcessContext>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingError {
    ZeroRequestId,
    DuplicateRequestId,
    CapacityReached,
}

#[derive(Debug)]
pub struct PendingTable {
    entries: HashMap<RequestId, PendingEntry>,
    retired: HashMap<RequestId, u64>,
    retired_order: VecDeque<RequestId>,
    ttl_ms: u64,
    max_pending: usize,
    max_history: usize,
}

impl Default for PendingTable {
    fn default() -> Self {
        Self::new(DEFAULT_TTL_MS, MAX_PENDING, MAX_HISTORY)
    }
}

impl PendingTable {
    pub fn new(ttl_ms: u64, max_pending: usize, max_history: usize) -> Self {
        Self {
            entries: HashMap::new(),
            retired: HashMap::new(),
            retired_order: VecDeque::new(),
            ttl_ms: ttl_ms.max(1_000),
            max_pending: max_pending.max(1),
            max_history: max_history.max(1),
        }
    }

    #[cfg(test)]
    pub fn issue(
        &mut self,
        now_ms: u64,
        request_id: RequestId,
        sha256: Digest,
    ) -> Result<(), PendingError> {
        self.issue_with_context(now_ms, request_id, sha256, None)
    }

    pub fn issue_with_context(
        &mut self,
        now_ms: u64,
        request_id: RequestId,
        sha256: Digest,
        process: Option<ProcessContext>,
    ) -> Result<(), PendingError> {
        if !is_nonzero_request_id(&request_id) {
            return Err(PendingError::ZeroRequestId);
        }
        self.prune_expired(now_ms);
        if self.entries.contains_key(&request_id) || self.retired.contains_key(&request_id) {
            return Err(PendingError::DuplicateRequestId);
        }
        if self.entries.len() >= self.max_pending {
            return Err(PendingError::CapacityReached);
        }
        self.entries.insert(
            request_id,
            PendingEntry {
                sha256,
                created_ms: now_ms,
                expires_ms: now_ms.saturating_add(self.ttl_ms),
                state: EntryState::AwaitingVerdict,
                process,
            },
        );
        Ok(())
    }

    #[cfg(test)]
    pub fn consume_verdict(
        &mut self,
        now_ms: u64,
        request_id: RequestId,
        sha256: Digest,
        status: VerdictStatus,
    ) -> AckStatus {
        self.consume_verdict_typed(now_ms, request_id, sha256, status)
            .0
    }

    pub fn consume_verdict_typed(
        &mut self,
        now_ms: u64,
        request_id: RequestId,
        sha256: Digest,
        status: VerdictStatus,
    ) -> (AckStatus, Option<ProcessContext>) {
        let Some(entry) = self.entries.get(&request_id).cloned() else {
            let ack = if self.retired.contains_key(&request_id) {
                AckStatus::RejectedReplay
            } else {
                AckStatus::RejectedUnknownRequest
            };
            return (ack, None);
        };
        if entry.sha256 != sha256 {
            return (AckStatus::RejectedHashMismatch, None);
        }
        if now_ms < entry.created_ms || now_ms > entry.expires_ms {
            self.retire(request_id, now_ms);
            return (AckStatus::RejectedExpired, None);
        }
        if entry.state != EntryState::AwaitingVerdict {
            return (AckStatus::RejectedReplay, None);
        }
        if status == VerdictStatus::Unknown {
            if let Some(slot) = self.entries.get_mut(&request_id) {
                slot.state = EntryState::AwaitingDecision;
            }
        } else {
            self.retire(request_id, now_ms);
        }
        (AckStatus::AcceptedDryRun, entry.process)
    }

    #[cfg(test)]
    pub fn consume_decision(
        &mut self,
        now_ms: u64,
        request_id: RequestId,
        sha256: Digest,
    ) -> AckStatus {
        self.consume_decision_typed(now_ms, request_id, sha256).0
    }

    pub fn consume_decision_typed(
        &mut self,
        now_ms: u64,
        request_id: RequestId,
        sha256: Digest,
    ) -> (AckStatus, Option<ProcessContext>) {
        let Some(entry) = self.entries.get(&request_id).cloned() else {
            let ack = if self.retired.contains_key(&request_id) {
                AckStatus::RejectedReplay
            } else {
                AckStatus::RejectedUnknownRequest
            };
            return (ack, None);
        };
        if entry.sha256 != sha256 {
            return (AckStatus::RejectedHashMismatch, None);
        }
        if now_ms < entry.created_ms || now_ms > entry.expires_ms {
            self.retire(request_id, now_ms);
            return (AckStatus::RejectedExpired, None);
        }
        if entry.state != EntryState::AwaitingDecision {
            return (AckStatus::RejectedState, None);
        }
        self.retire(request_id, now_ms);
        (AckStatus::AcceptedDryRun, entry.process)
    }

    fn retire(&mut self, request_id: RequestId, now_ms: u64) {
        self.entries.remove(&request_id);
        if self.retired.insert(request_id, now_ms).is_none() {
            self.retired_order.push_back(request_id);
            while self.retired_order.len() > self.max_history {
                if let Some(old) = self.retired_order.pop_front() {
                    self.retired.remove(&old);
                }
            }
        }
    }

    fn prune_expired(&mut self, now_ms: u64) {
        let expired: Vec<RequestId> = self
            .entries
            .iter()
            .filter_map(|(rid, entry)| {
                (now_ms < entry.created_ms || now_ms > entry.expires_ms).then_some(*rid)
            })
            .collect();
        for rid in expired {
            self.retire(rid, now_ms);
        }
    }
}

pub fn generate_request_id() -> Result<RequestId> {
    let mut id = [0u8; 16];
    for _ in 0..4 {
        // SAFETY: `id` is a live writable 16-byte stack array and system RNG needs no handle.
        let status = unsafe { BCryptGenRandom(None, &mut id, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if !status.is_ok() {
            bail!("BCryptGenRandom failed: {:#x}", status.0);
        }
        if is_nonzero_request_id(&id) {
            return Ok(id);
        }
    }
    bail!("CSPRNG returned zero request id")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_verdict_and_single_use_decision_to_request_and_hash() -> Result<(), PendingError> {
        let mut table = PendingTable::new(10_000, 8, 16);
        let rid = [1u8; 16];
        let hash = [2u8; 32];
        let wrong_hash = [9u8; 32];

        table.issue(1_000, rid, hash)?;
        assert_eq!(
            table.consume_decision(1_100, rid, hash),
            AckStatus::RejectedState
        );
        assert_eq!(
            table.consume_verdict(1_100, rid, wrong_hash, VerdictStatus::Unknown),
            AckStatus::RejectedHashMismatch
        );
        assert_eq!(
            table.consume_verdict(1_100, rid, hash, VerdictStatus::Unknown),
            AckStatus::AcceptedDryRun
        );
        assert_eq!(
            table.consume_verdict(1_200, rid, hash, VerdictStatus::Clean),
            AckStatus::RejectedReplay
        );
        assert_eq!(
            table.consume_decision(1_200, rid, wrong_hash),
            AckStatus::RejectedHashMismatch
        );
        assert_eq!(
            table.consume_decision(1_200, rid, hash),
            AckStatus::AcceptedDryRun
        );
        assert_eq!(
            table.consume_decision(1_300, rid, hash),
            AckStatus::RejectedReplay
        );
        assert_eq!(
            table.issue(1_400, rid, hash),
            Err(PendingError::DuplicateRequestId)
        );
        Ok(())
    }

    #[test]
    fn rejects_expired_rollback_unknown_and_final_verdict_decision() -> Result<(), PendingError> {
        let mut table = PendingTable::new(5_000, 2, 4);
        let rid1 = [11u8; 16];
        let rid2 = [22u8; 16];
        let rid3 = [33u8; 16];
        let h = [5u8; 32];

        assert_eq!(
            table.consume_verdict(1_000, rid1, h, VerdictStatus::Clean),
            AckStatus::RejectedUnknownRequest
        );
        assert_eq!(
            table.issue(1_000, [0u8; 16], h),
            Err(PendingError::ZeroRequestId)
        );

        table.issue(10_000, rid1, h)?;
        assert_eq!(
            table.consume_verdict(9_999, rid1, h, VerdictStatus::Clean),
            AckStatus::RejectedExpired
        );

        table.issue(10_000, rid2, h)?;
        assert_eq!(
            table.consume_verdict(10_500, rid2, h, VerdictStatus::Clean),
            AckStatus::AcceptedDryRun
        );
        assert_eq!(
            table.consume_decision(10_600, rid2, h),
            AckStatus::RejectedReplay
        );

        table.issue(10_000, rid3, h)?;
        assert_eq!(
            table.consume_verdict(20_000, rid3, h, VerdictStatus::Unknown),
            AckStatus::RejectedExpired
        );
        Ok(())
    }

    #[test]
    fn csprng_produces_nonzero_request_id() -> Result<()> {
        let a = generate_request_id()?;
        let b = generate_request_id()?;
        assert!(is_nonzero_request_id(&a));
        assert!(is_nonzero_request_id(&b));
        assert_ne!(a, b);
        Ok(())
    }

    #[test]
    fn typed_context_and_replay_history_survive_verdict_and_decision() -> Result<(), PendingError> {
        let mut table = PendingTable::new(10_000, 8, 16);
        let ctx_mal = ProcessContext {
            pid: 4100,
            creation_time: 777,
            path: std::path::PathBuf::from(r"C:\Users\dev\Downloads\bad.exe"),
            trusted_dev_tool: false,
            has_external_tcp: true,
        };
        let ctx_dec = ProcessContext {
            pid: 4200,
            creation_time: 888,
            path: std::path::PathBuf::from(r"C:\Users\dev\Downloads\unk.exe"),
            trusted_dev_tool: false,
            has_external_tcp: false,
        };
        let rid_mal = [0x31u8; 16];
        let rid_dec = [0x32u8; 16];
        let h_mal = [0xaa; 32];
        let h_dec = [0xbb; 32];
        let h_wrong = [0xcc; 32];

        table.issue_with_context(1_000, rid_mal, h_mal, Some(ctx_mal.clone()))?;
        assert_eq!(
            table.consume_verdict_typed(1_100, rid_mal, h_wrong, VerdictStatus::Malicious),
            (AckStatus::RejectedHashMismatch, None)
        );
        assert_eq!(
            table.consume_verdict_typed(1_100, rid_mal, h_mal, VerdictStatus::Malicious),
            (AckStatus::AcceptedDryRun, Some(ctx_mal))
        );
        assert_eq!(
            table.consume_verdict_typed(1_200, rid_mal, h_mal, VerdictStatus::Malicious),
            (AckStatus::RejectedReplay, None)
        );

        table.issue_with_context(2_000, rid_dec, h_dec, Some(ctx_dec.clone()))?;
        assert_eq!(
            table.consume_decision_typed(2_100, rid_dec, h_dec),
            (AckStatus::RejectedState, None)
        );
        assert_eq!(
            table.consume_verdict_typed(2_100, rid_dec, h_dec, VerdictStatus::Unknown),
            (AckStatus::AcceptedDryRun, Some(ctx_dec.clone()))
        );
        assert_eq!(
            table.consume_decision_typed(2_200, rid_dec, h_dec),
            (AckStatus::AcceptedDryRun, Some(ctx_dec))
        );
        assert_eq!(
            table.consume_decision_typed(2_300, rid_dec, h_dec),
            (AckStatus::RejectedReplay, None)
        );
        assert_eq!(
            table.issue_with_context(2_400, rid_dec, h_dec, None),
            Err(PendingError::DuplicateRequestId)
        );
        Ok(())
    }
}
