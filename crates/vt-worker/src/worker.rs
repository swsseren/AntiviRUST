use std::{path::Path, time::Duration};

use anyhow::{Result, bail};
use shared::{Digest, Message, RequestId, VerdictStatus};

use crate::{
    dpapi::SecretBytes,
    store::{AllowScope, CachedVerdict, Store, UploadApproval},
    toast::{ConfirmUploadContext, ToastAction, ToastPresenter},
    vt::{self, HttpTransport, VtOutcome},
};

const PENDING_TTL_MS: i64 = 120_000;

pub trait KeyProvider {
    fn load_key(&self) -> Result<SecretBytes>;
}

#[cfg(test)]
pub struct LookupResult {
    pub verdict: Message,
    pub decision: Option<Message>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupEvaluation {
    pub verdict: Message,
    pub allow_scope: Option<AllowScope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmUploadOutcome {
    SkippedOfflineOrNoToast,
    DeclinedOrTimedOut,
    ApprovedDryRun,
}

pub struct WorkerEngine<'a, T: HttpTransport, P: ToastPresenter, K: KeyProvider> {
    pub store: &'a Store,
    pub transport: &'a T,
    pub toast: &'a P,
    pub keys: &'a K,
    pub online: bool,
    pub retry_once: bool,
    pub toast_enabled: bool,
    pub toast_timeout: Duration,
}

impl<T: HttpTransport, P: ToastPresenter, K: KeyProvider> WorkerEngine<'_, T, P, K> {
    #[cfg(test)]
    pub fn evaluate_lookup(
        &self,
        request_id: RequestId,
        sha256: Digest,
        now_ms: i64,
    ) -> Result<Message> {
        Ok(self
            .evaluate_lookup_scoped(request_id, sha256, now_ms)?
            .verdict)
    }

    pub fn evaluate_lookup_scoped(
        &self,
        request_id: RequestId,
        sha256: Digest,
        now_ms: i64,
    ) -> Result<LookupEvaluation> {
        self.store
            .register_pending(&request_id, &sha256, now_ms, PENDING_TTL_MS)?;

        let mut allow_scope = None;
        let status = match self.store.get_allowlist(&sha256)? {
            Some(AllowScope::TrustHash) => {
                allow_scope = Some(AllowScope::TrustHash);
                VerdictStatus::Allowlisted
            }
            Some(AllowScope::LanOnly) => {
                // Keep LanOnly distinct from TrustHash without changing the 52-byte v2 wire format:
                // return Unknown here and replay DecisionLanOnly without Toast or VT lookup.
                allow_scope = Some(AllowScope::LanOnly);
                VerdictStatus::Unknown
            }
            None => {
                if let Some(cached) = self.store.get_fresh_cache(&sha256, now_ms)? {
                    match cached.verdict {
                        CachedVerdict::Clean => VerdictStatus::Clean,
                        CachedVerdict::Malicious => VerdictStatus::Malicious,
                        CachedVerdict::Unknown => VerdictStatus::Unknown,
                    }
                } else if !self.online {
                    VerdictStatus::Unknown
                } else {
                    let key = self.keys.load_key()?;
                    let first = vt::lookup_file(
                        self.transport,
                        self.store,
                        &sha256,
                        self.online,
                        now_ms,
                        key.as_bytes(),
                    );
                    let final_res = match first {
                        Err(vt::VtError::Transport(_)) if self.retry_once => vt::retry_file(
                            self.transport,
                            self.store,
                            &sha256,
                            self.online,
                            now_ms,
                            key.as_bytes(),
                        ),
                        other => other,
                    };
                    match final_res {
                        Ok(VtOutcome::Clean { .. }) => VerdictStatus::Clean,
                        Ok(VtOutcome::Malicious { .. }) => VerdictStatus::Malicious,
                        Ok(VtOutcome::Unknown) | Ok(VtOutcome::OfflineDeferred) => {
                            VerdictStatus::Unknown
                        }
                        Ok(VtOutcome::RateLimited { .. }) => VerdictStatus::RateLimited,
                        Err(_) => VerdictStatus::Error,
                    }
                }
            }
        };

        Ok(LookupEvaluation {
            verdict: Message::Verdict {
                request_id,
                sha256,
                status,
            },
            allow_scope,
        })
    }

    pub fn consume_lan_only_replay(
        &self,
        request_id: RequestId,
        sha256: Digest,
        now_ms: i64,
    ) -> Result<Message> {
        let consumed = self.store.consume_pending(&request_id, &sha256, now_ms)?;
        if !consumed {
            bail!("pending request rejected during lan_only replay");
        }
        Ok(Message::DecisionLanOnly { request_id, sha256 })
    }

    pub fn prompt_decision(
        &self,
        request_id: RequestId,
        sha256: Digest,
        now_ms_fn: impl Fn() -> i64,
    ) -> Result<Option<Message>> {
        if !self.toast_enabled {
            return Ok(None);
        }
        match self
            .toast
            .present_unknown_hash(&request_id, &sha256, self.toast_timeout)?
        {
            Some(action) => {
                let decided_ms = now_ms_fn();
                let consumed = self
                    .store
                    .consume_pending(&request_id, &sha256, decided_ms)?;
                if !consumed {
                    bail!("pending request rejected during toast decision");
                }
                let msg = match action {
                    ToastAction::TrustHash => Message::DecisionTrustHash { request_id, sha256 },
                    ToastAction::LanOnly => Message::DecisionLanOnly { request_id, sha256 },
                    ToastAction::FreezeAndRequestUpload => {
                        // Never upload automatically; only forward intent to core-guard.
                        Message::DecisionRequestUpload { request_id, sha256 }
                    }
                };
                Ok(Some(msg))
            }
            None => Ok(None),
        }
    }

    /// Prompts the distinct-nonce second Toast confirmation only when both
    /// `--online` and `--toast` are enabled and fresh persisted freeze evidence
    /// matches the target identity. Validates the OS-resolved canonical full
    /// path (never IPC input), live process identity, disk SHA-256, and size
    /// both before and after the Toast wait before recording approval. The
    /// sanitized basename is used solely for Toast XML display. Never calls
    /// HTTP transport or spends quota.
    pub fn confirm_frozen_upload(
        &self,
        ctx: &ConfirmUploadContext,
        expected_path: &Path,
        now_ms_fn: impl Fn() -> i64,
    ) -> Result<ConfirmUploadOutcome> {
        self.confirm_frozen_upload_with_verifier(
            ctx,
            expected_path,
            &vt::OsFrozenImageVerifier,
            now_ms_fn,
        )
    }

    pub(crate) fn confirm_frozen_upload_with_verifier<V: vt::FrozenImageVerifier>(
        &self,
        ctx: &ConfirmUploadContext,
        expected_path: &Path,
        verifier: &V,
        now_ms_fn: impl Fn() -> i64,
    ) -> Result<ConfirmUploadOutcome> {
        if !self.online || !self.toast_enabled {
            return Ok(ConfirmUploadOutcome::SkippedOfflineOrNoToast);
        }
        if !shared::is_nonzero_request_id(&ctx.confirm_nonce) || ctx.confirm_nonce == ctx.request_id
        {
            bail!("confirmation nonce must be nonzero and distinct from request_id");
        }
        if ctx.file_size < 0 {
            bail!("negative file size rejected before confirmation toast");
        }
        let check_ms = now_ms_fn();
        let Some(ev) =
            self.store
                .get_fresh_freeze_evidence(&ctx.request_id, &ctx.sha256, check_ms)?
        else {
            bail!("missing or expired freeze evidence before confirmation toast");
        };
        if ev.pid != ctx.pid || ev.creation_time != ctx.creation_time {
            bail!("freeze evidence identity mismatch before confirmation toast");
        }
        let pre_verified = vt::verify_live_frozen_image(
            verifier,
            ctx.pid,
            ctx.creation_time,
            &ctx.sha256,
            Some(expected_path),
        )
        .map_err(|e| anyhow::anyhow!("pre-toast frozen target verification failed: {e}"))?;
        if pre_verified.file_size != ctx.file_size {
            bail!("frozen file size changed before confirmation toast");
        }
        let quota = self.store.inspect_quota(check_ms)?;
        let mut toast_ctx = ctx.clone();
        toast_ctx.file_name = pre_verified.file_name;
        toast_ctx.quota = Some(quota);
        if !self
            .toast
            .present_confirm_upload(&toast_ctx, self.toast_timeout)?
        {
            return Ok(ConfirmUploadOutcome::DeclinedOrTimedOut);
        }
        let approved_ms = now_ms_fn();
        let Some(ev_after) =
            self.store
                .get_fresh_freeze_evidence(&ctx.request_id, &ctx.sha256, approved_ms)?
        else {
            bail!("freeze evidence expired or clock rolled back during confirmation toast");
        };
        if ev_after.pid != ctx.pid || ev_after.creation_time != ctx.creation_time {
            bail!("freeze evidence identity changed during confirmation toast");
        }
        let verified = vt::verify_live_frozen_image(
            verifier,
            ctx.pid,
            ctx.creation_time,
            &ctx.sha256,
            Some(expected_path),
        )
        .map_err(|e| anyhow::anyhow!("post-toast frozen target revalidation failed: {e}"))?;
        if verified.file_size != ctx.file_size {
            bail!("frozen file size changed during confirmation toast");
        }
        self.store.record_upload_approval(UploadApproval {
            request_id: ctx.request_id,
            sha256: ctx.sha256,
            file_size: verified.file_size,
            pid: ctx.pid,
            creation_time: ctx.creation_time,
            confirm_nonce: ctx.confirm_nonce,
            approved_at_ms: approved_ms,
            expires_at_ms: approved_ms.saturating_add(PENDING_TTL_MS),
        })?;
        Ok(ConfirmUploadOutcome::ApprovedDryRun)
    }

    /// Commits a hash-only allowlist decision only after core-guard accepts it.
    pub fn commit_allowlist_decision(&self, decision: Message, now_ms: i64) -> Result<()> {
        match decision {
            Message::DecisionTrustHash { sha256, .. } => {
                self.store
                    .put_allowlist(&sha256, AllowScope::TrustHash, now_ms)
            }
            Message::DecisionLanOnly { sha256, .. } => {
                self.store
                    .put_allowlist(&sha256, AllowScope::LanOnly, now_ms)
            }
            _ => Ok(()),
        }
    }

    #[cfg(test)]
    pub fn handle_lookup(
        &self,
        request_id: RequestId,
        sha256: Digest,
        now_ms: i64,
    ) -> Result<LookupResult> {
        let verdict = self.evaluate_lookup(request_id, sha256, now_ms)?;
        let decision = match verdict {
            Message::Verdict {
                status: VerdictStatus::Unknown,
                ..
            } => self.prompt_decision(request_id, sha256, || now_ms)?,
            _ => None,
        };
        if let Some(msg) = decision {
            self.commit_allowlist_decision(msg, now_ms)?;
        }
        Ok(LookupResult { verdict, decision })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vt::{HttpResponse, VtError};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingTransport {
        calls: AtomicUsize,
        status: u16,
        body: Vec<u8>,
    }

    impl HttpTransport for CountingTransport {
        fn get_file_report(&self, _path: &str, _api_key: &[u8]) -> Result<HttpResponse, VtError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(HttpResponse {
                status: self.status,
                body: self.body.clone(),
                retry_after_secs: None,
            })
        }
    }

    struct FixedToast(Option<ToastAction>);

    impl ToastPresenter for FixedToast {
        fn present_unknown_hash(
            &self,
            _rid: &RequestId,
            _sha: &Digest,
            _timeout: Duration,
        ) -> Result<Option<ToastAction>> {
            Ok(self.0)
        }

        fn present_confirm_upload(
            &self,
            _ctx: &ConfirmUploadContext,
            _timeout: Duration,
        ) -> Result<bool> {
            Ok(false)
        }
    }

    struct DummyKeys;

    impl KeyProvider for DummyKeys {
        fn load_key(&self) -> Result<SecretBytes> {
            SecretBytes::new(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec())
        }
    }

    #[test]
    fn offline_unknown_triggers_toast_trust_and_subsequent_allowlist_hit() -> Result<()> {
        let store = Store::open_in_memory()?;
        let transport = CountingTransport {
            calls: AtomicUsize::new(0),
            status: 404,
            body: Vec::new(),
        };
        let toast = FixedToast(Some(ToastAction::TrustHash));
        let keys = DummyKeys;
        let engine = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &toast,
            keys: &keys,
            online: false,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        let sha = [0x44; 32];
        let rid1 = [1u8; 16];
        let rid2 = [2u8; 16];

        let first = engine.handle_lookup(rid1, sha, 10_000)?;
        assert_eq!(
            first.verdict,
            Message::Verdict {
                request_id: rid1,
                sha256: sha,
                status: VerdictStatus::Unknown,
            }
        );
        assert_eq!(
            first.decision,
            Some(Message::DecisionTrustHash {
                request_id: rid1,
                sha256: sha,
            })
        );
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);

        // Replay of the exact same request_id must fail closed.
        assert!(engine.handle_lookup(rid1, sha, 10_500).is_err());

        // New request for trusted hash hits allowlist directly with zero VT calls.
        let second = engine.handle_lookup(rid2, sha, 11_000)?;
        assert_eq!(
            second.verdict,
            Message::Verdict {
                request_id: rid2,
                sha256: sha,
                status: VerdictStatus::Allowlisted,
            }
        );
        assert!(second.decision.is_none());
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn online_cache_hit_avoids_duplicate_vt_lookup() -> Result<()> {
        let store = Store::open_in_memory()?;
        let transport = CountingTransport {
            calls: AtomicUsize::new(0),
            status: 200,
            body: br#"{"data":{"attributes":{"last_analysis_stats":{"malicious":2,"harmless":10,"undetected":40}}}}"#.to_vec(),
        };
        let toast = FixedToast(None);
        let keys = DummyKeys;
        let engine = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: false,
            toast_timeout: Duration::from_secs(1),
        };
        let sha = [0x77; 32];
        let r1 = engine.handle_lookup([5u8; 16], sha, 20_000)?;
        let r2 = engine.handle_lookup([6u8; 16], sha, 21_000)?;
        assert_eq!(
            r1.verdict,
            Message::Verdict {
                request_id: [5u8; 16],
                sha256: sha,
                status: VerdictStatus::Malicious,
            }
        );
        assert_eq!(
            r2.verdict,
            Message::Verdict {
                request_id: [6u8; 16],
                sha256: sha,
                status: VerdictStatus::Malicious,
            }
        );
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn lan_only_stays_distinct_from_trust_hash_and_skips_vt_and_toast() -> Result<()> {
        let store = Store::open_in_memory()?;
        let transport = CountingTransport {
            calls: AtomicUsize::new(0),
            status: 200,
            body: br#"{"data":{"attributes":{"last_analysis_stats":{"malicious":1}}}}"#.to_vec(),
        };
        let toast_calls = std::sync::atomic::AtomicUsize::new(0);
        struct CountingToast<'a>(&'a AtomicUsize, Option<ToastAction>);
        impl ToastPresenter for CountingToast<'_> {
            fn present_unknown_hash(
                &self,
                _rid: &RequestId,
                _sha: &Digest,
                _timeout: Duration,
            ) -> Result<Option<ToastAction>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(self.1)
            }

            fn present_confirm_upload(
                &self,
                _ctx: &ConfirmUploadContext,
                _timeout: Duration,
            ) -> Result<bool> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(false)
            }
        }
        let toast = CountingToast(&toast_calls, Some(ToastAction::LanOnly));
        let keys = DummyKeys;
        let engine = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        let sha = [0x88; 32];
        let rid1 = [11u8; 16];
        let rid2 = [12u8; 16];

        store.put_allowlist(&sha, AllowScope::LanOnly, 10_000)?;
        let eval = engine.evaluate_lookup_scoped(rid1, sha, 11_000)?;
        assert_eq!(eval.allow_scope, Some(AllowScope::LanOnly));
        assert_eq!(
            eval.verdict,
            Message::Verdict {
                request_id: rid1,
                sha256: sha,
                status: VerdictStatus::Unknown,
            }
        );
        let replayed = engine.consume_lan_only_replay(rid1, sha, 11_100)?;
        assert_eq!(
            replayed,
            Message::DecisionLanOnly {
                request_id: rid1,
                sha256: sha,
            }
        );
        assert_eq!(toast_calls.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);

        // TrustHash remains distinct and emits Allowlisted.
        let trusted_sha = [0x99; 32];
        store.put_allowlist(&trusted_sha, AllowScope::TrustHash, 10_000)?;
        let eval2 = engine.evaluate_lookup_scoped(rid2, trusted_sha, 12_000)?;
        assert_eq!(eval2.allow_scope, Some(AllowScope::TrustHash));
        assert_eq!(
            eval2.verdict,
            Message::Verdict {
                request_id: rid2,
                sha256: trusted_sha,
                status: VerdictStatus::Allowlisted,
            }
        );
        Ok(())
    }

    #[test]
    fn second_confirm_toast_requires_online_toast_fresh_freeze_and_distinct_nonce() -> Result<()> {
        use crate::store::{FreezeEvidenceRecord, UploadApprovalQuery};
        use sha2::{Digest as Sha2Digest, Sha256};
        use std::cell::{Cell, RefCell};
        use std::path::PathBuf;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        struct MockHandle {
            path: PathBuf,
            fail_confirm: bool,
        }
        impl vt::FrozenProcessHandle for MockHandle {
            fn image_path(&self) -> &Path {
                &self.path
            }
            fn confirm_unchanged(&self, _expected_creation_time: u64) -> Result<()> {
                anyhow::ensure!(!self.fail_confirm, "simulated mid-hash drift");
                Ok(())
            }
        }
        struct MockVerifier<'a> {
            path: &'a RefCell<PathBuf>,
            expected_pid: u32,
            expected_created: u64,
            fail_open: &'a Cell<bool>,
            fail_confirm: &'a Cell<bool>,
        }
        impl vt::FrozenImageVerifier for MockVerifier<'_> {
            type Handle = MockHandle;
            fn open(&self, pid: u32, expected_creation_time: u64) -> Result<Self::Handle> {
                anyhow::ensure!(
                    !self.fail_open.get()
                        && pid == self.expected_pid
                        && expected_creation_time == self.expected_created,
                    "simulated exited or reused pid"
                );
                Ok(MockHandle {
                    path: self.path.borrow().clone(),
                    fail_confirm: self.fail_confirm.get(),
                })
            }
        }

        struct ConfirmToast<'a> {
            calls: &'a AtomicUsize,
            approve: bool,
            last_ctx: &'a RefCell<Option<ConfirmUploadContext>>,
            on_present: Option<&'a dyn Fn()>,
        }
        impl ToastPresenter for ConfirmToast<'_> {
            fn present_unknown_hash(
                &self,
                _rid: &RequestId,
                _sha: &Digest,
                _timeout: Duration,
            ) -> Result<Option<ToastAction>> {
                Ok(None)
            }

            fn present_confirm_upload(
                &self,
                ctx: &ConfirmUploadContext,
                _timeout: Duration,
            ) -> Result<bool> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                *self.last_ctx.borrow_mut() = Some(ctx.clone());
                if let Some(cb) = self.on_present {
                    cb();
                }
                Ok(self.approve)
            }
        }

        let dir =
            std::env::temp_dir().join(format!("vt_worker_confirm_test_{}", std::process::id()));
        let dir_a = dir.join("dir_a");
        let dir_b = dir.join("dir_b");
        std::fs::create_dir_all(&dir_a)?;
        std::fs::create_dir_all(&dir_b)?;
        let _guard = TempDirGuard(dir);
        let sample = dir_a.join("sample.bin");
        let decoys = dir_b.join("sample.bin");
        let payload = b"frozen-confirm-payload";
        std::fs::write(&sample, payload)?;
        std::fs::write(&decoys, payload)?;
        let sha: Digest = Sha256::digest(payload).into();
        let file_size = i64::try_from(payload.len())?;

        let store = Store::open_in_memory()?;
        let transport = CountingTransport {
            calls: AtomicUsize::new(0),
            status: 200,
            body: Vec::new(),
        };
        let keys = DummyKeys;
        let toast_calls = AtomicUsize::new(0);
        let last_ctx = RefCell::new(None);
        let os_path = RefCell::new(sample.clone());
        let fail_open = Cell::new(false);
        let fail_confirm = Cell::new(false);
        let verifier = MockVerifier {
            path: &os_path,
            expected_pid: 7070,
            expected_created: 55_000,
            fail_open: &fail_open,
            fail_confirm: &fail_confirm,
        };
        let confirm_yes = ConfirmToast {
            calls: &toast_calls,
            approve: true,
            last_ctx: &last_ctx,
            on_present: None,
        };
        let confirm_no = ConfirmToast {
            calls: &toast_calls,
            approve: false,
            last_ctx: &last_ctx,
            on_present: None,
        };
        let rid = [0xa1u8; 16];
        let nonce = [0xb2u8; 16];
        let ctx = ConfirmUploadContext {
            request_id: rid,
            sha256: sha,
            confirm_nonce: nonce,
            pid: 7070,
            creation_time: 55_000,
            file_size,
            file_name: "sample.bin".to_string(),
            quota: None,
        };

        // Offline or disabled toast skips second prompt without recording approval.
        for (online, toast_enabled) in [(false, true), (true, false)] {
            let eng = WorkerEngine {
                store: &store,
                transport: &transport,
                toast: &confirm_yes,
                keys: &keys,
                online,
                retry_once: false,
                toast_enabled,
                toast_timeout: Duration::from_secs(1),
            };
            assert_eq!(
                eng.confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_000)?,
                ConfirmUploadOutcome::SkippedOfflineOrNoToast
            );
        }
        assert_eq!(toast_calls.load(Ordering::SeqCst), 0);

        let online_yes = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &confirm_yes,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        // Missing freeze evidence or reused nonce fails closed before Toast is shown.
        assert!(
            online_yes
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_000)
                .is_err()
        );
        assert!(
            online_yes
                .confirm_frozen_upload_with_verifier(
                    &ConfirmUploadContext {
                        confirm_nonce: rid,
                        ..ctx.clone()
                    },
                    &sample,
                    &verifier,
                    || 10_000
                )
                .is_err()
        );
        assert_eq!(toast_calls.load(Ordering::SeqCst), 0);

        store.record_freeze_evidence(FreezeEvidenceRecord {
            request_id: rid,
            sha256: sha,
            pid: 7070,
            creation_time: 55_000,
            verified_at_ms: 9_000,
            expires_at_ms: 30_000,
        })?;
        // Expired freeze, wrong PID, pre-toast path swap (same basename & hash), or wrong size fail closed before Toast.
        assert!(
            online_yes
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 30_001)
                .is_err()
        );
        assert!(
            online_yes
                .confirm_frozen_upload_with_verifier(
                    &ConfirmUploadContext {
                        pid: 7071,
                        ..ctx.clone()
                    },
                    &sample,
                    &verifier,
                    || 10_000
                )
                .is_err()
        );
        assert!(
            online_yes
                .confirm_frozen_upload_with_verifier(&ctx, &decoys, &verifier, || 10_000)
                .is_err()
        );
        assert!(
            online_yes
                .confirm_frozen_upload_with_verifier(
                    &ConfirmUploadContext {
                        file_size: file_size + 1,
                        ..ctx.clone()
                    },
                    &sample,
                    &verifier,
                    || 10_000
                )
                .is_err()
        );
        assert_eq!(toast_calls.load(Ordering::SeqCst), 0);

        // Declined second Toast stores no approval and receives OS-verified sanitized basename + quota info.
        let online_no = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &confirm_no,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        assert_eq!(
            online_no.confirm_frozen_upload_with_verifier(
                &ConfirmUploadContext {
                    file_name: "spoofed.exe".to_string(),
                    ..ctx.clone()
                },
                &sample,
                &verifier,
                || 10_000
            )?,
            ConfirmUploadOutcome::DeclinedOrTimedOut
        );
        let seen_ctx = last_ctx.borrow().clone();
        assert!(seen_ctx.as_ref().is_some_and(|c| {
            c.file_name == "sample.bin"
                && c.quota
                    .is_some_and(|q| q.minute_used == 0 && q.day_used == 0)
        }));
        let query = UploadApprovalQuery {
            request_id: rid,
            sha256: sha,
            file_size,
            pid: 7070,
            creation_time: 55_000,
        };
        assert!(!store.peek_upload_approval(&query, 10_000)?);

        // Process exit during Toast wait rejects approval write (TOCTOU).
        let exit_during_toast = || fail_open.set(true);
        let exit_toast = ConfirmToast {
            calls: &toast_calls,
            approve: true,
            last_ctx: &last_ctx,
            on_present: Some(&exit_during_toast),
        };
        let exit_eng = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &exit_toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        assert!(
            exit_eng
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_100)
                .is_err()
        );
        assert!(!store.peek_upload_approval(&query, 10_100)?);
        fail_open.set(false);

        // Mid-rehash identity drift after Toast rejects approval write.
        let drift_during_toast = || fail_confirm.set(true);
        let drift_toast = ConfirmToast {
            calls: &toast_calls,
            approve: true,
            last_ctx: &last_ctx,
            on_present: Some(&drift_during_toast),
        };
        let drift_eng = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &drift_toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        assert!(
            drift_eng
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_200)
                .is_err()
        );
        assert!(!store.peek_upload_approval(&query, 10_200)?);
        fail_confirm.set(false);

        // Swapping OS image path to another directory with identical basename, size, and SHA-256 during Toast fails closed.
        let swap_path_during_toast = || {
            *os_path.borrow_mut() = decoys.clone();
        };
        let swap_path_toast = ConfirmToast {
            calls: &toast_calls,
            approve: true,
            last_ctx: &last_ctx,
            on_present: Some(&swap_path_during_toast),
        };
        let swap_path_eng = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &swap_path_toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        assert!(
            swap_path_eng
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_250)
                .is_err()
        );
        assert!(!store.peek_upload_approval(&query, 10_250)?);
        *os_path.borrow_mut() = sample.clone();

        // Disk tamper during Toast wait rejects approval write.
        let tamper_during_toast = || {
            let _ = std::fs::write(&sample, b"tampered-during-toast!");
        };
        let tamper_toast = ConfirmToast {
            calls: &toast_calls,
            approve: true,
            last_ctx: &last_ctx,
            on_present: Some(&tamper_during_toast),
        };
        let tamper_eng = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &tamper_toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        assert!(
            tamper_eng
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_300)
                .is_err()
        );
        assert!(!store.peek_upload_approval(&query, 10_300)?);
        std::fs::write(&sample, payload)?;

        // File size change during Toast wait (same basename) rejects approval write.
        let resize_during_toast = || {
            let _ = std::fs::write(&sample, b"longer-tampered-payload-bytes");
        };
        let resize_toast = ConfirmToast {
            calls: &toast_calls,
            approve: true,
            last_ctx: &last_ctx,
            on_present: Some(&resize_during_toast),
        };
        let resize_eng = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &resize_toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        assert!(
            resize_eng
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_350)
                .is_err()
        );
        assert!(!store.peek_upload_approval(&query, 10_350)?);
        std::fs::write(&sample, payload)?;

        // Freeze expiry during Toast wait rejects approval write.
        let tick = Cell::new(0u8);
        assert!(
            online_yes
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || {
                    let t = tick.get();
                    tick.set(t.saturating_add(1));
                    if t == 0 { 10_400 } else { 30_001 }
                })
                .is_err()
        );
        assert!(!store.peek_upload_approval(&query, 10_400)?);

        // Approved second Toast with intact canonical path, live identity, and file stores approval
        // while keeping HTTP transport and quota untouched.
        assert_eq!(
            online_yes.confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 10_500)?,
            ConfirmUploadOutcome::ApprovedDryRun
        );
        assert!(store.peek_upload_approval(&query, 10_500)?);
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.inspect_quota(10_500)?.day_used, 0);
        Ok(())
    }

    #[test]
    fn confirm_upload_rejects_bad_paths_sha_mismatch_and_nonce_collision() -> Result<()> {
        use crate::store::FreezeEvidenceRecord;
        use sha2::{Digest as Sha2Digest, Sha256};
        use std::cell::Cell;
        use std::path::PathBuf;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        struct MockHandle(PathBuf);
        impl vt::FrozenProcessHandle for MockHandle {
            fn image_path(&self) -> &Path {
                &self.0
            }
            fn confirm_unchanged(&self, _expected_creation_time: u64) -> Result<()> {
                Ok(())
            }
        }
        struct MockVerifier<'a> {
            path: PathBuf,
            current_created: &'a Cell<u64>,
        }
        impl vt::FrozenImageVerifier for MockVerifier<'_> {
            type Handle = MockHandle;
            fn open(&self, pid: u32, expected_creation_time: u64) -> Result<Self::Handle> {
                anyhow::ensure!(
                    pid == 9090 && expected_creation_time == self.current_created.get(),
                    "reused process creation time"
                );
                Ok(MockHandle(self.path.clone()))
            }
        }
        struct ReusingToast<'a> {
            calls: &'a AtomicUsize,
            current_created: &'a Cell<u64>,
        }
        impl ToastPresenter for ReusingToast<'_> {
            fn present_unknown_hash(
                &self,
                _rid: &RequestId,
                _sha: &Digest,
                _timeout: Duration,
            ) -> Result<Option<ToastAction>> {
                Ok(None)
            }
            fn present_confirm_upload(
                &self,
                _ctx: &ConfirmUploadContext,
                _timeout: Duration,
            ) -> Result<bool> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.current_created.set(77_001);
                Ok(true)
            }
        }

        let dir = std::env::temp_dir().join(format!("vt_worker_phase4_reg_{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let _guard = TempDirGuard(dir.clone());
        let sample = dir.join("target.exe");
        let bytes = b"phase4-mock-binary";
        std::fs::write(&sample, bytes)?;
        let sha: Digest = Sha256::digest(bytes).into();
        let other_sha = [0xeeu8; 32];
        let file_size = i64::try_from(bytes.len())?;

        let store = Store::open_in_memory()?;
        let transport = CountingTransport {
            calls: AtomicUsize::new(0),
            status: 200,
            body: Vec::new(),
        };
        let keys = DummyKeys;
        let rid = [0xc1u8; 16];
        let nonce = [0xd2u8; 16];
        let created = Cell::new(77_000u64);
        let calls = AtomicUsize::new(0);
        let toast = ReusingToast {
            calls: &calls,
            current_created: &created,
        };
        let verifier = MockVerifier {
            path: sample.clone(),
            current_created: &created,
        };
        let eng = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &toast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        store.record_freeze_evidence(FreezeEvidenceRecord {
            request_id: rid,
            sha256: sha,
            pid: 9090,
            creation_time: 77_000,
            verified_at_ms: 1_000,
            expires_at_ms: 50_000,
        })?;
        // Register nonce as an existing pending request id to verify collision rejection.
        store.register_pending(&nonce, &sha, 1_000, 50_000)?;

        let ctx = ConfirmUploadContext {
            request_id: rid,
            sha256: sha,
            confirm_nonce: nonce,
            pid: 9090,
            creation_time: 77_000,
            file_size,
            file_name: "target.exe".to_string(),
            quota: None,
        };

        // Invalid expected paths and mismatched SHA-256 fail closed before Toast is shown.
        for bad in [
            r"target.exe",
            r"\\server\share\target.exe",
            r"C:\tmp\..\target.exe",
            r"C:\tmp\target.exe:ads",
        ] {
            assert!(
                eng.confirm_frozen_upload_with_verifier(&ctx, Path::new(bad), &verifier, || 2_000)
                    .is_err()
            );
        }
        assert!(
            eng.confirm_frozen_upload_with_verifier(
                &ConfirmUploadContext {
                    sha256: other_sha,
                    ..ctx.clone()
                },
                &sample,
                &verifier,
                || 2_000
            )
            .is_err()
        );
        assert!(
            eng.confirm_frozen_upload_with_verifier(
                &ConfirmUploadContext {
                    file_size: -1,
                    ..ctx.clone()
                },
                &sample,
                &verifier,
                || 2_000
            )
            .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // PID creation_time change during Toast wait rejects approval write.
        assert!(
            eng.confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 2_000)
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Distinct fresh nonce that collides with pending_approvals fails closed at commit.
        created.set(77_000);
        struct AlwaysApproveToast;
        impl ToastPresenter for AlwaysApproveToast {
            fn present_unknown_hash(
                &self,
                _rid: &RequestId,
                _sha: &Digest,
                _timeout: Duration,
            ) -> Result<Option<ToastAction>> {
                Ok(None)
            }
            fn present_confirm_upload(
                &self,
                _ctx: &ConfirmUploadContext,
                _timeout: Duration,
            ) -> Result<bool> {
                Ok(true)
            }
        }
        let approve_eng = WorkerEngine {
            store: &store,
            transport: &transport,
            toast: &AlwaysApproveToast,
            keys: &keys,
            online: true,
            retry_once: false,
            toast_enabled: true,
            toast_timeout: Duration::from_secs(1),
        };
        assert!(
            approve_eng
                .confirm_frozen_upload_with_verifier(&ctx, &sample, &verifier, || 2_100)
                .is_err()
        );
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.inspect_quota(2_100)?.day_used, 0);
        Ok(())
    }
}
