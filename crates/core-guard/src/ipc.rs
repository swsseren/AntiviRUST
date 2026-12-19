use std::collections::HashSet;

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use shared::{
    AckStatus, Digest, FRAME_SIZE, MAX_FRAME_SIZE, Message, PIPE_NAME, RequestId, Sender,
    VerdictStatus, build_pipe_sddl,
};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, LocalFree,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers,
            PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_MESSAGE,
                PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_WAIT,
            },
            Threading::{CreateEventW, WaitForSingleObject},
        },
    },
    core::HSTRING,
};

use crate::{
    containment::FreezeProof,
    peer_auth,
    pending::{self, PendingTable},
    processes::{ProcessContext, ReviewCandidate},
};

const PIPE_BUFFER_BYTES: u32 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserDecisionKind {
    TrustHash,
    LanOnly,
    RequestUpload,
    Deferred,
}

impl UserDecisionKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::TrustHash => "trust_hash",
            Self::LanOnly => "lan_only",
            Self::RequestUpload => "request_upload",
            Self::Deferred => "deferred",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ReceivedEvent {
    MaliciousVerdict {
        request_id: RequestId,
        sha256: Digest,
        process: Option<ProcessContext>,
    },
    UserDecision {
        request_id: RequestId,
        sha256: Digest,
        decision: UserDecisionKind,
        process: Option<ProcessContext>,
    },
}

struct OwnedSd(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSd {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: OwnedSd holds a security descriptor returned by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

struct OwnedEvent(HANDLE);

impl Drop for OwnedEvent {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedEvent exclusively owns a kernel event handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

pub struct PipeServer {
    handle: HANDLE,
    connected: bool,
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            if self.connected {
                // SAFETY: `self.handle` is a valid connected named pipe handle.
                let _ = unsafe { FlushFileBuffers(self.handle) };
                // SAFETY: `self.handle` is a valid connected named pipe handle.
                let _ = unsafe { DisconnectNamedPipe(self.handle) };
            }
            // SAFETY: PipeServer exclusively owns `self.handle`.
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }
}

impl PipeServer {
    pub fn create_restricted(allowed_peer_sid: &str, timeout_ms: u32) -> Result<Self> {
        let sddl = build_pipe_sddl(allowed_peer_sid)
            .context("refusing permissive or invalid pipe SDDL SID")?;
        let sddl_w = HSTRING::from(sddl.as_str());
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl_w` is NUL-terminated and `sd` receives a LocalAlloc'd security descriptor.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl_w,
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .context("ConvertStringSecurityDescriptorToSecurityDescriptorW")?;
        let owned_sd = OwnedSd(sd);

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: owned_sd.0.0,
            bInheritHandle: false.into(),
        };
        let name_w = HSTRING::from(PIPE_NAME);
        let open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
        let pipe_mode =
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        // SAFETY: `name_w` is NUL-terminated and `sa`/`owned_sd` remain live through CreateNamedPipeW.
        let handle = unsafe {
            CreateNamedPipeW(
                &name_w,
                open_mode,
                pipe_mode,
                1,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                timeout_ms,
                Some(&sa),
            )
        };
        if handle.is_invalid() {
            return Err(std::io::Error::last_os_error()).context("CreateNamedPipeW");
        }
        Ok(Self {
            handle,
            connected: false,
        })
    }

    pub fn try_accept_and_authenticate(
        &mut self,
        allowed_peer_sid: &str,
        pinned_worker_signers: &HashSet<Digest>,
        wait_slice_ms: u32,
    ) -> Result<Option<peer_auth::AuthenticatedPeer>> {
        let evt = create_manual_event()?;
        let mut ov = OVERLAPPED {
            hEvent: evt.0,
            ..Default::default()
        };
        // SAFETY: `self.handle` is a valid overlapped pipe handle and `ov` stays live until completion or cancellation.
        let connect_res = unsafe { ConnectNamedPipe(self.handle, Some(&mut ov)) };
        match connect_res {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_PIPE_CONNECTED.to_hresult() => {}
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                let Some(_) = wait_overlapped_or_timeout(
                    self.handle,
                    evt.0,
                    &ov,
                    wait_slice_ms,
                    "ConnectNamedPipe",
                )?
                else {
                    return Ok(None);
                };
            }
            Err(err) => return Err(err).context("ConnectNamedPipe"),
        }
        self.connected = true;
        // Fail closed before any protocol bytes are sent or received; keep sole pipe instance.
        match peer_auth::authenticate_worker_pipe(
            self.handle,
            allowed_peer_sid,
            pinned_worker_signers,
        ) {
            Ok(peer) => Ok(Some(peer)),
            Err(err) => {
                self.disconnect();
                Err(err)
            }
        }
    }

    pub fn disconnect(&mut self) {
        if !self.handle.is_invalid() && self.connected {
            // SAFETY: `self.handle` is a valid connected named pipe handle owned by PipeServer.
            let _ = unsafe { FlushFileBuffers(self.handle) };
            // SAFETY: Retains FILE_FLAG_FIRST_PIPE_INSTANCE ownership while resetting for reconnect.
            let _ = unsafe { DisconnectNamedPipe(self.handle) };
            self.connected = false;
        }
    }

    fn write_frame(&self, msg: Message, timeout_ms: u32) -> Result<()> {
        let wire = msg.encode_wire().context("encode outgoing frame")?;
        let evt = create_manual_event()?;
        let mut ov = OVERLAPPED {
            hEvent: evt.0,
            ..Default::default()
        };
        // SAFETY: `wire` and `ov` remain live until synchronous completion or cancel+wait.
        let res = unsafe { WriteFile(self.handle, Some(wire.as_slice()), None, Some(&mut ov)) };
        let written = match res {
            Ok(()) => complete_overlapped(self.handle, &ov, true, "WriteFile")?,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                wait_overlapped(self.handle, evt.0, &ov, timeout_ms, "WriteFile")?
            }
            Err(err) => return Err(err).context("WriteFile"),
        };
        ensure!(written as usize == wire.len(), "short pipe frame write");
        Ok(())
    }

    fn read_frame(&self, timeout_ms: u32) -> Result<Message> {
        let mut buf = [0u8; MAX_FRAME_SIZE + 1];
        let evt = create_manual_event()?;
        let mut ov = OVERLAPPED {
            hEvent: evt.0,
            ..Default::default()
        };
        // SAFETY: `buf` and `ov` remain live until synchronous completion or cancel+wait.
        let res = unsafe { ReadFile(self.handle, Some(&mut buf), None, Some(&mut ov)) };
        let read = match res {
            Ok(()) => complete_overlapped(self.handle, &ov, true, "ReadFile")?,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                wait_overlapped(self.handle, evt.0, &ov, timeout_ms, "ReadFile")?
            }
            Err(err) => return Err(err).context("ReadFile"),
        };
        let len = read as usize;
        ensure!(len == FRAME_SIZE, "unexpected pipe frame length {len}");
        Message::decode(Sender::Worker, &buf[..len]).context("decode worker frame")
    }

    pub fn exchange_reviews(
        &self,
        peer: &peer_auth::AuthenticatedPeer,
        pending: &mut PendingTable,
        reviews: &[ReviewCandidate],
        timeout_ms: u32,
        now_ms: impl Fn() -> u64,
        mut on_upload_request: impl FnMut(
            RequestId,
            Digest,
            Option<ProcessContext>,
        ) -> Option<FreezeProof>,
    ) -> Result<Vec<ReceivedEvent>> {
        let mut events = Vec::new();
        for candidate in reviews {
            peer_auth::verify_peer_unchanged(self.handle, peer)?;
            let rid = pending::generate_request_id()?;
            let issued_ms = now_ms();
            pending
                .issue_with_context(issued_ms, rid, candidate.sha256, candidate.process.clone())
                .map_err(|e| anyhow::anyhow!("pending request rejected: {e:?}"))?;

            self.write_frame(
                Message::Lookup {
                    request_id: rid,
                    sha256: candidate.sha256,
                },
                timeout_ms,
            )?;

            peer_auth::verify_peer_unchanged(self.handle, peer)?;
            let reply = self.read_frame(timeout_ms)?;
            let handled_ms = now_ms();
            match reply {
                Message::Verdict {
                    request_id,
                    sha256,
                    status,
                } => {
                    let (ack, proc_ctx) =
                        pending.consume_verdict_typed(handled_ms, request_id, sha256, status);
                    crate::log(
                        "ipc_verdict_received",
                        json!({
                            "source": candidate.source,
                            "request_id": shared::format_hex_lower(&request_id),
                            "sha256": shared::format_hex_lower(&sha256),
                            "verdict": status.label(),
                            "ack": ack.label(),
                        }),
                    );
                    self.write_frame(
                        Message::ActionAck {
                            request_id,
                            sha256,
                            status: ack,
                        },
                        timeout_ms,
                    )?;
                    if ack == AckStatus::AcceptedDryRun {
                        if status == VerdictStatus::Malicious {
                            events.push(ReceivedEvent::MaliciousVerdict {
                                request_id,
                                sha256,
                                process: proc_ctx,
                            });
                        } else if status == VerdictStatus::Unknown
                            && let Some(dec_ev) = self.await_optional_decision(
                                peer,
                                pending,
                                timeout_ms,
                                &now_ms,
                                &mut on_upload_request,
                            )?
                        {
                            events.push(dec_ev);
                        }
                    }
                }
                other => {
                    let ack = AckStatus::RejectedState;
                    crate::log(
                        "ipc_unexpected_message",
                        json!({
                            "request_id": shared::format_hex_lower(&other.request_id()),
                            "ack": ack.label(),
                        }),
                    );
                    self.write_frame(
                        Message::ActionAck {
                            request_id: other.request_id(),
                            sha256: other.sha256(),
                            status: ack,
                        },
                        timeout_ms,
                    )?;
                    bail!("unexpected non-verdict frame from worker");
                }
            }
        }
        Ok(events)
    }

    fn await_optional_decision(
        &self,
        peer: &peer_auth::AuthenticatedPeer,
        pending: &mut PendingTable,
        timeout_ms: u32,
        now_ms: &impl Fn() -> u64,
        on_upload_request: &mut impl FnMut(
            RequestId,
            Digest,
            Option<ProcessContext>,
        ) -> Option<FreezeProof>,
    ) -> Result<Option<ReceivedEvent>> {
        // Worker always sends an explicit Decision* or DecisionDeferred frame so the
        // pipe stays strictly synchronized; propagate read/timeout errors to fail closed.
        let msg = self.read_frame(timeout_ms)?;
        peer_auth::verify_peer_unchanged(self.handle, peer)?;
        let Some((decision, request_id, sha256)) = classify_decision_frame(msg) else {
            let ack = AckStatus::RejectedState;
            self.write_frame(
                Message::ActionAck {
                    request_id: msg.request_id(),
                    sha256: msg.sha256(),
                    status: ack,
                },
                timeout_ms,
            )?;
            bail!("unexpected non-decision frame from worker");
        };
        let (ack, proc_ctx) = pending.consume_decision_typed(now_ms(), request_id, sha256);
        crate::log(
            "ipc_decision_received",
            json!({
                "request_id": shared::format_hex_lower(&request_id),
                "sha256": shared::format_hex_lower(&sha256),
                "decision": decision.label(),
                "ack": ack.label(),
                "firewall_prefix": shared::FIREWALL_PREFIX,
            }),
        );
        self.write_frame(
            Message::ActionAck {
                request_id,
                sha256,
                status: ack,
            },
            timeout_ms,
        )?;
        if ack != AckStatus::AcceptedDryRun {
            return Ok(None);
        }
        if decision == UserDecisionKind::RequestUpload {
            // Handle upload freeze inline before moving to the next queued candidate so the
            // single follow-up frame stays strictly paired with this DecisionRequestUpload.
            let proof = on_upload_request(request_id, sha256, proc_ctx);
            let reply = build_upload_freeze_reply(request_id, sha256, proof.as_ref());
            peer_auth::verify_peer_unchanged(self.handle, peer)?;
            crate::log(
                "ipc_freeze_reply_sent",
                json!({
                    "request_id": shared::format_hex_lower(&request_id),
                    "sha256": shared::format_hex_lower(&sha256),
                    "confirmed": matches!(reply, Message::FreezeConfirmed { .. }),
                    "pid": match reply {
                        Message::FreezeConfirmed { pid, .. } => Some(pid),
                        _ => None,
                    },
                    "creation_time": match reply {
                        Message::FreezeConfirmed { creation_time, .. } => Some(creation_time),
                        _ => None,
                    },
                    "ack": match reply {
                        Message::ActionAck { status, .. } => Some(status.label()),
                        _ => None,
                    },
                }),
            );
            self.write_frame(reply, timeout_ms)?;
            return Ok(None);
        }
        Ok(Some(ReceivedEvent::UserDecision {
            request_id,
            sha256,
            decision,
            process: proc_ctx,
        }))
    }
}

pub fn build_upload_freeze_reply(
    request_id: RequestId,
    sha256: Digest,
    proof: Option<&FreezeProof>,
) -> Message {
    if let Some(p) = proof
        && p.suspended_verified
        && shared::is_nonzero_request_id(&request_id)
        && p.request_id == request_id
        && p.sha256 == sha256
        && p.pid != 0
        && p.pid != 4
        && p.creation_time > 0
    {
        let msg = Message::FreezeConfirmed {
            request_id,
            sha256,
            pid: p.pid,
            creation_time: p.creation_time,
        };
        if msg.encode_wire().is_ok() {
            return msg;
        }
    }
    Message::ActionAck {
        request_id,
        sha256,
        status: AckStatus::RejectedState,
    }
}

fn classify_decision_frame(msg: Message) -> Option<(UserDecisionKind, RequestId, Digest)> {
    match msg {
        Message::DecisionTrustHash { request_id, sha256 } => {
            Some((UserDecisionKind::TrustHash, request_id, sha256))
        }
        Message::DecisionLanOnly { request_id, sha256 } => {
            Some((UserDecisionKind::LanOnly, request_id, sha256))
        }
        Message::DecisionRequestUpload { request_id, sha256 } => {
            Some((UserDecisionKind::RequestUpload, request_id, sha256))
        }
        Message::DecisionDeferred { request_id, sha256 } => {
            Some((UserDecisionKind::Deferred, request_id, sha256))
        }
        _ => None,
    }
}

fn create_manual_event() -> Result<OwnedEvent> {
    // SAFETY: Creates an unnamed manual-reset kernel event with default security.
    let evt = unsafe { CreateEventW(None, true, false, None) }.context("CreateEventW(ipc)")?;
    Ok(OwnedEvent(evt))
}

fn complete_overlapped(pipe: HANDLE, ov: &OVERLAPPED, wait: bool, op: &str) -> Result<u32> {
    let mut transferred = 0u32;
    // SAFETY: `pipe` and `ov` are live for this call and `transferred` is writable.
    unsafe { GetOverlappedResult(pipe, ov, &mut transferred, wait) }
        .with_context(|| format!("GetOverlappedResult({op})"))?;
    Ok(transferred)
}

fn wait_overlapped_or_timeout(
    pipe: HANDLE,
    event: HANDLE,
    ov: &OVERLAPPED,
    timeout_ms: u32,
    op: &str,
) -> Result<Option<u32>> {
    // SAFETY: `event` is a live kernel event handle associated with `ov`.
    let wait = unsafe { WaitForSingleObject(event, timeout_ms) };
    if wait == WAIT_OBJECT_0 {
        return complete_overlapped(pipe, ov, false, op).map(Some);
    }
    // Always cancel and wait before returning so the kernel cannot touch dropped stack memory.
    // SAFETY: `pipe` and `ov` remain live until GetOverlappedResult completes.
    let _ = unsafe { CancelIoEx(pipe, Some(ov)) };
    let mut ignored = 0u32;
    // SAFETY: Synchronously waits for the cancelled I/O to release `ov` and its buffer.
    let _ = unsafe { GetOverlappedResult(pipe, ov, &mut ignored, true) };
    if wait == WAIT_TIMEOUT {
        return Ok(None);
    }
    bail!("{op} failed ({wait:?})")
}

fn wait_overlapped(
    pipe: HANDLE,
    event: HANDLE,
    ov: &OVERLAPPED,
    timeout_ms: u32,
    op: &str,
) -> Result<u32> {
    wait_overlapped_or_timeout(pipe, event, ov, timeout_ms, op)?
        .with_context(|| format!("{op} timed out"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_two_peer_deferred_and_lan_only_roundtrip_and_replay_rejection() -> Result<()> {
        let mut table = PendingTable::default();
        let ctx = ProcessContext {
            pid: 5150,
            creation_time: 12_345,
            path: std::path::PathBuf::from(r"C:\Users\dev\Downloads\peer.exe"),
            trusted_dev_tool: false,
            has_external_tcp: true,
        };
        for (idx, worker_decision, expected_kind) in [
            (
                1u8,
                Message::DecisionDeferred {
                    request_id: [0x11; 16],
                    sha256: [0xaa; 32],
                },
                UserDecisionKind::Deferred,
            ),
            (
                2u8,
                Message::DecisionLanOnly {
                    request_id: [0x22; 16],
                    sha256: [0xbb; 32],
                },
                UserDecisionKind::LanOnly,
            ),
        ] {
            let rid = worker_decision.request_id();
            let sha = worker_decision.sha256();
            let t0 = u64::from(idx) * 10_000;
            table
                .issue_with_context(t0, rid, sha, Some(ctx.clone()))
                .map_err(|e| anyhow::anyhow!("issue failed: {e:?}"))?;

            // Core -> Worker Lookup (exact 52-byte v2 frame).
            let lookup_wire = (Message::Lookup {
                request_id: rid,
                sha256: sha,
            })
            .encode()?;
            assert_eq!(lookup_wire.len(), FRAME_SIZE);
            assert!(matches!(
                Message::decode(Sender::Core, &lookup_wire)?,
                Message::Lookup { request_id, sha256 } if request_id == rid && sha256 == sha
            ));

            // Worker -> Core Verdict(Unknown) -> Core ACK.
            let verdict_wire = (Message::Verdict {
                request_id: rid,
                sha256: sha,
                status: VerdictStatus::Unknown,
            })
            .encode()?;
            assert_eq!(verdict_wire.len(), FRAME_SIZE);
            let decoded_verdict = Message::decode(Sender::Worker, &verdict_wire)?;
            assert!(classify_decision_frame(decoded_verdict).is_none());
            let (v_ack, v_ctx) =
                table.consume_verdict_typed(t0 + 50, rid, sha, VerdictStatus::Unknown);
            assert_eq!(v_ack, AckStatus::AcceptedDryRun);
            assert_eq!(v_ctx, Some(ctx.clone()));

            // Worker -> Core DecisionDeferred / DecisionLanOnly -> Core ACK.
            let dec_wire = worker_decision.encode()?;
            assert_eq!(dec_wire.len(), FRAME_SIZE);
            assert!(Message::decode(Sender::Core, &dec_wire).is_err());
            let decoded_dec = Message::decode(Sender::Worker, &dec_wire)?;
            let mapped = classify_decision_frame(decoded_dec)
                .context("expected decision frame classification")?;
            assert_eq!(mapped, (expected_kind, rid, sha));
            let (d_ack, d_ctx) = table.consume_decision_typed(t0 + 100, rid, sha);
            assert_eq!(d_ack, AckStatus::AcceptedDryRun);
            assert_eq!(d_ctx, Some(ctx.clone()));

            // Replayed decision after disconnect/reconnect must be rejected.
            let (replay_ack, replay_ctx) = table.consume_decision_typed(t0 + 200, rid, sha);
            assert_eq!(replay_ack, AckStatus::RejectedReplay);
            assert_eq!(replay_ctx, None);
        }
        Ok(())
    }

    #[test]
    fn upload_freeze_reply_is_strict_and_keeps_multi_item_framing_aligned() -> Result<()> {
        let rid1 = [0x31u8; 16];
        let sha1 = [0xc1u8; 32];
        let rid2 = [0x32u8; 16];
        let sha2 = [0xc2u8; 32];
        let valid_proof = FreezeProof {
            request_id: rid1,
            pid: 6000,
            creation_time: 77_000,
            path: std::path::PathBuf::from(r"C:\Users\dev\Downloads\sample.exe"),
            sha256: sha1,
            suspended_verified: true,
        };

        let rejected = Message::ActionAck {
            request_id: rid1,
            sha256: sha1,
            status: AckStatus::RejectedState,
        };
        assert_eq!(build_upload_freeze_reply(rid1, sha1, None), rejected);
        assert_eq!(
            build_upload_freeze_reply(
                rid1,
                sha1,
                Some(&FreezeProof {
                    suspended_verified: false,
                    ..valid_proof.clone()
                }),
            ),
            rejected
        );
        assert_eq!(
            build_upload_freeze_reply(
                rid1,
                sha1,
                Some(&FreezeProof {
                    request_id: [0x99u8; 16],
                    ..valid_proof.clone()
                }),
            ),
            rejected
        );
        assert_eq!(
            build_upload_freeze_reply(
                rid1,
                sha1,
                Some(&FreezeProof {
                    sha256: [0x99u8; 32],
                    ..valid_proof.clone()
                }),
            ),
            rejected
        );
        for (pid, created) in [(0, 10), (4, 10), (6000, 0)] {
            assert_eq!(
                build_upload_freeze_reply(
                    rid1,
                    sha1,
                    Some(&FreezeProof {
                        pid,
                        creation_time: created,
                        ..valid_proof.clone()
                    }),
                ),
                rejected
            );
        }

        // Valid proof encodes to an exact 64-byte Core->Worker frame, followed by a clean 52-byte candidate.
        let confirmed = build_upload_freeze_reply(rid1, sha1, Some(&valid_proof));
        let wire1 = confirmed.encode_wire()?;
        assert_eq!(wire1.len(), shared::FREEZE_CONFIRMED_FRAME_SIZE);
        assert_eq!(
            Message::decode(Sender::Core, wire1.as_slice())?,
            Message::FreezeConfirmed {
                request_id: rid1,
                sha256: sha1,
                pid: 6000,
                creation_time: 77_000,
            }
        );

        let rej_wire = rejected.encode_wire()?;
        assert_eq!(rej_wire.len(), FRAME_SIZE);
        assert_eq!(
            Message::decode(Sender::Core, rej_wire.as_slice())?,
            rejected
        );

        let next_lookup = (Message::Lookup {
            request_id: rid2,
            sha256: sha2,
        })
        .encode_wire()?;
        assert_eq!(next_lookup.len(), FRAME_SIZE);
        assert_eq!(
            Message::decode(Sender::Core, next_lookup.as_slice())?,
            Message::Lookup {
                request_id: rid2,
                sha256: sha2,
            }
        );
        Ok(())
    }
}
