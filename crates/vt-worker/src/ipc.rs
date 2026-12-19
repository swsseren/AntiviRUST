use std::collections::HashSet;

use anyhow::{Context, Result, bail, ensure};
use shared::{
    Digest, FRAME_SIZE, FREEZE_CONFIRMED_FRAME_SIZE, MAX_FRAME_SIZE, Message, PIPE_NAME, Sender,
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_BUSY, HANDLE, WAIT_OBJECT_0},
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, ReadFile,
            SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::{PIPE_READMODE_MESSAGE, SetNamedPipeHandleState, WaitNamedPipeW},
            Threading::{CreateEventW, WaitForSingleObject},
        },
    },
    core::HSTRING,
};

use crate::peer_auth;

// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES
// | READ_CONTROL | SYNCHRONIZE (excludes FILE_CREATE_PIPE_INSTANCE bit 0x0004).
const PIPE_CLIENT_ACCESS: u32 = 0x0012_0183;

struct OwnedEvent(HANDLE);

impl Drop for OwnedEvent {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedEvent exclusively owns a valid kernel event handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

pub struct PipeClient {
    handle: HANDLE,
    server: peer_auth::AuthenticatedServer,
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            // SAFETY: PipeClient exclusively owns `self.handle`.
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }
}

impl PipeClient {
    pub fn connect_and_authenticate(
        allowed_server_sids: &HashSet<String>,
        pinned_core_signers: &HashSet<Digest>,
        timeout_ms: u32,
    ) -> Result<Self> {
        let name_w = HSTRING::from(PIPE_NAME);
        let flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED;
        let handle = loop {
            // SAFETY: Opens only the fixed local named pipe with IDENTIFICATION impersonation cap.
            match unsafe {
                CreateFileW(
                    &name_w,
                    PIPE_CLIENT_ACCESS,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    flags,
                    None,
                )
            } {
                Ok(h) => break h,
                Err(err) if err.code() == ERROR_PIPE_BUSY.to_hresult() => {
                    // SAFETY: `name_w` is NUL-terminated and timeout is bounded.
                    if !unsafe { WaitNamedPipeW(&name_w, timeout_ms) }.as_bool() {
                        return Err(std::io::Error::last_os_error()).context("WaitNamedPipeW");
                    }
                }
                Err(err) => return Err(err).context("CreateFileW(named pipe)"),
            }
        };

        let mode = PIPE_READMODE_MESSAGE;
        // SAFETY: `handle` is valid and `mode` is a live NAMED_PIPE_MODE value.
        if let Err(err) = unsafe { SetNamedPipeHandleState(handle, Some(&mode), None, None) } {
            // SAFETY: Release handle before returning error.
            let _ = unsafe { CloseHandle(handle) };
            return Err(err).context("SetNamedPipeHandleState");
        }

        // Authenticate server strictly before reading or sending any commands.
        let server = match peer_auth::authenticate_server_pipe(
            handle,
            allowed_server_sids,
            pinned_core_signers,
        ) {
            Ok(s) => s,
            Err(err) => {
                // SAFETY: Release unauthenticated pipe handle immediately.
                let _ = unsafe { CloseHandle(handle) };
                return Err(err);
            }
        };
        Ok(Self { handle, server })
    }

    pub fn server(&self) -> &peer_auth::AuthenticatedServer {
        &self.server
    }

    pub fn read_frame(&self, timeout_ms: u32) -> Result<Message> {
        peer_auth::verify_server_unchanged(self.handle, &self.server)?;
        let mut buf = [0u8; MAX_FRAME_SIZE + 1];
        let evt = create_manual_event()?;
        let mut ov = OVERLAPPED {
            hEvent: evt.0,
            ..Default::default()
        };
        // SAFETY: `buf` and `ov` stay live until completion or cancel+wait.
        let res = unsafe { ReadFile(self.handle, Some(&mut buf), None, Some(&mut ov)) };
        let read = match res {
            Ok(()) => complete_overlapped(self.handle, &ov, true, "ReadFile")?,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                wait_overlapped(self.handle, evt.0, &ov, timeout_ms, "ReadFile")?
            }
            Err(err) => return Err(err).context("ReadFile"),
        };
        let len = read as usize;
        ensure!(
            len == FRAME_SIZE || len == FREEZE_CONFIRMED_FRAME_SIZE,
            "unexpected server frame length {len}"
        );
        Message::decode(Sender::Core, &buf[..len]).context("decode core frame")
    }

    pub fn write_frame(&self, msg: Message, timeout_ms: u32) -> Result<()> {
        peer_auth::verify_server_unchanged(self.handle, &self.server)?;
        let bytes = msg.encode().context("encode worker frame")?;
        let evt = create_manual_event()?;
        let mut ov = OVERLAPPED {
            hEvent: evt.0,
            ..Default::default()
        };
        // SAFETY: `bytes` and `ov` stay live until completion or cancel+wait.
        let res = unsafe { WriteFile(self.handle, Some(&bytes), None, Some(&mut ov)) };
        let written = match res {
            Ok(()) => complete_overlapped(self.handle, &ov, true, "WriteFile")?,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                wait_overlapped(self.handle, evt.0, &ov, timeout_ms, "WriteFile")?
            }
            Err(err) => return Err(err).context("WriteFile"),
        };
        ensure!(written as usize == FRAME_SIZE, "short worker frame write");
        Ok(())
    }
}

fn create_manual_event() -> Result<OwnedEvent> {
    // SAFETY: Creates an unnamed manual-reset kernel event.
    let evt = unsafe { CreateEventW(None, true, false, None) }.context("CreateEventW(ipc)")?;
    Ok(OwnedEvent(evt))
}

fn complete_overlapped(pipe: HANDLE, ov: &OVERLAPPED, wait: bool, op: &str) -> Result<u32> {
    let mut transferred = 0u32;
    // SAFETY: `pipe` and `ov` are live for this call.
    unsafe { GetOverlappedResult(pipe, ov, &mut transferred, wait) }
        .with_context(|| format!("GetOverlappedResult({op})"))?;
    Ok(transferred)
}

fn wait_overlapped(
    pipe: HANDLE,
    event: HANDLE,
    ov: &OVERLAPPED,
    timeout_ms: u32,
    op: &str,
) -> Result<u32> {
    // SAFETY: `event` is live and linked to `ov`.
    let wait = unsafe { WaitForSingleObject(event, timeout_ms) };
    if wait == WAIT_OBJECT_0 {
        return complete_overlapped(pipe, ov, false, op);
    }
    // SAFETY: Cancel and wait synchronously before dropping `ov` and its buffer.
    let _ = unsafe { CancelIoEx(pipe, Some(ov)) };
    let mut ignored = 0u32;
    // SAFETY: Ensures kernel no longer references `ov`.
    let _ = unsafe { GetOverlappedResult(pipe, ov, &mut ignored, true) };
    bail!("{op} timed out or failed ({wait:?})")
}
