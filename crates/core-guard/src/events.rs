use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::json;
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, HANDLE},
        System::{
            EventLog::{
                EVT_HANDLE, EvtClose, EvtNext, EvtRender, EvtRenderEventXml, EvtSubscribe,
                EvtSubscribeToFutureEvents,
            },
            Threading::CreateEventW,
        },
    },
    core::HSTRING,
};
use xml::reader::{EventReader, XmlEvent};

use crate::{image, persistence::Monitor};

const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
const SYSMON_QUERY: &str = "*[System[(EventID=11 or EventID=12 or EventID=13 or EventID=14)]]";
const MAX_EVENTS_PER_POLL: usize = 128;
const MAX_WRITER_INSPECT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_WRITER_INSPECTIONS_PER_POLL: usize = 16;

struct OwnedEvtHandle(EVT_HANDLE);

impl Drop for OwnedEvtHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedEvtHandle exclusively owns a valid EVT_HANDLE.
            let _ = unsafe { EvtClose(self.0) };
        }
    }
}

struct OwnedWinHandle(HANDLE);

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: OwnedWinHandle exclusively owns a valid kernel event HANDLE.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysmonEvent {
    pub event_id: u32,
    pub image: Option<String>,
    pub process_id: Option<String>,
    pub target_filename: Option<String>,
    pub target_object: Option<String>,
    pub new_name: Option<String>,
    pub event_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    pub writer_image: Option<String>,
    pub writer_sha256: Option<String>,
    pub writer_signature: String,
    pub severity: &'static str,
    pub attribution: &'static str,
    pub gap: Option<String>,
}

pub struct Feed {
    subscription: OwnedEvtHandle,
    _signal: OwnedWinHandle,
}

impl Feed {
    pub fn open() -> Result<Self> {
        // SAFETY: Creates an unnamed auto-reset kernel event for pull-based EvtSubscribe.
        let signal = unsafe { CreateEventW(None, false, false, None) }.context("CreateEventW")?;
        let signal = OwnedWinHandle(signal);

        let channel = HSTRING::from(SYSMON_CHANNEL);
        let query = HSTRING::from(SYSMON_QUERY);
        // SAFETY: Read-only pull subscription on Sysmon Operational channel for IDs 11..=14.
        let sub = unsafe {
            EvtSubscribe(
                None,
                Some(signal.0),
                &channel,
                &query,
                None,
                None,
                None,
                EvtSubscribeToFutureEvents.0,
            )
        }
        .context("EvtSubscribe(Sysmon)")?;

        Ok(Self {
            subscription: OwnedEvtHandle(sub),
            _signal: signal,
        })
    }

    pub fn poll_with_reviews(
        &self,
        monitor: &Monitor,
    ) -> Result<Vec<crate::processes::ReviewCandidate>> {
        let mut processed = 0usize;
        let mut inspections_used = 0usize;
        let mut reviews = Vec::new();
        while processed < MAX_EVENTS_PER_POLL {
            let mut batch = [0isize; 16];
            let mut returned = 0u32;
            // SAFETY: `self.subscription.0` is a live subscription handle; timeout=0 is non-blocking.
            let next_res = unsafe { EvtNext(self.subscription.0, &mut batch, 0, 0, &mut returned) };

            match next_res {
                Ok(()) => {}
                Err(err)
                    if err.code() == ERROR_NO_MORE_ITEMS.into()
                        || err.code() == windows::Win32::Foundation::ERROR_TIMEOUT.into() =>
                {
                    break;
                }
                Err(err) => return Err(err).context("EvtNext"),
            }

            let count = (returned as usize).min(batch.len());
            if count == 0 {
                break;
            }

            for raw_handle in &batch[..count] {
                let evt = OwnedEvtHandle(EVT_HANDLE(*raw_handle));
                match render_event_xml(evt.0) {
                    Ok(xml) => match parse_sysmon_xml(&xml) {
                        Ok(parsed) => {
                            if let Some(sha256) =
                                handle_sysmon_event(monitor, &parsed, &mut inspections_used)
                            {
                                reviews.push(crate::processes::ReviewCandidate {
                                    sha256,
                                    source: "sysmon_actor_event",
                                    process: None,
                                });
                            }
                        }
                        Err(err) => {
                            crate::log(
                                "sysmon_parse_gap",
                                json!({
                                    "error": err.to_string(),
                                }),
                            );
                        }
                    },
                    Err(err) => {
                        crate::log(
                            "sysmon_render_gap",
                            json!({
                                "error": err.to_string(),
                            }),
                        );
                    }
                }
            }

            processed += count;
        }
        Ok(reviews)
    }
}

fn should_queue_review(
    attribution: &str,
    writer_sha256: Option<&str>,
    severity: &str,
) -> Option<shared::Digest> {
    if attribution != "inspected" {
        return None;
    }
    if !matches!(severity, "red" | "high" | "review") {
        return None;
    }
    let hex_str = writer_sha256?;
    shared::parse_sha256_hex(hex_str).ok()
}

fn handle_sysmon_event(
    monitor: &Monitor,
    evt: &SysmonEvent,
    inspections_used: &mut usize,
) -> Option<shared::Digest> {
    let relevant = match evt.event_id {
        11 => evt
            .target_filename
            .as_deref()
            .is_some_and(|p| monitor.is_monitored_file(Path::new(p))),
        12..=14 => [evt.target_object.as_deref(), evt.new_name.as_deref()]
            .into_iter()
            .flatten()
            .any(Monitor::is_monitored_registry_object),
        _ => false,
    };

    if !relevant {
        return None;
    }

    let attr = attribute_writer_with_budget(
        evt.image.as_deref(),
        inspections_used,
        MAX_WRITER_INSPECTIONS_PER_POLL,
        MAX_WRITER_INSPECT_BYTES,
    );
    crate::log(
        "sysmon_actor_event",
        json!({
            "event_id": evt.event_id,
            "event_type": evt.event_type,
            "process_id": evt.process_id,
            "target_filename": evt.target_filename,
            "target_object": evt.target_object,
            "new_name": evt.new_name,
            "writer_image": attr.writer_image,
            "writer_sha256": attr.writer_sha256,
            "writer_signature": attr.writer_signature,
            "severity": attr.severity,
            "attribution": attr.attribution,
            "attribution_gap": attr.gap,
        }),
    );
    should_queue_review(
        attr.attribution,
        attr.writer_sha256.as_deref(),
        attr.severity,
    )
}

pub fn attribute_writer(writer_image: Option<&str>) -> Attribution {
    attribute_writer_bounded(writer_image, MAX_WRITER_INSPECT_BYTES)
}

fn attribute_writer_bounded(writer_image: Option<&str>, max_bytes: u64) -> Attribution {
    let Some(raw) = writer_image.map(str::trim).filter(|s| !s.is_empty()) else {
        return Attribution {
            writer_image: None,
            writer_sha256: None,
            writer_signature: "unknown".into(),
            severity: "review",
            attribution: "unknown",
            gap: Some("missing writer image".into()),
        };
    };

    match image::inspect_bounded(Path::new(raw), max_bytes) {
        Ok(info) => Attribution {
            writer_image: Some(raw.to_string()),
            writer_sha256: Some(hex::encode(info.hash)),
            writer_signature: info.signature.label(),
            severity: match info.signature {
                _ if info.known_code => "red",
                image::Signature::BadDigest | image::Signature::Unsigned => "high",
                image::Signature::Unknown(_) => "review",
                image::Signature::Valid(_) => "info",
            },
            attribution: "inspected",
            gap: None,
        },
        Err(err) => Attribution {
            writer_image: Some(raw.to_string()),
            writer_sha256: None,
            writer_signature: "unknown".into(),
            severity: "review",
            attribution: "unknown",
            gap: Some(err.to_string()),
        },
    }
}

fn deferred_writer_attribution(writer_image: Option<&str>, limit: usize) -> Attribution {
    let normalized = writer_image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let gap = if normalized.is_some() {
        format!("writer inspection budget exceeded (limit {limit})")
    } else {
        "missing writer image".into()
    };
    Attribution {
        writer_image: normalized,
        writer_sha256: None,
        writer_signature: "unknown".into(),
        severity: "review",
        attribution: "deferred",
        gap: Some(gap),
    }
}

fn attribute_writer_with_budget(
    writer_image: Option<&str>,
    inspections_used: &mut usize,
    limit: usize,
    max_bytes: u64,
) -> Attribution {
    let Some(raw) = writer_image.map(str::trim).filter(|s| !s.is_empty()) else {
        return attribute_writer_bounded(None, max_bytes);
    };
    if *inspections_used >= limit {
        return deferred_writer_attribution(Some(raw), limit);
    }
    *inspections_used = inspections_used.saturating_add(1);
    if max_bytes == MAX_WRITER_INSPECT_BYTES {
        attribute_writer(Some(raw))
    } else {
        attribute_writer_bounded(Some(raw), max_bytes)
    }
}

fn render_event_xml(event: EVT_HANDLE) -> Result<String> {
    let mut used = 0u32;
    let mut prop_count = 0u32;
    // SAFETY: Querying required buffer size for EvtRenderEventXml with None buffer.
    let first = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut prop_count,
        )
    };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.into()
    {
        return Err(err).context("EvtRender(size)");
    }

    ensure!((2..=1_048_576).contains(&used), "invalid Sysmon event size");
    let units = (used as usize).div_ceil(2);
    let mut buf = vec![0u16; units];
    // SAFETY: `buf` has byte capacity `units * 2` matching the buffer size passed to EvtRender.
    unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut prop_count,
        )
    }
    .context("EvtRender(xml)")?;

    let valid_u16 = (used as usize / 2).min(buf.len());
    let end = buf[..valid_u16]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(valid_u16);
    Ok(String::from_utf16_lossy(&buf[..end]))
}

pub fn parse_sysmon_xml(xml: &str) -> Result<SysmonEvent> {
    let parser = EventReader::from_str(xml);
    let mut current_tag: Option<String> = None;
    let mut current_data_name: Option<String> = None;
    let mut text_buf = String::new();

    let mut event_id: Option<u32> = None;
    let mut image: Option<String> = None;
    let mut process_id: Option<String> = None;
    let mut target_filename: Option<String> = None;
    let mut target_object: Option<String> = None;
    let mut new_name: Option<String> = None;
    let mut event_type: Option<String> = None;

    for ev in parser {
        match ev.context("XML parse")? {
            XmlEvent::StartElement {
                name, attributes, ..
            } => {
                text_buf.clear();
                current_tag = Some(name.local_name.clone());
                if name.local_name == "Data" {
                    current_data_name = attributes
                        .into_iter()
                        .find(|a| a.name.local_name == "Name")
                        .map(|a| a.value);
                } else {
                    current_data_name = None;
                }
            }
            XmlEvent::Characters(s) | XmlEvent::CData(s) => {
                text_buf.push_str(&s);
            }
            XmlEvent::EndElement { name } => {
                let value = text_buf.trim().to_string();
                if !value.is_empty() {
                    if name.local_name == "EventID" && current_tag.as_deref() == Some("EventID") {
                        event_id = value.parse::<u32>().ok();
                    } else if name.local_name == "Data" {
                        // Never capture <Data Name="Details"> to avoid leaking registry secrets.
                        match current_data_name.as_deref() {
                            Some("Image") => image = Some(value),
                            Some("ProcessId") => process_id = Some(value),
                            Some("TargetFilename") => target_filename = Some(value),
                            Some("TargetObject") => target_object = Some(value),
                            Some("NewName") => new_name = Some(value),
                            Some("EventType") => event_type = Some(value),
                            _ => {}
                        }
                    }
                }
                current_tag = None;
                current_data_name = None;
                text_buf.clear();
            }
            _ => {}
        }
    }

    let id = event_id.context("missing EventID")?;
    ensure!(matches!(id, 11..=14), "unexpected Sysmon EventID {id}");

    Ok(SysmonEvent {
        event_id: id,
        image,
        process_id,
        target_filename,
        target_object,
        new_name,
        event_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sysmon_file_create_and_reg_set_without_details() -> Result<()> {
        let xml_11 = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>11</EventID></System>
            <EventData>
                <Data Name="ProcessId">4242</Data>
                <Data Name="Image">C:\Windows\System32\cmd.exe</Data>
                <Data Name="TargetFilename">C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.exe</Data>
            </EventData>
        </Event>"#;
        let ev11 = parse_sysmon_xml(xml_11)?;
        assert_eq!(ev11.event_id, 11);
        assert_eq!(ev11.process_id.as_deref(), Some("4242"));
        assert_eq!(ev11.image.as_deref(), Some(r"C:\Windows\System32\cmd.exe"));
        assert!(ev11.target_filename.is_some());

        let xml_13 = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>13</EventID></System>
            <EventData>
                <Data Name="EventType">SetValue</Data>
                <Data Name="ProcessId">5150</Data>
                <Data Name="Image">C:\Temp\dropper.exe</Data>
                <Data Name="TargetObject">HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Persist</Data>
                <Data Name="Details">secret-token-value</Data>
            </EventData>
        </Event>"#;
        let ev13 = parse_sysmon_xml(xml_13)?;
        assert_eq!(ev13.event_id, 13);
        assert_eq!(ev13.event_type.as_deref(), Some("SetValue"));
        assert_eq!(
            ev13.target_object.as_deref(),
            Some(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Persist")
        );
        Ok(())
    }

    #[test]
    fn missing_or_unreadable_writer_reports_unknown_attribution() {
        let missing = attribute_writer(None);
        assert_eq!(missing.attribution, "unknown");
        assert_eq!(missing.writer_signature, "unknown");
        assert!(missing.gap.is_some());

        let nonexistent = attribute_writer(Some(r"C:\DoesNotExist\ghost_writer.exe"));
        assert_eq!(nonexistent.attribution, "unknown");
        assert_eq!(nonexistent.writer_signature, "unknown");
        assert!(nonexistent.gap.is_some());
    }

    #[test]
    fn oversized_writer_returns_unknown_without_hashing_and_budget_defers() -> Result<()> {
        use std::{
            fs,
            os::windows::fs::MetadataExt,
            path::PathBuf,
            sync::atomic::{AtomicU64, Ordering},
            time::{SystemTime, UNIX_EPOCH},
        };
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        static SEQ: AtomicU64 = AtomicU64::new(0);
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                if let Ok(meta) = fs::symlink_metadata(&self.0)
                    && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0
                {
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
        }

        let base = std::env::temp_dir();
        let pid = std::process::id();
        let mut dir_path = None;
        for _ in 0..64 {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("antivirust_events_{pid}_{nonce}_{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    dir_path = Some(candidate);
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        let dir = TempDirGuard(dir_path.context("could not allocate unique temp dir")?);
        let big = dir.0.join("oversized_writer.exe");
        fs::write(&big, b"0123456789")?;
        let big_str = big.to_str().context("non-UTF-8 temp path")?;

        let attr = attribute_writer_bounded(Some(big_str), 4);
        assert_eq!(attr.writer_image.as_deref(), Some(big_str));
        assert_eq!(attr.writer_sha256, None);
        assert_eq!(attr.writer_signature, "unknown");
        assert_eq!(attr.severity, "review");
        assert_eq!(attr.attribution, "unknown");
        assert!(
            attr.gap
                .as_deref()
                .is_some_and(|g| g.contains("exceeds inspection limit"))
        );

        let mut used = 0usize;
        let missing = attribute_writer_with_budget(Some("   "), &mut used, 1, 4);
        assert_eq!(missing.attribution, "unknown");
        assert_eq!(used, 0);

        let first = attribute_writer_with_budget(Some(big_str), &mut used, 1, 4);
        assert_eq!(first.attribution, "unknown");
        assert_eq!(used, 1);

        let deferred = attribute_writer_with_budget(Some(big_str), &mut used, 1, 4);
        assert_eq!(deferred.writer_image.as_deref(), Some(big_str));
        assert_eq!(deferred.writer_sha256, None);
        assert_eq!(deferred.writer_signature, "unknown");
        assert_eq!(deferred.severity, "review");
        assert_eq!(deferred.attribution, "deferred");
        assert!(
            deferred
                .gap
                .as_deref()
                .is_some_and(|g| g.contains("budget exceeded"))
        );
        assert_eq!(used, 1);

        let empty_deferred = deferred_writer_attribution(None, 16);
        assert_eq!(empty_deferred.writer_image, None);
        assert_eq!(empty_deferred.attribution, "deferred");
        assert!(empty_deferred.gap.is_some());
        Ok(())
    }

    #[test]
    fn deferred_and_pid_only_events_are_never_queued_for_ipc() {
        let valid_hex = "a".repeat(64);
        assert!(should_queue_review("deferred", Some(&valid_hex), "review").is_none());
        assert!(should_queue_review("unknown", Some(&valid_hex), "high").is_none());
        assert!(should_queue_review("inspected", None, "high").is_none());
        assert!(should_queue_review("inspected", Some("short"), "high").is_none());
        assert!(should_queue_review("inspected", Some(&valid_hex), "info").is_none());
        assert!(should_queue_review("inspected", Some(&valid_hex), "review").is_some());
        assert!(should_queue_review("inspected", Some(&valid_hex), "red").is_some());
    }

    #[test]
    fn inspects_real_writer_signature_when_available() {
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd.exists() {
            let attr = attribute_writer(cmd.to_str());
            assert_eq!(attr.attribution, "inspected");
            assert!(attr.writer_sha256.is_some());
            assert!(attr.writer_signature.starts_with("valid:"));
        }
    }
}
