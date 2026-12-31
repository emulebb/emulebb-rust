//! Share-safe summaries of retained daemon logs. Raw bundles remain private.

use std::{collections::VecDeque, fs, io, path::Path};

use anyhow::{Result, ensure};
use emulebb_diagnostics::log_tail::{JsonlTail, read_jsonl_tail_file};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{logging::regular_log_date, profile_ownership::direct_entry};

const MAX_SCAN: usize = 256;
const MAX_SEGMENTS: usize = 2;
const MAX_BYTES: u64 = 256 * 1024;
const MAX_RECORDS: usize = 200;

// Rotation can replace an entry between enumeration and open. Admit
// regular files only and keep the same non-following handle for the tail.
fn regular_tail(path: &Path, remaining: u64) -> io::Result<JsonlTail> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() > 1 {
            return Err(io::Error::other("linked daemon log"));
        }
    }
    if !metadata.is_file() {
        return Err(io::Error::other("expected a regular daemon log"));
    }
    read_jsonl_tail_file(file, remaining, true)
}

/// Read a bounded snapshot without opening settings or metadata, mutating the
/// profile, or exposing arbitrary log strings. Safe while a writer is active.
pub fn capture(profile: &Path) -> Result<Value> {
    capture_as(profile, ReportFormat::Android)
}

/// The native REST contract uses Unix seconds. Keep Android's existing
/// RFC3339 export intact and share the complete projection and read budget.
pub(super) fn rest_report(profile: &Path) -> Result<Value> {
    capture_as(profile, ReportFormat::Rest)
}

#[derive(Clone, Copy)]
enum ReportFormat {
    Android,
    Rest,
}

impl ReportFormat {
    fn timestamp(self, time: OffsetDateTime) -> Option<Value> {
        match self {
            Self::Android => time.format(&Rfc3339).ok().map(Value::String),
            Self::Rest => u64::try_from(time.unix_timestamp()).ok().map(Value::from),
        }
    }
}

fn capture_as(profile: &Path, format: ReportFormat) -> Result<Value> {
    let schema = match format {
        ReportFormat::Android => "emulebb.support-diagnostics/1",
        ReportFormat::Rest => "emulebb.support-diagnostics/2",
    };
    ensure!(profile.is_absolute(), "diagnostic profile must be absolute");
    let mut records = VecDeque::new();
    let mut bytes_read = 0;
    let mut segments_read = 0;
    let mut malformed_records = 0;
    let mut read_issues = 0;
    let mut truncated = false;
    let directory = profile.join("logs");
    let owned = match direct_entry(&directory) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => anyhow::bail!("cannot inspect the daemon log directory"),
    };
    if let Some(metadata) = owned {
        ensure!(metadata.is_dir(), "diagnostic logs require a directory");
        let profile = profile.canonicalize()?;
        ensure!(
            directory.canonicalize()?.starts_with(&profile),
            "diagnostic logs escaped the profile"
        );
        let mut candidates = Vec::new();
        for (index, entry) in fs::read_dir(&directory)?.enumerate() {
            if index >= MAX_SCAN {
                truncated = true;
                break;
            }
            let Ok(entry) = entry else {
                read_issues += 1;
                continue;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if regular_log_date(name).is_none() {
                continue;
            }
            let Ok(metadata) = direct_entry(&entry.path()) else {
                read_issues += 1;
                continue;
            };
            if !metadata.is_file() {
                read_issues += 1;
                continue;
            };
            let Ok(modified) = metadata.modified() else {
                read_issues += 1;
                continue;
            };
            candidates.push((modified, entry.path()));
        }
        candidates.sort();
        truncated |= candidates.len() > MAX_SEGMENTS;
        let mut tails = Vec::new();
        for (_, path) in candidates.into_iter().rev().take(MAX_SEGMENTS) {
            let remaining = MAX_BYTES.saturating_sub(bytes_read);
            if remaining == 0 {
                truncated = true;
                break;
            }
            match regular_tail(&path, remaining) {
                Ok(tail) => {
                    bytes_read += tail.bytes_read as u64;
                    segments_read += 1;
                    truncated |= tail.tail_start_offset > 0 || tail.incomplete_final_line_ignored;
                    tails.push(tail);
                }
                Err(_) => read_issues += 1,
            }
        }
        for line in tails.into_iter().rev().flat_map(|tail| tail.lines) {
            let parsed = serde_json::from_slice::<Value>(&line).ok();
            match parsed
                .as_ref()
                .and_then(|record| project_record(record, format))
            {
                Some(record) => {
                    if records.len() == MAX_RECORDS {
                        truncated = true;
                        records.pop_front();
                    }
                    records.push_back(record);
                }
                None => malformed_records += 1,
            }
        }
    }
    Ok(json!({
        "schema": schema, "capturedAt": format.timestamp(OffsetDateTime::now_utc()).ok_or_else(||anyhow::anyhow!("invalid report time"))?,
        "build": {"version": crate::BUILD_VERSION, "channel": crate::BUILD_CHANNEL, "sourceRevision": crate::BUILD_SOURCE_REVISION},
        "included": "Build and capture details, log limits and counts, event times, severity, components, categories and OS error summaries. Slow delivery timings and deferred cleanup counts may appear.",
        "excluded": ["credentials", "configuration", "paths", "peer identifiers", "content identifiers", "free-form messages"],
        "limits": {"maxReadBytes": MAX_BYTES, "maxSegments": MAX_SEGMENTS, "maxRecords": MAX_RECORDS},
        "snapshot": {"bytesRead": bytes_read, "segmentsRead": segments_read, "truncated": truncated, "malformedRecordsOmitted": malformed_records, "readIssues": read_issues},
        "recentLogs": records,
    }))
}

fn project_record(record: &Value, format: ReportFormat) -> Option<Value> {
    let timestamp = format
        .timestamp(OffsetDateTime::parse(record.get("timestamp")?.as_str()?, &Rfc3339).ok()?)?;
    let level = match record.get("level")?.as_str()? {
        "ERROR" => "ERROR",
        "WARN" => "WARN",
        "INFO" => "INFO",
        "DEBUG" => "DEBUG",
        "TRACE" => "TRACE",
        _ => return None,
    };
    let component = match record
        .get("target")
        .and_then(Value::as_str)
        .and_then(|target| target.split("::").next())
    {
        Some("emulebb_daemon") => "daemon",
        Some("emulebb_core") => "core",
        Some("emulebb_ed2k") => "ed2k",
        Some("emulebb_rest") => "rest",
        Some("emulebb_metadata") => "metadata",
        Some("emulebb_kad_dht") => "kad",
        _ => "dependency",
    };
    let fields = record.get("fields")?;
    // WHY: arbitrary strings can contain filenames, endpoints and credentials.
    // Emit closed categories, never copied message/error/span/config values.
    let event = match fields.get("message").and_then(Value::as_str) {
        Some("starting emulebb-rust") => "daemon_starting",
        Some("persistent logging is unavailable; continuing with console and REST logging") => {
            "persistent_logging_unavailable"
        }
        Some("copying delivery payload" | "copying delivery payload to a reserved output") => {
            "delivery_copy"
        }
        Some("publishing delivery payload") => "delivery_publish",
        Some("verifying published delivery") => "delivery_verify",
        Some("delivery filesystem operation was slow") => "delivery_io_slow",
        Some("download delivery deferred" | "download delivery remains pending") => {
            "delivery_deferred"
        }
        Some(
            "download cleanup deferred by local capacity"
            | "download cleanup waiting for local capacity",
        ) => "download_cleanup_capacity_deferred",
        Some(
            "download storage retirement remains pending"
            | "download removal cleanup remains pending",
        ) => "download_cleanup_failed",
        Some("automatic Kad startup failed; REST start remains available") => "kad_start_failed",
        Some("automatic ED2K/Kad startup failed; REST connect remains available") => {
            "peer_connect_failed"
        }
        Some("initial shared-directory scan failed; continuing") => "sharing_scan_failed",
        Some("empty server list remains available for manual WebUI import") => {
            "discovery_servers_unavailable"
        }
        _ => "free_form_details_omitted",
    };
    let os_error = fields
        .get("error")
        .and_then(Value::as_str)
        .and_then(|error| error.rsplit_once("(os error ").map(|(_, suffix)| suffix))
        .and_then(|suffix| suffix.strip_suffix(')'))
        .and_then(|code| code.parse::<i32>().ok())
        .filter(|code| (1..=65535).contains(code));
    let mut summary = json!({
        "timestamp": timestamp, "level": level, "component": component,
        "eventCode": event, "errorPresent": fields.get("error").is_some(),
        "osError": os_error.map(|code| json!({
            "code": code, "kind": format!("{:?}", std::io::Error::from_raw_os_error(code).kind())
        })),
    });
    if event == "delivery_io_slow"
        && let (Some(dispatch), Some(elapsed)) = (
            fields.get("dispatch_ms").and_then(Value::as_u64),
            fields.get("elapsed_ms").and_then(Value::as_u64),
        )
    {
        summary["timing"] = json!({"dispatchMs": dispatch, "elapsedMs": elapsed});
    }
    if event == "download_cleanup_capacity_deferred"
        && let Some(deferred) = fields.get("deferred").and_then(Value::as_u64)
    {
        summary["deferredJobs"] = json!(deferred);
    }
    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing_omits_credentials_config_paths_and_peer_content_from_all_fields() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("logs")).unwrap();
        let secret = "0123456789abcdef0123456789abcdef";
        let record = json!({"timestamp":"2026-11-13T12:00:00.123456789+02:30", "level":"ERROR", "target":"emulebb_daemon::private_module",
            "fields":{"message":format!("{secret} /private/profile Sample.bin 192.0.2.1"), "error":"/private/profile: denied (os error 13)", "api_key":secret},
            "span":{"file":"Sample.bin", "peer":"192.0.2.1"}});
        fs::write(
            root.path().join("logs/emulebb-rust.2026-11-13.jsonl"),
            format!("{record}\n{{unfinished"),
        )
        .unwrap();
        fs::write(
            root.path().join("logs/emulebb-rust.operator.jsonl"),
            format!("{record}\n"),
        )
        .unwrap();
        fs::write(
            root.path().join("emulebb-rust-settings.toml"),
            format!("api_key = '{secret}'"),
        )
        .unwrap();
        let report = capture(root.path()).unwrap();
        let encoded = serde_json::to_string(&report).unwrap();
        for private in [
            secret,
            "/private/profile",
            "Sample.bin",
            "192.0.2.1",
            "private_module",
        ] {
            assert!(!encoded.contains(private));
        }
        assert_eq!(report["recentLogs"][0]["level"], "ERROR");
        assert_eq!(report["recentLogs"][0]["timestamp"], record["timestamp"]);
        let captured_at =
            OffsetDateTime::parse(report["capturedAt"].as_str().unwrap(), &Rfc3339).unwrap();
        assert!(captured_at.offset().is_utc());
        assert_eq!(report["recentLogs"][0]["osError"]["code"], 13);
        assert_eq!(report["recentLogs"].as_array().unwrap().len(), 1);
        assert_eq!(report["snapshot"]["truncated"], true);
        let native = rest_report(root.path()).unwrap();
        let mut equivalent = report.clone();
        assert_eq!(equivalent["schema"], "emulebb.support-diagnostics/1");
        equivalent["schema"] = json!("emulebb.support-diagnostics/2");
        // Two calls can cross a second boundary. Compare the entire projection
        // except capture time, converting only the known event timestamp.
        equivalent["capturedAt"] = native["capturedAt"].clone();
        equivalent["recentLogs"][0]["timestamp"] = json!(
            OffsetDateTime::parse(record["timestamp"].as_str().unwrap(), &Rfc3339)
                .unwrap()
                .unix_timestamp()
        );
        assert_eq!(native, equivalent);
    }

    #[test]
    fn support_report_counts_bad_entries_and_omits_sidecars_and_malformed_records() {
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("logs");
        fs::create_dir(&logs).unwrap();
        let secret = "private-credential-0123456789abcdef";
        let record = json!({"timestamp":"2026-11-13T12:00:00Z","level":"WARN",
            "target":format!("emulebb_core::{secret}"),
            "fields":{"message":"delivery filesystem operation was slow",
                "dispatch_ms":4,"elapsed_ms":80,"deferred":9,"error":secret,"key":secret}});
        let cleanup = json!({"timestamp":"2026-11-13T12:00:01Z","level":"DEBUG",
            "target":format!("emulebb_core::{secret}"),
            "fields":{"message":"download cleanup deferred by local capacity",
                "deferred":3,"dispatch_ms":4,"elapsed_ms":80,"job_id":secret}});
        fs::write(
            logs.join("emulebb-rust.2026-11-13.jsonl"),
            format!("{secret}\n{record}\n{cleanup}\n"),
        )
        .unwrap();
        fs::write(
            logs.join("emulebb-rust.2026-11-14.jsonl.old"),
            format!("{record}\n"),
        )
        .unwrap();
        fs::create_dir(logs.join("emulebb-rust.2026-11-15.jsonl")).unwrap();
        let report = rest_report(root.path()).unwrap();
        assert_eq!(report["schema"], "emulebb.support-diagnostics/2");
        assert!(report["capturedAt"].is_u64());
        assert!(report["recentLogs"][0]["timestamp"].is_u64());
        assert_eq!(report["snapshot"]["readIssues"], 1);
        assert_eq!(report["snapshot"]["malformedRecordsOmitted"], 1);
        assert_eq!(report["snapshot"]["segmentsRead"], 1);
        assert_eq!(report["recentLogs"].as_array().unwrap().len(), 2);
        let disclosure = report["included"].as_str().unwrap();
        assert!(disclosure.contains("delivery timings"));
        assert!(disclosure.contains("deferred cleanup counts"));
        let log = &report["recentLogs"][0];
        assert_eq!(log["timing"], json!({"dispatchMs":4,"elapsedMs":80}));
        assert_eq!(log["component"], "core");
        assert_eq!(log["errorPresent"], true);
        assert!(log.get("deferredJobs").is_none());
        let deferred = &report["recentLogs"][1];
        assert_eq!(deferred["eventCode"], "download_cleanup_capacity_deferred");
        assert_eq!(deferred["deferredJobs"], 3);
        assert!(deferred.get("timing").is_none());
        assert!(!report.to_string().contains(secret));
    }

    #[cfg(unix)]
    #[test]
    fn support_report_refuses_linked_log_directories_and_segments() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("logs");
        let other = tempfile::tempdir().unwrap();
        let sample = other.path().join("emulebb-rust.2026-11-13.jsonl");
        fs::write(&sample, "private\n").unwrap();
        symlink(other.path(), &logs).unwrap();
        assert!(capture(root.path()).is_err());
        fs::remove_file(&logs).unwrap();
        fs::create_dir(&logs).unwrap();
        symlink(&sample, logs.join(sample.file_name().unwrap())).unwrap();
        fs::hard_link(&sample, logs.join("emulebb-rust.2026-11-14.jsonl")).unwrap();
        let report = rest_report(root.path()).unwrap();
        assert_eq!(report["snapshot"]["readIssues"], 2);
        assert_eq!(report["snapshot"]["bytesRead"], 0);
        assert_eq!(report["recentLogs"], json!([]));
    }

    #[test]
    fn support_tail_keeps_exactly_fitting_record_and_skips_clipped_record() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("logs")).unwrap();
        let path = root.path().join("logs/emulebb-rust.2026-11-13.jsonl");
        let record = json!({"timestamp":"2026-11-13T12:00:00Z","level":"INFO","target":"emulebb_daemon","fields":{"message":"starting emulebb-rust"}}).to_string();
        for extra in [0, 1] {
            let width = MAX_BYTES as usize - 1 + extra;
            let padding = " ".repeat(width - record.len());
            fs::write(&path, format!("{{}}\n{record}{padding}\n")).unwrap();
            let report = capture(root.path()).unwrap();
            let native = rest_report(root.path()).unwrap();
            assert_eq!(native["snapshot"], report["snapshot"]);
            assert_eq!(report["snapshot"]["bytesRead"], MAX_BYTES);
            assert_eq!(report["snapshot"]["malformedRecordsOmitted"], 0);
            assert_eq!(report["recentLogs"].as_array().unwrap().len(), 1 - extra);
        }
    }

    #[test]
    fn sharing_a_missing_profile_creates_nothing_and_bounds_recent_records() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("absent");
        assert_eq!(capture(&missing).unwrap()["recentLogs"], json!([]));
        let report = rest_report(&missing).unwrap();
        assert_eq!(report["recentLogs"], json!([]));
        assert_eq!(report["snapshot"]["segmentsRead"], 0);
        assert!(!missing.exists());
        fs::create_dir(root.path().join("logs")).unwrap();
        let line = "{\"timestamp\":\"2026-11-13T12:00:00Z\",\"level\":\"INFO\",\"target\":\"emulebb_daemon\",\"fields\":{\"message\":\"starting emulebb-rust\"}}\n";
        fs::write(
            root.path().join("logs/emulebb-rust.2026-11-13.jsonl"),
            line.repeat(300),
        )
        .unwrap();
        let report = capture(root.path()).unwrap();
        assert_eq!(report["recentLogs"].as_array().unwrap().len(), MAX_RECORDS);
        assert!(report["snapshot"]["bytesRead"].as_u64().unwrap() <= MAX_BYTES);
        assert_eq!(report["recentLogs"][0]["eventCode"], "daemon_starting");
        let native = rest_report(root.path()).unwrap();
        assert_eq!(native["recentLogs"].as_array().unwrap().len(), MAX_RECORDS);
        assert_eq!(native["snapshot"], report["snapshot"]);
    }
}
