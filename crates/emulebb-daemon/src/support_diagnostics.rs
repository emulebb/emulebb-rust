//! Share-safe summaries of retained daemon logs. Raw bundles remain private.

use std::{fs, path::Path};

use anyhow::{Result, ensure};
use emulebb_diagnostics::log_tail::read_jsonl_tail;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const MAX_SCAN: usize = 256;
const MAX_SEGMENTS: usize = 2;
const MAX_BYTES: u64 = 256 * 1024;
const MAX_RECORDS: usize = 200;

/// Read a bounded snapshot without opening settings or metadata, mutating the
/// profile, or exposing arbitrary log strings. Safe while a writer is active.
pub fn capture(profile: &Path) -> Result<Value> {
    ensure!(profile.is_absolute(), "diagnostic profile must be absolute");
    let mut records = Vec::new();
    let mut bytes_read = 0;
    let mut segments_read = 0;
    let mut malformed_records = 0;
    let mut read_issues = 0;
    let mut truncated = false;
    let directory = profile.join("logs");
    if directory.exists() {
        let profile = profile.canonicalize()?;
        ensure!(
            !fs::symlink_metadata(&directory)?.file_type().is_symlink(),
            "diagnostic log directory must be owned"
        );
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
            if !name.starts_with("emulebb-rust.") || !name.ends_with(".jsonl") {
                continue;
            }
            let Ok(kind) = entry.file_type() else {
                read_issues += 1;
                continue;
            };
            if !kind.is_file() {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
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
            match read_jsonl_tail(&path, remaining, true) {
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
            match parsed.as_ref().and_then(project_record) {
                Some(record) => records.push(record),
                None => malformed_records += 1,
            }
        }
    }
    if records.len() > MAX_RECORDS {
        truncated = true;
        records.drain(..records.len() - MAX_RECORDS);
    }
    Ok(json!({
        "schema": "emulebb.support-diagnostics/1", "capturedAt": OffsetDateTime::now_utc().format(&Rfc3339)?,
        "build": {"version": crate::BUILD_VERSION, "channel": crate::BUILD_CHANNEL, "sourceRevision": crate::BUILD_SOURCE_REVISION},
        "included": "Bounded timestamp, severity, component, safe event category and OS error summaries only",
        "excluded": ["credentials", "configuration", "paths", "peer identifiers", "content identifiers", "free-form messages"],
        "limits": {"maxReadBytes": MAX_BYTES, "maxSegments": MAX_SEGMENTS, "maxRecords": MAX_RECORDS},
        "snapshot": {"bytesRead": bytes_read, "segmentsRead": segments_read, "truncated": truncated, "malformedRecordsOmitted": malformed_records, "readIssues": read_issues},
        "recentLogs": records,
    }))
}

fn project_record(record: &Value) -> Option<Value> {
    let timestamp = OffsetDateTime::parse(record.get("timestamp")?.as_str()?, &Rfc3339)
        .ok()?
        .format(&Rfc3339)
        .ok()?;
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
        Some("Android IPv4 route hint observation") if component == "ed2k" => {
            "android_ipv4_route_hint"
        }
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
    if event == "android_ipv4_route_hint"
        && let Some(
            reason @ ("probe_failed" | "sources_differ" | "unusable_source" | "no_owner"
            | "multiple_owners" | "link_local_source"),
        ) = fields.get("reason").and_then(Value::as_str)
    {
        let mut route_hint = json!({"reason": reason});
        if reason == "probe_failed" {
            for (name, stage, error) in [
                ("first", "first_stage", "first_error"),
                ("second", "second_stage", "second_error"),
            ] {
                match (
                    fields.get(stage).and_then(Value::as_str),
                    fields.get(error).and_then(Value::as_str),
                ) {
                    (Some("selected"), Some("none")) => {
                        route_hint[name] = json!({"stage": "selected"})
                    }
                    (
                        Some(stage @ ("bind" | "connect" | "local_address")),
                        Some(
                            error @ ("permission_denied"
                            | "network_unreachable"
                            | "host_unreachable"
                            | "address_unavailable"
                            | "address_in_use"
                            | "non_ipv4"
                            | "other"),
                        ),
                    ) => {
                        route_hint[name] = json!({"stage": stage, "kind": error});
                    }
                    _ => {}
                }
            }
        }
        summary["routeHint"] = route_hint;
    }
    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_route_hint_share_accepts_only_closed_probe_facts() {
        let mut record = json!({"timestamp":"2026-11-13T12:00:00Z", "level":"WARN", "target":"emulebb_ed2k::networking",
            "fields":{"message":"Android IPv4 route hint observation", "reason":"probe_failed",
                "first_stage":"connect", "first_error":"network_unreachable",
                "second_stage":"selected", "second_error":"none",
                "source":"192.0.2.42:9876", "interface":"private WLAN"}});
        let projected = project_record(&record).unwrap();
        assert_eq!(projected["eventCode"], "android_ipv4_route_hint");
        assert_eq!(
            projected["routeHint"],
            json!({"reason":"probe_failed",
            "first":{"stage":"connect","kind":"network_unreachable"}, "second":{"stage":"selected"}})
        );
        assert!(!projected.to_string().contains("192.0.2.42:9876"));
        assert!(!projected.to_string().contains("private WLAN"));

        record["fields"]["first_error"] = json!("192.0.2.42:9876");
        let projected = project_record(&record).unwrap();
        assert!(projected["routeHint"].get("first").is_none());
        assert!(!projected.to_string().contains("192.0.2.42:9876"));

        record["fields"]["reason"] = json!("private WLAN");
        assert!(project_record(&record).unwrap().get("routeHint").is_none());
        record["fields"]["reason"] = json!("link_local_source");
        assert_eq!(
            project_record(&record).unwrap()["routeHint"],
            json!({"reason":"link_local_source"})
        );
    }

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
        assert_eq!(report["snapshot"]["truncated"], true);
    }

    #[test]
    fn sharing_a_missing_profile_creates_nothing_and_bounds_recent_records() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("absent");
        assert_eq!(capture(&missing).unwrap()["recentLogs"], json!([]));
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
    }
}
