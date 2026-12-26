//! Run the same IPv4 peer against independent process-wide diagnostic writers.
//! Backpressure is injected at the writer's ordinary pressure warning. The
//! production binary needs no test configuration or special packet path.

use std::{
    env, fs,
    process::Command,
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

use emulebb_diagnostics::{
    DIAG_EVENT_FILE_PREFIX, DIAG_EVENT_SCHEMA, emit, shutdown_writer, writer_health,
};
use serde_json::Value;
use tracing::{Event, Metadata, Subscriber, span};

const MODE: &str = "EMULEBB_TEST_PACKET_SINK";
const LOG_DIR: &str = "EMULEBB_RUST_LOG_DIR";

struct BusySink {
    entered: mpsc::SyncSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Subscriber for BusySink {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.fields().field("queue_drops").is_some()
    }

    fn event(&self, event: &Event<'_>) {
        if self.enabled(event.metadata()) {
            assert_eq!(std::thread::current().name(), Some("packet-diagnostics"));
            self.entered.send(()).unwrap();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .expect("peer made no progress with the diagnostic sink blocked");
        }
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

fn stall_writer(saturate: bool) -> mpsc::SyncSender<()> {
    let (entered, blocked) = mpsc::sync_channel(1);
    let (resume, release) = mpsc::sync_channel(1);
    tracing::subscriber::set_global_default(BusySink {
        entered,
        release: Mutex::new(release),
    })
    .unwrap();
    // One oversized retained allocation is rejected before serialization.
    // The next admitted record makes the owner report that exact drop.
    let excess = Value::String(String::with_capacity(4 * 1024 * 1024 + 1));
    assert!(!emit("sched", "capacity", "info", Value::Null, excess));
    assert!(emit("sched", "start", "info", Value::Null, Value::Null));
    blocked.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(writer_health().records_written, 1);
    assert_eq!(writer_health().dropped_events, 1);
    if saturate {
        for _ in 0..512 {
            assert!(emit("sched", "pressure", "info", Value::Null, Value::Null));
        }
        assert!(!emit("sched", "overflow", "info", Value::Null, Value::Null));
    }
    resume
}

fn verify_records(mode: &str) {
    let health = writer_health();
    assert!(!health.writer_io_faulted);
    if mode == "disabled" {
        assert!(!health.configured);
        assert_eq!(health.records_written, 0);
        return;
    }
    let mut files = fs::read_dir(env::var_os(LOG_DIR).unwrap())
        .unwrap()
        .map(|item| item.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(DIAG_EVENT_FILE_PREFIX)
        })
        .collect::<Vec<_>>();
    files.sort();
    let mut count = 0_u64;
    let mut events = Vec::new();
    for path in files {
        for line in fs::read_to_string(path).unwrap().lines() {
            let record: Value = serde_json::from_str(line).unwrap();
            count += 1;
            assert_eq!(record["schema"], DIAG_EVENT_SCHEMA);
            assert_eq!(record["seq"], count);
            if let Some(name) = record["body"]["opcodeName"].as_str() {
                events.push(name.to_owned());
            }
        }
    }
    assert_eq!(count, health.records_written);
    if mode == "full" {
        assert_eq!(count, 513);
        assert!(health.dropped_events > 2);
        assert!(events.is_empty());
    } else {
        assert_eq!(health.dropped_events, u64::from(mode == "stalled"));
        let mut observed = events.iter();
        for opcode in [
            "OP_DIRECTCALLBACKREQ",
            "OP_HELLO",
            "OP_ACCEPTUPLOADREQ",
            "OP_REQUESTPARTS",
        ] {
            assert!(
                observed.any(|name| name == opcode),
                "missing {opcode} in {events:?}"
            );
        }
        assert!(
            observed.any(|name| matches!(name.as_str(), "OP_SENDINGPART" | "OP_COMPRESSEDPART"))
        );
    }
}

#[tokio::test]
async fn callback_survives_packet_writer_pressure() {
    if let Ok(mode) = env::var(MODE) {
        assert!(matches!(
            mode.as_str(),
            "disabled" | "enabled" | "stalled" | "full"
        ));
        let resume =
            matches!(mode.as_str(), "stalled" | "full").then(|| stall_writer(mode == "full"));
        let started = Instant::now();
        super::check_low_id_upload_callback(0, 0, super::CallbackPath::Direct).await;
        let elapsed = started.elapsed();
        if let Some(resume) = resume {
            assert_eq!(writer_health().records_written, 1);
            resume.send(()).unwrap();
        }
        shutdown_writer().unwrap();
        verify_records(&mode);
        let health = writer_health();
        println!(
            "IPv4 callback {mode} delivered 4096 bytes in {elapsed:?} with {} records and {} drops",
            health.records_written, health.dropped_events
        );
        return;
    }

    // The writer and tracing subscriber each own process-wide state. Never
    // reset either in the parent while other package tests are active.
    let path = concat!(module_path!(), "::callback_survives_packet_writer_pressure");
    let (_, test) = path.split_once("::").unwrap();
    for mode in ["disabled", "enabled", "stalled", "full"] {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(env::current_exe().unwrap());
        child.args(["--exact", test, "--nocapture"]).env(MODE, mode);
        if mode == "disabled" {
            child.env_remove(LOG_DIR);
        } else {
            child.env(LOG_DIR, dir.path());
        }
        let output = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && stdout.contains(&format!("IPv4 callback {mode} delivered 4096 bytes")),
            "{mode}: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        print!("{stdout}");
    }
}
