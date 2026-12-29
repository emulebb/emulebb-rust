use std::sync::mpsc;

use serde_json::json;
use tempfile::TempDir;
use time::OffsetDateTime;

use super::*;
use crate::tests::{read_records, test_config};

fn event(index: usize) -> CapturedEvent {
    CapturedEvent {
        family: if index.is_multiple_of(2) {
            "kad_udp"
        } else {
            "ed2k_tcp"
        },
        event: "packet",
        severity: "info",
        keys: json!({"index": index}),
        body: Value::Null,
        captured_at: OffsetDateTime::UNIX_EPOCH,
    }
}

#[test]
fn shutdown_seals_an_unused_slot_without_starting_a_thread() {
    let slot = WriterSlot::new();
    slot.shutdown().unwrap();
    assert!(
        slot.get_or_start(|| panic!("started after shutdown"))
            .is_none()
    );
    assert!(slot.get().is_none());
    slot.shutdown().unwrap();
}

#[test]
fn shutdown_drains_a_writer_being_published_by_the_first_producer() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(
        &dir,
        8192,
        Duration::from_secs(60),
        4,
        u64::MAX,
        Duration::MAX,
    );
    let slot = WriterSlot::new();
    let (entered, initializing) = mpsc::sync_channel(0);
    let (ready, publish) = mpsc::sync_channel(0);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            slot.get_or_start(move || {
                let writer = PacketWriter::with_config(move || Ok(Some(cfg.clone())));
                assert!(writer.admit(event(0)));
                entered.send(()).unwrap();
                publish.recv().unwrap();
                writer
            })
            .unwrap();
        });
        initializing.recv().unwrap();
        assert!(slot.get().is_none());
        scope.spawn(move || ready.send(()).unwrap());
        slot.shutdown().unwrap();
    });
    let writer = slot.get().unwrap();
    assert!(!writer.admit(event(1)));
    assert_eq!(writer.health().records_written, 1);
    assert_eq!(writer.health().dropped_events, 1);
    assert_eq!(read_records(dir.path()).len(), 1);
}

#[test]
fn stalled_owner_preserves_admission_health_and_order_through_drain() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(
        &dir,
        8192,
        Duration::from_secs(60),
        128,
        u64::MAX,
        Duration::MAX,
    );
    let (entered, stalled) = mpsc::sync_channel(1);
    let (resume, release) = mpsc::sync_channel(1);
    let writer = PacketWriter::with_config(move || {
        entered.send(()).unwrap();
        release
            .recv_timeout(Duration::from_secs(10))
            .expect("admission or health waited on writer I/O");
        Ok(Some(cfg.clone()))
    });

    assert!(writer.admit(event(0)));
    stalled.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(writer.health().records_written, 0);
    for index in 1..MAX_PENDING {
        assert!(writer.admit(event(index)));
    }
    for index in 0..1000 {
        assert!(!writer.admit(event(index)));
    }
    assert_eq!(writer.health().dropped_events, 1000);
    assert!(writer.directory().is_none());
    resume.send(()).unwrap();
    writer.shutdown().unwrap();
    let health = writer.health();
    assert!(health.rotations > 0);
    assert_eq!(health.records_written, MAX_PENDING as u64);
    assert_eq!(health.dropped_events, 1000);
    assert_eq!(writer.directory().as_deref(), Some(dir.path()));
    assert_eq!(writer.queue.lock().charged, 0);
    assert!(!writer.admit(event(1)));
    assert_eq!(writer.health().dropped_events, 1001);

    let records = read_records(dir.path());
    assert_eq!(records.len(), MAX_PENDING);
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record["keys"]["index"], index);
        assert_eq!(record["ts"], "1970-01-01T00:00:00.000Z");
        assert_eq!(record["seq"], index + 1);
        assert_eq!(record["streamSeq"], index / 2 + 1);
    }
}

#[test]
fn writer_charges_large_retained_capacities_and_releases_them() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(
        &dir,
        8192,
        Duration::from_secs(60),
        4,
        u64::MAX,
        Duration::MAX,
    );
    let (entered, stalled) = mpsc::sync_channel(1);
    let (resume, release) = mpsc::sync_channel(1);
    let writer = PacketWriter::with_config(move || {
        entered.send(()).unwrap();
        release.recv_timeout(Duration::from_secs(10)).unwrap();
        Ok(Some(cfg.clone()))
    });
    let large = || CapturedEvent {
        body: Value::Array(vec![Value::String(String::with_capacity(BYTE_BUDGET / 2))]),
        ..event(0)
    };
    assert!(writer.admit(large()));
    stalled.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!writer.admit(large()));
    assert!(writer.admit(event(1)));
    resume.send(()).unwrap();
    writer.shutdown().unwrap();
    assert_eq!(writer.health().dropped_events, 1);
    assert_eq!(writer.health().records_written, 2);
    assert_eq!(writer.queue.lock().charged, 0);
}

#[test]
fn lost_writer_rejects_new_work_and_accounts_for_outstanding_records() {
    let writer = PacketWriter::with_config(|| panic!("fixture writer stopped"));
    assert!(writer.admit(event(0)));
    assert!(writer.shutdown().is_err());
    assert!(writer.health().writer_io_faulted);
    assert_eq!(writer.health().writer_fault_drops, 1);
    assert!(!writer.admit(event(1)));
    assert_eq!(writer.health().dropped_events, 2);
}
