//! Process-global recent-log ring buffer surfaced through `GET /api/v1/logs`.
//!
//! The daemon installs a tracing layer that calls [`record_log`]; the REST
//! `logs` handler reads [`recent_log_page`]. One buffer per process matches the
//! single global logger.

use std::collections::VecDeque;
use std::io;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const LOG_CAPACITY: usize = 2000;
const MAX_LOG_MESSAGE_BYTES: usize = 4096;
pub(crate) const SNAPSHOT_LOGS_WIRE_BYTES: usize = 1024 * 1024;
const TRUNCATION_MARKER: &str = "... [truncated]";

/// One captured log line in the eMuleBB `LogEntry` shape.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LogRecord {
    /// Unix timestamp in seconds (matches the master `CTime::GetTime`).
    pub timestamp: i64,
    pub level: String,
    pub message: String,
    pub debug: bool,
}

struct LogBuffer {
    instance: uuid::Uuid,
    clears: u64,
    sequence: u64,
    records: VecDeque<LogRecord>,
}

/// A newest-first tail and the state of its ring at the same instant.
pub(crate) struct LogPage {
    pub instance: uuid::Uuid,
    pub clears: u64,
    pub sequence: u64,
    pub retained: usize,
    pub items: Vec<LogRecord>,
}

impl LogBuffer {
    fn new() -> Self {
        Self {
            instance: uuid::Uuid::new_v4(),
            clears: 0,
            sequence: 0,
            records: VecDeque::with_capacity(LOG_CAPACITY),
        }
    }

    fn push(&mut self, record: LogRecord) {
        if self.records.len() >= LOG_CAPACITY {
            self.records.pop_front();
        }
        self.records.push_back(record);
        self.sequence = self.sequence.saturating_add(1);
    }

    fn page(&self, limit: usize) -> LogPage {
        // WHY: A write between reading the cursor and cloning the tail could
        // hide a gap. Both must come from the same locked buffer.
        LogPage {
            instance: self.instance,
            clears: self.clears,
            sequence: self.sequence,
            retained: self.records.len(),
            items: self.records.iter().rev().take(limit).cloned().collect(),
        }
    }

    fn clear(&mut self) {
        self.records.clear();
        self.clears = self.clears.saturating_add(1);
        self.sequence = 0;
    }
}

fn buffer() -> &'static Mutex<LogBuffer> {
    static LOG_BUFFER: OnceLock<Mutex<LogBuffer>> = OnceLock::new();
    LOG_BUFFER.get_or_init(|| Mutex::new(LogBuffer::new()))
}

#[cfg(test)]
pub(crate) async fn test_log_guard() -> tokio::sync::MutexGuard<'static, ()> {
    static TEST_LOG_MUTEX: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    TEST_LOG_MUTEX
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

/// Records one recent log line. Called by the daemon's tracing layer.
pub fn record_log(level: impl Into<String>, message: impl Into<String>, debug: bool) {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);
    let mut buf = buffer().lock().unwrap_or_else(|poison| poison.into_inner());
    buf.push(LogRecord {
        timestamp,
        level: level.into(),
        message: truncate_message(message.into()),
        debug,
    });
}

/// Returns at most `limit` recent log records, newest first.
pub fn recent_logs(limit: usize) -> Vec<LogRecord> {
    recent_log_page(limit).items
}

pub(crate) fn recent_log_page(limit: usize) -> LogPage {
    buffer()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .page(limit)
}

/// The snapshot owns only the newest whole records that fit its JSON array.
pub(crate) fn snapshot_logs(limit: usize) -> Vec<LogRecord> {
    let buf = buffer().lock().unwrap_or_else(|poison| poison.into_inner());
    let mut logs = Vec::with_capacity(limit.min(buf.records.len()));
    let mut encoded_bytes = 2; // The empty array's brackets.
    for record in buf.records.iter().rev().take(limit) {
        let mut length = SnapshotLogWireLength(encoded_bytes + usize::from(!logs.is_empty()));
        if serde_json::to_writer(&mut length, record).is_err() {
            break;
        }
        encoded_bytes = length.0;
        logs.push(record.clone());
    }
    logs
}

struct SnapshotLogWireLength(usize);

impl io::Write for SnapshotLogWireLength {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .filter(|&length| length <= SNAPSHOT_LOGS_WIRE_BYTES)
            .ok_or_else(|| io::Error::other("snapshot log wire budget exhausted"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn truncate_message(mut message: String) -> String {
    if message.len() <= MAX_LOG_MESSAGE_BYTES {
        return message;
    }

    let mut truncate_at = MAX_LOG_MESSAGE_BYTES.saturating_sub(TRUNCATION_MARKER.len());
    while !message.is_char_boundary(truncate_at) {
        truncate_at -= 1;
    }
    message.truncate(truncate_at);
    message.push_str(TRUNCATION_MARKER);
    message
}

/// Clears the recent-log buffer.
pub fn clear_logs() {
    buffer()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_second_polls_distinguish_limits_eviction_and_restart() {
        let record = LogRecord {
            timestamp: 42,
            level: "info".into(),
            message: "sample".into(),
            debug: false,
        };
        let mut buffer = LogBuffer::new();
        buffer.push(record.clone());
        let first = buffer.page(1);
        buffer.push(record.clone());
        buffer.push(record.clone());
        let limited = buffer.page(1);
        assert_eq!(limited.instance, first.instance);
        assert_eq!(limited.sequence - first.sequence, 2);
        assert_eq!(limited.retained, 3);
        assert_eq!(limited.items.len(), 1);
        assert_eq!(limited.items[0].timestamp, first.items[0].timestamp);

        for _ in 0..=LOG_CAPACITY {
            buffer.push(record.clone());
        }
        let overflow = buffer.page(1);
        assert_eq!(overflow.instance, limited.instance);
        assert_eq!(overflow.clears, limited.clears);
        assert_eq!(overflow.retained, LOG_CAPACITY);
        assert_eq!(
            overflow.sequence - limited.sequence,
            LOG_CAPACITY as u64 + 1
        );

        let mut restarted = LogBuffer::new();
        restarted.push(record);
        let after = restarted.page(1);
        assert_ne!(after.instance, first.instance);
        assert_eq!(after.clears, first.clears);
        assert_eq!(after.sequence, first.sequence);
    }

    #[tokio::test]
    async fn records_caps_and_clears() {
        let _guard = test_log_guard().await;
        clear_logs();
        for index in 0..(LOG_CAPACITY + 10) {
            record_log("info", format!("line {index}"), false);
        }
        let logs = recent_logs(LOG_CAPACITY);
        assert_eq!(logs.len(), LOG_CAPACITY);
        // Newest first.
        assert_eq!(logs[0].message, format!("line {}", LOG_CAPACITY + 9));
        assert!(logs[0].timestamp > 0);
        clear_logs();
        assert!(recent_logs(LOG_CAPACITY).is_empty());
    }

    #[tokio::test]
    async fn limits_without_cloning_the_whole_buffer() {
        let _guard = test_log_guard().await;
        clear_logs();
        for index in 0..10 {
            record_log("info", format!("line {index}"), false);
        }

        let logs = recent_logs(2);
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].message, "line 9");
        assert_eq!(logs[1].message, "line 8");
        clear_logs();
    }

    #[tokio::test]
    async fn truncates_large_messages_on_a_unicode_boundary() {
        let _guard = test_log_guard().await;
        clear_logs();
        record_log("info", "é".repeat(MAX_LOG_MESSAGE_BYTES), false);

        let logs = recent_logs(1);
        assert_eq!(logs.len(), 1);
        assert!(logs[0].message.len() <= MAX_LOG_MESSAGE_BYTES);
        assert!(logs[0].message.ends_with(TRUNCATION_MARKER));
        clear_logs();
    }

    #[tokio::test]
    async fn accepts_concurrent_writers_without_exceeding_capacity() {
        let _guard = test_log_guard().await;
        clear_logs();
        std::thread::scope(|scope| {
            for worker in 0..8 {
                scope.spawn(move || {
                    for line in 0..400 {
                        record_log("debug", format!("worker={worker} line={line}"), true);
                    }
                });
            }
        });

        let logs = recent_logs(LOG_CAPACITY + 1);
        assert_eq!(logs.len(), LOG_CAPACITY);
        assert!(logs.iter().all(|record| record.debug));
        clear_logs();
    }
}
