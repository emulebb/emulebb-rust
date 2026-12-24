//! Packet producers only enqueue. The file owner serializes, rotates, and
//! publishes a health snapshot without holding the admission lock during I/O.

use std::{
    collections::VecDeque,
    io,
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde_json::Value;
use tracing::warn;
use uuid::Uuid;

use super::{
    CapturedEvent, DiagWriterHealth, RetryingEventWriter, WriterConfig, uninitialized_health,
};

const MAX_PENDING: usize = 512;
const BYTE_BUDGET: usize = 4 * 1024 * 1024;

struct State {
    pending: VecDeque<(CapturedEvent, usize)>,
    outstanding: usize,
    charged: usize,
    closed: bool,
    drops: u64,
    health: DiagWriterHealth,
    directory: Option<PathBuf>,
}

struct Queue {
    state: Mutex<State>,
    ready: Condvar,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn next(&self) -> Option<(CapturedEvent, usize)> {
        let mut state = self.lock();
        loop {
            if let Some(item) = state.pending.pop_front() {
                return Some(item);
            }
            if state.closed {
                return None;
            }
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    fn write_until_closed(
        &self,
        mut config: impl FnMut() -> Result<Option<WriterConfig>, String>,
    ) -> io::Result<()> {
        let mut writer = RetryingEventWriter::default();
        let mut last_warning: Option<Instant> = None;
        let mut reported = 0;
        while let Some((event, charge)) = self.next() {
            writer.emit_with_config_provider(
                &mut config,
                || (Uuid::new_v4().simple().to_string(), std::process::id()),
                &event,
            );
            drop(event);
            let health = writer.health();
            let drops = {
                let mut state = self.lock();
                state.charged -= charge;
                state.outstanding -= 1;
                state.health = health;
                if state.directory.is_none() {
                    state.directory = writer
                        .last_configuration
                        .as_ref()
                        .map(|cfg| cfg.directory.clone());
                }
                state.drops
            };
            // Only the writer logs pressure. A blocked diagnostic volume can
            // never redirect a warning per dropped packet into regular logging.
            if drops > reported
                && last_warning.is_none_or(|at| at.elapsed() >= Duration::from_secs(60))
            {
                warn!(
                    queue_drops = drops,
                    "packet diagnostics queue reached its limit"
                );
                reported = drops;
                last_warning = Some(Instant::now());
            }
        }
        if let Some(active) = &mut writer.writer {
            use std::io::Write;
            if let Err(error) = active.active_file.flush() {
                active.record_writer_fault("flush", &error);
                self.lock().health = writer.health();
                return Err(error);
            }
        }
        Ok(())
    }
}

/// One slot for the CLI lifetime. An initialized empty slot means shutdown
/// won the race with the first producer and no worker may be started.
pub(super) struct WriterSlot(OnceLock<Option<PacketWriter>>);

impl WriterSlot {
    pub(super) const fn new() -> Self {
        Self(OnceLock::new())
    }

    pub(super) fn get(&self) -> Option<&PacketWriter> {
        self.0.get().and_then(Option::as_ref)
    }

    pub(super) fn get_or_start(
        &self,
        start: impl FnOnce() -> PacketWriter,
    ) -> Option<&PacketWriter> {
        self.0.get_or_init(|| Some(start())).as_ref()
    }

    pub(super) fn shutdown(&self) -> io::Result<()> {
        // WHY: get() returns None during initialization. Sealing through the
        // same OnceLock also waits for an in-progress start before joining.
        match self.0.get_or_init(|| None) {
            Some(writer) => writer.shutdown(),
            None => Ok(()),
        }
    }
}

pub(super) struct PacketWriter {
    queue: Arc<Queue>,
    worker: Mutex<Option<JoinHandle<io::Result<()>>>>,
}

impl PacketWriter {
    pub(super) fn start() -> Self {
        Self::with_config(WriterConfig::from_environment)
    }

    fn with_config(
        config: impl FnMut() -> Result<Option<WriterConfig>, String> + Send + 'static,
    ) -> Self {
        let queue = Arc::new(Queue {
            state: Mutex::new(State {
                pending: VecDeque::with_capacity(MAX_PENDING),
                outstanding: 0,
                charged: 0,
                closed: false,
                drops: 0,
                health: uninitialized_health(),
                directory: None,
            }),
            ready: Condvar::new(),
        });
        let owner = Arc::clone(&queue);
        let handle = thread::Builder::new()
            .name("packet-diagnostics".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    owner.write_until_closed(config)
                }));
                result.unwrap_or_else(|_| {
                    // A lost worker must never leave producers filling an undrainable queue.
                    let mut state = owner.lock();
                    state.closed = true;
                    state.health.writer_io_faulted = true;
                    state.health.writer_fault_drops = state
                        .health
                        .writer_fault_drops
                        .saturating_add(state.outstanding as u64);
                    state.health.dropped_events = state
                        .health
                        .dropped_events
                        .saturating_add(state.outstanding as u64);
                    let abandoned = std::mem::take(&mut state.pending);
                    state.charged = 0;
                    state.outstanding = 0;
                    drop(state);
                    drop(abandoned);
                    Err(io::Error::other("packet diagnostic writer stopped"))
                })
            });
        if let Err(error) = &handle {
            let mut state = queue.lock();
            state.closed = true;
            state.health.initialization_failure =
                Some(format!("writerThreadUnavailable:{}", error.kind()));
        }
        Self {
            queue,
            worker: Mutex::new(handle.ok()),
        }
    }

    pub(super) fn admit(&self, event: CapturedEvent) -> bool {
        let charge = event_charge(&event);
        let mut state = self.queue.lock();
        if state.closed || state.outstanding >= MAX_PENDING || charge > BYTE_BUDGET - state.charged
        {
            state.drops = state.drops.saturating_add(1);
            return false;
        }
        state.charged += charge;
        state.outstanding += 1;
        state.pending.push_back((event, charge));
        self.queue.ready.notify_one();
        true
    }

    pub(super) fn directory(&self) -> Option<PathBuf> {
        self.queue.lock().directory.clone()
    }

    pub(super) fn health(&self) -> DiagWriterHealth {
        let state = self.queue.lock();
        let mut health = state.health.clone();
        health.dropped_events = health.dropped_events.saturating_add(state.drops);
        health
    }

    pub(super) fn shutdown(&self) -> io::Result<()> {
        self.queue.lock().closed = true;
        self.queue.ready.notify_one();
        let mut worker = self
            .worker
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(handle) = worker.take() {
            handle
                .join()
                .map_err(|_| io::Error::other("packet diagnostic writer panicked"))??;
        }
        Ok(())
    }
}

// WHY: A count alone would let a few large packet dumps retain the entire
// budget. Charge owned string and array capacities plus a conservative map
// allowance. Stop inspecting as soon as an event cannot be admitted.
fn event_charge(event: &CapturedEvent) -> usize {
    let mut remaining = BYTE_BUDGET - size_of::<CapturedEvent>();
    if charge_value(&event.keys, &mut remaining, 0).is_some()
        && charge_value(&event.body, &mut remaining, 0).is_some()
    {
        BYTE_BUDGET - remaining
    } else {
        BYTE_BUDGET + 1
    }
}

fn charge_value(value: &Value, left: &mut usize, depth: usize) -> Option<()> {
    if depth > 32 {
        return None;
    }
    match value {
        Value::String(text) => *left = left.checked_sub(text.capacity())?,
        Value::Array(items) => {
            *left = left.checked_sub(items.capacity().checked_mul(size_of::<Value>())?)?;
            for item in items {
                charge_value(item, left, depth + 1)?;
            }
        }
        Value::Object(fields) if !fields.is_empty() => {
            *left = left
                .checked_sub(1024)?
                .checked_sub(fields.len().checked_mul(256)?)?;
            for (name, item) in fields {
                *left = left.checked_sub(name.capacity())?;
                charge_value(item, left, depth + 1)?;
            }
        }
        _ => {}
    }
    Some(())
}

#[cfg(test)]
mod tests;
