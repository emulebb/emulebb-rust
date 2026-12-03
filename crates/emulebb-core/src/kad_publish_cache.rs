use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use emulebb_index::{KadLocalStore, metadata_from_publish_snapshot};
use emulebb_metadata::MetadataStore;
use tokio::sync::Mutex;

const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);

/// Cache dirtiness and write ordering survive network runtime replacement.
#[derive(Default)]
pub(super) struct KadPublishCacheWriter {
    dirty: AtomicBool,
    gate: parking_lot::Mutex<()>,
}

/// Fences cache admission for one network runtime.
#[derive(Default)]
pub(super) struct KadPublishCacheCheckpoint {
    sealed: AtomicBool,
    writer: Arc<KadPublishCacheWriter>,
}

impl KadPublishCacheCheckpoint {
    pub(super) fn new(writer: Arc<KadPublishCacheWriter>) -> Self {
        Self {
            sealed: AtomicBool::new(false),
            writer,
        }
    }

    // Packet handlers check and mark admission while holding the local store
    // lock. The final checkpoint seals admission under that same lock.
    pub(super) fn accepts_publications(&self) -> bool {
        !self.sealed.load(Ordering::Acquire)
    }

    pub(super) fn mark_dirty(&self) {
        self.writer.dirty.store(true, Ordering::Release);
    }

    pub(super) async fn run(
        self: Arc<Self>,
        local_store: Arc<Mutex<KadLocalStore>>,
        metadata_store: MetadataStore,
        shutdown: Arc<AtomicBool>,
    ) {
        let mut interval = tokio::time::interval(CHECKPOINT_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            if shutdown.load(Ordering::Acquire) || !self.accepts_publications() {
                return;
            }
            if self.writer.dirty.load(Ordering::Acquire)
                && let Err(error) = self.flush(&local_store, &metadata_store, false).await
            {
                tracing::warn!(%error, "Kad publish cache checkpoint failed");
            }
        }
    }

    pub(super) async fn finish(
        self: &Arc<Self>,
        local_store: &Arc<Mutex<KadLocalStore>>,
        metadata_store: &MetadataStore,
    ) -> Result<()> {
        self.flush(local_store, metadata_store, true).await
    }

    async fn flush(
        self: &Arc<Self>,
        local_store: &Arc<Mutex<KadLocalStore>>,
        metadata_store: &MetadataStore,
        seal: bool,
    ) -> Result<()> {
        let checkpoint = Arc::clone(self);
        let local_store = Arc::clone(local_store);
        let metadata_store = metadata_store.clone();
        tokio::task::spawn_blocking(move || {
            // WHY: An aborted network task may leave its blocking write running.
            // Serialize through the write itself so a final flush cannot overtake it.
            let _writer = checkpoint.writer.gate.lock();
            let snapshot = {
                let mut store = local_store.blocking_lock();
                if seal {
                    checkpoint.sealed.store(true, Ordering::Release);
                }
                if !checkpoint.writer.dirty.swap(false, Ordering::AcqRel) {
                    return Ok(());
                }
                store.publish_snapshot(Utc::now())
            };
            let result = metadata_from_publish_snapshot(&snapshot)
                .and_then(|cache| metadata_store.replace_kad_publish_cache(&cache));
            if result.is_err() {
                checkpoint.mark_dirty();
            }
            result
        })
        .await?
    }
}
