use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use emulebb_index::{KadLocalStore, KadPublishCacheWrite, metadata_from_publish_snapshot};
use emulebb_metadata::MetadataStore;
use tokio::sync::Mutex;

use crate::persistence_owner::PersistenceOwner;

const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
const MAX_BATCHES_PER_CHECKPOINT: usize = 8;

/// Cache writes remain serialized across network runtime replacement.
#[derive(Default)]
pub(super) struct KadPublishCacheWriter {
    gate: Mutex<()>,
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

    // Packet handlers check admission while holding the local store
    // lock. The final checkpoint seals admission under that same lock.
    pub(super) fn accepts_publications(&self) -> bool {
        !self.sealed.load(Ordering::Acquire)
    }

    pub(super) async fn run(
        self: Arc<Self>,
        local_store: Arc<Mutex<KadLocalStore>>,
        metadata_store: MetadataStore,
        persistence: Arc<PersistenceOwner>,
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
            if let Err(error) = self
                .flush(&local_store, &metadata_store, &persistence, false)
                .await
            {
                tracing::warn!(%error, "Kad publish cache checkpoint failed");
            }
        }
    }

    pub(super) async fn finish(
        self: &Arc<Self>,
        local_store: &Arc<Mutex<KadLocalStore>>,
        metadata_store: &MetadataStore,
        persistence: &Arc<PersistenceOwner>,
    ) -> Result<()> {
        self.flush(local_store, metadata_store, persistence, true)
            .await
    }

    async fn flush(
        self: &Arc<Self>,
        local_store: &Arc<Mutex<KadLocalStore>>,
        metadata_store: &MetadataStore,
        persistence: &Arc<PersistenceOwner>,
        seal: bool,
    ) -> Result<()> {
        let checkpoint = Arc::clone(self);
        let local_store = Arc::clone(local_store);
        let metadata_store = metadata_store.clone();
        let persistence = Arc::clone(persistence);
        // WHY: A retired network task can be aborted while SQLite still owns its
        // batch. Keep serialization and retry ownership in this task until it resolves.
        tokio::spawn(async move {
            let _writer = checkpoint.writer.gate.lock().await;
            persistence.check_coherent_state()?;
            if seal {
                let mut store = local_store.lock().await;
                checkpoint.sealed.store(true, Ordering::Release);
                store.expire_publish_cache_at(Utc::now());
            }
            let mut written = 0;
            while seal || written < MAX_BATCHES_PER_CHECKPOINT {
                let write = local_store
                    .lock()
                    .await
                    .take_publish_cache_write(Utc::now());
                let Some(write) = write else {
                    return Ok(());
                };
                match write {
                    KadPublishCacheWrite::Delta(batch) => {
                        if let Err(error) =
                            persistence.persist_kad_publish_delta(&batch, seal).await
                        {
                            local_store.lock().await.retry_publish_cache_delta(&batch);
                            return Err(error.into());
                        }
                    }
                    KadPublishCacheWrite::Reconcile(snapshot) => {
                        let metadata_store = metadata_store.clone();
                        let persistence = Arc::clone(&persistence);
                        let result = tokio::task::spawn_blocking(move || {
                            let cache = metadata_from_publish_snapshot(&snapshot)?;
                            persistence.check_coherent_state()?;
                            metadata_store.replace_kad_publish_cache(&cache)
                        })
                        .await
                        .map_err(anyhow::Error::from)
                        .and_then(|result| result);
                        if let Err(error) = result {
                            local_store.lock().await.reconcile_publish_cache();
                            return Err(error);
                        }
                    }
                }
                written += 1;
            }
            Ok(())
        })
        .await?
    }
}
