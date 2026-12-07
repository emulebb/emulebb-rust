use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::Result;
use emulebb_index::{KadLocalStore, KadPublishReconcileBounds, KadPublishReconcileCursor};
use emulebb_metadata::MetadataKadPublishFamily;
use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::persistence_owner::{KadPublishCacheWork, PersistenceOwner};

const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
const RECONCILIATION_CONTINUATION_DELAY: Duration = Duration::from_millis(250);
const MAX_BATCHES_PER_CHECKPOINT: usize = 8;

/// Cache writes remain serialized across network runtime replacement.
#[derive(Default)]
pub(super) struct KadPublishCacheWriter {
    reconciliation: Mutex<Option<Reconciliation>>,
}

#[derive(Clone, Copy)]
enum Reconciliation {
    Begin {
        bounds: KadPublishReconcileBounds,
    },
    Mark {
        cursor: KadPublishReconcileCursor,
        bounds: KadPublishReconcileBounds,
    },
    Prune {
        family: MetadataKadPublishFamily,
        after_id: i64,
    },
    Finish,
}

impl Reconciliation {
    async fn advance(
        self,
        local_store: &Mutex<KadLocalStore>,
        persistence: &PersistenceOwner,
        seal: bool,
    ) -> Result<Option<Self>> {
        match self {
            Self::Begin { bounds } => {
                persistence
                    .persist_kad_publish_cache(&KadPublishCacheWork::BeginReconciliation, seal)
                    .await?;
                Ok(Some(Self::Mark {
                    cursor: KadPublishReconcileCursor::Keyword(None),
                    bounds,
                }))
            }
            Self::Mark { cursor, bounds } => {
                let page = local_store
                    .lock()
                    .await
                    .publish_reconciliation_page(cursor, bounds)?;
                if !page.changes.is_empty() {
                    persistence
                        .persist_kad_publish_cache(
                            &KadPublishCacheWork::MarkPage(page.changes),
                            seal,
                        )
                        .await?;
                }
                Ok(Some(page.next.map_or(
                    Self::Prune {
                        family: MetadataKadPublishFamily::Keyword,
                        after_id: i64::MIN,
                    },
                    |cursor| Self::Mark { cursor, bounds },
                )))
            }
            Self::Prune { family, after_id } => {
                let next = persistence
                    .persist_kad_publish_cache(
                        &KadPublishCacheWork::PrunePage { family, after_id },
                        seal,
                    )
                    .await?;
                Ok(Some(if let Some(after_id) = next {
                    Self::Prune { family, after_id }
                } else {
                    match family {
                        MetadataKadPublishFamily::Keyword => Self::Prune {
                            family: MetadataKadPublishFamily::Source,
                            after_id: i64::MIN,
                        },
                        MetadataKadPublishFamily::Source => Self::Prune {
                            family: MetadataKadPublishFamily::Note,
                            after_id: i64::MIN,
                        },
                        MetadataKadPublishFamily::Note => Self::Finish,
                    }
                }))
            }
            Self::Finish => {
                persistence
                    .persist_kad_publish_cache(&KadPublishCacheWork::FinishReconciliation, seal)
                    .await?;
                Ok(None)
            }
        }
    }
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
        persistence: Arc<PersistenceOwner>,
        shutdown: Arc<AtomicBool>,
    ) {
        let mut interval = tokio::time::interval(CHECKPOINT_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        let mut continuing_reconciliation = false;
        loop {
            if continuing_reconciliation {
                tokio::time::sleep(RECONCILIATION_CONTINUATION_DELAY).await;
            } else {
                interval.tick().await;
            }
            if shutdown.load(Ordering::Acquire) || !self.accepts_publications() {
                return;
            }
            continuing_reconciliation = match self.flush(&local_store, &persistence, false).await {
                Ok(continuing) => continuing,
                Err(error) => {
                    tracing::warn!(%error, "Kad publish cache checkpoint failed");
                    false
                }
            };
        }
    }

    pub(super) async fn finish(
        self: &Arc<Self>,
        local_store: &Arc<Mutex<KadLocalStore>>,
        persistence: &Arc<PersistenceOwner>,
    ) -> Result<()> {
        self.flush(local_store, persistence, true).await.map(|_| ())
    }

    async fn flush(
        self: &Arc<Self>,
        local_store: &Arc<Mutex<KadLocalStore>>,
        persistence: &Arc<PersistenceOwner>,
        seal: bool,
    ) -> Result<bool> {
        let checkpoint = Arc::clone(self);
        let local_store = Arc::clone(local_store);
        let persistence = Arc::clone(persistence);
        // WHY: A retired network task can be aborted while SQLite still owns its
        // batch. Keep serialization and retry ownership in this task until it resolves.
        tokio::spawn(async move {
            let mut reconciliation = checkpoint.writer.reconciliation.lock().await;
            persistence.check_coherent_state()?;
            if seal {
                let mut store = local_store.lock().await;
                checkpoint.sealed.store(true, Ordering::Release);
                store.expire_publish_cache_at(OffsetDateTime::now_utc());
            }
            let mut written = 0;
            while seal || written < MAX_BATCHES_PER_CHECKPOINT {
                // Finish an active pass before consuming another overflow signal.
                // Repeated saturation must not restart the scan at its first page.
                if reconciliation.is_none() {
                    let mut store = local_store.lock().await;
                    if store.take_publish_cache_reconciliation_request() {
                        // Use the same cutoff for the scan and the resumed journal.
                        let bounds = store.publish_reconciliation_bounds(OffsetDateTime::now_utc());
                        *reconciliation = Some(Reconciliation::Begin { bounds });
                    }
                }
                if let Some(step) = *reconciliation {
                    *reconciliation = step.advance(&local_store, &persistence, seal).await?;
                } else {
                    let Some(batch) = local_store.lock().await.take_publish_cache_delta() else {
                        return Ok(false);
                    };
                    let work = KadPublishCacheWork::Delta(Arc::clone(&batch));
                    if let Err(error) = persistence.persist_kad_publish_cache(&work, seal).await {
                        local_store.lock().await.retry_publish_cache_delta(&batch);
                        return Err(error.into());
                    }
                }
                written += 1;
            }
            Ok(reconciliation.is_some())
        })
        .await?
    }
}
