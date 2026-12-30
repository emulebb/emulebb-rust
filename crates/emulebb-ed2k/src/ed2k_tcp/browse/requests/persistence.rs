use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use emulebb_metadata::{
    MetadataStore, PeerBrowseAttempt, PeerBrowseSnapshot, PeerBrowseSnapshotRow,
};
use tokio::{runtime::Handle, sync::Semaphore};

use super::*;
use crate::ban_store::BanStore;

const SECONDS_PER_DAY: i64 = 86_400;
const AUTO_CONCURRENT: usize = 2;
const AUTO_STARTS_PER_MINUTE: usize = 6;
const AUTO_WINDOW: Duration = Duration::from_secs(60);

pub(super) struct BrowsePersistence {
    store: MetadataStore,
    bans: Arc<BanStore>,
    automatic_days: AtomicU32,
    observations: Arc<Semaphore>,
    snapshots: Arc<Semaphore>,
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl PeerBrowseRegistry {
    pub(crate) fn with_store(store: MetadataStore, bans: Arc<BanStore>) -> Self {
        Self {
            persistence: Some(Arc::new(BrowsePersistence {
                store,
                bans,
                automatic_days: AtomicU32::new(0),
                observations: Arc::new(Semaphore::new(64)),
                snapshots: Arc::new(Semaphore::new(1)),
            })),
            ..Self::default()
        }
    }

    pub fn set_auto_browse(&self, enabled: bool, interval_days: u32) {
        if let Some(persistence) = &self.persistence {
            persistence
                .automatic_days
                .store(if enabled { interval_days } else { 0 }, Ordering::Release);
        }
    }

    pub fn has_peer_session(&self, hash: [u8; 16], endpoint: SocketAddr) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.connection_for(Some(hash), endpoint).is_some())
    }

    fn queue_auto_browse(&self, connection: u64, observed_days: u32) -> Result<()> {
        let persistence = self
            .persistence
            .as_ref()
            .context("browse persistence unavailable")?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("browse registry unavailable"))?;
        if persistence.automatic_days.load(Ordering::Acquire) != observed_days {
            return Ok(());
        }
        let now = Instant::now();
        state.expire(now);
        while state
            .auto_starts
            .front()
            .is_some_and(|start| now.duration_since(*start) >= AUTO_WINDOW)
        {
            state.auto_starts.pop_front();
        }
        if state.auto_starts.len() >= AUTO_STARTS_PER_MINUTE
            || state.searches.len() >= MAX_SEARCHES - AUTO_CONCURRENT
            || state
                .searches
                .values()
                .filter(|record| record.automatic && record.status == PeerBrowseStatus::Pending)
                .count()
                >= AUTO_CONCURRENT
        {
            return Ok(());
        }
        let Some(conn) = state.connections.get(&connection) else {
            return Ok(());
        };
        let peer = conn.peer;
        let SocketAddr::V4(endpoint) = peer.endpoint else {
            return Ok(());
        };
        if !conn.allows
            || conn.abandoned
            || conn.pending.is_some()
            || persistence
                .bans
                .is_banned(Some(*endpoint.ip()), peer.hash.as_ref())
            || state.searches.values().any(|r| {
                r.status == PeerBrowseStatus::Pending
                    && (r.peer.hash == peer.hash || r.matches_peer(peer.hash, peer.endpoint))
            })
        {
            return Ok(());
        }
        let search = state.new_search(peer, Phase::Queued, now)?;
        state
            .searches
            .get_mut(&search)
            .expect("new browse")
            .automatic = true;
        state.attach_search(search, connection);
        state.auto_starts.push_back(now);
        Ok(())
    }
}

impl PeerBrowseSession {
    pub(crate) fn observe_connected(&self, direct_route: bool) {
        let Some(persistence) = self.registry.persistence.clone() else {
            return;
        };
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let Some(peer) = self.registry.state.lock().ok().and_then(|mut state| {
            let conn = state.connections.get_mut(&self.id)?;
            conn.direct_route = direct_route;
            Some(conn.peer)
        }) else {
            return;
        };
        let (Some(hash), SocketAddr::V4(endpoint)) = (peer.hash, peer.endpoint) else {
            return;
        };
        let Ok(permit) = Arc::clone(&persistence.observations).try_acquire_owned() else {
            return;
        };
        let registry = self.registry.clone();
        let id = self.id;
        let days = persistence.automatic_days.load(Ordering::Acquire);
        // Preserve connection order even when the blocking pool queues this write.
        let now = unix_seconds();
        runtime.spawn_blocking(move || {
            let _permit = permit;
            let observed = persistence
                .store
                .observe_browse_peer(hash, endpoint, direct_route, now);
            let Ok(peer_id) = observed else {
                tracing::warn!("failed to record a peer browse session");
                return;
            };
            if days != 0
                && persistence.store.known_peer(peer_id, now).is_ok_and(|row| {
                    row.is_some_and(|row| {
                        row.last_browse_at_s
                            .is_none_or(|at| now - at >= i64::from(days) * SECONDS_PER_DAY)
                    })
                })
            {
                let _ = registry.queue_auto_browse(id, days);
            }
        });
    }
}

impl PeerBrowseRegistry {
    fn completed_snapshot_chunks(&self, id: u64) -> Option<VecDeque<Arc<[PeerBrowseResult]>>> {
        let state = self.state.lock().ok()?;
        let record = state.searches.get(&id)?;
        (record.status == PeerBrowseStatus::Complete).then(|| record.chunks.clone())
    }

    pub(super) async fn prepare_persistent_dispatch(&self, connection_id: u64, id: u64) -> bool {
        let Some(persistence) = self.persistence.clone() else {
            return true;
        };
        let Some((peer, automatic, direct)) = self.state.lock().ok().and_then(|state| {
            let record = state.searches.get(&id)?;
            let conn = state.connections.get(&connection_id)?;
            (conn.pending == Some(id) && conn.allows).then_some((
                conn.peer,
                record.automatic,
                conn.direct_route,
            ))
        }) else {
            return true;
        };
        let (Some(hash), SocketAddr::V4(endpoint)) = (peer.hash, peer.endpoint) else {
            return !automatic;
        };
        let storage = persistence.clone();
        let admission = tokio::task::spawn_blocking(move || {
            let days = storage.automatic_days.load(Ordering::Acquire);
            if automatic && (days == 0 || storage.bans.is_banned(Some(*endpoint.ip()), Some(&hash)))
            {
                return Ok(None);
            }
            let now = unix_seconds();
            if !automatic {
                storage
                    .store
                    .observe_browse_peer(hash, endpoint, direct, now)?;
            }
            storage.store.begin_peer_browse(
                hash,
                endpoint,
                now,
                automatic.then_some(i64::from(days) * SECONDS_PER_DAY),
            )
        })
        .await;
        match admission {
            Ok(Ok(Some(attempt))) => {
                if let Ok(mut state) = self.state.lock()
                    && let Some(record) = state.searches.get_mut(&id)
                {
                    record.persisting = true;
                }
                tokio::spawn(save_on_completion(self.clone(), persistence, id, attempt));
                true
            }
            _ if automatic => {
                if let Ok(mut state) = self.state.lock() {
                    state.finish(id, PeerBrowseStatus::Disconnected, Instant::now());
                }
                false
            }
            _ => {
                tracing::warn!("could not record a manual peer browse attempt");
                true
            }
        }
    }
}

async fn save_on_completion(
    registry: PeerBrowseRegistry,
    persistence: Arc<BrowsePersistence>,
    id: u64,
    attempt: PeerBrowseAttempt,
) {
    let status = loop {
        let status = registry
            .state
            .lock()
            .ok()
            .and_then(|mut state| {
                state.expire(Instant::now());
                state.searches.get(&id).map(|record| record.status)
            })
            .unwrap_or(PeerBrowseStatus::Disconnected);
        if status != PeerBrowseStatus::Pending {
            break status;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let Ok(permit) = Arc::clone(&persistence.snapshots).acquire_owned().await else {
        return;
    };
    let store = persistence.store.clone();
    let read_registry = registry.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let chunks = if status == PeerBrowseStatus::Complete {
            read_registry.completed_snapshot_chunks(id)
        } else {
            None
        };
        let snapshot = chunks.as_ref().and_then(|chunks| {
            PeerBrowseSnapshot::prepare(chunks.iter().flat_map(|chunk| chunk.iter()).map(|row| {
                PeerBrowseSnapshotRow {
                    directory: row.directory.as_deref(),
                    file_hash: row.file.file_hash.0,
                    display_name: &row.file.display_name,
                    size_bytes: row.file.file_size,
                    metadata: row.file.metadata.as_deref(),
                }
            }))
        });
        if chunks.is_some() && snapshot.is_none() {
            tracing::warn!("completed peer browse could not be retained as a saved snapshot");
        }
        // Completion belongs to the wire attempt even when its result cannot be saved.
        store.finish_peer_browse(attempt, status, unix_seconds(), snapshot)
    })
    .await;
    if let Ok(mut state) = registry.state.lock()
        && let Some(record) = state.searches.get_mut(&id)
    {
        record.persisting = false;
    }
    if !matches!(result, Ok(Ok(()))) {
        tracing::warn!("could not save peer browse outcome");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_snapshot_rows_are_prepared_without_the_registry_lock() {
        let registry = PeerBrowseRegistry::default();
        let endpoint = "192.0.2.1:4662".parse().unwrap();
        let search = {
            let mut state = registry.state.lock().unwrap();
            let now = Instant::now();
            let search = state
                .new_search(
                    Peer {
                        hash: Some([1; 16]),
                        endpoint,
                    },
                    Phase::Directories,
                    now,
                )
                .unwrap();
            let directory: Arc<str> = "Library".into();
            let rows = [1, 2].map(|number| PeerBrowseResult {
                directory: Some(directory.clone()),
                file: PeerBrowseFile {
                    file_hash: emulebb_kad_proto::Ed2kHash([number; 16]),
                    display_name: format!("Sample-{number}.bin"),
                    file_size: 10,
                    metadata: None,
                },
            });
            state
                .searches
                .get_mut(&search)
                .unwrap()
                .chunks
                .push_back(Vec::from(rows).into());
            state.finish(search, PeerBrowseStatus::Complete, now);
            search
        };
        let chunks = registry.completed_snapshot_chunks(search).unwrap();
        assert!(Arc::ptr_eq(
            chunks.front().unwrap()[0].directory.as_ref().unwrap(),
            chunks.front().unwrap()[1].directory.as_ref().unwrap(),
        ));
        let snapshot =
            PeerBrowseSnapshot::prepare(chunks.iter().flat_map(|chunk| chunk.iter()).map(|row| {
                assert!(registry.state.try_lock().is_ok());
                PeerBrowseSnapshotRow {
                    directory: row.directory.as_deref(),
                    file_hash: row.file.file_hash.0,
                    display_name: &row.file.display_name,
                    size_bytes: row.file.file_size,
                    metadata: row.file.metadata.as_deref(),
                }
            }));
        assert!(snapshot.is_some());
    }

    #[test]
    #[ignore = "controlled known-peer admission burst on a paused blocking pool"]
    fn known_peer_retention_observation_admission_is_bounded() {
        let store = MetadataStore::in_memory().unwrap();
        let registry = PeerBrowseRegistry::with_store(store.clone(), Arc::new(BanStore::new()));
        let permits = &registry.persistence.as_ref().unwrap().observations;
        let capacity = permits.available_permits();
        assert_eq!(capacity, 64);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (resume, paused) = std::sync::mpsc::channel();
        let (started, ready) = std::sync::mpsc::channel();
        let gate = runtime.spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = paused.recv();
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        runtime.block_on(async {
            let mut sessions = Vec::new();
            for index in 1..=96u8 {
                let endpoint = format!("192.0.2.{index}:4662").parse().unwrap();
                let session = registry
                    .register([index; 16], endpoint, true, false, Ed2kStringEncoding::Utf8)
                    .unwrap();
                session.observe_connected(true);
                sessions.push(session);
            }
            assert_eq!(permits.available_permits(), 0);
            resume.send(()).unwrap();
            gate.await.unwrap();
            let _drained = tokio::time::timeout(
                Duration::from_secs(10),
                permits.acquire_many(capacity as u32),
            )
            .await
            .unwrap()
            .unwrap();
            let rows = store
                .list_known_peers(unix_seconds(), None, 100, None)
                .unwrap();
            assert_eq!(rows.len(), capacity);
            assert!(rows.iter().all(|row| row.direct_route));
            eprintln!(
                "known-peer-burst submitted={} admitted={} admission_misses={}",
                sessions.len(),
                rows.len(),
                sessions.len() - rows.len()
            );
        });
    }

    #[tokio::test]
    async fn automatic_browse_only_occurs_on_future_capable_connections() {
        let root = tempfile::tempdir().unwrap();
        let store = MetadataStore::open(root.path().join("metadata.db")).unwrap();
        let registry = PeerBrowseRegistry::with_store(store.clone(), Arc::new(BanStore::new()));
        let endpoint: SocketAddr = "192.0.2.1:4662".parse().unwrap();
        let strings = Ed2kStringEncoding::from_unicode_support(true);
        let mut previous = registry
            .register([1; 16], endpoint, true, false, strings)
            .unwrap();
        previous.observe_connected(true);
        registry.set_auto_browse(true, 7);
        assert!(
            tokio::time::timeout(Duration::from_millis(60), previous.recv())
                .await
                .is_err()
        );

        let mut next = registry
            .register([2; 16], endpoint, true, false, strings)
            .unwrap();
        next.observe_connected(true);
        let frame = tokio::time::timeout(Duration::from_secs(5), next.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame[5], OP_ASKSHAREDFILES);
        assert!(
            next.handle_reply_async(OP_ASKSHAREDFILESANSWER, vec![0; 4])
                .await
                .is_none()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let peers = store
                    .list_known_peers(unix_seconds(), None, 2, Some([2; 16]))
                    .unwrap();
                if peers.first().is_some_and(|peer| peer.saved_at_s.is_some()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        drop(next);
        let mut reconnected = registry
            .register([2; 16], endpoint, true, false, strings)
            .unwrap();
        reconnected.observe_connected(true);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), reconnected.recv())
                .await
                .is_err()
        );
    }
}
