//! Authenticated, read-only storage capacity for the diagnostics screen.

use crate::{ErrorCode, RestState, envelope::api_error};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emulebb_core::{
    LocalMutationError, RetainedRead, StorageCapacity, StoragePaths, normal_path_display,
};
use emulebb_diagnostics::{PROFILE_LOG_DIRECTORY_NAME, configured_writer_directory};
use emulebb_metadata::MetadataStorageInventory;
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout_at},
};

const PROBE_DEADLINE: Duration = Duration::from_secs(8);
const MAX_PROBE_WORKERS: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum RoleKind {
    Profile,
    Temp,
    Incoming,
    Shared,
    CategoryTemp,
    CategoryIncoming,
    WebUi,
    Diagnostics,
}

#[derive(PartialEq, Eq, Serialize)]
struct Role {
    kind: RoleKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    path: Option<String>,
    display_path: String,
    roles: Vec<Role>,
    total_bytes: Option<u64>,
    available_bytes: Option<u64>,
}

impl Location {
    fn new(path: &Path, roles: Vec<Role>) -> Self {
        Self {
            path: path.to_str().map(str::to_owned),
            display_path: normal_path_display(path),
            roles,
            total_bytes: None,
            available_bytes: None,
        }
    }
}

#[derive(Serialize)]
struct Storage {
    locations: Vec<Location>,
}

fn directory_roles(
    paths: StoragePaths,
    web_root: Option<PathBuf>,
    writer_directory: Option<PathBuf>,
) -> (
    BTreeMap<PathBuf, Vec<Role>>,
    RetainedRead<MetadataStorageInventory>,
) {
    let mut directories = BTreeMap::<_, Vec<Role>>::new();
    let mut add = |path, kind, name| {
        let roles = directories.entry(path).or_default();
        let role = Role { kind, name };
        if !roles.contains(&role) {
            roles.push(role);
        }
    };
    add(
        paths.profile.join(PROFILE_LOG_DIRECTORY_NAME),
        RoleKind::Diagnostics,
        Some("Logs".into()),
    );
    add(paths.profile, RoleKind::Profile, None);
    add(paths.temp, RoleKind::Temp, None);
    for path in &paths.retained.temp {
        add(path.clone(), RoleKind::Temp, None);
    }
    add(paths.incoming, RoleKind::Incoming, None);
    for path in &paths.retained.incoming {
        add(path.clone(), RoleKind::Incoming, None);
    }
    for category in &paths.retained.categories {
        if let Some(path) = &category.temp {
            add(
                path.clone(),
                RoleKind::CategoryTemp,
                Some(category.name.clone()),
            );
        }
        if let Some(path) = &category.incoming {
            add(
                path.clone(),
                RoleKind::CategoryIncoming,
                Some(category.name.clone()),
            );
        }
    }
    for path in &paths.retained.shared {
        add(path.clone(), RoleKind::Shared, None);
    }
    if let Some(path) = web_root {
        add(path, RoleKind::WebUi, None);
    }
    if let Some(path) = writer_directory {
        add(path, RoleKind::Diagnostics, Some("Event logs".into()));
    }
    (directories, paths.retained)
}

struct StorageProbe {
    report: Storage,
    results: mpsc::UnboundedReceiver<(usize, StorageCapacity)>,
    workers: JoinSet<()>,
    // A detached native call retains its own path, but the request owns the queue.
    _pending: Arc<Mutex<VecDeque<(usize, PathBuf)>>>,
}

#[derive(Debug)]
pub(crate) struct StorageProbePool {
    request: Semaphore,
    workers: Arc<Semaphore>,
    in_flight: Mutex<HashSet<PathBuf>>,
}

impl Default for StorageProbePool {
    fn default() -> Self {
        Self {
            request: Semaphore::new(1),
            workers: Arc::new(Semaphore::new(MAX_PROBE_WORKERS)),
            in_flight: Mutex::new(HashSet::new()),
        }
    }
}

struct StoragePathProbe<'a> {
    pool: &'a StorageProbePool,
    path: PathBuf,
}

impl StorageProbePool {
    fn begin_path(&self, path: PathBuf) -> Option<StoragePathProbe<'_>> {
        let inserted = self.in_flight.lock().unwrap().insert(path.clone());
        inserted.then(|| StoragePathProbe { pool: self, path })
    }
}

impl Drop for StoragePathProbe<'_> {
    fn drop(&mut self) {
        self.pool.in_flight.lock().unwrap().remove(&self.path);
    }
}

impl StorageProbe {
    fn start(
        directories: BTreeMap<PathBuf, Vec<Role>>,
        pool: &Arc<StorageProbePool>,
        deadline: Instant,
        probe: impl Fn(&Path) -> Option<StorageCapacity> + Send + Sync + 'static,
    ) -> Self {
        let (paths, locations): (VecDeque<_>, Vec<_>) = directories
            .into_iter()
            .enumerate()
            .map(|(index, (path, roles))| {
                let location = Location::new(&path, roles);
                ((index, path), location)
            })
            .unzip();
        // Each inventory entry contributes at most one capacity result.
        let (progress, results) = mpsc::unbounded_channel();
        let worker_count = paths.len().min(MAX_PROBE_WORKERS);
        let pending = Arc::new(Mutex::new(paths));
        let probe = Arc::new(probe);
        let mut workers = JoinSet::new();
        for _ in 0..worker_count {
            let Ok(permit) = Arc::clone(&pool.workers).try_acquire_owned() else {
                break;
            };
            let pool = Arc::clone(pool);
            let pending = Arc::downgrade(&pending);
            let probe = Arc::clone(&probe);
            let progress = progress.clone();
            workers.spawn_blocking(move || {
                // A timed-out mount owns its slot and path until the call returns.
                let _permit = permit;
                while !progress.is_closed() && Instant::now() < deadline {
                    let next = pending
                        .upgrade()
                        .and_then(|paths| paths.lock().unwrap().pop_front());
                    let Some((index, path)) = next else {
                        break;
                    };
                    let Some(path_probe) = pool.begin_path(path) else {
                        continue;
                    };
                    if let Some(capacity) = probe(&path_probe.path)
                        && (Instant::now() >= deadline || progress.send((index, capacity)).is_err())
                    {
                        break;
                    }
                }
            });
        }
        Self {
            report: Storage { locations },
            results,
            workers,
            _pending: pending,
        }
    }

    async fn finish(mut self, deadline: Instant) -> Option<Storage> {
        let mut apply_capacity = |index: usize, capacity: StorageCapacity| {
            let location = &mut self.report.locations[index];
            location.total_bytes = Some(capacity.total_bytes);
            location.available_bytes = Some(capacity.available_bytes);
        };
        match timeout_at(deadline, async {
            while let Some((index, capacity)) = self.results.recv().await {
                apply_capacity(index, capacity);
            }
            while let Some(result) = self.workers.join_next().await {
                result.ok()?;
            }
            Some(())
        })
        .await
        {
            Ok(Some(())) => {}
            Ok(None) => return None,
            Err(_) => {
                self.results.close();
                // Only queued blocking work can be cancelled here.
                self.workers.abort_all();
                while let Ok((index, capacity)) = self.results.try_recv() {
                    apply_capacity(index, capacity);
                }
            }
        }
        Some(self.report)
    }
}

fn unavailable(message: &'static str) -> Response {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::EmuleError,
        message,
    )
    .into_response()
}

fn read_error(error: anyhow::Error) -> Response {
    let limited = matches!(
        error.downcast_ref::<LocalMutationError>(),
        Some(LocalMutationError::Busy)
    );
    let response = super::persistence::persistence_error(error);
    if limited {
        super::resource::retry_after_capacity(response)
    } else {
        response
    }
}

pub(crate) async fn storage(State(state): State<RestState>) -> Response {
    let pool = &state.storage_probe;
    let Ok(_request) = pool.request.try_acquire() else {
        return unavailable("A storage capacity probe is already running");
    };
    if pool.workers.available_permits() == 0 {
        return unavailable("Storage capacity probes are already running");
    }
    let deadline = Instant::now() + PROBE_DEADLINE;
    let paths = match timeout_at(deadline, state.core.storage_paths()).await {
        Ok(Ok(paths)) => paths,
        Ok(Err(error))
            if matches!(
                error.downcast_ref::<LocalMutationError>(),
                Some(LocalMutationError::Busy | LocalMutationError::TooLarge)
            ) =>
        {
            return read_error(error);
        }
        Ok(Err(_)) => return unavailable("Storage capacity is temporarily unavailable"),
        Err(_) => return unavailable("Storage inventory timed out"),
    };
    let writer_directory =
        configured_writer_directory().and_then(|path| std::path::absolute(path).ok());
    let (directories, retained) = directory_roles(paths, state.web_root_dir, writer_directory);
    let probe = StorageProbe::start(directories, pool, deadline, StorageCapacity::probe);
    match probe.finish(deadline).await {
        Some(storage) => {
            super::resource::try_retained_json(&retained, &super::resource::item_document(storage))
                .unwrap_or_else(read_error)
        }
        None => unavailable("Storage capacity is temporarily unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    #[test]
    fn only_a_capacity_refusal_offers_a_storage_retry_delay() {
        for error in [
            LocalMutationError::Unknown,
            LocalMutationError::Closing,
            LocalMutationError::Committed,
        ] {
            let response = read_error(error.into());
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key("retry-after"));
        }
        let busy = read_error(LocalMutationError::Busy.into());
        assert_eq!(busy.headers()["retry-after"], "1");
    }

    fn shared_roles() -> Vec<Role> {
        vec![Role {
            kind: RoleKind::Shared,
            name: None,
        }]
    }

    #[cfg(windows)]
    #[test]
    fn storage_path_keeps_the_exact_windows_namespace() {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt};

        let exact = r"\\?\C:\mount\shared";
        let location = Location::new(Path::new(exact), shared_roles());
        let row = serde_json::to_value(location).unwrap();
        assert_eq!(row["path"], exact);
        assert_eq!(row["displayPath"], r"C:\mount\shared");

        let mut wide: Vec<_> = r"C:\mount\".encode_utf16().collect();
        wide.push(0xd800);
        let native = PathBuf::from(OsString::from_wide(&wide));
        let row = serde_json::to_value(Location::new(&native, shared_roles())).unwrap();
        assert_eq!(row["path"], serde_json::Value::Null);
        assert_eq!(row["displayPath"], r"C:\\mount\\\u{D800}");
    }

    #[cfg(unix)]
    #[test]
    fn storage_path_keeps_escaped_bytes_out_of_the_exact_field() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        let mut raw = b"/mnt/".to_vec();
        raw.push(0xff);
        let native = PathBuf::from(OsString::from_vec(raw));
        let row = serde_json::to_value(Location::new(&native, shared_roles())).unwrap();
        assert_eq!(row["path"], serde_json::Value::Null);
        assert_eq!(row["displayPath"], r"/mnt/\xFF");
    }

    #[tokio::test]
    async fn an_unusable_folder_remains_listed_without_invented_capacity() {
        let root = crate::rest_test_support::unique_test_dir("storage-unavailable");
        let path = root.join("not-a-directory");
        std::fs::write(&path, "").unwrap();
        let pool = Arc::new(StorageProbePool::default());
        let deadline = Instant::now() + PROBE_DEADLINE;
        let report = StorageProbe::start(
            BTreeMap::from([(path, shared_roles())]),
            &pool,
            deadline,
            StorageCapacity::probe,
        )
        .finish(deadline)
        .await
        .unwrap();
        assert_eq!(report.locations.len(), 1);
        assert_eq!(report.locations[0].total_bytes, None);
        assert_eq!(report.locations[0].available_bytes, None);
    }

    #[tokio::test]
    async fn blocked_mount_does_not_hide_later_paths_or_consume_another_slot_on_retry() {
        let pool = Arc::new(StorageProbePool::default());
        let attempts = Arc::new(AtomicUsize::new(0));
        let worker_attempts = Arc::clone(&attempts);
        let (entered, blocked) = oneshot::channel();
        let entered = Mutex::new(Some(entered));
        let (release, held) = std::sync::mpsc::channel();
        let held = Mutex::new(held);
        let directories = || {
            ["a-held", "b-ready", "c-ready"]
                .into_iter()
                .map(|path| (PathBuf::from(path), shared_roles()))
                .collect()
        };
        let deadline = Instant::now() + PROBE_DEADLINE;
        let mut probe = StorageProbe::start(directories(), &pool, deadline, move |path| {
            worker_attempts.fetch_add(1, Ordering::Relaxed);
            if path == Path::new("a-held") {
                let _ = entered.lock().unwrap().take().unwrap().send(());
                let _ = held.lock().unwrap().recv();
            }
            Some(StorageCapacity {
                total_bytes: 100,
                available_bytes: 40,
            })
        });
        blocked.await.unwrap();
        probe.workers.join_next().await.unwrap().unwrap();
        let old_queue = Arc::downgrade(&probe._pending);
        let partial = probe.finish(Instant::now()).await.unwrap();
        assert!(old_queue.upgrade().is_none());
        let free_workers = pool.workers.available_permits();
        let retry_attempts = Arc::clone(&attempts);
        let retry = StorageProbe::start(directories(), &pool, deadline, move |path| {
            assert_ne!(path, Path::new("a-held"));
            retry_attempts.fetch_add(1, Ordering::Relaxed);
            Some(StorageCapacity {
                total_bytes: 100,
                available_bytes: 40,
            })
        })
        .finish(deadline)
        .await;
        release.send(()).unwrap();
        let _settled = pool.workers.acquire_many(2).await.unwrap();
        assert_eq!(free_workers, 1);
        assert!(pool.in_flight.lock().unwrap().is_empty());
        assert_eq!(attempts.load(Ordering::Relaxed), 5);
        for report in [partial, retry.unwrap()] {
            let capacities: Vec<_> = report
                .locations
                .iter()
                .map(|location| (location.total_bytes, location.available_bytes))
                .collect();
            assert_eq!(
                capacities,
                [(None, None), (Some(100), Some(40)), (Some(100), Some(40))]
            );
        }
    }
}
