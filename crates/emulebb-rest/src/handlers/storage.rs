//! Authenticated, read-only storage capacity for the diagnostics screen.

use crate::{
    ErrorCode, RestState,
    envelope::{api_error, api_ok},
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emulebb_core::{StorageCapacity, StoragePaths, normal_path_display};
use emulebb_diagnostics::{PROFILE_LOG_DIRECTORY_NAME, configured_writer_directory};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

const PROBE_DEADLINE: Duration = Duration::from_secs(8);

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
    path: String,
    roles: Vec<Role>,
    total_bytes: Option<u64>,
    available_bytes: Option<u64>,
}

#[derive(Serialize)]
struct Storage {
    locations: Vec<Location>,
}

fn directory_roles(
    paths: StoragePaths,
    web_root: Option<PathBuf>,
    writer_directory: Option<PathBuf>,
) -> BTreeMap<PathBuf, Vec<Role>> {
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
    for category in paths.categories {
        if let Some(path) = category.temp_dir {
            add(
                path.into(),
                RoleKind::CategoryTemp,
                Some(category.name.clone()),
            );
        }
        if let Some(path) = category.destination_dir {
            add(path.into(), RoleKind::CategoryIncoming, Some(category.name));
        }
    }
    for path in paths.shares {
        add(path, RoleKind::Shared, None);
    }
    if let Some(path) = web_root {
        add(path, RoleKind::WebUi, None);
    }
    if let Some(path) = writer_directory {
        add(path, RoleKind::Diagnostics, Some("Event logs".into()));
    }
    directories
}

struct StorageProbe {
    report: Storage,
    results: mpsc::UnboundedReceiver<(usize, StorageCapacity)>,
    worker: JoinHandle<()>,
}

impl StorageProbe {
    fn start(
        directories: BTreeMap<PathBuf, Vec<Role>>,
        permit: OwnedSemaphorePermit,
        deadline: Instant,
        mut probe: impl FnMut(&Path) -> Option<StorageCapacity> + Send + 'static,
    ) -> Self {
        let (paths, locations): (Vec<_>, Vec<_>) = directories
            .into_iter()
            .map(|(path, roles)| {
                let location = Location {
                    path: normal_path_display(&path),
                    roles,
                    total_bytes: None,
                    available_bytes: None,
                };
                (path, location)
            })
            .unzip();
        // Each inventory entry contributes at most one capacity result.
        let (progress, results) = mpsc::unbounded_channel();
        let worker = tokio::task::spawn_blocking(move || {
            // A timed-out mount still owns the permit until the native call returns.
            let _permit = permit;
            for (index, path) in paths.into_iter().enumerate() {
                if progress.is_closed() || Instant::now() >= deadline {
                    break;
                }
                if let Some(capacity) = probe(&path)
                    && (Instant::now() >= deadline || progress.send((index, capacity)).is_err())
                {
                    break;
                }
            }
        });
        Self {
            report: Storage { locations },
            results,
            worker,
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
            (&mut self.worker).await
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return None,
            Err(_) => {
                self.results.close();
                // Only queued blocking work can be cancelled here.
                self.worker.abort();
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

pub(crate) async fn storage(State(state): State<RestState>) -> Response {
    let Ok(permit) = state.storage_probe.try_acquire_owned() else {
        return unavailable("A storage capacity probe is already running");
    };
    let deadline = Instant::now() + PROBE_DEADLINE;
    let paths = match timeout_at(deadline, state.core.storage_paths()).await {
        Ok(Ok(paths)) => paths,
        Ok(Err(_)) => return unavailable("Storage capacity is temporarily unavailable"),
        Err(_) => return unavailable("Storage inventory timed out"),
    };
    let writer_directory =
        configured_writer_directory().and_then(|path| std::path::absolute(path).ok());
    let probe = StorageProbe::start(
        directory_roles(paths, state.web_root_dir, writer_directory),
        permit,
        deadline,
        StorageCapacity::probe,
    );
    match probe.finish(deadline).await {
        Some(storage) => api_ok(storage).into_response(),
        None => unavailable("Storage capacity is temporarily unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::{Semaphore, oneshot};

    fn shared_roles() -> Vec<Role> {
        vec![Role {
            kind: RoleKind::Shared,
            name: None,
        }]
    }

    #[tokio::test]
    async fn an_unusable_folder_remains_listed_without_invented_capacity() {
        let root = crate::rest_test_support::unique_test_dir("storage-unavailable");
        let path = root.join("not-a-directory");
        std::fs::write(&path, "").unwrap();
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let deadline = Instant::now() + PROBE_DEADLINE;
        let report = StorageProbe::start(
            BTreeMap::from([(path, shared_roles())]),
            permit,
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
    async fn storage_deadline_returns_completed_capacity_and_keeps_the_blocked_permit() {
        let gate = Arc::new(Semaphore::new(1));
        let attempts = Arc::new(AtomicUsize::new(0));
        let worker_attempts = Arc::clone(&attempts);
        let (entered, blocked) = oneshot::channel();
        let mut entered = Some(entered);
        let (release, held) = std::sync::mpsc::channel();
        let directories = ["a-ready", "b-held", "c-unstarted"]
            .into_iter()
            .map(|path| (PathBuf::from(path), shared_roles()))
            .collect();
        let probe = StorageProbe::start(
            directories,
            Arc::clone(&gate).try_acquire_owned().unwrap(),
            Instant::now() + Duration::from_secs(60),
            move |path| {
                worker_attempts.fetch_add(1, Ordering::Relaxed);
                if path == Path::new("b-held") {
                    let _ = entered.take().unwrap().send(());
                    let _ = held.recv();
                }
                Some(StorageCapacity {
                    total_bytes: 100,
                    available_bytes: 40,
                })
            },
        );
        blocked.await.unwrap();
        let report = probe.finish(Instant::now()).await;
        let busy_while_held = gate.try_acquire().is_err();
        release.send(()).unwrap();
        let _settled = gate.acquire().await.unwrap();
        assert!(busy_while_held);
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        let report = report.unwrap();
        let capacities: Vec<_> = report
            .locations
            .iter()
            .map(|location| (location.total_bytes, location.available_bytes))
            .collect();
        assert_eq!(
            capacities,
            [(Some(100), Some(40)), (None, None), (None, None)]
        );
    }
}
