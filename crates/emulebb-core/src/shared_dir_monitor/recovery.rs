//! Runtime coverage and one scan receipt for the existing root health worker.

use crate::{EmulebbCore, LibraryRootWatchState as State};
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::{sync::oneshot, time::Instant};

use super::{RootIoRequest, RootIoResult, run_root_io};

pub(super) const RETRY_DELAY: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(5 * 60);

#[derive(Default)]
pub(super) struct WatchCoverage {
    state: Mutex<CoverageState>,
}

#[derive(Default)]
struct CoverageState {
    epoch: u64,
    roots: HashMap<i64, RootCoverage>,
}

struct RootCoverage {
    state: State,
    failures: u32,
    retry_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecoveryToken {
    id: i64,
    epoch: u64,
}

pub(super) struct PendingRecovery {
    token: RecoveryToken,
    watching: bool,
    result: oneshot::Receiver<anyhow::Result<()>>,
}

impl WatchCoverage {
    pub(super) fn replace(&self, roots: impl IntoIterator<Item = (i64, bool)>, now: Instant) {
        let mut state = self.state.lock().unwrap();
        state.epoch = state.epoch.wrapping_add(1);
        state.roots = roots
            .into_iter()
            .map(|(id, covered)| {
                let state = if covered {
                    State::Watching
                } else {
                    State::Degraded
                };
                (
                    id,
                    RootCoverage {
                        state,
                        failures: 0,
                        retry_at: now + RETRY_DELAY,
                    },
                )
            })
            .collect();
    }

    pub(super) fn state(&self, id: i64) -> State {
        self.state
            .lock()
            .unwrap()
            .roots
            .get(&id)
            .map_or(State::Starting, |root| root.state)
    }

    fn next_due(&self, now: Instant) -> Option<RecoveryToken> {
        let state = self.state.lock().unwrap();
        state
            .roots
            .iter()
            .filter(|(_, root)| root.state == State::Degraded && root.retry_at <= now)
            .min_by_key(|(id, root)| (root.retry_at, **id))
            .map(|(id, _)| RecoveryToken {
                id: *id,
                epoch: state.epoch,
            })
    }

    fn contains(&self, token: RecoveryToken) -> bool {
        let state = self.state.lock().unwrap();
        state.epoch == token.epoch && state.roots.contains_key(&token.id)
    }

    fn update(&self, token: RecoveryToken, result: State, now: Instant) {
        let mut state = self.state.lock().unwrap();
        if state.epoch != token.epoch {
            return;
        }
        if let Some(root) = state.roots.get_mut(&token.id) {
            root.state = result;
            if result == State::Degraded {
                root.failures = root.failures.saturating_add(1);
                let delay = RETRY_DELAY
                    .saturating_mul(1 << root.failures.min(4))
                    .min(RETRY_MAX);
                root.retry_at = now + delay;
            }
        }
    }

    fn remove(&self, token: RecoveryToken) {
        let mut state = self.state.lock().unwrap();
        if state.epoch == token.epoch {
            state.roots.remove(&token.id);
        }
    }
}

/// Start at most one accepted targeted scan, and keep its result until the
/// worker settles. A declined retry leaves the existing due root available.
pub(super) async fn run_round(
    core: &EmulebbCore,
    pending: &mut Option<PendingRecovery>,
    now: Instant,
) -> anyhow::Result<()> {
    let coverage = &core.shared_root_change.coverage;
    if let Some(mut current) = pending.take() {
        let next = match current.result.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => {
                *pending = Some(current);
                return Ok(());
            }
            Ok(Ok(())) if current.watching => State::Watching,
            Ok(Err(error)) => {
                tracing::warn!(root_id = current.token.id, %error, "targeted watch recovery deferred");
                State::Degraded
            }
            _ => State::Degraded,
        };
        coverage.update(current.token, next, Instant::now());
    }
    if core.lifecycle_state_name() != "running"
        || core
            .shared_monitor_stopped
            .load(std::sync::atomic::Ordering::Acquire)
    {
        return Ok(());
    }
    let Some(token) = coverage.next_due(now) else {
        return Ok(());
    };
    let Some(root) = core
        .native_library_root(token.id)
        .await?
        .value()
        .as_ref()
        .cloned()
        .filter(|root| root.watch_enabled)
    else {
        coverage.remove(token);
        return Ok(());
    };
    if !root.accessible {
        coverage.update(token, State::Degraded, Instant::now());
        return Ok(());
    }

    let gate = core.shared_watcher_gate.clone().lock_owned().await;
    if !coverage.contains(token) {
        return Ok(());
    }
    let RootIoResult::WatchRearmed(watching) = run_root_io(
        core,
        RootIoRequest::RearmWatch {
            monitor: core.shared_dir_monitor.clone(),
            _gate: gate,
            id: token.id,
            path: root.path.clone(),
        },
    )
    .await?
    else {
        unreachable!()
    };
    if !coverage.contains(token) {
        return Ok(());
    }
    if !root.scan_required {
        core.persistence_owner
            .owner(&core.metadata_store, &core.state)?
            .mark_root_scan_required(token.id)
            .await?;
    }
    if let Some(result) =
        crate::shared_directories::queue_watch_recovery(core, token.id, root.path)?
    {
        coverage.update(token, State::Reconciling, Instant::now());
        *pending = Some(PendingRecovery {
            token,
            watching,
            result,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_dir_monitor::{
        MonitorAction, monitor_shared_key, publish_watch_coverage, start_monitor_with_registration,
        stop_monitor_locked,
    };
    use emulebb_metadata::MetadataSharedDirectoryRoot;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn degraded_root_watch_reconciles_then_receives_native_events() {
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        let path = crate::unique_runtime_dir("recover-native-watch");
        std::fs::create_dir_all(&path).unwrap();
        let id = core
            .metadata_store
            .create_library_root(&path, true, true)
            .unwrap()
            .unwrap()
            .id;
        let dirs = [MetadataSharedDirectoryRoot {
            path: path.clone(),
            watch_enabled: true,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        }];
        let (events, mut messages) = tokio::sync::mpsc::unbounded_channel();
        let mut monitor = start_monitor_with_registration(
            &dirs,
            move |action| {
                if let MonitorAction::Share(path) = action {
                    let _ = events.send(path);
                }
                std::future::ready(())
            },
            |_, _| Err(notify::Error::generic("injected registration failure")),
        )
        .unwrap();
        let bindings = std::sync::Arc::new(vec![(monitor_shared_key(&path), id)]);
        monitor.binding_ids = bindings.clone();
        publish_watch_coverage(&core, &dirs, &bindings, Some(&monitor));
        *core.shared_dir_monitor.lock().await = Some(monitor);
        core.shared_monitor_stopped.store(false, Ordering::Release);

        let state = || async {
            core.library_root(id)
                .await
                .unwrap()
                .value()
                .as_ref()
                .unwrap()
                .watch_state
        };
        assert_eq!(state().await, State::Degraded);
        std::fs::write(path.join("missed.bin"), b"missed importer event").unwrap();

        let mut pending = None;
        let due = Instant::now() + RETRY_DELAY;
        run_round(&core, &mut pending, Instant::now())
            .await
            .unwrap();
        assert!(pending.is_none());
        let gate = core.shared_reload_gate.lock().await;
        run_round(&core, &mut pending, due).await.unwrap();
        assert_eq!(state().await, State::Reconciling);
        drop(gate);
        tokio::time::timeout(Duration::from_secs(15), async {
            while state().await == State::Reconciling {
                run_round(&core, &mut pending, due).await.unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state().await, State::Watching);
        assert!(
            core.shares()
                .await
                .iter()
                .any(|share| share.name == "missed.bin")
        );
        assert!(
            !core
                .library_root(id)
                .await
                .unwrap()
                .value()
                .as_ref()
                .unwrap()
                .scan_required
        );

        let next = path.join("after-rearm.bin");
        std::fs::write(&next, b"visible via native watcher").unwrap();
        let received = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let observed = messages.recv().await.unwrap();
                if monitor_shared_key(&observed) == monitor_shared_key(&next) {
                    return observed;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(monitor_shared_key(&received), monitor_shared_key(&next));

        tokio::time::timeout(Duration::from_secs(5), stop_monitor_locked(&core))
            .await
            .expect("native watcher consumer must stop")
            .unwrap();
        crate::shared_directories::drain_reload(&core)
            .await
            .unwrap();
        core.drain_persistence().await.unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }
}
