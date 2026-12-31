//! Runtime coverage and one scan receipt for the existing root health worker.

use crate::{EmulebbCore, LibraryRootWatchState as State, shared_directories::WatchRejoin};
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::Duration,
};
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
    rejoin: Option<WatchRejoin>,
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
                        rejoin: None,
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

    pub(super) fn observe_rejoins(
        &self,
        cuts: impl IntoIterator<Item = WatchRejoin>,
        now: Instant,
    ) -> HashSet<i64> {
        let mut state = self.state.lock().unwrap();
        for root in state.roots.values_mut() {
            root.rejoin = None;
        }
        let mut accepted = HashSet::new();
        for cut in cuts {
            let id = cut.completion.0;
            let Some(root) = state.roots.get_mut(&id) else {
                // This monitor never owned the root. Keep its normal fallback.
                continue;
            };
            root.rejoin = Some(cut);
            if root.state == State::Watching
                || (root.state == State::Degraded && root.failures == 0)
            {
                root.state = State::Degraded;
                root.retry_at = now;
            }
            accepted.insert(id);
        }
        accepted
    }

    fn next_due(&self, now: Instant) -> Option<(RecoveryToken, Option<WatchRejoin>)> {
        let state = self.state.lock().unwrap();
        state
            .roots
            .iter()
            .filter(|(_, root)| root.state == State::Degraded && root.retry_at <= now)
            .min_by_key(|(id, root)| (root.retry_at, **id))
            .map(|(id, root)| {
                (
                    RecoveryToken {
                        id: *id,
                        epoch: state.epoch,
                    },
                    root.rejoin,
                )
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

    fn defer_offline(&self, token: RecoveryToken, now: Instant) {
        let mut state = self.state.lock().unwrap();
        if state.epoch == token.epoch
            && let Some(root) = state.roots.get_mut(&token.id)
        {
            // No registration was attempted. Keep the due slot available to
            // siblings without imposing a failure backoff on the first return.
            root.retry_at = now + RETRY_DELAY;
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
    let Some((token, rejoin)) = coverage.next_due(now) else {
        return Ok(());
    };
    if rejoin.is_some()
        && core
            .shared_reload_running
            .load(std::sync::atomic::Ordering::Acquire)
    {
        return Ok(());
    }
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
    if !root.accessible && rejoin.is_none() {
        coverage.defer_offline(token, now);
        return Ok(());
    }
    let rejoin_is_current = || {
        // A verified point admission can restore accessibility without
        // reconciling the directory. The captured cohort still needs its scan.
        rejoin.is_none_or(|cut| {
            core.ed2k_transfers
                .root_observation_is_current(cut.health_epoch)
        })
    };
    if !rejoin_is_current() {
        return Ok(());
    }

    let gate = core.shared_watcher_gate.clone().lock_owned().await;
    if !coverage.contains(token) || !rejoin_is_current() {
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
    if !rejoin_is_current() {
        return Ok(());
    }
    if let Some(result) =
        crate::shared_directories::queue_watch_recovery(core, token.id, root.path, rejoin)?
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
        MonitorAction, monitor_shared_key, publish_watch_coverage, reconcile_root_availability,
        root_availability_snapshot, start_monitor_with_registration, stop_monitor_locked,
    };
    use emulebb_metadata::MetadataSharedDirectoryRoot;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn returning_watched_root_rejects_replaced_directory_then_recovers_without_scanning_sibling()
     {
        let base = crate::unique_runtime_dir("returning-watch-recovery");
        let root = base.join("root");
        let offline = base.join("offline");
        let sibling = base.join("sibling");
        let incoming = base.join("incoming");
        for path in [&root, &sibling, &incoming] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::write(root.join("Old.bin"), b"old shared content").unwrap();
        std::fs::write(sibling.join("Sibling.bin"), b"healthy sibling content").unwrap();
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap()
                .with_incoming_dir(incoming);
        let store = &core.metadata_store;
        let id = store
            .create_library_root(&root, true, true)
            .unwrap()
            .unwrap()
            .id;
        let sibling_id = store
            .create_library_root(&sibling, true, true)
            .unwrap()
            .unwrap()
            .id;
        core.state.lock().await.shared_directories = store.shared_directory_roots().unwrap();
        core.reload_shared_directories().await.unwrap();
        let baseline = store.shared_root_scan_completion(&root).unwrap().unwrap();
        let sibling_completion = store.shared_root_scan_completion(&sibling).unwrap();
        let coverage = &core.shared_root_change.coverage;
        // Use the health worker's existing coverage registry without real OS watch events.
        coverage.replace([(id, true), (sibling_id, true)], Instant::now());
        core.shared_monitor_stopped.store(false, Ordering::Release);
        let mut previous = root_availability_snapshot(&core).await.unwrap().roots;
        let mut rejoins = HashMap::new();

        std::fs::rename(&root, &offline).unwrap();
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        assert_eq!(core.shares().await.len(), 1);
        std::fs::remove_file(offline.join("Old.bin")).unwrap();
        std::fs::write(offline.join("New.bin"), b"verified after the root returns").unwrap();
        std::fs::rename(&offline, &root).unwrap();
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        assert!(!core.shared_reload_running.load(Ordering::Acquire));

        let gate = core.shared_reload_gate.lock().await;
        let mut pending = None;
        run_round(&core, &mut pending, Instant::now())
            .await
            .unwrap();
        assert!(pending.is_some());
        run_round(&core, &mut pending, Instant::now())
            .await
            .unwrap();
        assert!(pending.is_some());
        assert!(!store.library_root(id).unwrap().unwrap().accessible);
        std::fs::rename(&root, &offline).unwrap();
        std::fs::create_dir(&root).unwrap();
        drop(gate);
        let wait = |recovery: PendingRecovery| async move {
            tokio::time::timeout(Duration::from_secs(10), recovery.result)
                .await
                .unwrap()
                .unwrap()
        };
        let failed = pending.take().unwrap();
        let failed_token = failed.token;
        assert!(wait(failed).await.is_err());
        crate::shared_directories::drain_reload(&core)
            .await
            .unwrap();
        coverage.update(failed_token, State::Degraded, Instant::now());
        let unchanged = store.library_root(id).unwrap().unwrap();
        assert!(!unchanged.accessible);
        assert!(unchanged.scan_required);
        assert_eq!(
            store.shared_root_scan_completion(&root).unwrap(),
            Some(baseline)
        );
        assert_eq!(
            store.shared_root_scan_completion(&sibling).unwrap(),
            sibling_completion
        );
        assert_eq!(core.shares().await.len(), 1);

        std::fs::remove_dir(&root).unwrap();
        std::fs::rename(&offline, &root).unwrap();
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        assert!(!core.shared_reload_running.load(Ordering::Acquire));
        run_round(&core, &mut pending, Instant::now())
            .await
            .unwrap();
        assert!(
            pending.is_none(),
            "a new readability sample must keep the retry backoff"
        );
        let reload_gate = core.shared_reload_gate.lock().await;
        run_round(&core, &mut pending, Instant::now() + RETRY_MAX)
            .await
            .unwrap();
        let (entered, entered_rx) = oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        *core.shared_root_io_gate.lock().unwrap() = Some((entered, release_rx));
        drop(reload_gate);
        tokio::time::timeout(Duration::from_secs(10), entered_rx)
            .await
            .unwrap()
            .unwrap();
        let sibling_edit = tokio::time::timeout(
            Duration::from_secs(10),
            core.patch_library_root_watch(sibling_id, false),
        )
        .await;
        release.send(()).unwrap();
        assert!(
            !sibling_edit
                .unwrap()
                .unwrap()
                .unwrap()
                .value()
                .watch_enabled
        );
        assert!(
            !store
                .library_root(sibling_id)
                .unwrap()
                .unwrap()
                .watch_enabled
        );

        let stale = pending.take().unwrap();
        let stale_token = stale.token;
        let error = wait(stale).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "root state changed during watched-root identity probe"
        );
        crate::shared_directories::drain_reload(&core)
            .await
            .unwrap();
        assert!(!store.library_root(id).unwrap().unwrap().accessible);
        assert_eq!(
            store.shared_root_scan_completion(&root).unwrap(),
            Some(baseline)
        );
        assert_eq!(core.shares().await.len(), 1);

        coverage.update(stale_token, State::Degraded, Instant::now());
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        run_round(&core, &mut pending, Instant::now() + RETRY_MAX)
            .await
            .unwrap();
        wait(pending.take().unwrap()).await.unwrap();
        let repaired = store.library_root(id).unwrap().unwrap();
        assert!(repaired.accessible);
        assert!(!repaired.scan_required);
        assert_eq!(
            store.shared_root_scan_completion(&root).unwrap(),
            Some((id, baseline.1 + 1))
        );
        assert_eq!(
            store.shared_root_scan_completion(&sibling).unwrap(),
            sibling_completion
        );
        let offered = core.shares().await;
        assert_eq!(offered.len(), 2);
        assert!(offered.iter().any(|share| share.name == "New.bin"));
        assert!(offered.iter().any(|share| share.name == "Sibling.bin"));
        core.drain_persistence().await.unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn point_admission_keeps_watched_rejoin_due_without_starving_sibling() {
        let base = crate::unique_runtime_dir("point-admission-watch-rejoin");
        let root = base.join("root");
        let sibling = base.join("sibling");
        let incoming = base.join("incoming");
        let offline = base.join("offline");
        for path in [&root, &sibling, &incoming] {
            std::fs::create_dir_all(path).unwrap();
        }
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap()
                .with_incoming_dir(incoming);
        let store = &core.metadata_store;
        let id = store
            .create_library_root(&root, true, true)
            .unwrap()
            .unwrap()
            .id;
        let sibling_id = store
            .create_library_root(&sibling, true, true)
            .unwrap()
            .unwrap()
            .id;
        core.state.lock().await.shared_directories = store.shared_directory_roots().unwrap();
        core.reload_shared_directories().await.unwrap();
        let baseline = store.shared_root_scan_completion(&root).unwrap().unwrap();
        let sibling_baseline = store
            .shared_root_scan_completion(&sibling)
            .unwrap()
            .unwrap();

        let now = Instant::now();
        core.shared_root_change
            .coverage
            .replace([(id, true), (sibling_id, false)], now);
        core.shared_monitor_stopped.store(false, Ordering::Release);
        let mut previous = root_availability_snapshot(&core).await.unwrap().roots;
        let mut rejoins = HashMap::new();
        std::fs::rename(&root, &offline).unwrap();
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        std::fs::rename(&offline, &root).unwrap();
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        assert_eq!(rejoins.get(&root), Some(&Some(baseline)));

        let point_path = crate::long_path(&root.join("Point.bin"));
        std::fs::write(&point_path, b"individually verified").unwrap();
        std::fs::write(root.join("Missed.bin"), b"missed while offline").unwrap();
        core.share_native_local_file_with_progress(&point_path, None, None)
            .await
            .unwrap();
        let point = store.local_file_instance(&point_path).unwrap().unwrap();
        assert!(matches!(
            super::super::admit_delivered_path(
                &core,
                &point_path,
                &point.verified_fingerprint,
                &point.file_hash,
            )
            .await
            .unwrap(),
            super::super::VerifiedPathAdmission::Admitted,
        ));
        assert!(store.library_root(id).unwrap().unwrap().accessible);
        assert_eq!(
            store.shared_root_scan_completion(&root).unwrap(),
            Some(baseline)
        );

        // The old health capture stays stale even though the point admission
        // proves accessibility. A fresh availability round may repair it.
        drop(
            core.ed2k_transfers
                .begin_category_root_mutation()
                .await
                .unwrap(),
        );
        let mut pending = None;
        run_round(&core, &mut pending, Instant::now())
            .await
            .unwrap();
        assert!(pending.is_none());
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        assert!(!core.shared_reload_running.load(Ordering::Acquire));

        run_round(&core, &mut pending, Instant::now())
            .await
            .unwrap();
        let first = pending.as_mut().unwrap();
        assert_eq!(first.token.id, id);
        tokio::time::timeout(
            Duration::from_secs(10),
            crate::shared_directories::drain_reload(&core),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            store.shared_root_scan_completion(&root).unwrap(),
            Some((id, baseline.1 + 1)),
        );
        assert_eq!(
            store.shared_root_scan_completion(&sibling).unwrap(),
            Some(sibling_baseline)
        );
        assert!(
            core.shares()
                .await
                .iter()
                .any(|share| share.name == "Missed.bin")
        );

        // Process the first receipt through the ordinary health round. The
        // due sibling must obtain the sole slot rather than revisit the root.
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        assert!(rejoins.is_empty());
        run_round(&core, &mut pending, now + RETRY_DELAY)
            .await
            .unwrap();
        let second = pending.take().unwrap();
        assert_eq!(second.token.id, sibling_id);
        tokio::time::timeout(Duration::from_secs(10), second.result)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            store.shared_root_scan_completion(&sibling).unwrap(),
            Some((sibling_id, sibling_baseline.1 + 1)),
        );
        core.drain_persistence().await.unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn missing_at_start_rearms_before_targeted_scan_and_recovers_descendant_events() {
        let base = crate::unique_runtime_dir("missing-watched-root");
        let base = emulebb_ed2k::long_path::normal_path(&base.canonicalize().unwrap()).into_owned();
        let root = base.join("offline");
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        let store = &core.metadata_store;
        let id = store
            .create_library_root(&root, true, false)
            .unwrap()
            .unwrap()
            .id;
        core.state.lock().await.shared_directories = store.shared_directory_roots().unwrap();
        core.shared_monitor_stopped.store(false, Ordering::Release);
        super::super::rebuild_shared_directory_watch(&core).await;
        {
            let slot = core.shared_dir_monitor.lock().await;
            let dormant = slot.as_ref().expect("offline subscription");
            assert!(dormant.watcher.is_none());
            assert!(dormant.watched_roots.is_empty());
        }
        let coverage = &core.shared_root_change.coverage;
        assert_eq!(coverage.state(id), State::Degraded);
        let mut previous = root_availability_snapshot(&core).await.unwrap().roots;
        let mut pending = None;
        run_round(&core, &mut pending, Instant::now() + RETRY_DELAY)
            .await
            .unwrap();
        assert!(pending.is_none());

        let nested = root.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("Before.bin"), b"before rearm").unwrap();
        let mut rejoins = HashMap::new();
        reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
            .await
            .unwrap();
        assert!(!core.shared_reload_running.load(Ordering::Acquire));
        let gate = core.shared_reload_gate.lock().await;
        run_round(&core, &mut pending, Instant::now())
            .await
            .unwrap();
        assert_eq!(coverage.state(id), State::Reconciling);
        assert!(pending.as_ref().unwrap().watching);
        assert!(!store.library_root(id).unwrap().unwrap().accessible);
        // WHY: a delayed FSEvents folder notice can supersede the first walk.
        // Force that race at the identity probe, after the scan took its watermark.
        let baseline = store.shared_root_scan_completion(&root).unwrap().unwrap();
        let (entered, entered_rx) = oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        *core.shared_root_io_gate.lock().unwrap() = Some((entered, release_rx));
        drop(gate);
        tokio::time::timeout(Duration::from_secs(15), async {
            entered_rx.await.unwrap();
            super::super::mark_watcher_loss(
                &core,
                &[(monitor_shared_key(&root), id)],
                std::slice::from_ref(&nested),
            )
            .await
            .unwrap();
            release.send(()).unwrap();

            // Drive the health worker at its actual retry deadlines. Native
            // notices can still invalidate a retry, but only a new loss may do so.
            for attempt in 0..=3 {
                crate::shared_directories::drain_reload(&core)
                    .await
                    .unwrap();
                // Inspect the exact receipt before passing it on to run_round,
                // which deliberately collapses all scan errors into Degraded.
                let recovery = pending.as_mut().unwrap();
                let result = recovery
                    .result
                    .try_recv()
                    .expect("drained recovery must have a receipt");
                if let Err(error) = &result {
                    assert!(
                        error.is::<emulebb_metadata::RootScanSuperseded>(),
                        "unexpected watch recovery failure: {error:#}"
                    );
                }
                let settled = result.is_ok();
                let (sender, receipt) = oneshot::channel();
                sender.send(result).unwrap();
                recovery.result = receipt;
                run_round(&core, &mut pending, Instant::now())
                    .await
                    .unwrap();
                assert!(pending.is_none());
                if settled {
                    assert!(attempt > 0, "the first scan must reject the newer loss");
                    break;
                }
                assert_eq!(coverage.state(id), State::Degraded);
                assert_eq!(
                    store.shared_root_scan_completion(&root).unwrap(),
                    Some(baseline)
                );
                assert!(store.library_root(id).unwrap().unwrap().scan_required);
                assert!(attempt < 3, "watch recovery did not converge");
                reconcile_root_availability(&core, &mut previous, &mut rejoins, true)
                    .await
                    .unwrap();
                let due = coverage.state.lock().unwrap().roots[&id].retry_at;
                assert!(due > Instant::now(), "the retry must respect the cooldown");
                run_round(&core, &mut pending, due).await.unwrap();
                assert_eq!(coverage.state(id), State::Reconciling);
                assert!(pending.as_ref().unwrap().watching);
            }
        })
        .await
        .expect("watch recovery must settle after a superseded walk");
        assert_eq!(
            store.shared_root_scan_completion(&root).unwrap(),
            Some((id, baseline.1 + 1))
        );
        assert_eq!(coverage.state(id), State::Watching);
        assert!(pending.is_none());
        assert!(
            core.shares()
                .await
                .iter()
                .any(|share| share.name == "Before.bin")
        );

        std::fs::write(nested.join("After.bin"), b"after rearm").unwrap();
        tokio::time::timeout(Duration::from_secs(15), async {
            while !core
                .shares()
                .await
                .iter()
                .any(|share| share.name == "After.bin")
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("recursive registration must survive targeted recovery");
        stop_monitor_locked(&core).await.unwrap();
        core.drain_persistence().await.unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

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
            None,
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
