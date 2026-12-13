//! Owned, single-root reconciliation after native watcher loss.
use super::*;
use crate::shared_dir_monitor::{RootIoRequest, RootIoResult, run_root_io};
use emulebb_ed2k::ed2k_transfer::{NativeDirectoryScanIdentity, native_directory_scan_identity};
use tokio::sync::oneshot;

pub(super) struct WatchRecovery {
    id: i64,
    path: PathBuf,
    rejoin: Option<WatchRejoin>,
    settled: oneshot::Sender<Result<()>>,
}

#[derive(Clone, Copy)]
pub(crate) struct WatchRejoin {
    pub(crate) completion: (i64, i64),
    pub(crate) directory: NativeDirectoryScanIdentity,
    pub(crate) health_epoch: u64,
}

/// Queue one owned recovery behind existing reload work. The receipt may be
/// dropped without cancelling the accepted scan. A full slot can be retried.
pub(crate) fn queue_watch_recovery(
    core: &EmulebbCore,
    root_id: i64,
    path: PathBuf,
    rejoin: Option<WatchRejoin>,
) -> Result<Option<oneshot::Receiver<Result<()>>>> {
    anyhow::ensure!(root_id > 0, "watch recovery requires an active root ID");
    let mut state = core.shared_reload_control.state.lock().unwrap();
    if state.sealed {
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    // WHY: a full scan can precede one targeted recovery, but a monitor tick
    // must not schedule a second walk while that request owns the worker.
    if state.recovery.is_some() || state.recovery_running {
        return Ok(None);
    }
    let (settled, receipt) = oneshot::channel();
    state.recovery = Some(WatchRecovery {
        id: root_id,
        path,
        rejoin,
        settled,
    });
    start_reload_worker(core, &mut state);
    core.shared_reload_control.wake.notify_one();
    Ok(Some(receipt))
}

impl WatchRecovery {
    pub(super) async fn run(self, core: &EmulebbCore) -> (oneshot::Sender<Result<()>>, Result<()>) {
        // Shared with native event application. The loss marker can still
        // advance independently and invalidate the walk at transaction time.
        let _reload_guard = core.shared_reload_gate.lock().await;
        record_reload_progress(core, |progress| {
            *progress = SharedDirectoryReloadProgress {
                phase: "scanning".into(),
                updated_at: Some(current_time_s()),
                ..Default::default()
            };
        });
        let result = run_watch_recovery(core, self.id, self.path, self.rejoin).await;
        record_reload_progress(core, |progress| {
            let failed = result
                .as_ref()
                .is_err_and(|error| !error.is::<SharedIgnorePolicyChanged>());
            progress.phase = if failed { "failed" } else { "idle" }.into();
            progress.error_code = failed.then(|| "SCAN_FAILED".into());
            finish_reload_progress(progress);
        });
        if let Err(error) = &result {
            tracing::warn!(root_id = self.id, %error, "watched-root recovery deferred");
        }
        (self.settled, result)
    }
}

async fn run_watch_recovery(
    core: &EmulebbCore,
    id: i64,
    path: PathBuf,
    rejoin: Option<WatchRejoin>,
) -> Result<()> {
    anyhow::ensure!(
        core.lifecycle_state_name() == "running",
        "daemon is closing"
    );
    let metadata = core.metadata_store.clone();
    let walk_path = path.clone();
    let policy = load_shared_file_ignore_policy(core)?;
    let revision = policy.revision();
    let (watermark, identity, files, skipped) = tokio::task::spawn_blocking(move || {
        let watermark = metadata.watched_root_recovery_watermark(id, &walk_path)?;
        anyhow::ensure!(
            watermark.ignore_rules_revision() == revision,
            SharedIgnorePolicyChanged
        );
        let identity = watched_root_identity(&walk_path)?;
        if let Some(rejoin) = rejoin {
            anyhow::ensure!(
                identity == rejoin.directory
                    && metadata.shared_root_scan_completion(&walk_path)? == Some(rejoin.completion),
                "watched-root rejoin observation changed before recovery"
            );
        }
        let mut files = Vec::new();
        let skipped =
            collect_shared_directory_files_with_policy(&walk_path, &mut files, &policy, true)?;
        let mut storage = DownloadStorageExclusions::new(&metadata)?;
        let check_delivery = metadata.delivery_output_exclusions_present()?;
        let mut allowed = Vec::with_capacity(files.len());
        for file in files {
            if !storage.contains_file(&file.path)?
                && !(check_delivery && metadata.delivery_output_is_excluded(&file.path)?)
            {
                allowed.push(file);
            }
        }
        Ok::<_, anyhow::Error>((watermark, identity, allowed, skipped))
    })
    .await??;
    check_scan_ignore_policy(core, revision)?;
    record_reload_progress(core, |progress| {
        progress.phase = "planning".into();
        progress.scanned_count = files.len();
        progress.skipped_intake_count = skipped;
    });
    let root = long_path(&path);
    let members = files
        .iter()
        .map(|file| {
            let relative = file.path.strip_prefix(&root)?.to_path_buf();
            let fingerprint = file
                .source_fingerprint
                .clone()
                .context("watched-root candidate lacks a verified fingerprint")?;
            Ok((file.path.clone(), relative, fingerprint))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut plan = plan_incremental_reload_for(core, files, ReloadScope::WatchRecovery).await?;
    plan.stats.skipped_intake_count = skipped;
    record_reload_progress(core, |progress| {
        *progress = plan.stats.into_diagnostics(
            "hashing",
            true,
            core.shared_reload_pending.load(Ordering::Acquire),
        );
    });
    anyhow::ensure!(
        hash_reload_targets(core, plan.to_hash, revision).await?,
        "watched-root payload verification was incomplete"
    );
    anyhow::ensure!(
        core.lifecycle_state_name() == "running",
        "daemon is closing"
    );

    // A native identity probe can block on an unavailable mount. Only
    // fence the transaction, and reject observations from an older epoch.
    let epoch = core.ed2k_transfers.root_observation_epoch().await;
    let RootIoResult::DirectoryIdentity(observed) =
        run_root_io(core, RootIoRequest::DirectoryIdentity(path.clone())).await?
    else {
        unreachable!()
    };
    anyhow::ensure!(
        observed.context("watched-root identity unavailable")? == identity,
        "watched-root directory changed during recovery"
    );
    anyhow::ensure!(
        core.lifecycle_state_name() == "running",
        "daemon is closing"
    );
    let mutation = core
        .ed2k_transfers
        .begin_observed_root_mutation(epoch)
        .await?
        .context("root state changed during watched-root identity probe")?;
    let metadata = core.metadata_store.clone();
    let changed = tokio::task::spawn_blocking(move || {
        let _mutation = mutation;
        let mut storage = DownloadStorageExclusions::new(&metadata)?;
        let mut allowed = Vec::with_capacity(members.len());
        for member in members {
            if storage.verifies_public_file(&member.0, &member.2)? {
                allowed.push(member);
            }
        }
        metadata.recover_watched_root_memberships(&path, &watermark, allowed)
    })
    .await??;
    for reused in plan.reused_shares {
        register_monitor_shared_hash(
            core,
            reused.source_path,
            &reused.file_hash,
            reused.source_fingerprint,
        )
        .await;
    }
    record_reload_progress(core, |progress| progress.phase = "rebuilding".into());
    // Membership is authoritative even if closing interrupts cache refresh.
    // Startup reconstructs it from the same durable eligibility state.
    for hash in changed {
        if core.lifecycle_state_name() != "running" {
            break;
        }
        if let Err(error) = core
            .ed2k_transfers
            .refresh_shared_catalog_entry(&Ed2kHash::from_bytes(hash).to_string())
            .await
        {
            // The committed membership revision will not be repeated by the
            // next walk. Repair publication from the durable catalog now.
            tracing::warn!(root_id = id, %error, "watch recovery catalog refresh failed");
            let running = core.clone();
            core.ed2k_transfers
                .refresh_complete_shared_catalog_while(move || {
                    running.lifecycle_state_name() == "running"
                })
                .await?;
            break;
        }
    }
    core.queue_ed2k_shared_catalog_publish();
    Ok(())
}

fn watched_root_identity(path: &Path) -> Result<NativeDirectoryScanIdentity> {
    native_directory_scan_identity(&long_path(path)).context("watched-root identity unavailable")
}
