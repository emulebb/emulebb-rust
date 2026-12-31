//! Apply settled path notifications without walking all watched files.
//! Catalog mutations remain with the transfer runtime. An uncertain result
//! goes back to the monitor for reconciliation against the captured root IDs.

use super::{
    AdmissionSource, Ed2kSharedSourceInvalidation, EmulebbCore, NativeFileFingerprint,
    SharePathIgnored, TargetedRehashOutcome, VerifiedPathAdmission, admit_verified_path,
    forget_stale_shares, load_shared_file_ignore_policy, monitor_shared_key,
    monitored_file_fingerprint, reconcile_invalidated_shared_source, register_monitor_shared_hash,
};
use anyhow::Context;
use std::path::Path;

#[cfg(test)]
mod tests;

/// A case-only rename can leave both spellings resolvable on this volume.
/// Rule out distinct ASCII names cheaply. Let the filesystem resolve other
/// spellings, including non-ASCII case variants and independent hard links.
async fn same_monitored_entry(left: &Path, right: &Path) -> std::io::Result<bool> {
    if left.parent() != right.parent() {
        return Ok(false);
    }
    let old = left.file_name().unwrap_or_default();
    let new = right.file_name().unwrap_or_default();
    if old.is_ascii() && new.is_ascii() && !old.eq_ignore_ascii_case(new) {
        return Ok(false);
    }
    let resolved = match tokio::fs::canonicalize(right).await {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(tokio::fs::canonicalize(left).await? == resolved)
}

/// Withdraw a displaced offer even if delivery preceded the watcher.
async fn withdraw_displaced_path(
    core: &EmulebbCore,
    destination: &Path,
    incoming: Option<&NativeFileFingerprint>,
) -> anyhow::Result<()> {
    // WHY: A delivery can reach SQLite before the watcher records the path.
    // Rebinding the path cascades its memberships to the incoming hash, so
    // finish the displaced hash's publication first, including any surviving alias.
    let metadata = core.metadata_store.clone();
    let path = destination.to_path_buf();
    let Some(entry) =
        tokio::task::spawn_blocking(move || metadata.local_reload_entry(&path)).await??
    else {
        return Ok(());
    };
    let displaced = emulebb_kad_proto::Ed2kHash::from_bytes(entry.file_hash).to_string();
    if incoming.is_none_or(|current| !entry.source_fingerprint.safely_matches(current)) {
        core.ed2k_transfers
            .withdraw_monitored_shared_path(&displaced, destination)
            .await?;
        let mut state = core.state.lock().await;
        if state
            .monitor_shared_hashes
            .get(destination)
            .is_some_and(|entry| entry.hash.eq_ignore_ascii_case(&displaced))
        {
            state.monitor_shared_hashes.remove(destination);
        }
        drop(state);
        core.queue_ed2k_shared_catalog_publish();
        revalidate_surviving_link(core, &displaced, &entry.source_fingerprint).await?;
    }
    Ok(())
}

/// Unlinking one hard link can change the surviving inode's change time.
/// Revalidate only the selected survivor of the same identity. Never infer
/// verified bytes from a file ID or from unchanged size alone.
async fn revalidate_surviving_link(
    core: &EmulebbCore,
    hash: &str,
    previous: &NativeFileFingerprint,
) -> anyhow::Result<()> {
    // The catalog may already exclude the link because its fingerprint
    // changed. Use the durable membership to find one candidate to recheck.
    let hash = hash.to_owned();
    let metadata = core.metadata_store.clone();
    let Some(survivor) =
        tokio::task::spawn_blocking(move || metadata.active_local_file_by_hash(&hash)).await??
    else {
        return Ok(());
    };
    if survivor.verified_fingerprint.identity != previous.identity {
        return Ok(());
    }
    let current = monitored_file_fingerprint(core, &survivor.path)
        .await
        .context("could not inspect surviving shared link")?;
    if !survivor.verified_fingerprint.safely_matches(&current) {
        let invalidation = Ed2kSharedSourceInvalidation {
            file_hash: survivor.file_hash,
            source_path: survivor.path,
        };
        if let TargetedRehashOutcome::Retry(error) =
            reconcile_invalidated_shared_source(core, &invalidation).await
        {
            return Err(error);
        }
    }
    Ok(())
}

/// A paired event can arrive after a second removal or a change of policy.
/// Neither path should retain an offer when the new name cannot be shared.
async fn retire_rename_paths(core: &EmulebbCore, from: &Path, to: &Path) -> bool {
    let mut reconcile = false;
    for path in [from, to] {
        if let Err(error) = withdraw_displaced_path(core, path, None).await {
            tracing::warn!(path = %path.display(), %error, "failed to retire monitored rename path");
            reconcile = true;
        }
    }
    reconcile
}

/// Reuse verified metadata when the source identity survives a rename.
/// Request a recovery scan for directories or uncertain results.
pub(super) async fn auto_relocate_monitored_path(
    core: &EmulebbCore,
    from: &Path,
    to: &Path,
) -> bool {
    let old_key = monitor_shared_key(from);
    let new_key = monitor_shared_key(to);
    if old_key == new_key {
        // Withdrawing the source after admission would retire the new path too.
        return auto_share_monitored_path(core, to).await;
    }
    // A stale notification can follow a successful delivery at the old name.
    // Reconcile both current files unless this is one case-insensitive entry.
    match tokio::fs::symlink_metadata(&old_key).await {
        Ok(metadata) if metadata.is_file() => {
            match same_monitored_entry(&old_key, &new_key).await {
                Ok(true) => {}
                Ok(false) => {
                    let lost = auto_share_monitored_path(core, from).await;
                    return auto_share_monitored_path(core, to).await || lost;
                }
                Err(error) => {
                    tracing::warn!(path = %from.display(), %error, "failed to resolve monitored rename");
                    return true;
                }
            }
        }
        Ok(_) => return true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(path = %from.display(), %error, "failed to inspect monitored rename source");
            return true;
        }
    }
    let previous = core
        .state
        .lock()
        .await
        .monitor_shared_hashes
        .get(&old_key)
        .cloned();
    let Some(previous) = previous else {
        let lost = auto_unshare_monitored_path(core, from).await;
        return auto_share_monitored_path(core, to).await || lost;
    };
    let metadata = match tokio::fs::metadata(&new_key).await {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(metadata) => {
            let lost = retire_rename_paths(core, &old_key, &new_key).await;
            return lost || metadata.is_dir();
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return retire_rename_paths(core, &old_key, &new_key).await;
        }
        Err(error) => {
            tracing::warn!(path = %to.display(), %error, "failed to inspect monitored rename destination");
            return true;
        }
    };
    match load_shared_file_ignore_policy(core) {
        Ok(policy) if policy.should_ignore(&new_key, &metadata) => {
            return retire_rename_paths(core, &old_key, &new_key).await;
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(
                path = %to.display(),
                error = %error,
                "failed to load shared-file exclusions for monitored rename",
            );
            return true;
        }
    }
    let source_fingerprint = monitored_file_fingerprint(core, &new_key).await;
    let identity_unchanged = previous
        .source_fingerprint
        .as_ref()
        .zip(source_fingerprint.as_ref())
        .is_some_and(|(stored, current)| stored.safely_matches(current));
    if !identity_unchanged {
        let lost = auto_unshare_monitored_path(core, from).await;
        return auto_share_monitored_path(core, to).await || lost;
    }
    let Some(fingerprint) = source_fingerprint.as_ref() else {
        return false;
    };
    if let Err(error) = withdraw_displaced_path(core, &new_key, Some(fingerprint)).await {
        tracing::warn!(path = %to.display(), %error, "failed to withdraw replaced shared path");
        return true;
    }
    let metadata = core.metadata_store.clone();
    let new_path = new_key.clone();
    let hash = previous.hash.clone();
    let cached_fingerprint = fingerprint.clone();
    let cache_result = tokio::task::spawn_blocking(move || {
        if !emulebb_ed2k::ed2k_transfer::DownloadStorageExclusions::new(&metadata)?
            .verifies_public_file(&new_path, &cached_fingerprint)?
        {
            return Ok(false);
        }
        let existing = metadata
            .reusable_local_file_by_identity(&cached_fingerprint)?
            .context("renamed source has no matching verified identity evidence")?;
        anyhow::ensure!(
            existing.file_hash == hash,
            "renamed source identity belongs to different content"
        );
        let evidence = emulebb_metadata::NativeFileIdentityEvidence::new(
            cached_fingerprint.identity,
            existing.secondary_identity,
        )?;
        metadata.upsert_local_file_instance(&new_path, &hash, &cached_fingerprint, evidence)?;
        Ok::<_, anyhow::Error>(true)
    })
    .await;
    match cache_result {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => return retire_rename_paths(core, &old_key, &new_key).await,
        Ok(Err(error)) => {
            tracing::warn!(from = %from.display(), to = %to.display(), %error, "failed to cache renamed shared path");
            return true;
        }
        Err(error) => {
            tracing::warn!(from = %from.display(), to = %to.display(), %error, "renamed shared path cache task panicked");
            return true;
        }
    }
    match admit_verified_path(
        core,
        &new_key,
        fingerprint,
        &previous.hash,
        AdmissionSource::Watch,
    )
    .await
    {
        Ok(VerifiedPathAdmission::Admitted) => {
            if let Err(error) = core
                .ed2k_transfers
                .withdraw_monitored_shared_path(&previous.hash, &old_key)
                .await
            {
                tracing::warn!(from = %from.display(), %error, "failed to withdraw renamed old path");
                return true;
            }
            let current_hash = previous.hash.clone();
            let mut state = core.state.lock().await;
            state.monitor_shared_hashes.remove(&old_key);
            state.monitor_shared_hashes.insert(
                new_key,
                crate::core_state::MonitoredSharedFile {
                    hash: previous.hash,
                    source_fingerprint,
                },
            );
            drop(state);
            if let Err(error) = core
                .ed2k_transfers
                .refresh_shared_catalog_entry(&current_hash)
                .await
            {
                tracing::warn!(%error, "failed to refresh catalog after monitored rename");
                return true;
            }
            core.queue_ed2k_shared_catalog_publish();
        }
        Ok(
            VerifiedPathAdmission::Ignored
            | VerifiedPathAdmission::OutsideRoots
            | VerifiedPathAdmission::Ineligible,
        ) => return retire_rename_paths(core, &old_key, &new_key).await,
        Err(error) => {
            tracing::warn!(from = %from.display(), to = %to.display(), %error, "failed to admit renamed shared path");
            return true;
        }
    }
    false
}

#[derive(Clone)]
enum MonitoredAliases {
    Relocate(NativeFileFingerprint),
    Retire(String),
}

/// Reconcile missing tracked paths. Only a completed relocation can skip ingestion.
async fn reconcile_monitored_aliases(
    core: &EmulebbCore,
    key: &Path,
    action: MonitoredAliases,
) -> anyhow::Result<bool> {
    let mut cursor = Some(i64::MIN);
    while let Some(after) = cursor {
        let metadata = core.metadata_store.clone();
        let query = action.clone();
        let (paths, next) = tokio::task::spawn_blocking(move || {
            let (mut paths, next) = match query {
                MonitoredAliases::Relocate(current) => {
                    metadata.local_identity_alias_page(&current, after)
                }
                MonitoredAliases::Retire(hash) => metadata.local_content_alias_page(&hash, after),
            }?;
            for (path, _) in &mut paths {
                *path = monitor_shared_key(path);
            }
            Ok::<_, anyhow::Error>((paths, next))
        })
        .await??;
        cursor = next;
        if paths.is_empty() {
            continue;
        }
        // WHY: SQLite also remembers withdrawn paths. Only inspect candidates
        // still tracked by this watcher, without walking the entire map under lock.
        let candidates = {
            let state = core.state.lock().await;
            paths
                .into_iter()
                .filter_map(|(path, hash)| {
                    let entry = state.monitor_shared_hashes.get(&path)?;
                    if path == key || !entry.hash.eq_ignore_ascii_case(&hash) {
                        return None;
                    }
                    if let MonitoredAliases::Relocate(current) = &action
                        && entry.source_fingerprint.as_ref() != Some(current)
                    {
                        return None;
                    }
                    Some((path, entry.clone()))
                })
                .collect::<Vec<_>>()
        };
        for (path, tracked) in candidates {
            match tokio::fs::symlink_metadata(&path).await {
                Ok(metadata) if metadata.is_file() => {
                    if !same_monitored_entry(&path, key).await? {
                        continue;
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            match &action {
                MonitoredAliases::Relocate(current) => {
                    if core.state.lock().await.monitor_shared_hashes.get(&path) != Some(&tracked) {
                        continue;
                    }
                    if Box::pin(auto_relocate_monitored_path(core, &path, key)).await {
                        anyhow::bail!("monitored relocation requires recovery");
                    }
                    // A historical membership can outlive a failed admission.
                    let state = core.state.lock().await;
                    if state.monitor_shared_hashes.get(key).is_some_and(|entry| {
                        entry.hash.eq_ignore_ascii_case(&tracked.hash)
                            && entry.source_fingerprint.as_ref() == Some(current)
                    }) {
                        return Ok(true);
                    }
                }
                MonitoredAliases::Retire(_) => {
                    unshare_tracked_path(core, &path, Some(&tracked)).await?;
                }
            }
        }
    }
    Ok(false)
}

/// Auto-share a file picked up by the live monitor. Goes through the same ingest
/// path as a manual share (MD4/AICH/catalog consistent), then records the
/// source-path -> hash mapping so a later remove can resolve it. Re-sharing an
/// already-shared identical file needs only a fingerprint check. A confirmed
/// removal retires the tracked offer. Uncertain reads request reconciliation.
/// Returns true when the destination or an alias needs scoped recovery.
pub(super) async fn auto_share_monitored_path(core: &EmulebbCore, path: &Path) -> bool {
    let key = monitor_shared_key(path);
    // A replacement or mount transition can race the stat, open and hash.
    // Take one fresh observation without sleeping behind the global scan gate.
    for attempt in 0..2 {
        match try_share_monitored_path(core, &key).await {
            Ok(recovery) => return recovery,
            Err(error) if error.is::<SharePathIgnored>() => {
                return auto_unshare_monitored_path(core, &key).await;
            }
            Err(error) => {
                // Delivery owns unfinished output. Its final commit handles admission.
                let metadata = core.metadata_store.clone();
                let candidate = key.clone();
                let excluded = tokio::task::spawn_blocking(move || {
                    metadata.delivery_output_is_excluded(&candidate)
                })
                .await;
                if matches!(excluded, Ok(Ok(true))) {
                    return false;
                }
                if attempt == 0 {
                    tracing::debug!(path = %key.display(), %error, "retrying interrupted watcher admission");
                    tokio::task::yield_now().await;
                } else {
                    tracing::warn!(path = %key.display(), %error, "monitored file needs reconciliation");
                }
            }
        }
    }
    true
}

async fn try_share_monitored_path(core: &EmulebbCore, key: &Path) -> anyhow::Result<bool> {
    match tokio::fs::metadata(key).await {
        Ok(metadata) if metadata.is_file() => {}
        Ok(metadata) => {
            let lost = auto_unshare_monitored_path(core, key).await;
            return Ok(lost || metadata.is_dir());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(auto_unshare_monitored_path(core, key).await);
        }
        Err(error) => return Err(error.into()),
    }
    let current = monitored_file_fingerprint(core, key)
        .await
        .context("monitored file unavailable after inspection")?;
    if core
        .state
        .lock()
        .await
        .monitor_shared_hashes
        .get(key)
        .and_then(|entry| entry.source_fingerprint.as_ref())
        .is_some_and(|stored| stored.safely_matches(&current))
    {
        // Only successful admissions register a settled identity.
        return Ok(false);
    }
    // Reuse a vanished path on an unpaired rename. A live hard link remains independent.
    if reconcile_monitored_aliases(core, key, MonitoredAliases::Relocate(current.clone())).await? {
        return Ok(false);
    }
    // A changed fingerprint also takes this path for a paired rename.
    // Retire the previous owner before ingest can rebind its path ID.
    withdraw_displaced_path(core, key, Some(&current)).await?;
    let share = core
        .share_native_local_file_with_progress(key, None, None)
        .await?;
    match admit_verified_path(core, key, &current, &share.hash, AdmissionSource::Watch).await? {
        VerifiedPathAdmission::Admitted => {}
        VerifiedPathAdmission::Ignored => return Ok(auto_unshare_monitored_path(core, key).await),
        VerifiedPathAdmission::Ineligible | VerifiedPathAdmission::OutsideRoots => return Ok(true),
    }
    let replaced =
        register_monitor_shared_hash(core, key.to_path_buf(), &share.hash, Some(current)).await;
    if let Some(replaced) = replaced {
        forget_stale_shares(core, &[replaced.hash], &share.hash).await;
    }
    // Registration succeeded. Replaying this event would hit the fast path,
    // so record unresolved alias work against the original root IDs.
    if let Err(error) =
        reconcile_monitored_aliases(core, key, MonitoredAliases::Retire(share.hash.clone())).await
    {
        tracing::warn!(path = %key.display(), %error, "failed to check monitored copies");
        return Ok(true);
    }
    tracing::debug!(path = %key.display(), hash = %share.hash, "auto-shared monitored file");
    Ok(false)
}

/// Withdraw a confirmed removal or exclusion. The watcher cache covers startup and
/// live scans. A recently delivered path may still have only a durable binding.
pub(super) async fn auto_unshare_monitored_path(core: &EmulebbCore, path: &Path) -> bool {
    if let Err(error) = unshare_tracked_path(core, path, None).await {
        tracing::warn!(path = %path.display(), %error, "failed to withdraw monitored path");
        return true;
    }
    false
}

async fn unshare_tracked_path(
    core: &EmulebbCore,
    path: &Path,
    expected: Option<&crate::core_state::MonitoredSharedFile>,
) -> anyhow::Result<()> {
    let key = monitor_shared_key(path);
    let tracked = core
        .state
        .lock()
        .await
        .monitor_shared_hashes
        .get(&key)
        .cloned();
    let Some(tracked) = tracked else {
        if expected.is_none() {
            return withdraw_displaced_path(core, &key, None).await;
        }
        return Ok(());
    };
    // A path can be registered again during the filesystem probe. Retain the
    // previous owner until the SQL and catalog change has succeeded.
    if expected.is_some_and(|entry| entry != &tracked) {
        return Ok(());
    }
    core.ed2k_transfers
        .withdraw_monitored_shared_path(&tracked.hash, &key)
        .await?;
    let mut state = core.state.lock().await;
    if state.monitor_shared_hashes.get(&key) == Some(&tracked) {
        state.monitor_shared_hashes.remove(&key);
    }
    drop(state);
    core.queue_ed2k_shared_catalog_publish();
    if let Some(previous) = &tracked.source_fingerprint {
        revalidate_surviving_link(core, &tracked.hash, previous).await?;
    }
    tracing::debug!(path = %path.display(), hash = %tracked.hash, "withdrew monitored shared path");
    Ok(())
}
