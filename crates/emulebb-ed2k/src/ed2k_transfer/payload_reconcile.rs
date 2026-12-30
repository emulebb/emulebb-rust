//! Reconcile persisted download authority with the actual extent of `pieces.bin`.

use std::{
    path::{Path, PathBuf},
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::NativeFileFingerprint;

use crate::long_path::long_path;

use super::deliver::{DeliveredOutputIdentity, classify_delivered_output};
use super::fs_durability::sync_parent_directory;
use super::manifest::{expected_piece_length, rebuild_verified_ranges};
use super::{
    Ed2kDeliveryState, Ed2kDownloadStorageReconciliation, Ed2kResumeManifest, Ed2kTransferRuntime,
    Ed2kTransferState, PAYLOAD_FILE_NAME,
};

#[derive(Debug)]
struct VerifiedRecoveryPayload {
    path: PathBuf,
    fingerprint: Option<NativeFileFingerprint>,
}

#[derive(Debug)]
struct VerifiedStagedPayload {
    path: PathBuf,
    fingerprint: Option<NativeFileFingerprint>,
}

static PAYLOAD_QUARANTINE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

impl Ed2kTransferRuntime {
    #[cfg(test)]
    pub(super) async fn reconcile_download_storage(
        &self,
        token: emulebb_metadata::JobToken,
    ) -> Result<Ed2kDownloadStorageReconciliation> {
        self.reconcile_download_storage_with_space(token, &()).await
    }

    /// Reconcile every internally managed download before transfer hydration or
    /// network publication can expose it.
    ///
    /// Incomplete progress unsupported by durable bytes is demoted. Completed
    /// payloads that fail whole-file identity verification are restored from a
    /// verified delivered output when one exists; otherwise completion and every
    /// piece claim are demoted so the transfer can resume. Invalid regular files
    /// are quarantined, while wrong filesystem types fail startup untouched.
    pub async fn reconcile_download_storage_with_space(
        &self,
        token: emulebb_metadata::JobToken,
        space: &impl super::DeliverySpace,
    ) -> Result<Ed2kDownloadStorageReconciliation> {
        let mut reconciliation = Ed2kDownloadStorageReconciliation::default();
        let metadata = self.metadata.clone();
        let job = tokio::task::spawn_blocking(move || metadata.download_job(token.job_id))
            .await
            .context("job reconciliation lookup failed")??
            .context("missing job")?;
        anyhow::ensure!(
            job.token == token,
            "stale storage reconciliation generation"
        );
        // Historical completion is never revoked by a later missing/replaced
        // output or pending internal retirement. Explicit re-download is a new job.
        if job.finalized_at_s.is_some() || job.removed_at_s.is_some() {
            return Ok(reconciliation);
        }
        self.prepare_download_job_storage(token).await?;
        let file_hash = job.file_hash;
        let lifecycle_guard = self.lock_lifecycle(token.job_id).await;
        self.recover_delivery_attempt_unlocked(token, &lifecycle_guard, space)
            .await?;
        let snapshot = {
            let _manifest_guard = self.lock_manifest(token).await;
            let Some(manifest) = self.load_manifest_optional_unlocked(token).await? else {
                return Ok(reconciliation);
            };
            manifest
        };

        reconciliation.inspected_downloads = reconciliation.inspected_downloads.saturating_add(1);
        let transfer_dir = self.transfer_dir(token.job_id)?;
        let transfer_dir_id = match tokio::fs::symlink_metadata(&transfer_dir).await {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.file_type().is_dir(),
                    "persisted ED2K download {file_hash} owns {}, but the path is not a directory",
                    transfer_dir.display()
                );
                file_id::get_file_id(long_path(&transfer_dir)).with_context(|| {
                    format!(
                        "failed to identify ED2K transfer directory {}",
                        transfer_dir.display()
                    )
                })?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(error)
                    .context("established job directory disappeared before reconciliation");
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to inspect ED2K transfer directory {}",
                        transfer_dir.display()
                    )
                });
            }
        };

        let payload_path = transfer_dir.join(PAYLOAD_FILE_NAME);
        let payload_len = match tokio::fs::symlink_metadata(&payload_path).await {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.file_type().is_file(),
                    "persisted ED2K download {file_hash} owns {}, but the payload is not a regular file",
                    payload_path.display()
                );
                Some(metadata.len())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to inspect ED2K payload {}", payload_path.display())
                });
            }
        };

        if !snapshot.completed {
            let _manifest_guard = self.lock_manifest(token).await;
            let mut manifest = self.load_manifest_unlocked(token).await?.edit()?;
            anyhow::ensure!(
                *manifest == *snapshot,
                "persisted ED2K download {file_hash} changed during storage reconciliation"
            );
            let reset_pieces = reconcile_manifest_payload_len(
                &mut manifest,
                payload_len.unwrap_or(0),
                LossScope::Startup,
            );
            if persist_reconciled_manifest(self, &manifest, reset_pieces, &_manifest_guard).await? {
                reconciliation.demoted_downloads =
                    reconciliation.demoted_downloads.saturating_add(1);
                reconciliation.reset_pieces =
                    reconciliation.reset_pieces.saturating_add(reset_pieces);
            }
            return Ok(reconciliation);
        }

        let expected_hash = Ed2kHash::from_str(&snapshot.file_hash)
            .with_context(|| format!("invalid ED2K file hash {}", snapshot.file_hash))?
            .0;
        if payload_len == Some(snapshot.file_size) {
            let identity = classify_delivered_output(
                &payload_path,
                snapshot.payload_fingerprint.as_ref(),
                snapshot.file_size,
                expected_hash,
            )
            .await?;
            if let DeliveredOutputIdentity::Matching(payload_fingerprint) = identity {
                persist_verified_canonical_state(self, &snapshot, payload_fingerprint).await?;
                return Ok(reconciliation);
            }
        }

        if let Some(recovery) = verified_recovery_payload(&snapshot).await? {
            let staged = stage_verified_payload(
                &recovery.path,
                &transfer_dir,
                snapshot.file_size,
                expected_hash,
            )
            .await?;
            let restore_result = async {
                let manifest_guard = self.lock_manifest(token).await;
                let mut manifest = self.load_manifest_unlocked(token).await?.edit()?;
                anyhow::ensure!(
                    *manifest == *snapshot,
                    "persisted ED2K download {file_hash} changed during payload restoration"
                );
                self.invalidate_payload_handle(token);
                ensure_transfer_directory_identity(&transfer_dir, &transfer_dir_id).await?;
                if quarantine_payload_if_present(&payload_path)
                    .await?
                    .is_some()
                {
                    reconciliation.quarantined_payloads =
                        reconciliation.quarantined_payloads.saturating_add(1);
                }
                replace_file_atomically_async(&staged.path, &payload_path).await?;
                manifest.payload_fingerprint = verified_replaced_payload_fingerprint(
                    &payload_path,
                    staged.fingerprint.as_ref(),
                );
                // Payload checkpoints cannot replace persisted Delivered authority.
                // Keep that evidence intact until the retained, exact-snapshot
                // verification transition publishes the content-only proof.
                if *manifest != *snapshot {
                    self.store_manifest_unlocked(&manifest, manifest_guard.clone())
                        .await?;
                }
                if manifest.delivery_state == Ed2kDeliveryState::Delivered
                    && manifest.source_fingerprint != recovery.fingerprint
                {
                    let verified = recovery.fingerprint.as_ref().context(
                        "recovered delivered bytes lack stable native verification evidence",
                    )?;
                    let receipt = self.local_mutations.submit_delivery_verification(
                        self,
                        token,
                        &recovery.path,
                        snapshot.source_fingerprint.as_ref(),
                        snapshot.delivery_ownership,
                        verified,
                        manifest_guard,
                    )?;
                    receipt
                        .await
                        .context("delivery verification owner stopped")??;
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if restore_result.is_err()
                && let Err(error) = remove_file_if_exists(&staged.path).await
            {
                tracing::warn!(
                    %error,
                    path = %staged.path.display(),
                    "failed to remove payload recovery temporary"
                );
            }
            restore_result?;
            reconciliation.restored_payloads = reconciliation.restored_payloads.saturating_add(1);
            return Ok(reconciliation);
        }

        let _manifest_guard = self.lock_manifest(token).await;
        let mut manifest = self.load_manifest_unlocked(token).await?.edit()?;
        anyhow::ensure!(
            *manifest == *snapshot,
            "persisted ED2K download {file_hash} changed during completion demotion"
        );
        self.invalidate_payload_handle(token);
        ensure_transfer_directory_identity(&transfer_dir, &transfer_dir_id).await?;
        if quarantine_payload_if_present(&payload_path)
            .await?
            .is_some()
        {
            reconciliation.quarantined_payloads =
                reconciliation.quarantined_payloads.saturating_add(1);
        }
        create_empty_payload(&payload_path).await?;
        let reset_pieces = demote_completed_manifest(&mut manifest);
        self.store_manifest_unlocked(&manifest, _manifest_guard.clone())
            .await?;
        self.upsert_verified_catalog_entry(&manifest).await;
        reconciliation.demoted_downloads = reconciliation.demoted_downloads.saturating_add(1);
        reconciliation.reset_pieces = reconciliation.reset_pieces.saturating_add(reset_pieces);
        Ok(reconciliation)
    }
}

async fn verified_recovery_payload(
    manifest: &Ed2kResumeManifest,
) -> Result<Option<VerifiedRecoveryPayload>> {
    let (path, recorded_fingerprint) = match manifest.delivery_state {
        Ed2kDeliveryState::Delivered => (
            manifest.delivered_path.clone().with_context(|| {
                format!(
                    "delivered transfer {} has no recorded output path",
                    manifest.file_hash
                )
            })?,
            manifest.source_fingerprint.clone(),
        ),
        Ed2kDeliveryState::Pending => return Ok(None),
    };
    let expected_hash = Ed2kHash::from_str(&manifest.file_hash)
        .with_context(|| format!("invalid ED2K file hash {}", manifest.file_hash))?
        .0;
    match classify_delivered_output(
        &path,
        recorded_fingerprint.as_ref(),
        manifest.file_size,
        expected_hash,
    )
    .await?
    {
        DeliveredOutputIdentity::Matching(fingerprint) => {
            Ok(Some(VerifiedRecoveryPayload { path, fingerprint }))
        }
        DeliveredOutputIdentity::Missing | DeliveredOutputIdentity::Foreign => Ok(None),
    }
}

async fn persist_verified_canonical_state(
    runtime: &Ed2kTransferRuntime,
    snapshot: &Ed2kResumeManifest,
    payload_fingerprint: Option<NativeFileFingerprint>,
) -> Result<()> {
    {
        let _manifest_guard = runtime.lock_manifest(snapshot.token).await;
        let mut manifest = runtime
            .load_manifest_unlocked(snapshot.token)
            .await?
            .edit()?;
        anyhow::ensure!(
            manifest == *snapshot,
            "persisted ED2K download {} changed during canonical payload verification",
            snapshot.file_hash
        );
        manifest.payload_fingerprint = payload_fingerprint;
        if manifest != *snapshot {
            runtime
                .store_manifest_unlocked(&manifest, _manifest_guard.clone())
                .await?;
        }
    }
    Ok(())
}

async fn stage_verified_payload(
    source: &Path,
    transfer_dir: &Path,
    expected_size: u64,
    expected_hash: [u8; 16],
) -> Result<VerifiedStagedPayload> {
    let named = tempfile::Builder::new()
        .prefix(".pieces-restoring-")
        .tempfile_in(long_path(transfer_dir))
        .with_context(|| {
            format!(
                "failed to create payload recovery temp in {}",
                transfer_dir.display()
            )
        })?;
    let (temp_file, temp_path) = named.into_parts();
    let mut output = tokio::fs::File::from_std(temp_file);
    let mut input = tokio::fs::File::open(long_path(source))
        .await
        .with_context(|| format!("failed to open recovery payload {}", source.display()))?;
    let copied = tokio::io::copy(&mut input, &mut output)
        .await
        .with_context(|| format!("failed to copy recovery payload {}", source.display()))?;
    anyhow::ensure!(
        copied == expected_size,
        "recovery payload {} changed length during copy",
        source.display()
    );
    output.sync_all().await?;
    drop(output);
    let DeliveredOutputIdentity::Matching(fingerprint) =
        classify_delivered_output(&temp_path, None, expected_size, expected_hash).await?
    else {
        anyhow::bail!(
            "copied recovery payload {} failed ED2K identity verification",
            source.display()
        );
    };
    let path = temp_path
        .keep()
        .map_err(|error| error.error)
        .context("failed to preserve verified payload recovery temp")?;
    Ok(VerifiedStagedPayload { path, fingerprint })
}

fn verified_replaced_payload_fingerprint(
    payload_path: &Path,
    staged_fingerprint: Option<&NativeFileFingerprint>,
) -> Option<NativeFileFingerprint> {
    let metadata = payload_path.symlink_metadata().ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    let current = super::ingest::native_file_fingerprint(payload_path)?;
    staged_fingerprint
        .filter(|staged| {
            staged.identity == current.identity
                && staged.size_bytes == current.size_bytes
                && staged.modified == current.modified
                && staged.modified.nanoseconds != 0
        })
        .map(|_| current)
}

fn demote_completed_manifest(manifest: &mut Ed2kResumeManifest) -> usize {
    let mut reset_pieces = 0usize;
    for piece in &mut manifest.pieces {
        if piece.state != Ed2kTransferState::Missing
            || piece.bytes_written != 0
            || piece.block_bitmap.is_some()
            || piece.ich_corrupted
        {
            reset_pieces = reset_pieces.saturating_add(1);
        }
        piece.state = Ed2kTransferState::Missing;
        piece.bytes_written = 0;
        piece.block_bitmap = None;
        piece.ich_corrupted = false;
    }
    manifest.completed = false;
    manifest.final_rehash_pending = false;
    manifest.transfer_row_removed = false;
    manifest.delivery_state = Ed2kDeliveryState::Pending;
    manifest.delivery_ownership = super::Ed2kDeliveryOwnership::None;
    manifest.delivered_path = None;
    manifest.source_fingerprint = None;
    manifest.payload_fingerprint = None;
    rebuild_verified_ranges(manifest);
    reset_pieces
}

async fn replace_file_atomically_async(source: &Path, destination: &Path) -> Result<()> {
    let source = source.to_path_buf();
    let destination = destination.to_path_buf();
    let replace_destination = destination.clone();
    tokio::task::spawn_blocking(move || replace_file_atomically(&source, &replace_destination))
        .await
        .context("payload recovery replace task failed")?
        .with_context(|| format!("failed to replace payload {}", destination.display()))
}

pub(super) async fn existing_transfer_directory_identity(
    transfer_dir: &Path,
) -> Result<file_id::FileId> {
    let metadata = tokio::fs::symlink_metadata(transfer_dir)
        .await
        .with_context(|| {
            format!(
                "failed to inspect ED2K transfer directory {}",
                transfer_dir.display()
            )
        })?;
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "ED2K transfer path {} is not a directory",
        transfer_dir.display()
    );
    file_id::get_file_id(long_path(transfer_dir)).with_context(|| {
        format!(
            "failed to identify ED2K transfer directory {}",
            transfer_dir.display()
        )
    })
}

pub(super) async fn ensure_transfer_directory_identity(
    transfer_dir: &Path,
    expected_id: &file_id::FileId,
) -> Result<()> {
    let metadata = tokio::fs::symlink_metadata(transfer_dir)
        .await
        .with_context(|| {
            format!(
                "failed to revalidate ED2K transfer directory {}",
                transfer_dir.display()
            )
        })?;
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "ED2K transfer directory {} changed filesystem type during storage reconciliation",
        transfer_dir.display()
    );
    let current_id = file_id::get_file_id(long_path(transfer_dir)).with_context(|| {
        format!(
            "failed to re-identify ED2K transfer directory {}",
            transfer_dir.display()
        )
    })?;
    anyhow::ensure!(
        &current_id == expected_id,
        "ED2K transfer directory {} changed identity during storage reconciliation",
        transfer_dir.display()
    );
    Ok(())
}

pub(super) async fn quarantine_payload_if_present(payload_path: &Path) -> Result<Option<PathBuf>> {
    match tokio::fs::symlink_metadata(payload_path).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect invalid payload {}",
                    payload_path.display()
                )
            });
        }
    }
    loop {
        let sequence = PAYLOAD_QUARANTINE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let quarantine_path = payload_path.with_file_name(format!(
            ".{PAYLOAD_FILE_NAME}.invalid-{sequence}.quarantine"
        ));
        match tokio::fs::rename(payload_path, &quarantine_path).await {
            Ok(()) => {
                sync_parent_directory(&quarantine_path).await?;
                tracing::warn!(
                    source = %payload_path.display(),
                    quarantine = %quarantine_path.display(),
                    "preserved invalid canonical ED2K payload under a quarantine name"
                );
                return Ok(Some(quarantine_path));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to quarantine invalid payload {}",
                        payload_path.display()
                    )
                });
            }
        }
    }
}

pub(super) async fn create_empty_payload(payload_path: &Path) -> Result<()> {
    let payload = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(payload_path)
        .await
        .with_context(|| format!("failed to create reset payload {}", payload_path.display()))?;
    payload
        .sync_all()
        .await
        .with_context(|| format!("failed to sync reset payload {}", payload_path.display()))?;
    drop(payload);
    sync_parent_directory(payload_path).await
}

#[cfg(not(windows))]
fn replace_file_atomically(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::rename(source, destination)?;
    if let Some(parent) = destination.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(windows)]
fn replace_file_atomically(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let source = long_path(source)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let destination = long_path(destination)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: both buffers are NUL-terminated UTF-16 paths and remain alive
    // for the call. The temporary is created beside the canonical payload, so
    // MoveFileExW performs one same-volume atomic replacement.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

async fn remove_file_if_exists(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to remove {}", path.display())),
    }
}

impl Ed2kTransferRuntime {
    /// Called only on confirmed loss inside the same owned directory while
    /// holding its I/O lock. Never read or hash sparse holes on a peer request.
    pub(super) async fn retire_lost_partial_ranges(
        &self,
        token: emulebb_metadata::JobToken,
        payload_len: u64,
        io: &super::store::ScopedLockGuard<emulebb_metadata::JobId>,
    ) -> Result<u64> {
        let Some(snapshot) = self.load_manifest_optional_unlocked(token).await? else {
            return Ok(0);
        };
        if snapshot.completed
            || snapshot.final_rehash_pending
            || snapshot.verified_ranges.is_empty()
        {
            return Ok(0);
        }
        let mut manifest = snapshot.edit()?;
        let reset = reconcile_manifest_payload_len(&mut manifest, payload_len, LossScope::Live);
        if reset != 0 {
            self.store_payload_verified_manifest(&manifest, io.clone())
                .await?;
            self.upsert_verified_catalog_entry_cached(&manifest).await;
            tracing::warn!(
                event = "partial_payload_loss",
                job_id = %token.job_id,
                payload_len,
                reset_pieces = reset,
                "withdrew unavailable partial data and requeued affected pieces"
            );
        }
        Ok(manifest
            .verified_ranges
            .last()
            .map_or(0, |range| range.end.min(payload_len)))
    }
}

#[derive(Clone, Copy)]
enum LossScope {
    // Keep the conservative startup rule when no live writer witnessed the file.
    Startup,
    // The live owner can retain complete parts before the observed cutoff.
    Live,
}

fn reconcile_manifest_payload_len(
    manifest: &mut Ed2kResumeManifest,
    payload_len: u64,
    scope: LossScope,
) -> usize {
    manifest.payload_fingerprint = None;
    let claimed_end = |piece: &super::Ed2kPieceState| {
        let index = u64::from(piece.piece_index);
        let part_len = expected_piece_length(manifest.file_size, manifest.piece_size, index);
        let claimed = if piece.state == Ed2kTransferState::Verified || piece.ich_corrupted {
            part_len
        } else if piece.block_bitmap.is_some() {
            piece
                .resolve_block_bitmap(part_len)
                .highest_present_end()
                .max(piece.bytes_written.min(part_len))
        } else {
            piece.bytes_written.min(part_len)
        };
        (claimed != 0).then(|| {
            index
                .saturating_mul(manifest.piece_size)
                .saturating_add(claimed)
        })
    };
    // Do not allocate a second part map. A live loss needs one pass only.
    let reset_all = matches!(scope, LossScope::Startup)
        && manifest
            .pieces
            .iter()
            .filter_map(claimed_end)
            .any(|end| end > payload_len);
    let mut reset = 0;
    if reset_all || matches!(scope, LossScope::Live) {
        for piece in &mut manifest.pieces {
            if !claimed_end(piece).is_some_and(|end| reset_all || end > payload_len) {
                continue;
            }
            piece.state = Ed2kTransferState::Missing;
            piece.bytes_written = 0;
            piece.block_bitmap = None;
            piece.ich_corrupted = false;
            reset += 1;
        }
    }
    rebuild_verified_ranges(manifest);
    if manifest.final_rehash_pending && !manifest.is_fully_verified() {
        manifest.final_rehash_pending = false;
    }
    reset
}

async fn persist_reconciled_manifest(
    runtime: &Ed2kTransferRuntime,
    manifest: &Ed2kResumeManifest,
    reset_pieces: usize,
    io: &super::store::ScopedLockGuard<emulebb_metadata::JobId>,
) -> Result<bool> {
    let persisted = runtime.load_manifest_unlocked(manifest.token).await?;
    if reset_pieces == 0
        && persisted.verified_ranges == manifest.verified_ranges
        && persisted.final_rehash_pending == manifest.final_rehash_pending
        && persisted.payload_fingerprint == manifest.payload_fingerprint
    {
        return Ok(false);
    }
    runtime
        .store_manifest_unlocked(manifest, io.clone())
        .await?;
    runtime.upsert_verified_catalog_entry(manifest).await;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use emulebb_kad_proto::Ed2kHash;
    use md4::{Digest, Md4};
    use uuid::Uuid;

    use super::*;
    use crate::ed2k_transfer::{Ed2kDeliveryOutcome, Ed2kPieceState, Ed2kTransferJob};
    use crate::paths::unique_test_dir;

    async fn seed_manifest(
        runtime: &Ed2kTransferRuntime,
        job: &Ed2kTransferJob,
        pieces: Vec<Ed2kPieceState>,
    ) {
        runtime.ensure_job(job).await.unwrap();
        let _guard = runtime.lock_manifest(job.token).await;
        let mut manifest = runtime
            .load_manifest_unlocked(job.token)
            .await
            .unwrap()
            .edit()
            .unwrap();
        manifest.pieces = pieces;
        rebuild_verified_ranges(&mut manifest);
        runtime
            .store_manifest_unlocked(&manifest, _guard.clone())
            .await
            .unwrap();
    }

    fn piece(piece_index: u32, state: Ed2kTransferState, bytes_written: u64) -> Ed2kPieceState {
        Ed2kPieceState {
            piece_index,
            state,
            bytes_written,
            block_bitmap: None,
            ich_corrupted: false,
        }
    }

    async fn complete_download(
        runtime: &Ed2kTransferRuntime,
        display_name: &str,
        payload: &[u8],
    ) -> Ed2kTransferJob {
        let job = super::super::test_support::admit_download_job(
            runtime,
            Ed2kHash::from_bytes(Md4::digest(payload).into()),
            display_name.to_string(),
            payload.len() as u64,
        );
        runtime.ensure_job(&job).await.unwrap();
        runtime
            .store_md4_hashset(job.token, Vec::new())
            .await
            .unwrap();
        runtime
            .store_piece_data(job.token, 0, payload)
            .await
            .unwrap();
        let completed = runtime.manifest(job.token).await.unwrap();
        assert!(completed.completed);
        assert!(completed.payload_fingerprint.is_some());
        job
    }

    #[tokio::test]
    async fn missing_payload_demotes_all_claimed_progress_before_publication() {
        let root = unique_test_dir("ed2k-missing-incomplete-payload");
        let job;
        let storage_path;
        {
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            job = super::super::test_support::admit_download_job_with_piece_size(
                &runtime,
                Ed2kHash::from_bytes([0x71; 16]),
                "missing.bin".to_string(),
                24,
                8,
            );
            storage_path = runtime
                .metadata
                .download_job(job.token.job_id)
                .unwrap()
                .unwrap()
                .storage
                .unwrap()
                .path;
            seed_manifest(
                &runtime,
                &job,
                vec![
                    piece(0, Ed2kTransferState::Verified, 8),
                    piece(1, Ed2kTransferState::Missing, 4),
                    piece(2, Ed2kTransferState::Missing, 0),
                ],
            )
            .await;
            fs::write(
                runtime.payload_path(job.token.job_id).unwrap(),
                vec![0xA5; 12],
            )
            .unwrap();
        }
        fs::remove_file(storage_path.join(PAYLOAD_FILE_NAME)).unwrap();

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.inspected_downloads, 1);
        assert_eq!(report.demoted_downloads, 1);
        assert_eq!(report.reset_pieces, 2);
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert!(manifest.verified_ranges.is_empty());
        assert!(manifest.pieces.iter().all(|piece| {
            piece.state == Ed2kTransferState::Missing && piece.bytes_written == 0
        }));
        runtime.manifest(job.token).await.unwrap();
        assert!(runtime.shared_catalog().read().await.is_empty());
        assert_eq!(
            runtime
                .reconcile_download_storage(job.token)
                .await
                .unwrap()
                .demoted_downloads,
            0
        );
    }

    #[tokio::test]
    async fn truncated_payload_demotes_all_claimed_progress() {
        let root = unique_test_dir("ed2k-truncated-incomplete-payload");
        let job;
        let storage_path;
        {
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            job = super::super::test_support::admit_download_job_with_piece_size(
                &runtime,
                Ed2kHash::from_bytes([0x72; 16]),
                "truncated.bin".to_string(),
                24,
                8,
            );
            storage_path = runtime
                .metadata
                .download_job(job.token.job_id)
                .unwrap()
                .unwrap()
                .storage
                .unwrap()
                .path;
            seed_manifest(
                &runtime,
                &job,
                vec![
                    piece(0, Ed2kTransferState::Verified, 8),
                    piece(1, Ed2kTransferState::Verified, 8),
                    piece(2, Ed2kTransferState::Missing, 4),
                ],
            )
            .await;
            fs::write(
                runtime.payload_path(job.token.job_id).unwrap(),
                vec![0x5A; 20],
            )
            .unwrap();
        }
        fs::OpenOptions::new()
            .write(true)
            .open(storage_path.join(PAYLOAD_FILE_NAME))
            .unwrap()
            .set_len(9)
            .unwrap();

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.demoted_downloads, 1);
        assert_eq!(report.reset_pieces, 3);
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert!(manifest.verified_ranges.is_empty());
        assert!(manifest.pieces.iter().all(|piece| {
            piece.state == Ed2kTransferState::Missing && piece.bytes_written == 0
        }));
    }

    #[tokio::test]
    async fn intact_partial_payload_preserves_verified_progress() {
        let root = unique_test_dir("ed2k-intact-incomplete-payload");
        let job;
        {
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            job = super::super::test_support::admit_download_job_with_piece_size(
                &runtime,
                Ed2kHash::from_bytes([0x76; 16]),
                "intact.bin".to_string(),
                24,
                8,
            );
            seed_manifest(
                &runtime,
                &job,
                vec![
                    piece(0, Ed2kTransferState::Verified, 8),
                    piece(1, Ed2kTransferState::Missing, 0),
                    piece(2, Ed2kTransferState::Missing, 0),
                ],
            )
            .await;
            fs::write(
                runtime.payload_path(job.token.job_id).unwrap(),
                vec![0xA5; 8],
            )
            .unwrap();
        }

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.demoted_downloads, 0);
        assert_eq!(report.reset_pieces, 0);
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Verified);
        assert_eq!(manifest.pieces[0].bytes_written, 8);
        assert_eq!(manifest.verified_ranges.len(), 1);
        assert_eq!(manifest.verified_ranges[0].end, 8);
    }

    #[tokio::test]
    async fn missing_established_directory_fails_without_recreating_ownership() {
        let root = unique_test_dir("ed2k-missing-incomplete-directory");
        let job;
        let storage_path;
        {
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            job = super::super::test_support::admit_download_job_with_piece_size(
                &runtime,
                Ed2kHash::from_bytes([0x73; 16]),
                "missing-directory.bin".to_string(),
                8,
                8,
            );
            storage_path = runtime
                .metadata
                .download_job(job.token.job_id)
                .unwrap()
                .unwrap()
                .storage
                .unwrap()
                .path;
            seed_manifest(
                &runtime,
                &job,
                vec![piece(0, Ed2kTransferState::Verified, 8)],
            )
            .await;
        }
        fs::remove_dir_all(&storage_path).unwrap();

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let before = runtime
            .metadata
            .download_job_manifest(job.token.job_id)
            .unwrap()
            .unwrap();
        assert!(runtime.reconcile_download_storage(job.token).await.is_err());
        assert!(!storage_path.exists());
        assert_eq!(
            runtime
                .metadata
                .download_job_manifest(job.token.job_id)
                .unwrap()
                .unwrap(),
            before
        );
    }

    #[tokio::test]
    async fn completed_payload_is_restored_from_verified_delivery() {
        let root = unique_test_dir("ed2k-restore-completed-payload");
        let incoming = root.join("incoming");
        let payload = b"completed payload recovery authority";
        let delivered_path;
        let job;
        {
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            job = complete_download(&runtime, "recovered.bin", payload).await;
            delivered_path = match runtime
                .materialize_completed_payload(job.token, &incoming)
                .await
                .unwrap()
            {
                Ed2kDeliveryOutcome::Delivered(path) => path,
                outcome => panic!("unexpected delivery outcome: {outcome:?}"),
            };
            fs::remove_file(runtime.payload_path(job.token.job_id).unwrap()).unwrap();
        }

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.restored_payloads, 1);
        assert_eq!(report.demoted_downloads, 0);
        assert_eq!(report.recreated_directories, 0);
        assert_eq!(
            fs::read(runtime.payload_path(job.token.job_id).unwrap()).unwrap(),
            payload
        );
        assert!(runtime.manifest(job.token).await.unwrap().completed);
        let hash = job.file_hash.parse::<Ed2kHash>().unwrap();
        assert_eq!(
            runtime
                .read_verified_range(&hash, 0, payload.len() as u64)
                .await
                .unwrap()
                .unwrap(),
            payload
        );
        assert_eq!(fs::read(&delivered_path).unwrap(), payload);
        assert!(
            runtime
                .manifest(job.token)
                .await
                .unwrap()
                .payload_fingerprint
                .is_some()
        );

        fs::OpenOptions::new()
            .write(true)
            .open(runtime.payload_path(job.token.job_id).unwrap())
            .unwrap()
            .set_len(3)
            .unwrap();
        let report = runtime.reconcile_download_storage(job.token).await.unwrap();
        assert_eq!(report.restored_payloads, 1);
        assert_eq!(
            fs::read(runtime.payload_path(job.token.job_id).unwrap()).unwrap(),
            payload
        );
    }

    #[tokio::test]
    async fn content_only_recovery_demotes_replaced_output_ownership() {
        let root = unique_test_dir("ed2k-restore-replaced-delivery");
        let incoming = root.join("incoming");
        let payload = b"operator replacement remains operator owned";
        let delivered_path;
        let job;
        let recorded_fingerprint;
        {
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            job = complete_download(&runtime, "replaced.bin", payload).await;
            delivered_path = match runtime
                .materialize_completed_payload(job.token, &incoming)
                .await
                .unwrap()
            {
                Ed2kDeliveryOutcome::Delivered(path) => path,
                outcome => panic!("unexpected delivery outcome: {outcome:?}"),
            };
            let manifest = runtime.manifest(job.token).await.unwrap();
            assert_eq!(
                manifest.delivery_ownership,
                super::super::Ed2kDeliveryOwnership::Owned
            );
            recorded_fingerprint = manifest.source_fingerprint.clone().unwrap();

            fs::rename(&delivered_path, incoming.join("operator-original.bin")).unwrap();
            fs::write(&delivered_path, payload).unwrap();
            let replacement_fingerprint =
                super::super::ingest::native_file_fingerprint(&delivered_path).unwrap();
            assert!(!recorded_fingerprint.safely_matches(&replacement_fingerprint));
            fs::remove_file(runtime.payload_path(job.token.job_id).unwrap()).unwrap();
        }

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let report = runtime.reconcile_download_storage(job.token).await.unwrap();
        assert_eq!(report.restored_payloads, 1);
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert_eq!(
            manifest.delivery_ownership,
            super::super::Ed2kDeliveryOwnership::Unowned
        );
        assert!(
            !recorded_fingerprint.safely_matches(manifest.source_fingerprint.as_ref().unwrap())
        );

        assert!(
            runtime
                .remove_download_job(job.token.job_id, true, None)
                .await
                .unwrap()
        );
        assert!(
            runtime
                .cleanup_removed_download_job(job.token.job_id)
                .await
                .unwrap()
        );
        assert_eq!(fs::read(&delivered_path).unwrap(), payload);
        drop(runtime);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn staged_delivery_attempt_restores_payload_for_exact_live_job() {
        let root = unique_test_dir("ed2k-adopt-pending-delivery-hidden-row");
        let incoming = root.join("incoming");
        let payload = b"hidden completed delivery recovery";
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = complete_download(&runtime, "hidden.bin", payload).await;
        fs::create_dir_all(&incoming).unwrap();
        let delivered_path = incoming.join("hidden.bin");
        fs::write(&delivered_path, payload).unwrap();
        let staging_fingerprint =
            super::super::ingest::native_file_fingerprint(&delivered_path).unwrap();
        let attempt_id = Uuid::new_v4();
        let staging_path = incoming.join(format!(".emulebb-delivery-{attempt_id}.tmp"));
        runtime
            .metadata
            .begin_transfer_delivery_attempt(
                job.token,
                attempt_id,
                &delivered_path,
                &staging_path,
                delivered_path.parent().unwrap(),
            )
            .unwrap();
        assert!(
            runtime
                .metadata
                .mark_transfer_delivery_attempt_staged(job.token, attempt_id, &staging_fingerprint,)
                .unwrap()
                .is_some()
        );
        fs::remove_file(runtime.payload_path(job.token.job_id).unwrap()).unwrap();

        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.restored_payloads, 1);
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert!(manifest.completed);
        assert!(!manifest.transfer_row_removed);
        assert_eq!(manifest.delivery_state, Ed2kDeliveryState::Delivered);
        assert_eq!(
            manifest.delivered_path.as_deref(),
            Some(delivered_path.as_path())
        );
        assert!(manifest.source_fingerprint.is_some());
        assert!(manifest.payload_fingerprint.is_some());
        assert!(
            runtime
                .metadata
                .download_job_delivery_attempt(job.token.job_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fs::read(runtime.payload_path(job.token.job_id).unwrap()).unwrap(),
            payload
        );
    }

    #[tokio::test]
    async fn removed_staged_attempt_cannot_resurrect_job_and_recovery_preserves_output() {
        let root = unique_test_dir("ed2k-removed-staged-delivery");
        let incoming = root.join("incoming");
        let payload = b"staged attempt removal authority";
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = complete_download(&runtime, "removed.bin", payload).await;
        let storage = runtime.transfer_dir(job.token.job_id).unwrap();
        fs::create_dir_all(&incoming).unwrap();
        let target = incoming.join("removed.bin");
        let attempt_id = Uuid::new_v4();
        let staging = incoming.join(format!(".emulebb-delivery-{attempt_id}.tmp"));
        runtime
            .metadata
            .begin_transfer_delivery_attempt(
                job.token,
                attempt_id,
                &target,
                &staging,
                target.parent().unwrap(),
            )
            .unwrap();
        fs::write(&staging, payload).unwrap();
        let proof = super::super::ingest::native_file_fingerprint(&staging).unwrap();
        let captured = runtime
            .metadata
            .mark_transfer_delivery_attempt_staged(job.token, attempt_id, &proof)
            .unwrap()
            .unwrap();
        // The target is independent, not the staged object. False removal must
        // preserve it even while settling the captured staging journal.
        fs::write(&target, b"operator output").unwrap();
        assert!(
            runtime
                .remove_download_job(job.token.job_id, false, None)
                .await
                .unwrap()
        );
        assert!(
            runtime
                .metadata
                .mark_transfer_delivery_attempt_published(job.token, attempt_id, &proof,)
                .unwrap()
                .is_none()
        );
        assert!(
            !runtime
                .metadata
                .settle_recovered_delivery_attempt(job.token, &captured)
                .unwrap()
        );
        let next = super::super::test_support::admit_download_job(
            &runtime,
            job.file_hash.parse().unwrap(),
            "new.bin".into(),
            payload.len() as u64,
        );
        runtime.ensure_job(&next).await.unwrap();
        let next_storage = runtime.transfer_dir(next.token.job_id).unwrap();
        assert_ne!(next_storage, storage);
        drop(runtime);

        let reopened = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        assert!(
            reopened
                .reconcile_download_storage(job.token)
                .await
                .is_err()
        );
        assert_eq!(
            reopened
                .metadata
                .download_job_delivery_attempt(job.token.job_id)
                .unwrap(),
            Some(captured)
        );
        let (_, report) = reopened
            .recover_removed_download_jobs_page(None, 16)
            .await
            .unwrap();
        assert_eq!(report.recovered, 1, "{:?}", report.failures);
        assert!(report.failures.is_empty());
        assert!(!storage.exists());
        assert!(!staging.exists());
        assert!(next_storage.exists());
        assert_eq!(fs::read(&target).unwrap(), b"operator output");
        assert!(!incoming.join("removed_01.bin").exists());
        assert!(
            reopened
                .metadata
                .download_job(job.token.job_id)
                .unwrap()
                .is_none()
        );
        let current = reopened
            .metadata
            .download_job(next.token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(current.token, next.token);
        assert!(current.finalized_at_s.is_none() && current.removed_at_s.is_none());
    }

    #[tokio::test]
    async fn same_length_completed_corruption_is_quarantined_and_restored() {
        let root = unique_test_dir("ed2k-restore-same-length-corruption");
        let incoming = root.join("incoming");
        let payload = b"same length completed authority";
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = complete_download(&runtime, "same-length.bin", payload).await;
        let delivered_path = match runtime
            .materialize_completed_payload(job.token, &incoming)
            .await
            .unwrap()
        {
            Ed2kDeliveryOutcome::Delivered(path) => path,
            outcome => panic!("unexpected delivery outcome: {outcome:?}"),
        };
        let payload_path = runtime.payload_path(job.token.job_id).unwrap();
        let foreign = vec![b'X'; payload.len()];
        fs::write(&payload_path, &foreign).unwrap();

        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.restored_payloads, 1);
        assert_eq!(report.quarantined_payloads, 1);
        assert_eq!(fs::read(&payload_path).unwrap(), payload);
        assert_eq!(fs::read(&delivered_path).unwrap(), payload);
        let quarantined = fs::read_dir(runtime.transfer_dir(job.token.job_id).unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".pieces.bin.invalid-")
            })
            .expect("corrupt canonical payload must be preserved");
        assert_eq!(fs::read(quarantined.path()).unwrap(), foreign);
        assert!(runtime.manifest(job.token).await.unwrap().completed);
    }

    #[tokio::test]
    async fn missing_completed_payload_fingerprint_is_rehashed_and_persisted() {
        let root = unique_test_dir("ed2k-refresh-missing-payload-fingerprint");
        let payload = b"missing canonical fingerprint baseline";
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = complete_download(&runtime, "missing-fingerprint.bin", payload).await;
        {
            let _guard = runtime.lock_manifest(job.token).await;
            let mut manifest = runtime
                .load_manifest_unlocked(job.token)
                .await
                .unwrap()
                .edit()
                .unwrap();
            manifest.payload_fingerprint = None;
            runtime
                .store_manifest_unlocked(&manifest, _guard.clone())
                .await
                .unwrap();
        }

        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.restored_payloads, 0);
        assert_eq!(report.demoted_downloads, 0);
        let refreshed = runtime.manifest(job.token).await.unwrap();
        assert!(refreshed.completed);
        assert!(refreshed.payload_fingerprint.is_some());
    }

    #[tokio::test]
    async fn stale_completed_payload_fingerprint_is_rehashed_and_refreshed() {
        let root = unique_test_dir("ed2k-refresh-stale-payload-fingerprint");
        let payload = b"stale canonical fingerprint baseline";
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = complete_download(&runtime, "stale-fingerprint.bin", payload).await;
        let before = runtime
            .manifest(job.token)
            .await
            .unwrap()
            .payload_fingerprint
            .clone()
            .unwrap();
        let payload_path = runtime.payload_path(job.token.job_id).unwrap();
        let replacement = payload_path.with_extension("replacement");
        fs::write(&replacement, payload).unwrap();
        fs::remove_file(&payload_path).unwrap();
        fs::rename(&replacement, &payload_path).unwrap();

        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.restored_payloads, 0);
        assert_eq!(report.demoted_downloads, 0);
        let refreshed = runtime.manifest(job.token).await.unwrap();
        assert!(refreshed.completed);
        assert_ne!(refreshed.payload_fingerprint, Some(before));
        assert!(refreshed.payload_fingerprint.is_some());
    }

    #[tokio::test]
    async fn terminal_completion_survives_missing_payload_and_foreign_output() {
        let root = unique_test_dir("ed2k-demote-completed-payload");
        let incoming = root.join("incoming");
        let payload = b"completed payload lost authority";
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = complete_download(&runtime, "foreign.bin", payload).await;
        let delivered_path = match runtime
            .materialize_completed_payload(job.token, &incoming)
            .await
            .unwrap()
        {
            Ed2kDeliveryOutcome::Delivered(path) => path,
            outcome => panic!("unexpected delivery outcome: {outcome:?}"),
        };
        runtime
            .register_delivered_local_content(job.token)
            .await
            .unwrap();
        let payload_path = runtime.payload_path(job.token.job_id).unwrap();
        assert!(
            runtime
                .complete_download_job(job.token, None)
                .await
                .unwrap()
        );
        let before = runtime
            .metadata
            .download_job(job.token.job_id)
            .unwrap()
            .unwrap();
        fs::remove_file(&payload_path).unwrap();
        let foreign = vec![b'X'; payload.len()];
        fs::write(&delivered_path, &foreign).unwrap();

        let report = runtime.reconcile_download_storage(job.token).await.unwrap();

        assert_eq!(report.restored_payloads, 0);
        assert_eq!(report.demoted_downloads, 0);
        assert_eq!(report.reset_pieces, 0);
        let after = runtime
            .metadata
            .download_job(job.token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(after, before);
        assert!(after.finalized_at_s.is_some());
        assert!(!payload_path.exists());
        assert_eq!(fs::read(&delivered_path).unwrap(), foreign);
        assert!(
            runtime
                .shared_catalog()
                .read()
                .await
                .iter()
                .all(|entry| entry.file_hash != job.file_hash)
        );
    }

    #[tokio::test]
    async fn completed_wrong_payload_type_fails_closed_without_removal() {
        let root = unique_test_dir("ed2k-wrong-completed-payload-type");
        let payload = b"completed wrong payload type";
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = complete_download(&runtime, "wrong-completed.bin", payload).await;
        let payload_path = runtime.payload_path(job.token.job_id).unwrap();
        fs::remove_file(&payload_path).unwrap();
        fs::create_dir(&payload_path).unwrap();

        let error = runtime
            .reconcile_download_storage(job.token)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("payload is not a regular file"));
        assert!(payload_path.is_dir());
        assert!(runtime.manifest(job.token).await.unwrap().completed);
    }

    #[tokio::test]
    async fn share_in_place_is_excluded_from_managed_storage_reconciliation() {
        let root = unique_test_dir("ed2k-reconcile-share-in-place");
        let source = root.join("library.bin");
        fs::write(&source, b"share-in-place authority").unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let shared = runtime
            .ingest_local_file(&source, "library.bin")
            .await
            .unwrap();
        super::super::test_support::admit_local_share(&runtime, &root, &source).await;

        assert!(
            runtime
                .metadata
                .latest_download_job(&shared.file_hash)
                .unwrap()
                .is_none()
        );
        assert!(
            runtime
                .serving_view(&shared.file_hash)
                .await
                .unwrap()
                .local_fingerprint
                .is_some()
        );
        assert!(runtime.job_storage.lock().unwrap().is_empty());
        assert_eq!(
            runtime
                .read_verified_range(
                    &shared.file_hash.parse().unwrap(),
                    0,
                    b"share-in-place authority".len() as u64,
                )
                .await
                .unwrap()
                .unwrap(),
            b"share-in-place authority",
        );
    }

    #[tokio::test]
    async fn wrong_payload_type_fails_closed_without_removing_the_occupant() {
        let root = unique_test_dir("ed2k-wrong-incomplete-payload-type");

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = super::super::test_support::admit_download_job_with_piece_size(
            &runtime,
            Ed2kHash::from_bytes([0x74; 16]),
            "wrong-type.bin".to_string(),
            8,
            8,
        );
        runtime.ensure_job(&job).await.unwrap();
        let payload_path = runtime.payload_path(job.token.job_id).unwrap();
        fs::create_dir(&payload_path).unwrap();

        let error = runtime
            .reconcile_download_storage(job.token)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("payload is not a regular file"));
        assert!(payload_path.is_dir());
        assert!(runtime.manifest(job.token).await.is_ok());
    }

    #[tokio::test]
    async fn wrong_transfer_directory_type_fails_closed_without_removing_the_occupant() {
        let root = unique_test_dir("ed2k-wrong-incomplete-directory-type");
        let job;
        let storage_path;
        {
            let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
            job = super::super::test_support::admit_download_job_with_piece_size(
                &runtime,
                Ed2kHash::from_bytes([0x75; 16]),
                "wrong-directory-type.bin".to_string(),
                8,
                8,
            );
            storage_path = runtime
                .metadata
                .download_job(job.token.job_id)
                .unwrap()
                .unwrap()
                .storage
                .unwrap()
                .path;
            runtime.ensure_job(&job).await.unwrap();
        }
        let transfer_path = storage_path;
        fs::remove_dir_all(&transfer_path).unwrap();
        fs::write(&transfer_path, b"foreign occupant").unwrap();

        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let error = runtime
            .reconcile_download_storage(job.token)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("job storage directory identity changed"));
        assert_eq!(fs::read(&transfer_path).unwrap(), b"foreign occupant");
        assert!(runtime.manifest(job.token).await.is_ok());
    }
}
