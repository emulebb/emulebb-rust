//! Ordinary manifest persistence retains its exact I/O cut and preadmitted backing.
use super::manifest::manifest_progress_bytes;
use super::store::ScopedLockGuard;
use super::transfer_sql::{manifest_from_metadata, manifest_to_metadata};
use super::{
    DownloadJobChangeObserver, DownloadProgressObserver, Ed2kDeliveryState,
    Ed2kManifestCheckpointState, Ed2kResumeManifest, Ed2kTransferRuntime, LocalMutationError,
    PieceWriteOutcome,
};
use anyhow::{Context, Result, ensure};
use emulebb_metadata::{JobId, MetadataTransferManifest};
use std::{
    ops::Range,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

fn require_payload_authority(
    manifest: &Ed2kResumeManifest,
) -> impl FnOnce(&MetadataTransferManifest) -> Result<()> + Send + 'static + use<> {
    let generation = manifest.aich_trust_generation;
    let root = manifest.aich_root.clone();
    let origin = manifest.aich_root_origin;
    let acquired = manifest.aich_hashset_acquired;
    move |stored| {
        ensure!(
            stored.aich_trust_generation == generation
                && stored.aich_root == root
                && stored.aich_root_origin == origin
                && stored.aich_hashset_acquired == acquired,
            "ED2K AICH authority changed during payload verification"
        );
        Ok(())
    }
}

impl Ed2kTransferRuntime {
    /// Install the observer before sharing this runtime. Progress notifications
    /// come from the worker that owns a committed publication.
    pub fn with_download_progress_observer(mut self, observer: DownloadJobChangeObserver) -> Self {
        self.download_progress_observer = Some(DownloadProgressObserver(observer));
        self
    }

    pub(super) fn download_progress_observer(&self) -> Option<DownloadJobChangeObserver> {
        self.download_progress_observer
            .as_ref()
            .map(|observer| Arc::clone(&observer.0))
    }

    /// The caller captures its proposal under this I/O guard. The existing SQL
    /// worker retains it through publication, even after caller cancellation.
    pub(super) async fn store_manifest_unlocked(
        &self,
        manifest: &Ed2kResumeManifest,
        io: ScopedLockGuard<JobId>,
    ) -> Result<()> {
        self.store_manifest_checked_unlocked(manifest, io, |_| Ok(()))
            .await
    }

    /// Publish a payload verdict against the same authority used for hashing.
    pub(super) async fn store_payload_verified_manifest(
        &self,
        manifest: &Ed2kResumeManifest,
        io: ScopedLockGuard<JobId>,
    ) -> Result<()> {
        self.store_manifest_with_after_commit(
            manifest,
            io,
            require_payload_authority(manifest),
            self.download_progress_observer(),
            |_| (),
        )
        .await
    }

    pub(super) async fn store_part_verdict_unlocked(
        &self,
        manifest: &Ed2kResumeManifest,
        io: ScopedLockGuard<JobId>,
        outcome: &PieceWriteOutcome,
        range: Range<u64>,
    ) -> Result<()> {
        let work = self.aich_recovery_work(manifest.token);
        match *outcome {
            PieceWriteOutcome::Verified | PieceWriteOutcome::IchSalvaged { .. } => {
                let verdict = work.zip(u16::try_from(range.start / manifest.piece_size).ok());
                self.store_manifest_with_after_commit(
                    manifest,
                    io,
                    require_payload_authority(manifest),
                    self.download_progress_observer(),
                    move |_| {
                        if let Some((work, part)) = verdict {
                            work.finish_part(part);
                        }
                    },
                )
                .await?;
                // Credit every sender of the part only after its verdict commits.
                self.cbb_record_verified_data(manifest.token, range.start, range.end);
            }
            PieceWriteOutcome::VerificationFailed { part_index } => {
                let verdict = work.zip(u16::try_from(part_index).ok());
                self.store_manifest_with_after_commit(
                    manifest,
                    io,
                    // WHY: independent trust updates may commit during verification.
                    // A stale failure must not invalidate progress or blame a sender.
                    require_payload_authority(manifest),
                    self.download_progress_observer(),
                    move |current| {
                        if let Some((work, part)) = verdict {
                            work.record_failure(current, part);
                        }
                    },
                )
                .await?;
            }
            PieceWriteOutcome::AichConflict => {
                self.store_aich_conflict_unlocked(manifest, io).await?;
            }
            _ => {
                self.store_manifest_with_after_commit(
                    manifest,
                    io,
                    |_| Ok(()),
                    self.download_progress_observer(),
                    |_| (),
                )
                .await?;
            }
        }
        Ok(())
    }

    pub(super) async fn store_aich_conflict_unlocked(
        &self,
        manifest: &Ed2kResumeManifest,
        io: ScopedLockGuard<JobId>,
    ) -> Result<()> {
        self.store_payload_verified_manifest(manifest, io).await?;
        tracing::warn!(
            event = "piece_aich_conflict",
            file_hash = manifest.file_hash,
            "ED2K and trusted AICH identifiers disagree; payload preserved for recheck"
        );
        Ok(())
    }

    /// Validate the reconciled row inside the SQLite transaction so a newer
    /// import or accepted identity can invalidate a trust-dependent write.
    pub(super) async fn store_manifest_checked_unlocked(
        &self,
        manifest: &Ed2kResumeManifest,
        io: ScopedLockGuard<JobId>,
        check: impl FnOnce(&emulebb_metadata::MetadataTransferManifest) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.store_manifest_with_after_commit(manifest, io, check, None, |_| ())
            .await
    }

    /// Run the committed verdict while the publication worker still owns the
    /// job and content guards, including when the waiting caller disconnects.
    pub(super) async fn store_manifest_with_after_commit<T: Send + 'static>(
        &self,
        manifest: &Ed2kResumeManifest,
        io: ScopedLockGuard<JobId>,
        check: impl FnOnce(&MetadataTransferManifest) -> Result<()> + Send + 'static,
        progress: Option<DownloadJobChangeObserver>,
        after_commit: impl FnOnce(&Ed2kResumeManifest) -> T + Send + 'static,
    ) -> Result<T> {
        ensure!(
            *io.key() == manifest.token.job_id,
            "manifest I/O guard belongs to another job"
        );
        let content = self.lock_content(&manifest.file_hash).await;
        let category = Arc::clone(&self.category_assignment_gate)
            .read_owned()
            .await;
        let permit = self
            .local_mutations
            .residents
            .reserve(manifest.token.job_id)?;
        let revision = self
            .manifest_checkpoint_state
            .lock()
            .await
            .get(&manifest.token)
            .map_or(0, |state| state.revision)
            .checked_add(1)
            .context("download progress revision exhausted")?;
        let row = manifest_to_metadata(manifest)?;
        let dirty_piece_indexes =
            super::dirty_pieces::DirtyPieces::new(&self.local_mutations.residents, manifest)?;
        let checkpoint_claim = self.manifest_checkpoint_state.lock().await.claim_insert()?;
        let cache_claim = self.manifest_cache.lock().await.claim_insert()?;
        // A journal can prove delivery after the scheduler retires the payload
        // session. Recording that verified output needs only the metadata fence.
        let verified_output = manifest.delivery_state == Ed2kDeliveryState::Delivered
            && manifest.delivered_path.is_some()
            && manifest.source_fingerprint.is_some();
        let transfer_dir = (!verified_output)
            .then(|| self.transfer_dir(manifest.token.job_id))
            .transpose()?;
        let metadata = self.metadata.clone();
        let cache = Arc::clone(&self.manifest_cache);
        let checkpoints = Arc::clone(&self.manifest_checkpoint_state);
        let mutations = Arc::clone(&self.local_mutations);
        let eligibility = Arc::clone(&self.share_eligibility);
        let dirty = Arc::clone(&self.category_root_dirty);
        let failed = Arc::clone(&self.share_publication_failed);
        #[cfg(test)]
        let publication_gate = self.local_mutations.take_publication_gate();
        // WHY: the next writer must not capture unpublished state after its
        // predecessor's SQL commits. The worker owns I/O/content/category fences
        // and prepares reconciled resident backing while SQL can still roll back.
        // Global cache locks cover publication only, never SQLite fsync.
        let publish_manifest = move || -> Result<T> {
            let (_io, _content, _category) = (io, content, category);
            mutations.check_commit_state()?;
            if let Some(transfer_dir) = transfer_dir {
                std::fs::create_dir_all(&transfer_dir).with_context(|| {
                    format!(
                        "failed to create ED2K transfer directory {}",
                        transfer_dir.display()
                    )
                })?;
            }
            let hash = row.file_hash.parse::<emulebb_kad_proto::Ed2kHash>()?;
            let _stripe = eligibility.begin_mutation(&[hash.0])?;
            let mut committed = false;
            let token = row.token;
            let publish = || -> Result<T> {
                let current = metadata.upsert_transfer_manifest_reconciled(&row, |stored| {
                    check(&stored)?;
                    permit.publish(manifest_from_metadata(stored)?)
                })?;
                committed = true;
                #[cfg(test)]
                if let Some((reached, release)) = publication_gate {
                    let _ = reached.send(());
                    let _ = release.recv();
                }
                let verdict = after_commit(&current);
                let token = current.token;
                let progress_bytes = manifest_progress_bytes(&current);
                let mut cache = cache.blocking_lock();
                let mut checkpoints = checkpoints.blocking_lock();
                cache.insert_claimed(token.job_id, current, cache_claim);
                checkpoints.insert_claimed(
                    token,
                    Ed2kManifestCheckpointState {
                        revision,
                        persisted_bytes_written: progress_bytes,
                        last_persisted_at: Instant::now(),
                        dirty_piece_indexes,
                    },
                    checkpoint_claim,
                );
                drop(checkpoints);
                drop(cache);
                if let Some(progress) = progress {
                    progress(token.job_id);
                }
                Ok(verdict)
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(publish));
            match result {
                Ok(Ok(verdict)) => return Ok(verdict),
                Ok(Err(error)) if error.is::<emulebb_metadata::DownloadJobCommitUncertain>() => {
                    tracing::error!(%error, "download manifest commit outcome is uncertain");
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => tracing::error!(committed, "download manifest worker panicked"),
            }

            // Invalidate cached sharing authority before releasing the hash.
            dirty.store(true, Ordering::Release);
            failed.store(true, Ordering::Release);
            if committed {
                // Repopulate these projections from the committed rows on demand.
                cache.blocking_lock().remove(&token.job_id);
                checkpoints.blocking_lock().remove(&token);
                mutations.record_publication_failure();
                Err(LocalMutationError::Committed.into())
            } else {
                mutations.record_uncertain_commit();
                Err(LocalMutationError::Unknown.into())
            }
        };
        let receipt = self
            .local_mutations
            .submit_manifest_publication(publish_manifest)?;
        receipt.await.map_err(|_| LocalMutationError::Unknown)?
    }
}

#[cfg(test)]
mod tests;
