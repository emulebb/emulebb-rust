//! Finished-file delivery.
//!
//! When a transfer completes, its verified payload still lives only in the
//! persisted job-specific piece store (`<selected-temp>/<job-id>-<uuid>/pieces.bin`). This module
//! materializes that payload into an operator-facing file named by the
//! transfer's canonical name, under the current category destination or the
//! daemon's incoming directory. This is the
//! eMule "move the finished file into Incoming/<category> by name" step
//! (`CPartFile::CompleteFile` / `PerformFileComplete`), expressed for the
//! headless piece-store model.
//!
//! MECHANICS. Delivery copies `pieces.bin` to a temp sibling and atomically
//! renames it into place when supported. If the filesystem rejects atomic
//! no-replace rename, an exclusively created final file is copied and verified
//! under a durable sharing exclusion. The operator-facing file must not alias the verified
//! piece store: normal edits to a completed file cannot be allowed to mutate
//! bytes later served under the transfer's ED2K hash. A name collision in the
//! destination is resolved by appending `_01`, `_02`, … before the extension.
//!
//! The destination directory and the final delivered file path are
//! operator-facing content paths, so every filesystem operation goes through
//! [`long_path`] (Windows long-path boundary; identity elsewhere). The source
//! `pieces.bin` is an internal short path and is used as-is.

#[cfg(test)]
use std::{
    collections::HashMap,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    str::FromStr,
    time::Instant,
};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;
#[cfg(test)]
use emulebb_metadata::NativePath;
use emulebb_metadata::{
    DownloadDeliveryDestination, DownloadDeliveryDestinationChanged, JobId, JobToken,
    MetadataStore, MetadataTransferDeliveryAttempt, MetadataTransferDeliveryAttemptPhase,
    NativeFileFingerprint,
};
use md4::{Digest, Md4};
use uuid::Uuid;

use crate::long_path::long_path;

use super::delivery_leaf::{DeliveryLeaf, staging_leaf};
#[cfg(test)]
use super::fs_durability::move_path_no_replace;
use super::fs_durability::{
    AtomicMoveUnsupported, DirectDeliveryParent, NoReplaceMoveOutcome,
    move_path_no_replace_retained, reopen_direct_delivery_parent, sync_delivery_parent,
    sync_delivery_parent_retained, sync_parent_directory,
};
use super::{ED2K_PART_SIZE, Ed2kTransferRuntime, store::ScopedLockGuard};

#[cfg(test)]
pub(super) const DELIVERY_PENDING_FILE_NAME: &str = "delivery.pending";
#[cfg(test)]
static DELIVERY_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Reserve one incremental copy on the actual destination volume. The native
/// writer owns the lease until it exits, even when its async caller is dropped.
pub trait DeliverySpace: Sync {
    type Lease: Send + 'static;

    fn reserve_copy(
        &self,
        token: JobToken,
        directory: &Path,
        bytes: u64,
    ) -> impl Future<Output = Result<Option<Self::Lease>>> + Send;
}

/// No bytes were allocated. Retry the same journal entry after space returns.
#[derive(Debug)]
pub struct DeliverySpacePending;

impl std::fmt::Display for DeliverySpacePending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("waiting for incoming delivery space")
    }
}

impl std::error::Error for DeliverySpacePending {}

#[cfg(test)]
impl DeliverySpace for () {
    type Lease = ();

    async fn reserve_copy(&self, _: JobToken, _: &Path, _: u64) -> Result<Option<()>> {
        Ok(Some(()))
    }
}

/// A capacity hint never grants publication authority. Expiry lets a changed
/// mount retry the rename path even when a second copy still would not fit.
#[derive(Debug, Default)]
pub(super) struct DirectCopyWaits(std::collections::VecDeque<(Uuid, Instant)>);

impl DirectCopyWaits {
    fn remember(&mut self, id: Uuid) {
        if self.0.len() >= 128 {
            self.0.pop_front();
        }
        self.0.push_back((id, Instant::now()));
    }

    fn needs_copy(&self, id: Uuid) -> bool {
        self.0.iter().any(|(attempt, since)| {
            *attempt == id && since.elapsed() < std::time::Duration::from_secs(300)
        })
    }
}

mod recorded;
pub use recorded::DisplacedDelivery;

/// Outcome of a delivery attempt for one completed transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ed2kDeliveryOutcome {
    /// The exact execution was not ready to deliver during this pass.
    NotCompleted,
    /// A previously delivered output is still present and verified.
    AlreadyDelivered(PathBuf),
    /// The recorded output was removed or replaced on its original volume.
    Displaced(DisplacedDelivery),
    /// The payload was materialized to this path.
    Delivered(PathBuf),
}

#[derive(Debug)]
pub struct DeliveryPreflightError {
    destination: DownloadDeliveryDestination,
    source: anyhow::Error,
}

impl DeliveryPreflightError {
    pub fn destination(&self) -> &DownloadDeliveryDestination {
        &self.destination
    }
}

impl std::fmt::Display for DeliveryPreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("could not prepare delivery destination")
    }
}

impl std::error::Error for DeliveryPreflightError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DeliveredOutputIdentity {
    Missing,
    Matching(Option<NativeFileFingerprint>),
    Foreign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptArtifactIdentity {
    Missing,
    Owned,
    Foreign,
}

impl Ed2kTransferRuntime {
    #[cfg(test)]
    pub(super) async fn materialize_completed_payload(
        &self,
        token: JobToken,
        incoming_fallback: &Path,
    ) -> Result<Ed2kDeliveryOutcome> {
        self.materialize_with_space(token, incoming_fallback, &())
            .await
    }

    /// Materialize a completed transfer's payload into the current category
    /// destination or `incoming_fallback` under its
    /// canonical name, recording the delivered path on the manifest so the
    /// operation is idempotent across restarts.
    ///
    /// Returns [`Ed2kDeliveryOutcome::NotCompleted`] when a download is not yet fully
    /// verified, [`Ed2kDeliveryOutcome::AlreadyDelivered`] when a previously
    /// recorded delivered file still exists, [`Ed2kDeliveryOutcome::Displaced`]
    /// when the original name is confirmed missing or replaced, or
    /// [`Ed2kDeliveryOutcome::Delivered`] when a new file was created. The heavy
    /// link/copy runs WITHOUT the manifest IO lock held so a large cross-volume
    /// copy cannot stall other transfers' manifest checkpoints.
    pub async fn materialize_with_space(
        &self,
        token: JobToken,
        incoming_fallback: &Path,
        space: &impl DeliverySpace,
    ) -> Result<Ed2kDeliveryOutcome> {
        let lifecycle_guard = self.lock_lifecycle(token.job_id).await;
        let metadata = self.metadata.clone();
        let record = tokio::task::spawn_blocking(move || metadata.download_job(token.job_id))
            .await
            .context("delivery job lookup failed")??
            .context("missing delivery job")?;
        anyhow::ensure!(record.token == token, "stale delivery generation");
        let file_hash = record.file_hash.as_str();
        if record.delivery_state == emulebb_metadata::MetadataTransferDeliveryState::Pending
            && record.finalized_at_s.is_none()
        {
            self.recover_delivery_attempt_unlocked(token, &lifecycle_guard, space)
                .await?;
        }
        // Phase 1: snapshot what we need under the manifest IO lock, then
        // release it before touching the destination filesystem.
        let (
            display_name,
            expected_size,
            expected_hash,
            recorded_path,
            recorded_fingerprint,
            recorded_ownership,
        ) = {
            let _guard = self.lock_manifest(token).await;
            let manifest = self.load_manifest_unlocked(token).await?;
            if !manifest.completed || manifest.final_rehash_pending {
                return Ok(Ed2kDeliveryOutcome::NotCompleted);
            }
            let recorded_path = match manifest.delivery_state {
                super::Ed2kDeliveryState::Pending => None,
                super::Ed2kDeliveryState::Delivered => {
                    Some(manifest.delivered_path.clone().with_context(|| {
                        format!(
                            "delivered transfer {} has no recorded output path",
                            manifest.file_hash
                        )
                    })?)
                }
            };
            (
                manifest.display_name.clone(),
                manifest.file_size,
                Ed2kHash::from_str(&manifest.file_hash)
                    .with_context(|| format!("invalid ED2K file hash {}", manifest.file_hash))?
                    .0,
                recorded_path,
                manifest.source_fingerprint.clone(),
                manifest.delivery_ownership,
            )
        };

        if let Some(recorded_path) = recorded_path {
            let path = long_path(&recorded_path);
            let fingerprint = recorded_fingerprint.clone();
            match self
                .run_delivery_io(&lifecycle_guard, move || {
                    recorded::classify(
                        &path,
                        fingerprint.as_ref(),
                        DeliveryPayloadIdentity {
                            size: expected_size,
                            hash: expected_hash,
                        },
                    )
                })
                .await
            {
                Ok(DeliveredOutputIdentity::Matching(Some(current))) => {
                    if recorded_fingerprint.as_ref() != Some(&current) {
                        // Equal bytes prove delivery, never destructive ownership.
                        // Fence the exact snapshot before retaining the fresh
                        // verification evidence as explicitly unowned output.
                        let guard = self.lock_manifest(token).await;
                        // Busy is a safe pending retry. Do not wait for registry
                        // capacity while retaining this lifecycle/job guard.
                        let receipt = self.local_mutations.submit_delivery_verification(
                            self,
                            token,
                            &recorded_path,
                            recorded_fingerprint.as_ref(),
                            recorded_ownership,
                            &current,
                            guard,
                        )?;
                        receipt
                            .await
                            .context("delivery verification owner stopped")??;
                    }
                    return Ok(Ed2kDeliveryOutcome::AlreadyDelivered(recorded_path));
                }
                Ok(DeliveredOutputIdentity::Matching(None)) => {
                    anyhow::bail!(
                        "matching delivered bytes lack stable native verification evidence"
                    );
                }
                Ok(DeliveredOutputIdentity::Missing | DeliveredOutputIdentity::Foreign) => {
                    // A durable delivery cannot authorize another materialization.
                    return Ok(Ed2kDeliveryOutcome::Displaced(DisplacedDelivery {
                        token,
                        registered_path: long_path(&recorded_path),
                        recorded: recorded_fingerprint
                            .context("displaced output lacks recorded evidence")?,
                    }));
                }
                Err(error) => {
                    return Err(error)
                        .context("recorded delivered output verification remains pending");
                }
            }
        }

        // Only a new copy needs internal storage. The same lifecycle guard
        // orders journal recovery, recorded-output verification and copying.
        self.prepare_new_delivery_storage(token, &lifecycle_guard)
            .await?;
        let metadata = self.metadata.clone();
        super::local_mutation::withdrawal_path_charge(incoming_fallback)?;
        let incoming_fallback = incoming_fallback.to_owned();
        let destination = tokio::task::spawn_blocking(move || {
            metadata.download_delivery_destination(token, &incoming_fallback)
        })
        .await
        .context("delivery destination lookup failed")??;
        let Some(destination) = destination else {
            return Ok(Ed2kDeliveryOutcome::NotCompleted);
        };
        let installed = match self
            .deliver_payload_file(
                token,
                space,
                &destination,
                &display_name,
                DeliveryPayloadIdentity {
                    size: expected_size,
                    hash: expected_hash,
                },
                &lifecycle_guard,
            )
            .await
        {
            Err(error) if error.is::<DownloadDeliveryDestinationChanged>() => {
                return Ok(Ed2kDeliveryOutcome::NotCompleted);
            }
            result => result
                .with_context(|| format!("failed to deliver completed transfer {file_hash}"))?,
        };
        let final_path = installed.target_path.clone();
        let fingerprint = installed
            .published_fingerprint
            .as_ref()
            .context("published delivery has no fingerprint")?;
        self.commit_recovered_delivery(
            token,
            &installed,
            fingerprint,
            super::Ed2kDeliveryOwnership::Owned,
        )
        .await?;
        Ok(Ed2kDeliveryOutcome::Delivered(final_path))
    }
}

#[derive(Debug, Clone)]
pub(super) struct OwnedDeliveryOutput {
    pub(super) path: PathBuf,
    pub(super) fingerprint: NativeFileFingerprint,
}

struct VerifiedStagingFile {
    file: File,
    fingerprint: NativeFileFingerprint,
}

#[derive(Clone, Copy)]
struct DeliveryPayloadIdentity {
    size: u64,
    hash: [u8; 16],
}

fn validate_delivery_attempt_paths(attempt: &MetadataTransferDeliveryAttempt) -> Result<()> {
    anyhow::ensure!(
        attempt.target_path.is_absolute() && attempt.staging_path.is_absolute(),
        "delivery attempt {} contains a non-absolute path",
        attempt.attempt_id
    );
    anyhow::ensure!(
        attempt.target_path.file_name().is_some()
            && attempt.target_path.parent().is_some()
            && attempt.target_path.parent() == attempt.staging_path.parent(),
        "delivery attempt {} paths do not share one target parent",
        attempt.attempt_id
    );
    let expected_staging_name = staging_leaf(attempt.attempt_id);
    anyhow::ensure!(
        attempt
            .staging_path
            .file_name()
            .is_some_and(|name| name == std::ffi::OsStr::new(&expected_staging_name)),
        "delivery attempt {} has an invalid staging name",
        attempt.attempt_id
    );
    Ok(())
}

async fn preserve_unproven_prepared_staging(
    file_hash: &str,
    attempt: &MetadataTransferDeliveryAttempt,
) -> Result<()> {
    match tokio::fs::symlink_metadata(long_path(&attempt.staging_path)).await {
        Ok(_) => {
            tracing::warn!(
                file_hash,
                path = %attempt.staging_path.display(),
                "preserving prepared delivery staging occupant without a proven identity"
            );
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            sync_parent_directory(&attempt.staging_path).await
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "failed to inspect prepared delivery staging path {}",
                attempt.staging_path.display()
            )
        }),
    }
}

pub(super) async fn classify_delivered_output(
    path: &Path,
    recorded_fingerprint: Option<&NativeFileFingerprint>,
    expected_size: u64,
    expected_hash: [u8; 16],
) -> Result<DeliveredOutputIdentity> {
    let path = long_path(path);
    let recorded_fingerprint = recorded_fingerprint.cloned();
    tokio::task::spawn_blocking(move || {
        classify_delivered_output_blocking(
            &path,
            recorded_fingerprint.as_ref(),
            expected_size,
            expected_hash,
        )
    })
    .await
    .context("delivered-output identity task failed")?
}

fn classify_delivered_output_blocking(
    path: &Path,
    recorded_fingerprint: Option<&NativeFileFingerprint>,
    expected_size: u64,
    expected_hash: [u8; 16],
) -> Result<DeliveredOutputIdentity> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DeliveredOutputIdentity::Missing);
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to stat {}", path.display()));
        }
    };
    if !metadata.file_type().is_file() || metadata.len() != expected_size {
        return Ok(DeliveredOutputIdentity::Foreign);
    }
    let mut file = open_staging_file_without_follow(path)?;
    let current = delivery_handle_fingerprint(&file, path)?;
    if recorded_fingerprint.is_some_and(|recorded| recorded.safely_matches(&current))
        && delivery_path_fingerprint(path)? == current
    {
        return Ok(DeliveredOutputIdentity::Matching(Some(current)));
    }
    let expected = DeliveryPayloadIdentity {
        size: expected_size,
        hash: expected_hash,
    };
    Ok(
        match verify_delivery_handle(&mut file, path, expected, "existing-artifact")? {
            Some(fingerprint) => DeliveredOutputIdentity::Matching(Some(fingerprint)),
            None => DeliveredOutputIdentity::Foreign,
        },
    )
}

async fn classify_attempt_artifact(
    path: &Path,
    expected_fingerprint: &NativeFileFingerprint,
    expected_size: u64,
    expected_hash: [u8; 16],
) -> Result<AttemptArtifactIdentity> {
    match classify_delivered_output(
        path,
        Some(expected_fingerprint),
        expected_size,
        expected_hash,
    )
    .await?
    {
        DeliveredOutputIdentity::Missing => Ok(AttemptArtifactIdentity::Missing),
        DeliveredOutputIdentity::Matching(Some(current_fingerprint))
            if current_fingerprint == *expected_fingerprint =>
        {
            Ok(AttemptArtifactIdentity::Owned)
        }
        DeliveredOutputIdentity::Matching(_) | DeliveredOutputIdentity::Foreign => {
            Ok(AttemptArtifactIdentity::Foreign)
        }
    }
}

impl Ed2kTransferRuntime {
    /// Copy `source` (`pieces.bin`) into the destination under a collision-free file
    /// name. Every temporary artifact is named and owned by a durable delivery
    /// attempt before it is created.
    async fn deliver_payload_file(
        &self,
        token: JobToken,
        space: &impl DeliverySpace,
        destination: &DownloadDeliveryDestination,
        display_name: &str,
        expected: DeliveryPayloadIdentity,
        guard: &ScopedLockGuard<JobId>,
    ) -> Result<MetadataTransferDeliveryAttempt> {
        let source = self.payload_path(token.job_id)?;
        validate_delivery_source(&source, expected.size).await?;
        let dest_dir = destination.path();
        let preflight_error = |source| DeliveryPreflightError {
            destination: destination.clone(),
            source,
        };
        tokio::fs::create_dir_all(long_path(dest_dir))
            .await
            .with_context(|| format!("failed to create delivery directory {}", dest_dir.display()))
            .map_err(preflight_error)?;

        let leaf = DeliveryLeaf::for_destination(dest_dir, display_name)
            .await
            .map_err(preflight_error)?;
        for ordinal in 0..=u64::MAX {
            let target_path = dest_dir.join(leaf.candidate(ordinal));
            if delivery_target_occupied(&target_path)
                .await
                .map_err(preflight_error)?
            {
                continue;
            }
            let metadata = self.metadata.clone();
            let candidate = target_path.clone();
            let candidate_dir = dest_dir.to_owned();
            // WHY: Resolving a reservation can block on the destination filesystem.
            // The bounded owner retains the lifecycle guard if the waiter is cancelled.
            // Admission failures stay retryable, while probe failures carry the destination.
            if self
                .run_delivery_io(guard, move || {
                    Ok(delivery_target_excluded(
                        &metadata,
                        &candidate,
                        &candidate_dir,
                    ))
                })
                .await?
                .map_err(preflight_error)?
            {
                continue;
            }

            let lease = space
                .reserve_copy(token, dest_dir, expected.size)
                .await?
                .ok_or(DeliverySpacePending)?;
            let attempt_id = Uuid::new_v4();
            let staging_path = dest_dir.join(staging_leaf(attempt_id));
            self.begin_delivery_attempt(
                token,
                attempt_id,
                &target_path,
                &staging_path,
                destination.incoming_fallback(),
            )
            .await?;
            let source = source.to_owned();
            let staging = staging_path.clone();
            tracing::debug!("copying delivery payload");
            let metadata = self.metadata.clone();
            let (verified_staging, attempt) = self
                .run_delivery_io(guard, move || {
                    let _lease = lease;
                    stage_delivery_payload_blocking(&source, &staging, expected.size)?;
                    let verified = open_verified_staging_file(&staging, expected)?;
                    // WHY: A cancelled waiter must not leave a complete staging
                    // copy behind a Prepared record with no file authority.
                    let attempt = metadata
                        .mark_transfer_delivery_attempt_staged(
                            token,
                            attempt_id,
                            &verified.fingerprint,
                        )?
                        .context("delivery attempt disappeared before staging committed")?;
                    Ok((verified, attempt))
                })
                .await?;

            match self
                .publish_delivery_by_rename(token, &attempt, verified_staging, expected, guard)
                .await?
            {
                InstallOutcome::DirectCopyRequired(verified_staging) => {
                    let direct = self
                        .publish_direct_copy(
                            token,
                            &attempt,
                            verified_staging,
                            expected,
                            guard,
                            space,
                        )
                        .await?;
                    if let Some(published) = direct {
                        return Ok(published);
                    }
                    self.clear_delivery_attempt(token, &attempt).await?;
                    continue;
                }
                InstallOutcome::Published(published) => return Ok(*published),
                InstallOutcome::AlreadyExists => {
                    let staging_fingerprint = attempt
                        .staging_fingerprint
                        .as_ref()
                        .context("delivery attempt has no verified staging identity")?;
                    if !self
                        .remove_delivery_staging(&staging_path, staging_fingerprint, guard)
                        .await?
                    {
                        tracing::warn!(
                            job_id = %token.job_id,
                            path = %staging_path.display(),
                            "preserving delivery staging path whose native identity changed"
                        );
                    }
                    anyhow::ensure!(
                        self.clear_delivery_attempt(token, &attempt).await?,
                        "delivery attempt {attempt_id} disappeared during collision cleanup"
                    );
                }
            }
        }
        anyhow::bail!(
            "exhausted collision-free delivery names in {}",
            dest_dir.display()
        )
    }

    async fn publish_direct_copy(
        &self,
        token: JobToken,
        attempt: &MetadataTransferDeliveryAttempt,
        verified: VerifiedStagingFile,
        expected: DeliveryPayloadIdentity,
        guard: &ScopedLockGuard<JobId>,
        space: &impl DeliverySpace,
    ) -> Result<Option<MetadataTransferDeliveryAttempt>> {
        let attempt_id = attempt.attempt_id;
        let staging_path = &attempt.staging_path;
        let target_path = &attempt.target_path;

        // WHY: The stage already occupies its bytes. Only a failed rename
        // needs another copy, and a refusal must leave the Staged journal intact.
        let directory = target_path
            .parent()
            .context("delivery target has no parent")?;
        let Some(lease) = space.reserve_copy(token, directory, expected.size).await? else {
            self.direct_copy_waits
                .lock()
                .expect("direct copy hints")
                .remember(attempt_id);
            return Err(DeliverySpacePending.into());
        };

        // The pinned parent backs the durable reservation before any
        // partial final-looking file can exist.
        let requested_target = long_path(target_path);
        let registered_target = attempt.target_path.clone();
        let metadata = self.metadata.clone();
        let reservation = self
            .run_delivery_io(guard, move || {
                let parent = DirectDeliveryParent::for_target(&registered_target)?;
                let canonical_target = parent.canonical_target(&registered_target)?;
                parent.validate_binding(&registered_target)?;
                let Some(scan) = metadata.begin_delivery_output_reservation(
                    token,
                    &registered_target,
                    attempt_id,
                    &canonical_target,
                    parent.identity(),
                )?
                else {
                    return Ok(None);
                };
                Ok(Some((parent, scan)))
            })
            .await?;
        let Some((parent, mut scan)) = reservation else {
            drop(verified.file);
            self.remove_delivery_staging(staging_path, &verified.fingerprint, guard)
                .await?;
            return Ok(None);
        };
        while scan.has_more() {
            scan = self
                .local_mutations
                .submit_alias_withdrawal(self, guard.clone(), scan)?
                .await
                .context("delivery alias publication owner stopped")??;
        }
        let retained_attempt = attempt.clone();
        let metadata = self.metadata.clone();
        let staging = long_path(staging_path);
        self.run_delivery_io(guard, move || {
            let _lease = lease;
            let mut reservation = scan.finish(&metadata)?;
            let target = long_path(&reservation.path);
            parent.validate_binding(&requested_target)?;
            let mut output = match parent.create_output(&target) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    parent.validate_binding(&requested_target)?;
                    anyhow::ensure!(
                        metadata.release_delivery_output(token, &reservation, &retained_attempt)?,
                        "delivery reservation changed before collision release"
                    );
                    drop(verified.file);
                    remove_file_if_fingerprint_matches_retained(&staging, &verified.fingerprint)?;
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            };
            let (fingerprint, identity) = Self::opened_source_identity(&output)?;
            anyhow::ensure!(
                metadata.bind_delivery_output_identity(
                    token,
                    &reservation,
                    &retained_attempt,
                    &fingerprint,
                    identity,
                )?,
                "direct delivery reservation changed before binding the output"
            );
            reservation.output_identity = Some(identity.primary());
            reservation.secondary_identity = identity.secondary();
            parent.validate_binding(&requested_target)?;
            #[cfg(test)]
            run_after_direct_create_hook(&target)?;
            tracing::debug!("copying delivery payload to a reserved output");
            let mut input = verified.file;
            let copy = (|| -> Result<()> {
                input.seek(SeekFrom::Start(0))?;
                copy_delivery_bytes(&mut input, &mut output, &target, "staging-to-direct-target")?;
                output.sync_all()?;
                parent.sync(&requested_target)
            })();
            if let Err(error) = copy {
                let cleanup = (|| -> Result<()> {
                    parent.validate_binding(&requested_target)?;
                    if remove_live_incomplete_delivery(&target, &output)? {
                        drop(output);
                        anyhow::ensure!(
                            parent.confirm_absent(&requested_target)?,
                            "direct delivery output remains present after failed-copy cleanup"
                        );
                        anyhow::ensure!(
                            metadata.release_delivery_output(
                                token,
                                &reservation,
                                &retained_attempt
                            )?,
                            "direct delivery reservation changed during failed-copy cleanup"
                        );
                    }
                    Ok(())
                })();
                if let Err(cleanup_error) = cleanup {
                    tracing::warn!(%cleanup_error, "reserved delivery cleanup remains pending");
                }
                return Err(error);
            }
            let fingerprint =
                verify_delivery_handle(&mut output, &target, expected, "direct-target")?
                    .context("reserved delivery failed verification")?;
            anyhow::ensure!(
                delivery_path_fingerprint(&requested_target)? == fingerprint,
                "delivery destination alias changed during publication"
            );
            parent.validate_binding(&requested_target)?;
            // Retain the exclusion until the verified publication receipt commits,
            // including when the caller has stopped waiting for this unit.
            let published = metadata
                .publish_reserved_delivery_attempt(token, &reservation, &fingerprint)?
                .context("direct delivery reservation disappeared before publication committed")?;
            drop(input);
            remove_file_if_fingerprint_matches_retained(&staging, &verified.fingerprint)?;
            Ok(Some(published))
        })
        .await
    }

    async fn run_delivery_io<T: Send + 'static>(
        &self,
        guard: &ScopedLockGuard<JobId>,
        operation: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.local_mutations
            .submit_delivery_io(guard.clone(), operation)?
            .await
            .context("delivery filesystem owner stopped")?
    }

    async fn classify_delivery_output(
        &self,
        path: &Path,
        recorded: Option<&NativeFileFingerprint>,
        expected: DeliveryPayloadIdentity,
        guard: &ScopedLockGuard<JobId>,
    ) -> Result<DeliveredOutputIdentity> {
        let path = long_path(path);
        let recorded = recorded.cloned();
        self.run_delivery_io(guard, move || {
            classify_delivered_output_blocking(
                &path,
                recorded.as_ref(),
                expected.size,
                expected.hash,
            )
        })
        .await
    }

    async fn remove_delivery_staging(
        &self,
        path: &Path,
        expected: &NativeFileFingerprint,
        guard: &ScopedLockGuard<JobId>,
    ) -> Result<bool> {
        let path = long_path(path);
        let expected = expected.clone();
        self.run_delivery_io(guard, move || {
            remove_file_if_fingerprint_matches_retained(&path, &expected)
        })
        .await
    }

    async fn publish_delivery_by_rename(
        &self,
        token: JobToken,
        attempt: &MetadataTransferDeliveryAttempt,
        mut verified: VerifiedStagingFile,
        expected: DeliveryPayloadIdentity,
        guard: &ScopedLockGuard<JobId>,
    ) -> Result<InstallOutcome> {
        // UFS can update the renamed inode's ctime when soft updates retire
        // the staging name, after verification has captured the fingerprint.
        // Publish to an exclusively created inode so that staging cleanup
        // cannot invalidate the final file's verified identity.
        if cfg!(target_os = "freebsd") {
            return Ok(InstallOutcome::DirectCopyRequired(verified));
        }
        let staging = long_path(&attempt.staging_path);
        let target = long_path(&attempt.target_path);
        let attempt_id = attempt.attempt_id;
        let metadata = self.metadata.clone();
        tracing::info!("publishing delivery payload");
        self.run_delivery_io(guard, move || {
            match move_path_no_replace_retained(&staging, &target) {
                Ok(NoReplaceMoveOutcome::Moved) => {
                    #[cfg(test)]
                    run_after_publish_move_hook(&target);
                    // WHY: Once the staging name moves, keep this I/O owner
                    // through the durable Published record. A second capacity
                    // refusal would leave ordinary delivery indistinguishable
                    // from an interrupted publication on the next pass.
                    let fingerprint = verify_delivery_handle(
                        &mut verified.file,
                        &target,
                        expected,
                        "published-target",
                    )?
                    .with_context(|| {
                        format!(
                            "published delivery failed verification: {}",
                            target.display()
                        )
                    })?;
                    let published = metadata
                        .mark_transfer_delivery_attempt_published(token, attempt_id, &fingerprint)?
                        .context("delivery attempt disappeared before publication committed")?;
                    Ok(InstallOutcome::Published(Box::new(published)))
                }
                Ok(NoReplaceMoveOutcome::AlreadyExists) => Ok(InstallOutcome::AlreadyExists),
                Err(error) if error.downcast_ref::<AtomicMoveUnsupported>().is_some() => {
                    Ok(InstallOutcome::DirectCopyRequired(verified))
                }
                Err(error) => Err(error),
            }
        })
        .await
    }

    async fn begin_delivery_attempt(
        &self,
        token: JobToken,
        attempt_id: Uuid,
        target_path: &Path,
        staging_path: &Path,
        incoming_fallback: &Path,
    ) -> Result<MetadataTransferDeliveryAttempt> {
        let metadata = self.metadata.clone();
        let target_path = target_path.to_owned();
        let staging_path = staging_path.to_owned();
        let incoming_fallback = incoming_fallback.to_owned();
        tokio::task::spawn_blocking(move || {
            metadata.begin_transfer_delivery_attempt(
                token,
                attempt_id,
                &target_path,
                &staging_path,
                &incoming_fallback,
            )
        })
        .await
        .context("ED2K delivery-attempt prepare task panicked")?
    }

    async fn clear_delivery_attempt(
        &self,
        token: JobToken,
        expected: &MetadataTransferDeliveryAttempt,
    ) -> Result<bool> {
        let metadata = self.metadata.clone();
        let expected = expected.clone();
        tokio::task::spawn_blocking(move || {
            metadata.settle_recovered_delivery_attempt(token, &expected)
        })
        .await
        .context("ED2K delivery-attempt cleanup task panicked")?
    }

    pub(super) async fn delivery_attempt(
        &self,
        token: JobToken,
    ) -> Result<Option<MetadataTransferDeliveryAttempt>> {
        let metadata = self.metadata.clone();
        tokio::task::spawn_blocking(move || metadata.download_job_delivery_attempt(token.job_id))
            .await
            .context("ED2K delivery-attempt load task panicked")?
    }

    pub(super) async fn recover_delivery_attempt_unlocked(
        &self,
        token: JobToken,
        guard: &ScopedLockGuard<JobId>,
        space: &impl DeliverySpace,
    ) -> Result<()> {
        let Some(attempt) = self.delivery_attempt(token).await? else {
            return Ok(());
        };
        validate_delivery_attempt_paths(&attempt)?;
        let metadata = self.metadata.clone();
        let retained_attempt = attempt.clone();
        self.run_delivery_io(guard, move || {
            let Some(reservation) =
                metadata.delivery_output_reservation(token.job_id, retained_attempt.attempt_id)?
            else {
                return Ok(());
            };
            // A missing name only proves absence inside the reserved parent.
            let target = &retained_attempt.target_path;
            let parent = reopen_direct_delivery_parent(&reservation, target)?;
            anyhow::ensure!(
                parent.confirm_absent(target)?,
                "direct delivery reservation remains pending for job {:?}",
                token.job_id
            );
            anyhow::ensure!(
                metadata.release_recovered_delivery_output(
                    token,
                    &reservation,
                    Some(&retained_attempt)
                )?,
                "delivery reservation changed during recovery"
            );
            Ok(())
        })
        .await?;
        let manifest = {
            let _manifest_guard = self.lock_manifest(token).await;
            self.load_manifest_unlocked(token).await?
        };
        if manifest.delivery_state == super::Ed2kDeliveryState::Delivered {
            self.clear_delivery_attempt(token, &attempt).await?;
            return Ok(());
        }
        if manifest.delivery_state != super::Ed2kDeliveryState::Pending
            || !manifest.completed
            || manifest.final_rehash_pending
        {
            self.clear_delivery_attempt(token, &attempt).await?;
            return Ok(());
        }
        if attempt.phase == MetadataTransferDeliveryAttemptPhase::Prepared {
            preserve_unproven_prepared_staging(&manifest.file_hash, &attempt).await?;
            self.clear_delivery_attempt(token, &attempt).await?;
            return Ok(());
        }

        let expected_hash = Ed2kHash::from_str(&manifest.file_hash)
            .with_context(|| format!("invalid ED2K file hash {}", manifest.file_hash))?
            .0;
        let staging_fingerprint = attempt.staging_fingerprint.as_ref().with_context(|| {
            format!(
                "delivery attempt {} has no verified staging identity",
                attempt.attempt_id
            )
        })?;
        if attempt.phase == MetadataTransferDeliveryAttemptPhase::Published {
            let published_fingerprint =
                attempt.published_fingerprint.as_ref().with_context(|| {
                    format!(
                        "published delivery attempt {} has no published identity",
                        attempt.attempt_id
                    )
                })?;
            match self
                .classify_delivery_output(
                    &attempt.target_path,
                    Some(published_fingerprint),
                    DeliveryPayloadIdentity {
                        size: manifest.file_size,
                        hash: expected_hash,
                    },
                    guard,
                )
                .await?
            {
                DeliveredOutputIdentity::Matching(Some(current)) => {
                    let ownership = if current == *published_fingerprint {
                        super::Ed2kDeliveryOwnership::Owned
                    } else {
                        super::Ed2kDeliveryOwnership::Unowned
                    };
                    return self
                        .commit_recovered_delivery(token, &attempt, &current, ownership)
                        .await;
                }
                DeliveredOutputIdentity::Missing => {
                    sync_delivery_parent(&attempt.target_path).await?;
                }
                DeliveredOutputIdentity::Matching(None) => {
                    anyhow::bail!("published delivery remains pending without native identity");
                }
                DeliveredOutputIdentity::Foreign => {
                    tracing::warn!(
                        job_id = %token.job_id,
                        path = %attempt.target_path.display(),
                        "preserving delivery target whose identity changed after publication"
                    );
                }
            }
            self.clear_delivery_attempt(token, &attempt).await?;
            return Ok(());
        }

        match classify_attempt_artifact(
            &attempt.staging_path,
            staging_fingerprint,
            manifest.file_size,
            expected_hash,
        )
        .await?
        {
            AttemptArtifactIdentity::Owned => {
                let expected = DeliveryPayloadIdentity {
                    size: manifest.file_size,
                    hash: expected_hash,
                };
                // WHY: Rehashing a multi-GiB stage every maintenance pass while
                // blocked on capacity can saturate a small disk. Probe cheaply
                // first, then recheck at allocation after full verification.
                if cfg!(target_os = "freebsd")
                    || self
                        .direct_copy_waits
                        .lock()
                        .expect("direct copy hints")
                        .needs_copy(attempt.attempt_id)
                {
                    let directory = attempt
                        .target_path
                        .parent()
                        .context("delivery target has no parent")?;
                    if space
                        .reserve_copy(token, directory, expected.size)
                        .await?
                        .is_none()
                    {
                        return Err(DeliverySpacePending.into());
                    }
                }
                let staging = attempt.staging_path.clone();
                let verified_staging = self
                    .run_delivery_io(guard, move || {
                        open_verified_staging_file(&staging, expected)
                    })
                    .await?;
                anyhow::ensure!(
                    verified_staging.fingerprint == *staging_fingerprint,
                    "delivery staging identity changed for attempt {}",
                    attempt.attempt_id
                );
                match self
                    .publish_delivery_by_rename(token, &attempt, verified_staging, expected, guard)
                    .await?
                {
                    InstallOutcome::DirectCopyRequired(verified_staging) => {
                        if let Some(published) = self
                            .publish_direct_copy(
                                token,
                                &attempt,
                                verified_staging,
                                expected,
                                guard,
                                space,
                            )
                            .await?
                        {
                            return self
                                .commit_recovered_delivery(
                                    token,
                                    &published,
                                    published
                                        .published_fingerprint
                                        .as_ref()
                                        .context("published attempt lacks fingerprint")?,
                                    super::Ed2kDeliveryOwnership::Owned,
                                )
                                .await;
                        }
                        self.clear_delivery_attempt(token, &attempt).await?;
                        Ok(())
                    }
                    InstallOutcome::Published(published) => {
                        return self
                            .commit_recovered_delivery(
                                token,
                                &published,
                                published
                                    .published_fingerprint
                                    .as_ref()
                                    .context("published attempt lacks fingerprint")?,
                                super::Ed2kDeliveryOwnership::Owned,
                            )
                            .await;
                    }
                    InstallOutcome::AlreadyExists => {
                        if !self
                            .remove_delivery_staging(
                                &attempt.staging_path,
                                staging_fingerprint,
                                guard,
                            )
                            .await?
                        {
                            tracing::warn!(
                                job_id = %token.job_id,
                                path = %attempt.staging_path.display(),
                                "preserving delivery staging path whose native identity changed"
                            );
                        }
                        self.clear_delivery_attempt(token, &attempt).await?;
                        Ok(())
                    }
                }
            }
            AttemptArtifactIdentity::Missing => {
                sync_parent_directory(&attempt.staging_path).await?;
                match self
                    .classify_delivery_output(
                        &attempt.target_path,
                        None,
                        DeliveryPayloadIdentity {
                            size: manifest.file_size,
                            hash: expected_hash,
                        },
                        guard,
                    )
                    .await?
                {
                    DeliveredOutputIdentity::Matching(Some(current_fingerprint)) => {
                        sync_delivery_parent(&attempt.target_path).await?;
                        return self
                            .commit_recovered_delivery(
                                token,
                                &attempt,
                                &current_fingerprint,
                                super::Ed2kDeliveryOwnership::Unowned,
                            )
                            .await;
                    }
                    DeliveredOutputIdentity::Missing => {
                        sync_delivery_parent(&attempt.target_path).await?;
                    }
                    DeliveredOutputIdentity::Matching(None) | DeliveredOutputIdentity::Foreign => {
                        tracing::warn!(
                            job_id = %token.job_id,
                            path = %attempt.target_path.display(),
                            "preserving ambiguous delivery target after interrupted publication"
                        );
                    }
                }
                self.clear_delivery_attempt(token, &attempt).await?;
                Ok(())
            }
            AttemptArtifactIdentity::Foreign => {
                tracing::warn!(
                    job_id = %token.job_id,
                    path = %attempt.staging_path.display(),
                    "preserving delivery staging path whose native identity changed"
                );
                self.clear_delivery_attempt(token, &attempt).await?;
                Ok(())
            }
        }
    }

    async fn commit_recovered_delivery(
        &self,
        token: JobToken,
        attempt: &MetadataTransferDeliveryAttempt,
        fingerprint: &NativeFileFingerprint,
        ownership: super::Ed2kDeliveryOwnership,
    ) -> Result<()> {
        let _manifest_guard = self.lock_manifest(token).await;
        let mut manifest = self.load_manifest_unlocked(token).await?.edit()?;
        anyhow::ensure!(
            manifest.delivery_state == super::Ed2kDeliveryState::Pending
                && manifest.completed
                && !manifest.final_rehash_pending,
            "job {token:?} changed while recovering delivery attempt {}",
            attempt.attempt_id
        );
        manifest.delivery_state = super::Ed2kDeliveryState::Delivered;
        manifest.delivery_ownership = ownership;
        manifest.delivered_path = Some(attempt.target_path.clone());
        manifest.source_fingerprint = Some(fingerprint.clone());
        self.store_manifest_unlocked(&manifest, _manifest_guard.clone())
            .await
    }

    pub(super) async fn discard_delivery_attempt_for_deletion_unlocked(
        &self,
        token: JobToken,
        manifest: &super::Ed2kResumeManifest,
    ) -> Result<Option<OwnedDeliveryOutput>> {
        let Some(attempt) = self.delivery_attempt(token).await? else {
            return Ok(None);
        };
        validate_delivery_attempt_paths(&attempt)?;
        if attempt.phase == MetadataTransferDeliveryAttemptPhase::Prepared {
            preserve_unproven_prepared_staging(&manifest.file_hash, &attempt).await?;
            self.clear_delivery_attempt(token, &attempt).await?;
            return Ok(None);
        }

        let expected_hash = Ed2kHash::from_str(&manifest.file_hash)
            .with_context(|| format!("invalid ED2K file hash {}", manifest.file_hash))?
            .0;
        let staging_fingerprint = attempt.staging_fingerprint.as_ref().with_context(|| {
            format!(
                "staged delivery attempt {} has no verified staging identity",
                attempt.attempt_id
            )
        })?;
        match classify_attempt_artifact(
            &attempt.staging_path,
            staging_fingerprint,
            manifest.file_size,
            expected_hash,
        )
        .await?
        {
            AttemptArtifactIdentity::Owned => {
                if !remove_file_if_fingerprint_matches(&attempt.staging_path, staging_fingerprint)
                    .await?
                {
                    tracing::warn!(
                        job_id = %token.job_id,
                        path = %attempt.staging_path.display(),
                        "preserving delivery staging artifact whose identity changed before deletion"
                    );
                }
            }
            AttemptArtifactIdentity::Missing => {
                sync_parent_directory(&attempt.staging_path).await?;
            }
            AttemptArtifactIdentity::Foreign => {
                tracing::warn!(
                    job_id = %token.job_id,
                    path = %attempt.staging_path.display(),
                    "preserving delivery staging artifact without matching persisted native identity"
                );
            }
        }
        if attempt.phase == MetadataTransferDeliveryAttemptPhase::Published {
            let published_fingerprint =
                attempt.published_fingerprint.as_ref().with_context(|| {
                    format!(
                        "published delivery attempt {} has no published identity",
                        attempt.attempt_id
                    )
                })?;
            return Ok(Some(OwnedDeliveryOutput {
                path: attempt.target_path,
                fingerprint: published_fingerprint.clone(),
            }));
        }
        self.clear_delivery_attempt(token, &attempt).await?;
        Ok(None)
    }
}

#[cfg(test)]
type DirectCreateHook = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

#[cfg(test)]
fn direct_create_hooks()
-> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, DirectCreateHook>> {
    static HOOKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<PathBuf, DirectCreateHook>>,
    > = std::sync::OnceLock::new();
    HOOKS.get_or_init(Default::default)
}

#[cfg(test)]
pub(super) fn pause_after_direct_create(
    path: &Path,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    direct_create_hooks()
        .lock()
        .unwrap()
        .insert(long_path(path), (sender, gate));
    (receiver, release)
}

#[cfg(test)]
fn run_after_direct_create_hook(path: &Path) -> Result<()> {
    let hook = direct_create_hooks().lock().unwrap().remove(path);
    if let Some((sender, gate)) = hook {
        let _ = sender.send(());
        let _ = gate.recv();
        anyhow::bail!("injected interruption after direct delivery creation");
    }
    Ok(())
}

#[cfg(test)]
async fn deliver_payload_file(
    source: &Path,
    dest_dir: &Path,
    display_name: &str,
    expected_size: u64,
    expected_hash: [u8; 16],
    _legacy_pending_path: &Path,
) -> Result<PathBuf> {
    validate_delivery_source(source, expected_size).await?;
    tokio::fs::create_dir_all(long_path(dest_dir)).await?;
    let leaf = DeliveryLeaf::for_destination(dest_dir, display_name).await?;
    for index in 0..=u64::MAX {
        let target_path = dest_dir.join(leaf.candidate(index));
        if delivery_target_occupied(&target_path).await? {
            continue;
        }
        let staging_path = dest_dir.join(staging_leaf(Uuid::new_v4()));
        stage_delivery_payload(source, &staging_path, expected_size).await?;
        let _ = verify_delivery_fingerprint(&staging_path, expected_size, expected_hash).await?;
        match install_staged_payload(&staging_path, &target_path).await? {
            NoReplaceMoveOutcome::Moved => {
                let _ =
                    verify_delivery_fingerprint(&target_path, expected_size, expected_hash).await?;
                return Ok(target_path);
            }
            NoReplaceMoveOutcome::AlreadyExists => remove_if_exists(&staging_path).await?,
        }
    }
    anyhow::bail!(
        "exhausted collision-free delivery names in {}",
        dest_dir.display()
    )
}

async fn validate_delivery_source(source: &Path, expected_size: u64) -> Result<()> {
    let metadata = match tokio::fs::symlink_metadata(source).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && expected_size == 0 => {
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("missing delivery payload {}", source.display());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to stat delivery payload {}", source.display()));
        }
    };
    if !metadata.is_file() {
        anyhow::bail!(
            "delivery payload is not a regular file: {}",
            source.display()
        );
    }
    if metadata.len() != expected_size {
        anyhow::bail!(
            "delivery payload size mismatch for {}: expected {expected_size} bytes, found {}",
            source.display(),
            metadata.len()
        );
    }
    Ok(())
}

#[cfg(test)]
async fn verify_delivery_fingerprint(
    path: &Path,
    expected_size: u64,
    expected_hash: [u8; 16],
) -> Result<NativeFileFingerprint> {
    match classify_delivered_output(path, None, expected_size, expected_hash).await? {
        DeliveredOutputIdentity::Matching(Some(fingerprint)) => Ok(fingerprint),
        DeliveredOutputIdentity::Matching(None) => {
            anyhow::bail!(
                "delivered file has no stable native identity: {}",
                path.display()
            );
        }
        DeliveredOutputIdentity::Missing | DeliveredOutputIdentity::Foreign => {
            anyhow::bail!("delivered file failed verification: {}", path.display());
        }
    }
}

fn open_verified_staging_file(
    path: &Path,
    expected: DeliveryPayloadIdentity,
) -> Result<VerifiedStagingFile> {
    let path = long_path(path);
    let mut file = open_staging_file_without_follow(&path)
        .with_context(|| format!("failed to open delivery staging file {}", path.display()))?;
    let fingerprint =
        verify_delivery_handle(&mut file, &path, expected, "staging")?.with_context(|| {
            format!(
                "delivery staging file failed verification: {}",
                path.display()
            )
        })?;
    Ok(VerifiedStagingFile { file, fingerprint })
}

fn delivery_handle_fingerprint(file: &File, path: &Path) -> Result<NativeFileFingerprint> {
    let metadata = file.metadata()?;
    super::ingest::native_file_fingerprint_from_handle(file, &metadata).with_context(|| {
        format!(
            "delivery has no stable native identity at {}",
            path.display()
        )
    })
}

fn delivery_path_fingerprint(path: &Path) -> Result<NativeFileFingerprint> {
    #[cfg(unix)]
    {
        super::ingest::native_file_fingerprint_from_unix_metadata(&path.symlink_metadata()?)
            .with_context(|| {
                format!(
                    "delivery path has no stable native identity: {}",
                    path.display()
                )
            })
    }
    #[cfg(not(unix))]
    {
        anyhow::ensure!(
            path.symlink_metadata()?.file_type().is_file(),
            "delivery path no longer names a regular file: {}",
            path.display()
        );
        delivery_handle_fingerprint(
            &super::ingest::open_regular_file_without_follow(path)?,
            path,
        )
    }
}

/// A definite content mismatch is distinct from uncertain filesystem evidence.
fn verify_delivery_handle(
    file: &mut File,
    path: &Path,
    expected: DeliveryPayloadIdentity,
    phase: &'static str,
) -> Result<Option<NativeFileFingerprint>> {
    let started = Instant::now();
    let mut reads = DeliveryVerificationReads::default();
    let result = verify_delivery_handle_with(
        file,
        path,
        expected.size,
        expected.hash,
        &mut reads,
        compute_ed2k_hash_from_handle,
    );
    let outcome = match &result {
        Ok(Some(_)) => "verified",
        Ok(None) => "mismatch",
        Err(_) => "failed",
    };
    tracing::debug!(
        phase,
        outcome,
        priming_read_bytes = reads.priming_bytes,
        completed_md4_passes = reads.md4_passes,
        completed_md4_bytes = expected.size.saturating_mul(u64::from(reads.md4_passes)),
        elapsed_us = started.elapsed().as_micros(),
        "delivery verification I/O finished"
    );
    result
}

#[derive(Default)]
struct DeliveryVerificationReads {
    priming_bytes: u8,
    md4_passes: u8,
}

fn verify_delivery_handle_with(
    file: &mut File,
    path: &Path,
    expected_size: u64,
    expected_hash: [u8; 16],
    reads: &mut DeliveryVerificationReads,
    mut hash_pass: impl FnMut(&mut File, u64) -> Result<[u8; 16]>,
) -> Result<Option<NativeFileFingerprint>> {
    let opened = delivery_handle_fingerprint(file, path)?;
    if opened.size_bytes != expected_size {
        return Ok(None);
    }
    // WHY: Android FUSE passthrough can refresh timestamps on the first read.
    // Take the baseline after that read. The digest still covers every byte.
    if expected_size != 0 {
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut [0])?;
        reads.priming_bytes += 1;
    }
    let mut before = delivery_handle_fingerprint(file, path)?;
    for attempt in 0..2 {
        anyhow::ensure!(
            before.identity == opened.identity && before.size_bytes == expected_size,
            "delivery identity or size changed at {}",
            path.display()
        );
        let hash = hash_pass(file, expected_size)?;
        reads.md4_passes += 1;
        let after = delivery_handle_fingerprint(file, path)?;
        let named = delivery_path_fingerprint(path)?;
        anyhow::ensure!(
            after.identity == before.identity
                && after.size_bytes == expected_size
                && named == after,
            "delivery path or file identity changed at {}",
            path.display()
        );
        if before == after {
            return Ok((hash == expected_hash).then_some(after));
        }
        anyhow::ensure!(
            attempt == 0 && hash == expected_hash,
            "delivery changed during verification: {}",
            path.display()
        );
        before = after;
    }
    unreachable!("verification loop returns or rejects its second observation")
}

#[cfg(test)]
type AfterPublishMoveHook = Box<dyn FnOnce(&Path) + Send>;

#[cfg(test)]
fn after_publish_move_hooks() -> &'static Mutex<HashMap<PathBuf, AfterPublishMoveHook>> {
    static HOOKS: OnceLock<Mutex<HashMap<PathBuf, AfterPublishMoveHook>>> = OnceLock::new();
    HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(all(test, any(windows, all(unix, not(target_os = "freebsd")))))]
pub(super) fn set_after_publish_move_hook(target_path: &Path, hook: AfterPublishMoveHook) {
    after_publish_move_hooks()
        .lock()
        .expect("delivery after-publish-move hook mutex poisoned")
        .insert(long_path(target_path), hook);
}

#[cfg(test)]
fn run_after_publish_move_hook(target_path: &Path) {
    let hook = after_publish_move_hooks()
        .lock()
        .expect("delivery after-publish-move hook mutex poisoned")
        .remove(&long_path(target_path));
    if let Some(hook) = hook {
        hook(target_path);
    }
}

#[cfg(windows)]
fn open_staging_file_without_follow(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    };

    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(windows))]
fn open_staging_file_without_follow(path: &Path) -> std::io::Result<File> {
    super::ingest::open_regular_file_without_follow(path)
}

enum InstallOutcome {
    Published(Box<MetadataTransferDeliveryAttempt>),
    AlreadyExists,
    DirectCopyRequired(VerifiedStagingFile),
}

fn stage_delivery_payload_blocking(source: &Path, staging_path: &Path, size: u64) -> Result<()> {
    let staging_path = long_path(staging_path);
    let mut output = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&staging_path)?;
    let copied = (|| -> Result<()> {
        match File::open(source) {
            Ok(mut input) => {
                copy_delivery_bytes(&mut input, &mut output, &staging_path, "source-to-staging")?;
            }
            Err(error) if size == 0 && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        output.sync_all()?;
        sync_delivery_parent_retained(&staging_path)
    })();
    if copied.is_err()
        && let Err(error) = remove_live_incomplete_delivery(&staging_path, &output)
    {
        tracing::warn!(%error, "staging delivery cleanup remains pending");
    }
    copied
}

fn copy_delivery_bytes(
    input: &mut File,
    output: &mut File,
    destination: &Path,
    phase: &'static str,
) -> Result<()> {
    #[cfg(test)]
    if delivery_storage_full_paths()
        .lock()
        .unwrap()
        .remove(destination)
    {
        use std::io::Write;
        output.write_all(&[0x5a])?;
        return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
    }
    let started = Instant::now();
    let bytes_copied = match std::io::copy(input, output) {
        Ok(bytes_copied) => bytes_copied,
        Err(error) => {
            tracing::debug!(
                phase,
                outcome = "failed",
                error_kind = ?error.kind(),
                elapsed_us = started.elapsed().as_micros(),
                "delivery copy I/O finished"
            );
            return Err(error).with_context(|| {
                format!("failed to copy delivery bytes to {}", destination.display())
            });
        }
    };
    tracing::debug!(
        phase,
        outcome = "copied",
        logical_read_bytes = bytes_copied,
        elapsed_us = started.elapsed().as_micros(),
        "delivery copy I/O finished"
    );
    Ok(())
}

#[cfg(test)]
fn delivery_storage_full_paths() -> &'static Mutex<std::collections::HashSet<PathBuf>> {
    static PATHS: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    PATHS.get_or_init(Default::default)
}

#[cfg(test)]
pub(super) fn force_delivery_storage_full(path: &Path) {
    delivery_storage_full_paths()
        .lock()
        .unwrap()
        .insert(long_path(path));
}

fn remove_live_incomplete_delivery(path: &Path, created: &File) -> Result<bool> {
    // Only the still-open exclusive-create object confers removal authority.
    // Recovered pathname reservations never enter this path.
    let fingerprint = delivery_handle_fingerprint(created, path)?;
    remove_file_if_fingerprint_matches_retained(path, &fingerprint)
}

#[cfg(test)]
/// Materialize one independent payload copy at an exact, attempt-owned staging
/// path. The caller persists that path before invoking this function.
async fn stage_delivery_payload(source: &Path, staging_path: &Path, size: u64) -> Result<()> {
    let source = source.to_owned();
    let staging_path = staging_path.to_owned();
    tokio::task::spawn_blocking(move || {
        stage_delivery_payload_blocking(&source, &staging_path, size)
    })
    .await
    .context("delivery staging task failed")?
}

#[cfg(test)]
/// Publish a staged file without replacing a pre-existing destination. The
/// platform move is atomic within the shared parent directory and preserves the
/// staged object's native identity at the final path.
async fn install_staged_payload(
    staging_path: &Path,
    target_path: &Path,
) -> Result<NoReplaceMoveOutcome> {
    move_path_no_replace(staging_path, target_path)
        .await
        .with_context(|| {
            format!(
                "failed to install delivery staging file {} at {}",
                staging_path.display(),
                target_path.display()
            )
        })
}

#[cfg(test)]
pub(super) async fn read_pending_delivery_path(path: &Path) -> Result<Option<PathBuf>> {
    let native_path = match tokio::fs::read(path).await {
        Ok(native_path) => native_path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to read delivery intent {}", path.display()));
        }
    };
    anyhow::ensure!(
        !native_path.is_empty(),
        "delivery intent {} contains an empty native path",
        path.display()
    );
    Ok(Some(
        NativePath::from_storage(NativePath::platform(), &native_path)
            .with_context(|| format!("invalid delivery intent {}", path.display()))?
            .into_path_buf(),
    ))
}

#[cfg(test)]
pub(super) async fn persist_pending_delivery_path(path: &Path, candidate: &Path) -> Result<()> {
    let sequence = DELIVERY_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_extension(format!("pending-{sequence}.tmp"));
    let mut file = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)
        .await
        .with_context(|| format!("failed to create delivery intent {}", temp.display()))?;
    use tokio::io::AsyncWriteExt;
    file.write_all(&NativePath::from(candidate).storage_bytes())
        .await?;
    file.sync_all().await?;
    drop(file);
    remove_if_exists(path).await?;
    tokio::fs::rename(&temp, path)
        .await
        .with_context(|| format!("failed to commit delivery intent {}", path.display()))?;
    Ok(())
}

async fn remove_if_exists(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(long_path(path)).await {
        Ok(()) => sync_parent_directory(path).await,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            sync_parent_directory(path).await
        }
        Err(error) => Err(error).with_context(|| format!("failed to remove {}", path.display())),
    }
}

pub(super) fn remove_file_if_fingerprint_matches_retained(
    path: &Path,
    expected_fingerprint: &NativeFileFingerprint,
) -> Result<bool> {
    let owned_path = long_path(path);
    let metadata = match owned_path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            super::fs_durability::sync_parent_directory_retained(path)?;
            return Ok(true);
        }
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() {
        return Ok(false);
    }
    let Some(current_fingerprint) = super::ingest::native_file_fingerprint(&owned_path) else {
        return Ok(false);
    };
    if *expected_fingerprint != current_fingerprint {
        return Ok(false);
    }
    #[cfg(test)]
    run_before_fingerprint_remove_hook(&owned_path)?;
    let metadata = match owned_path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            super::fs_durability::sync_parent_directory_retained(path)?;
            return Ok(true);
        }
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file()
        || super::ingest::native_file_fingerprint(&owned_path).as_ref()
            != Some(expected_fingerprint)
    {
        return Ok(false);
    }
    match std::fs::remove_file(&owned_path) {
        Ok(()) => {
            sync_delivery_parent_retained(&owned_path)?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            super::fs_durability::sync_parent_directory_retained(path)?;
            Ok(true)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) async fn remove_file_if_fingerprint_matches(
    path: &Path,
    expected: &NativeFileFingerprint,
) -> Result<bool> {
    let path = path.to_owned();
    let expected = expected.clone();
    tokio::task::spawn_blocking(move || {
        remove_file_if_fingerprint_matches_retained(&path, &expected)
    })
    .await
    .context("delivery target cleanup task panicked")?
}

#[cfg(test)]
type BeforeFingerprintRemoveHook = Box<dyn FnOnce(&Path) -> std::io::Result<()> + Send>;

#[cfg(test)]
fn before_fingerprint_remove_hooks() -> &'static Mutex<HashMap<PathBuf, BeforeFingerprintRemoveHook>>
{
    static HOOKS: OnceLock<Mutex<HashMap<PathBuf, BeforeFingerprintRemoveHook>>> = OnceLock::new();
    HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
pub(super) fn set_before_fingerprint_remove_hook(path: &Path, hook: BeforeFingerprintRemoveHook) {
    before_fingerprint_remove_hooks()
        .lock()
        .expect("delivery before-fingerprint-remove hook mutex poisoned")
        .insert(long_path(path), hook);
}

#[cfg(test)]
fn run_before_fingerprint_remove_hook(path: &Path) -> std::io::Result<()> {
    let hook = before_fingerprint_remove_hooks()
        .lock()
        .expect("delivery before-fingerprint-remove hook mutex poisoned")
        .remove(path);
    if let Some(hook) = hook {
        hook(path)?;
    }
    Ok(())
}

pub(super) fn compute_ed2k_hash_from_handle(
    file: &mut File,
    expected_size: u64,
) -> Result<[u8; 16]> {
    file.seek(SeekFrom::Start(0))?;
    let part_count = expected_size.div_ceil(ED2K_PART_SIZE);
    let mut composite = Md4::new();
    let mut first_part = None;
    let mut remaining = expected_size;
    for _ in 0..part_count {
        let mut hasher = Md4::new();
        let mut part_remaining = remaining.min(ED2K_PART_SIZE);
        let mut buffer = [0u8; 65_536];
        while part_remaining > 0 {
            let length = usize::try_from(part_remaining.min(buffer.len() as u64)).unwrap_or(0);
            file.read_exact(&mut buffer[..length])?;
            hasher.update(&buffer[..length]);
            part_remaining -= length as u64;
        }
        let digest = <[u8; 16]>::from(hasher.finalize());
        first_part.get_or_insert(digest);
        composite.update(digest);
        remaining = remaining.saturating_sub(ED2K_PART_SIZE);
    }
    if expected_size == 0 {
        return Ok(Md4::new().finalize().into());
    }
    if expected_size < ED2K_PART_SIZE {
        return first_part.context("single-part ED2K hash was not produced");
    }
    if expected_size.is_multiple_of(ED2K_PART_SIZE) {
        composite.update(<[u8; 16]>::from(Md4::new().finalize()));
    }
    Ok(composite.finalize().into())
}

async fn delivery_target_occupied(path: &Path) -> Result<bool> {
    match tokio::fs::symlink_metadata(long_path(path)).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error)
            .with_context(|| format!("could not inspect delivery target {}", path.display())),
    }
}

fn delivery_target_excluded(
    metadata: &MetadataStore,
    path: &Path,
    dest_dir: &Path,
) -> Result<bool> {
    if !metadata.delivery_output_is_excluded(path)? {
        return Ok(false);
    }
    // An unresolved parent is treated as excluded. Surface that failure instead
    // of trying every numbered suffix in the same unresolvable directory.
    std::fs::canonicalize(dest_dir).with_context(|| {
        format!(
            "failed to resolve delivery directory {}",
            dest_dir.display()
        )
    })?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    #[test]
    fn storage_full_reclaims_owned_partial_staging_and_keeps_source() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("payload");
        let staging = directory.path().join(".emulebb-stage.tmp");
        std::fs::write(&source, b"complete payload").unwrap();
        force_delivery_storage_full(&staging);

        let error = stage_delivery_payload_blocking(&source, &staging, 16).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::StorageFull
        );
        assert!(!staging.exists());
        assert_eq!(std::fs::read(&source).unwrap(), b"complete payload");
    }

    #[test]
    fn delivery_rehashes_once_after_timestamp_drift() {
        for (first_drift, second_drift, change_bytes) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            use std::io::Write;
            use std::time::{Duration, UNIX_EPOCH};

            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("payload");
            std::fs::write(&path, b"valid").unwrap();
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let expected = compute_ed2k_hash_from_handle(&mut file, 5).unwrap();
            let mut passes = 0;
            let mut reads = DeliveryVerificationReads::default();
            let result = verify_delivery_handle_with(
                &mut file,
                &path,
                5,
                expected,
                &mut reads,
                |file, size| {
                    let digest = compute_ed2k_hash_from_handle(file, size)?;
                    passes += 1;
                    if change_bytes && passes == 1 {
                        file.seek(SeekFrom::Start(0))?;
                        file.write_all(b"wrong")?;
                        file.sync_all()?;
                    }
                    if (passes == 1 && first_drift) || (passes == 2 && second_drift) {
                        file.set_times(std::fs::FileTimes::new().set_modified(
                            UNIX_EPOCH + Duration::from_secs(1_700_000_000 + passes),
                        ))?;
                    }
                    Ok(digest)
                },
            );
            let expected_passes = if first_drift { 2 } else { 1 };
            assert_eq!(passes, expected_passes);
            assert_eq!(reads.priming_bytes, 1);
            assert_eq!(u64::from(reads.md4_passes), expected_passes);
            if second_drift {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("changed during verification")
                );
            } else {
                assert_eq!(result.unwrap().is_some(), !change_bytes);
            }
        }
    }

    use super::*;

    fn temp_dir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "emulebb-deliver-{}-{nanos}-{seq}",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn delivers_payload_with_display_name() {
        let dir = temp_dir();
        let source = dir.join("pieces.bin");
        let dest = dir.join("incoming");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(&source, b"payload-bytes").await.unwrap();

        let expected_hash = Md4::digest(b"payload-bytes").into();
        let delivered = deliver_payload_file(
            &source,
            &dest,
            "Sample.Title.mkv",
            13,
            expected_hash,
            &dir.join(DELIVERY_PENDING_FILE_NAME),
        )
        .await
        .unwrap();

        assert_eq!(delivered, dest.join("Sample.Title.mkv"));
        assert_eq!(tokio::fs::read(&delivered).await.unwrap(), b"payload-bytes");
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[tokio::test]
    async fn collision_appends_numbered_suffix() {
        let dir = temp_dir();
        let source = dir.join("pieces.bin");
        let dest = dir.join("incoming");
        tokio::fs::create_dir_all(&dest).await.unwrap();
        tokio::fs::write(&source, b"data").await.unwrap();
        // Pre-existing file with the canonical name forces a suffix.
        tokio::fs::write(dest.join("clip.mkv"), b"old")
            .await
            .unwrap();

        let expected_hash = Md4::digest(b"data").into();
        let delivered = deliver_payload_file(
            &source,
            &dest,
            "clip.mkv",
            4,
            expected_hash,
            &dir.join(DELIVERY_PENDING_FILE_NAME),
        )
        .await
        .unwrap();

        assert_eq!(delivered, dest.join("clip_01.mkv"));
        assert_eq!(tokio::fs::read(&delivered).await.unwrap(), b"data");
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[tokio::test]
    async fn empty_payload_delivers_empty_file() {
        let dir = temp_dir();
        // No source file on disk: the zero-byte completed-transfer case.
        let source = dir.join("pieces.bin");
        let dest = dir.join("incoming");
        tokio::fs::create_dir_all(&dir).await.unwrap();

        let expected_hash = Md4::new().finalize().into();
        let delivered = deliver_payload_file(
            &source,
            &dest,
            "empty.dat",
            0,
            expected_hash,
            &dir.join(DELIVERY_PENDING_FILE_NAME),
        )
        .await
        .unwrap();

        assert_eq!(delivered, dest.join("empty.dat"));
        assert_eq!(tokio::fs::read(&delivered).await.unwrap(), b"");
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[tokio::test]
    async fn truncated_payload_is_rejected_before_destination_creation() {
        let dir = temp_dir();
        let source = dir.join("pieces.bin");
        let dest = dir.join("incoming");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(&source, b"short").await.unwrap();

        let error = deliver_payload_file(
            &source,
            &dest,
            "truncated.bin",
            10,
            Md4::digest(b"ten-bytes!").into(),
            &dir.join(DELIVERY_PENDING_FILE_NAME),
        )
        .await
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("delivery payload size mismatch"),
            "unexpected error: {error:#}"
        );
        assert!(!dest.exists());
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[tokio::test]
    async fn hash_verification_failure_prevents_target_publication() {
        let dir = temp_dir();
        let source = dir.join("pieces.bin");
        let dest = dir.join("incoming");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(&source, b"payload-bytes").await.unwrap();
        let delivered = dest.join("wrong-hash.bin");

        let error = deliver_payload_file(
            &source,
            &dest,
            "wrong-hash.bin",
            13,
            [0x55; 16],
            &dir.join(DELIVERY_PENDING_FILE_NAME),
        )
        .await
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("delivered file failed verification"),
            "unexpected error: {error:#}"
        );
        assert!(!delivered.exists());
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[tokio::test]
    async fn legacy_pending_intent_does_not_authorize_target_adoption() {
        let dir = temp_dir();
        let source = dir.join("pieces.bin");
        let dest = dir.join("incoming");
        let pending = dir.join(DELIVERY_PENDING_FILE_NAME);
        tokio::fs::create_dir_all(&dest).await.unwrap();
        tokio::fs::write(&source, b"recovered-payload")
            .await
            .unwrap();
        let installed = dest.join("recovered.bin");
        tokio::fs::write(&installed, b"recovered-payload")
            .await
            .unwrap();
        persist_pending_delivery_path(&pending, &installed)
            .await
            .unwrap();

        let delivered = deliver_payload_file(
            &source,
            &dest,
            "recovered.bin",
            17,
            Md4::digest(b"recovered-payload").into(),
            &pending,
        )
        .await
        .unwrap();

        assert_eq!(delivered, dest.join("recovered_01.bin"));
        assert_eq!(
            tokio::fs::read(&installed).await.unwrap(),
            b"recovered-payload"
        );
        assert_eq!(
            tokio::fs::read(&delivered).await.unwrap(),
            b"recovered-payload"
        );
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_intent_roundtrips_non_utf8_native_path() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        let dir = temp_dir();
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let pending = dir.join(DELIVERY_PENDING_FILE_NAME);
        let candidate = dir.join(OsString::from_vec(b"delivered-\xff.bin".to_vec()));

        persist_pending_delivery_path(&pending, &candidate)
            .await
            .unwrap();

        assert_eq!(
            read_pending_delivery_path(&pending).await.unwrap(),
            Some(candidate)
        );
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[tokio::test]
    async fn delivered_output_identity_distinguishes_missing_matching_and_foreign() {
        let dir = temp_dir();
        let matching = dir.join("matching.bin");
        let foreign = dir.join("foreign.bin");
        let missing = dir.join("missing.bin");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(&matching, b"canonical").await.unwrap();
        tokio::fs::write(&foreign, b"unrelated").await.unwrap();
        let expected_hash = Md4::digest(b"canonical").into();

        assert!(matches!(
            classify_delivered_output(&matching, None, 9, expected_hash)
                .await
                .unwrap(),
            DeliveredOutputIdentity::Matching(_)
        ));
        assert_eq!(
            classify_delivered_output(&foreign, None, 9, expected_hash)
                .await
                .unwrap(),
            DeliveredOutputIdentity::Foreign
        );
        assert_eq!(
            classify_delivered_output(&missing, None, 9, expected_hash)
                .await
                .unwrap(),
            DeliveredOutputIdentity::Missing
        );
        tokio::fs::remove_dir_all(&dir).await.ok();
    }

    #[tokio::test]
    async fn concurrent_same_name_deliveries_never_overwrite() {
        let dir = temp_dir();
        let dest = dir.join("incoming");
        let first_source = dir.join("first.bin");
        let second_source = dir.join("second.bin");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(&first_source, b"first-payload")
            .await
            .unwrap();
        tokio::fs::write(&second_source, b"second-payload")
            .await
            .unwrap();
        let first_pending = dir.join("first.pending");
        let second_pending = dir.join("second.pending");

        let first = deliver_payload_file(
            &first_source,
            &dest,
            "same.bin",
            13,
            Md4::digest(b"first-payload").into(),
            &first_pending,
        );
        let second = deliver_payload_file(
            &second_source,
            &dest,
            "same.bin",
            14,
            Md4::digest(b"second-payload").into(),
            &second_pending,
        );
        let (first_path, second_path) = tokio::join!(first, second);
        let first_path = first_path.unwrap();
        let second_path = second_path.unwrap();

        assert_ne!(first_path, second_path);
        assert_eq!(tokio::fs::read(first_path).await.unwrap(), b"first-payload");
        assert_eq!(
            tokio::fs::read(second_path).await.unwrap(),
            b"second-payload"
        );
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 2);
        tokio::fs::remove_dir_all(&dir).await.ok();
    }
}
