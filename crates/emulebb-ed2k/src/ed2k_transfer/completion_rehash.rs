//! Authoritative whole-file ED2K completion rehash.
//!
//! Individual part verification is necessary for normal download scheduling,
//! but it is not the final completion authority: bytes in an earlier verified
//! part may change before the last part arrives. The durable pending bit is
//! written before this module rereads the complete payload so neither delivery
//! nor a restart can skip the final MD4 pass and any applicable trusted AICH check.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    str::FromStr,
};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::NativeFileFingerprint;
use md4::{Digest, Md4};

use super::{
    ED2K_PART_SIZE, Ed2kResumeManifest, Ed2kTransferRuntime, Ed2kTransferState,
    hashset::{aich_part_spec, build_aich_block_tree_root, reconstruct_aich_root_from_part_hashes},
    manifest::{rebuild_verified_ranges, trusted_aich_master, trusted_aich_part_hash},
};

/// Evidence from this invocation. A pre-existing completion flag can inform
/// the scheduler but never proves that an explicit recheck succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadRecheck {
    Full,
    Partial,
    PartialDamaged,
    NoVerifiedParts,
    Damaged,
    Conflict,
    Superseded { completed: bool },
}

impl PayloadRecheck {
    pub(super) fn completed(self) -> bool {
        matches!(self, Self::Full | Self::Superseded { completed: true })
    }
}

#[derive(Debug)]
struct FinalRehashComputation {
    recovery: Option<emulebb_metadata::MetadataAichRecoverySet>,
    actual_len: u64,
    file_hash: Option<[u8; 16]>,
    part_hashes: Vec<Option<[u8; 16]>>,
    aich_part_hashes: Vec<[u8; 20]>,
    payload_fingerprint: Option<NativeFileFingerprint>,
}

struct PartDigests {
    md4: [u8; 16],
    aich: [u8; 20],
}

#[cfg(test)]
tokio::task_local! {
    static RECOVERY_CACHE_COMMITTED: std::cell::RefCell<Option<tokio::sync::oneshot::Sender<()>>>;
}

/// Refresh the durable completion barrier after a piece-state transition.
///
/// Returns true when all data parts are individually verified and the caller
/// must hand the transfer to the whole-file finalizer. A previously completed
/// manifest is never downgraded by this helper (share-in-place ingest already
/// performed its whole-file hash while importing).
pub(crate) fn mark_final_rehash_pending(manifest: &mut Ed2kResumeManifest) -> bool {
    if manifest.completed {
        manifest.final_rehash_pending = false;
        return false;
    }
    let pending = manifest.is_fully_verified();
    manifest.final_rehash_pending = pending;
    pending
}

impl Ed2kTransferRuntime {
    /// Run a persisted final rehash when the transfer is waiting at the
    /// completion barrier. Returns true only after the whole-file hash matches.
    pub async fn finalize_pending_transfer(
        &self,
        token: emulebb_metadata::JobToken,
    ) -> Result<bool> {
        self.final_rehash(token, false)
            .await
            .map(PayloadRecheck::completed)
    }

    /// Operator-triggered recheck. Complete or fully present payloads use the
    /// final completion authority path; incomplete downloads revalidate every
    /// persisted verified piece without promoting unverified data.
    pub async fn recheck_transfer_with_evidence(
        &self,
        token: emulebb_metadata::JobToken,
    ) -> Result<PayloadRecheck> {
        let manifest = self.manifest(token).await?;
        if manifest.completed || manifest.durable_present_bytes() == manifest.file_size {
            self.final_rehash(token, true).await
        } else {
            self.recheck_verified_partial_pieces(manifest).await
        }
    }

    async fn recheck_verified_partial_pieces(
        &self,
        snapshot: super::ResidentManifest,
    ) -> Result<PayloadRecheck> {
        if !snapshot
            .pieces
            .iter()
            .any(|piece| piece.state == Ed2kTransferState::Verified)
        {
            return Ok(PayloadRecheck::NoVerifiedParts);
        }
        let file_hash = snapshot.file_hash.clone();
        let token = snapshot.token;
        let payload_path = self.payload_path(token.job_id)?;
        self.invalidate_payload_handle(token);
        let payload_missing = match tokio::fs::symlink_metadata(&payload_path).await {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to inspect ED2K payload {}", payload_path.display())
                });
            }
        };
        let computation = if payload_missing {
            BTreeMap::new()
        } else {
            let worker = self.verification_workers.partial().await?;
            let work = snapshot.clone();
            worker
                .run(move || {
                    let verified = work
                        .pieces
                        .iter()
                        .filter(|piece| piece.state == Ed2kTransferState::Verified)
                        .map(|piece| piece.piece_index);
                    compute_partial_rehash(
                        &payload_path,
                        work.file_size,
                        verified,
                        File::read_exact,
                    )
                })
                .await?
        };
        let _guard = self.lock_manifest(token).await;
        let mut manifest = self.load_aich_manifest_unlocked(token).await?.edit()?;
        anyhow::ensure!(
            manifest.file_size == snapshot.file_size
                && manifest.piece_size == snapshot.piece_size
                && manifest.md4_hashset_acquired == snapshot.md4_hashset_acquired
                && manifest.md4_hashset == snapshot.md4_hashset
                && manifest.pieces == snapshot.pieces
                && !manifest.completed
                && !manifest.is_fully_verified(),
            "ED2K transfer {file_hash} changed while its verified pieces were being rechecked"
        );
        // Evaluate against the current AICH authority, including part hashes
        // accepted while the read was in flight without a generation change.
        let mut damaged_parts = Vec::new();
        for piece in &manifest.pieces {
            if piece.state != Ed2kTransferState::Verified {
                continue;
            }
            let read = computation.get(&piece.piece_index);
            if !part_matches(
                &manifest,
                piece.piece_index,
                read.map(|p| p.md4),
                read.map(|p| p.aich),
            )? {
                damaged_parts.push(piece.piece_index);
            }
        }
        damaged_parts.sort_unstable();

        let previous_ranges = manifest.verified_ranges.clone();
        for piece in &mut manifest.pieces {
            if damaged_parts.binary_search(&piece.piece_index).is_ok() {
                piece.state = Ed2kTransferState::Missing;
                piece.bytes_written = 0;
                piece.block_bitmap = None;
                piece.ich_corrupted = computation.contains_key(&piece.piece_index);
            }
        }
        rebuild_verified_ranges(&mut manifest);
        if damaged_parts.is_empty() && manifest.verified_ranges == previous_ranges {
            return Ok(PayloadRecheck::Partial);
        }
        self.store_payload_verified_manifest(&manifest, _guard.clone())
            .await?;
        self.upsert_verified_catalog_entry(&manifest).await;
        tracing::warn!(
            event = "partial_recheck_completed",
            file_hash,
            damaged_parts = ?damaged_parts,
            "ED2K partial recheck refreshed verified piece authority"
        );
        Ok(if damaged_parts.is_empty() {
            PayloadRecheck::Partial
        } else {
            PayloadRecheck::PartialDamaged
        })
    }

    async fn final_rehash(
        &self,
        token: emulebb_metadata::JobToken,
        force: bool,
    ) -> Result<PayloadRecheck> {
        let _lifecycle_guard = self.lock_lifecycle(token.job_id).await;
        let transfer_dir = self.transfer_dir(token.job_id)?;
        let file_hash = self.manifest(token).await?.file_hash.clone();
        let (payload_path, expected_size, transfer_dir_id) = {
            let _guard = self.lock_manifest(token).await;
            let mut manifest = self.load_manifest_unlocked(token).await?.edit()?;
            if manifest.delivery_state == super::Ed2kDeliveryState::Delivered {
                // The output needs its own verification. A forced internal
                // rehash can race materialization after selecting Pending.
                anyhow::ensure!(!force, super::LocalMutationError::Busy);
                return Ok(PayloadRecheck::Superseded { completed: true });
            }
            if !force && !manifest.final_rehash_pending {
                return Ok(PayloadRecheck::Superseded {
                    completed: manifest.completed,
                });
            }
            if force
                && !(manifest.completed || manifest.durable_present_bytes() == manifest.file_size)
            {
                return Ok(PayloadRecheck::Superseded { completed: false });
            }

            manifest.completed = false;
            manifest.final_rehash_pending = true;
            manifest.payload_fingerprint = None;
            self.invalidate_payload_handle(token);
            self.store_manifest_unlocked(&manifest, _guard.clone())
                .await?;
            self.remove_verified_catalog_entry(&file_hash).await;
            let transfer_dir_id =
                super::payload_reconcile::existing_transfer_directory_identity(&transfer_dir)
                    .await?;
            let payload_path = self.payload_path(token.job_id)?;
            match tokio::fs::symlink_metadata(&payload_path).await {
                Ok(_) => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("failed to inspect ED2K payload {}", payload_path.display())
                    });
                }
            }
            (payload_path, manifest.file_size, transfer_dir_id)
        };

        tracing::info!(
            event = "final_completion_rehash_started",
            file_hash,
            expected_size,
            "ED2K final completion rehash started"
        );

        let rehash_path = payload_path.clone();
        let computation =
            tokio::task::spawn_blocking(move || compute_final_rehash(&rehash_path, expected_size))
                .await
                .context("ED2K final completion rehash task failed")??;

        let _guard = self.lock_manifest(token).await;
        let mut manifest = self.load_aich_manifest_unlocked(token).await?.edit()?;
        if !manifest.final_rehash_pending {
            return Ok(PayloadRecheck::Superseded {
                completed: manifest.completed,
            });
        }

        let expected_file_hash = Ed2kHash::from_str(&manifest.file_hash)
            .with_context(|| format!("invalid ED2K file hash {}", manifest.file_hash))?
            .0;
        let mut damaged_parts = damaged_part_indexes(&manifest, &computation)?;
        let md4_matches = computation.actual_len == manifest.file_size
            && computation.file_hash == Some(expected_file_hash);
        let aich_matches = trusted_aich_master(&manifest)?.is_none_or(|root| {
            computation
                .recovery
                .as_ref()
                .is_some_and(|set| set.root == root)
        });

        if md4_matches && aich_matches && damaged_parts.is_empty() {
            mark_verified_parts(&mut manifest, &[]);
            manifest.completed = true;
            manifest.final_rehash_pending = false;
            manifest.payload_fingerprint = computation.payload_fingerprint;
            rebuild_verified_ranges(&mut manifest);
            let recovery = computation.recovery;
            if let Some(set) = recovery.as_ref() {
                super::aich_trust::set_identity(
                    &mut manifest,
                    Some(hex::encode(set.root)),
                    Some(super::Ed2kAichRootOrigin::LocalComputed),
                )?;
                manifest.aich_hashset = if set.part_roots.len() == 1 {
                    Vec::new()
                } else {
                    set.part_roots.iter().map(hex::encode).collect()
                };
                manifest.aich_hashset_acquired = true;
            }
            // WHY: save available recovery before publishing completion. A
            // crash must not leave a completed file missing its computed tree.
            // Optional cache failure still permits durable MD4 completion.
            if let Some(set) = recovery {
                let metadata = self.metadata.clone();
                let result = tokio::task::spawn_blocking(move || {
                    metadata.store_aich_recovery_set(
                        &hex::encode(set.root),
                        set.size,
                        &set.parts,
                        &set.part_roots,
                    )
                })
                .await;
                if !matches!(result, Ok(Ok(()))) {
                    tracing::warn!(
                        ?result,
                        "Verified download retained without AICH recovery cache"
                    );
                }
                #[cfg(test)]
                if matches!(result, Ok(Ok(())))
                    && let Ok(Some(reached)) =
                        RECOVERY_CACHE_COMMITTED.try_with(|signal| signal.borrow_mut().take())
                {
                    let _ = reached.send(());
                    std::future::pending::<()>().await;
                }
            }

            self.store_payload_verified_manifest(&manifest, _guard.clone())
                .await?;
            self.upsert_verified_catalog_entry(&manifest).await;

            tracing::info!(
                event = "final_completion_rehash_succeeded",
                file_hash,
                bytes = manifest.file_size,
                "ED2K final completion rehash succeeded"
            );
            return Ok(PayloadRecheck::Full);
        }

        if md4_matches
            && !aich_matches
            && (damaged_parts.is_empty() || manifest.file_size <= super::ED2K_EMBLOCK_SIZE)
        {
            // A master-only mismatch cannot locate damaged multipart data,
            // and a one-block conflict has no finer recovery proof. Preserve
            // the payload for a later recheck without sharing or delivering it.
            manifest.final_rehash_pending = false;
            for piece in &mut manifest.pieces {
                piece.state = Ed2kTransferState::Missing;
                piece.ich_corrupted = false;
            }
            manifest.verified_ranges.clear();
            self.store_payload_verified_manifest(&manifest, _guard.clone())
                .await?;
            tracing::warn!(
                event = "final_completion_aich_conflict",
                file_hash,
                "ED2K and trusted AICH identifiers disagree; payload preserved for recheck"
            );
            return Ok(PayloadRecheck::Conflict);
        }

        let mut payload_reset = computation.actual_len == 0 && manifest.file_size > 0;
        if computation.actual_len > manifest.file_size {
            super::payload_reconcile::ensure_transfer_directory_identity(
                &transfer_dir,
                &transfer_dir_id,
            )
            .await?;
            super::payload_reconcile::quarantine_payload_if_present(&payload_path).await?;
            super::payload_reconcile::create_empty_payload(&payload_path).await?;
            damaged_parts.clear();
            payload_reset = true;
        }

        // A validated multi-part hashset reconstructs the expected file hash.
        // If all computed parts match it but the composite does not, the local
        // state is internally inconsistent; fail closed instead of guessing.
        if damaged_parts.is_empty() {
            damaged_parts.extend(manifest.pieces.iter().map(|piece| piece.piece_index));
        }
        if !payload_reset {
            mark_verified_parts(&mut manifest, &damaged_parts);
        }
        for piece in &mut manifest.pieces {
            if damaged_parts.contains(&piece.piece_index) {
                piece.state = Ed2kTransferState::Missing;
                piece.bytes_written = 0;
                piece.block_bitmap = None;
                piece.ich_corrupted = !payload_reset;
            }
        }
        manifest.completed = false;
        manifest.final_rehash_pending = false;
        manifest.payload_fingerprint = None;
        rebuild_verified_ranges(&mut manifest);
        self.store_payload_verified_manifest(&manifest, _guard.clone())
            .await?;
        self.upsert_verified_catalog_entry(&manifest).await;
        tracing::warn!(
            event = "final_completion_rehash_failed",
            file_hash,
            expected_size = manifest.file_size,
            actual_size = computation.actual_len,
            damaged_parts = ?damaged_parts,
            "ED2K final completion rehash failed; damaged parts were requeued"
        );
        Ok(PayloadRecheck::Damaged)
    }
}

fn mark_verified_parts(manifest: &mut Ed2kResumeManifest, damaged: &[u32]) {
    for piece in &mut manifest.pieces {
        if damaged.binary_search(&piece.piece_index).is_err() {
            piece.state = Ed2kTransferState::Verified;
            piece.bytes_written = super::expected_piece_length(
                manifest.file_size,
                manifest.piece_size,
                u64::from(piece.piece_index),
            );
            piece.block_bitmap = None;
            piece.ich_corrupted = false;
        }
    }
}

fn damaged_part_indexes(
    manifest: &Ed2kResumeManifest,
    computation: &FinalRehashComputation,
) -> Result<Vec<u32>> {
    let mut damaged = Vec::new();
    for piece in &manifest.pieces {
        let index = usize::try_from(piece.piece_index).unwrap_or(usize::MAX);
        if !part_matches(
            manifest,
            piece.piece_index,
            computation.part_hashes.get(index).copied().flatten(),
            computation.aich_part_hashes.get(index).copied(),
        )? {
            damaged.push(piece.piece_index);
        }
    }
    Ok(damaged)
}

fn part_matches(
    manifest: &Ed2kResumeManifest,
    index: u32,
    md4: Option<[u8; 16]>,
    aich: Option<[u8; 20]>,
) -> Result<bool> {
    let expected_md4 = expected_part_hash(manifest, usize::try_from(index)?)?;
    let expected_aich = trusted_aich_part_hash(manifest, index)?;
    Ok(expected_md4.is_some()
        && md4 == expected_md4
        && expected_aich.is_none_or(|hash| aich == Some(hash)))
}

fn expected_part_hash(manifest: &Ed2kResumeManifest, index: usize) -> Result<Option<[u8; 16]>> {
    if !manifest.md4_hashset_acquired {
        return Ok(None);
    }
    if manifest.md4_hashset.is_empty() {
        return Ed2kHash::from_str(&manifest.file_hash)
            .with_context(|| format!("invalid ED2K file hash {}", manifest.file_hash))
            .map(|hash| Some(hash.0));
    }
    manifest
        .md4_hashset
        .get(index)
        .map(|hash| decode_md4(hash).map(Some))
        .unwrap_or(Ok(None))
}

fn decode_md4(hash: &str) -> Result<[u8; 16]> {
    let bytes = hex::decode(hash).with_context(|| format!("invalid MD4 hash {hash}"))?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid MD4 hash length {len}"))
}

fn demote_manifest_after_payload_reset(manifest: &mut Ed2kResumeManifest) {
    for piece in &mut manifest.pieces {
        piece.state = Ed2kTransferState::Missing;
        piece.bytes_written = 0;
        piece.block_bitmap = None;
        piece.ich_corrupted = false;
    }
    manifest.completed = false;
    manifest.final_rehash_pending = false;
    manifest.payload_fingerprint = None;
    rebuild_verified_ranges(manifest);
}

fn compute_final_rehash(path: &Path, expected_size: u64) -> Result<FinalRehashComputation> {
    compute_final_rehash_with_reader(path, expected_size, File::read_exact)
}

fn compute_final_rehash_with_reader(
    path: &Path,
    expected_size: u64,
    mut read_payload: impl FnMut(&mut File, &mut [u8]) -> std::io::Result<()>,
) -> Result<FinalRehashComputation> {
    let part_count = expected_size.div_ceil(ED2K_PART_SIZE);
    let (mut file, pre_hash_fingerprint) = open_rehash_payload(path)?;
    let mut part_hashes = Vec::with_capacity(usize::try_from(part_count).unwrap_or(0));
    let mut recovery_parts = Vec::new();
    let mut aich_part_hashes = Vec::new();
    for index in 0..part_count {
        let Some((part, leaves)) = read_rehash_part(
            &mut file,
            path,
            expected_size,
            u32::try_from(index)?,
            &mut read_payload,
        )?
        else {
            part_hashes.resize(usize::try_from(part_count).unwrap_or(0), None);
            break;
        };
        part_hashes.push(Some(part.md4));
        aich_part_hashes.push(part.aich);
        recovery_parts.push(leaves);
    }

    let computed_file_hash = if part_hashes.iter().any(Option::is_none) {
        None
    } else if expected_size == 0 {
        Some(Md4::new().finalize().into())
    } else if expected_size < ED2K_PART_SIZE {
        part_hashes.first().copied().flatten()
    } else {
        let mut hasher = Md4::new();
        for digest in part_hashes.iter().flatten() {
            hasher.update(digest);
        }
        if expected_size.is_multiple_of(ED2K_PART_SIZE) {
            let empty: [u8; 16] = Md4::new().finalize().into();
            hasher.update(empty);
        }
        Some(hasher.finalize().into())
    };
    let fingerprint = validate_rehash_payload(&file, path, &pre_hash_fingerprint)?;
    let actual_len = fingerprint.size_bytes;
    let payload_fingerprint = pre_hash_fingerprint
        .safely_matches(&fingerprint)
        .then_some(fingerprint);
    let recovery = if expected_size > 0
        && actual_len == expected_size
        && part_hashes.iter().all(Option::is_some)
    {
        let root = reconstruct_aich_root_from_part_hashes(expected_size, &aich_part_hashes)?;
        Some(emulebb_metadata::MetadataAichRecoverySet {
            root,
            size: expected_size,
            parts: recovery_parts,
            part_roots: aich_part_hashes.clone(),
        })
    } else {
        None
    };
    Ok(FinalRehashComputation {
        actual_len,
        recovery,
        file_hash: computed_file_hash,
        part_hashes,
        aich_part_hashes,
        payload_fingerprint,
    })
}

fn compute_partial_rehash(
    path: &Path,
    expected_size: u64,
    verified_parts: impl Iterator<Item = u32>,
    mut read_payload: impl FnMut(&mut File, &mut [u8]) -> std::io::Result<()>,
) -> Result<BTreeMap<u32, PartDigests>> {
    let mut reported = verified_parts.collect::<Vec<_>>();
    reported.sort_unstable();
    reported.dedup();
    let mut digests = BTreeMap::new();
    if reported.is_empty() {
        return Ok(digests);
    }
    let (mut file, fingerprint) = open_rehash_payload(path)?;
    for index in reported {
        let offset = u64::from(index) * ED2K_PART_SIZE;
        anyhow::ensure!(
            offset < expected_size,
            "verified ED2K part {index} lies beyond the expected payload"
        );
        let len = (expected_size - offset).min(ED2K_PART_SIZE);
        if offset + len > fingerprint.size_bytes {
            // A truncated part has no digest. Process any other complete part independently.
            continue;
        }
        file.seek(SeekFrom::Start(offset)).with_context(|| {
            format!("failed to seek to ED2K part {index} in {}", path.display())
        })?;
        if let Some((part, _)) =
            read_rehash_part(&mut file, path, expected_size, index, &mut read_payload)?
        {
            digests.insert(index, part);
        }
    }
    validate_rehash_payload(&file, path, &fingerprint)?;
    Ok(digests)
}

fn read_rehash_part(
    file: &mut File,
    path: &Path,
    expected_size: u64,
    index: u32,
    mut read_payload: impl FnMut(&mut File, &mut [u8]) -> std::io::Result<()>,
) -> Result<Option<(PartDigests, Vec<u8>)>> {
    let spec = aich_part_spec(expected_size, index);
    let part_len = (expected_size - u64::from(index) * ED2K_PART_SIZE).min(ED2K_PART_SIZE);
    let mut remaining = part_len;
    let mut md4 = Md4::new();
    let mut buffer = [0u8; 184_320];
    let mut leaves = Vec::new();
    while remaining > 0 {
        let len = usize::try_from(remaining.min(buffer.len() as u64))?;
        let block = &mut buffer[..len];
        match read_payload(file, block) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to read ED2K payload {}", path.display()));
            }
        }
        md4.update(&*block);
        leaves.extend_from_slice(&sha1::Sha1::digest(block));
        remaining -= len as u64;
    }
    let (block_hashes, _) = leaves.as_chunks::<20>();
    let aich = build_aich_block_tree_root(part_len, spec.is_left_branch, block_hashes, 0)?;
    Ok(Some((
        PartDigests {
            md4: md4.finalize().into(),
            aich,
        },
        leaves,
    )))
}

fn open_rehash_payload(path: &Path) -> Result<(File, NativeFileFingerprint)> {
    let metadata = path
        .symlink_metadata()
        .with_context(|| format!("failed to inspect ED2K payload {}", path.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "ED2K payload {} is not a regular file",
        path.display()
    );
    let file = File::open(path)
        .with_context(|| format!("failed to open ED2K payload {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect opened ED2K payload {}", path.display()))?;
    let fingerprint = super::ingest::native_file_fingerprint_from_handle(&file, &metadata)
        .with_context(|| format!("failed to identify opened ED2K payload {}", path.display()))?;
    let path_fingerprint = super::ingest::native_file_fingerprint(path)
        .with_context(|| format!("failed to identify ED2K payload path {}", path.display()))?;
    anyhow::ensure!(
        fingerprint == path_fingerprint,
        "ED2K payload {} changed identity while opening for rehash",
        path.display()
    );
    Ok((file, fingerprint))
}

fn validate_rehash_payload(
    file: &File,
    path: &Path,
    pre_hash_fingerprint: &NativeFileFingerprint,
) -> Result<NativeFileFingerprint> {
    let post_hash_metadata = file.metadata().with_context(|| {
        format!(
            "failed to re-inspect opened ED2K payload {}",
            path.display()
        )
    })?;
    let post_hash_fingerprint =
        super::ingest::native_file_fingerprint_from_handle(file, &post_hash_metadata)
            .with_context(|| {
                format!(
                    "failed to re-identify opened ED2K payload {}",
                    path.display()
                )
            })?;
    let current_path_metadata = path
        .symlink_metadata()
        .with_context(|| format!("failed to re-inspect ED2K payload {}", path.display()))?;
    anyhow::ensure!(
        current_path_metadata.file_type().is_file(),
        "ED2K payload {} changed filesystem type during rehash",
        path.display()
    );
    let current_path_fingerprint = super::ingest::native_file_fingerprint(path)
        .with_context(|| format!("failed to re-identify ED2K payload path {}", path.display()))?;
    anyhow::ensure!(
        *pre_hash_fingerprint == post_hash_fingerprint,
        "ED2K payload {} changed while rehash was running",
        path.display()
    );
    anyhow::ensure!(
        post_hash_fingerprint == current_path_fingerprint,
        "ED2K payload {} changed path identity during rehash",
        path.display()
    );
    Ok(post_hash_fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ed2k_transfer::{
            build_aich_hashset_from_payload, build_md4_hashset_from_payload,
            test_support::create_sparse_fixture,
        },
        paths::unique_test_dir,
    };
    use std::io::Write;

    #[test]
    fn final_rehash_reads_the_payload_once_for_both_hashes() {
        let root = unique_test_dir("ed2k-final-rehash-read-count");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("sample.bin");
        let size = ED2K_PART_SIZE + 7;
        std::fs::write(&path, vec![0x46; usize::try_from(size).unwrap()]).unwrap();

        let (expected_md4, _) = build_md4_hashset_from_payload(&path, size).unwrap();
        let expected_aich = build_aich_hashset_from_payload(&path, size).unwrap();
        let mut bytes_read = 0;
        let rehash = compute_final_rehash_with_reader(&path, size, |file, bytes| {
            file.read_exact(bytes)?;
            bytes_read += bytes.len() as u64;
            Ok(())
        })
        .unwrap();

        assert_eq!(rehash.file_hash, Some(expected_md4.0));
        assert_eq!(rehash.recovery.unwrap().root, expected_aich.master_hash);
        assert_eq!(bytes_read, size);
    }

    #[test]
    fn partial_rehash_reads_verified_ranges_above_four_gib_and_skips_a_truncated_part() {
        let root = unique_test_dir("ed2k-partial-rehash-read-count");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("sample.bin");
        let tail_index = 442;
        let tail_offset = u64::from(tail_index) * ED2K_PART_SIZE;
        assert!(tail_offset > u64::from(u32::MAX));
        let tail = [0x6a; 17];
        let size = tail_offset + tail.len() as u64;
        assert!(
            compute_partial_rehash(&path, size, std::iter::empty(), File::read_exact)
                .unwrap()
                .is_empty()
        );

        let mut payload = create_sparse_fixture(&path, size);
        payload.seek(SeekFrom::Start(tail_offset)).unwrap();
        payload.write_all(&tail).unwrap();
        payload.sync_all().unwrap();
        drop(payload);
        for (actual_len, has_tail) in [(size, true), (size - 1, false)] {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(actual_len)
                .unwrap();
            let mut bytes_read = 0;
            let parts =
                compute_partial_rehash(&path, size, [tail_index, 0].into_iter(), |file, bytes| {
                    let offset = file.stream_position()?;
                    let end = offset + bytes.len() as u64;
                    assert!(end <= ED2K_PART_SIZE || (offset >= tail_offset && end <= size));
                    file.read_exact(bytes)?;
                    bytes_read += bytes.len() as u64;
                    Ok(())
                })
                .unwrap();
            assert_eq!(parts.len(), if has_tail { 2 } else { 1 });
            assert!(parts.contains_key(&0));
            assert_eq!(
                parts.get(&tail_index).map(|part| part.md4),
                has_tail.then(|| Md4::digest(tail).into())
            );
            assert_eq!(bytes_read, ED2K_PART_SIZE + if has_tail { 17 } else { 0 });
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn partial_rehash_rejects_a_same_size_replacement_during_read() {
        let root = unique_test_dir("ed2k-partial-rehash-path-replacement");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("sample.bin");
        let moved = root.join("moved.bin");
        let payload = b"verified fixture bytes";
        std::fs::write(&path, payload).unwrap();
        let result = compute_partial_rehash(
            &path,
            payload.len() as u64,
            [0].into_iter(),
            |file, bytes| {
                file.read_exact(bytes)?;
                std::fs::rename(&path, &moved).unwrap();
                std::fs::write(&path, payload).unwrap();
                Ok(())
            },
        );
        let Err(error) = result else {
            panic!("replaced payload must not yield verification results");
        };
        assert!(error.to_string().contains("changed"), "{error:#}");
        assert_eq!(std::fs::read(&path).unwrap(), payload);
        assert_eq!(std::fs::read(&moved).unwrap(), payload);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_cache_survives_interruption_before_completion_publication() {
        let root = unique_test_dir("ed2k-rehash-recovery-cache-interruption");
        let runtime = std::sync::Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
        let payload = vec![0x46; super::super::ED2K_EMBLOCK_SIZE as usize + 1];
        let size = payload.len() as u64;
        let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
        let job = super::super::test_support::admit_download_job(
            &runtime,
            file_hash,
            "sample.bin".to_string(),
            size,
        );
        let token = job.token;
        runtime.ensure_job(&job).await.unwrap();
        runtime.store_md4_hashset(token, Vec::new()).await.unwrap();
        runtime
            .store_piece_data_unfinalized(token, 0, &payload)
            .await
            .unwrap();
        let payload_path = runtime.payload_path(token.job_id).unwrap();
        let aich = build_aich_hashset_from_payload(&payload_path, size).unwrap();
        let master = hex::encode(aich.master_hash);
        assert!(
            runtime
                .metadata
                .aich_recovery_part(&master, size, 0)
                .unwrap()
                .is_none()
        );

        let (committed, reached) = tokio::sync::oneshot::channel();
        let finalizer = {
            let runtime = std::sync::Arc::clone(&runtime);
            tokio::spawn(
                RECOVERY_CACHE_COMMITTED
                    .scope(std::cell::RefCell::new(Some(committed)), async move {
                        runtime.finalize_pending_transfer(token).await
                    }),
            )
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), reached)
            .await
            .expect("finalizer reached the recovery-cache commit")
            .unwrap();
        finalizer.abort();
        assert!(finalizer.await.unwrap_err().is_cancelled());
        drop(runtime);

        let restarted = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let cached_part = restarted
            .metadata
            .aich_recovery_part(&master, size, 0)
            .unwrap()
            .expect("recovery cache survived reopening");
        let pending = restarted.manifest(token).await.unwrap();
        assert!(!pending.completed);
        assert!(pending.final_rehash_pending);
        assert_eq!(restarted.shared_catalog_count().await, 0);
        drop(pending);

        restarted.prepare_download_job_storage(token).await.unwrap();
        assert!(restarted.finalize_pending_transfer(token).await.unwrap());
        let completed = restarted.manifest(token).await.unwrap();
        assert!(completed.completed);
        assert!(!completed.final_rehash_pending);
        assert_eq!(completed.aich_root.as_deref(), Some(master.as_str()));
        assert_eq!(
            restarted
                .metadata
                .aich_recovery_part(&master, size, 0)
                .unwrap(),
            Some(cached_part)
        );
    }
}
