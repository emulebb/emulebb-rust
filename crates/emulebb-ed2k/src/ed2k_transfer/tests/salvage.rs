//! Deterministic end-to-end correctness tests for ICH block-level salvage.
//!
//! These prove the destructive-mutation half of AICH recovery without the live
//! wire:
//!  1. `salvage_keeps_good_blocks_and_reverifies_after_one_block`: a 2-part
//!     payload with exactly one corrupt 180 KB block of part 0 -- assert only
//!     that block is needed, the others stay present, and re-supplying it makes
//!     the part MD4-verify and become `Verified`.
//!  2. `block_bitmap_persists_round_trip`: save -> reload -> identical
//!     present-block set after a partial salvage.
//!  3. `contiguous_download_still_verifies_with_block_bitmap`: a normal
//!     sequential download verifies identically (no regression from the bitmap).

use md4::{Digest, Md4};

use super::super::aich_recovery::AichRecoveryHashSet;
use super::super::block_bitmap::PartBlockBitmap;
use super::super::{
    ED2K_EMBLOCK_SIZE, ED2K_PART_SIZE, Ed2kAichHashset, Ed2kTransferRuntime, Ed2kTransferState,
    PAYLOAD_FILE_NAME,
};
use crate::paths::unique_test_dir;
use emulebb_kad_proto::Ed2kHash;
use std::fs;
use std::future::{Future, poll_fn};
use std::net::Ipv4Addr;
use std::sync::{Arc, atomic::Ordering};
use std::task::Poll;
use std::time::Duration;

use super::super::PieceWriteOutcome;
use super::super::salvage::PartSalvageOutcome;

const GOOD_SENDER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const BAD_SENDER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const GATE_TIMEOUT: Duration = Duration::from_secs(5);

/// Distinct byte for block `idx` so each 180 KB block hashes differently and a
/// corruption stays localized to one block.
fn block_fill(idx: usize) -> u8 {
    (idx as u8).wrapping_mul(7).wrapping_add(1)
}

/// Build a 2-part payload: part 0 is a full PARTSIZE made of distinct
/// EMBLOCKSIZE blocks (the last block is partial since PARTSIZE is not an exact
/// multiple of EMBLOCKSIZE), part 1 is a short tail. Returns the bytes.
fn build_two_part_payload() -> Vec<u8> {
    let mut data = Vec::with_capacity(ED2K_PART_SIZE as usize + 12_345);
    let mut idx = 0usize;
    while (data.len() as u64) < ED2K_PART_SIZE {
        let remaining = ED2K_PART_SIZE - data.len() as u64;
        let block = remaining.min(ED2K_EMBLOCK_SIZE) as usize;
        data.extend(std::iter::repeat_n(block_fill(idx), block));
        idx += 1;
    }
    assert_eq!(data.len() as u64, ED2K_PART_SIZE);
    // Short part 1 tail.
    data.extend(std::iter::repeat_n(0xC3u8, 12_345));
    data
}

fn md4(data: &[u8]) -> [u8; 16] {
    Md4::digest(data).into()
}

/// Compute the canonical ED2K file hash + per-part MD4 hashset for `data`.
fn md4_hashset(data: &[u8]) -> (Ed2kHash, Vec<[u8; 16]>) {
    let mut part_hashes = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let end = (pos + ED2K_PART_SIZE as usize).min(data.len());
        part_hashes.push(md4(&data[pos..end]));
        pos = end;
    }
    let mut file_hasher = Md4::new();
    for ph in &part_hashes {
        file_hasher.update(ph);
    }
    (
        Ed2kHash::from_bytes(file_hasher.finalize().into()),
        part_hashes,
    )
}

/// AICH master + per-part hashes for `data`, derived through the independent
/// recursive part-root reconstruction in `hashset.rs`.
fn aich_hashset(data: &[u8]) -> Ed2kAichHashset {
    let dir = unique_test_dir("ed2k-salvage-aich-src");
    let path = dir.join("payload.bin");
    fs::write(&path, data).unwrap();
    super::super::build_aich_hashset_from_payload(&path, data.len() as u64).unwrap()
}

/// A sharer-side recovery body for `part` of the full payload.
fn recovery_body_for(data: &[u8], part: u64) -> Vec<u8> {
    let mut sharer = AichRecoveryHashSet::new(data.len() as u64);
    sharer.build_from_data(data).unwrap();
    sharer.create_part_recovery_data(part).unwrap()
}

async fn initialized_salvage_transfer(
    tag: &str,
) -> (
    Ed2kTransferRuntime,
    emulebb_metadata::JobToken,
    Vec<u8>,
    Ed2kAichHashset,
) {
    let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(tag)).unwrap();
    let data = build_two_part_payload();
    let (file_hash, md4_parts) = md4_hashset(&data);
    let aich = aich_hashset(&data);
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "proof.bin".to_string(),
        data.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, md4_parts)
        .await
        .unwrap();
    runtime
        .reconcile_aich_root(job.token, Some(aich.master_hash))
        .await
        .unwrap();
    runtime
        .store_aich_hashset(job.token, aich.clone())
        .await
        .unwrap();
    fs::write(runtime.payload_path(job.token.job_id).unwrap(), &data).unwrap();
    runtime.mark_fixture_part_corrupt(job.token, 0).await;
    (runtime, job.token, data, aich)
}

#[tokio::test]
async fn recovery_reservations_exclude_the_same_part_and_peer_and_release_on_drop() {
    let (runtime, token, _, aich) = initialized_salvage_transfer("aich-reservations").await;
    let other_job = super::super::test_support::admit_download_job(
        &runtime,
        Ed2kHash([7; 16]),
        "second.bin".to_string(),
        ED2K_EMBLOCK_SIZE * 2,
    );
    runtime.ensure_job(&other_job).await.unwrap();
    runtime
        .reconcile_aich_root(other_job.token, Some([8; 20]))
        .await
        .unwrap();
    runtime.mark_fixture_part_corrupt(other_job.token, 0).await;
    let peer = ([192, 0, 2, 1], 4662).into();
    let other = ([192, 0, 2, 2], 4662).into();
    let file: Ed2kHash = runtime
        .manifest(token)
        .await
        .unwrap()
        .file_hash
        .parse()
        .unwrap();
    let request = runtime
        .reserve_aich_recovery(token, 0, peer, Some([1; 16]))
        .await
        .unwrap()
        .unwrap();
    assert!(request.matches(file, Some(0), Some(aich.master_hash)));
    assert!(request.matches(file, None, None));
    assert!(!request.matches(Ed2kHash([0; 16]), Some(0), Some(aich.master_hash)));
    assert!(!request.matches(file, Some(1), Some(aich.master_hash)));
    assert!(!request.matches(file, Some(0), Some([0; 20])));
    for (job, address, hash) in [
        (token, other, [2; 16]),
        (other_job.token, peer, [2; 16]),
        (other_job.token, other, [1; 16]),
    ] {
        assert!(
            runtime
                .reserve_aich_recovery(job, 0, address, Some(hash))
                .await
                .unwrap()
                .is_none()
        );
    }
    drop(request);
    assert!(
        runtime
            .reserve_aich_recovery(token, 0, other, Some([1; 16]))
            .await
            .unwrap()
            .is_some()
    );
    let expired = runtime
        .reserve_aich_recovery(token, 0, peer, None)
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    let replacement = runtime
        .reserve_aich_recovery(token, 0, other, None)
        .await
        .unwrap()
        .unwrap();
    assert!(expired.expired());
    assert!(
        runtime
            .salvage_requested_part(expired, &[])
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(runtime.raw_part_read_attempts.load(Ordering::Relaxed), 0);
    assert!(!replacement.expired());
}

#[tokio::test]
async fn recovery_checks_current_piece_and_trust_before_payload_reads() {
    let (runtime, token, _, _) = initialized_salvage_transfer("aich-request-fence").await;
    let peer = ([192, 0, 2, 1], 4662).into();
    let other_peer = ([192, 0, 2, 2], 4662).into();
    for change_trust in [false, true] {
        let original_piece = runtime.manifest(token).await.unwrap().pieces[0].clone();
        let request = runtime
            .reserve_aich_recovery(token, 0, peer, None)
            .await
            .unwrap()
            .unwrap();
        let guard = runtime.lock_manifest(token).await;
        let mut manifest = runtime
            .load_manifest_unlocked(token)
            .await
            .unwrap()
            .edit()
            .unwrap();
        if change_trust {
            // The same master with a new accepted provenance advances the generation.
            let root = manifest.aich_root.clone();
            super::super::aich_trust::set_identity(
                &mut manifest,
                root,
                Some(super::super::Ed2kAichRootOrigin::StockImport),
            )
            .unwrap();
        } else {
            manifest.pieces[0].bytes_written = 1;
        }
        runtime
            .store_manifest_unlocked(&manifest, guard)
            .await
            .unwrap();
        assert!(
            runtime
                .reserve_aich_recovery(token, 0, peer, None)
                .await
                .unwrap()
                .is_none(),
            "the outstanding request still occupies the original peer slot"
        );
        let replacement = runtime
            .reserve_aich_recovery(token, 0, other_peer, None)
            .await
            .unwrap()
            .expect("obsolete request must not hold the part");
        if !change_trust {
            // Restore the original shape to prove revoked authority stays dead.
            let guard = runtime.lock_manifest(token).await;
            let mut manifest = runtime
                .load_manifest_unlocked(token)
                .await
                .unwrap()
                .edit()
                .unwrap();
            manifest.pieces[0] = original_piece;
            runtime
                .store_manifest_unlocked(&manifest, guard)
                .await
                .unwrap();
        }
        let before = runtime.manifest(token).await.unwrap();
        assert!(
            runtime
                .salvage_requested_part(request, &[])
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(runtime.raw_part_read_attempts.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.manifest(token).await.unwrap(), before);
        drop(replacement);
    }
}

#[tokio::test]
async fn queued_recovery_cannot_replace_new_blocks_or_a_verified_part() {
    for verify in [false, true] {
        let (runtime, token, data, _) = initialized_salvage_transfer("queued-aich-write").await;
        let request = runtime
            .reserve_aich_recovery(token, 0, ([192, 0, 2, 1], 4662).into(), None)
            .await
            .unwrap()
            .unwrap();
        let workers = &runtime.aich_salvage_workers;
        let held = Arc::clone(workers)
            .acquire_many_owned(workers.available_permits().try_into().unwrap())
            .await
            .unwrap();
        let body = recovery_body_for(&data, 0);
        let recovery = runtime.salvage_requested_part(request, &body);
        tokio::pin!(recovery);
        poll_fn(|cx| {
            assert!(recovery.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let part_size = ED2K_PART_SIZE as usize;
        if verify {
            runtime
                .store_piece_data_unfinalized(token, 0, &data[..part_size])
                .await
                .unwrap();
        } else {
            let mut incomplete = data.clone();
            incomplete[part_size - 1] ^= 0xff;
            fs::write(runtime.payload_path(token.job_id).unwrap(), incomplete).unwrap();
            assert!(!matches!(
                runtime
                    .append_piece_block(
                        token,
                        0,
                        0,
                        ED2K_EMBLOCK_SIZE,
                        &data[..ED2K_EMBLOCK_SIZE as usize],
                    )
                    .await
                    .unwrap(),
                PieceWriteOutcome::Verified | PieceWriteOutcome::IchSalvaged { .. }
            ),);
        }
        let newer = runtime.manifest(token).await.unwrap();
        assert_eq!(newer.pieces[0].state == Ed2kTransferState::Verified, verify);
        assert_eq!(
            newer.pieces[0].bytes_written,
            if verify {
                ED2K_PART_SIZE
            } else {
                ED2K_EMBLOCK_SIZE
            }
        );
        let reads = runtime.recovery_payload_reads();
        drop(held);
        assert!(recovery.await.unwrap().is_none());
        assert_eq!(runtime.recovery_payload_reads(), reads);
        assert_eq!(runtime.manifest(token).await.unwrap(), newer);
    }
}

async fn spawn_salvage(
    runtime: &Arc<Ed2kTransferRuntime>,
    token: emulebb_metadata::JobToken,
    body: Vec<u8>,
) -> tokio::task::JoinHandle<anyhow::Result<Option<PartSalvageOutcome>>> {
    let request = runtime
        .reserve_aich_recovery(token, 0, ([192, 0, 2, 1], 4662).into(), None)
        .await
        .unwrap()
        .unwrap();
    let runtime = Arc::clone(runtime);
    tokio::spawn(async move { runtime.salvage_requested_part(request, &body).await })
}

fn hold_salvage_worker(
    runtime: &Ed2kTransferRuntime,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (reached, ready) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    *runtime.aich_salvage_worker_gate.lock().unwrap() = Some((reached, gate));
    (ready, release)
}

#[tokio::test]
async fn in_flight_recovery_cannot_publish_after_stop_deletion_or_trust_change() {
    enum Retire {
        Stop,
        Delete,
        ChangeTrust,
    }

    for action in [Retire::Stop, Retire::Delete, Retire::ChangeTrust] {
        let (runtime, token, data, _) = initialized_salvage_transfer("in-flight-aich-fence").await;
        let runtime = Arc::new(runtime);
        runtime.cbb_record_received_data(token, 0, ED2K_PART_SIZE, GOOD_SENDER, None);
        let (ready, release) = hold_salvage_worker(&runtime);
        let recovery = spawn_salvage(&runtime, token, recovery_body_for(&data, 0)).await;
        tokio::time::timeout(GATE_TIMEOUT, ready)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(runtime.recovery_payload_reads(), 1);
        tokio::time::timeout(GATE_TIMEOUT, async {
            match action {
                Retire::Stop => assert!(runtime.stop_download_job(token, None).await.unwrap()),
                Retire::Delete => assert!(
                    runtime
                        .remove_download_job(token.job_id, true, None)
                        .await
                        .unwrap()
                ),
                Retire::ChangeTrust => {
                    let before = runtime
                        .metadata
                        .download_job_manifest(token.job_id)
                        .unwrap()
                        .unwrap();
                    let new_identity = emulebb_metadata::MetadataTransferAichIdentity {
                        root: before.aich_root.clone(),
                        origin: Some(super::super::Ed2kAichRootOrigin::StockImport),
                        generation: before.aich_trust_generation + 1,
                    };
                    let updated = runtime
                        .metadata
                        .activate_download_aich(
                            token,
                            before.aich_trust_generation,
                            emulebb_metadata::MetadataDownloadAichState {
                                identity: new_identity,
                                acquired: before.aich_hashset_acquired,
                                hashes: before.aich_hashset,
                            },
                        )
                        .unwrap()
                        .unwrap();
                    assert!(updated.identity.generation > before.aich_trust_generation);
                }
            }
        })
        .await
        .unwrap();
        let read_manifest = || {
            match action {
                Retire::Delete => runtime
                    .metadata
                    .pending_download_job_deletion_manifest(token.job_id),
                _ => runtime.metadata.download_job_manifest(token.job_id),
            }
            .unwrap()
            .unwrap()
        };
        let fenced = read_manifest();
        assert!(fenced.pieces[0].ich_corrupted);
        assert!(fenced.pieces[0].block_bitmap.is_none());
        let attribution = format!("{:?}", runtime.corruption_blackbox.lock().unwrap());
        release.send(()).unwrap();
        let result = tokio::time::timeout(GATE_TIMEOUT, recovery)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err() || result.unwrap().is_none());
        assert_eq!(read_manifest(), fenced);
        assert_eq!(
            format!("{:?}", runtime.corruption_blackbox.lock().unwrap()),
            attribution
        );
        assert_eq!(runtime.recovery_payload_reads(), 1);
    }
}

#[tokio::test]
async fn cancelled_recovery_keeps_worker_capacity_until_blocking_comparison_finishes() {
    let (runtime, token, data, _) = initialized_salvage_transfer("aich-worker-cancel").await;
    let runtime = Arc::new(runtime);
    let workers = &runtime.aich_salvage_workers;
    let capacity = workers.available_permits();
    let before = runtime.manifest(token).await.unwrap();
    let durable_before = runtime
        .metadata
        .download_job_manifest(token.job_id)
        .unwrap();
    let (ready, release) = hold_salvage_worker(&runtime);
    let recovery = spawn_salvage(&runtime, token, recovery_body_for(&data, 0)).await;
    tokio::time::timeout(GATE_TIMEOUT, ready)
        .await
        .unwrap()
        .unwrap();
    // A current-thread executor can drive other futures while the worker is blocked.
    let heartbeat = tokio::spawn(async { tokio::task::yield_now().await });
    tokio::time::timeout(GATE_TIMEOUT, heartbeat)
        .await
        .unwrap()
        .unwrap();
    recovery.abort();
    assert!(recovery.await.unwrap_err().is_cancelled());
    assert_eq!(workers.available_permits(), capacity - 1);
    assert_eq!(runtime.recovery_payload_reads(), 1);
    assert_eq!(
        runtime
            .metadata
            .download_job_manifest(token.job_id)
            .unwrap(),
        durable_before,
    );
    release.send(()).unwrap();
    let _drained = tokio::time::timeout(
        GATE_TIMEOUT,
        workers.acquire_many(capacity.try_into().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(runtime.manifest(token).await.unwrap(), before);
}

#[tokio::test]
async fn committed_salvage_attributes_the_result_after_caller_disconnects() {
    let (runtime, token, mut data, _) = initialized_salvage_transfer("aich-committed-cancel").await;
    let runtime = Arc::new(runtime);
    let body = recovery_body_for(&data, 0);
    data[0] ^= 0xff;
    fs::write(runtime.payload_path(token.job_id).unwrap(), data).unwrap();
    runtime.cbb_record_received_data(token, 0, ED2K_EMBLOCK_SIZE, BAD_SENDER, None);
    runtime.cbb_record_received_data(token, ED2K_EMBLOCK_SIZE, ED2K_PART_SIZE, GOOD_SENDER, None);

    let (reached, ready) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    runtime
        .local_mutations
        .install_publication_gate(reached, gate);
    let recovery = spawn_salvage(&runtime, token, body).await;
    tokio::time::timeout(GATE_TIMEOUT, ready)
        .await
        .unwrap()
        .unwrap();
    let stored = runtime
        .metadata
        .download_job_manifest(token.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.pieces[0].present_bytes,
        ED2K_PART_SIZE - ED2K_EMBLOCK_SIZE
    );
    assert_eq!(runtime.cbb_verified_bytes_for_test(token, GOOD_SENDER), 0);
    assert!(!runtime.is_client_banned(Some(BAD_SENDER), None));
    recovery.abort();
    assert!(recovery.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();

    // Publication retains the same I/O fence even after the caller disconnects.
    let _published = tokio::time::timeout(GATE_TIMEOUT, runtime.lock_manifest(token))
        .await
        .unwrap();
    assert_eq!(
        runtime.cbb_verified_bytes_for_test(token, GOOD_SENDER),
        ED2K_PART_SIZE - ED2K_EMBLOCK_SIZE
    );
    assert!(runtime.is_client_banned(Some(BAD_SENDER), None));
    assert!(!runtime.is_client_banned(Some(GOOD_SENDER), None));
    assert_eq!(runtime.recovery_payload_reads(), 1);
}

#[tokio::test]
async fn rejected_recovery_proofs_never_attempt_raw_payload_reads_or_change_state() {
    let (runtime, file_hash, data, aich) =
        initialized_salvage_transfer("ed2k-salvage-proof-before-io").await;
    runtime.cbb_record_received_data(file_hash, 0, ED2K_PART_SIZE, GOOD_SENDER, None);
    let mut before = runtime.manifest(file_hash).await.unwrap().edit().unwrap();
    let mut bitmap = PartBlockBitmap::empty(ED2K_PART_SIZE);
    bitmap.set_present(1);
    before.pieces[0].apply_block_bitmap(&bitmap);
    before.pieces[0].ich_corrupted = true;
    {
        let _guard = runtime.lock_manifest(file_hash).await;
        runtime
            .store_manifest_unlocked(&before, _guard.clone())
            .await
            .unwrap();
    }
    let attribution = format!("{:?}", runtime.corruption_blackbox.lock().unwrap());
    let mut sharer = AichRecoveryHashSet::new(data.len() as u64);
    sharer.build_from_data(&data).unwrap();
    let body16 = sharer.create_part_recovery_data(0).unwrap();
    let body32 = sharer.create_part_recovery_data_force_32bit(0).unwrap();
    let mut cases = Vec::new();
    for (name, body, count_offset, ident_offset, ident_size) in
        [("16-bit", &body16, 0, 2, 2), ("32-bit", &body32, 2, 4, 4)]
    {
        // Remove hash bytes, rather than the ignored 16-bit trailing count.
        cases.push((
            format!("{name} truncated"),
            body[..body.len() - 5].to_vec(),
            "short",
        ));
        let mut invalid_count = body.clone();
        invalid_count[count_offset..count_offset + 2].copy_from_slice(&1u16.to_le_bytes());
        cases.push((
            format!("{name} count"),
            invalid_count,
            "hash count mismatch",
        ));
        for ident in [0u32, 1] {
            let mut forbidden = body.clone();
            forbidden[ident_offset..ident_offset + ident_size]
                .copy_from_slice(&ident.to_le_bytes()[..ident_size]);
            let message = match (ident, ident_size) {
                (0, _) => "invalid hash ident (0)",
                (_, 2) => "master hash overwrite rejected",
                _ => "invalid 32-bit ident",
            };
            cases.push((
                format!("{name} forbidden ident {ident}"),
                forbidden,
                message,
            ));
        }
        if ident_size == 4 {
            let mut forbidden = body.clone();
            forbidden[ident_offset..ident_offset + 4].copy_from_slice(&0x40_0001u32.to_le_bytes());
            cases.push((
                format!("{name} oversized ident"),
                forbidden,
                "invalid 32-bit ident",
            ));
        }
        let mut wrong_root = body.clone();
        wrong_root[ident_offset + ident_size] ^= 0xFF;
        cases.push((
            format!("{name} root failure"),
            wrong_root,
            "hash tree verification failed",
        ));

        // Supply the correct two part roots, but no block leaves. Repeating the
        // part-0 root preserves the required count and passes root verification;
        // the separate lowest-level coverage check must still reject it.
        let mut incomplete = body.clone();
        let count = u16::from_le_bytes(body[count_offset..count_offset + 2].try_into().unwrap());
        for index in 0..usize::from(count) {
            let offset = ident_offset + index * (ident_size + 20);
            let (ident, hash) = if index == 0 {
                (2u32, aich.part_hashes[1])
            } else {
                (3u32, aich.part_hashes[0])
            };
            incomplete[offset..offset + ident_size]
                .copy_from_slice(&ident.to_le_bytes()[..ident_size]);
            incomplete[offset + ident_size..offset + ident_size + 20].copy_from_slice(&hash);
        }
        cases.push((
            format!("{name} incomplete leaves"),
            incomplete,
            "missing lowest-level block hash",
        ));
    }
    for (name, body, message) in cases {
        let error = runtime
            .begin_part_salvage(file_hash, 0, aich.master_hash, &body)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(message), "{name}: {error:#}");
        assert_eq!(
            runtime.raw_part_read_attempts.load(Ordering::Relaxed),
            0,
            "{name}"
        );
        assert_eq!(runtime.manifest(file_hash).await.unwrap(), before, "{name}");
        assert_eq!(
            format!("{:?}", runtime.corruption_blackbox.lock().unwrap()),
            attribution,
            "{name}"
        );
        assert!(!runtime.is_client_banned(Some(GOOD_SENDER), None), "{name}");
    }
    for (part, master) in [(0, [0xAB; 20]), (u16::MAX, aich.master_hash)] {
        assert!(
            runtime
                .begin_part_salvage(file_hash, part, master, &body16)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(runtime.raw_part_read_attempts.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.manifest(file_hash).await.unwrap(), before);
        assert_eq!(
            format!("{:?}", runtime.corruption_blackbox.lock().unwrap()),
            attribution
        );
    }
    assert_eq!(
        fs::read(runtime.payload_path(file_hash.job_id).unwrap()).unwrap(),
        data
    );
}

#[tokio::test]
async fn recovery_proof_errors_precede_payload_errors_but_valid_proofs_keep_storage_errors() {
    let (runtime, file_hash, data, aich) =
        initialized_salvage_transfer("ed2k-salvage-proof-storage-errors").await;
    let before = runtime.manifest(file_hash).await.unwrap();
    // Separate from the intact-payload rejection fixtures: deliberately make
    // storage unreadable as a complete part to pin the error precedence.
    fs::write(runtime.payload_path(file_hash.job_id).unwrap(), []).unwrap();
    let proof_error = runtime
        .begin_part_salvage(file_hash, 0, aich.master_hash, &[0])
        .await
        .unwrap_err();
    assert_eq!(proof_error.to_string(), "AICH reader: short u16");
    assert_eq!(runtime.raw_part_read_attempts.load(Ordering::Relaxed), 0);
    let storage_error = runtime
        .begin_part_salvage(file_hash, 0, aich.master_hash, &recovery_body_for(&data, 0))
        .await
        .unwrap_err();
    assert_eq!(
        storage_error
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::UnexpectedEof,
    );
    assert_eq!(runtime.raw_part_read_attempts.load(Ordering::Relaxed), 1);
    assert_eq!(runtime.manifest(file_hash).await.unwrap(), before);
}

#[tokio::test]
async fn salvage_repair_still_requires_final_part_md4_verification() {
    let (runtime, file_hash, mut data, aich) =
        initialized_salvage_transfer("ed2k-salvage-md4-required").await;
    let body = recovery_body_for(&data, 0);
    data[0] ^= 0xFF;
    fs::write(runtime.payload_path(file_hash.job_id).unwrap(), &data).unwrap();
    let outcome = runtime
        .begin_part_salvage(file_hash, 0, aich.master_hash, &body)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(runtime.raw_part_read_attempts.load(Ordering::Relaxed), 1);
    assert_eq!(outcome.needed_ranges, vec![(0, ED2K_EMBLOCK_SIZE)]);
    let repair = runtime
        .write_salvage_block(
            file_hash,
            0,
            0,
            ED2K_EMBLOCK_SIZE,
            &data[..ED2K_EMBLOCK_SIZE as usize],
        )
        .await
        .unwrap();
    assert_eq!(
        repair,
        super::super::PieceWriteOutcome::VerificationFailed { part_index: 0 }
    );
    let manifest = runtime.manifest(file_hash).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert!(manifest.pieces[0].ich_corrupted);
    assert!(!manifest.completed);
}

#[tokio::test]
async fn salvage_keeps_good_blocks_and_reverifies_after_one_block() {
    let root = unique_test_dir("ed2k-salvage-one-block");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();

    let data = build_two_part_payload();
    let (file_hash, md4_parts) = md4_hashset(&data);
    let aich = aich_hashset(&data);
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "salvage.bin".to_string(),
        data.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, md4_parts)
        .await
        .unwrap();
    runtime
        .reconcile_aich_root(job.token, Some(aich.master_hash))
        .await
        .unwrap();
    runtime
        .store_aich_hashset(job.token, aich.clone())
        .await
        .unwrap();

    // Write the payload to the piece store but corrupt exactly one block
    // (block 10) of part 0. The on-disk part 0 now fails MD4.
    let corrupt_block = 10usize;
    let mut on_disk = data.clone();
    let cb_start = corrupt_block * ED2K_EMBLOCK_SIZE as usize;
    let cb_end = cb_start + ED2K_EMBLOCK_SIZE as usize;
    for byte in &mut on_disk[cb_start..cb_end] {
        *byte ^= 0xFF;
    }
    let payload_path = runtime
        .transfer_dir_path(job.token.job_id)
        .unwrap()
        .join(PAYLOAD_FILE_NAME);
    fs::write(&payload_path, &on_disk).unwrap();

    // Sanity: part 0 as stored fails MD4 (this is the corrupt-part trigger).
    let part0_disk = &on_disk[..ED2K_PART_SIZE as usize];
    let canonical_part0 = md4(&data[..ED2K_PART_SIZE as usize]);
    assert_ne!(
        md4(part0_disk),
        canonical_part0,
        "corrupt part must fail MD4"
    );

    // Begin salvage with a valid recovery answer for part 0.
    runtime.mark_fixture_part_corrupt(job.token, 0).await;
    let body = recovery_body_for(&data, 0);
    runtime.cbb_record_received_data(job.token, 0, ED2K_PART_SIZE, GOOD_SENDER, None);
    runtime.cbb_record_received_data(job.token, cb_start as u64, cb_end as u64, BAD_SENDER, None);
    let outcome = runtime
        .begin_part_salvage(job.token, 0, aich.master_hash, &body)
        .await
        .unwrap()
        .expect("salvage should start for a corrupt part with a trusted AICH root");
    assert_eq!(runtime.raw_part_read_attempts.load(Ordering::Relaxed), 1);
    assert!(!runtime.is_client_banned(Some(GOOD_SENDER), None));
    assert!(runtime.is_client_banned(Some(BAD_SENDER), None));
    assert_eq!(
        runtime.cbb_verified_bytes_for_test(job.token, GOOD_SENDER),
        ED2K_PART_SIZE - ED2K_EMBLOCK_SIZE
    );
    assert_eq!(
        runtime.cbb_verified_bytes_for_test(job.token, BAD_SENDER),
        0
    );

    // Exactly the one corrupt block is needed; every other block was salvaged.
    assert_eq!(
        outcome.needed_ranges.len(),
        1,
        "only one block needs redownload"
    );
    assert_eq!(
        outcome.needed_ranges[0],
        (cb_start as u64, cb_end as u64),
        "the needed range is exactly the corrupt block"
    );
    let total_blocks = ED2K_PART_SIZE.div_ceil(ED2K_EMBLOCK_SIZE) as usize;
    assert_eq!(outcome.recovered_ranges.len(), total_blocks - 1);

    // The persisted bitmap reflects only the corrupt block missing.
    let manifest = runtime.manifest(job.token).await.unwrap();
    let piece0 = &manifest.pieces[0];
    assert_eq!(piece0.state, Ed2kTransferState::Missing);
    let bitmap = piece0.resolve_block_bitmap(ED2K_PART_SIZE);
    assert_eq!(bitmap.present_count(), total_blocks - 1);
    assert!(
        !bitmap.is_present(corrupt_block),
        "corrupt block stays missing"
    );
    for idx in 0..total_blocks {
        if idx != corrupt_block {
            assert!(bitmap.is_present(idx), "good block {idx} stays present");
        }
    }

    // Re-supply exactly that one corrupt block (the correct bytes). After the
    // block-aligned non-contiguous write, the part MD4-reverifies and becomes
    // Verified.
    let good_block = &data[cb_start..cb_end];
    let verified = runtime
        .write_salvage_block(job.token, 0, cb_start as u64, cb_end as u64, good_block)
        .await
        .unwrap();
    assert!(
        verified.is_completed(),
        "part must MD4-verify after the last block is re-supplied"
    );

    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Verified);
    assert!(
        manifest.pieces[0].block_bitmap.is_none(),
        "verified part drops the bitmap"
    );
    assert_eq!(manifest.pieces[0].bytes_written, ED2K_PART_SIZE);
    // The on-disk part 0 now matches the canonical bytes.
    let restored = fs::read(&payload_path).unwrap();
    assert_eq!(md4(&restored[..ED2K_PART_SIZE as usize]), canonical_part0);
}

#[tokio::test]
async fn block_bitmap_persists_round_trip() {
    let root = unique_test_dir("ed2k-salvage-persist");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();

    let data = build_two_part_payload();
    let (file_hash, md4_parts) = md4_hashset(&data);
    let aich = aich_hashset(&data);
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "persist.bin".to_string(),
        data.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, md4_parts)
        .await
        .unwrap();
    runtime
        .reconcile_aich_root(job.token, Some(aich.master_hash))
        .await
        .unwrap();
    runtime
        .store_aich_hashset(job.token, aich.clone())
        .await
        .unwrap();

    // Corrupt two non-adjacent blocks (3 and 40) of part 0.
    runtime.mark_fixture_part_corrupt(job.token, 0).await;
    let corrupt = [3usize, 40usize];
    let mut on_disk = data.clone();
    for &b in &corrupt {
        let s = b * ED2K_EMBLOCK_SIZE as usize;
        for byte in &mut on_disk[s..s + ED2K_EMBLOCK_SIZE as usize] {
            *byte ^= 0xAA;
        }
    }
    let payload_path = runtime
        .transfer_dir_path(job.token.job_id)
        .unwrap()
        .join(PAYLOAD_FILE_NAME);
    fs::write(&payload_path, &on_disk).unwrap();

    let body = recovery_body_for(&data, 0);
    let outcome = runtime
        .begin_part_salvage(job.token, 0, aich.master_hash, &body)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.needed_ranges.len(), 2);

    // Capture present-block set, force a fresh reload from the metadata store,
    // and assert the present-block set is identical after reload.
    let before =
        runtime.manifest(job.token).await.unwrap().pieces[0].resolve_block_bitmap(ED2K_PART_SIZE);

    let reloaded_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    reloaded_runtime
        .prepare_download_job_storage(job.token)
        .await
        .unwrap();
    let after = reloaded_runtime.manifest(job.token).await.unwrap().pieces[0]
        .resolve_block_bitmap(ED2K_PART_SIZE);

    assert_eq!(before, after, "bitmap survives save -> reload unchanged");
    assert!(!after.is_present(3));
    assert!(!after.is_present(40));
    let total_blocks = ED2K_PART_SIZE.div_ceil(ED2K_EMBLOCK_SIZE) as usize;
    assert_eq!(after.present_count(), total_blocks - 2);
}

#[tokio::test]
async fn contiguous_download_still_verifies_with_block_bitmap() {
    // A normal sequential download path: append contiguous blocks until the
    // part verifies. The block bitmap derivation must not change this behavior.
    let root = unique_test_dir("ed2k-salvage-no-regression");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();

    let first_piece = vec![0x5Au8; ED2K_PART_SIZE as usize];
    let last_piece = [0x17u8; 9];
    let first_hash = md4(&first_piece);
    let last_hash = md4(&last_piece);
    let mut file_hasher = Md4::new();
    file_hasher.update(first_hash);
    file_hasher.update(last_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "seq.bin".to_string(),
        ED2K_PART_SIZE + 9,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_hash, last_hash])
        .await
        .unwrap();

    // Sequentially append part 0 in EMBLOCKSIZE blocks via the contiguous path.
    let mut pos = 0u64;
    let mut completed = false;
    while pos < ED2K_PART_SIZE {
        let len = (ED2K_PART_SIZE - pos).min(ED2K_EMBLOCK_SIZE);
        completed = runtime
            .append_piece_block(
                job.token,
                0,
                pos,
                pos + len,
                &first_piece[pos as usize..(pos + len) as usize],
            )
            .await
            .unwrap()
            .is_completed();
        pos += len;
    }
    assert!(completed, "contiguous part completes on the final block");

    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Verified);
    // The contiguous fast path keeps the compact representation (no bitmap).
    assert!(manifest.pieces[0].block_bitmap.is_none());
    assert_eq!(manifest.pieces[0].bytes_written, ED2K_PART_SIZE);

    // Mid-download the bitmap derivation reflects the contiguous prefix exactly.
    let half = PartBlockBitmap::contiguous_prefix(ED2K_PART_SIZE, ED2K_EMBLOCK_SIZE * 3);
    assert_eq!(half.present_count(), 3);
    assert_eq!(half.contiguous_prefix_bytes(), ED2K_EMBLOCK_SIZE * 3);
}

#[tokio::test]
async fn out_of_order_requested_blocks_are_persisted_by_bitmap() {
    // MFC accepts any incoming range covered by a pending requested block. Live
    // peers can send the second requested block before the first, so the Rust
    // piece store must preserve that data instead of treating it as a bad range.
    let root = unique_test_dir("ed2k-requested-out-of-order-block");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();

    let mut payload = Vec::with_capacity((ED2K_EMBLOCK_SIZE * 2) as usize);
    payload.extend(std::iter::repeat_n(0x31u8, ED2K_EMBLOCK_SIZE as usize));
    payload.extend(std::iter::repeat_n(0x92u8, ED2K_EMBLOCK_SIZE as usize));
    let file_hash = Ed2kHash::from_bytes(md4(&payload));
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "out-of-order.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();

    let second_start = ED2K_EMBLOCK_SIZE;
    let second_end = ED2K_EMBLOCK_SIZE * 2;
    let (first_outcome, first_manifest) = runtime
        .append_or_salvage_block_with_manifest(
            job.token,
            0,
            second_start,
            second_end,
            &payload[second_start as usize..second_end as usize],
        )
        .await
        .unwrap();
    assert!(
        !first_outcome.is_completed(),
        "a later block alone cannot complete the part"
    );
    let piece = &first_manifest.pieces[0];
    assert_eq!(piece.state, Ed2kTransferState::Missing);
    assert_eq!(
        piece.bytes_written, 0,
        "the contiguous prefix is still missing"
    );
    assert!(
        piece.block_bitmap.is_some(),
        "non-contiguous presence is persisted in the bitmap"
    );
    let bitmap = piece.resolve_block_bitmap(payload.len() as u64);
    assert!(!bitmap.is_present(0), "first block is still missing");
    assert!(bitmap.is_present(1), "second block was preserved");

    let (completed, final_manifest) = runtime
        .append_or_salvage_block_with_manifest(
            job.token,
            0,
            0,
            ED2K_EMBLOCK_SIZE,
            &payload[..ED2K_EMBLOCK_SIZE as usize],
        )
        .await
        .unwrap();
    assert!(
        completed.is_completed(),
        "the part verifies when the missing prefix arrives"
    );
    assert_eq!(final_manifest.pieces[0].state, Ed2kTransferState::Verified);
    assert_eq!(final_manifest.pieces[0].bytes_written, payload.len() as u64);
    assert!(
        final_manifest.pieces[0].block_bitmap.is_none(),
        "verified parts return to the compact representation"
    );
    assert!(final_manifest.completed);

    let on_disk = fs::read(runtime.payload_path(job.token.job_id).unwrap()).unwrap();
    assert_eq!(on_disk, payload);
}

#[tokio::test]
async fn out_of_order_checkpoint_preserves_storage_commitment_across_restart() {
    let allocated = checkpoint_last_block(false).await;
    // Only a positive local NTFS proof enables the Windows sparse fixture.
    // Other filesystems still exercise the ordinary file and conservative fallback.
    if cfg!(windows) && allocated {
        assert!(!checkpoint_last_block(true).await);
    }
}

async fn checkpoint_last_block(force_sparse: bool) -> bool {
    use super::super::StorageSpaceReservation;
    use crate::disk_space;
    use std::io::{Read, Seek, SeekFrom};

    const LAST: usize = 23;
    const SIZE: u64 = (LAST as u64 + 1) * ED2K_EMBLOCK_SIZE;
    const START: u64 = SIZE - ED2K_EMBLOCK_SIZE;
    let root = unique_test_dir("ed2k-checkpoint-tail-allocation");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let mut data = vec![0x41; SIZE as usize];
    data[START as usize..].fill(0x92);
    let job = super::super::test_support::admit_download_job(
        &runtime,
        Ed2kHash::from_bytes(md4(&data)),
        "Sample.bin".to_string(),
        SIZE,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    let path = runtime.payload_path(job.token.job_id).unwrap();
    if force_sparse {
        drop(super::super::test_support::create_sparse_fixture(&path, 0));
    }

    let free = || disk_space::volume_space(&root).map(|space| space.available_bytes);
    let before = free();
    let (outcome, _) = runtime
        .append_or_salvage_block_with_manifest(job.token, 0, START, SIZE, &data[START as usize..])
        .await
        .unwrap();
    assert!(!outcome.is_completed());
    runtime.checkpoint_dirty_download_progress().await.unwrap();
    let after = free();
    let checkpoint = runtime
        .metadata
        .download_job(job.token.job_id)
        .unwrap()
        .unwrap();
    let storage = checkpoint.storage.as_ref().unwrap();
    assert!(storage.identity.is_some());
    assert_eq!(storage.path.join(PAYLOAD_FILE_NAME), path);
    assert_eq!(
        fs::File::open(&path).unwrap().metadata().unwrap().len(),
        SIZE
    );

    let commitment = |record: &emulebb_metadata::DownloadJobRecord| {
        assert_eq!(record.token, job.token);
        assert_eq!(record.storage.as_ref(), Some(storage));
        assert_eq!(record.selected_temp.as_deref(), storage.path.parent());
        assert_eq!(record.expected_size_bytes, Some(SIZE));
        assert_eq!(record.checkpointed_bytes, ED2K_EMBLOCK_SIZE);
        assert!(!record.payload_verified);
        let mut claim = StorageSpaceReservation {
            path: record.selected_temp.clone().unwrap(),
            bytes: SIZE - record.checkpointed_bytes,
            floor: 1,
            required: true,
            payload: Some((record.storage.clone().unwrap(), SIZE)),
        };
        let allocated = claim.fully_allocated_directory().is_some();
        assert_eq!(allocated, disk_space::fully_allocated_payload(&path, SIZE));
        claim.payload.as_mut().unwrap().0.marker_id = uuid::Uuid::nil();
        assert!(claim.fully_allocated_directory().is_none());
        if allocated { 0 } else { claim.bytes }
    };
    let remaining = commitment(&checkpoint);
    drop(runtime);

    let reopened = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let restored = reopened
        .metadata
        .download_job(job.token.job_id)
        .unwrap()
        .unwrap();
    // Check the compact record before hydration, as admission does on restart.
    let after_restart = free();
    let restarted_remaining = commitment(&restored);
    eprintln!(
        "tail checkpoint force_sparse={force_sparse} size_bytes={SIZE} checkpointed_bytes={} \
         free_before_write_bytes={before:?} free_after_write_bytes={after:?} \
         free_after_restart_bytes={after_restart:?} remaining_temp_bytes={remaining} \
         remaining_temp_after_restart_bytes={restarted_remaining}",
        restored.checkpointed_bytes
    );
    assert_eq!(remaining, restarted_remaining);
    if force_sparse {
        assert_eq!(remaining, START);
    }
    let reopened_storage = reopened
        .prepare_download_job_storage(job.token)
        .await
        .unwrap();
    assert_eq!(&reopened_storage, storage);
    let manifest = reopened.manifest(job.token).await.unwrap();
    let piece = &manifest.pieces[0];
    assert_eq!(piece.bytes_written, 0);
    let bitmap = piece.resolve_block_bitmap(SIZE);
    assert_eq!(bitmap.present_count(), 1);
    assert!(bitmap.is_present(LAST));
    let mut saved = vec![0; ED2K_EMBLOCK_SIZE as usize];
    let mut file = fs::File::open(&path).unwrap();
    file.seek(SeekFrom::Start(START)).unwrap();
    file.read_exact(&mut saved).unwrap();
    assert!(
        saved.as_slice() == &data[START as usize..],
        "reopened tail changed"
    );
    remaining == 0
}

#[tokio::test]
async fn out_of_order_transition_preserves_cached_prefix_blocks() {
    // Live peers can pipeline several blocks after the last durable checkpoint
    // and then deliver a later requested range first. When the part switches to
    // bitmap tracking, all already accepted prefix blocks must seed the bitmap.
    let root = unique_test_dir("ed2k-requested-out-of-order-after-cached-prefix");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();

    let block_count = 31usize;
    let mut payload = Vec::with_capacity(block_count * ED2K_EMBLOCK_SIZE as usize);
    for idx in 0..block_count {
        payload.extend(std::iter::repeat_n(
            block_fill(idx),
            ED2K_EMBLOCK_SIZE as usize,
        ));
    }
    let file_hash = Ed2kHash::from_bytes(md4(&payload));
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "cached-prefix-out-of-order.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();

    for idx in 0..29usize {
        let start = idx as u64 * ED2K_EMBLOCK_SIZE;
        let end = start + ED2K_EMBLOCK_SIZE;
        let outcome = runtime
            .append_or_salvage_block_with_manifest(
                job.token,
                0,
                start,
                end,
                &payload[start as usize..end as usize],
            )
            .await
            .unwrap()
            .0;
        assert!(
            !outcome.is_completed(),
            "block {idx} should not complete the file"
        );
    }

    // Durability is batched (8-block / 2 s checkpoint policy, the scale of
    // eMule's ~1.5 MB write buffer): after 29 accepted blocks the byte
    // threshold guarantees at least 24 durable blocks; interval checkpoints
    // may have persisted more on a slow run. The bitmap transition below
    // works off the live runtime's cached manifest, which always holds all 29.
    let reloaded_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    reloaded_runtime
        .prepare_download_job_storage(job.token)
        .await
        .unwrap();
    let reloaded_manifest = reloaded_runtime.manifest(job.token).await.unwrap();
    assert!(
        reloaded_manifest.pieces[0].bytes_written >= 24 * ED2K_EMBLOCK_SIZE
            && reloaded_manifest.pieces[0].bytes_written <= 29 * ED2K_EMBLOCK_SIZE,
        "accepted request blocks are durable up to the batched checkpoint floor, got {}",
        reloaded_manifest.pieces[0].bytes_written
    );

    let later_start = 30 * ED2K_EMBLOCK_SIZE;
    let later_end = later_start + ED2K_EMBLOCK_SIZE;
    let (_outcome, manifest) = runtime
        .append_or_salvage_block_with_manifest(
            job.token,
            0,
            later_start,
            later_end,
            &payload[later_start as usize..later_end as usize],
        )
        .await
        .unwrap();

    let piece = &manifest.pieces[0];
    let bitmap = piece.resolve_block_bitmap(payload.len() as u64);
    for idx in 0..29usize {
        assert!(
            bitmap.is_present(idx),
            "cached prefix block {idx} stayed present"
        );
    }
    assert!(!bitmap.is_present(29), "only the skipped block is missing");
    assert!(
        bitmap.is_present(30),
        "later out-of-order block was preserved"
    );

    let missing_start = 29 * ED2K_EMBLOCK_SIZE;
    let missing_end = missing_start + ED2K_EMBLOCK_SIZE;
    let (completed, manifest) = runtime
        .append_or_salvage_block_with_manifest(
            job.token,
            0,
            missing_start,
            missing_end,
            &payload[missing_start as usize..missing_end as usize],
        )
        .await
        .unwrap();
    assert!(completed.is_completed());
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Verified);
    assert!(manifest.completed);
}
