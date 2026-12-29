use std::io::{Seek, SeekFrom, Write};

use emulebb_kad_proto::Ed2kHash;
use md4::{Digest, Md4};

use super::super::{
    ED2K_PART_SIZE, Ed2kDeliveryOutcome, Ed2kSharedEntry, Ed2kTransferRuntime, Ed2kTransferState,
};
use crate::paths::unique_test_dir;

fn md4(bytes: &[u8]) -> [u8; 16] {
    Md4::digest(bytes).into()
}

#[tokio::test]
async fn small_part_requires_agreement_with_the_accepted_aich_master() {
    let root = unique_test_dir("ed2k-part-aich-disagreement");
    let payload = b"MD4-identical to the requested download";
    let file_hash = Ed2kHash::from_bytes(md4(payload));
    let size = payload.len() as u64;
    for method in ["block", "bitmap", "whole-piece"] {
        let path = root.join(method);
        let runtime = Ed2kTransferRuntime::load_or_create(&path).unwrap();
        let job = super::super::test_support::admit_download_job(
            &runtime,
            file_hash,
            "conflict.bin".to_string(),
            size,
        );
        runtime.ensure_job(&job).await.unwrap();
        runtime
            .store_md4_hashset(job.token, Vec::new())
            .await
            .unwrap();
        runtime
            .reconcile_aich_root(job.token, Some([1; 20]))
            .await
            .unwrap();
        if method == "whole-piece" {
            runtime
                .store_piece_data(job.token, 0, payload)
                .await
                .unwrap();
        } else {
            if method == "bitmap" {
                runtime
                    .append_piece_block(job.token, 0, 0, 1, &payload[..1])
                    .await
                    .unwrap();
            }
            let (outcome, _) = runtime
                .append_or_salvage_block_with_manifest(job.token, 0, 0, size, payload)
                .await
                .unwrap();
            assert_eq!(outcome, super::super::PieceWriteOutcome::AichConflict);
        }
        drop(runtime);

        let restarted = Ed2kTransferRuntime::load_or_create(&path).unwrap();
        restarted
            .reconcile_download_storage(job.token)
            .await
            .unwrap();
        assert!(!restarted.recheck_transfer(job.token).await.unwrap());
        let manifest = restarted.manifest(job.token).await.unwrap();
        assert_eq!(manifest.durable_present_bytes(), size);
        assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
        assert!(!manifest.pieces[0].ich_corrupted);
        assert!(!manifest.completed);
        assert!(manifest.verified_ranges.is_empty());
        assert!(
            restarted
                .lease_next_download_block(
                    job.token,
                    (std::net::Ipv4Addr::LOCALHOST, 4662).into(),
                    None,
                    None,
                    0,
                    &tokio_util::sync::CancellationToken::new(),
                )
                .await
                .unwrap()
                .into_lease()
                .is_none()
        );
        let serving = restarted
            .serving_view(&file_hash.to_string())
            .await
            .unwrap();
        assert!(!serving.has_payload_authority);
    }
}

#[tokio::test]
async fn partial_recheck_uses_trusted_part_roots_when_the_payload_is_incomplete() {
    let root = unique_test_dir("ed2k-partial-recheck-aich");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let mut payload = vec![0x31; ED2K_PART_SIZE as usize + 257];
    let first_hash = md4(&payload[..ED2K_PART_SIZE as usize]);
    let second_hash = md4(&payload[ED2K_PART_SIZE as usize..]);
    let mut composite = Md4::new();
    composite.update(first_hash);
    composite.update(second_hash);
    let job = super::super::test_support::admit_download_job(
        &runtime,
        Ed2kHash::from_bytes(composite.finalize().into()),
        "incomplete.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_hash, second_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &payload[..ED2K_PART_SIZE as usize])
        .await
        .unwrap();
    let path = runtime.payload_path(job.token.job_id).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(ED2K_PART_SIZE)
        .unwrap();

    payload[0] ^= 0xff;
    let aich = super::super::hashset::build_md4_and_aich_hashsets_from_reader_with_progress(
        &mut payload.as_slice(),
        payload.len() as u64,
        None,
        None,
    )
    .unwrap()
    .aich_hashset;
    runtime
        .reconcile_aich_root(job.token, Some(aich.master_hash))
        .await
        .unwrap();
    runtime.store_aich_hashset(job.token, aich).await.unwrap();
    assert!(!runtime.recheck_transfer(job.token).await.unwrap());
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert!(manifest.pieces[0].ich_corrupted);
    assert!(manifest.verified_ranges.is_empty());
    assert_eq!(std::fs::metadata(path).unwrap().len(), ED2K_PART_SIZE);
}

#[tokio::test]
async fn final_part_above_four_gib_requires_agreement_with_both_hashsets() {
    use super::super::{
        ED2K_EMBLOCK_SIZE, Ed2kAichHashset, hashset::aich_part_specs_for_size,
        manifest::verify_piece_against_manifest,
    };

    const FULL_PARTS: usize = 442;
    let tail = vec![0x42; (2 * ED2K_EMBLOCK_SIZE + 5) as usize];
    let tail_offset = FULL_PARTS as u64 * ED2K_PART_SIZE;
    let size = tail_offset + tail.len() as u64;
    assert!(tail_offset > u64::from(u32::MAX));

    // Stock tree rules applied to 442 zero-filled parts and a 0x42 tail,
    // with the first tail byte changed to 0x43 for the disagreement cases.
    // The full parts are represented by independent MD4 and SHA-1 goldens.
    let full_md4 = hex::decode("d7def262a127cd79096a108e7a9fc138")
        .unwrap()
        .try_into()
        .unwrap();
    let full_aich_left = hex::decode("e8f6de1e0745190fa29f0760b7ad1e89e56747e1")
        .unwrap()
        .try_into()
        .unwrap();
    let full_aich_right = hex::decode("f46125e8f401b3354ad7fd4dbf87143a099ee540")
        .unwrap()
        .try_into()
        .unwrap();
    let specs = aich_part_specs_for_size(size).unwrap();
    assert_eq!(specs.len(), FULL_PARTS + 1);
    assert_eq!(specs[FULL_PARTS].size, tail.len() as u64);
    assert!(!specs[FULL_PARTS].is_left_branch);
    let full_aich_parts: Vec<_> = specs[..FULL_PARTS]
        .iter()
        .map(|spec| {
            if spec.is_left_branch {
                full_aich_left
            } else {
                full_aich_right
            }
        })
        .collect();
    let root = unique_test_dir("ed2k-large-tail-verification");
    for (case, file_hash, tail_md4, aich_master, tail_aich) in [
        (
            "matching",
            "3c65587b72ef38c15a5df510c32d4460",
            "d13f57e2f24feaa4750b9f960913479b",
            "26da9eee7bf4a0afeaf732efddbd55c1869da15d",
            "413bcbbca7158e04e3d271b48e864f3e9e19654f",
        ),
        (
            "aich-mismatch",
            "3c65587b72ef38c15a5df510c32d4460",
            "d13f57e2f24feaa4750b9f960913479b",
            "c904f784ac76a402648f7b52cf4e80831257fbc8",
            "0b6d2fc38793241bc2c28906ad9df1a02ed7a80a",
        ),
        (
            "md4-mismatch",
            "cfc8cc8d609ddbf2c75faff4152ac89d",
            "64d51bef9b4bd11f41f73b65ee281919",
            "26da9eee7bf4a0afeaf732efddbd55c1869da15d",
            "413bcbbca7158e04e3d271b48e864f3e9e19654f",
        ),
    ] {
        let runtime = Ed2kTransferRuntime::load_or_create(&root.join(case)).unwrap();
        let job = super::super::test_support::admit_download_job(
            &runtime,
            file_hash.parse().unwrap(),
            "sample.bin".to_string(),
            size,
        );
        runtime.ensure_job(&job).await.unwrap();
        let mut md4_parts = vec![full_md4; FULL_PARTS];
        md4_parts.push(hex::decode(tail_md4).unwrap().try_into().unwrap());
        runtime
            .store_md4_hashset(job.token, md4_parts)
            .await
            .unwrap();
        let master_hash = hex::decode(aich_master).unwrap().try_into().unwrap();
        runtime
            .reconcile_aich_root(job.token, Some(master_hash))
            .await
            .unwrap();
        let mut part_hashes = full_aich_parts.clone();
        part_hashes.push(hex::decode(tail_aich).unwrap().try_into().unwrap());
        runtime
            .store_aich_hashset(
                job.token,
                Ed2kAichHashset {
                    master_hash,
                    part_hashes,
                },
            )
            .await
            .unwrap();
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert!(manifest.md4_hashset_acquired);
        assert!(manifest.aich_hashset_acquired);
        assert_eq!(
            verify_piece_against_manifest(&manifest, FULL_PARTS as u32, &tail).unwrap(),
            case == "matching",
            "{case}"
        );
    }
}

#[tokio::test]
async fn clean_completion_persists_pending_before_restart_finalizer_accepts() {
    let root = unique_test_dir("ed2k-final-rehash-clean-restart");
    let payload = b"completion barrier payload";
    let file_hash = Ed2kHash::from_bytes(md4(payload));
    let job;
    let source = root.join("aich-source.bin");
    std::fs::write(&source, payload).unwrap();
    let aich =
        super::super::hashset::build_aich_hashset_from_payload(&source, payload.len() as u64)
            .unwrap();

    {
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        job = super::super::test_support::admit_download_job(
            &runtime,
            file_hash,
            "clean.bin".to_string(),
            payload.len() as u64,
        );
        runtime.ensure_job(&job).await.unwrap();
        runtime
            .reconcile_aich_root(job.token, Some(aich.master_hash))
            .await
            .unwrap();
        runtime
            .store_md4_hashset(job.token, Vec::new())
            .await
            .unwrap();
        runtime
            .store_piece_data_unfinalized(job.token, 0, payload)
            .await
            .unwrap();
        let pending = runtime.manifest(job.token).await.unwrap();
        assert!(!pending.completed);
        assert!(pending.final_rehash_pending);
        assert!(pending.payload_fingerprint.is_none());
        assert_eq!(runtime.shared_catalog_count().await, 0);
        assert_eq!(
            runtime
                .materialize_completed_payload(job.token, &root.join("incoming"))
                .await
                .unwrap(),
            Ed2kDeliveryOutcome::NotCompleted
        );
    }

    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    runtime
        .prepare_download_job_storage(job.token)
        .await
        .unwrap();
    assert!(runtime.finalize_pending_transfer(job.token).await.unwrap());
    let completed = runtime.manifest(job.token).await.unwrap();
    assert!(completed.completed);
    assert!(!completed.final_rehash_pending);
    assert!(completed.payload_fingerprint.is_some());
    assert!(completed.aich_hashset_acquired);
    assert_eq!(completed.aich_root, Some(hex::encode(aich.master_hash)));
}

#[tokio::test]
async fn mutation_before_last_part_is_found_and_only_bad_part_is_demoted() {
    let root = unique_test_dir("ed2k-final-rehash-earlier-mutation");
    let first = vec![0x31; ED2K_PART_SIZE as usize];
    let second = vec![0x72; 257];
    let first_hash = md4(&first);
    let second_hash = md4(&second);
    let mut composite = Md4::new();
    composite.update(first_hash);
    composite.update(second_hash);
    let file_hash = Ed2kHash::from_bytes(composite.finalize().into());
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "mutated.bin".to_string(),
        first.len() as u64 + second.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_hash, second_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first)
        .await
        .unwrap();

    let mut payload = std::fs::OpenOptions::new()
        .write(true)
        .open(runtime.payload_path(job.token.job_id).unwrap())
        .unwrap();
    payload.seek(SeekFrom::Start(0)).unwrap();
    payload.write_all(&[0xff]).unwrap();
    payload.sync_all().unwrap();

    runtime
        .store_piece_data_unfinalized(job.token, 1, &second)
        .await
        .unwrap();
    assert!(!runtime.finalize_pending_transfer(job.token).await.unwrap());
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(!manifest.completed);
    assert!(!manifest.final_rehash_pending);
    assert!(manifest.payload_fingerprint.is_none());
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert!(manifest.pieces[0].ich_corrupted);
    assert_eq!(manifest.pieces[1].state, Ed2kTransferState::Verified);
}

#[tokio::test]
async fn automatic_store_does_not_return_a_deliverable_file_before_final_rehash() {
    let root = unique_test_dir("ed2k-final-rehash-auto");
    let payload = b"automatic final rehash";
    let file_hash = Ed2kHash::from_bytes(md4(payload));
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "automatic.bin".to_string(),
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
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(manifest.completed);
    assert!(!manifest.final_rehash_pending);
}

#[tokio::test]
async fn stale_incomplete_hydration_cannot_republish_a_pending_completion() {
    let root = unique_test_dir("ed2k-final-rehash-stale-incomplete-hydration");
    let first = vec![0x42; ED2K_PART_SIZE as usize];
    let second = vec![0x91; 257];
    let first_hash = md4(&first);
    let second_hash = md4(&second);
    let mut composite = Md4::new();
    composite.update(first_hash);
    composite.update(second_hash);
    let file_hash = Ed2kHash::from_bytes(composite.finalize().into());
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "stale-hydration.bin".to_string(),
        first.len() as u64 + second.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_hash, second_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &first)
        .await
        .unwrap();
    let stale_manifest = runtime.manifest(job.token).await.unwrap();
    assert!(!stale_manifest.verified_ranges.is_empty());
    assert_eq!(runtime.shared_catalog_count().await, 1);

    runtime
        .store_piece_data_unfinalized(job.token, 1, &second)
        .await
        .unwrap();
    let pending = runtime.manifest(job.token).await.unwrap();
    assert!(pending.final_rehash_pending);
    assert_eq!(runtime.shared_catalog_count().await, 0);

    assert!(
        !runtime
            .insert_hydrated_incomplete_entry_if_current(&stale_manifest)
            .await
            .unwrap()
    );
    assert_eq!(runtime.shared_catalog_count().await, 0);
}

#[tokio::test]
async fn incomplete_hydration_requires_md4_authority() {
    let root = unique_test_dir("ed2k-incomplete-hydration-md4-authority");
    let payload = vec![0x4d; ED2K_PART_SIZE as usize];
    let tail = vec![0x8a; 257];
    let first_hash = md4(&payload);
    let tail_hash = md4(&tail);
    let mut composite = Md4::new();
    composite.update(first_hash);
    composite.update(tail_hash);
    let file_hash = Ed2kHash::from_bytes(composite.finalize().into());
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "missing-md4-authority.bin".to_string(),
        payload.len() as u64 + tail.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, vec![first_hash, tail_hash])
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &payload)
        .await
        .unwrap();
    let mut manifest = runtime.manifest(job.token).await.unwrap().edit().unwrap();
    assert_eq!(runtime.shared_catalog_count().await, 1);
    manifest.md4_hashset_acquired = false;
    manifest.md4_hashset.clear();
    {
        let _guard = runtime.lock_manifest(job.token).await;
        runtime
            .store_manifest_unlocked(&manifest, _guard.clone())
            .await
            .unwrap();
        runtime.remove_verified_catalog_entry(&job.file_hash).await;
    }

    assert!(
        !runtime
            .insert_hydrated_incomplete_entry_if_current(&manifest)
            .await
            .unwrap()
    );
    assert_eq!(runtime.shared_catalog_count().await, 0);
}

#[tokio::test]
async fn oversized_payload_is_quarantined_before_retry() {
    let root = unique_test_dir("ed2k-final-rehash-oversized");
    let payload = b"authoritative expected payload";
    let file_hash = Ed2kHash::from_bytes(md4(payload));
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "oversized.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    runtime
        .store_piece_data_unfinalized(job.token, 0, payload)
        .await
        .unwrap();
    assert_eq!(runtime.shared_catalog_count().await, 0);

    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&payload_path)
        .unwrap();
    file.write_all(b"stale-tail").unwrap();
    file.sync_all().unwrap();

    assert!(!runtime.finalize_pending_transfer(job.token).await.unwrap());
    assert_eq!(std::fs::metadata(&payload_path).unwrap().len(), 0);
    let quarantined = std::fs::read_dir(payload_path.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(".pieces.bin.invalid-") && name.ends_with(".quarantine")
                })
        })
        .unwrap();
    assert_eq!(
        std::fs::read(quarantined).unwrap(),
        [payload.as_slice(), b"stale-tail"].concat()
    );
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(!manifest.completed);
    assert!(manifest.payload_fingerprint.is_none());
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert!(!manifest.pieces[0].ich_corrupted);
    runtime
        .store_piece_data(job.token, 0, payload)
        .await
        .unwrap();
    assert!(runtime.manifest(job.token).await.unwrap().completed);
}

#[cfg(unix)]
#[tokio::test]
async fn final_rehash_rejects_symlink_payload_without_touching_target() {
    use std::os::unix::fs::symlink;

    let root = unique_test_dir("ed2k-final-rehash-symlink");
    let payload = b"authoritative expected payload";
    let file_hash = Ed2kHash::from_bytes(md4(payload));
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "symlink.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    runtime
        .store_piece_data_unfinalized(job.token, 0, payload)
        .await
        .unwrap();

    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    let foreign_path = root.join("foreign.bin");
    std::fs::write(&foreign_path, payload).unwrap();
    std::fs::remove_file(&payload_path).unwrap();
    symlink(&foreign_path, &payload_path).unwrap();

    runtime
        .finalize_pending_transfer(job.token)
        .await
        .unwrap_err();
    assert_eq!(std::fs::read(&foreign_path).unwrap(), payload);
    assert!(
        payload_path
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(manifest.final_rehash_pending);
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Verified);
    assert_eq!(runtime.shared_catalog_count().await, 0);
}

#[tokio::test]
async fn forced_rehash_with_authority_failure_withdraws_catalog_without_touching_occupant() {
    let root = unique_test_dir("ed2k-final-rehash-wrong-type");
    let payload = b"authoritative expected payload";
    let file_hash = Ed2kHash::from_bytes(md4(payload));
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "wrong-type.bin".to_string(),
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
    let stale_catalog_entry = Ed2kSharedEntry::from_manifest(&completed);
    let snapshot = runtime.share_eligibility.hydration_snapshot().unwrap();
    assert_eq!(runtime.shared_catalog_count().await, 1);
    let catalog = runtime.shared_catalog();
    assert!(
        catalog
            .write()
            .await
            .update_by_hash(&file_hash, |entry| entry.all_time_uploaded_bytes = 17)
    );
    assert_eq!(
        runtime
            .share_eligibility
            .publish_hydrated_page(
                &snapshot,
                super::super::catalog::HydrationSource::Payload,
                &mut *catalog.write().await,
                vec![stale_catalog_entry.clone()],
            )
            .unwrap(),
        Some(0)
    );
    assert_eq!(
        catalog
            .read()
            .await
            .entry_by_hash(&file_hash)
            .unwrap()
            .all_time_uploaded_bytes,
        17
    );

    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    std::fs::remove_file(&payload_path).unwrap();
    std::fs::create_dir(&payload_path).unwrap();

    runtime.recheck_transfer(job.token).await.unwrap_err();
    assert!(payload_path.is_dir());
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(manifest.final_rehash_pending);
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Verified);
    assert_eq!(runtime.shared_catalog_count().await, 0);
    assert_eq!(
        runtime
            .share_eligibility
            .publish_hydrated_page(
                &snapshot,
                super::super::catalog::HydrationSource::Payload,
                &mut *catalog.write().await,
                vec![stale_catalog_entry],
            )
            .unwrap(),
        None
    );
    assert_eq!(runtime.shared_catalog_count().await, 0);
}

#[tokio::test]
async fn replaced_completed_payload_is_withdrawn_before_upload() {
    let root = unique_test_dir("ed2k-completed-payload-replaced");
    let trusted_payload = vec![0x63; 4096];
    let foreign_payload = vec![0xa4; trusted_payload.len()];
    let file_hash = Ed2kHash::from_bytes(md4(&trusted_payload));
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "replaced.bin".to_string(),
        trusted_payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    runtime
        .store_piece_data(job.token, 0, &trusted_payload)
        .await
        .unwrap();
    let completed = runtime.manifest(job.token).await.unwrap();
    assert!(completed.completed);
    assert!(completed.payload_fingerprint.is_some());
    assert_eq!(runtime.shared_catalog_count().await, 1);

    runtime.invalidate_payload_handle(job.token);
    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    let original_path = payload_path.with_extension("trusted");
    std::fs::rename(&payload_path, &original_path).unwrap();
    std::fs::write(&payload_path, &foreign_payload).unwrap();

    assert!(
        runtime
            .read_verified_range(&file_hash, 0, trusted_payload.len() as u64)
            .await
            .unwrap()
            .is_none(),
        "foreign replacement bytes must never be served under the completed hash"
    );
    let withdrawn = runtime.manifest(job.token).await.unwrap();
    assert!(!withdrawn.completed);
    assert!(withdrawn.final_rehash_pending);
    assert!(withdrawn.payload_fingerprint.is_none());
    assert_eq!(withdrawn.pieces[0].state, Ed2kTransferState::Verified);
    assert_eq!(runtime.shared_catalog_count().await, 0);
    assert_eq!(std::fs::read(&payload_path).unwrap(), foreign_payload);
    assert_eq!(std::fs::read(&original_path).unwrap(), trusted_payload);
}

#[tokio::test]
async fn missing_pending_payload_requires_explicit_restart_before_redownload() {
    let root = unique_test_dir("ed2k-final-rehash-missing");
    let payload = b"authoritative expected payload";
    let file_hash = Ed2kHash::from_bytes(md4(payload));
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let job = super::super::test_support::admit_download_job(
        &runtime,
        file_hash,
        "missing.bin".to_string(),
        payload.len() as u64,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    runtime
        .store_piece_data_unfinalized(job.token, 0, payload)
        .await
        .unwrap();

    let payload_path = runtime.payload_path(job.token.job_id).unwrap();
    std::fs::remove_file(&payload_path).unwrap();

    let before = runtime.manifest(job.token).await.unwrap();
    for _ in 0..2 {
        assert!(runtime.finalize_pending_transfer(job.token).await.is_err());
        assert!(
            !payload_path.exists(),
            "storage failure must not recreate payload automatically"
        );
        assert_eq!(runtime.manifest(job.token).await.unwrap(), before);
    }
    assert!(runtime.stop_download_job(job.token, None).await.unwrap());
    let stopped = runtime
        .metadata
        .download_job(job.token.job_id)
        .unwrap()
        .unwrap();
    let started = runtime
        .metadata
        .start_download_job(stopped.token, &root)
        .unwrap()
        .unwrap();
    assert_ne!(started.token, job.token);
    let restarted = super::super::new_transfer_job(
        started.token,
        file_hash,
        started.display_name,
        payload.len() as u64,
    );
    runtime.ensure_job(&restarted).await.unwrap();
    let reconciled = runtime
        .reconcile_download_storage(restarted.token)
        .await
        .unwrap();
    assert_eq!(reconciled.reset_pieces, 1);
    let manifest = runtime.manifest(restarted.token).await.unwrap();
    assert!(!manifest.final_rehash_pending);
    assert_eq!(manifest.pieces[0].state, Ed2kTransferState::Missing);
    assert!(!manifest.pieces[0].ich_corrupted);
    assert!(
        runtime
            .store_piece_data(job.token, 0, payload)
            .await
            .is_err()
    );
    runtime
        .store_piece_data(restarted.token, 0, payload)
        .await
        .unwrap();
    assert!(runtime.manifest(restarted.token).await.unwrap().completed);
}
