//! Validation at the stock-import and native hashing boundary uses one geometry.
use super::{
    ED2K_EMBLOCK_SIZE,
    hashset::{
        aich_part_specs_for_size, build_aich_block_tree_root,
        reconstruct_aich_root_from_part_hashes,
    },
};
use anyhow::{Result, ensure};

/// Validate packed, ordered leaves against a trusted master without payload I/O.
/// Returns part roots (also the sole root for a one-part file).
pub fn validate_aich_recovery_set(
    size: u64,
    master: [u8; 20],
    parts: &[Vec<u8>],
) -> Result<Vec<[u8; 20]>> {
    let (actual, roots) = recovery_roots(size, parts)?;
    ensure!(
        actual == master,
        "recovery leaves do not reconstruct AICH master"
    );
    Ok(roots)
}

pub(super) fn recovery_roots(size: u64, parts: &[Vec<u8>]) -> Result<([u8; 20], Vec<[u8; 20]>)> {
    ensure!(
        size > 0 && size <= 0x4000000000,
        "invalid recovery file size"
    );
    let specs = aich_part_specs_for_size(size)?;
    ensure!(parts.len() == specs.len(), "incomplete recovery set");
    let mut roots = Vec::with_capacity(specs.len());
    for (spec, packed) in specs.iter().zip(parts) {
        ensure!(
            packed.len() as u64 == spec.size.div_ceil(ED2K_EMBLOCK_SIZE) * 20,
            "invalid recovery block count"
        );
        let (leaves, _) = packed.as_chunks::<20>();
        roots.push(build_aich_block_tree_root(
            spec.size,
            spec.is_left_branch,
            leaves,
            0,
        )?);
    }
    let actual = if roots.len() == 1 {
        roots[0]
    } else {
        reconstruct_aich_root_from_part_hashes(size, &roots)?
    };
    Ok((actual, roots))
}

#[cfg(test)]
mod tests {
    use super::super::{
        ED2K_PART_SIZE, aich_recovery::AichRecoveryHashSet,
        hashset::build_md4_and_aich_hashsets_from_reader_with_progress,
    };
    use super::*;

    #[tokio::test]
    async fn optional_cache_conflicts_do_not_undo_ingest_or_download_completion() {
        use super::super::Ed2kTransferRuntime;
        let root = crate::paths::unique_test_dir("aich-optional-cache-conflict");
        std::fs::create_dir_all(&root).unwrap();
        let payload = vec![0x6d; 184_321];
        let hashes = build_md4_and_aich_hashsets_from_reader_with_progress(
            &mut payload.as_slice(),
            payload.len() as u64,
            None,
            None,
        )
        .unwrap();
        let master = hashes.aich_hashset.master_hash;
        // Seed corrupt but structurally valid cache bytes to force a write
        // conflict after successful payload verification in both workflows.
        let native = Ed2kTransferRuntime::load_or_create(&root.join("native")).unwrap();
        native
            .metadata
            .store_aich_recovery_set(
                &hex::encode(master),
                payload.len() as u64,
                &[vec![0; 40]],
                &[master],
            )
            .unwrap();
        let source = root.join("Sample.bin");
        std::fs::write(&source, &payload).unwrap();
        let summary = native
            .ingest_local_file(&source, "Sample.bin")
            .await
            .unwrap();
        super::super::test_support::admit_local_share(&native, &root, &source).await;
        assert!(
            native
                .serving_view(&summary.file_hash)
                .await
                .unwrap()
                .completed
        );
        assert!(
            native
                .create_aich_recovery_data(&hashes.file_hash, 0, master)
                .await
                .unwrap()
                .is_none()
        );

        let download_root = root.join("download");
        let runtime = Ed2kTransferRuntime::load_or_create(&download_root).unwrap();
        runtime
            .metadata
            .store_aich_recovery_set(
                &hex::encode(master),
                payload.len() as u64,
                &[vec![0; 40]],
                &[master],
            )
            .unwrap();
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            hashes.file_hash,
            "Sample.bin".to_string(),
            payload.len() as u64,
        );
        runtime.ensure_job(&job).await.unwrap();
        runtime
            .store_md4_hashset(job.token, Vec::new())
            .await
            .unwrap();
        runtime
            .store_piece_data_unfinalized(job.token, 0, &payload)
            .await
            .unwrap();
        assert!(runtime.finalize_pending_transfer(job.token).await.unwrap());
        drop(runtime);
        let restarted = Ed2kTransferRuntime::load_or_create(&download_root).unwrap();
        let manifest = restarted.manifest(job.token).await.unwrap();
        assert!(manifest.completed);
        assert!(!manifest.final_rehash_pending);
    }

    #[test]
    fn recovery_framing_switches_at_exact_32bit_file_size_boundary() {
        let normal_max = u64::from(u32::MAX);
        for (size, use_32bit) in [(normal_max, false), (normal_max + 1, true)] {
            let packed_parts = (0..size.div_ceil(ED2K_PART_SIZE))
                .map(|index| {
                    let part_size = (size - index * ED2K_PART_SIZE).min(ED2K_PART_SIZE);
                    let leaf_count =
                        usize::try_from(part_size.div_ceil(ED2K_EMBLOCK_SIZE)).unwrap();
                    vec![0x59; leaf_count * 20]
                })
                .collect::<Vec<_>>();
            let (master, roots) = recovery_roots(size, &packed_parts).unwrap();
            for index in [0, packed_parts.len() - 1] {
                let part = u16::try_from(index).unwrap();
                let packed = &packed_parts[index];
                let mut cached =
                    AichRecoveryHashSet::from_cached_part(size, master, &roots, part, packed)
                        .unwrap();
                let body = cached.create_part_recovery_data(u64::from(part)).unwrap();
                let count = if use_32bit {
                    assert_eq!(&body[..2], &[0, 0]);
                    u16::from_le_bytes(body[2..4].try_into().unwrap())
                } else {
                    assert_eq!(&body[body.len() - 2..], &[0, 0]);
                    u16::from_le_bytes(body[..2].try_into().unwrap())
                };
                assert!(count > 0);
                assert_eq!(
                    body.len(),
                    4 + usize::from(count) * if use_32bit { 24 } else { 22 }
                );
                let leaves = super::super::aich_recovery::trusted_part_block_hashes_from_recovery(
                    size,
                    master,
                    u64::from(part),
                    &body,
                )
                .unwrap();
                let (expected, remainder) = packed.as_chunks::<20>();
                assert!(remainder.is_empty());
                assert_eq!(leaves.as_slice(), expected);
            }
        }
    }

    #[test]
    fn cached_proofs_match_full_payload_tree_at_boundaries() {
        for size in [184_321, 9_728_000, 9_728_001, 19_456_123] {
            let data = vec![0x5a; size];
            let hashed = build_md4_and_aich_hashsets_from_reader_with_progress(
                &mut data.as_slice(),
                size as u64,
                None,
                None,
            )
            .unwrap();
            let master = hashed.aich_hashset.master_hash;
            let roots =
                validate_aich_recovery_set(size as u64, master, &hashed.recovery_parts).unwrap();
            let mut full = AichRecoveryHashSet::new(size as u64);
            full.build_from_data(&data).unwrap();
            for (index, packed) in hashed.recovery_parts.iter().enumerate() {
                if size as u64 - index as u64 * ED2K_PART_SIZE <= ED2K_EMBLOCK_SIZE {
                    continue;
                }
                let mut cached = AichRecoveryHashSet::from_cached_part(
                    size as u64,
                    master,
                    &roots,
                    index as u16,
                    packed,
                )
                .unwrap();
                assert_eq!(
                    cached.create_part_recovery_data(index as u64).unwrap(),
                    full.create_part_recovery_data(index as u64).unwrap()
                );
            }
            let mut corrupt = hashed.recovery_parts;
            corrupt[0][0] ^= 1;
            assert!(validate_aich_recovery_set(size as u64, master, &corrupt).is_err());
            corrupt[0].pop();
            assert!(validate_aich_recovery_set(size as u64, master, &corrupt).is_err());
        }
    }
}
