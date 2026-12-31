use super::*;
use crate::config::Ed2kRuntimeConfig;
use emulebb_metadata::{MetadataSharedDirectoryRoot, MetadataStore, MetadataVerifiedLocalContent};
use std::sync::atomic::Ordering;

fn path_evidence(
    path: &std::path::Path,
) -> (
    emulebb_metadata::NativeFileFingerprint,
    Option<emulebb_metadata::NativeFileIdentity>,
) {
    let file = super::super::ingest::open_regular_file_without_follow(path).unwrap();
    let metadata = file.metadata().unwrap();
    let fingerprint =
        super::super::ingest::native_file_fingerprint_from_handle(&file, &metadata).unwrap();
    let evidence = super::super::ingest::native_file_identity_evidence_from_handle(
        &file,
        &metadata,
        &fingerprint,
    )
    .unwrap();
    (fingerprint, evidence.secondary())
}

pub(super) fn persisted_catalog(root: &std::path::Path, count: u128) -> MetadataStore {
    std::fs::create_dir_all(root).unwrap();
    let database_path = root.join("metadata.sqlite");
    let mut metadata = MetadataStore::open(&database_path).unwrap();
    metadata
        .replace_shared_directory_roots(&[MetadataSharedDirectoryRoot {
            path: root.to_path_buf(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        }])
        .unwrap();
    for sequence in 1..=count {
        let file_hash = format!("{sequence:032x}");
        let file_name = format!("catalog-{sequence}.bin");
        let path = root.join(&file_name);
        std::fs::write(&path, vec![sequence as u8; sequence as usize]).unwrap();
        let (fingerprint, secondary_identity) = path_evidence(&path);
        metadata
            .upsert_verified_local_content(&MetadataVerifiedLocalContent {
                secondary_identity,
                file_hash: file_hash.clone(),
                display_name: file_name.clone(),
                file_size: sequence as u64,
                part_size: ED2K_PART_SIZE,
                md4_hashset: vec![file_hash],
                aich_root: Some("00".repeat(20)),
                aich_hashset: vec!["00".repeat(20)],
                path: path.clone(),
                fingerprint: fingerprint.clone(),
                upload_priority: "normal".to_string(),
                auto_upload_priority: false,
                comment: String::new(),
                rating: 0,
            })
            .unwrap();
        assert!(
            metadata
                .admit_local_path_to_root(
                    root,
                    &path,
                    std::path::Path::new(&file_name),
                    &fingerprint
                )
                .unwrap()
        );
    }

    metadata
}

#[tokio::test]
async fn dirty_catalog_admits_a_dense_keyword_in_one_bounded_snapshot() {
    let root = unique_test_dir("dirty-keyword-admission");
    let metadata = persisted_catalog(&root, 150);
    let runtime = Ed2kTransferRuntime::load_or_create_with_metadata_and_config_catalog_mode(
        &root,
        metadata.clone(),
        &Ed2kRuntimeConfig::default(),
        true,
    )
    .unwrap();
    assert_eq!(runtime.hydrate_shared_catalog().await.unwrap(), 150);
    runtime.category_root_dirty.store(true, Ordering::Release);
    let hashes: Vec<_> = (1u128..=150).map(u128::to_be_bytes).collect();
    let admit = |count| {
        runtime.admit_shared_selection(&hashes[..count], true, |i, row| {
            row.is_some_and(|entry| entry.file_size == i as u64 + 1)
        })
    };

    // A busy reader is never a reason to accept the projected catalog.
    let held = runtime
        .share_eligibility
        .try_batch(&hashes[..1])
        .await
        .unwrap()
        .unwrap();
    assert!(admit(hashes.len()).await.unwrap().is_none());
    drop(held);
    runtime.local_mutations.wait_until_idle().await.unwrap();

    // Compare releases of the same registry's work and result leases.
    // The entire keyword packet must cost one eligibility read, like SOURCE.
    let before = runtime.local_mutations.capacity_revision();
    assert_eq!(admit(1).await.unwrap().unwrap(), [true]);
    runtime.local_mutations.wait_until_idle().await.unwrap();
    let single = runtime.local_mutations.capacity_revision();
    assert!(single > before);
    assert_eq!(admit(hashes.len()).await.unwrap().unwrap(), [true; 150]);
    runtime.local_mutations.wait_until_idle().await.unwrap();
    let batch = runtime.local_mutations.capacity_revision();
    assert_eq!(batch - single, single - before);

    // Revalidate a withdrawn sibling even when the catalog still has it.
    assert_eq!(
        metadata
            .set_library_sharing_enabled(&format!("{:032x}", 149), false)
            .unwrap(),
        Some(true)
    );
    let mut expected = [true; 150];
    expected[148] = false;
    assert_eq!(admit(hashes.len()).await.unwrap().unwrap(), expected);
}

#[tokio::test]
async fn progressive_catalog_requires_explicit_initial_hydration() {
    let root = unique_test_dir("progressive-catalog");
    let database_path = root.join("metadata.sqlite");
    let metadata = persisted_catalog(&root, 3);

    let copy_path = root.join("copy-of-catalog-2.bin");
    std::fs::write(&copy_path, [2, 2]).unwrap();
    let mut copy = metadata
        .active_local_content_by_hash(&format!("{:032x}", 2))
        .unwrap()
        .unwrap();
    copy.path = copy_path.clone();
    (copy.fingerprint, copy.secondary_identity) = path_evidence(&copy_path);
    metadata.upsert_verified_local_content(&copy).unwrap();
    assert!(
        metadata
            .admit_local_path_to_root(
                &root,
                &copy_path,
                std::path::Path::new("copy-of-catalog-2.bin"),
                &copy.fingerprint,
            )
            .unwrap()
    );

    // Simulate same-size replacement while the daemon is offline. The second
    // hash has another intact path and must remain publishable through it.
    for sequence in 1..=2u128 {
        let path = root.join(format!("catalog-{sequence}.bin"));
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, vec![9; sequence as usize]).unwrap();
    }
    drop(metadata);
    let metadata = MetadataStore::open(&database_path).unwrap();
    let duplicate_hash = format!("{:032x}", 2);
    let first_sources = metadata
        .first_catalog_rebuild_sources(&[duplicate_hash.as_str()])
        .unwrap();
    assert_eq!(
        first_sources[&duplicate_hash].source_path,
        root.join("catalog-2.bin"),
        "the batched lookup must see the stale preferred path first"
    );

    let first_hash = format!("{:032x}", 1);
    assert_eq!(
        metadata
            .set_library_sharing_enabled(&duplicate_hash, false)
            .unwrap(),
        Some(true)
    );
    let disabled = super::super::transfer_sql::completed_catalog_page_from_metadata_store(
        &metadata,
        Some(&first_hash),
        1,
    )
    .unwrap();
    assert!(disabled.entries.is_empty());
    assert!(disabled.has_more);
    assert_eq!(disabled.cursor.as_deref(), Some(duplicate_hash.as_str()));
    assert_eq!(disabled.candidate_hashes.len(), 1);
    // Inspect the next candidate without admitting it to the verified session.
    let next = metadata
        .active_local_catalog_page(disabled.cursor.as_deref(), 1)
        .unwrap();
    assert_eq!(next[0].entry.file_hash, format!("{:032x}", 3));
    assert!(next[0].source.is_some());
    assert_eq!(
        metadata
            .set_library_sharing_enabled(&duplicate_hash, true)
            .unwrap(),
        Some(true)
    );

    let runtime = Ed2kTransferRuntime::load_or_create_with_metadata_and_config_catalog_mode(
        &root,
        metadata,
        &Ed2kRuntimeConfig::default(),
        true,
    )
    .unwrap();

    assert_eq!(runtime.shared_catalog_count().await, 0);
    assert!(runtime.share_entries().await.unwrap().is_empty());
    assert!(runtime.serving_view(&format!("{:032x}", 1)).await.is_err());
    assert_eq!(
        runtime
            .serving_view(&format!("{:032x}", 2))
            .await
            .unwrap()
            .local_path
            .as_deref(),
        Some(crate::long_path::long_path(&copy_path).as_path())
    );
    let visible = runtime.share_entries().await.unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].display_name, "copy-of-catalog-2.bin");
    assert_eq!(
        runtime
            .hydrate_initial_shared_catalog_page(1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(runtime.shared_catalog_count().await, 0);
    // A concurrent server or Kad check can occupy the single eligibility
    // slot. Busy is not evidence that an independently verified file vanished.
    let held = runtime
        .share_eligibility
        .try_batch(&[[0; 16]])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(runtime.hydrate_shared_catalog().await.unwrap(), 2);
    drop(held);
    assert_eq!(runtime.shared_catalog_count().await, 2);
    let page = runtime
        .query_share_entries(emulebb_metadata::MetadataSharedFileQuery {
            limit: 10,
            count_total: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.total, 2);
    assert_eq!(page.entries.len(), 2);
    let (first, total, has_more) = runtime.share_entries_after(None, 1).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(total, 2);
    assert!(has_more);
    let publish = runtime
        .publish_entries_after(None, 200)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(publish.len(), 2);
    assert_eq!(
        &*runtime
            .publish_entries_after(None, 200)
            .await
            .unwrap()
            .unwrap(),
        &*publish
    );
    let catalog = runtime.shared_catalog();
    let guard = catalog.read().await;
    assert!(
        guard
            .entry_by_hash(&format!("{:032x}", 1).parse().unwrap())
            .is_none()
    );
    assert_eq!(
        guard
            .entry_by_hash(&format!("{:032x}", 2).parse().unwrap())
            .unwrap()
            .display_name,
        "copy-of-catalog-2.bin"
    );
    drop(guard);
    assert_eq!(runtime.hydrate_shared_catalog().await.unwrap(), 0);
    assert_eq!(runtime.refresh_complete_shared_catalog().await.unwrap(), 2);
    let disabled_hash = format!("{:032x}", 3);
    let disabled = disabled_hash.parse::<Ed2kHash>().unwrap();
    let policy_metadata = runtime.metadata.clone();
    let eligibility = runtime.share_eligibility.clone();
    let unrelated = eligibility.begin_mutation(&[[0xff; 16]]).unwrap();
    let snapshot = eligibility.hydration_snapshot().unwrap();
    let checked = super::super::transfer_sql::completed_catalog_page_from_metadata_store(
        &policy_metadata,
        None,
        200,
    )
    .unwrap();
    assert_eq!(checked.entries.len(), 2);
    let mut isolated = super::super::IndexedSharedCatalog::default();
    assert_eq!(
        eligibility
            .publish_hydrated_page(
                &snapshot,
                super::super::catalog::HydrationSource::Local(&checked.candidate_hashes),
                &mut isolated,
                checked.entries.clone()
            )
            .unwrap(),
        Some(2)
    );
    drop(unrelated);
    let checkpoints = std::sync::atomic::AtomicUsize::new(0);
    let rebuilt = runtime
        .rebuild_complete_shared_catalog(move || {
            // The first two checkpoints precede the attempt and its
            // first page. The third runs after that page was verified
            // and before the catalog can be published.
            if checkpoints.fetch_add(1, Ordering::AcqRel) == 2 {
                let _stripe = eligibility.begin_mutation(&[disabled.0]).unwrap();
                policy_metadata
                    .set_library_sharing_enabled(&disabled_hash, false)
                    .unwrap();
            }
            true
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (rebuilt.count, rebuilt.full_passes, rebuilt.repaired_hashes),
        (1, 1, 1)
    );
    // The worker finished before the unshare. Reject the whole stale page
    // even after the mutation guard is gone, leaving the caller's cursor intact.
    let mut stale = super::super::IndexedSharedCatalog::default();
    assert_eq!(
        runtime
            .share_eligibility
            .publish_hydrated_page(
                &snapshot,
                super::super::catalog::HydrationSource::Local(&checked.candidate_hashes),
                &mut stale,
                checked.entries,
            )
            .unwrap(),
        None
    );
    assert!(stale.is_empty());
    let catalog = catalog.read().await;
    assert_eq!(
        catalog
            .entry_by_hash(&duplicate_hash.parse().unwrap())
            .unwrap()
            .display_name,
        "copy-of-catalog-2.bin"
    );
    assert!(catalog.entry_by_hash(&disabled).is_none());
    drop(catalog);
    drop(runtime);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn byte_capped_catalog_pages_advance_past_rejected_candidate_without_skipping() {
    use md4::{Digest, Md4};
    let root = unique_test_dir("catalog-byte-capped-frontiers");
    std::fs::create_dir_all(&root).unwrap();
    let database_path = root.join("metadata.sqlite");
    let mut metadata = MetadataStore::open(&database_path).unwrap();
    metadata
        .replace_shared_directory_roots(&[MetadataSharedDirectoryRoot {
            path: root.to_path_buf(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        }])
        .unwrap();
    let mut files = Vec::new();
    for index in 0..24u8 {
        let payload = [index; 16];
        let hash = hex::encode(Md4::digest(payload));
        let name = format!("candidate-{index}.bin");
        let path = root.join(&name);
        std::fs::write(&path, payload).unwrap();
        let (fingerprint, secondary_identity) = path_evidence(&path);
        metadata
            .upsert_verified_local_content(&MetadataVerifiedLocalContent {
                secondary_identity,
                file_hash: hash.clone(),
                display_name: name.clone(),
                file_size: payload.len() as u64,
                part_size: ED2K_PART_SIZE,
                md4_hashset: Vec::new(),
                aich_root: None,
                aich_hashset: Vec::new(),
                path: path.clone(),
                fingerprint: fingerprint.clone(),
                upload_priority: "normal".into(),
                auto_upload_priority: false,
                comment: "c".repeat(65_536),
                rating: 0,
            })
            .unwrap();
        assert!(
            metadata
                .admit_local_path_to_root(&root, &path, std::path::Path::new(&name), &fingerprint)
                .unwrap()
        );
        files.push((hash, path, fingerprint));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    drop(metadata);
    // Keep the stale row as the first lexical candidate, but never renew its
    // session verification; the cursor must pass it despite no publication.
    std::fs::remove_file(&files[0].1).unwrap();
    std::fs::write(&files[0].1, [0xff; 16]).unwrap();
    let metadata = MetadataStore::open(&database_path).unwrap();
    assert!(
        metadata
            .completed_transfer_catalog_entries_after(None, 200)
            .unwrap()
            .is_empty()
    );
    let short = metadata.active_local_catalog_page(None, 200).unwrap();
    assert!(!short.is_empty() && short.len() < files.len() - 1);
    drop(short);
    let mut after = None;
    let mut hashes = Vec::new();
    let mut exhausted = false;
    for _ in 0..=files.len() {
        let page = super::super::transfer_sql::completed_catalog_page_from_metadata_store(
            &metadata,
            after.as_deref(),
            200,
        )
        .unwrap();
        hashes.extend(page.entries.into_iter().map(|entry| entry.file_hash));
        if !page.has_more {
            exhausted = true;
            break;
        }
        assert!(
            page.cursor > after,
            "even a rejected candidate must advance"
        );
        after = page.cursor;
    }
    assert!(
        exhausted,
        "bounded traversal must reach the final empty page"
    );
    assert_eq!(
        hashes,
        files[1..]
            .iter()
            .map(|file| file.0.clone())
            .collect::<Vec<_>>()
    );
    let runtime = Ed2kTransferRuntime::load_or_create_with_metadata(&root, metadata).unwrap();
    assert_eq!(runtime.shared_catalog_count().await, files.len() - 1);
    let generation = runtime.shared_catalog_generation.load(Ordering::Acquire);
    let checkpoints = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let worker_checkpoints = std::sync::Arc::clone(&checkpoints);
    assert_eq!(
        runtime
            .refresh_complete_shared_catalog_while(move || {
                worker_checkpoints.fetch_add(1, Ordering::AcqRel) < 3
            })
            .await
            .unwrap(),
        None
    );
    assert!(checkpoints.load(Ordering::Acquire) > 1);
    assert_eq!(runtime.shared_catalog_count().await, files.len() - 1);
    assert_eq!(
        runtime.shared_catalog_generation.load(Ordering::Acquire),
        generation
    );
    assert_eq!(
        runtime.refresh_complete_shared_catalog().await.unwrap(),
        files.len() - 1
    );
    let catalog = runtime.shared_catalog();
    let catalog = catalog.read().await;
    assert!(
        catalog
            .entry_by_hash(&files[0].0.parse().unwrap())
            .is_none()
    );
    assert_eq!(catalog.len(), files.len() - 1);
}
