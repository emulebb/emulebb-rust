use emulebb_metadata::{
    MetadataFileUploadDelta, MetadataIndexedFile, MetadataIndexedFileOrigin, MetadataPeerCredit,
    MetadataPeerCreditDelta, MetadataStore,
};

#[test]
fn credit_batch_respects_persisted_secure_ident_pin_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("metadata.db");
    let pinned = "11".repeat(16);
    let legacy = "22".repeat(16);
    let zero_credit = "33".repeat(16);
    let zero_hash = "00".repeat(16);
    let file = "44".repeat(16);
    let key = [9; 80];
    let credit_delta =
        |user_hash: &str, uploaded_bytes, downloaded_bytes, verified| MetadataPeerCreditDelta {
            user_hash: user_hash.into(),
            uploaded_bytes,
            downloaded_bytes,
            verified,
        };

    let mut store = MetadataStore::open(&database).unwrap();
    store
        .upsert_indexed_file(
            &MetadataIndexedFile {
                ed2k_hash: file.clone(),
                name: "Sample.bin".into(),
                size_bytes: 1024,
                content_type: String::new(),
                availability_score: 0,
            },
            MetadataIndexedFileOrigin::LocalShare,
        )
        .unwrap();
    store
        .apply_credit_deltas(&[credit_delta(&pinned, 11, 13, false)], &[])
        .unwrap();
    assert!(store.pin_verified_secure_ident([0x11; 16], &key).unwrap().1);
    drop(store);

    let store = MetadataStore::open(&database).unwrap();
    store
        .apply_credit_deltas(
            &[
                credit_delta(&pinned, 17, 19, false),
                credit_delta(&zero_credit, 0, 0, true),
                credit_delta(&zero_hash, 23, 29, true),
            ],
            &[MetadataFileUploadDelta {
                file_hash: file.clone(),
                uploaded_bytes: 31,
                ..Default::default()
            }],
        )
        .unwrap();
    store
        .apply_credit_deltas(
            &[
                credit_delta(&pinned, 37, 41, true),
                credit_delta(&legacy, 43, 47, false),
            ],
            &[],
        )
        .unwrap();
    drop(store);

    let store = MetadataStore::open(&database).unwrap();
    assert_eq!(
        store.peer_secure_ident_public_key([0x11; 16]).unwrap(),
        Some(key.to_vec())
    );
    assert_eq!(
        store.peer_credit_by_hash(&pinned).unwrap(),
        Some(MetadataPeerCredit {
            user_hash: pinned,
            uploaded_bytes: 38,
            downloaded_bytes: 42,
        })
    );
    assert_eq!(
        store.peer_credit_by_hash(&legacy).unwrap(),
        Some(MetadataPeerCredit {
            user_hash: legacy,
            uploaded_bytes: 43,
            downloaded_bytes: 47,
        })
    );
    assert!(store.peer_credit_by_hash(&zero_credit).unwrap().is_none());
    assert!(store.peer_credit_by_hash(&zero_hash).unwrap().is_none());
    assert_eq!(
        store
            .file_upload_snapshot(&file)
            .unwrap()
            .unwrap()
            .totals
            .uploaded_bytes,
        31
    );
}
