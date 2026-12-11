use super::*;
use crate::search_store::tests::{event, fields, lifecycle, name_vote, project, sample_search};
use crate::{MetadataSearchProjection, MetadataStore};

#[test]
fn reported_source_counts_keep_pairs_from_the_same_session_and_observation() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("search.sqlite");
    let store = MetadataStore::open(&path).unwrap();
    let session = store.create_search(&sample_search()).unwrap();
    let other = store.create_search(&sample_search()).unwrap();
    let ingest = |session, name: &str, words: (Option<u32>, Option<u32>), at| {
        let mut evidence = event(Some(32), name);
        evidence.metadata.source_count = words.0;
        evidence.metadata.complete_source_count = words.1;
        evidence.observed_at_s = at;
        store
            .ingest_search_observations(
                &[evidence],
                &MetadataSearchProjection {
                    session_id: session,
                    fields: vec![fields()],
                    name_votes: vec![name_vote(name)],
                },
            )
            .unwrap()
            .unwrap()
            .claim_id
    };
    let claim = ingest(session, "sample.bin", (Some(10), None), 100);
    let read = |session| {
        store
            .search_result_header(session, claim)
            .unwrap()
            .unwrap()
            .reported_source_counts
            .map(|counts| (counts.complete_sources, counts.partial_sources))
    };
    ingest(other, "sample.bin", (Some(8), Some(2)), 101);
    ingest(session, "sample.bin", (None, Some(8)), 102);
    ingest(session, "sample.bin", (Some(2), Some(8)), 103);
    assert_eq!(read(session), None);
    assert_eq!(read(other), Some((2, 6)));
    ingest(session, "sample.bin", (Some(0), Some(0)), 104);
    assert_eq!(read(session), Some((0, 0)));
    ingest(session, "sample.bin", (Some(4), Some(1)), 105);
    let crate::MetadataSortedSearchResults::Page(page) = store
        .search_results_page(&crate::MetadataSearchResultsQuery {
            session_id: session,
            after_claim_id: None,
            sort: crate::MetadataSearchResultSort::Name,
            order: crate::MetadataSearchSortOrder::Asc,
            limit: 10,
        })
        .unwrap()
    else {
        panic!("expected a results page");
    };
    let pair = page.items[0].reported_source_counts.unwrap();
    assert_eq!((pair.complete_sources, pair.partial_sources), (1, 3));
    assert_eq!(read(session), Some((1, 3)));
    ingest(session, "sample.bin", (Some(0), Some(0)), 106);
    assert_eq!(read(session), Some((0, 0)));
    for offset in 0..40 {
        ingest(
            session,
            &format!("partial-{offset}.bin"),
            (Some(10), None),
            107 + offset,
        );
    }
    assert_eq!(read(session), Some((0, 0)));
    ingest(session, "sample.bin", (Some(9), Some(4)), 103);
    assert_eq!(read(session), Some((0, 0)));
    ingest(session, "sample.bin", (Some(4), Some(1)), 150);
    assert_eq!(read(session), Some((1, 3)));
    ingest(other, "sample.bin", (Some(9), Some(4)), 151);
    assert_eq!(read(session), Some((1, 3)));
    assert_eq!(read(other), Some((4, 5)));

    assert!(store.delete_search(session).unwrap());
    assert_eq!(
        store.table_count("search_result_source_evidence").unwrap(),
        1
    );
    assert_eq!(read(other), Some((4, 5)));
    drop(store);
    let reopened = MetadataStore::open(path).unwrap();
    let pair = reopened
        .search_result_header(other, claim)
        .unwrap()
        .unwrap()
        .reported_source_counts
        .unwrap();
    assert_eq!((pair.complete_sources, pair.partial_sources), (4, 5));
}

#[test]
fn job_and_cancellation_evidence_respect_claim_size_and_job_order() {
    let store = MetadataStore::in_memory().unwrap();
    let session = store.create_search(&sample_search()).unwrap();
    let small = project(&store, session, Some(32), "sample.bin");
    let large = project(&store, session, Some(64), "sample.bin");
    let unknown = project(&store, session, None, "sample.bin");
    let add = |size| {
        store
            .admit_download_job(&crate::DownloadJobRequest {
                file_hash: "42".repeat(16),
                display_name: "sample.bin".into(),
                expected_size_bytes: Some(size),
                category_id: None,
                intent: crate::DownloadIntent::Stopped,
                piece_size: 1024,
            })
            .unwrap()
            .job
            .token
            .job_id
    };
    let older = add(32);
    assert!(store.remove_download_job(older).unwrap());
    let newer = add(64);
    assert!(store.remove_download_job(newer).unwrap());
    let active = add(32);
    {
        let conn = store.connection().unwrap();
        conn.execute(
            "UPDATE download_job_outcomes SET outcome_at_s=2 WHERE job_id=?1",
            [older],
        )
        .unwrap();
        conn.execute(
            "UPDATE download_job_outcomes SET outcome_at_s=1 WHERE job_id=?1",
            [newer],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO download_job_outcomes(job_id,ed2k_hash,outcome,outcome_at_s)
                 VALUES(NULL,zeroblob(16),'cancelled',0)",
                []
            )
            .is_err()
        );
    }
    let read = |claim| {
        store
            .search_result_header(session, claim)
            .unwrap()
            .unwrap()
            .local
    };
    let small = read(small);
    assert_eq!(small.last_cancellation, Some((older, 2)));
    assert_eq!(small.download_id, Some(active));
    let large = read(large);
    assert_eq!(large.last_cancellation, Some((newer, 1)));
    assert_eq!(large.download_id, None);
    assert_eq!(read(unknown).last_cancellation, Some((newer, 1)));
}

#[test]
fn cancellation_aich_compatibility_survives_job_retirement_and_reopen() {
    use crate::{
        DownloadAdmissionEvidence, DownloadAichClaim, DownloadAvailabilityAdmission,
        LocalContentAvailability,
    };
    use std::sync::atomic::AtomicU64;

    let profile = tempfile::tempdir().unwrap();
    let path = profile.path().join("search.sqlite");
    let store = MetadataStore::open(&path).unwrap();
    let root_epoch = AtomicU64::new(0);
    let root_a = [0x12; 20];
    let root_b = [0x34; 20];
    let cancel = |size, root: Option<[u8; 20]>| {
        let job_id = store
            .admit_available_download_job(
                &crate::DownloadJobRequest {
                    file_hash: "42".repeat(16),
                    display_name: "sample.bin".into(),
                    expected_size_bytes: size,
                    category_id: None,
                    intent: crate::DownloadIntent::Stopped,
                    piece_size: 1024,
                },
                DownloadAvailabilityAdmission {
                    cut: &store.capture_download_availability().unwrap(),
                    availability: LocalContentAvailability::ConfirmedAbsent,
                    redownload: false,
                    evidence: &DownloadAdmissionEvidence {
                        aich_claim: root.map(DownloadAichClaim::OperatorLink),
                        ..Default::default()
                    },
                    root_epoch: (&root_epoch, 0),
                },
            )
            .unwrap()
            .job
            .token
            .job_id;
        assert!(store.remove_download_job(job_id).unwrap());
        let cleanup = store
            .removed_download_cleanup_snapshot(job_id)
            .unwrap()
            .unwrap();
        assert!(store.finalize_transfer_retirement(job_id).unwrap());
        assert!(store.finalize_removed_download_job(cleanup.token).unwrap());
        assert!(store.download_job(job_id).unwrap().is_none());
        job_id
    };
    let exact_a = cancel(Some(32), Some(root_a));
    let exact_b = cancel(Some(32), Some(root_b));
    let other_size_a = cancel(Some(64), Some(root_a));
    let unknown = cancel(None, None);
    let newest_b = cancel(Some(64), Some(root_b));

    let searches = [
        (Some(32), Some(root_a), unknown),
        (Some(32), Some(root_b), unknown),
        (Some(32), None, unknown),
        (Some(64), Some(root_a), unknown),
        (Some(64), Some(root_b), newest_b),
        (None, Some(root_a), unknown),
        (None, Some(root_b), newest_b),
        (None, None, newest_b),
    ]
    .map(|(size, root, expected)| {
        let session = store.create_search(&sample_search()).unwrap();
        let mut evidence = event(size, "sample.bin");
        evidence.metadata.aich_root = root;
        let mut presentation = fields();
        presentation.aich_hash = root.map_or_else(String::new, |root| {
            data_encoding::BASE32_NOPAD.encode(&root)
        });
        let claim = store
            .ingest_search_observations(
                &[evidence],
                &MetadataSearchProjection {
                    session_id: session,
                    fields: vec![presentation],
                    name_votes: vec![name_vote("sample.bin")],
                },
            )
            .unwrap()
            .unwrap()
            .claim_id;
        (session, claim, expected)
    });
    drop(store);

    let reopened = MetadataStore::open(path).unwrap();
    for (session, claim, expected) in searches {
        let result = reopened
            .search_result_header(session, claim)
            .unwrap()
            .unwrap();
        assert_eq!(result.local.download_id, None);
        assert_eq!(
            result.local.last_cancellation.map(|(job_id, _)| job_id),
            Some(expected)
        );
    }
    let conn = reopened.connection().unwrap();
    for (id, root) in [
        (exact_a, Some(root_a)),
        (exact_b, Some(root_b)),
        (other_size_a, Some(root_a)),
        (unknown, None),
        (newest_b, Some(root_b)),
    ] {
        let stored: Option<Vec<u8>> = conn
            .query_row(
                "SELECT cancelled_aich_root FROM download_job_outcomes WHERE job_id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored.as_deref(), root.as_ref().map(<[u8; 20]>::as_slice));
    }
}

#[test]
fn local_search_evidence_distinguishes_unshared_verified_copies_and_conflicts() {
    let store = MetadataStore::in_memory().unwrap();
    let session = store.create_search(&sample_search()).unwrap();
    let claim = project(&store, session, Some(32), "sample.bin");
    let conflicting = project(&store, session, Some(33), "sample.bin");
    let request = crate::DownloadJobRequest {
        file_hash: "42".repeat(16),
        display_name: "sample.bin".into(),
        expected_size_bytes: Some(32),
        category_id: None,
        intent: crate::DownloadIntent::Stopped,
        piece_size: 1024,
    };
    let job = store.admit_download_job(&request).unwrap().job.token.job_id;
    // A local catalog read relies on this session's already admitted fingerprint.
    let path = {
        let mut conn = store.connection().unwrap();
        let tx = conn.transaction().unwrap();
        let path =
            crate::store::upsert_local_path(&tx, &std::env::temp_dir().join("sample.bin")).unwrap();
        tx.execute(
            "UPDATE known_files SET size_bytes=32 WHERE ed2k_hash=?1",
            [vec![0x42_u8; 16]],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO local_file_instances(path_id,known_file_id,size_bytes,native_identity,verified_fingerprint,verified_at_s)
             SELECT ?1,id,32,x'01',x'02',0 FROM known_files WHERE ed2k_hash=?2",
            params![path, vec![0x42_u8; 16]],
        ).unwrap();
        tx.execute(
            "INSERT INTO temp.session_verified_local_paths VALUES (?1,x'02')",
            [path],
        )
        .unwrap();
        tx.commit().unwrap();
        path
    };
    let evidence = |id| {
        store
            .search_result_header(session, id)
            .unwrap()
            .unwrap()
            .local
    };
    let current = evidence(claim);
    assert!(current.in_library && current.on_disk && !current.shared);
    assert_eq!(current.download_id, Some(job));
    assert_eq!(evidence(conflicting), Default::default());
    store
        .connection()
        .unwrap()
        .execute(
            "DELETE FROM temp.session_verified_local_paths WHERE path_id=?1",
            [path],
        )
        .unwrap();
    assert!(!evidence(claim).on_disk);
    assert!(evidence(claim).in_library);
}

#[test]
fn stored_counts_track_claim_membership_without_counting_packets_or_overwriting_headers() {
    let store = MetadataStore::in_memory().unwrap();
    let first = store.create_search(&sample_search()).unwrap();
    let second = store.create_search(&sample_search()).unwrap();
    let claim = project(&store, first, None, "sample.bin");
    project(&store, first, None, "sample.bin");
    project(&store, first, Some(0), "sample.bin");
    project(&store, first, Some(u64::MAX), "sample.bin");
    store
        .transition_search(first, &lifecycle(&sample_search()), &[])
        .unwrap();
    assert_eq!(store.search_header(first).unwrap().unwrap().result_count, 3);
    store
        .connection()
        .unwrap()
        .execute(
            "DELETE FROM search_results WHERE session_id=?1 AND claim_id=?2",
            params![first, claim],
        )
        .unwrap();
    assert_eq!(store.search_header(first).unwrap().unwrap().result_count, 2);
    project(&store, second, None, "sample.bin");
    assert_eq!(
        store.search_header(second).unwrap().unwrap().result_count,
        1
    );
    store
        .connection()
        .unwrap()
        .execute(
            "DELETE FROM search_results WHERE session_id=?1 AND claim_id=?2",
            params![second, claim],
        )
        .unwrap();
    assert_eq!(
        store.search_header(second).unwrap().unwrap().result_count,
        0
    );
    store.delete_search(first).unwrap();
    assert!(store.search_header(first).unwrap().is_none());
    assert_eq!(store.table_count("content_claims").unwrap(), 3);
    store.clear_searches().unwrap();
    assert!(
        store
            .search_headers_page(None, 200)
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn pages_preserve_full_width_keys_and_unknown_zero_and_unsigned_claim_sizes() {
    let store = MetadataStore::in_memory().unwrap();
    let first = store.create_search(&sample_search()).unwrap();
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE sqlite_sequence SET seq=9007199254740992 WHERE name='search_sessions'",
            [],
        )
        .unwrap();
    let last = store.create_search(&sample_search()).unwrap();
    assert_eq!(last, 9_007_199_254_740_993);
    let page = store.search_headers_page(None, 1).unwrap();
    assert_eq!(page.items[0].id, last);
    assert!(page.has_more);
    store.delete_search(last).unwrap();
    let page = store.search_headers_page(Some(last), 1).unwrap();
    assert_eq!(page.items[0].id, first);
    assert!(!page.has_more);
    for size in [None, Some(0), Some(u64::MAX)] {
        project(&store, first, size, "sample.bin");
    }
    let page = store
        .search_result_headers_page(first, 0, 2)
        .unwrap()
        .unwrap();
    assert_eq!(
        page.items.iter().map(|v| v.size_bytes).collect::<Vec<_>>(),
        [None, Some(0)]
    );
    assert!(page.has_more);
    let after = page.items.last().unwrap().claim_id;
    let page = store
        .search_result_headers_page(first, after, 2)
        .unwrap()
        .unwrap();
    assert_eq!(page.items[0].size_bytes, Some(u64::MAX));
    assert!(!page.has_more);
    assert!(
        store
            .search_result_headers_page(last, 0, 2)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .search_result_header(last, page.items[0].claim_id)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .search_result_headers_page(first, i64::MAX, 2)
            .unwrap()
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn provenance_pages_keep_session_accounting_distinct_from_global_occurrences() {
    let store = MetadataStore::in_memory().unwrap();
    let first = store.create_search(&sample_search()).unwrap();
    let second = store.create_search(&sample_search()).unwrap();
    let claim = project(&store, first, Some(12), "sample.bin");
    project(&store, first, Some(12), "sample.bin");
    project(&store, second, Some(12), "sample.bin");
    project(&store, first, Some(12), "alternative.bin");
    let page = store
        .search_result_observations_page(first, claim, 0, 1)
        .unwrap()
        .unwrap();
    assert!(page.has_more);
    let item = &page.items[0];
    assert_eq!(item.observation_count, 2);
    assert_eq!(item.observation.receipt.observation_count, 3);
    let after = item.observation.receipt.observation_id;
    let page = store
        .search_result_observations_page(first, claim, after, 200)
        .unwrap()
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].observation_count, 1);
    assert!(!page.has_more);
    assert!(
        store
            .search_result_observations_page(first, claim + 1, 0, 1)
            .unwrap()
            .is_none()
    );
    store.delete_search(first).unwrap();
    assert!(
        store
            .search_result_observations_page(first, claim, 0, 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.search_header(second).unwrap().unwrap().result_count,
        1
    );
}

#[test]
fn byte_bounds_stop_before_materializing_the_next_large_row_and_allow_continuation() {
    let store = MetadataStore::in_memory().unwrap();
    let id = store.create_search(&sample_search()).unwrap();
    let mut claim = 0;
    for index in 0..12 {
        let name = format!("{index:02}{}", "x".repeat(7500));
        claim = project(&store, id, Some(12), &name);
    }
    let page = store
        .search_result_observations_page(id, claim, 0, 200)
        .unwrap()
        .unwrap();
    assert!(!page.items.is_empty());
    assert!(page.items.len() < 12);
    assert!(page.has_more);
    let mut count = page.items.len();
    let mut after = page
        .items
        .last()
        .unwrap()
        .observation
        .receipt
        .observation_id;
    loop {
        let page = store
            .search_result_observations_page(id, claim, after, 200)
            .unwrap()
            .unwrap();
        count += page.items.len();
        if !page.has_more {
            break;
        }
        after = page
            .items
            .last()
            .unwrap()
            .observation
            .receipt
            .observation_id;
    }
    assert_eq!(count, 12);
    let mut large = sample_search();
    large.spec.query = "x".repeat(3000);
    large.normalized_query.clone_from(&large.spec.query);
    for _ in 0..12 {
        store.create_search(&large).unwrap();
    }
    let page = store.search_headers_page(None, 200).unwrap();
    assert!(page.has_more && !page.items.is_empty() && page.items.len() < 12);
    assert!(store.search_headers_page(None, 0).is_err());
    assert!(store.search_headers_page(Some(0), 1).is_err());
    assert!(store.search_result_headers_page(id, 0, 201).is_err());
}

#[test]
fn count_trigger_failure_rolls_back_corpus_and_membership_atomically() {
    let store = MetadataStore::in_memory().unwrap();
    let id = store.create_search(&sample_search()).unwrap();
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE search_sessions SET result_count=9223372036854775807 WHERE id=?1",
            [id],
        )
        .unwrap();
    assert!(
        store
            .ingest_search_observations(
                &[event(Some(12), "sample.bin")],
                &MetadataSearchProjection {
                    session_id: id,
                    fields: vec![fields()],
                    name_votes: vec![name_vote("sample.bin")]
                }
            )
            .is_err()
    );
    assert_eq!(store.table_count("content_claims").unwrap(), 0);
    assert_eq!(store.table_count("search_results").unwrap(), 0);
}

#[test]
fn late_pages_seek_indexes_with_one_hundred_thousand_sessions_results_and_variants() {
    let store = MetadataStore::in_memory().unwrap();
    store.connection().unwrap().execute_batch("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100000)
        INSERT INTO search_sessions(id,query,normalized_query,requested_method,status,created_at_s,updated_at_s,completed_at_s)
        SELECT i,'sample','sample','server','completed',1,1,1 FROM n;
        WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100000)
        INSERT INTO content_claims(id,ed2k_hash,size_bytes,first_seen_at_s,last_seen_at_s)
        SELECT i,zeroblob(16),CAST(printf('%08d',i) AS BLOB),1,1 FROM n;
        INSERT INTO search_results(session_id,claim_id,size_sort_key,ed2k_hash,name,ed2k_source_count,ed2k_complete_source_count,source_client_id,source_client_port,
            file_type,media_artist,media_album,media_title,media_length_seconds,media_bitrate_kbps,media_codec,rating,aich_root,complete,directory)
        SELECT 100000,id,size_sort_key,ed2k_hash,'sample.bin',1,0,NULL,NULL,'pro','','','',0,0,'',0,NULL,0,'' FROM content_claims;
        WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100000)
        INSERT INTO content_claim_observations(id,claim_id,fingerprint,origin,first_seen_at_s,last_seen_at_s,observation_count,name)
        SELECT i,1,CAST(printf('%032d',i) AS BLOB),'server',1,1,1,'sample.bin' FROM n;
        INSERT INTO search_result_observations(session_id,claim_id,observation_id,first_seen_at_s,last_seen_at_s,observation_count)
        SELECT 100000,1,id,1,1,1 FROM content_claim_observations;").unwrap();
    assert_eq!(
        store.search_header(100000).unwrap().unwrap().result_count,
        100000
    );
    assert_eq!(
        store
            .search_headers_page(Some(10), 5)
            .unwrap()
            .items
            .iter()
            .map(|v| v.id)
            .collect::<Vec<_>>(),
        [9, 8, 7, 6, 5]
    );
    assert_eq!(
        store
            .search_result_headers_page(100000, 99990, 5)
            .unwrap()
            .unwrap()
            .items
            .iter()
            .map(|v| v.claim_id)
            .collect::<Vec<_>>(),
        [99991, 99992, 99993, 99994, 99995]
    );
    assert_eq!(
        store
            .search_result_observations_page(100000, 1, 99990, 5)
            .unwrap()
            .unwrap()
            .items
            .len(),
        5
    );
    let conn = store.connection().unwrap();
    for (sql, parameters) in [
        (header_sql(true), vec![9, 6]),
        (result_sql(true), vec![100000, 99990, 6]),
        (observation_sql(), vec![100000, 1, 99990, 6]),
    ] {
        let mut statement = conn.prepare(&sql).unwrap();
        let ids = statement
            .query_map(rusqlite::params_from_iter(parameters), |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(ids.len(), 6);
        assert_eq!(
            statement.get_status(rusqlite::StatementStatus::FullscanStep),
            0,
            "{sql}"
        );
        assert_eq!(
            statement.get_status(rusqlite::StatementStatus::Sort),
            0,
            "{sql}"
        );
        assert!(
            statement.get_status(rusqlite::StatementStatus::VmStep) < 1000,
            "{sql}"
        );
    }
    let mut note_seek = conn.prepare(&note_observation_sql()).unwrap();
    assert!(!note_seek.exists([1, 0, 6]).unwrap());
    assert_eq!(
        note_seek.get_status(rusqlite::StatementStatus::FullscanStep),
        0
    );
    assert_eq!(note_seek.get_status(rusqlite::StatementStatus::Sort), 0);
    assert!(note_seek.get_status(rusqlite::StatementStatus::VmStep) < 1000);

    let mut delete = conn
        .prepare("DELETE FROM search_sessions WHERE id=1")
        .unwrap();
    assert_eq!(delete.execute([]).unwrap(), 1);
    assert_eq!(
        delete.get_status(rusqlite::StatementStatus::FullscanStep),
        0
    );
    assert!(delete.get_status(rusqlite::StatementStatus::VmStep) < 1000);
}

#[test]
fn result_summary_can_combine_independently_bounded_packet_fields() {
    let store = MetadataStore::in_memory().unwrap();
    let id = store.create_search(&sample_search()).unwrap();
    let long = "x".repeat(5000);
    let mut claim = 0;
    for index in 0..7 {
        let mut aggregate = fields();
        aggregate.file_type.clear();
        aggregate.aich_hash.clear();
        let mut packet = event(Some(12), &long);
        match index {
            0 => {
                packet.metadata.name = Some(long.clone());
            }
            1 => {
                packet.metadata.file_type = Some(long.clone());
                aggregate.file_type.clone_from(&long);
            }
            2 => {
                packet.metadata.media_artist = Some(long.clone());
                aggregate.media_artist.clone_from(&long);
            }
            3 => {
                packet.metadata.media_album = Some(long.clone());
                aggregate.media_album.clone_from(&long);
            }
            4 => {
                packet.metadata.media_title = Some(long.clone());
                aggregate.media_title.clone_from(&long);
            }
            5 => {
                packet.metadata.media_codec = Some(long.clone());
                aggregate.media_codec.clone_from(&long);
            }
            _ => {
                packet.metadata.directory = Some(long.clone());
                aggregate.directory.clone_from(&long);
            }
        }
        claim = store
            .ingest_search_observations(
                &[packet],
                &MetadataSearchProjection {
                    session_id: id,
                    fields: vec![aggregate.clone()],
                    name_votes: vec![name_vote(&long)],
                },
            )
            .unwrap()
            .unwrap()
            .claim_id;
    }
    let page = store
        .search_result_headers_page(id, 0, 100)
        .unwrap()
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert!(!page.has_more);
    let stored = store
        .search_result_header(id, claim)
        .unwrap()
        .unwrap()
        .summary;
    assert_eq!(page.items[0].summary, stored);
    for text in [
        &stored.name,
        &stored.file_type,
        &stored.media_artist,
        &stored.media_album,
        &stored.media_title,
        &stored.media_codec,
        &stored.directory,
    ] {
        assert_eq!(text, &long);
    }
    let seed = store.search_download_seed(id, claim).unwrap().unwrap();
    assert_eq!(seed.name, long);
    assert_eq!(seed.size_bytes, Some(12));
    assert!(!seed.observations.is_empty());
    assert!(seed.observations.len() < 7);
}
