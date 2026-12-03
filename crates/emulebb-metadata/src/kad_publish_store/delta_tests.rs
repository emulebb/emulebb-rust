use super::*;
use crate::MetadataStore;

#[test]
fn kad_publish_delta_retries_a_source_move_before_reusing_its_old_key() {
    let store = MetadataStore::in_memory().unwrap();
    let original = MetadataKadSourcePublish {
        target_node_id: "22222222222222222222222222222222".to_string(),
        publisher_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        file_hash: "99999999999999999999999999999999".to_string(),
        source_ip: "192.0.2.44".to_string(),
        source_tcp_port: 4662,
        source_udp_port: 4672,
        raw_tags: Vec::new(),
        load: None,
        observed_at_s: 10,
    };
    store
        .apply_kad_publish_cache_delta(&[MetadataKadPublishChange::UpsertSource(original.clone())])
        .unwrap();
    let old_key = MetadataKadPublishKey::Source {
        target_node_id: original.target_node_id.clone(),
        source_ip: original.source_ip.clone(),
        source_tcp_port: original.source_tcp_port,
        source_udp_port: original.source_udp_port,
    };
    let moved = MetadataKadSourcePublish {
        source_udp_port: 4673,
        observed_at_s: 20,
        ..original.clone()
    };
    let reused = MetadataKadSourcePublish {
        publisher_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        observed_at_s: 21,
        ..original.clone()
    };
    let changes = [
        MetadataKadPublishChange::ReplaceSource {
            previous: old_key,
            publish: moved.clone(),
        },
        MetadataKadPublishChange::UpsertSource(reused.clone()),
    ];
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_source_reuse
             BEFORE INSERT ON main.kad_source_publishes WHEN NEW.source_udp_port = 4672
             BEGIN SELECT RAISE(ABORT, 'reject reused source key'); END;",
        )
        .unwrap();
    let failure = store.apply_kad_publish_cache_delta(&changes).unwrap_err();
    assert!(failure.to_string().contains("reject reused source key"));
    assert_eq!(
        store.load_kad_publish_cache().unwrap().source_publishes,
        [original]
    );

    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.fail_source_reuse;")
        .unwrap();
    store.apply_kad_publish_cache_delta(&changes).unwrap();
    assert_eq!(
        store.load_kad_publish_cache().unwrap().source_publishes,
        [moved, reused]
    );
}

#[test]
fn kad_publish_delta_keeps_existing_row_ids_and_deletes_exact_keys() {
    let store = MetadataStore::in_memory().unwrap();
    let keyword = MetadataKadKeywordPublish {
        target_node_id: "00112233445566778899aabbccddeeff".to_string(),
        file_hash: "11111111111111111111111111111111".to_string(),
        size_bytes: u64::MAX,
        raw_tags: Vec::new(),
        publisher_observations: vec![1],
        load: None,
        observed_at_s: 10,
    };
    let alternate = MetadataKadKeywordPublish {
        size_bytes: 1,
        ..keyword.clone()
    };
    let note = MetadataKadNotePublish {
        target_node_id: "33333333333333333333333333333333".to_string(),
        publisher_id: "cccccccccccccccccccccccccccccccc".to_string(),
        publisher_ip: "192.0.2.45".to_string(),
        file_hash: None,
        raw_tags: Vec::new(),
        load: None,
        observed_at_s: 10,
    };
    let note_key = MetadataKadPublishKey::Note {
        target_node_id: format!(" {} ", note.target_node_id),
        publisher_id: note.publisher_id.to_ascii_uppercase(),
        publisher_ip: note.publisher_ip.clone(),
    };
    store
        .apply_kad_publish_cache_delta(&[
            MetadataKadPublishChange::UpsertKeyword(keyword.clone()),
            MetadataKadPublishChange::UpsertKeyword(alternate.clone()),
            MetadataKadPublishChange::UpsertNote(note.clone()),
        ])
        .unwrap();
    let row_ids = || {
        store
            .connection()
            .unwrap()
            .query_row(
                "SELECT
                    (SELECT id FROM kad_keyword_publishes WHERE size_bytes = ?1),
                    (SELECT id FROM kad_note_publishes)",
                [u64::MAX.to_be_bytes().as_slice()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap()
    };
    let original_ids = row_ids();
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER keep_note_id BEFORE DELETE ON main.kad_note_publishes
             BEGIN SELECT RAISE(ABORT, 'same-key replacement deleted note'); END;",
        )
        .unwrap();
    let refreshed_keyword = MetadataKadKeywordPublish {
        publisher_observations: vec![2],
        observed_at_s: 11,
        ..keyword
    };
    let refreshed_note = MetadataKadNotePublish {
        raw_tags: vec![3],
        observed_at_s: 11,
        ..note
    };
    store
        .apply_kad_publish_cache_delta(&[
            MetadataKadPublishChange::UpsertKeyword(refreshed_keyword.clone()),
            MetadataKadPublishChange::ReplaceNote {
                previous: note_key.clone(),
                publish: refreshed_note.clone(),
            },
            MetadataKadPublishChange::Delete(MetadataKadPublishKey::Keyword {
                target_node_id: alternate.target_node_id,
                file_hash: alternate.file_hash,
                size_bytes: alternate.size_bytes,
            }),
        ])
        .unwrap();
    assert_eq!(row_ids(), original_ids);
    let cache = store.load_kad_publish_cache().unwrap();
    assert_eq!(cache.keyword_publishes, [refreshed_keyword]);
    assert_eq!(
        cache.note_publishes.as_slice(),
        std::slice::from_ref(&refreshed_note)
    );

    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.keep_note_id;")
        .unwrap();
    let moved_note = MetadataKadNotePublish {
        publisher_ip: "192.0.2.46".to_string(),
        observed_at_s: 12,
        ..refreshed_note
    };
    store
        .apply_kad_publish_cache_delta(&[MetadataKadPublishChange::ReplaceNote {
            previous: note_key,
            publish: moved_note.clone(),
        }])
        .unwrap();
    assert_eq!(
        store.load_kad_publish_cache().unwrap().note_publishes,
        [moved_note]
    );
}

fn reconciliation_keyword(size_bytes: u64) -> MetadataKadPublishChange {
    MetadataKadPublishChange::UpsertKeyword(MetadataKadKeywordPublish {
        target_node_id: "00112233445566778899aabbccddeeff".to_string(),
        file_hash: "11111111111111111111111111111111".to_string(),
        size_bytes,
        raw_tags: Vec::new(),
        publisher_observations: Vec::new(),
        load: None,
        observed_at_s: 10,
    })
}

#[test]
fn kad_publish_reconciliation_prunes_bounded_pages_and_clears_marks() {
    use MetadataKadPublishFamily::{Keyword, Note, Source};

    let store = MetadataStore::in_memory().unwrap();
    let keywords: Vec<_> = (1..=130).map(reconciliation_keyword).collect();
    store.apply_kad_publish_cache_delta(&keywords).unwrap();
    let source = MetadataKadPublishChange::UpsertSource(MetadataKadSourcePublish {
        target_node_id: "22222222222222222222222222222222".to_string(),
        publisher_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        file_hash: "99999999999999999999999999999999".to_string(),
        source_ip: "192.0.2.44".to_string(),
        source_tcp_port: 4662,
        source_udp_port: 4672,
        raw_tags: Vec::new(),
        load: None,
        observed_at_s: 10,
    });
    let note = MetadataKadNotePublish {
        target_node_id: "33333333333333333333333333333333".to_string(),
        publisher_id: "cccccccccccccccccccccccccccccccc".to_string(),
        publisher_ip: "192.0.2.45".to_string(),
        file_hash: None,
        raw_tags: Vec::new(),
        load: None,
        observed_at_s: 10,
    };
    let retained_note = MetadataKadNotePublish {
        publisher_ip: "192.0.2.46".to_string(),
        ..note.clone()
    };
    store
        .apply_kad_publish_cache_delta(&[
            source.clone(),
            MetadataKadPublishChange::UpsertNote(note),
        ])
        .unwrap();

    store.begin_kad_publish_reconciliation().unwrap();
    assert!(
        store
            .write_kad_publish_reconciliation_page(&keywords[..65])
            .is_err()
    );
    store
        .write_kad_publish_reconciliation_page(&keywords[..64])
        .unwrap();
    store
        .write_kad_publish_reconciliation_page(&[
            keywords[129].clone(),
            source,
            MetadataKadPublishChange::UpsertNote(retained_note.clone()),
        ])
        .unwrap();
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(Keyword, i64::MIN)
            .unwrap(),
        Some(64)
    );
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 130);
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(Keyword, 64)
            .unwrap(),
        Some(128)
    );
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 66);
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(Keyword, 128)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(Source, i64::MIN)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(Note, i64::MIN)
            .unwrap(),
        None
    );
    let cache = store.load_kad_publish_cache().unwrap();
    assert_eq!(cache.keyword_publishes.len(), 65);
    assert_eq!(cache.keyword_publishes.last().unwrap().size_bytes, 130);
    assert_eq!(cache.source_publishes.len(), 1);
    assert_eq!(cache.note_publishes, [retained_note]);
    store.finish_kad_publish_reconciliation().unwrap();
    assert!(
        store
            .prune_kad_publish_reconciliation_page(Keyword, i64::MIN)
            .is_err()
    );

    store.begin_kad_publish_reconciliation().unwrap();
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(Keyword, i64::MIN)
            .unwrap(),
        Some(64)
    );
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(Keyword, 64)
            .unwrap(),
        None
    );
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 0);
}

#[test]
fn kad_publish_reconciliation_retries_pages_after_rollback() {
    let store = MetadataStore::in_memory().unwrap();
    store.begin_kad_publish_reconciliation().unwrap();
    let keep = reconciliation_keyword(1);
    let invalid = MetadataKadPublishChange::Delete(MetadataKadPublishKey::Keyword {
        target_node_id: "00112233445566778899aabbccddeeff".to_string(),
        file_hash: "11111111111111111111111111111111".to_string(),
        size_bytes: 2,
    });
    assert!(
        store
            .write_kad_publish_reconciliation_page(&[keep.clone(), invalid])
            .is_err()
    );
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 0);
    store
        .apply_kad_publish_cache_delta(&[reconciliation_keyword(2)])
        .unwrap();
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_keyword_prune BEFORE DELETE ON main.kad_keyword_publishes
             BEGIN SELECT RAISE(ABORT, 'reject keyword prune'); END;",
        )
        .unwrap();
    let family = MetadataKadPublishFamily::Keyword;
    let failure = store
        .prune_kad_publish_reconciliation_page(family, i64::MIN)
        .unwrap_err();
    assert!(failure.to_string().contains("reject keyword prune"));
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 1);
    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.fail_keyword_prune;")
        .unwrap();
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(family, i64::MIN)
            .unwrap(),
        None
    );
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 0);
    store
        .write_kad_publish_reconciliation_page(&[keep])
        .unwrap();
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(family, i64::MIN)
            .unwrap(),
        None
    );
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 1);

    // An unfinished pass can be restarted without reusing any prior marks.
    store.begin_kad_publish_reconciliation().unwrap();
    assert_eq!(
        store
            .prune_kad_publish_reconciliation_page(family, i64::MIN)
            .unwrap(),
        None
    );
    assert_eq!(store.table_count("kad_keyword_publishes").unwrap(), 0);
    store.finish_kad_publish_reconciliation().unwrap();
}
