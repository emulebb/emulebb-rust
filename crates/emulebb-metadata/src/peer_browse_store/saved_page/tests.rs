use super::super::page_cost::{control, fixture, save};
use super::*;

const WORD: &str = "Re\u{301}sume\u{301} file";

fn compare(
    store: &MetadataStore,
    peer: i64,
    filter: &str,
    directory: Option<&str>,
    offset: usize,
    limit: usize,
) {
    let expected = control(store, peer, filter, directory, offset, limit)
        .unwrap()
        .unwrap();
    let actual = store
        .saved_peer_browse(peer, filter, directory, offset, limit)
        .unwrap()
        .unwrap();
    assert_eq!(actual.saved_at_s, expected.saved_at_s);
    assert_eq!(actual.total, expected.total);
    assert_eq!(actual.files.len(), expected.files.len());
    for (row, other) in actual.files.iter().zip(&expected.files) {
        assert_eq!(row.directory, other.directory);
        assert_eq!(row.display_name, other.display_name);
        assert_eq!(row.file_hash, other.file_hash);
        assert_eq!(row.size_bytes, other.size_bytes);
        assert_eq!(row.metadata, other.metadata);
    }
}

#[test]
fn peer_page_saved_interleaved_directories_and_ordinal_holes_match_control() {
    let store = MetadataStore::in_memory().unwrap();
    let mut rows = fixture(1000);
    for (index, row) in rows.iter_mut().enumerate() {
        row.directory = match index % 3 {
            0 => None,
            1 => Some(String::new()),
            _ => Some("Café".into()),
        };
    }
    let id = save(&store, [1; 16], &rows);
    for (filter, dir) in [
        ("", None),
        ("", Some("")),
        ("", Some("Café")),
        ("", Some("Cafe\u{301}")),
        (WORD, Some("Café")),
        (WORD, None),
        ("ＦＩＬＥ", None),
        ("----", None),
        ("missing", None),
    ] {
        for offset in [0, 17, 4, 51, 122, 330, 998, 1001] {
            compare(&store, id, filter, dir, offset, 17);
        }
        compare(&store, id, filter, dir, 0, 0);
    }
    store
        .connection()
        .unwrap()
        .execute(
            "DELETE FROM peer_browse_snapshot_files WHERE peer_id=?1 AND ordinal IN (0, 19, 521)",
            [id],
        )
        .unwrap();
    for offset in [0, 505, 993, 997] {
        compare(&store, id, "", None, offset, 25);
    }
    let beyond = store
        .saved_peer_browse(id, "", None, usize::MAX, usize::MAX)
        .unwrap()
        .unwrap();
    assert_eq!(beyond.total, 997);
    assert!(beyond.files.is_empty());
    assert_eq!(save(&store, [1; 16], &[]), id);
    compare(&store, id, "", None, 0, 50);
}

fn matches(store: &MetadataStore, peer: i64) -> usize {
    store
        .saved_peer_browse(peer, WORD, None, 0, 2)
        .unwrap()
        .unwrap()
        .total
}

#[test]
fn peer_page_saved_reused_id_generation_and_second_invalidate_on_both_connections() {
    let root = tempfile::tempdir().unwrap();
    for store in [
        MetadataStore::in_memory().unwrap(),
        MetadataStore::open(root.path().join("browse.db")).unwrap(),
    ] {
        let rows = fixture(100);
        let id = save(&store, [1; 16], &rows);
        assert_eq!(matches(&store, id), 10);
        assert_eq!(matches(&store.clone(), id), 10);
        assert!(store.saved_page_cache.retained_bytes() >= 10 * size_of::<u32>());

        // Simulate import of a different incarnation with the same numeric
        // peer ID, successful generation, path, peer hash and saved second.
        {
            let db = store.connection().unwrap();
            db.execute("DELETE FROM known_peers WHERE id=?1", [id])
                .unwrap();
            db.execute(
                "INSERT INTO known_peers(id,user_hash,endpoint,direct_route,last_seen_at_s)
                        VALUES (?1,?2,'192.0.2.1:4662',1,100)",
                params![id, [1u8; 16]],
            )
            .unwrap();
        }
        assert_eq!(save(&store, [1; 16], &rows[..10]), id);
        assert_eq!(matches(&store, id), 1);
        assert_eq!(matches(&store.clone(), id), 1);
        let endpoint = "192.0.2.1:4662".parse().unwrap();
        let pending = store
            .begin_peer_browse([1; 16], endpoint, 100, None)
            .unwrap()
            .unwrap();
        assert_eq!(matches(&store, id), 1);
        store
            .finish_peer_browse(pending, PeerBrowseStatus::Timeout, 100, None)
            .unwrap();
        assert_eq!(matches(&store, id), 1);
        assert_eq!(save(&store, [1; 16], &rows[1..]), id);
        assert_eq!(matches(&store, id), 9);
        let other = save(&store, [2; 16], &rows[..10]);
        assert_eq!(matches(&store, other), 1);
        assert_eq!(matches(&store, id), 9);
        store
            .observe_browse_peer([3; 16], endpoint, false, 101 + KNOWN_PEER_AGE_S)
            .unwrap();
        assert!(
            store
                .saved_peer_browse(id, WORD, None, 0, 1)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.saved_page_cache.retained_bytes(), 0);
    }
}

#[test]
fn peer_page_saved_unstable_and_oversized_keys_are_uncached() {
    let store = MetadataStore::in_memory().unwrap();
    let id = save(&store, [1; 16], &fixture(100));
    let other = MetadataStore::in_memory().unwrap();
    let other_id = save(&other, [1; 16], &fixture(100)[..10]);
    assert_eq!(id, other_id);
    assert_eq!(matches(&store, id), 10);
    assert_eq!(matches(&store, id), 10);
    assert_eq!(matches(&other, id), 1);
    assert_eq!(matches(&other, id), 1);
    {
        let db = store.connection().unwrap();
        let query = Query {
            peer: id,
            text: "file",
            directory: None,
            offset: 0,
            limit: 10,
        };
        for generation in [None, Some(0)] {
            let page = store
                .saved_page_cache
                .page(&db, generation, &query)
                .unwrap();
            assert_eq!(page.total, 10);
            assert_eq!(store.saved_page_cache.retained_bytes(), 0);
        }
    }
    let long = "f".repeat(MAX_KEY_BYTES + 1);
    compare(&store, id, &long, None, 0, 1);
    compare(&store, id, "", Some(&long), 0, 1);
    assert_eq!(store.saved_page_cache.retained_bytes(), 0);
}

#[test]
fn peer_page_saved_wal_reader_observes_committed_snapshot_without_parking_writer() {
    let root = tempfile::tempdir().unwrap();
    let store = MetadataStore::open(root.path().join("browse.db")).unwrap();
    let id = save(&store, [1; 16], &fixture(100));
    assert_eq!(matches(&store, id), 10);
    assert_eq!(matches(&store, id), 10);
    let mut conn = store.connection().unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute(
        "DELETE FROM peer_browse_snapshot_files WHERE peer_id=?1 AND ordinal >= 10",
        [id],
    )
    .unwrap();
    let reader = store.clone();
    let (send, recv) = std::sync::mpsc::channel();
    let task = std::thread::spawn(move || send.send(matches(&reader, id)).unwrap());
    let before = recv.recv_timeout(std::time::Duration::from_secs(5));
    tx.commit().unwrap();
    drop(conn);
    task.join().unwrap();
    assert_eq!(before.unwrap(), 10);
    assert_eq!(matches(&store, id), 1);
}
