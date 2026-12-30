use super::*;

fn file<'a>(
    name: &'static str,
    metadata: Option<&'a PeerBrowseMetadata>,
) -> PeerBrowseSnapshotRow<'a> {
    PeerBrowseSnapshotRow {
        directory: Some("Library"),
        file_hash: [4; 16],
        display_name: name,
        size_bytes: 10,
        metadata,
    }
}

fn save<'a>(
    store: &MetadataStore,
    peer: u8,
    at: i64,
    rows: impl IntoIterator<Item = PeerBrowseSnapshotRow<'a>>,
) -> Result<i64> {
    let hash = [peer; 16];
    let endpoint = "192.0.2.1:4662".parse().unwrap();
    let id = store.observe_browse_peer(hash, endpoint, true, at)?;
    let attempt = store.begin_peer_browse(hash, endpoint, at, None)?.unwrap();
    let snapshot = PeerBrowseSnapshot::prepare(rows).unwrap();
    store.finish_peer_browse(attempt, PeerBrowseStatus::Complete, at, Some(snapshot))?;
    Ok(id)
}

fn metadata_rows(store: &MetadataStore) -> i64 {
    store
        .connection()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM peer_browse_snapshot_metadata",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn sparse_and_rich_snapshots_keep_claims_on_the_peer_and_ordinal_after_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("metadata.db");
    let store = MetadataStore::open(&database).unwrap();
    let rich = PeerBrowseMetadata {
        rating: 5,
        artist: "Example".into(),
        album: "Archive".into(),
        title: "Sample Title".into(),
        codec: "FLAC".into(),
        length_seconds: u32::MAX,
        bitrate_kbps: 320,
    };
    let rated = PeerBrowseMetadata {
        rating: 1,
        ..Default::default()
    };
    let empty = PeerBrowseMetadata::default();
    let id = save(
        &store,
        1,
        100,
        [
            file("Alpha.bin", None),
            file("Beta.bin", Some(&rich)),
            file("Gamma.bin", Some(&empty)),
            file("Delta.bin", Some(&rated)),
        ],
    )
    .unwrap();
    let other = save(&store, 2, 101, [file("Alpha.bin", Some(&rated))]).unwrap();
    drop(store);

    let store = MetadataStore::open(&database).unwrap();
    let page = |peer, filter, offset, limit| {
        store
            .saved_peer_browse(peer, filter, Some("Library"), offset, limit)
            .unwrap()
            .unwrap()
    };
    assert_eq!(metadata_rows(&store), 3);
    assert_eq!(page(id, "FLAC", 0, 5).total, 0);
    let first = page(id, "bin", 0, 2);
    assert_eq!(first.total, 4);
    assert!(first.files[0].metadata.is_none());
    assert_eq!(first.files[1].metadata.as_deref(), Some(&rich));
    let second = page(id, "bin", 2, 2);
    assert_eq!(second.total, 4);
    assert!(second.files[0].metadata.is_none());
    assert_eq!(second.files[1].metadata.as_deref(), Some(&rated));
    assert_eq!(
        page(other, "", 0, 1).files[0].metadata.as_deref(),
        Some(&rated)
    );
    assert_eq!(
        page(id, "Beta", 0, 1).files[0].metadata.as_deref(),
        Some(&rich)
    );
    assert!(page(id, "", 4, 1).files.is_empty());
    let known: i64 = store
        .connection()
        .unwrap()
        .query_row("SELECT count(*) FROM known_files", [], |row| row.get(0))
        .unwrap();
    assert_eq!(known, 0);
}

#[test]
fn replacement_and_eviction_remove_only_their_own_claims() {
    let store = MetadataStore::in_memory().unwrap();
    let rich = PeerBrowseMetadata {
        rating: 3,
        ..Default::default()
    };
    let id = save(&store, 1, 100, [file("First.bin", Some(&rich))]).unwrap();
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_metadata BEFORE INSERT ON peer_browse_snapshot_metadata
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
    assert!(save(&store, 1, 101, [file("Second.bin", Some(&rich))]).is_err());
    let original = store
        .saved_peer_browse(id, "", None, 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!(original.files[0].display_name, "First.bin");
    assert_eq!(original.files[0].metadata.as_deref(), Some(&rich));
    store
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_metadata")
        .unwrap();
    assert_eq!(
        save(&store, 1, 102, [file("Second.bin", None)]).unwrap(),
        id
    );
    assert_eq!(metadata_rows(&store), 0);
    save(&store, 1, 103, [file("Third.bin", Some(&rich))]).unwrap();
    // Simulate a full cache without allocating hundreds of megabytes.
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE peer_browse_snapshots SET logical_bytes=?1 WHERE peer_id=?2",
            [SNAPSHOT_BYTES, id],
        )
        .unwrap();
    let other = save(&store, 2, 104, [file("Fourth.bin", Some(&rich))]).unwrap();
    assert!(
        store
            .saved_peer_browse(id, "", None, 0, 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(metadata_rows(&store), 1);
    store
        .connection()
        .unwrap()
        .execute("DELETE FROM known_peers WHERE id=?1", [other])
        .unwrap();
    assert_eq!(metadata_rows(&store), 0);
}

#[test]
fn snapshot_charge_counts_bytes_while_heap_charge_counts_capacity() {
    let mut rich = PeerBrowseMetadata {
        artist: String::with_capacity(2048),
        title: "é".repeat(PeerBrowseMetadata::MAX_TEXT_BYTES / 2),
        ..Default::default()
    };
    rich.artist.push('A');
    assert_eq!(
        rich.heap_bytes(),
        rich.artist.capacity() + rich.title.capacity()
    );
    let base = PeerBrowseSnapshot::prepare([file("Alpha.bin", None)])
        .unwrap()
        .charge;
    let budget = usize::try_from(base).unwrap() + 64 + rich.artist.len() + rich.title.len();
    let prepare =
        |bytes| PeerBrowseSnapshot::prepare_with_budget([file("Alpha.bin", Some(&rich))], bytes);
    assert_eq!(prepare(budget).unwrap().charge, budget as i64);
    assert!(prepare(budget - 1).is_none());

    let empty = PeerBrowseMetadata::default();
    assert_eq!(
        PeerBrowseSnapshot::prepare([file("Alpha.bin", Some(&empty))])
            .unwrap()
            .charge,
        base
    );
    rich.title.push('A');
    assert!(PeerBrowseSnapshot::prepare([file("Alpha.bin", Some(&rich))]).is_none());
    let invalid = PeerBrowseMetadata {
        rating: 6,
        ..Default::default()
    };
    assert!(PeerBrowseSnapshot::prepare([file("Alpha.bin", Some(&invalid))]).is_none());
}

#[test]
fn strict_rows_enforce_the_same_bounds_and_require_a_file() {
    let store = MetadataStore::in_memory().unwrap();
    let id = save(&store, 1, 100, [file("Sample.bin", None)]).unwrap();
    let conn = store.connection().unwrap();
    let insert = |ordinal: i64, rating: i64, artist: &str, length: i64, bitrate: i64| {
        conn.execute(
            "INSERT INTO peer_browse_snapshot_metadata VALUES (?1,?2,?3,?4,'','','',?5,?6)",
            params![id, ordinal, rating, artist, length, bitrate],
        )
    };
    assert!(insert(0, 0, "", 0, 0).is_err());
    assert!(insert(0, 6, "", 0, 0).is_err());
    assert!(insert(0, 0, &"é".repeat(513), 0, 0).is_err());
    assert!(insert(0, 0, "", -1, 0).is_err());
    assert!(insert(0, 0, "", 0, i64::from(u32::MAX) + 1).is_err());
    assert!(insert(1, 4, "", 0, 0).is_err());
    assert_eq!(insert(0, 0, &"é".repeat(512), 0, 0).unwrap(), 1);
}
