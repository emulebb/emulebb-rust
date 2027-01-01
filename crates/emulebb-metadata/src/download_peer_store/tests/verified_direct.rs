use super::*;

const HASH: [u8; 16] = [0x51; 16];
const EXIT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn hint(port: u16, hash: [u8; 16], options: u8) -> MetadataDiscoveredSource {
    MetadataDiscoveredSource {
        source: MetadataTransferSource {
            tcp_port: port,
            user_hash: Some(hex::encode(hash)),
            connect_options: Some(options),
            ..source(1, String::new())
        },
        route: None,
        discovery_source: Some(DownloadDiscoverySource::SourceExchange),
    }
}

fn discover(sources: Vec<MetadataDiscoveredSource>) -> MetadataDownloadPeerDelta {
    MetadataDownloadPeerDelta::DiscoveryBatch {
        file_hash: [0x45; 16],
        sources,
    }
}

fn prove(port: u16, user_hash: [u8; 16]) -> MetadataDownloadPeerDelta {
    MetadataDownloadPeerDelta::VerifiedDirect {
        endpoint: SocketAddrV4::new(EXIT, port),
        user_hash,
        connect_options: Some(7),
    }
}

fn page(store: &MetadataStore, token: JobToken) -> Vec<(u16, u8, u8, bool)> {
    let mut rows = Vec::new();
    let mut after = 0;
    while let Some(row) = store
        .download_job_source_endpoints_after(token, after, 1)
        .unwrap()
        .pop()
    {
        assert!(row.id > after);
        after = row.id;
        rows.push((
            row.tcp_port,
            row.user_hash.unwrap()[0],
            row.connect_options.unwrap(),
            row.has_verified_alternative,
        ));
    }
    rows.sort_unstable();
    rows
}

#[test]
fn verified_direct_handoff_requires_the_right_listener_and_survives_restart() {
    for reverse in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("metadata.sqlite");
        let store = MetadataStore::open(&path).unwrap();
        let token = job(&store).token;
        let save = |delta| {
            store
                .apply_download_peer_delta(token, &delta)
                .unwrap()
                .changed
        };
        let first = hint(4662, HASH, 1);
        let second = hint(4663, HASH, 3);
        if reverse {
            assert!(save(discover(vec![second.clone()])));
        }
        assert!(save(discover(vec![first.clone()])));
        assert!(save(prove(4662, HASH)));
        let other = [0x63; 16];
        for _ in 0..3 {
            assert!(save(discover(vec![
                second.clone(),
                first.clone(),
                hint(4664, other, 2),
                hint(4662, other, 0)
            ])));
        }
        assert!(!save(prove(4663, other)));
        assert!(!save(prove(4665, HASH)));
        assert!(
            !store
                .apply_download_peer_delta(
                    JobToken {
                        generation: token.generation + 1,
                        ..token
                    },
                    &prove(4663, HASH),
                )
                .unwrap()
                .changed
        );
        let preferred = [
            (4662, 0x51, 7, false),
            (4663, 0x51, 3, true),
            (4664, 0x63, 2, false),
        ];
        assert_eq!(page(&store, token), preferred);
        drop(store);
        let store = MetadataStore::open(&path).unwrap();
        assert_eq!(page(&store, token), preferred);
        // A failed promotion must roll back the demotion in the same transaction.
        store
            .connection()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER reject_proof BEFORE UPDATE ON download_job_sources
             WHEN NEW.tcp_port=4663 AND NEW.verified_direct_at_s IS NOT NULL
             BEGIN SELECT RAISE(ABORT,'reject promotion'); END;",
            )
            .unwrap();
        let error = store
            .apply_download_peer_delta(token, &prove(4663, HASH))
            .unwrap_err();
        assert!(error.to_string().contains("reject promotion"));
        assert_eq!(page(&store, token), preferred);
        store
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_proof")
            .unwrap();
        assert!(
            store
                .apply_download_peer_delta(token, &prove(4663, HASH))
                .unwrap()
                .changed
        );
        drop(store);
        let store = MetadataStore::open(&path).unwrap();
        assert_eq!(
            page(&store, token),
            [
                (4662, 0x51, 7, true),
                (4663, 0x51, 7, false),
                (4664, 0x63, 2, false)
            ]
        );
    }
}

#[test]
fn verified_direct_expiry_and_descriptions_are_local_to_one_endpoint() {
    let store = MetadataStore::in_memory().unwrap();
    let token = job(&store).token;
    let save = |delta| {
        store
            .apply_download_peer_delta(token, &delta)
            .unwrap()
            .changed
    };
    let mut old = hint(4662, HASH, 1);
    old.source.connect_options = None;
    assert!(save(discover(vec![old, hint(4663, HASH, 2)])));
    let mut note = hint(4800, HASH, 7).source;
    note.file_comment = "same peer, different route".to_string();
    assert!(save(MetadataDownloadPeerDelta::Source {
        source: note,
        description_only: true
    }));
    let rows = store
        .download_job_source_endpoints_after(token, 0, 2)
        .unwrap();
    assert_eq!(rows[0].connect_options, None);
    assert_eq!(rows[1].connect_options, Some(2));
    assert!(save(prove(4662, HASH)));
    assert!(page(&store, token)[1].3);
    let cutoff = direct_proof_cutoff(crate::store::unix_s());
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE download_job_sources SET verified_direct_at_s=?1 WHERE tcp_port=4662",
            [cutoff - 1],
        )
        .unwrap();
    assert!(!page(&store, token)[1].3);
    assert!(save(discover(vec![hint(4662, [0x43; 16], 0)])));
    assert_eq!(
        page(&store, token),
        [(4662, 0x43, 0, false), (4663, 0x51, 2, false)]
    );
    assert!(!save(prove(4662, HASH)));
    assert!(
        store
            .apply_download_peer_delta(token, &prove(4662, [0; 16]))
            .is_err()
    );
    assert!(
        store
            .apply_download_peer_delta(token, &prove(0, HASH))
            .is_err()
    );
}
