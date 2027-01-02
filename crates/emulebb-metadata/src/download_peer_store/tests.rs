use super::*;

#[test]
fn kad_low_ids_stay_separate_from_direct_and_server_endpoints_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("metadata.sqlite");
    let store = MetadataStore::open(&path).unwrap();
    let token = job(&store).token;
    let report = |user, last, port| MetadataDownloadPeerDelta::KadLowId {
        user_hash: [user; 16],
        ip: Ipv4Addr::new(192, 0, 2, last),
        tcp_port: port,
        limit: 2,
    };
    let reply = |target, user, text: &str| MetadataDownloadPeerDelta::CallbackReply {
        owner: DownloadRouteSource::KadLowId([target; 16]),
        user_hash: [user; 16],
        connect_options: Some(0x03),
        description: Some((text.into(), if text.is_empty() { 0 } else { 5 })),
    };
    let save = |delta| {
        store
            .apply_download_peer_delta(token, &delta)
            .unwrap()
            .changed
    };
    assert!(
        store
            .apply_download_peer_delta(token, &report(0, 8, 4662))
            .is_err()
    );
    assert!(save(report(1, 8, 4662)));
    assert!(save(report(2, 8, 4662)));
    assert!(!save(report(3, 8, 4662)), "unbounded diagnostic admissions");
    assert!(!save(reply(1, 2, "wrong owner")));
    assert!(save(reply(2, 2, "second peer")));
    let rows = store
        .download_job_sources_after(token, 0, 2)
        .unwrap()
        .sources;
    assert_eq!(rows.len(), 2);
    let first = rows[0].id;
    let second = rows[1].id;
    assert_ne!(first, second);
    assert!(rows[0].source.file_comment.is_empty());
    assert_eq!(rows[1].source.file_comment, "second peer");
    assert!(save(report(1, 9, 4672)));
    assert!(
        store
            .download_job_source_endpoints_after(token, 0, 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .download_job_server_callback_endpoints_after(token, 0, 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .remembered_download_candidates(None, 1)
            .unwrap()
            .candidates
            .is_empty()
    );
    assert!(
        !store
            .download_job_verified_parts(token)
            .unwrap()
            .unwrap()
            .has_direct_hint
    );

    // Even the exact same advertised address can belong to a direct peer.
    let mut direct = source(8, "real endpoint".into());
    direct.user_hash = Some(hex::encode([4; 16]));
    assert!(save(MetadataDownloadPeerDelta::Source {
        source: direct,
        description_only: false
    }));
    assert!(save(reply(2, 2, "")));
    assert!(save(reply(2, 2, "restored")));
    drop(store);
    let store = MetadataStore::open(&path).unwrap();
    let first = store.download_job_source(token, first).unwrap().unwrap();
    assert_eq!(first.identity, Some(DownloadRouteSource::KadLowId([1; 16])));
    assert_eq!(
        (first.source.ip.as_str(), first.source.tcp_port),
        ("192.0.2.9", 4672)
    );
    let direct = store
        .download_job_source_endpoints_after(token, 0, 2)
        .unwrap();
    assert_eq!(direct.len(), 1);
    assert_eq!(direct[0].user_hash, Some([4; 16]));
    assert!(
        store
            .download_job_verified_parts(token)
            .unwrap()
            .unwrap()
            .has_direct_hint
    );
    assert_eq!(
        store
            .remembered_download_candidates(None, 1)
            .unwrap()
            .candidates
            .len(),
        1
    );
    let page = store
        .download_job_sources_after(token, first.id.get(), 1)
        .unwrap();
    assert!(page.has_more);
    assert_eq!(page.sources[0].id, second);
    assert_eq!(page.sources[0].source.file_comment, "restored");

    // A late description cannot recreate the removed source or change
    // the direct peer. The budget becomes available immediately.
    store
        .apply_download_peer_delta(token, &MetadataDownloadPeerDelta::RemoveSourceById(second))
        .unwrap();
    assert!(
        !store
            .apply_download_peer_delta(token, &reply(2, 2, "late"))
            .unwrap()
            .changed
    );
    assert!(
        store
            .apply_download_peer_delta(token, &report(3, 8, 4662))
            .unwrap()
            .changed
    );
    let rows = store
        .download_job_sources_after(token, 0, 4)
        .unwrap()
        .sources;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1].source.file_comment, "real endpoint");
    assert!(rows[2].id.get() > second.get());
    assert_eq!(
        rows[2].identity,
        Some(DownloadRouteSource::KadLowId([3; 16]))
    );
    let mut stale = token;
    stale.generation += 1;
    assert!(
        store
            .apply_download_peer_delta(stale, &report(3, 9, 4672))
            .is_err()
    );
}

#[test]
fn discovery_source_is_job_scoped_and_survives_later_route_information() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("metadata.sqlite");
    let store = MetadataStore::open(&path).unwrap();
    let first = job(&store);
    let second = store
        .admit_download_job(&crate::DownloadJobRequest {
            file_hash: "46".repeat(16),
            display_name: "other.bin".into(),
            expected_size_bytes: Some(16),
            category_id: None,
            intent: crate::DownloadIntent::Started,
            piece_size: 16,
        })
        .unwrap()
        .job;
    let peer = source(8, String::new());
    store
        .apply_download_peer_delta(
            first.token,
            &MetadataDownloadPeerDelta::Source {
                source: peer.clone(),
                description_only: false,
            },
        )
        .unwrap();
    for (job, mechanism, route) in [
        (first.token, DownloadDiscoverySource::Kad, None),
        (second.token, DownloadDiscoverySource::SourceExchange, None),
        (
            first.token,
            DownloadDiscoverySource::ServerTcp,
            Some(MetadataDownloadSourceRoute::DirectWithServer(
                "203.0.113.1:4661".parse().unwrap(),
            )),
        ),
    ] {
        store
            .apply_download_peer_delta(
                job,
                &MetadataDownloadPeerDelta::DiscoveredSource {
                    source: peer.clone(),
                    route,
                    discovery_source: Some(mechanism),
                },
            )
            .unwrap();
    }
    drop(store);

    let reopened = MetadataStore::open(&path).unwrap();
    let first_rows = reopened
        .download_job_sources_after(first.token, 0, 10)
        .unwrap()
        .sources;
    let second_rows = reopened
        .download_job_sources_after(second.token, 0, 10)
        .unwrap()
        .sources;
    assert_eq!(first_rows.len(), 1);
    assert_eq!(second_rows.len(), 1);
    assert_eq!(
        first_rows[0].discovery_source,
        Some(DownloadDiscoverySource::Kad)
    );
    assert!(matches!(
        first_rows[0].route,
        Some(MetadataDownloadSourceRoute::DirectWithServer(_))
    ));
    assert_eq!(
        second_rows[0].discovery_source,
        Some(DownloadDiscoverySource::SourceExchange)
    );
    assert_eq!(second_rows[0].route, None);
}

#[test]
fn shared_tcp_endpoint_reuse_does_not_transfer_crypt_options_or_server_provenance() {
    let store = MetadataStore::in_memory().unwrap();
    let token = job(&store).token;
    let server = "203.0.113.8:4242".parse().unwrap();
    let direct = MetadataDownloadSourceRoute::DirectWithServer(server);
    let callback = MetadataDownloadSourceRoute::ServerLowId {
        client_id: 0x0002_00C0,
        server,
    };
    let report = |user: u8, connect_options, route| MetadataDiscoveredSource {
        source: MetadataTransferSource {
            user_hash: Some(hex::encode([user; 16])),
            connect_options,
            ..source(0, String::new())
        },
        route,
        discovery_source: Some(DownloadDiscoverySource::SourceExchange),
    };
    let apply = |sources| {
        let delta = MetadataDownloadPeerDelta::DiscoveryBatch {
            file_hash: [0x45; 16],
            sources,
        };
        assert!(
            store
                .apply_download_peer_delta(token, &delta)
                .unwrap()
                .changed
        );
        store
            .download_job_source_endpoints_after(token, 0, 3)
            .unwrap()
            .into_iter()
            .map(|row| (row.user_hash, row.connect_options, row.route))
            .collect::<Vec<_>>()
    };

    // The server's LowID has the same stored address as the direct peer.
    let low_id = (Some([1; 16]), Some(0x01), Some(callback));
    assert_eq!(
        apply(vec![
            report(1, Some(0x07), Some(direct)),
            report(1, Some(0x01), Some(callback)),
            report(1, None, None),
        ]),
        [(Some([1; 16]), Some(0x07), Some(direct)), low_id]
    );
    assert_eq!(
        apply(vec![report(2, None, None)]),
        [(Some([2; 16]), None, None), low_id]
    );
}

#[test]
fn server_low_id_rows_are_scoped_by_server_and_keep_the_latest_port() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    let server_a = "203.0.113.8:4242".parse().unwrap();
    let server_b = "203.0.113.9:4242".parse().unwrap();
    let mut candidate = source(0, String::new());
    let direct = MetadataDownloadSourceRoute::DirectWithServer(server_a);
    let callback = |server| MetadataDownloadSourceRoute::ServerLowId {
        client_id: 0x0002_00C0,
        server,
    };
    for route in [direct, callback(server_a), callback(server_b)] {
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::DiscoveredSource {
                    source: candidate.clone(),
                    route: Some(route),
                    discovery_source: Some(DownloadDiscoverySource::ServerTcp),
                },
            )
            .unwrap();
    }
    store
        .apply_download_peer_delta(
            current.token,
            &MetadataDownloadPeerDelta::Source {
                source: candidate.clone(),
                description_only: false,
            },
        )
        .unwrap();
    candidate.tcp_port = 4663;
    store
        .apply_download_peer_delta(
            current.token,
            &MetadataDownloadPeerDelta::DiscoveredSource {
                source: candidate,
                route: Some(callback(server_a)),
                discovery_source: Some(DownloadDiscoverySource::SourceExchange),
            },
        )
        .unwrap();
    let endpoints = store
        .download_job_source_endpoints_after(current.token, 0, 10)
        .unwrap();
    assert_eq!(endpoints.len(), 3);
    assert_eq!(endpoints[0].route, Some(direct));
    assert_eq!(endpoints[0].tcp_port, 4662);
    let callbacks = store
        .download_job_server_callback_endpoints_after(current.token, 0, 10)
        .unwrap();
    assert_eq!(callbacks.len(), 2);
    assert_eq!(callbacks[0].route, Some(callback(server_a)));
    assert_eq!(callbacks[0].tcp_port, 4663);
    assert_eq!(callbacks[1].route, Some(callback(server_b)));
    assert_eq!(callbacks[1].tcp_port, 4662);
    let rows = store
        .download_job_sources_after(current.token, 0, 10)
        .unwrap()
        .sources;
    assert!(
        rows.iter()
            .all(|row| row.discovery_source == Some(DownloadDiscoverySource::ServerTcp))
    );
}

#[test]
fn negative_replies_remove_only_the_admitted_route_across_restart() {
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
    let user = [7; 16];
    let client_id = 0x0002_00C0;
    let a: SocketAddrV4 = "203.0.113.8:4242".parse().unwrap();
    let b: SocketAddrV4 = "203.0.113.8:4243".parse().unwrap();
    let discover = |server, tcp_port, user_hash| {
        let mut candidate = source(0, String::new());
        candidate.tcp_port = tcp_port;
        candidate.user_hash = user_hash;
        MetadataDownloadPeerDelta::DiscoveredSource {
            source: candidate,
            route: Some(MetadataDownloadSourceRoute::ServerLowId { client_id, server }),
            discovery_source: Some(DownloadDiscoverySource::ServerTcp),
        }
    };
    let remove = |server: SocketAddrV4, tcp_port, user_hash| {
        MetadataDownloadPeerDelta::RemoveCallbackSource {
            owner: DownloadRouteSource::ServerLowId {
                server: server.into(),
                client_id,
            },
            tcp_port,
            user_hash,
        }
    };
    assert!(save(discover(a, 4662, None)));
    assert!(save(discover(b, 4662, Some(hex::encode(user)))));
    assert!(save(discover(a, 4663, None)));
    assert!(!save(remove(a, 4662, None)));
    assert!(save(remove(a, 4663, None)));
    assert!(!save(remove(a, 4663, None)));
    assert!(save(discover(a, 4663, Some(hex::encode(user)))));
    assert!(save(MetadataDownloadPeerDelta::KadLowId {
        ip: Ipv4Addr::new(192, 0, 2, 8),
        tcp_port: 4662,
        user_hash: user,
        limit: 2
    }));
    for last in [8, 9] {
        let mut peer = source(last, String::new());
        peer.user_hash = Some(hex::encode(user));
        assert!(save(MetadataDownloadPeerDelta::Source {
            source: peer,
            description_only: false
        }));
    }
    let direct = |hash| MetadataDownloadPeerDelta::RemoveSource {
        endpoint: Some((Ipv4Addr::new(192, 0, 2, 8), 4662)),
        user_hash: Some(hash),
    };
    assert!(!save(direct([8; 16])));
    assert!(save(direct(user)));
    assert!(!save(remove(a, 4663, Some([8; 16]))));
    assert!(save(remove(a, 4663, Some(user))));
    drop(store);
    let store = MetadataStore::open(&path).unwrap();
    let rows = || {
        store
            .download_job_sources_after(token, 0, 10)
            .unwrap()
            .sources
    };
    assert_eq!(rows().len(), 3);
    assert!(rows().iter().any(|row| row.identity
        == Some(DownloadRouteSource::ServerLowId {
            server: b.into(),
            client_id
        })));
    let kad = MetadataDownloadPeerDelta::RemoveCallbackSource {
        owner: DownloadRouteSource::KadLowId(user),
        tcp_port: 4662,
        user_hash: Some(user),
    };
    let stale = JobToken {
        generation: token.generation + 1,
        ..token
    };
    assert!(store.apply_download_peer_delta(stale, &kad).is_err());
    assert!(
        store
            .apply_download_peer_delta(token, &kad)
            .unwrap()
            .changed
    );
    assert!(
        !store
            .apply_download_peer_delta(token, &kad)
            .unwrap()
            .changed
    );
    let survivors = rows();
    assert_eq!(survivors.len(), 2);
    assert!(survivors.iter().any(|row| row.source.ip == "192.0.2.9"));
    assert!(survivors.iter().any(|row| row.identity
        == Some(DownloadRouteSource::ServerLowId {
            server: b.into(),
            client_id
        })));
}

#[test]
fn peer_ratings_follow_the_known_peer_when_endpoints_are_reused() {
    let store = MetadataStore::in_memory().unwrap();
    let token = job(&store).token;
    let save = |address, identity: u8, note: &str, rating, description_only| {
        let mut peer = source(address, note.to_string());
        peer.user_hash = Some(hex::encode([identity; 16]));
        peer.file_rating = rating;
        store
            .apply_download_peer_delta(
                token,
                &MetadataDownloadPeerDelta::Source {
                    source: peer,
                    description_only,
                },
            )
            .unwrap()
            .changed
    };
    let comments = || {
        store
            .download_job_comments_after(token, 0, 5)
            .unwrap()
            .comments
            .into_iter()
            .map(|row| (row.comment, row.rating))
            .collect::<Vec<_>>()
    };
    assert!(save(1, 1, "first", 5, false));
    assert!(save(2, 2, "second", 3, false));
    // An inbound callback's ephemeral endpoint can coincide with an older
    // direct source. Its known identity must win for both update and withdrawal.
    assert!(save(1, 2, "updated", 1, true));
    assert_eq!(comments(), [("first".into(), 5), ("updated".into(), 1)]);
    assert!(save(1, 2, "", 0, true));
    assert_eq!(comments(), [("first".into(), 5)]);
    assert!(!save(1, 3, "", 0, true));
    assert_eq!(comments(), [("first".into(), 5)]);

    // A new positive identity on a rediscovered route does not inherit
    // the previous peer's vote or text.
    assert!(save(1, 3, "", 0, false));
    assert!(comments().is_empty());
    assert!(save(1, 3, "third", 4, true));
    assert!(save(1, 3, "", 0, false));
    assert_eq!(comments(), [("third".into(), 4)]);
}

#[test]
fn peer_ratings_preserve_comments_and_exclude_invalid_votes_after_reopen() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("metadata.sqlite");
    let store = MetadataStore::open(&path).unwrap();
    let token = job(&store).token;
    for (last, rating) in [(1, 0), (2, 1), (3, 5), (4, 6), (5, 255)] {
        let mut peer = source(last, format!("note {last}"));
        peer.file_rating = rating;
        store
            .apply_download_peer_delta(
                token,
                &MetadataDownloadPeerDelta::Source {
                    source: peer,
                    description_only: last != 4,
                },
            )
            .unwrap();
    }
    {
        let conn = store.connection().unwrap();
        let votes: (i64, i64) = conn
            .query_row(
                "SELECT count(*),sum(file_rating) FROM download_job_sources
             WHERE job_id=?1 AND file_rating>0",
                [token.job_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(votes, (2, 6));

        // Previous versions stored the raw byte, sometimes without a comment.
        conn.execute(
            "UPDATE download_job_sources SET file_rating=255 WHERE job_id=?1 AND ip='192.0.2.5'",
            [token.job_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO download_job_sources(job_id,ip,tcp_port,file_rating,first_seen_at_s,last_seen_at_s)
             VALUES (?1,'192.0.2.6',4662,6,?2,?2)", params![token.job_id, crate::store::unix_s()],
        ).unwrap();
    }
    drop(store);
    let store = MetadataStore::open(&path).unwrap();
    let page = store.download_job_comments_after(token, 0, 5).unwrap();
    assert!(!page.has_more);
    assert_eq!(
        page.comments
            .iter()
            .map(|row| (row.comment.as_str(), row.rating))
            .collect::<Vec<_>>(),
        [
            ("note 1", 0),
            ("note 2", 1),
            ("note 3", 5),
            ("note 4", 0),
            ("note 5", 0)
        ],
    );
    let sources = store.download_job_sources_after(token, 0, 10).unwrap();
    assert_eq!(sources.sources.len(), 6);
    assert!(
        sources
            .sources
            .iter()
            .filter(|entry| matches!(entry.source.ip.as_str(), "192.0.2.5" | "192.0.2.6"))
            .all(|entry| entry.source.file_rating == 0)
    );
}

#[test]
fn peer_ratings_empty_update_only_withdraws_an_existing_description() {
    let store = MetadataStore::in_memory().unwrap();
    let token = job(&store).token;
    let apply = |rating, description_only| {
        let mut peer = source(7, String::new());
        peer.file_rating = rating;
        store
            .apply_download_peer_delta(
                token,
                &MetadataDownloadPeerDelta::Source {
                    source: peer,
                    description_only,
                },
            )
            .unwrap()
            .changed
    };
    assert!(!apply(0, true));
    assert!(!apply(255, true));
    assert!(
        store
            .download_job_sources_after(token, 0, 1)
            .unwrap()
            .sources
            .is_empty()
    );
    assert!(apply(1, true));
    assert!(apply(0, false));
    let page = store.download_job_comments_after(token, 0, 1).unwrap();
    assert_eq!(page.comments[0].rating, 1);
    assert!(apply(6, true));
    assert!(!apply(0, true));
    assert!(
        store
            .download_job_comments_after(token, 0, 1)
            .unwrap()
            .comments
            .is_empty()
    );
    assert_eq!(
        store
            .download_job_sources_after(token, 0, 1)
            .unwrap()
            .sources
            .len(),
        1
    );
}

#[test]
fn sparse_comment_pages_seek_the_comment_index_and_fence_old_generations() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    {
        let mut conn = store.connection().unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "WITH RECURSIVE source_ids(n) AS (
            VALUES(1) UNION ALL SELECT n+1 FROM source_ids WHERE n<100000)
            INSERT INTO download_job_sources(job_id,ip,tcp_port,first_seen_at_s,last_seen_at_s)
            SELECT ?1,'192.0.2.' || (1+(n-1)/65535),1+(n-1)%65535,0,0 FROM source_ids",
            params![current.token.job_id],
        )
        .unwrap();
        tx.execute(
            "UPDATE download_job_sources SET
            file_comment=CASE id WHEN 2 THEN 'first' WHEN 99999 THEN 'last' ELSE '' END,
            file_rating=CASE WHEN id=50000 THEN 4 ELSE 0 END
            WHERE job_id=?1 AND id IN (2,50000,99999)",
            params![current.token.job_id],
        )
        .unwrap();
        tx.commit().unwrap();
        let mut explain = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {COMMENTS_SQL}"))
            .unwrap();
        let plan = explain
            .query_map(
                params![current.token.job_id, 2, current.token.generation as i64, 2],
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join("\n");
        assert!(plan.contains("download_job_sources_comments_idx"), "{plan}");
        assert!(!plan.contains("TEMP B-TREE"), "{plan}");
    }
    let first = store
        .download_job_comments_after(current.token, 0, 1)
        .unwrap();
    assert_eq!(first.comments.len(), 1);
    assert_eq!(first.comments[0].id, 2);
    assert_eq!(first.comments[0].comment, "first");
    assert!(first.has_more);
    let second = store
        .download_job_comments_after(current.token, 2, 1)
        .unwrap();
    assert_eq!(second.comments.len(), 1);
    assert_eq!(second.comments[0].id, 50000);
    assert_eq!(second.comments[0].rating, 4);
    assert!(second.has_more);
    let last = store
        .download_job_comments_after(current.token, 50000, 2)
        .unwrap();
    assert_eq!(last.comments.len(), 1);
    assert_eq!(last.comments[0].id, 99999);
    assert!(!last.has_more);
    assert!(store.stop_download_job(current.token).unwrap());
    let stale = store
        .download_job_comments_after(current.token, 0, 2)
        .unwrap();
    assert!(stale.comments.is_empty() && !stale.has_more);
    let stopped = store.download_job(current.token.job_id).unwrap().unwrap();
    assert_eq!(
        store
            .download_job_comments_after(stopped.token, 0, 256)
            .unwrap()
            .comments
            .len(),
        3
    );
}

#[test]
fn comment_pages_continue_at_the_byte_boundary_without_losing_rows() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    for last in 1..=20 {
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Source {
                    source: source(last, "c".repeat(65_536)),
                    description_only: false,
                },
            )
            .unwrap();
    }
    let first = store
        .download_job_comments_after(current.token, 0, 256)
        .unwrap();
    assert!(!first.comments.is_empty() && first.comments.len() < 20);
    assert!(first.has_more);
    let frontier = first.comments.last().unwrap().id;
    let last = store
        .download_job_comments_after(current.token, frontier, 256)
        .unwrap();
    assert_eq!(first.comments.len() + last.comments.len(), 20);
    assert!(last.comments[0].id > frontier);
    assert!(!last.has_more);
}

pub(super) fn job(store: &MetadataStore) -> crate::DownloadJobRecord {
    store
        .admit_download_job(&crate::DownloadJobRequest {
            file_hash: "45".repeat(16),
            display_name: "chosen.bin".into(),
            expected_size_bytes: Some(16),
            category_id: None,
            intent: crate::DownloadIntent::Started,
            piece_size: 16,
        })
        .unwrap()
        .job
}
pub(super) fn source(last: u8, comment: String) -> MetadataTransferSource {
    MetadataTransferSource {
        ip: format!("192.0.2.{last}"),
        tcp_port: 4662,
        user_hash: None,
        connect_options: None,
        file_comment: comment,
        file_rating: 0,
    }
}
fn observation(name: String) -> MetadataTransferFileNameObservation {
    MetadataTransferFileNameObservation {
        source_ip: Some("192.0.2.1".into()),
        source_tcp_port: Some(4662),
        user_hash: None,
        client_software: String::new(),
        origin: "peer".into(),
        reporter_endpoint: None,
        normalized_name: name.clone(),
        raw_name: name,
        observed_at_s: 1,
    }
}

#[test]
fn peer_deltas_preserve_chosen_name_and_verified_checkpoint_cannot_replay_old_name() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    let stale = store
        .download_job_manifest(current.token.job_id)
        .unwrap()
        .unwrap();
    for _ in 0..4 {
        let mut observed = observation("peer-proposed.bin".into());
        observed.reporter_endpoint = Some("192.0.2.7:4672".into());
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::ObserveName {
                    observation: observed,
                    source: Some(source(1, String::new())),
                },
            )
            .unwrap();
    }
    assert_eq!(
        store
            .download_job(current.token.job_id)
            .unwrap()
            .unwrap()
            .display_name,
        "chosen.bin"
    );
    store
        .apply_download_peer_delta(
            current.token,
            &MetadataDownloadPeerDelta::Rename("operator.bin".into()),
        )
        .unwrap();
    let stored = store
        .upsert_transfer_manifest_reconciled(&stale, Ok)
        .unwrap();
    assert_eq!(stored.display_name, "operator.bin");
    assert_eq!(
        store
            .download_job_names_after(current.token, 0, 256)
            .unwrap()
            .len(),
        4
    );
    let names = store
        .download_job_names_after(current.token, 0, 256)
        .unwrap();
    assert!(
        names
            .iter()
            .all(|entry| entry.observation.reporter_endpoint.as_deref() == Some("192.0.2.7:4672"))
    );
    assert!(store.stop_download_job(current.token).unwrap());
    assert!(
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Source {
                    source: source(2, String::new()),
                    description_only: false,
                }
            )
            .is_err()
    );
    let stopped = store.download_job(current.token.job_id).unwrap().unwrap();
    assert_eq!(
        store
            .download_job_sources_after(stopped.token, 0, 256)
            .unwrap()
            .sources
            .len(),
        1
    );
}

#[test]
fn placeholder_source_hashes_keep_endpoint_names_and_preserve_a_later_identity() {
    let store = MetadataStore::in_memory().unwrap();
    let job = job(&store);
    let placeholder = "00000000000e00000000000000006f00".to_owned();
    for (endpoint, name) in [(1, "First.bin"), (2, "Second.bin")] {
        let mut hint = source(endpoint, String::new());
        hint.user_hash = Some(placeholder.clone());
        let mut observed = observation(name.into());
        observed.source_ip = Some(hint.ip.clone());
        observed.user_hash = hint.user_hash.clone();
        store
            .apply_download_peer_delta(
                job.token,
                &MetadataDownloadPeerDelta::ObserveName {
                    observation: observed,
                    source: Some(hint),
                },
            )
            .unwrap();
    }
    let rows = store
        .download_job_sources_after(job.token, 0, 2)
        .unwrap()
        .sources;
    assert_eq!(rows.len(), 2);
    for (entry, name) in rows.iter().zip(["First.bin", "Second.bin"]) {
        assert!(entry.source.user_hash.is_none());
        assert_eq!(entry.reported_file_names.len(), 1);
        assert_eq!(entry.reported_file_names[0].raw_name, name);
        assert!(entry.reported_file_names[0].user_hash.is_none());
    }
    let verified = "ab".repeat(16);
    for hash in [&verified, &placeholder] {
        let mut hint = source(1, String::new());
        hint.user_hash = Some(hash.clone());
        store
            .apply_download_peer_delta(
                job.token,
                &MetadataDownloadPeerDelta::Source {
                    source: hint,
                    description_only: false,
                },
            )
            .unwrap();
    }
    let rows = store
        .download_job_sources_after(job.token, 0, 2)
        .unwrap()
        .sources;
    assert_eq!(rows[0].source.user_hash.as_deref(), Some(verified.as_str()));
    assert!(rows[1].source.user_hash.is_none());
}

#[test]
fn source_windows_are_latest_first_identity_scoped_and_explicit_about_omissions() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    let anonymous = source(1, String::new());
    let mut identified = source(2, String::new());
    identified.user_hash = Some("77".repeat(16));
    for input in [&anonymous, &identified] {
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Source {
                    source: input.clone(),
                    description_only: false,
                },
            )
            .unwrap();
    }
    for index in 0..20 {
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::ObserveName {
                    observation: observation(format!("Sample-{index}.bin")),
                    source: None,
                },
            )
            .unwrap();
    }
    let mut named = observation("Peer.bin".into());
    named.user_hash = identified.user_hash.clone();
    named.source_ip = Some("198.51.100.8".into());
    named.source_tcp_port = Some(4000);
    store
        .apply_download_peer_delta(
            current.token,
            &MetadataDownloadPeerDelta::ObserveName {
                observation: named,
                source: None,
            },
        )
        .unwrap();
    let page = store
        .download_job_sources_after(current.token, 0, 2)
        .unwrap()
        .sources;
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].reported_file_names.len(), 16);
    assert_eq!(page[0].reported_file_names[0].raw_name, "Sample-19.bin");
    assert_eq!(page[0].reported_file_names[15].raw_name, "Sample-4.bin");
    assert!(page[0].reported_file_names_has_more);
    assert_eq!(page[1].reported_file_names.len(), 1);
    assert_eq!(page[1].reported_file_names[0].raw_name, "Peer.bin");
    assert!(!page[1].reported_file_names_has_more);
    let exact = store
        .download_job_source(current.token, page[0].id)
        .unwrap()
        .unwrap();
    assert_eq!(
        exact.reported_file_names[0].raw_name,
        page[0].reported_file_names[0].raw_name
    );
    assert_eq!(
        exact.reported_file_names_has_more,
        page[0].reported_file_names_has_more
    );
    let exact = store
        .download_job_source(current.token, page[1].id)
        .unwrap()
        .unwrap();
    assert_eq!(exact.reported_file_names[0].raw_name, "Peer.bin");
    assert!(
        store
            .download_job_source(current.token, DownloadSourceId::new(i64::MAX).unwrap())
            .unwrap()
            .is_none()
    );
    drop(page);
    // An oversized current observation is omitted, never truncated. The same
    // stable latest window still reports that something was omitted.
    store.connection().unwrap().execute(
        "UPDATE download_job_file_name_observations SET raw_name=?2 WHERE job_id=?1 AND user_hash IS NOT NULL",
        params![current.token.job_id, "x".repeat(65_537)],
    ).unwrap();
    let page = store
        .download_job_sources_after(current.token, 0, 2)
        .unwrap()
        .sources;
    assert!(page[1].reported_file_names.is_empty());
    assert!(page[1].reported_file_names_has_more);
    assert_eq!(
        store
            .download_job(current.token.job_id)
            .unwrap()
            .unwrap()
            .display_name,
        "chosen.bin"
    );
    let conn = store.connection().unwrap();
    for (sql, parameters, index) in [
        (
            SOURCE_HASH_NAMES_SQL,
            vec![
                rusqlite::types::Value::Integer(current.token.job_id.get()),
                rusqlite::types::Value::Blob(vec![0x77; 16]),
            ],
            "download_job_names_hash_window_idx",
        ),
        (
            SOURCE_ENDPOINT_NAMES_SQL,
            vec![
                rusqlite::types::Value::Integer(current.token.job_id.get()),
                rusqlite::types::Value::Text("192.0.2.1".into()),
                rusqlite::types::Value::Integer(4662),
            ],
            "download_job_names_endpoint_window_idx",
        ),
    ] {
        let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan = statement
            .query_map(rusqlite::params_from_iter(parameters), |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(plan.iter().any(|step| step.contains(index)), "{plan:?}");
        assert!(
            !plan.iter().any(|step| step.contains("USE TEMP B-TREE")),
            "{plan:?}"
        );
    }
}

#[test]
fn nested_source_windows_share_the_page_budget_without_hiding_later_sources() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    for peer in 1..=3 {
        let input = source(peer, "c".repeat(65_536));
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Source {
                    source: input.clone(),
                    description_only: false,
                },
            )
            .unwrap();
        for _ in 0..16 {
            let mut name = observation("r".repeat(65_536));
            name.normalized_name = "Sample.bin".into();
            name.source_ip = Some(input.ip.clone());
            store
                .apply_download_peer_delta(
                    current.token,
                    &MetadataDownloadPeerDelta::ObserveName {
                        observation: name,
                        source: None,
                    },
                )
                .unwrap();
        }
    }
    let mut after = 0;
    let mut count = 0;
    loop {
        let page = store
            .download_job_sources_after(current.token, after, 3)
            .unwrap()
            .sources;
        if page.is_empty() {
            break;
        }
        assert!(page[0].id.get() > after);
        for entry in &page {
            assert!(entry.reported_file_names.len() < 16);
            assert!(entry.reported_file_names_has_more);
            assert!(
                entry
                    .reported_file_names
                    .iter()
                    .all(|name| name.raw_name.len() == 65_536)
            );
        }
        let mut bytes = page.capacity() * std::mem::size_of::<MetadataDownloadSourceEntry>();
        for entry in &page {
            bytes += entry.source.ip.capacity()
                + entry.source.file_comment.capacity()
                + entry.source.user_hash.as_ref().map_or(0, String::capacity)
                + entry.reported_file_names.capacity()
                    * std::mem::size_of::<MetadataTransferFileNameObservation>();
            for name in &entry.reported_file_names {
                bytes += name.source_ip.as_ref().map_or(0, String::capacity)
                    + name.user_hash.as_ref().map_or(0, String::capacity)
                    + name.client_software.capacity()
                    + name.origin.capacity()
                    + name.reporter_endpoint.as_ref().map_or(0, String::capacity)
                    + name.raw_name.capacity()
                    + name.normalized_name.capacity();
            }
        }
        assert!(bytes <= PAGE_BYTES, "{bytes}");
        count += page.len();
        after = page.last().unwrap().id.get();
    }
    assert_eq!(count, 3);
}

#[test]
fn peer_pages_report_row_and_byte_limited_source_lookahead() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    for last in 1..=20 {
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Source {
                    source: source(last, "x".repeat(65_536)),
                    description_only: false,
                },
            )
            .unwrap();
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::ObserveName {
                    observation: observation("n".repeat(65_536)),
                    source: None,
                },
            )
            .unwrap();
    }
    let single = store
        .download_job_sources_after(current.token, 0, 1)
        .unwrap();
    assert_eq!(single.sources.len(), 1);
    assert!(single.has_more);

    let first = store
        .download_job_sources_after(current.token, 0, 256)
        .unwrap();
    assert!(!first.sources.is_empty() && first.sources.len() < 20);
    assert!(first.has_more);
    assert_eq!(first.sources[0].id, single.sources[0].id);
    let frontier = first.sources.last().unwrap().id;

    let second = store
        .download_job_sources_after(current.token, frontier.get(), 256)
        .unwrap();
    assert_eq!(first.sources.len() + second.sources.len(), 20);
    assert!(second.sources[0].id > frontier);
    assert!(!second.has_more);
    let last = second.sources.last().unwrap().id;
    let empty = store
        .download_job_sources_after(current.token, last.get(), 1)
        .unwrap();
    assert!(empty.sources.is_empty());
    assert!(!empty.has_more);
    assert_eq!(
        store
            .download_job_source_endpoints_after(current.token, 0, 256)
            .unwrap()
            .len(),
        20
    );
    let mut count = 0;
    let mut after = 0;
    loop {
        let page = store
            .download_job_names_after(current.token, after, 256)
            .unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page[0].id > after);
        after = page.last().unwrap().id;
        count += page.len();
    }
    assert_eq!(count, 20);
    // Geometry hydration does not materialize either diagnostic relation.
    let mut events = 0;
    assert!(
        store
            .stream_download_execution(current.token, |_| {
                events += 1;
                Ok(())
            })
            .unwrap()
    );
    assert_eq!(events, 1);
    store.connection().unwrap().execute("UPDATE download_job_sources SET file_comment=?2 WHERE job_id=?1 AND id=(SELECT min(id) FROM download_job_sources WHERE job_id=?1)",
        params![current.token.job_id,"x".repeat(65_537)]).unwrap();
    assert!(
        store
            .download_job_sources_after(current.token, 0, 256)
            .is_err()
    );
}

#[test]
fn source_rediscovery_preserves_description_and_first_seen() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    let mut input = source(1, "retained comment".into());
    input.user_hash = Some("77".repeat(16));
    input.connect_options = Some(0);
    store
        .apply_download_peer_delta(
            current.token,
            &MetadataDownloadPeerDelta::Source {
                source: input.clone(),
                description_only: false,
            },
        )
        .unwrap();
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE download_job_sources SET first_seen_at_s=1 WHERE job_id=?1",
            [current.token.job_id],
        )
        .unwrap();
    store
        .apply_download_peer_delta(
            current.token,
            &MetadataDownloadPeerDelta::Source {
                source: source(1, String::new()),
                description_only: false,
            },
        )
        .unwrap();
    let page = store
        .download_job_sources_after(current.token, 0, 256)
        .unwrap()
        .sources;
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].source, input);
    let first: i64 = store
        .connection()
        .unwrap()
        .query_row(
            "SELECT first_seen_at_s FROM download_job_sources WHERE job_id=?1",
            [current.token.job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(first, 1);
}

#[test]
fn payload_verification_does_not_freeze_name_but_attempt_and_terminal_completion_do() {
    let store = MetadataStore::in_memory().unwrap();
    let current = job(&store);
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE download_jobs SET payload_complete=1 WHERE id=?1",
            [current.token.job_id],
        )
        .unwrap();
    assert!(
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Rename("operator-before-attempt.bin".into())
            )
            .unwrap()
            .changed
    );
    let root = std::env::temp_dir();
    let attempt = uuid::Uuid::new_v4();
    store
        .begin_transfer_delivery_attempt(
            current.token,
            attempt,
            &root.join("delivered.bin"),
            &root.join(format!(".emulebb-delivery-{attempt}.tmp")),
            &root,
        )
        .unwrap();
    assert!(
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Rename("too-late.bin".into())
            )
            .is_err()
    );
    let snapshot = store
        .download_job_delivery_attempt(current.token.job_id)
        .unwrap()
        .unwrap();
    let target_id: i64 = store
        .connection()
        .unwrap()
        .query_row(
            "SELECT target_path_id FROM download_delivery_attempts WHERE job_id=?1",
            [current.token.job_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        store
            .settle_recovered_delivery_attempt(current.token, &snapshot)
            .unwrap()
    );
    // Establish a terminal historical fact; payload verification alone above
    // deliberately did not do this. A completed output cannot be renamed.
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE download_jobs SET delivery_state='delivered',delivery_ownership='unowned',
        delivered_path_id=?2 WHERE id=?1",
            params![current.token.job_id, target_id],
        )
        .unwrap();
    assert!(
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Rename("delivered.bin".into())
            )
            .is_err()
    );
    store
        .connection()
        .unwrap()
        .execute(
            "UPDATE download_jobs SET finalized_at_s=1 WHERE id=?1",
            [current.token.job_id],
        )
        .unwrap();
    assert!(
        store
            .apply_download_peer_delta(
                current.token,
                &MetadataDownloadPeerDelta::Rename("history.bin".into())
            )
            .is_err()
    );
    assert_eq!(
        store
            .download_job(current.token.job_id)
            .unwrap()
            .unwrap()
            .display_name,
        "operator-before-attempt.bin"
    );
}

mod discovery_batch;
mod verified_direct;
