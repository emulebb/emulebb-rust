//! Exercise the production UDP store loop with separate publishers and reader.

use super::*;
use emulebb_index::{
    KadKeywordPublishSnapshot, KadKeywordPublisherObservation, KadPublishCacheSnapshot,
};

async fn with_store(config: KadLocalStoreConfig, check: impl AsyncFnOnce(&KadLocalStoreRuntime)) {
    let root = unique_runtime_dir("kad-publish-admission");
    let network = test_network_config_with_store(&root, config, SnoopQueueConfig::default());
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let runtime = publication_runtime(&core, network, reachability.writer()).await;
    let dht_task = runtime.dht.start();
    let shutdown = Arc::new(AtomicBool::new(false));
    // Subscribe the serial store loop before the first request can arrive.
    tokio::join!(
        biased;
        run_kad_local_store_loop(runtime.clone(), Arc::clone(&shutdown)),
        async {
            check(&runtime).await;
            shutdown.store(true, Ordering::SeqCst);
        },
    );
    dht_task.abort();
}

async fn peer(last_octet: u8) -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::new(127, 0, 0, last_octet), 0))
        .await
        .unwrap()
}

async fn dispatch(dht: &DhtNode, socket: &UdpSocket, request: KadPacket) {
    let mut inbound = dht.subscribe_packets();
    socket
        .send_to(&request.encode().unwrap(), dht.bind_addr().unwrap())
        .await
        .unwrap();
    // A missing reply only proves refusal if the request reached the store loop.
    let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
        .await
        .expect("expected the packet to reach Kad dispatch")
        .unwrap();
    assert_eq!(received.from, socket.local_addr().unwrap());
    assert_eq!(received.packet.opcode(), request.opcode());
}

async fn expect_no_reply(socket: &UdpSocket, node: SocketAddr) {
    // PONG marks the next request on this socket. Any reply to the preceding
    // publication or lookup would be queued ahead of it.
    socket.send_to(&[0xE4, 0x60], node).await.unwrap();
    assert!(matches!(
        receive_kad_response(socket, node).await,
        KadPacket::Pong(pong) if pong.udp_port == socket.local_addr().unwrap().port()
    ));
}

async fn expect_ack(socket: &UdpSocket, node: SocketAddr, target: NodeId, load: u8) {
    let KadPacket::PublishRes(reply) = receive_kad_response(socket, node).await else {
        panic!("expected a publication response");
    };
    assert_eq!(reply.target, target);
    assert_eq!(reply.load, load);
    assert_eq!(reply.options, None);
}

#[tokio::test]
async fn file_publish_replies_match_what_a_reader_can_retrieve_at_capacity() {
    let config = KadLocalStoreConfig {
        enabled: true,
        source_capacity: 3,
        notes_capacity: 3,
        source_per_file_capacity: 1,
        notes_per_file_capacity: 1,
        source_ttl: Duration::from_secs(60),
        notes_ttl: Duration::from_secs(60),
        ..Default::default()
    };
    with_store(config, async |runtime| {
        let node = runtime.dht.bind_addr().unwrap();
        let first = peer(1).await;
        let second = peer(2).await;
        let third = peer(3).await;
        let reader = peer(1).await;
        let publish = async |socket: &UdpSocket, target, id, expected| {
            let publisher_id = NodeId::from_bytes([id; 16]);
            for request in [
                KadPacket::PublishSourceReq(PublishSourceReq {
                    target,
                    publisher_id,
                    tags: vec![
                        Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(1)),
                        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
                        Tag::filesize(456),
                    ],
                }),
                KadPacket::PublishNotesReq(PublishNotesReq {
                    target,
                    publisher_id,
                    tags: vec![Tag::filesize(456), Tag::filename("Sample Title")],
                }),
            ] {
                dispatch(&runtime.dht, socket, request).await;
                match expected {
                    Some(load) => expect_ack(socket, node, target, load).await,
                    None => expect_no_reply(socket, node).await,
                }
            }
        };
        let read = async |target, ids: &[u8]| {
            for request in [
                KadPacket::SearchSourceReq(SearchSourceReq {
                    target,
                    start_position: 0,
                    size: 456,
                }),
                KadPacket::SearchNotesReq(SearchNotesReq { target, size: 456 }),
            ] {
                dispatch(&runtime.dht, &reader, request).await;
                if ids.is_empty() {
                    expect_no_reply(&reader, node).await;
                    continue;
                }
                let KadPacket::SearchRes(reply) = receive_kad_response(&reader, node).await else {
                    panic!("expected a search response");
                };
                assert_eq!(reply.sender_id, runtime.dht.own_id());
                assert_eq!(reply.target, target);
                let actual: Vec<_> = reply.results.iter().map(|entry| entry.entry_id).collect();
                let expected: Vec<_> = ids
                    .iter()
                    .map(|&id| Ed2kHash::from_bytes([id; 16]))
                    .collect();
                assert_eq!(actual, expected);
            }
        };
        let hot = NodeId::from_bytes([0x11; 16]);
        let other = NodeId::from_bytes([0x22; 16]);
        let absent = NodeId::from_bytes([0x33; 16]);
        publish(&first, hot, 1, Some(1)).await;
        publish(&second, hot, 2, Some(100)).await;
        publish(&first, other, 3, Some(1)).await;
        publish(&third, absent, 4, None).await;
        read(absent, &[]).await;
        read(hot, &[2, 1]).await;
        read(other, &[3]).await;

        // Refresh in place, then recycle only the oldest slot of the hot file.
        publish(&first, other, 5, Some(100)).await;
        publish(&third, hot, 6, Some(100)).await;
        read(other, &[5]).await;
        read(hot, &[6, 2]).await;

        runtime
            .local_store
            .lock()
            .await
            .expire_publish_cache_at(time::OffsetDateTime::now_utc() + config.source_ttl);
        read(hot, &[]).await;
        publish(&third, absent, 4, Some(1)).await;
        read(absent, &[4]).await;
    })
    .await;
}

#[tokio::test]
async fn full_keyword_store_reports_refusal_and_keeps_the_readers_files_until_expiry() {
    use emulebb_kad_proto::SearchKeyReq;
    let config = KadLocalStoreConfig {
        enabled: true,
        keyword_capacity: 2,
        keyword_ttl: Duration::from_secs(60),
        ..Default::default()
    };
    with_store(config, async |runtime| {
        let node = runtime.dht.bind_addr().unwrap();
        let publisher = peer(1).await;
        let reader = peer(2).await;
        let target = runtime.dht.own_id();
        let mut neighbor = target.to_be_bytes();
        neighbor[15] ^= 1;
        let other = NodeId::from_be_bytes(neighbor);
        let hash = |id| Ed2kHash::from_bytes([id; 16]);
        let publish = async |target, ids: &[u8], load| {
            let entries = ids
                .iter()
                .map(|&id| PublishEntry {
                    hash: hash(id),
                    tags: vec![Tag::filename("Sample Title"), Tag::filesize(456)],
                })
                .collect();
            dispatch(
                &runtime.dht,
                &publisher,
                KadPacket::PublishKeyReq(PublishKeyReq { target, entries }),
            )
            .await;
            expect_ack(&publisher, node, target, load).await;
        };
        let read = async |target, ids: &[u8]| {
            let request = KadPacket::SearchKeyReq(SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            });
            dispatch(&runtime.dht, &reader, request).await;
            if ids.is_empty() {
                expect_no_reply(&reader, node).await;
                return;
            }
            let KadPacket::SearchRes(reply) = receive_kad_response(&reader, node).await else {
                panic!("expected a keyword result");
            };
            assert_eq!(reply.sender_id, runtime.dht.own_id());
            assert_eq!(reply.target, target);
            assert!(
                reply
                    .results
                    .iter()
                    .map(|row| row.entry_id)
                    .eq(ids.iter().copied().map(hash))
            );
        };

        publish(target, &[1], 1).await;
        publish(target, &[2], 0).await;
        publish(other, &[3], 100).await;
        read(other, &[]).await;
        publish(target, &[3, 1], 100).await;
        publish(target, &[2], 0).await;
        read(target, &[1, 2]).await;
        runtime
            .local_store
            .lock()
            .await
            .expire_publish_cache_at(time::OffsetDateTime::now_utc() + config.keyword_ttl);
        read(target, &[]).await;
        publish(other, &[3], 1).await;
        read(other, &[3]).await;
    })
    .await;
}

#[tokio::test]
async fn saturated_keyword_still_reports_load_100_without_inserting() {
    let config = KadLocalStoreConfig {
        enabled: true,
        ..Default::default()
    };
    with_store(config, async |runtime| {
        let node = runtime.dht.bind_addr().unwrap();
        let publisher = peer(1).await;
        let target = runtime.dht.own_id();
        // Hydrate exactly stock KADEMLIAMAXINDEX to avoid publishing
        // the whole bucket one packet at a time.
        let now = time::OffsetDateTime::now_utc();
        let snapshot = KadPublishCacheSnapshot {
            keyword_publishes: (0..50_000_u128)
                .map(|index| KadKeywordPublishSnapshot {
                    observed_at: now,
                    target,
                    file_hash: Ed2kHash::from_bytes(index.to_be_bytes()),
                    tags: vec![Tag::filesize(456)],
                    load: None,
                    publisher_observations: vec![KadKeywordPublisherObservation {
                        publisher: Ipv4Addr::new(192, 0, 2, 1),
                        name: None,
                        first_seen: now,
                        last_seen: now,
                        aich_root: None,
                    }],
                })
                .collect(),
            ..Default::default()
        };
        let mut store = runtime.local_store.lock().await;
        store.merge_publish_snapshot(snapshot, now);
        assert_eq!(store.keyword_entry_count(), 50_000);
        drop(store);
        let request = KadPacket::PublishKeyReq(PublishKeyReq {
            target,
            entries: vec![PublishEntry {
                hash: Ed2kHash::from_bytes([0xAB; 16]),
                tags: vec![Tag::filename("Sample Title"), Tag::filesize(456)],
            }],
        });
        dispatch(&runtime.dht, &publisher, request).await;
        expect_ack(&publisher, node, target, 100).await;
        let mut store = runtime.local_store.lock().await;
        assert_eq!(store.keyword_entry_count(), 50_000);
        assert!(store.take_publish_cache_delta().is_none());
    })
    .await;
}
