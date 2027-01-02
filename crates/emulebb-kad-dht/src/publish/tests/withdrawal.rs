//! Paused time and the production transport boundary, without live peers.
use super::super::{
    KeywordPublishGuard, SourcePublishGuard, build_notes_publish_packet,
    build_source_publish_packet, execute_keyword_publish_fanout,
    execute_publish_fanout_for_contacts, publish_source, record_keyword_publish_results,
    while_current,
};
use super::*;
use emulebb_kad_net::{
    MockTransport, ObfuscationLayer, RpcConfig, RpcManager, RpcWorkClass::Publish,
};
use emulebb_kad_routing::RoutingTable;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::time::Instant;

fn fixture() -> (RpcManager, Arc<MockTransport>) {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        transport.clone(),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig {
            max_outbound_pps: 0,
            class_budgets: emulebb_kad_net::RpcClassBudgetConfig {
                publish_max_outbound_pps: 1,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    (rpc, transport)
}

async fn fill_lookup_window(rpc: &RpcManager, transport: &MockTransport, index: &TraversalContact) {
    // Saturate the shared IP budget with other file hashes. A detached
    // request for this same target would own its reply on the real RPC clock.
    for other in 10..15 {
        let request = KadPacket::Req(emulebb_kad_proto::packet::Req {
            count: 2,
            target: NodeId::from_bytes([other; 16]),
            recipient_id: index.id,
        });
        rpc.send_with_class(index.addr, &request, Publish)
            .await
            .unwrap();
    }
    assert_eq!(transport.drain_outgoing().len(), 5);
}

#[tokio::test(start_paused = true)]
async fn buddy_port_change_refreshes_an_acknowledged_index_skipped_by_lookup_pacing() {
    let (rpc, transport) = fixture();
    let receiver = rpc.start();
    let publisher = NodeId::from_bytes([7; 16]);
    let file = Ed2kHash::from_bytes([9; 16]);
    let target = NodeId::from_be_bytes(file.0);
    let contacts = [close_publish_contact(1, 1), close_publish_contact(2, 2)];
    let [first, second] = &contacts;
    let mut table = RoutingTable::new(publisher);
    for peer in &contacts {
        let IpAddr::V4(ip) = peer.addr.ip() else {
            unreachable!()
        };
        let mut contact = Contact::new(peer.id, ip, peer.addr.port(), 4662, peer.version);
        contact.verified = true;
        contact.mark_alive();
        table.add_contact(contact).unwrap();
    }
    let table = tokio::sync::Mutex::new(table);
    let relay = Ipv4Addr::new(127, 0, 0, 9);
    let indexes = super::super::BuddySourceIndexes::default();
    let current_port = Arc::new(AtomicUsize::new(4700));
    let guard_for = |port: u16| {
        let current_port = current_port.clone();
        SourcePublishGuard::new(move || current_port.load(Ordering::Relaxed) == usize::from(port))
            .with_buddy_indexes(&indexes, std::net::SocketAddrV4::new(relay, port))
    };
    let tags = |port: u16| {
        let mut tags = vec![
            Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(3)),
            Tag::new_short(
                tag_name::SERVERIP,
                TagValue::UInt(u64::from(u32::from_le_bytes(relay.octets()))),
            ),
            Tag::new_short(tag_name::SERVERPORT, TagValue::UInt(u64::from(port))),
            Tag::new_short(tag_name::BUDDYHASH, TagValue::String("F8".repeat(16))),
        ];
        tags.extend(full_source_publish_tags().into_iter().skip(1));
        tags
    };
    let assert_stores = |port| {
        let expected = build_source_publish_packet(target, publisher, &tags(port), first.version)
            .encode()
            .unwrap();
        let mut sent = transport.drain_outgoing();
        sent.sort_by_key(|(addr, _)| *addr);
        assert_eq!(sent.len(), 2, "source recipients for relay port {port}");
        assert_eq!(
            sent,
            [(first.addr, expected.clone()), (second.addr, expected)]
        );
    };
    let guard = guard_for(4700);
    let old = execute_publish_fanout_for_contacts(
        &rpc,
        &contacts,
        Publish,
        Some(guard.clone()),
        |peer| build_source_publish_packet(target, publisher, &tags(4700), peer.version),
    );
    let rotate = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_stores(4700);
        transport
            .inject(publish_res(91).encode().unwrap(), first.addr)
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(rpc.matched_response_count(), 1);
        current_port.store(4701, Ordering::Relaxed);
    };
    let (result, ()) = tokio::join!(while_current(Some(guard), async { Ok(old.await) }), rotate);
    assert!(matches!(result, Err(DhtError::SearchBusy)));

    // The second STORE was cancelled. Let its response quarantine expire,
    // then exhaust only the first index's lookup budget.
    tokio::time::advance(super::super::PUBLISH_RESPONSE_TIMEOUT).await;
    fill_lookup_window(&rpc, &transport, first).await;
    let replacement = publish_source(
        &rpc,
        &table,
        publisher,
        file,
        tags(4701),
        2,
        Publish,
        None,
        None,
        Some(guard_for(4701)),
    );
    let answer = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let sent = transport.drain_outgoing();
        let [(addr, bytes)] = sent.as_slice() else {
            panic!("expected only the second index's lookup")
        };
        assert_eq!(*addr, second.addr);
        assert!(matches!(
            KadPacket::decode(bytes).unwrap(),
            KadPacket::Req(req) if req.target == target && req.recipient_id == second.id
        ));
        let reply = KadPacket::Res(Res {
            target,
            contacts: Vec::new(),
        });
        transport.inject(reply.encode().unwrap(), second.addr).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_stores(4701);
        transport
            .inject(publish_res(7).encode().unwrap(), second.addr)
            .await;
    };
    let (result, ()) = tokio::join!(replacement, answer);
    let stats = result.unwrap();
    assert_eq!(stats.closest_contacts_considered, 1);
    assert_eq!(stats.attempted_contacts, 2);
    assert_eq!(stats.acked_contacts, 1);
    assert_eq!(stats.timed_out_contacts, 1);
    assert_eq!(stats.load_responses, 1);
    assert_eq!(stats.total_load, 7);
    receiver.abort();
}

#[tokio::test(start_paused = true)]
async fn store_lookup_distinguishes_local_refusals_from_remote_timeouts() {
    let (rpc, transport) = fixture();
    let receiver = rpc.start();
    let publisher = NodeId::from_bytes([7; 16]);
    let target = NodeId::from_bytes([3; 16]);
    let table = tokio::sync::Mutex::new(RoutingTable::new(publisher));
    let resolve = || {
        super::super::resolve_publish_contacts(
            &rpc,
            &table,
            target,
            1,
            PUBLISH_SOURCE_LOOKUP_TIMEOUT,
            Publish,
            None,
            None,
        )
    };
    assert!(matches!(
        resolve().await,
        Err(DhtError::PublishNoClosestContacts)
    ));

    let index = close_publish_contact(1, 1);
    fill_lookup_window(&rpc, &transport, &index).await;

    let add_peer = |table: &mut RoutingTable, host| {
        let peer = close_publish_contact(host, host);
        let mut contact = Contact::new(
            peer.id,
            Ipv4Addr::new(127, 0, 0, host),
            peer.addr.port(),
            4662,
            peer.version,
        );
        contact.verified = true;
        contact.mark_alive();
        table.add_contact(contact).unwrap();
    };
    add_peer(&mut *table.lock().await, 1);
    assert!(matches!(
        resolve().await,
        Err(DhtError::Net(emulebb_kad_net::NetError::RateLimited))
    ));
    assert!(transport.drain_outgoing().is_empty());

    // One real timeout must survive alongside the local refusal.
    add_peer(&mut *table.lock().await, 2);
    let mixed = resolve().await.unwrap_err();
    assert!(!mixed.is_rate_limited());
    assert!(matches!(mixed, DhtError::PublishLookupPartiallyPaced));
    let sent = transport.drain_outgoing();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, close_publish_contact(2, 2).addr);

    // Once both peers have credit, silence alone is a normal lookup failure.
    tokio::time::advance(emulebb_kad_net::DESTINATION_WINDOW).await;
    assert!(matches!(
        resolve().await,
        Err(DhtError::PublishNoClosestContacts)
    ));
    assert_eq!(transport.drain_outgoing().len(), 2);

    tokio::time::advance(emulebb_kad_net::DESTINATION_WINDOW).await;
    let answer = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let sent = transport.drain_outgoing();
        assert!(sent.iter().any(|(addr, _)| *addr == index.addr));
        let reply = KadPacket::Res(Res {
            target,
            contacts: Vec::new(),
        });
        transport.inject(reply.encode().unwrap(), index.addr).await;
    };
    let (result, ()) = tokio::join!(resolve(), answer);
    let (contacts, _) = result.unwrap();
    assert_eq!(contacts[0].addr, index.addr);
    receiver.abort();
}

#[tokio::test(start_paused = true)]
async fn keyword_group_skips_a_short_window_without_spending_its_remaining_credit() {
    let (rpc, transport) = fixture();
    let busy = close_publish_contact(1, 1);
    let mut changed = close_publish_contact(2, 1);
    changed.addr.set_port(4673);
    let free = close_publish_contact(3, 2);
    let entries = keyword_entries(150);
    let target = NodeId::from_bytes([35; 16]);
    let prior = build_keyword_publish_packet(NodeId::ZERO, &entries[..1], busy.version);
    rpc.send_with_class(busy.addr, &prior, Publish)
        .await
        .unwrap();
    assert_eq!(transport.drain_outgoing().len(), 1);

    let start = Instant::now();
    let contacts = [changed, free];
    let (chunks, replies) =
        execute_keyword_publish_fanout(&rpc, &contacts, Publish, target, &entries, None)
            .await
            .unwrap();
    assert_eq!(chunks, 3);
    let sent = transport.drain_outgoing();
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|(addr, _)| *addr == contacts[1].addr));
    let mut stats = PublishAttemptStats {
        attempted_contacts: 1,
        ..Default::default()
    };
    assert!(matches!(
        record_keyword_publish_results(&mut stats, chunks, replies.into_iter().take(1).collect()),
        Err(DhtError::Net(emulebb_kad_net::NetError::RateLimited))
    ));
    assert!(start.elapsed() < emulebb_kad_net::DESTINATION_WINDOW);
    let _ = execute_keyword_publish_fanout(
        &rpc,
        &contacts[..1],
        Publish,
        NodeId::from_bytes([36; 16]),
        &entries[..100],
        None,
    )
    .await
    .unwrap();
    let sent = transport.drain_outgoing();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|(addr, _)| *addr == contacts[0].addr));
}

#[tokio::test(start_paused = true)]
async fn keyword_groups_competing_for_one_ip_cannot_split_destination_credit() {
    let (rpc, transport) = fixture();
    let contacts = [close_publish_contact(1, 1)];
    let entries = keyword_entries(100);
    let publish = |id| {
        execute_keyword_publish_fanout(
            &rpc,
            &contacts,
            Publish,
            NodeId::from_bytes([id; 16]),
            &entries,
            None,
        )
    };
    let (first, second) = tokio::join!(publish(1), publish(2));
    let mut deferred = 0;
    for result in [first, second] {
        let (chunks, replies) = result.unwrap();
        let mut stats = PublishAttemptStats {
            attempted_contacts: 1,
            ..Default::default()
        };
        match record_keyword_publish_results(&mut stats, chunks, replies) {
            Err(DhtError::Net(emulebb_kad_net::NetError::RateLimited)) => deferred += 1,
            Ok(()) => assert_eq!(stats.timed_out_contacts, 1),
            other => panic!("unexpected keyword outcome: {other:?}"),
        }
    }
    assert_eq!(deferred, 1);
    assert_eq!(transport.drain_outgoing().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn pacing_prunes_individual_keywords_and_skips_newly_empty_chunks() {
    let (rpc, transport) = fixture();
    let receiver = rpc.start();
    let contacts = [close_publish_contact(1, 1)];
    let entries = keyword_entries(52);
    let target = NodeId::from_bytes([35; 16]);
    rpc.send_with_class(contacts[0].addr, &KadPacket::Ping, Publish)
        .await
        .unwrap();
    assert_eq!(transport.drain_outgoing().len(), 1);
    let start = Instant::now();
    let checked = Arc::new(AtomicUsize::new(0));
    let guard = KeywordPublishGuard::new({
        let checked = checked.clone();
        move |hash| {
            if start.elapsed() < Duration::from_millis(500) {
                checked.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                hash == Ed2kHash::from_bytes([0; 16])
            }
        }
    });
    let work =
        execute_keyword_publish_fanout(&rpc, &contacts, Publish, target, &entries, Some(guard));
    let responder = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(checked.load(Ordering::Relaxed) >= 52);
        assert!(transport.drain_outgoing().is_empty());
        tokio::time::sleep(Duration::from_secs(1)).await;
        let outgoing = transport.drain_outgoing();
        let [(peer, bytes)] = outgoing.as_slice() else {
            panic!("expected a single nonempty keyword packet")
        };
        let KadPacket::PublishKeyReq(request) = KadPacket::decode(bytes).unwrap() else {
            panic!("expected a keyword store")
        };
        assert_eq!(request.target, target);
        assert_eq!(request.entries.len(), 1);
        assert_eq!(request.entries[0].hash, entries[0].file_hash);
        let response = KadPacket::PublishRes(PublishRes {
            target,
            load: 7,
            options: None,
        });
        transport.inject(response.encode().unwrap(), *peer).await;
    };
    let (result, ()) = tokio::join!(work, responder);
    let (chunks, replies) = result.unwrap();
    assert_eq!(chunks, 1);
    let mut stats = PublishAttemptStats {
        attempted_contacts: 1,
        ..Default::default()
    };
    record_keyword_publish_results(&mut stats, chunks, replies).unwrap();
    assert_eq!(stats.fully_acked_keyword_contacts, 1);
    assert_eq!(stats.acked_contacts, 1);
    assert!(transport.drain_outgoing().is_empty());
    receiver.abort();
}

#[tokio::test(start_paused = true)]
async fn last_copy_withdrawal_stops_a_silent_lookup_before_its_network_timeout() {
    let (rpc, transport) = fixture();
    let publisher = NodeId::from_bytes([7; 16]);
    let mut table = RoutingTable::new(publisher);
    let mut contact = Contact::new(
        NodeId::from_bytes([1; 16]),
        Ipv4Addr::LOCALHOST,
        4672,
        4662,
        9,
    );
    contact.verified = true;
    contact.mark_alive();
    table.add_contact(contact).unwrap();
    let table = tokio::sync::Mutex::new(table);
    let copies = Arc::new(AtomicUsize::new(2));
    let guard = SourcePublishGuard::new({
        let copies = copies.clone();
        move || copies.load(Ordering::Relaxed) > 0
    });
    let start = Instant::now();
    let task = publish_source(
        &rpc,
        &table,
        publisher,
        Ed2kHash::from_bytes([3; 16]),
        full_source_publish_tags(),
        1,
        Publish,
        None,
        None,
        Some(guard.clone()),
    );
    let updates = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let wire = transport.drain_outgoing();
        assert_eq!(wire.len(), 1);
        assert!(matches!(
            KadPacket::decode(&wire[0].1).unwrap(),
            KadPacket::Req(_)
        ));
        copies.store(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(300)).await;
        copies.store(0, Ordering::Relaxed);
    };
    let (result, ()) = tokio::join!(while_current(Some(guard), task), updates);
    assert!(matches!(result, Err(DhtError::SearchBusy)));
    assert!(
        start.elapsed() >= Duration::from_millis(500) && start.elapsed() < Duration::from_secs(1)
    );
    assert!(transport.drain_outgoing().is_empty());
}

#[tokio::test(start_paused = true)]
async fn source_and_note_guards_discard_late_ack_and_cancel_remaining_recipients() {
    for note in [false, true] {
        let (rpc, transport) = fixture();
        let receiver = rpc.start();
        let target = NodeId::from_bytes([2; 16]);
        let publisher = NodeId::from_bytes([7; 16]);
        let contacts = [close_publish_contact(1, 1), close_publish_contact(2, 2)];
        let generation = Arc::new(AtomicUsize::new(1));
        let guard = SourcePublishGuard::new({
            let generation = generation.clone();
            move || generation.load(Ordering::Relaxed) == 1
        });
        let work = execute_publish_fanout_for_contacts(
            &rpc,
            &contacts,
            Publish,
            Some(guard.clone()),
            |peer| {
                if note {
                    build_notes_publish_packet(
                        target,
                        publisher,
                        &full_notes_publish_tags(),
                        peer.version,
                    )
                } else {
                    build_source_publish_packet(
                        target,
                        publisher,
                        &full_source_publish_tags(),
                        peer.version,
                    )
                }
            },
        );
        let withdraw = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let wire = transport.drain_outgoing();
            let [(addr, bytes)] = wire.as_slice() else {
                panic!("expected a single first dispatch")
            };
            let packet = KadPacket::decode(bytes).unwrap();
            assert!(matches!(packet, KadPacket::PublishNotesReq(_)) == note);
            assert!(matches!(packet, KadPacket::PublishSourceReq(_)) != note);
            generation.store(2, Ordering::Relaxed);
            let reply = KadPacket::PublishRes(PublishRes {
                target,
                load: 1,
                options: None,
            });
            transport.inject(reply.encode().unwrap(), *addr).await;
        };
        let (result, ()) = tokio::join!(
            while_current(Some(guard), async { Ok(work.await) }),
            withdraw
        );
        assert!(matches!(result, Err(DhtError::SearchBusy)));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(transport.drain_outgoing().is_empty());
        receiver.abort();
    }
}
