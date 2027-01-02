//! Packet sources on the shared Kad and client-UDP socket across route changes.

mod peer_reask;

use super::*;
use emulebb_ed2k::networking::{EgressBinding, EgressRoute};
use tokio::time::timeout;

const PRIMARY: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SECONDARY: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const NEXT_SOURCE: Ipv4Addr = if cfg!(target_os = "linux") {
    SECONDARY
} else {
    PRIMARY
};
const DEADLINE: Duration = Duration::from_secs(3);

fn binding_core(source: Ipv4Addr, udp: IpAddr, route: EgressRoute) -> EmulebbCore {
    let root = unique_runtime_dir("shared-udp-binding");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig {
            enabled: true,
            ..Default::default()
        },
        SnoopQueueConfig::default(),
    );
    network.bind_ip = source;
    network.kad_bind_addr = SocketAddr::new(udp, 0);
    network.listen_port = 0;
    network.p2p_bind_ip = None;
    if route == EgressRoute::StrictInterface {
        network.p2p_bind_ip = Some(source);
        network.vpn_guard.mode = emulebb_settings::product::VpnMode::Block;
        network.vpn_interface_bound_runtime = Some(Arc::new(AtomicBool::new(true)));
    }
    network.egress_route = route;
    network.nat_config.enabled = false;
    network.ed2k.enable_udp_reask = true;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    // Keep discovery off. The fixture controls when the real receive queue
    // drains into the store handler, including after a route replacement.
    let index = test_index_with_settings(
        FileIndex::in_memory().unwrap(),
        serde_json::json!({"network": {"kadEnabled": false, "publicStun": false}}),
    );
    EmulebbCore::new_with_network("test", index, &root, Some(network)).unwrap()
}

#[tokio::test]
async fn shared_udp_refuses_wildcard_and_mismatched_active_sources() {
    let any = Ipv4Addr::UNSPECIFIED;
    let group = Ipv4Addr::new(239, 0, 0, 1);
    for (source, udp) in [
        (any, IpAddr::V4(any)),
        (PRIMARY, IpAddr::V4(any)),
        (PRIMARY, IpAddr::V4(SECONDARY)),
        (PRIMARY, IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        (group, IpAddr::V4(group)),
        (Ipv4Addr::BROADCAST, IpAddr::V4(Ipv4Addr::BROADCAST)),
    ] {
        let core = binding_core(source, udp, EgressRoute::DirectSystemRoute);
        let error = core.connect_ed2k().await.unwrap_err();
        assert!(
            error.to_string().contains("admitted unicast IPv4"),
            "{error:#}"
        );
        assert!(core.ed2k_runtime.lock().await.is_none());
        assert!(core.vpn_guard_egress.borrow().p2p.is_none());
        core.drain_persistence().await.unwrap();
    }
}

async fn start_listener(core: &EmulebbCore, source: Ipv4Addr) -> KadLocalStoreRuntime {
    core.connect_ed2k().await.unwrap();
    core.disconnect_ed2k_server().await.unwrap();
    let (dht, writer) = {
        let slot = core.ed2k_runtime.lock().await;
        let active = slot.as_ref().unwrap();
        (active.dht.clone(), active.reachability.lock().writer())
    };
    let local = dht.bind_addr().unwrap();
    assert_eq!(local.ip(), source);
    assert_ne!(local.port(), 0);
    dht.set_running(true);
    let network = core.admitted_ed2k_network().unwrap();
    protocol_runtime(core, network.as_ref().clone(), writer, dht).await
}

async fn enqueue(dht: &DhtNode, peer: &UdpSocket, request: KadPacket) -> ReceivedKadPacket {
    let mut inbox = dht.subscribe_packets();
    peer.send_to(&request.encode().unwrap(), dht.bind_addr().unwrap())
        .await
        .unwrap();
    let received = timeout(DEADLINE, inbox.recv()).await.unwrap().unwrap();
    assert_eq!(received.from, peer.local_addr().unwrap());
    assert_eq!(received.packet.opcode(), request.opcode());
    assert!(!received.was_obfuscated);
    received
}

async fn check_plain_replies(runtime: &KadLocalStoreRuntime, peer: &UdpSocket) {
    let local = runtime.dht.bind_addr().unwrap();
    let request = enqueue(&runtime.dht, peer, KadPacket::Ping).await;
    handle_kad_local_store_packet(runtime, request, &mut JoinSet::new())
        .await
        .unwrap();
    assert!(matches!(
        receive_kad_response(peer, local).await,
        KadPacket::Pong(pong) if pong.udp_port == peer.local_addr().unwrap().port()
    ));

    // Keep the unregistered peer case across both socket generations.
    let mut reask = [0x37; 18];
    reask[..2].copy_from_slice(&[0xC5, 0x90]);
    peer.send_to(&reask, local).await.unwrap();
    let mut data = [0; 64];
    let (len, sender) = timeout(DEADLINE, peer.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender, local);
    assert_eq!(&data[..len], &[0xC5, 0x92]); // OP_FILENOTFOUND
}

async fn enqueue_search(
    runtime: &KadLocalStoreRuntime,
    peer: &UdpSocket,
) -> (ReceivedKadPacket, Vec<PublishEntry>) {
    let target = runtime.dht.own_id();
    let entries: Vec<_> = (1..=12)
        .map(|index| PublishEntry {
            hash: Ed2kHash::from_bytes([index; 16]),
            tags: vec![
                Tag::filename(format!("Sample {index:02} {}", "x".repeat(210))),
                Tag::filesize(4096),
            ],
        })
        .collect();
    runtime
        .local_store
        .lock()
        .await
        .record_keyword_publish_batch(target, &entries, PRIMARY, OffsetDateTime::now_utc());
    let search = KadPacket::SearchKeyReq(SearchKeyReq {
        target,
        start_position: 0,
        restrictive_payload: Vec::new(),
    });
    (enqueue(&runtime.dht, peer, search).await, entries)
}

async fn check_search_pages(
    runtime: &KadLocalStoreRuntime,
    peer: &UdpSocket,
    (request, entries): (ReceivedKadPacket, Vec<PublishEntry>),
) {
    let local = runtime.dht.bind_addr().unwrap();
    let target = runtime.dht.own_id();
    handle_kad_local_store_packet(runtime, request, &mut JoinSet::new())
        .await
        .unwrap();
    let mut results = Vec::new();
    let mut pages = 0;
    while results.len() < entries.len() {
        let KadPacket::SearchRes(page) = receive_kad_response(peer, local).await else {
            panic!("expected a keyword result");
        };
        assert_eq!(page.target, target);
        assert!(!page.results.is_empty());
        pages += 1;
        results.extend(page.results.into_iter().map(|row| row.entry_id));
    }
    assert!(pages > 1);
    assert!(
        results
            .into_iter()
            .eq(entries.iter().map(|entry| entry.hash))
    );
}

#[cfg(target_os = "linux")]
async fn check_wildcard_baseline(peer: &UdpSocket) {
    // Linux routes 127/8 locally. A wildcard send back to the same peer
    // chooses the primary address even when it received on the secondary.
    let wildcard = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let port = wildcard.local_addr().unwrap().port();
    peer.send_to(b"probe", (SECONDARY, port)).await.unwrap();
    let mut data = [0; 16];
    let (_, from) = timeout(DEADLINE, wildcard.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, peer.local_addr().unwrap());
    wildcard.send_to(b"reply", from).await.unwrap();
    let (_, sender) = timeout(DEADLINE, peer.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender, SocketAddr::from((PRIMARY, port)));
}

#[tokio::test]
async fn shared_udp_replies_follow_readmission_and_discard_retired_work() {
    let peer = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    #[cfg(target_os = "linux")]
    check_wildcard_baseline(&peer).await;
    let any = Ipv4Addr::UNSPECIFIED;
    let core = binding_core(any, any.into(), EgressRoute::UnavailableInterface);
    assert!(core.admitted_ed2k_network().is_none());
    assert!(core.connect_ed2k().await.is_err());
    core.ed2k_transfers
        .hydrate_initial_shared_catalog()
        .await
        .unwrap();
    let direct = |ip| Some(EgressBinding::new(ip, EgressRoute::DirectSystemRoute));
    core.publish_p2p_binding(direct(PRIMARY), None, false);
    let first = start_listener(&core, PRIMARY).await;
    check_plain_replies(&first, &peer).await;
    let waiting = enqueue(&first.dht, &peer, KadPacket::Ping).await;
    let (retired_search, _) = enqueue_search(&first, &peer).await;

    // On systems without a second loopback address replace the route while
    // retaining the IP. The old socket must be retired in either case.
    core.publish_observed_p2p_binding(direct(NEXT_SOURCE), None, false, true);
    assert!(first.dht.bind_addr().is_err());
    core.disconnect_ed2k().await.unwrap();
    let second = start_listener(&core, NEXT_SOURCE).await;
    assert!(!first.dht.same_instance(&second.dht));
    let search = enqueue_search(&second, &peer).await;
    assert!(
        handle_kad_local_store_packet(&first, waiting, &mut JoinSet::new())
            .await
            .is_err()
    );
    // Paging deliberately ignores individual send errors. No stale page may
    // reach the same peer ahead of the replacement listener's PONG.
    let before = first.dht.rpc_observability().work_classes;
    handle_kad_local_store_packet(&first, retired_search, &mut JoinSet::new())
        .await
        .unwrap();
    assert_eq!(first.dht.rpc_observability().work_classes, before);
    check_plain_replies(&second, &peer).await;
    check_keyed_reply(&second).await;
    check_keyed_search(&second, &peer, &search.1).await;
    check_search_pages(&second, &peer, search).await;
    assert!(core.ed2k_reachability.get().is_none());
    assert!(!core.ed2k_reachability.udp_port_is_peer_confirmed());
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

async fn keyed_peer(runtime: &KadLocalStoreRuntime) -> DhtNode {
    let peer = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((PRIMARY, 0))),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    peer.set_public_ip_for_udp_keys(Some(PRIMARY)).await;
    peer.register_peer_key(
        runtime.dht.bind_addr().unwrap(),
        runtime.dht.verify_key_for_ip(PRIMARY),
    );
    peer
}

async fn check_keyed_reply(runtime: &KadLocalStoreRuntime) {
    let local = runtime.dht.bind_addr().unwrap();
    let peer = keyed_peer(runtime).await;
    let mut replies = peer.subscribe_packets();
    let receiver = peer.start();
    let mut requests = runtime.dht.subscribe_packets();
    peer.send_packet(local, &KadPacket::Ping).await.unwrap();
    let request = timeout(DEADLINE, requests.recv()).await.unwrap().unwrap();
    assert!(request.was_obfuscated && request.receiver_verify_key_valid);
    handle_kad_local_store_packet(runtime, request, &mut JoinSet::new())
        .await
        .unwrap();
    let reply = timeout(DEADLINE, replies.recv()).await.unwrap().unwrap();
    assert_eq!(reply.from, local);
    assert!(reply.was_obfuscated && reply.receiver_verify_key_valid);
    assert!(matches!(
        reply.packet,
        KadPacket::Pong(pong) if pong.udp_port == peer.bind_addr().unwrap().port()
    ));
    peer.close_transport();
    timeout(DEADLINE, receiver).await.unwrap().unwrap();
}

async fn check_keyed_search(
    runtime: &KadLocalStoreRuntime,
    raw: &UdpSocket,
    entries: &[PublishEntry],
) {
    use tokio_stream::StreamExt;

    let local = runtime.dht.bind_addr().unwrap();
    let target = runtime.dht.own_id();
    let peer = keyed_peer(runtime).await;
    peer.add_contact(emulebb_kad_routing::Contact::new(
        target,
        runtime.network.bind_ip,
        local.port(),
        4662,
        9,
    ))
    .await
    .unwrap();
    let receiver = peer.start();
    let mut requests = runtime.dht.subscribe_packets();
    let cancel = CancellationToken::new();
    // Only the normal search registers the exact target and responder socket.
    let mut results = peer
        .search_keywords_with_cancel(target, cancel.clone())
        .await
        .unwrap();
    // Allow the ordinary three-second jump-start grace after the last
    // lookup, even when a preceding response was slow.
    let request = loop {
        let request = timeout(DEADLINE * 2, requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.from, peer.bind_addr().unwrap());
        assert!(request.was_obfuscated && request.receiver_verify_key_valid);
        if matches!(request.packet, KadPacket::SearchKeyReq(_)) {
            break request;
        }
        assert!(matches!(request.packet, KadPacket::Req(_)));
        handle_kad_local_store_packet(runtime, request, &mut JoinSet::new())
            .await
            .unwrap();
    };

    // The decoded peer stream has no wire length. Replay the same keyed query
    // from the raw peer while its plaintext request waits. Keep both IPv4s
    // unchanged so the request's sender and receiver keys remain valid.
    let capture = UdpSocket::bind((local.ip(), 0)).await.unwrap();
    peer.send_packet(capture.local_addr().unwrap(), &request.packet)
        .await
        .unwrap();
    let mut wire = [0; 2048];
    let (len, from) = timeout(DEADLINE, capture.recv_from(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, peer.bind_addr().unwrap());
    assert_eq!(wire[0] & 3, 2); // No contact at the capture port, only a receiver key.
    raw.send_to(&wire[..len], local).await.unwrap();
    let replay = timeout(DEADLINE, requests.recv()).await.unwrap().unwrap();
    assert_eq!(replay.from, raw.local_addr().unwrap());
    assert!(replay.was_obfuscated && replay.receiver_verify_key_valid);
    assert_eq!(
        replay.packet.encode().unwrap(),
        request.packet.encode().unwrap()
    );
    let mut replies = peer.subscribe_packets();
    for search in [replay, request] {
        handle_kad_local_store_packet(runtime, search, &mut JoinSet::new())
            .await
            .unwrap();
    }
    let mut pages = 0;
    let mut expected = entries.iter();
    while !expected.as_slice().is_empty() {
        let reply = timeout(DEADLINE, replies.recv()).await.unwrap().unwrap();
        assert_eq!(reply.from, local);
        assert!(reply.was_obfuscated && reply.receiver_verify_key_valid);
        let encoded = reply.packet.encode().unwrap();
        assert!(encoded.len() <= 1420);
        let (len, sender) = timeout(DEADLINE, raw.recv_from(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sender, local);
        assert_eq!(wire[0] & 3, 2); // Kad receiver-key mode.
        assert!(len <= 1420 + 16);
        assert_eq!(len, emulebb_kad_proto::pack_kad_packet(encoded).len() + 16);
        let KadPacket::SearchRes(page) = reply.packet else {
            panic!("expected a keyed search page")
        };
        assert_eq!(page.target, target);
        assert!(!page.results.is_empty());
        pages += 1;
        for row in page.results {
            assert_eq!(row.entry_id, expected.next().unwrap().hash);
            let accepted = timeout(DEADLINE, results.next()).await.unwrap().unwrap();
            assert_eq!(accepted.hash, row.entry_id);
            assert_eq!(accepted.reporter_endpoint.map(SocketAddr::V4), Some(local));
        }
    }
    assert!(pages > 1);
    cancel.cancel();
    timeout(DEADLINE, results.completion())
        .await
        .unwrap()
        .unwrap();
    peer.close_transport();
    timeout(DEADLINE, receiver).await.unwrap().unwrap();
}

#[tokio::test]
async fn shared_udp_guarded_reply_preserves_crypt_and_cannot_fall_back_after_revocation() {
    let core = binding_core(PRIMARY, PRIMARY.into(), EgressRoute::StrictInterface);
    let runtime = start_listener(&core, PRIMARY).await;
    check_keyed_reply(&runtime).await;
    let peer = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let waiting = enqueue(&runtime.dht, &peer, KadPacket::Ping).await;
    core.update_vpn_guard_binding(false);
    assert!(runtime.dht.bind_addr().is_err());
    core.publish_p2p_binding(
        Some(EgressBinding::new(PRIMARY, EgressRoute::DirectSystemRoute)),
        None,
        false,
    );
    assert!(core.admitted_ed2k_network().is_none());
    assert!(
        handle_kad_local_store_packet(&runtime, waiting, &mut JoinSet::new())
            .await
            .is_err()
    );
    assert!(core.connect_ed2k().await.is_err());
    core.disconnect_ed2k().await.unwrap();
    #[cfg(target_os = "linux")]
    {
        let adapter = emulebb_ed2k::detect_interfaces()
            .unwrap()
            .into_iter()
            .find(|interface| interface.owns_ipv4(PRIMARY))
            .unwrap()
            .routing_id
            .unwrap();
        let selected = EgressRoute::AdmittedInterface(adapter);
        core.publish_p2p_binding(
            Some(EgressBinding::new(PRIMARY, selected.clone())),
            None,
            true,
        );
        let restored = start_listener(&core, PRIMARY).await;
        assert_eq!(restored.network.egress_route, selected);
        check_keyed_reply(&restored).await;
        core.disconnect_ed2k().await.unwrap();
    }
    core.drain_persistence().await.unwrap();
}
