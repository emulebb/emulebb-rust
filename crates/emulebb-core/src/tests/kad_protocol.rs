mod buddy_refresh;
mod publish_admission;
mod udp_binding;

use super::*;
use emulebb_kad_dht::SourceResult;
use emulebb_kad_proto::{PublishEntry, PublishKeyReq, PublishNotesReq, PublishSourceReq, TagName};
use tokio::net::UdpSocket;

#[test]
fn source_publish_relay_addresses_use_stock_ipv4_byte_order() {
    let tags = [
        Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0xC000_020A)),
        Tag::new_short(tag_name::SERVERIP, TagValue::String("ignored".into())),
        Tag::new_short(tag_name::SERVERIP, TagValue::U64(1 << 40)),
        Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x8864_33C6)),
    ];
    assert_eq!(
        kad_buddy::source_publish_buddy_ips(&tags).collect::<Vec<_>>(),
        [Ipv4Addr::new(198, 51, 100, 136)]
    );
}

async fn receive_kad_response(peer: &UdpSocket, from: SocketAddr) -> KadPacket {
    let mut buffer = [0; 2048];
    let (length, sender) =
        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buffer))
            .await
            .expect("expected a Kad response")
            .unwrap();
    assert_eq!(sender, from);
    KadPacket::decode(&buffer[..length]).unwrap()
}

#[tokio::test]
async fn kad_verification_envelopes_survive_disabled_ed2k_obfuscation() {
    let root = unique_runtime_dir("kad-keyed-ed2k-obfuscation-disabled");
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = bind_addr;
    network.listen_port = 0;
    network.p2p_bind_ip = None;
    network.nat_config.enabled = false;
    network.ed2k.enable_udp_reask = false;
    network.ed2k.obfuscation_enabled = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    let index = test_index_with_settings(
        FileIndex::in_memory().unwrap(),
        serde_json::json!({
            "network": {"kadEnabled": false},
            "security": {"obfuscationEnabled": false},
        }),
    );
    let core = EmulebbCore::new_with_network("test", index, &root, Some(network)).unwrap();
    core.connect_ed2k().await.unwrap();
    let dht = core.ed2k_runtime.lock().await.as_ref().unwrap().dht.clone();
    // Only enable the fixture's loopback socket, without starting discovery.
    dht.set_running(true);
    let from = dht.bind_addr().unwrap();
    let peer = DhtNode::new(DhtConfig {
        bind_addr: Some(bind_addr),
        node_id: NodeId::from_bytes([0x77; 16]),
        udp_key: 0x4455_6677,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let mut inbox = peer.subscribe_packets();
    let peer_task = peer.start();
    let destination = peer.bind_addr().unwrap();
    let key = peer.verify_key_for_ip(Ipv4Addr::LOCALHOST);

    dht.send_packet(destination, &KadPacket::BootstrapReq)
        .await
        .unwrap();
    let clear = tokio::time::timeout(Duration::from_secs(3), inbox.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(clear.from, from);
    assert!(matches!(clear.packet, KadPacket::BootstrapReq));
    assert!(!clear.was_obfuscated);

    dht.set_public_ip_for_udp_keys(Some(Ipv4Addr::LOCALHOST))
        .await;
    dht.register_peer_key(destination, key);
    let reply = dht.firewall_udp_reply_target(destination, key).await;
    dht.send_packet(destination, &KadPacket::Ping)
        .await
        .unwrap();
    dht.send_reply(reply, &KadPacket::Ping).await.unwrap();
    for _ in 0..2 {
        let keyed = tokio::time::timeout(Duration::from_secs(3), inbox.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(keyed.from, from);
        assert!(keyed.was_obfuscated && keyed.receiver_verify_key_valid);
        assert!(matches!(keyed.packet, KadPacket::Ping));
    }
    peer_task.abort();
    dht.set_running(false);
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn kad_bootstrap_hello_and_buddy_advertise_reachable_ports() {
    let root = unique_runtime_dir("kad-bootstrap-peer-tcp");
    let config = KadLocalStoreConfig::default();
    let network = test_network_config_with_store(&root, config, SnoopQueueConfig::default());
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = TcpListener::bind(bind_addr).await.unwrap();
    let mapped_listener = TcpListener::bind(bind_addr).await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let mapped_addr = mapped_listener.local_addr().unwrap();
    let dht = loop {
        let candidate = DhtNode::new(DhtConfig {
            bind_addr: Some(bind_addr),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let udp_port = candidate.bind_addr().unwrap().port();
        if udp_port != tcp_addr.port() && udp_port != mapped_addr.port() {
            break candidate;
        }
    };
    let dht_addr = dht.bind_addr().unwrap();
    let mut inbound = dht.subscribe_packets();
    let dht_task = dht.start();
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let mut runtime = KadLocalStoreRuntime {
        dht,
        local_store: Arc::new(Mutex::new(KadLocalStore::new(config))),
        publish_cache_checkpoint: Arc::default(),
        snoop_queue: None,
        ed2k_listener: Arc::new(listener),
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: core.ed2k_reachability.clone(),
        reachability_writer: reachability.writer(),
        kad_buddy: Arc::new(Mutex::new(KadBuddyState::new())),
        buddy_registry: BuddySocketRegistry::new(),
        buddy_link_cancel: Arc::new(std::sync::Mutex::new(None)),
        buddy_manager_wake: Arc::new(tokio::sync::Notify::new()),
        transfer_runtime: Arc::clone(&core.ed2k_transfers),
        callback_sessions: ed2k_callback_session_channel().0,
        reask_handle: Arc::clone(&core.ed2k_reask_handle),
        network,
    };
    let peer = UdpSocket::bind(bind_addr).await.unwrap();
    for version in [0, 1] {
        let hello = KadPacket::HelloReq(emulebb_kad_proto::HelloReq {
            node_id: NodeId::from_bytes([0x76; 16]),
            tcp_port: 4662,
            version,
            tags: Vec::new(),
        });
        peer.send_to(&hello.encode().unwrap(), dht_addr)
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        handle_kad_local_store_packet(&runtime, received, &mut JoinSet::new())
            .await
            .unwrap();
        assert!(runtime.dht.routing_contacts().await.is_empty());
        assert!(matches!(
            peer.try_recv_from(&mut [0; 2048]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }
    let request = KadPacket::BootstrapReq.encode().unwrap();
    for (expected, listener) in [
        (tcp_addr, runtime.ed2k_listener.as_ref()),
        (mapped_addr, &mapped_listener),
    ] {
        if expected == mapped_addr {
            runtime.reachability_writer.set_nat_mapped_ports(
                emulebb_ed2k::reachability::NatPortGrant::new(mapped_addr.port(), None),
                None,
            );
        }
        let peer = UdpSocket::bind(bind_addr).await.unwrap();
        peer.send_to(&request, dht_addr).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        handle_kad_local_store_packet(&runtime, received, &mut tokio::task::JoinSet::new())
            .await
            .unwrap();
        let KadPacket::BootstrapRes(response) = receive_kad_response(&peer, dht_addr).await else {
            panic!("expected bootstrap response");
        };
        let learned = SocketAddr::new(dht_addr.ip(), response.sender_tcp_port);
        assert_eq!(learned, expected);
        let connection = tokio::net::TcpStream::connect(learned).await.unwrap();
        let (_, accepted_from) = listener.accept().await.unwrap();
        assert_eq!(accepted_from, connection.local_addr().unwrap());
    }

    let external_udp = peer.local_addr().unwrap().port();
    let public_ip = Ipv4Addr::new(198, 51, 100, 27);
    let helper = "203.0.113.8".parse().unwrap();
    runtime
        .dht
        .set_public_ip_for_udp_keys(Some(public_ip))
        .await;
    runtime
        .reachability_writer
        .set_fallback_public_ip(public_ip);
    let internal_udp = dht_addr.port();
    let old_binding = runtime.dht.udp_probe_binding();
    let replacement_ip = Ipv4Addr::new(198, 51, 100, 28);
    for (port, age, live_ip, expected_tag) in [
        (
            external_udp,
            time::SignedDuration::hours(3),
            public_ip,
            Some(internal_udp),
        ),
        (
            internal_udp,
            time::SignedDuration::ZERO,
            public_ip,
            Some(internal_udp),
        ),
        (external_udp, time::SignedDuration::ZERO, public_ip, None),
        // The latest live address can precede the DHT binding update.
        (
            external_udp,
            time::SignedDuration::ZERO,
            replacement_ip,
            Some(internal_udp),
        ),
    ] {
        let checked_at = time::OffsetDateTime::now_utc() - age;
        let mut firewall = KadFirewallState::default();
        assert!(firewall.begin_udp_check_for_binding(
            [helper],
            [internal_udp, external_udp],
            checked_at,
            old_binding,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        ));
        assert!(matches!(
            firewall.record_firewall_udp_packet(helper, 0, port, checked_at),
            FirewallUdpPacketOutcome::Open(_)
        ));
        *runtime.kad_firewall.lock().await = firewall;
        runtime.reachability_writer.set_fallback_public_ip(live_ip);
        assert_eq!(runtime.reachability.get(), Some(live_ip));
        assert_eq!(runtime.dht.udp_probe_binding(), old_binding);
        let mut hello = kad_hello::build_kad_hello_request(
            &runtime.dht,
            &runtime.ed2k_listener,
            &runtime.server_state,
            &runtime.kad_firewall,
            &runtime.reachability,
            KAD_VERSION,
        )
        .await
        .unwrap();
        let assert_udp_tag = |tags: &[Tag]| {
            assert_eq!(
                tags.iter()
                    .find(|tag| tag.name == TagName::Short(tag_name::SOURCEUPORT))
                    .map(|tag| tag.value.clone()),
                expected_tag.map(TagValue::U16)
            );
        };
        assert_eq!(hello.tcp_port, mapped_addr.port());
        assert_udp_tag(&hello.tags);

        // A translated peer replies on the actual UDP sender port when the
        // request carries no SOURCEUPORT override.
        hello.node_id = NodeId::from_bytes([0x76; 16]);
        hello.tags.clear();
        peer.send_to(&KadPacket::HelloReq(hello).encode().unwrap(), dht_addr)
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        handle_kad_local_store_packet(&runtime, received, &mut JoinSet::new())
            .await
            .unwrap();
        let KadPacket::HelloRes(hello) = receive_kad_response(&peer, dht_addr).await else {
            panic!("expected HELLO response on the observed UDP sender port");
        };
        assert_eq!(hello.tcp_port, mapped_addr.port());
        assert_udp_tag(&hello.tags);
    }
    runtime
        .reachability_writer
        .set_fallback_public_ip(public_ip);

    let legacy = KadPacket::HelloReq(emulebb_kad_proto::HelloReq {
        node_id: NodeId::from_bytes([0x76; 16]),
        tcp_port: 4662,
        version: KADEMLIA_VERSION2_47A,
        tags: Vec::new(),
    });
    peer.send_to(&legacy.encode().unwrap(), dht_addr)
        .await
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    handle_kad_local_store_packet(&runtime, received, &mut JoinSet::new())
        .await
        .unwrap();
    let KadPacket::HelloRes(response) = receive_kad_response(&peer, dht_addr).await else {
        panic!("Kad v2 must still receive a clear HELLO response");
    };
    assert!(
        !response
            .tags
            .iter()
            .any(|tag| tag.name == TagName::Short(tag_name::KADMISCOPTIONS))
    );

    let mut request = build_kad_find_buddy_request(
        runtime.dht.own_id(),
        runtime.network.user_hash,
        &runtime.ed2k_listener,
        &runtime.reachability,
    )
    .unwrap();
    assert_eq!(request.tcp_port, mapped_addr.port());
    request.client_hash = Ed2kHash::from_bytes([0x62; 16]);
    peer.send_to(
        &KadPacket::FindBuddyReq(request).encode().unwrap(),
        dht_addr,
    )
    .await
    .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
        .await
        .unwrap()
        .unwrap();
    let remote = SocketAddr::new(peer.local_addr().unwrap().ip(), mapped_addr.port());
    let holder = runtime.transfer_runtime.track_peer_endpoint(remote);
    handle_kad_local_store_packet(&runtime, received.clone(), &mut JoinSet::new())
        .await
        .unwrap();
    assert_eq!(
        runtime
            .buddy_registry
            .serving_status(&runtime.transfer_runtime, true)
            .pending,
        0
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(80), peer.recv_from(&mut [0; 1024]))
            .await
            .is_err()
    );
    drop(holder);
    // No affirmative TCP verdict yet. An open listener alone is insufficient.
    handle_kad_local_store_packet(&runtime, received.clone(), &mut JoinSet::new())
        .await
        .unwrap();
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(remote)
            .is_some()
    );
    {
        let mut server = runtime.server_state.write().await;
        server.connected = true;
        server.client_id = Some(u32::from_le_bytes(public_ip.octets()));
    }
    runtime.network.kad_buddy_enabled = false;
    handle_kad_local_store_packet(&runtime, received.clone(), &mut JoinSet::new())
        .await
        .unwrap();
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(remote)
            .is_some()
    );
    assert!(matches!(peer.try_recv_from(&mut [0; 1024]), Err(error)
        if error.kind() == std::io::ErrorKind::WouldBlock));
    runtime.network.kad_buddy_enabled = true;
    runtime
        .reachability_writer
        .set_fallback_public_ip(replacement_ip);
    handle_kad_local_store_packet(&runtime, received.clone(), &mut JoinSet::new())
        .await
        .unwrap();
    assert_eq!(
        runtime
            .buddy_registry
            .serving_status(&runtime.transfer_runtime, true)
            .pending,
        0
    );
    runtime
        .reachability_writer
        .set_fallback_public_ip(public_ip);
    handle_kad_local_store_packet(&runtime, received, &mut JoinSet::new())
        .await
        .unwrap();
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(remote)
            .is_none()
    );
    let KadPacket::FindBuddyRes(buddy) = receive_kad_response(&peer, dht_addr).await else {
        panic!("expected FINDBUDDY response");
    };
    let endpoint = SocketAddr::new(dht_addr.ip(), buddy.tcp_port);
    assert_eq!(endpoint, mapped_addr);
    let connection = tokio::net::TcpStream::connect(endpoint).await.unwrap();
    let (_, accepted_from) = mapped_listener.accept().await.unwrap();
    assert_eq!(accepted_from, connection.local_addr().unwrap());
    let status = runtime
        .buddy_registry
        .serving_status(&runtime.transfer_runtime, true);
    assert_eq!((status.pending, status.active), (1, 0));
    runtime
        .reachability_writer
        .set_fallback_public_ip(replacement_ip);
    runtime.buddy_registry.reconcile_served();
    assert_eq!(
        runtime
            .buddy_registry
            .serving_status(&runtime.transfer_runtime, true)
            .pending,
        0
    );
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(remote)
            .is_some()
    );
    dht_task.abort();
}

async fn check_firewall_responder_retirement(
    runtime: &KadLocalStoreRuntime,
    request: &ReceivedKadPacket,
) {
    // Keep both variants at the request gate, before either can send a packet.
    let _hold = runtime.kad_firewall.lock().await;
    let owners = Arc::strong_count(&runtime.kad_firewall);
    let mut links = JoinSet::new();
    let mut modern = request.clone();
    modern.receiver_verify_key_valid = true;
    modern.packet = KadPacket::Firewalled2Req(emulebb_kad_proto::Firewalled2Req {
        tcp_port: 4662,
        user_hash: Ed2kHash::from_bytes([0x55; 16]),
        connect_options: 0,
    });
    let owned = SocketAddr::new(request.from.ip(), 4662);
    let active = runtime.transfer_runtime.track_peer_endpoint(owned);
    let mut legacy = request.clone();
    legacy.packet = KadPacket::FirewalledReq(emulebb_kad_proto::FirewalledReq { tcp_port: 4662 });
    for packet in [&legacy, &modern] {
        handle_kad_local_store_packet(runtime, packet.clone(), &mut links)
            .await
            .unwrap();
        assert!(
            links.is_empty(),
            "an existing socket must suppress both replies and probes"
        );
    }
    drop(active);
    for index in 0..KAD_FIREWALL_RESPONDER_LIMIT + 2 {
        let mut packet = if index % 2 == 0 {
            legacy.clone()
        } else {
            modern.clone()
        };
        let port = 4662 + u16::try_from(index).unwrap();
        match &mut packet.packet {
            KadPacket::FirewalledReq(req) => req.tcp_port = port,
            KadPacket::Firewalled2Req(req) => req.tcp_port = port,
            _ => unreachable!(),
        }
        handle_kad_local_store_packet(runtime, packet, &mut links)
            .await
            .unwrap();
        assert_eq!(links.len(), (index + 1).min(KAD_FIREWALL_RESPONDER_LIMIT));
    }
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_inbound_buddy(owned)
            .is_none()
    );
    tokio::task::yield_now().await;
    links.shutdown().await;
    assert_eq!(Arc::strong_count(&runtime.kad_firewall), owners);
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_inbound_buddy(owned)
            .is_some()
    );
}

#[tokio::test]
async fn legacy_kad_helper_dials_tcp_but_its_udp_ack_cannot_consume_modern_proof() {
    use emulebb_ed2k::networking::{EgressBinding, EgressRoute};
    use emulebb_kad_proto::FirewalledReq;

    let root = unique_runtime_dir("kad-tcp-proof-transport");
    let config = KadLocalStoreConfig::default();
    let network = test_network_config_with_store(&root, config, SnoopQueueConfig::default());
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(bind_addr),
        obfuscation_enabled: false,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let helper_ip = Ipv4Addr::new(127, 0, 0, 2);
    let legacy = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((helper_ip, 0))),
        obfuscation_enabled: false,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let helper = legacy.bind_addr().unwrap();
    let dht_addr = dht.bind_addr().unwrap();
    let helper_listener = TcpListener::bind((helper_ip, 0)).await.unwrap();
    let helper_tcp_port = helper_listener.local_addr().unwrap().port();
    dht.add_contact(emulebb_kad_routing::Contact::new(
        legacy.own_id(),
        helper_ip,
        helper.port(),
        helper_tcp_port,
        6,
    ))
    .await
    .unwrap();
    assert_eq!(dht.firewall_check_helpers(4).await.len(), 1);
    assert!(dht.tcp_firewall_check_helpers(4).await.is_empty());
    let mut inbound = dht.subscribe_packets();
    let mut legacy_inbound = legacy.subscribe_packets();
    let dht_task = dht.start();
    let legacy_task = legacy.start();
    let mut firewall = KadFirewallState::default();
    let now = time::OffsetDateTime::now_utc();
    firewall.begin_tcp_recheck(now);
    assert!(firewall.try_begin_tcp_firewall_probe(helper.ip(), now));
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let runtime = KadLocalStoreRuntime {
        dht,
        local_store: Arc::new(Mutex::new(KadLocalStore::new(config))),
        publish_cache_checkpoint: Arc::default(),
        snoop_queue: None,
        ed2k_listener: Arc::new(TcpListener::bind(bind_addr).await.unwrap()),
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        kad_firewall: Arc::new(Mutex::new(firewall)),
        reachability: core.ed2k_reachability.clone(),
        reachability_writer: reachability.writer(),
        kad_buddy: Arc::new(Mutex::new(KadBuddyState::new())),
        buddy_registry: BuddySocketRegistry::new(),
        buddy_link_cancel: Arc::new(std::sync::Mutex::new(None)),
        buddy_manager_wake: Arc::new(tokio::sync::Notify::new()),
        transfer_runtime: Arc::clone(&core.ed2k_transfers),
        callback_sessions: ed2k_callback_session_channel().0,
        reask_handle: Arc::clone(&core.ed2k_reask_handle),
        network,
    };
    let tcp_port = runtime.ed2k_listener.local_addr().unwrap().port();
    // Drive the historical wire exchange without adding a production
    // requester. The helper uses the real legacy responder.
    runtime
        .dht
        .send_packet(
            helper,
            &KadPacket::FirewalledReq(FirewalledReq { tcp_port }),
        )
        .await
        .unwrap();
    let request = tokio::time::timeout(Duration::from_secs(3), legacy_inbound.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.from, dht_addr);
    let KadPacket::FirewalledReq(probe) = &request.packet else {
        panic!("expected legacy TCP firewall request");
    };
    check_firewall_responder_retirement(&runtime, &request).await;
    let mut links = JoinSet::new();
    links.spawn(answer_kad_firewalled_request(
        legacy,
        EgressBinding::new(helper_ip, EgressRoute::DirectSystemRoute),
        runtime.reachability.clone(),
        Arc::new(Mutex::new(KadFirewallState::default())),
        helper_tcp_port,
        request.reply_target(),
        probe.tcp_port,
    ));
    let (mut connection, accepted_from) =
        tokio::time::timeout(Duration::from_secs(3), runtime.ed2k_listener.accept())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(accepted_from.ip(), helper.ip());
    use tokio::io::AsyncReadExt;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), connection.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0,
        "the legacy connection closes without a TCP acknowledgement"
    );
    links.join_next().await.unwrap().unwrap();
    let mut reported_at = None;
    for expect_open_ack in [false, true] {
        let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.from, helper);
        assert!(if expect_open_ack {
            matches!(received.packet, KadPacket::FirewalledAckRes)
        } else {
            matches!(received.packet, KadPacket::FirewalledRes(_))
        });
        handle_kad_local_store_packet(&runtime, received, &mut links)
            .await
            .unwrap();
        if !expect_open_ack {
            reported_at = runtime
                .kad_firewall
                .lock()
                .await
                .last_tcp_check_completed_at;
        }
    }
    let mut firewall = runtime.kad_firewall.lock().await;
    assert_eq!(firewall.tcp_firewalled(), None);
    assert!(reported_at.is_some());
    assert_eq!(firewall.last_tcp_check_completed_at, reported_at);
    assert!(firewall.record_tcp_open_ack(
        helper.ip(),
        tokio::time::Instant::now(),
        time::OffsetDateTime::now_utc()
    ));
    dht_task.abort();
    legacy_task.abort();
}

async fn publication_runtime(
    core: &EmulebbCore,
    network: Ed2kNetworkConfig,
    reachability_writer: RuntimeReachabilityWriter,
) -> KadLocalStoreRuntime {
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(bind_addr),
        obfuscation_enabled: false,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    protocol_runtime(core, network, reachability_writer, dht).await
}

async fn protocol_runtime(
    core: &EmulebbCore,
    network: Ed2kNetworkConfig,
    reachability_writer: RuntimeReachabilityWriter,
    dht: DhtNode,
) -> KadLocalStoreRuntime {
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    KadLocalStoreRuntime {
        dht,
        local_store: Arc::new(Mutex::new(KadLocalStore::new(network.kad_local_store))),
        publish_cache_checkpoint: Arc::default(),
        snoop_queue: None,
        ed2k_listener: Arc::new(TcpListener::bind(bind_addr).await.unwrap()),
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: core.ed2k_reachability.clone(),
        reachability_writer,
        kad_buddy: Arc::new(Mutex::new(KadBuddyState::new())),
        buddy_registry: BuddySocketRegistry::new(),
        buddy_link_cancel: Arc::new(std::sync::Mutex::new(None)),
        buddy_manager_wake: Arc::new(tokio::sync::Notify::new()),
        transfer_runtime: Arc::clone(&core.ed2k_transfers),
        callback_sessions: ed2k_callback_session_channel().0,
        reask_handle: Arc::clone(&core.ed2k_reask_handle),
        network,
    }
}

#[tokio::test]
async fn source_publish_relay_admission_controls_ack_search_and_persistence() {
    let allowed_relay = Ipv4Addr::new(198, 51, 100, 136);
    let filtered_relay = Ipv4Addr::new(198, 51, 100, 137);
    let banned_relay = Ipv4Addr::new(198, 51, 100, 138);
    let root = unique_runtime_dir("kad-source-relay-admission");
    let config = KadLocalStoreConfig {
        enabled: true,
        ..KadLocalStoreConfig::default()
    };
    let mut network = test_network_config_with_store(&root, config, SnoopQueueConfig::default());
    network.ip_filter = emulebb_ed2k::ipfilter::IpFilter::parse(
        &format!("{filtered_relay} - {filtered_relay}, 0, test relay"),
        emulebb_ed2k::ipfilter::DEFAULT_FILTER_LEVEL,
    );
    assert!(network.ip_filter.is_filtered(filtered_relay));
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    core.ed2k_transfers
        .ban_store()
        .ban(Some(banned_relay), None);
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let runtime = publication_runtime(&core, network, reachability.writer()).await;
    let dht_addr = runtime.dht.bind_addr().unwrap();
    let target = runtime.dht.own_id();
    let mut inbound = runtime.dht.subscribe_packets();
    let dht_task = runtime.dht.start();
    let shutdown = Arc::new(AtomicBool::new(false));
    let peer = UdpSocket::bind(bind_addr).await.unwrap();
    let observed_addr = peer.local_addr().unwrap();
    let translated_peer = UdpSocket::bind(bind_addr).await.unwrap();
    let translated_addr = translated_peer.local_addr().unwrap();
    let advertised_port = (41000..=41002)
        .find(|port| *port != observed_addr.port() && *port != translated_addr.port())
        .unwrap();
    let file_size = 2_097_152;
    let file_hash = Ed2kHash::from_bytes(target.to_be_bytes());
    let checkpoint = Arc::clone(&runtime.publish_cache_checkpoint);
    let local_store = Arc::clone(&runtime.local_store);
    let runtime_dht = runtime.dht.clone();
    let persistence = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    // Poll the production store loop first so it has subscribed before the
    // socket sends the first publication.
    tokio::join!(
        biased;
        run_kad_local_store_loop(runtime, Arc::clone(&shutdown)),
        async {
            let (entered, release) = persistence.hold_kad_publish_cache_worker();
            let writing = tokio::spawn({
                let persistence = Arc::clone(&persistence);
                async move {
                    persistence
                        .persist_kad_publish_cache(
                            &crate::persistence_owner::KadPublishCacheWork::BeginReconciliation,
                            false,
                        )
                        .await
                }
            });
            tokio::time::timeout(Duration::from_secs(3), entered)
                .await
                .expect("the SQLite worker must reach the cache write")
                .unwrap();
            let tags = vec![
                Tag::new_short(tag_name::FILENAME, TagValue::String("Sample Title".into())),
                Tag::new_short(tag_name::FILESIZE, TagValue::U32(file_size as u32)),
            ];
            for publish in [
                KadPacket::PublishKeyReq(PublishKeyReq {
                    target,
                    entries: vec![PublishEntry { hash: file_hash, tags: tags.clone() }],
                }),
                KadPacket::PublishNotesReq(PublishNotesReq {
                    target,
                    publisher_id: NodeId::from_bytes([0x42; 16]),
                    tags,
                }),
            ] {
                peer.send_to(&publish.encode().unwrap(), dht_addr).await.unwrap();
                let response = receive_kad_response(&peer, dht_addr).await;
                assert!(matches!(response, KadPacket::PublishRes(reply) if reply.target == target));
                let received = inbound.recv().await.unwrap();
                assert_eq!(received.from, observed_addr);
            }
            for (id, relay, udp_port, allowed) in [
                (1, allowed_relay, Some(advertised_port), true),
                (2, allowed_relay, None, true),
                (3, filtered_relay, Some(41002), false),
                (4, banned_relay, Some(41003), false),
                (5, allowed_relay, None, true),
            ] {
                let publisher_id = NodeId::from_bytes([id; 16]);
                let mut tags = build_source_publish_tags(
                    udp_port,
                    SourcePublishSettings {
                        tcp_port: 42000 + u16::from(id),
                        obfuscation_enabled: false,
                    },
                    file_size,
                    SourcePublishReachability::BuddyRelay {
                        buddy_ip: relay,
                        buddy_kad_port: 4672,
                    },
                    publisher_id,
                );
                match id {
                    1 | 2 => {
                        let value = if id == 1 { u64::from(advertised_port) } else { 65_537 };
                        if let Some(port) = tags.iter_mut().find(|tag| tag.name == TagName::Short(tag_name::SOURCEUPORT)) {
                            port.value = TagValue::U64(value);
                        } else {
                            tags.push(Tag::new_short(tag_name::SOURCEUPORT, TagValue::U64(value)));
                        }
                    }
                    _ => {}
                }
                if id != 1 {
                    let source_type = tags.iter().position(|tag| tag.name == TagName::Short(tag_name::SOURCETYPE)).unwrap();
                    let source_type = tags.remove(source_type);
                    tags.push(source_type);
                }
                if id == 1 {
                    tags.extend([
                        Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x8B64_33C6)),
                        Tag::new_short(tag_name::SERVERPORT, TagValue::U16(4673)),
                        Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(3)),
                    ]);
                }
                let publish = KadPacket::PublishSourceReq(PublishSourceReq { target, publisher_id, tags });
                let publisher = if id == 5 { &translated_peer } else { &peer };
                publisher.send_to(&publish.encode().unwrap(), dht_addr).await.unwrap();
                let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
                    .await
                    .expect("expected the publication to reach Kad dispatch")
                    .unwrap();
                assert_eq!(received.from, publisher.local_addr().unwrap());
                assert!(matches!(
                    received.packet,
                    KadPacket::PublishSourceReq(request) if request.publisher_id == publisher_id
                ));
                if allowed {
                    let response = receive_kad_response(publisher, dht_addr).await;
                    assert!(matches!(response, KadPacket::PublishRes(reply) if reply.target == target));
                }
            }

            // The v2 source lookup reuses 0x30. A current responder ignores it
            // even for an indexed target. Observe the request before presenting
            // the same endpoint as a v4 peer, keeping both replies on one queue.
            let mut lookup_peer = emulebb_kad_routing::Contact::new(
                NodeId::from_bytes([0x24; 16]),
                Ipv4Addr::LOCALHOST,
                observed_addr.port(),
                4662,
                KADEMLIA_VERSION2_47A,
            );
            lookup_peer.verified = true;
            runtime_dht.add_contact(lookup_peer.clone()).await.unwrap();
            let mut legacy = vec![0xE4, 0x30];
            legacy.extend_from_slice(&target.0);
            legacy.push(1); // File/source lookup without a size field.
            peer.send_to(&legacy, dht_addr).await.unwrap();
            let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
                .await
                .expect("expected the v2 source request to reach Kad dispatch")
                .unwrap();
            assert_eq!(received.from, observed_addr);
            assert_eq!(received.packet.opcode(), 0x30);

            // PONG is a barrier on the serial store loop, so v2 is still the
            // recorded version when 0x30 is handled. Neither the legacy lookup
            // nor a refused publication can have replied before this barrier.
            peer.send_to(&[0xE4, 0x60], dht_addr).await.unwrap();
            assert!(matches!(
                receive_kad_response(&peer, dht_addr).await,
                KadPacket::Pong(pong) if pong.udp_port == observed_addr.port()
            ));

            lookup_peer.kad_version = emulebb_kad_proto::constants::KADEMLIA_VERSION4_47C;
            let lookup_peer_id = lookup_peer.id;
            runtime_dht.add_contact(lookup_peer).await.unwrap();
            assert!(runtime_dht.routing_contacts().await.iter().any(|contact| {
                contact.id == lookup_peer_id
                    && contact.udp_port == observed_addr.port()
                    && contact.kad_version == emulebb_kad_proto::constants::KADEMLIA_VERSION4_47C
            }));
            let search = KadPacket::SearchSourceReq(SearchSourceReq {
                target,
                start_position: 0,
                size: file_size,
            }).encode().unwrap();
            assert_eq!(search[..2], [0xE4, 0x34]);
            peer.send_to(&search, dht_addr).await.unwrap();
            let response = receive_kad_response(&peer, dht_addr).await;
            assert_eq!(response.opcode(), 0x3B, "expected the v4 source lookup reply");
            let KadPacket::SearchRes(reply) = response else {
                panic!("expected the v4 source lookup results");
            };
            assert_eq!(reply.target, target);
            assert_eq!(reply.results.len(), 3);
            // All publication families acknowledged and the search completed
            // while the cache write still occupied the SQLite worker.
            assert!(!writing.is_finished());
            release.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(3), writing)
                .await
                .expect("the cache write must finish after releasing the worker")
                .unwrap()
                .unwrap();
            assert_eq!(
                core.metadata_store.load_kad_publish_cache().unwrap(),
                emulebb_metadata::MetadataKadPublishCache::default()
            );
            let mut stale = {
                let mut store = local_store.lock().await;
                let mut snapshot = store.publish_snapshot(time::OffsetDateTime::now_utc());
                store.reconcile_publish_cache();
                snapshot.source_publishes.remove(0)
            };
            stale.target = NodeId::from_bytes([0xA1; 16]);
            let stale_cache = emulebb_index::KadPublishCacheSnapshot {
                source_publishes: vec![stale],
                ..Default::default()
            };
            core.metadata_store
                .replace_kad_publish_cache(
                    &emulebb_index::metadata_from_publish_snapshot(&stale_cache).unwrap(),
                )
                .unwrap();
            checkpoint.finish(&local_store, &persistence).await.unwrap();
            let cache = core.metadata_store.load_kad_publish_cache().unwrap();
            assert_eq!(cache.keyword_publishes.len(), 1);
            assert_eq!(cache.note_publishes.len(), 1);
            assert_eq!(cache.source_publishes.len(), 3);
            for (id, expected_port) in [
                (1, advertised_port),
                (2, observed_addr.port()),
                (5, translated_addr.port()),
            ] {
                let publisher_id = NodeId::from_bytes([id; 16]);
                let source_id = Ed2kHash::from_bytes(publisher_id.to_be_bytes());
                let entry = reply.results.iter().find(|entry| entry.entry_id == source_id).unwrap();
                if id == 1 {
                    assert!(entry.tags.iter().any(|tag| {
                        tag.name == TagName::Short(tag_name::SOURCEUPORT)
                            && tag.value == TagValue::U64(u64::from(advertised_port))
                    }));
                }
                let source = SourceResult::from_tags(file_hash, source_id, entry.tags.clone()).unwrap();
                assert_eq!(source.buddy_ip, Some(allowed_relay));
                assert_eq!(source.buddy_port, 4672);
                assert_eq!(source.obfuscation_options, Some(0));
                assert_eq!(source.udp_port, expected_port);

                for name in [tag_name::SERVERIP, tag_name::SERVERPORT, tag_name::ENCRYPTION] {
                    assert_eq!(entry.tags.iter().filter(|tag| tag.name == TagName::Short(name)).count(), 1);
                }

                let record = cache.source_publishes.iter()
                    .find(|row| row.publisher_id == publisher_id.to_string()).unwrap();
                assert_eq!(record.target_node_id, target.to_string());
                assert_eq!(record.source_ip, Ipv4Addr::LOCALHOST.to_string());
                assert_eq!(record.source_tcp_port, 42000 + u16::from(id));
                assert_eq!(record.source_udp_port, expected_port);
            }
            shutdown.store(true, Ordering::SeqCst);
        },
    );
    dht_task.abort();
}

#[test]
fn source_type_switches_to_large_file_variant_at_old_max_emule_file_size() {
    // Oracle IsLargeFile(): strictly greater than OLD_MAX_EMULE_FILE_SIZE
    // (4290048000), not the raw u32 ceiling.
    assert_eq!(emule_high_id_source_type(4_290_048_000), 1);
    assert_eq!(emule_high_id_source_type(4_290_048_001), 4);
}

#[test]
fn source_publish_tags_match_oracle_open_shape() {
    // Oracle non-firewalled STOREFILE branch (Search.cpp:732-743):
    // SOURCETYPE, SOURCEPORT, SOURCEUPORT, FILESIZE, ENCRYPTION — and no
    // SOURCEIP tag (indexers take the IP from the datagram sender).
    let tags = build_source_publish_tags(
        Some(41000),
        SourcePublishSettings {
            tcp_port: 41001,
            obfuscation_enabled: false,
        },
        2_097_152,
        SourcePublishReachability::Open,
        NodeId::from_bytes([0x11; 16]),
    );

    assert_eq!(
        tags,
        vec![
            Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::UInt(41001)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(41000)),
            Tag::filesize(2_097_152),
            Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(0)),
        ]
    );
}

#[test]
fn source_publish_tags_set_obfuscated_encryption_bits() {
    let tags = build_source_publish_tags(
        Some(41000),
        SourcePublishSettings {
            tcp_port: 41001,
            obfuscation_enabled: true,
        },
        2_097_152,
        SourcePublishReachability::Open,
        NodeId::from_bytes([0x11; 16]),
    );

    assert_eq!(
        tags.last(),
        Some(&Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(3)))
    );
}

#[test]
fn source_publish_tags_match_oracle_buddy_relay_shape() {
    // Oracle firewalled-with-buddy STOREFILE branch (Search.cpp:717-730):
    // SOURCETYPE 3 (uint8), SERVERIP = buddy in_addr DWORD, SERVERPORT =
    // buddy Kad UDP port, BUDDYHASH = uppercase hex of ~KadID in wire
    // order, then the common tail.
    let own_id = NodeId::from_bytes([0xF0; 16]);
    let tags = build_source_publish_tags(
        Some(41000),
        SourcePublishSettings {
            tcp_port: 41001,
            obfuscation_enabled: false,
        },
        2_097_152,
        SourcePublishReachability::BuddyRelay {
            buddy_ip: "198.51.100.136".parse().unwrap(),
            buddy_kad_port: 4672,
        },
        own_id,
    );

    assert_eq!(
        tags,
        vec![
            Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(3)),
            Tag::new_short(tag_name::SERVERIP, TagValue::UInt(0x8864_33C6)),
            Tag::new_short(tag_name::SERVERPORT, TagValue::UInt(4672)),
            Tag::new_short(
                tag_name::BUDDYHASH,
                TagValue::String("0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F".to_string()),
            ),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::UInt(41001)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(41000)),
            Tag::filesize(2_097_152),
            Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(0)),
        ]
    );
}

#[test]
fn source_publish_tags_buddy_relay_uses_large_file_type_5() {
    let tags = build_source_publish_tags(
        Some(41000),
        SourcePublishSettings {
            tcp_port: 41001,
            obfuscation_enabled: false,
        },
        emulebb_ed2k::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX + 1,
        SourcePublishReachability::BuddyRelay {
            buddy_ip: "198.51.100.136".parse().unwrap(),
            buddy_kad_port: 4672,
        },
        NodeId::from_bytes([0xF0; 16]),
    );

    assert_eq!(
        tags.first(),
        Some(&Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(5)))
    );
}

#[test]
fn source_publish_tags_direct_callback_sets_type_6_and_callback_bit() {
    // Oracle direct-callback STOREFILE branch (Search.cpp:708-715) +
    // GetMyConnectOptions(true, true): type 6 with connect options bit 3.
    let tags = build_source_publish_tags(
        Some(41000),
        SourcePublishSettings {
            tcp_port: 41001,
            obfuscation_enabled: true,
        },
        2_097_152,
        SourcePublishReachability::DirectUdpCallback,
        NodeId::from_bytes([0x11; 16]),
    );

    assert_eq!(
        tags.first(),
        Some(&Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(6)))
    );
    assert_eq!(
        tags.last(),
        Some(&Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(0x0B)))
    );
}

#[test]
fn kad_hello_request_tags_advertise_source_udp_port_when_verified_open() {
    let tags = build_kad_hello_request_tags(Some(41000), false, false, KAD_VERSION);

    assert_eq!(
        tags,
        vec![Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(41000))]
    );
}

#[test]
fn kad_hello_request_tags_emit_source_port_and_firewall_bits_without_ack() {
    let tags = build_kad_hello_request_tags(Some(41000), true, true, KAD_VERSION);

    assert_eq!(
        tags,
        vec![
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(41000)),
            Tag::new_short(tag_name::KADMISCOPTIONS, TagValue::U8(0x03)),
        ]
    );
}

#[test]
fn kad_hello_tags_omit_misc_options_toward_pre_v8_contacts() {
    // Oracle SendMyDetails only writes (and counts) TAG_KADMISCOPTIONS when
    // byKadVersion >= KADEMLIA_VERSION8_49b. A v7 (or older) contact that
    // would otherwise get the ACK/firewall bits receives SOURCEUPORT only;
    // it is IP-verified via a PING / legacy challenge instead.
    let port = Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(41000));
    assert_eq!(
        build_kad_hello_request_tags(Some(41000), true, true, 7).as_slice(),
        std::slice::from_ref(&port)
    );
    assert_eq!(
        build_kad_hello_response_tags(Some(41000), true, true, true, 7),
        [port]
    );
    assert_eq!(
        build_kad_hello_request_tags(Some(41000), true, true, 8).len(),
        2
    );
    assert_eq!(
        build_kad_hello_response_tags(Some(41000), true, true, true, 8).len(),
        2
    );
}

#[test]
fn kad_publish_tolerance_gate_matches_oracle_distance_and_lan_exemption() {
    use std::net::Ipv4Addr;
    let own = NodeId::ZERO;

    // Close target (chunk0 distance well under SEARCHTOLERANCE) -> accepted.
    let close = NodeId::from_be_bytes([0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(kad_publish_within_tolerance(
        own,
        close,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
    ));

    // Far target (chunk0 distance > SEARCHTOLERANCE) from a public IP -> dropped.
    let far = NodeId::from_be_bytes([0x7F, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(!kad_publish_within_tolerance(
        own,
        far,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
    ));

    // The same far target from a LAN IP is exempt -> accepted.
    assert!(kad_publish_within_tolerance(
        own,
        far,
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))
    ));
}

#[test]
fn kad_req_masks_type_to_low_five_bits_and_rejects_zero() {
    // Oracle: byType &= 0x1F; throw on 0.
    assert_eq!(kad_req_masked_count(0x00), None);
    assert_eq!(kad_req_masked_count(0x20), None); // high bits only -> 0
    assert_eq!(kad_req_masked_count(0x02), Some(2));
    assert_eq!(kad_req_masked_count(0xE2), Some(2)); // high bits masked off
    assert_eq!(kad_req_masked_count(0x1F), Some(0x1F));
}

#[tokio::test]
async fn kad_routing_reply_withholds_grade_three_until_validated_hello() {
    use emulebb_kad_proto::{Req, constants::KADEMLIA_FIND_NODE};

    let root = unique_runtime_dir("kad-routing-reply");
    let config = KadLocalStoreConfig::default();
    let network = test_network_config_with_store(&root, config, SnoopQueueConfig::default());
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let own_id = NodeId::from_bytes([0x10; 16]);
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(bind_addr),
        node_id: own_id,
        obfuscation_enabled: false,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let dht_addr = dht.bind_addr().unwrap();
    let mut inbound = dht.subscribe_packets();
    let dht_task = dht.start();
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let runtime = KadLocalStoreRuntime {
        dht,
        local_store: Arc::new(Mutex::new(KadLocalStore::new(config))),
        publish_cache_checkpoint: Arc::default(),
        snoop_queue: None,
        ed2k_listener: Arc::new(TcpListener::bind(bind_addr).await.unwrap()),
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: core.ed2k_reachability.clone(),
        reachability_writer: reachability.writer(),
        kad_buddy: Arc::new(Mutex::new(KadBuddyState::new())),
        buddy_registry: BuddySocketRegistry::new(),
        buddy_link_cancel: Arc::new(std::sync::Mutex::new(None)),
        buddy_manager_wake: Arc::new(tokio::sync::Notify::new()),
        transfer_runtime: Arc::clone(&core.ed2k_transfers),
        callback_sessions: ed2k_callback_session_channel().0,
        reask_handle: Arc::clone(&core.ed2k_reask_handle),
        network,
    };
    let contact = ContactEntry {
        node_id: NodeId::from_bytes([0x20; 16]),
        ip: u32::from_be_bytes([192, 0, 2, 20]),
        udp_port: 4672,
        tcp_port: 4662,
        version: KAD_VERSION,
    };
    let contact_addr = SocketAddr::from((Ipv4Addr::from(contact.ip), contact.udp_port));
    let refresh_contact = async || {
        runtime
            .dht
            .add_contact_from_hello(
                KadReplyTarget::plaintext(contact_addr),
                contact.node_id,
                contact.tcp_port,
                contact.version,
                &[],
                true,
            )
            .await
    };
    let peer = UdpSocket::bind(bind_addr).await.unwrap();
    let request = KadPacket::Req(Req {
        count: KADEMLIA_FIND_NODE,
        target: contact.node_id,
        recipient_id: own_id,
    })
    .encode()
    .unwrap();
    let mut request_contacts = async || {
        peer.send_to(&request, dht_addr).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(3), inbound.recv())
            .await
            .expect("expected a Kad routing request")
            .unwrap();
        handle_kad_local_store_packet(&runtime, received, &mut JoinSet::new())
            .await
            .unwrap();
        let KadPacket::Res(response) = receive_kad_response(&peer, dht_addr).await else {
            panic!("expected a Kad routing reply");
        };
        assert_eq!(response.target, contact.node_id);
        response.contacts
    };

    let inserted = refresh_contact().await;
    assert!(matches!(inserted.mutation, HelloRoutingMutation::Inserted));
    assert!(inserted.contact_verified);
    assert_eq!(runtime.dht.routing_contacts().await[0].probe_type, 2);
    assert_eq!(
        request_contacts().await.as_slice(),
        std::slice::from_ref(&contact)
    );

    assert_eq!(
        runtime
            .dht
            .routing_advance_checking_type(&contact.node_id)
            .await,
        Some(3)
    );
    assert!(runtime.dht.routing_contacts().await[0].verified);
    assert!(request_contacts().await.is_empty());

    let updated = refresh_contact().await;
    assert!(matches!(updated.mutation, HelloRoutingMutation::Updated));
    assert!(updated.contact_verified);
    assert_eq!(request_contacts().await, [contact]);
    dht_task.abort();
}

#[test]
fn hello_res_ack_requested_only_for_typed_mutations_and_unverified_key() {
    use emulebb_kad_dht::HelloRoutingUnchangedReason;
    use emulebb_kad_routing::RoutingError;

    // Oracle: SendMyDetails(..., bAddedOrUpdated && !bValidReceiverKey).
    for mutation in [
        HelloRoutingMutation::Inserted,
        HelloRoutingMutation::Updated,
    ] {
        assert!(should_request_hello_res_ack(
            mutation.added_or_updated(),
            false
        ));
        assert!(!should_request_hello_res_ack(
            mutation.added_or_updated(),
            true
        ));
    }
    for mutation in [
        HelloRoutingMutation::Unchanged(HelloRoutingUnchangedReason::UdpFirewalled),
        HelloRoutingMutation::Rejected(RoutingError::TableFull { max: 0 }),
    ] {
        assert!(!should_request_hello_res_ack(
            mutation.added_or_updated(),
            false
        ));
        assert!(!should_request_hello_res_ack(
            mutation.added_or_updated(),
            true
        ));
    }
}

#[test]
fn kad_hello_request_tags_emit_only_misc_bits_when_on_extern_port() {
    // When we advertise our extern Kad port (GetUseExternKadPort), the oracle
    // omits SOURCEUPORT but still emits KADMISCOPTIONS while firewalled.
    let tags = build_kad_hello_request_tags(None, true, false, KAD_VERSION);

    assert_eq!(
        tags,
        vec![Tag::new_short(tag_name::KADMISCOPTIONS, TagValue::U8(0x01))]
    );
}

#[test]
fn kad_hello_response_tags_include_source_udp_port_and_misc_bits() {
    let tags = build_kad_hello_response_tags(Some(41000), true, true, true, KAD_VERSION);

    assert_eq!(
        tags,
        vec![
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(41000)),
            Tag::new_short(tag_name::KADMISCOPTIONS, TagValue::U8(0x07)),
        ]
    );
}

#[test]
fn kad_hello_response_tags_gate_both_tags_like_request_and_oracle() {
    // Oracle SendMyDetails gates HELLO_RES tags as HELLO_REQ: SOURCEUPORT
    // only when advertising the intern port; KADMISCOPTIONS only on ACK/fw.
    assert!(build_kad_hello_response_tags(None, false, false, false, KAD_VERSION).is_empty());
    assert_eq!(
        build_kad_hello_response_tags(Some(41000), false, false, false, KAD_VERSION),
        vec![Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(41000))]
    );
    assert_eq!(
        build_kad_hello_response_tags(None, true, false, true, KAD_VERSION),
        vec![Tag::new_short(tag_name::KADMISCOPTIONS, TagValue::U8(0x05))]
    );
}

#[test]
fn source_publish_identity_uses_emule_kad_chunk_order() {
    let user_hash = [
        0xB4, 0x22, 0xCF, 0x1A, 0x44, 0x0E, 0x71, 0x6B, 0xD2, 0xE1, 0xDD, 0x6E, 0x77, 0x21, 0x6F,
        0xE4,
    ];

    let publisher_id = source_publish_client_hash(user_hash);

    assert_eq!(
        publisher_id.0,
        [
            0x1A, 0xCF, 0x22, 0xB4, 0x6B, 0x71, 0x0E, 0x44, 0x6E, 0xDD, 0xE1, 0xD2, 0xE4, 0x6F,
            0x21, 0x77,
        ]
    );
    assert_eq!(publisher_id.to_be_bytes(), user_hash);
}
