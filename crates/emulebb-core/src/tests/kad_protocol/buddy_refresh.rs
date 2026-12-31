//! A keyed FINDBUDDY repeat updates the observed UDP endpoint of a held
//! Buddy. Check the distinction from a new claim at the Kad/ED2K boundary.
use super::*;
use emulebb_ed2k::buddy_socket::InboundBuddyAttachment;

async fn node(byte: u8) -> DhtNode {
    DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        node_id: NodeId::from_bytes([byte; 16]),
        udp_key: 0x5566_7700 + u32::from(byte),
        ..DhtConfig::default()
    })
    .await
    .unwrap()
}

async fn open_relay(runtime: &KadLocalStoreRuntime) {
    let public = Ipv4Addr::new(198, 51, 100, 27);
    runtime.dht.set_public_ip_for_udp_keys(Some(public)).await;
    runtime.reachability_writer.set_fallback_public_ip(public);
    let mut server = runtime.server_state.write().await;
    server.connected = true;
    server.client_id = Some(u32::from_le_bytes(public.octets()));
    drop(server);
    let helper = "203.0.113.8".parse().unwrap();
    let port = runtime.dht.bind_addr().unwrap().port();
    let now = OffsetDateTime::now_utc();
    let mut firewall = runtime.kad_firewall.lock().await;
    assert!(firewall.begin_udp_check_for_binding(
        [helper],
        [port],
        now,
        runtime.dht.udp_probe_binding(),
        tokio::time::Instant::now() + Duration::from_secs(30),
    ));
    assert!(matches!(
        firewall.record_firewall_udp_packet(helper, 0, port, now),
        FirewallUdpPacketOutcome::Open(_)
    ));
}

fn replies(runtime: &KadLocalStoreRuntime) -> u64 {
    runtime
        .dht
        .rpc_observability()
        .work_classes
        .iter()
        .map(|c| c.sent_packets)
        .sum()
}

// Classic reasks may come from another port behind the same address.
// The held client's own UDP port must never be relayed back to it. Use
// that observable distinction to check the rotation without exposing the
// endpoint in diagnostics or relaxing the public-address gate for hints.
async fn probe_ports(
    runtime: &KadLocalStoreRuntime,
    link: &mut InboundBuddyAttachment,
    old: &UdpSocket,
    moved: &DhtNode,
    expected_source: SocketAddr,
) {
    let relay = runtime.dht.bind_addr().unwrap();
    let status = || {
        runtime
            .buddy_registry
            .serving_status(&runtime.transfer_runtime, true)
    };
    let before = status();
    let mut request = vec![0xc5, 0x94];
    request.extend_from_slice(&link.buddy_id.to_be_bytes());
    request.extend_from_slice(&[0x64; 16]);
    old.send_to(&request, relay).await.unwrap();
    moved.send_raw_datagram(relay, &request).await.unwrap();
    while status().dropped + status().reasks < before.dropped + before.reasks + 2 {
        tokio::task::yield_now().await;
    }
    let after = status();
    assert_eq!(after.dropped, before.dropped + 1);
    assert_eq!(after.reasks, before.reasks + 1);
    let frame = link.next_relay().await.unwrap();
    assert_eq!(frame[5], 0x9a);
    assert_eq!(&frame[6..10], &Ipv4Addr::LOCALHOST.octets());
    assert_eq!(&frame[10..12], &expected_source.port().to_le_bytes());
    assert_eq!(&frame[12..], &request[18..]);
}

#[tokio::test]
async fn keyed_buddy_refresh_rotates_the_held_endpoint_without_a_second_offer() {
    let mut network = test_network_config_with_store(
        &unique_runtime_dir("buddy-refresh"),
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.ed2k.enable_udp_reask = true;
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let lease = core.ed2k_reachability_authority.begin_runtime();
    let runtime = protocol_runtime(&core, network, lease.writer(), node(0x61).await).await;
    let mut packets = runtime.dht.subscribe_packets();
    let task = runtime.dht.start();
    open_relay(&runtime).await;
    let (_sender, commands) = reask_command_channel();
    let (events, _events_rx) = reask_event_channel();
    let reasks = run_ed2k_udp_reask_loop(
        runtime.dht.clone(),
        Arc::clone(&runtime.transfer_runtime),
        commands,
        events,
        runtime.network.user_hash,
        4,
        runtime.reachability.clone(),
        Arc::clone(&runtime.server_state),
        Arc::clone(&runtime.kad_firewall),
        runtime.network.ip_filter.clone(),
        runtime.buddy_registry.clone(),
        PortTestRegistry::new(),
        true,
        Arc::new(AtomicBool::new(false)),
    );
    let relay = runtime.dht.bind_addr().unwrap();
    let old = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let moved = node(0x62).await;
    let current = moved.bind_addr().unwrap();
    let original = old.local_addr().unwrap();
    assert_ne!(current, original);
    let status = || {
        runtime
            .buddy_registry
            .serving_status(&runtime.transfer_runtime, true)
    };
    let check = async {
        let request = FindBuddyReq {
            buddy_id: NodeId::from_bytes(*b"0123456789abcdef"),
            client_hash: Ed2kHash::from_bytes([0x72; 16]),
            tcp_port: 4662,
            connect_options: Some(0x40),
            extensions: Vec::new(),
        };
        let mut links = JoinSet::new();
        let wire = KadPacket::FindBuddyReq(request.clone()).encode().unwrap();
        old.send_to(&wire, relay).await.unwrap();
        handle_kad_local_store_packet(&runtime, packets.recv().await.unwrap(), &mut links)
            .await
            .unwrap();
        let KadPacket::FindBuddyRes(offer) = receive_kad_response(&old, relay).await else {
            panic!("missing initial Buddy offer");
        };
        assert_eq!(offer.buddy_id, request.buddy_id);
        let peer = runtime
            .transfer_runtime
            .track_peer_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, request.tcp_port)));
        let mut link = runtime
            .buddy_registry
            .attach_expected(&peer, request.client_hash.0, tokio::time::Instant::now())
            .unwrap();
        assert_eq!(replies(&runtime), 1);
        moved
            .set_public_ip_for_udp_keys(Some(Ipv4Addr::LOCALHOST))
            .await;
        let key = runtime.dht.verify_key_for_ip(Ipv4Addr::LOCALHOST);
        let mut wrong = request.clone();
        wrong.client_hash = Ed2kHash::from_bytes([0x73; 16]);
        let mut wrong_id = request.clone();
        wrong_id.buddy_id = NodeId::from_bytes([0x76; 16]);
        for (packet, keyed, refused, allowed) in [
            (request.clone(), false, 1, current),
            (wrong, true, 2, current),
            (wrong_id, true, 3, current),
            (request, true, 3, original),
        ] {
            if keyed {
                let target = moved.firewall_udp_reply_target(relay, key).await;
                moved
                    .send_reply(target, &KadPacket::FindBuddyReq(packet))
                    .await
                    .unwrap();
            } else {
                moved.send_raw_datagram(relay, &wire).await.unwrap();
            }
            let received = packets.recv().await.unwrap();
            assert_eq!(received.from, current);
            assert_eq!(received.was_obfuscated, keyed);
            assert_eq!(received.receiver_verify_key_valid, keyed);
            handle_kad_local_store_packet(&runtime, received, &mut links)
                .await
                .unwrap();
            let state = status();
            assert_eq!((state.admitted, state.active, state.pending), (1, 1, 0));
            assert_eq!(state.refused, refused);
            assert_eq!(replies(&runtime), 1);
            probe_ports(&runtime, &mut link, &old, &moved, allowed).await;
        }

        // A truncated 0xA0 is neither a classic reask nor a safe reply target.
        let mut truncated = vec![0xc5, 0x94];
        truncated.extend_from_slice(&link.buddy_id.to_be_bytes());
        truncated.extend_from_slice(&[0; 16]);
        truncated.push(0xa0);
        old.send_to(&truncated, relay).await.unwrap();
        while status().rendezvous.received == 0 {
            tokio::task::yield_now().await;
        }
        let counts = status().rendezvous;
        assert_eq!(
            (counts.malformed, counts.queued, counts.failures),
            (1, 0, 0)
        );
        assert_eq!((counts.hints, counts.punches), (0, 0));
        assert_eq!(status().active, 1);
        assert_eq!(replies(&runtime), 1);
        assert!(links.is_empty());
    };
    // Poll the shared socket consumer first so the handler exists before any
    // reasks. No timing delay is used to infer that a refresh was silent.
    tokio::select! {
        biased;
        () = reasks => panic!("reask consumer stopped early"),
        result = tokio::time::timeout(Duration::from_secs(10), check) => result.unwrap(),
    }
    task.abort();
}
