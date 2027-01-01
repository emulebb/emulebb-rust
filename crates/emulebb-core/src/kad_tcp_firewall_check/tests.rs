use std::net::Ipv4Addr;

use emulebb_ed2k::{
    PortTestRegistry,
    buddy_socket::BuddySocketRegistry,
    ed2k_server::{Ed2kServerState, new_ed2k_server_search_channel},
    ed2k_tcp::{
        Ed2kHelloIdentity, Ed2kListenerOptions, ed2k_callback_session_channel, run_ed2k_listener,
    },
    networking::EgressRoute,
    reachability::NatPortGrant,
};
use emulebb_index::{FileIndex, KadLocalStoreConfig, SnoopQueueConfig};
use emulebb_kad_dht::DhtConfig;
use emulebb_kad_routing::Contact;
use tokio::{net::UdpSocket, sync::RwLock, task::JoinSet};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::{
    EmulebbCore, KadBuddyState, KadLocalStore, KadLocalStoreRuntime, buddy_hello_identity,
    handle_kad_local_store_packet, tests::test_network_config_with_store, unique_runtime_dir,
};

async fn add_silent_helper(requester: &DhtNode, last_octet: u8) -> UdpSocket {
    let ip = Ipv4Addr::new(127, 0, 0, last_octet);
    let socket = UdpSocket::bind((ip, 0)).await.unwrap();
    requester
        .add_contact(Contact::new(
            emulebb_kad_proto::NodeId::from_bytes([last_octet; 16]),
            ip,
            socket.local_addr().unwrap().port(),
            4662,
            10,
        ))
        .await
        .unwrap();
    socket
}

#[tokio::test(start_paused = true)]
async fn tcp_recheck_requires_enough_keyed_sends_after_address_replacement() {
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let first = add_silent_helper(&dht, 2).await;
    let second = add_silent_helper(&dht, 3).await;
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    dht.set_public_ip_for_udp_keys(Some("192.0.2.1".parse().unwrap()))
        .await;
    dht.register_peer_key(a, 11);
    dht.register_peer_key(b, 22);
    assert_eq!(dht.tcp_firewall_check_helpers(4).await.len(), 2);
    dht.set_public_ip_for_udp_keys(Some("192.0.2.2".parse().unwrap()))
        .await;

    let listener = Arc::new(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let reachability = authority.reader();
    let network = test_network_config_with_store(
        &unique_runtime_dir("kad-tcp-recheck-replacement"),
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    let shutdown = AtomicBool::new(false);
    let endpoint = reachability.callback_endpoint(listener.local_addr().unwrap().port());
    let writer = runtime.writer();
    let check = || {
        run_kad_tcp_firewall_check_round(
            &dht,
            &endpoint,
            &writer,
            &firewall,
            &network,
            dht.udp_probe_binding(),
            &shutdown,
        )
    };
    assert_eq!(check().await, Round::AwaitingContact);
    dht.register_peer_key(a, 33);
    assert_eq!(check().await, Round::AwaitingContact);
    assert!(firewall.lock().await.last_tcp_check_started_at.is_none());

    // One failed dispatch leaves the open threshold unreachable.
    dht.register_peer_key(b, 44);
    let reservation = dht.reserve_fresh_udp_probe(b.ip()).unwrap();
    assert_eq!(check().await, Round::DiscoveryFailed);
    assert_eq!(firewall.lock().await.tcp_firewalled(), None);
    assert!(!firewall.lock().await.tcp_recheck_in_progress());
    drop(reservation);

    // Once both probes go out, genuine silence still leads to a closed verdict.
    assert_eq!(check().await, Round::Completed);
    assert_eq!(firewall.lock().await.tcp_firewalled(), Some(true));
    // A closed result belongs to that port too. A replacement may be open
    // even when the public address and the Kad socket have not changed.
    let bound = listener.local_addr().unwrap().port();
    let mapped = if bound == 45000 { 45001 } else { 45000 };
    runtime
        .writer()
        .set_nat_mapped_ports(NatPortGrant::new(mapped, None), None);
    assert_eq!(
        firewall.lock().await.tcp_firewalled(),
        None,
        "closed verdict survived TCP remap"
    );
}

#[tokio::test]
async fn modern_kad_firewall_responder_requires_receiver_proof_and_honors_mapped_port() {
    let requester_ip = Ipv4Addr::LOCALHOST;
    let helper_ip = Ipv4Addr::new(127, 0, 0, 2);
    let requester = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((requester_ip, 0))),
        obfuscation_enabled: true,
        udp_key: 1,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let helper = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((helper_ip, 0))),
        obfuscation_enabled: true,
        udp_key: 2,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    requester
        .set_public_ip_for_udp_keys(Some(requester_ip))
        .await;
    helper.set_public_ip_for_udp_keys(Some(helper_ip)).await;
    let helper_addr = helper.bind_addr().unwrap();
    requester
        .add_contact(Contact::new(
            helper.own_id(),
            helper_ip,
            helper_addr.port(),
            4662,
            10,
        ))
        .await
        .unwrap();
    let receiver_key = helper.verify_key_for_ip(requester_ip);
    let sender_key = requester.verify_key_for_ip(helper_ip);
    assert_ne!(receiver_key, sender_key);
    requester.register_peer_key(helper_addr, receiver_key);
    assert_eq!(
        requester.known_peer_key(helper_addr).map(|key| key.value()),
        Some(receiver_key)
    );
    assert_eq!(requester.tcp_firewall_check_helpers(4).await.len(), 1);
    let silent = add_silent_helper(&requester, 3).await;
    requester.register_peer_key(silent.local_addr().unwrap(), 123);

    let mut packets = helper.subscribe_packets();
    let mut responses = requester.subscribe_packets();
    let helper_task = helper.start();
    let requester_task = requester.start();
    let listener = Arc::new(TcpListener::bind((requester_ip, 0)).await.unwrap());
    let tcp_addr = listener.local_addr().unwrap();
    let mapped_listener = TcpListener::bind((requester_ip, 0)).await.unwrap();
    let mapped_port = mapped_listener.local_addr().unwrap().port();
    assert_ne!(mapped_port, tcp_addr.port());
    let mut forwarder = tokio::spawn(async move {
        let (mut helper, addr) = mapped_listener.accept().await.unwrap();
        // The loopback forwarder models destination NAT, retaining the
        // source IP that the inbound eD2K listener uses for attribution.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::new(addr.ip(), 0)).unwrap();
        let mut requester = socket.connect(tcp_addr).await.unwrap();
        tokio::io::copy_bidirectional(&mut helper, &mut requester).await
    });
    let firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let reachability_lease = core.ed2k_reachability_authority.begin_runtime();
    let mapping_lifetime = Duration::from_secs(60);
    reachability_lease.writer().set_nat_mapped_ports(
        NatPortGrant::new(
            mapped_port,
            Some(tokio::time::Instant::now() + mapping_lifetime),
        ),
        None,
    );
    let root = unique_runtime_dir("kad-keyed-tcp-recheck");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.user_hash = *b"0123456789abcdef";
    let helper_runtime = KadLocalStoreRuntime {
        dht: helper,
        local_store: Arc::new(Mutex::new(KadLocalStore::new(
            KadLocalStoreConfig::default(),
        ))),
        publish_cache_checkpoint: Arc::default(),
        snoop_queue: None,
        ed2k_listener: Arc::new(TcpListener::bind((helper_ip, 0)).await.unwrap()),
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: core.ed2k_reachability.clone(),
        reachability_writer: reachability_lease.writer(),
        kad_buddy: Arc::new(Mutex::new(KadBuddyState::new())),
        buddy_registry: BuddySocketRegistry::new(),
        buddy_link_cancel: Arc::default(),
        buddy_manager_wake: Arc::default(),
        transfer_runtime: Arc::clone(&core.ed2k_transfers),
        callback_sessions: ed2k_callback_session_channel().0,
        reask_handle: Arc::clone(&core.ed2k_reask_handle),
        network: crate::Ed2kNetworkConfig {
            bind_ip: helper_ip,
            egress_route: EgressRoute::DirectSystemRoute,
            user_hash: [0x62; 16],
            ..network.clone()
        },
    };
    let mut links = JoinSet::new();
    let unkeyed_udp = UdpSocket::bind((requester_ip, 0)).await.unwrap();
    let unkeyed_tcp = TcpListener::bind((requester_ip, 0)).await.unwrap();
    let request = KadPacket::Firewalled2Req(Firewalled2Req {
        tcp_port: unkeyed_tcp.local_addr().unwrap().port(),
        user_hash: Ed2kHash::from_bytes(network.user_hash),
        connect_options: 0,
    });
    unkeyed_udp
        .send_to(&request.encode().unwrap(), helper_addr)
        .await
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), packets.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.from, unkeyed_udp.local_addr().unwrap());
    assert!(!received.receiver_verify_key_valid);
    handle_kad_local_store_packet(&helper_runtime, received, &mut links)
        .await
        .unwrap();
    let mut datagram = [0; 128];
    tokio::select! {
        _ = unkeyed_udp.recv_from(&mut datagram) => panic!("unkeyed request received a UDP reply"),
        _ = unkeyed_tcp.accept() => panic!("unkeyed request received a TCP callback"),
        () = tokio::time::sleep(Duration::from_millis(250)) => {}
    }

    let cancel = CancellationToken::new();
    let hello_identity = Ed2kHelloIdentity {
        tcp_port: tcp_addr.port(),
        ..buddy_hello_identity(&network, &core.ed2k_reachability)
    };
    let (callback_sessions, callback_session_inbox) = ed2k_callback_session_channel();
    let listener_task = tokio::spawn(run_ed2k_listener(Ed2kListenerOptions {
        egress_route: EgressRoute::DirectSystemRoute,
        listener: Arc::clone(&listener),
        dht: requester.clone(),
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        server_search: new_ed2k_server_search_channel(1).0,
        kad_firewall: Arc::clone(&firewall),
        secure_ident: Arc::clone(&network.secure_ident),
        transfer_runtime: Arc::clone(&core.ed2k_transfers),
        hello_identity: hello_identity.clone(),
        cancel: cancel.clone(),
        ip_filter: network.ip_filter.clone(),
        reachability: core.ed2k_reachability.clone(),
        buddy_registry: BuddySocketRegistry::new(),
        port_test_registry: PortTestRegistry::new(),
        callback_sessions,
        callback_session_inbox,
        callback_timeout: Duration::from_secs(2),
        detect_tcp_error_flooder: false,
        tcp_error_flooder_interval: Duration::from_secs(1),
        tcp_error_flooder_threshold: 1,
    }));
    let binding = requester.udp_probe_binding();
    let now = OffsetDateTime::now_utc();
    {
        let mut state = firewall.lock().await;
        let udp_helper = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4));
        assert!(state.begin_udp_check_for_binding(
            [udp_helper],
            [4672],
            now,
            binding,
            tokio::time::Instant::now() + Duration::from_secs(30),
        ));
        state.record_firewall_udp_packet(udp_helper, 0, 4672, now);
        assert_eq!(state.current_udp_verdict(binding, now), Some(true));
    }
    for expected_port in [mapped_port, tcp_addr.port()] {
        let completed_at_before = firewall.lock().await.last_tcp_check_completed_at;
        let round = async {
            run_kad_tcp_firewall_check_round(
                &requester,
                &core.ed2k_reachability.callback_endpoint(tcp_addr.port()),
                &reachability_lease.writer(),
                &firewall,
                &network,
                requester.udp_probe_binding(),
                &AtomicBool::new(false),
            )
            .await;
        };
        let response = async {
            let received = tokio::time::timeout(Duration::from_secs(2), packets.recv())
                .await
                .expect("helper should decode the keyed Kad request")
                .unwrap();
            assert_eq!(received.from, requester.bind_addr().unwrap());
            assert!(received.receiver_verify_key_valid);
            assert_eq!(received.sender_verify_key, Some(sender_key));
            let KadPacket::Firewalled2Req(request) = &received.packet else {
                panic!("expected a TCP firewall request");
            };
            assert_eq!(request.tcp_port, expected_port);
            assert_eq!(request.user_hash.0, network.user_hash);
            handle_kad_local_store_packet(&helper_runtime, received, &mut links)
                .await
                .unwrap();
            let response = tokio::time::timeout(Duration::from_secs(2), responses.recv())
                .await
                .expect("keyed request should receive a UDP reply")
                .unwrap();
            assert_eq!(response.from, helper_addr);
            assert!(matches!(response.packet, KadPacket::FirewalledRes(_)));
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if firewall.lock().await.last_tcp_check_completed_at != completed_at_before {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("listener should accept the TCP callback from the probed helper");
            assert_eq!(
                firewall.lock().await.last_helper_ip,
                Some(helper_ip.to_string())
            );
            // Only one helper called back. A single proof cannot settle the round.
            let mut state = firewall.lock().await;
            assert!(state.tcp_recheck_in_progress());
            if expected_port == mapped_port {
                // The listener has accepted a proof on the translated port.
                // Hold the state lock so no watcher can retire the probes first.
                let late = silent.local_addr().unwrap().ip();
                let remaining = Duration::from_secs(1);
                tokio::time::pause();
                reachability_lease.writer().set_nat_mapped_ports(
                    NatPortGrant::new(mapped_port, Some(tokio::time::Instant::now() + remaining)),
                    None,
                );
                assert!(state.is_tcp_firewall_check_ip(late, now));
                tokio::time::advance(remaining).await;
                tokio::time::resume();
                assert!(
                    !state.record_tcp_open_ack(
                        late,
                        tokio::time::Instant::now(),
                        OffsetDateTime::now_utc()
                    ),
                    "late callback opened an expired TCP port"
                );
                assert!(!state.is_tcp_firewall_check_ip(late, now));
                assert_eq!(state.tcp_firewalled(), None);
                assert_eq!(
                    state.current_udp_verdict(binding, OffsetDateTime::now_utc()),
                    Some(true)
                );
            } else {
                // A fresh probe reached the bound listener on the fallback port.
                state.cancel_tcp_recheck();
            }
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(round, response)
        })
        .await
        .expect("helper should decode the request and complete the TCP callback");
        if expected_port == mapped_port {
            let forwarded = tokio::time::timeout(Duration::from_secs(2), &mut forwarder)
                .await
                .expect("mapped connection should close")
                .unwrap();
            // The listener has already admitted the mapped TCP proof. The
            // helper can reset the relay on close if it leaves data unread.
            match forwarded {
                Ok((to_requester, to_helper)) => assert!(to_requester > 0 && to_helper > 0),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(error) => panic!("mapped connection relay failed: {error}"),
            }
        }
    }
    cancel.cancel();
    listener_task.await.unwrap();
    helper_task.abort();
    requester_task.abort();
}

#[tokio::test]
async fn tcp_driver_retires_only_the_replaced_endpoint_and_reprobes_after_settling() {
    use tokio::time::{Instant, timeout};
    const SECOND: Duration = Duration::from_secs(1);
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        bootstrap_min_routing_contacts: 1,
        obfuscation_enabled: true,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let receiver = dht.start();
    let seed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let SocketAddr::V4(seed_addr) = seed.local_addr().unwrap() else {
        unreachable!()
    };
    let reply = crate::tests::answer_bootstrap_and_self_lookup(
        &seed,
        &dht,
        emulebb_kad_proto::NodeId::from_bytes([0x56; 16]),
    );
    let (result, ()) = timeout(10 * SECOND, async {
        tokio::join!(dht.bootstrap_from_endpoint(seed_addr), reply)
    })
    .await
    .unwrap();
    result.unwrap();
    assert!(dht.is_bootstrapped());

    let authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let writer = runtime.writer();
    let public = Ipv4Addr::new(192, 0, 2, 1);
    writer.set_fallback_public_ip(public);
    dht.set_public_ip_for_udp_keys(Some(public)).await;
    let first = add_silent_helper(&dht, 2).await;
    let second = add_silent_helper(&dht, 3).await;
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    dht.register_peer_key(a, 11);
    dht.register_peer_key(b, 22);
    let listener = Arc::new(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let (tx, rx) = watch::channel(0);
    let map = |port, ttl| {
        writer.set_nat_mapped_ports(
            NatPortGrant::new(port, Some(Instant::now() + SECOND * ttl)),
            NatPortGrant::new(port, None),
        )
    };
    map(45000, 90);
    let network = test_network_config_with_store(
        &unique_runtime_dir("kad-tcp-quiet-remap"),
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let driver = tokio::spawn(run_kad_tcp_firewall_check_loop(
        KadTcpFirewallCheckOptions {
            dht,
            ed2k_listener: listener,
            network,
            kad_firewall: Arc::clone(&firewall),
            reachability: authority.reader(),
            reachability_writer: writer.clone(),
            shutdown: Arc::clone(&shutdown),
            recheck_signal: rx,
        },
    ));
    tx.send(1).unwrap();
    async fn settle(first: &UdpSocket, second: &UdpSocket, firewall: &Mutex<KadFirewallState>) {
        let mut buf = [0; 512];
        for helper in [first, second] {
            timeout(2 * SECOND, helper.recv_from(&mut buf))
                .await
                .expect("TCP recheck should use both keyed helpers")
                .unwrap();
            assert!(firewall.lock().await.record_tcp_open_ack(
                helper.local_addr().unwrap().ip(),
                Instant::now(),
                OffsetDateTime::now_utc()
            ));
        }
        assert_eq!(firewall.lock().await.tcp_firewalled(), Some(false));
    }
    async fn elapse(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
    }
    settle(&first, &second, &firewall).await;
    elapse(SECOND).await;
    map(45000, 180);
    elapse(92 * SECOND).await;
    assert_eq!(firewall.lock().await.tcp_firewalled(), Some(false));
    {
        let state = firewall.lock().await;
        // Both writes occur before the driver can observe the intermediate port.
        map(45001, 120);
        map(45000, 120);
        assert_eq!(
            state.tcp_firewalled(),
            None,
            "old open proof revived after port reuse"
        );
    }
    tokio::task::yield_now().await;
    elapse(25 * SECOND).await;
    assert!(
        first.try_recv(&mut [0; 512]).is_err(),
        "rechecked a flapping port too early"
    );
    elapse(6 * SECOND).await;
    settle(&first, &second, &firewall).await;
    elapse(SECOND).await;
    elapse(90 * SECOND).await;
    assert_eq!(firewall.lock().await.tcp_firewalled(), None);
    elapse(31 * SECOND).await;
    settle(&first, &second, &firewall).await;
    shutdown.store(true, Ordering::SeqCst);
    tx.send(2).unwrap();
    timeout(2 * SECOND, driver).await.unwrap().unwrap();
    receiver.abort();
}
