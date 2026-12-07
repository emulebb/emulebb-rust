use std::net::Ipv4Addr;

use emulebb_ed2k::{
    PortTestRegistry,
    buddy_socket::BuddySocketRegistry,
    ed2k_server::{Ed2kServerState, new_ed2k_server_search_channel},
    ed2k_tcp::{
        Ed2kHelloIdentity, Ed2kListenerOptions, ed2k_callback_session_channel, run_ed2k_listener,
        send_kad_firewall_tcp_ack,
    },
    networking::{EgressBinding, EgressRoute},
    reachability::NatPortGrant,
};
use emulebb_index::{FileIndex, KadLocalStoreConfig, SnoopQueueConfig};
use emulebb_kad_dht::DhtConfig;
use emulebb_kad_routing::Contact;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::{
    EmulebbCore, buddy_hello_identity, tests::test_network_config_with_store, unique_runtime_dir,
};

#[tokio::test]
async fn keyed_kad_tcp_firewall_round_advertises_mapped_port_until_expiry() {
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

    let mut packets = helper.subscribe_packets();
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
    let network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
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
    for expected_port in [mapped_port, tcp_addr.port()] {
        let completed_at_before = firewall.lock().await.last_tcp_check_completed_at;
        let round = async {
            run_kad_tcp_firewall_check_round(
                &requester,
                &listener,
                &firewall,
                &core.ed2k_reachability,
                &network,
            )
            .await
            .unwrap();
        };
        let response = async {
            let received = tokio::time::timeout(Duration::from_secs(2), packets.recv())
                .await
                .expect("helper should decode the keyed Kad request")
                .unwrap();
            assert_eq!(received.from, requester.bind_addr().unwrap());
            assert!(received.receiver_verify_key_valid);
            assert_eq!(received.sender_verify_key, Some(sender_key));
            let KadPacket::Firewalled2Req(request) = received.packet else {
                panic!("expected a TCP firewall request");
            };
            assert_eq!(request.tcp_port, expected_port);
            send_kad_firewall_tcp_ack(
                EgressBinding::new(helper_ip, EgressRoute::DirectSystemRoute),
                SocketAddr::from((requester_ip, request.tcp_port)),
                Ed2kHelloIdentity {
                    user_hash: [0x62; 16],
                    tcp_port: 4662,
                    ..hello_identity.clone()
                },
                request.user_hash.0,
                request.connect_options,
                Duration::from_secs(2),
                None,
            )
            .await
            .unwrap();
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
            // This regression uses one independent helper. A production open
            // verdict still requires two, so stop the round after observing proof.
            firewall.lock().await.cancel_tcp_recheck();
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
            tokio::time::pause();
            tokio::time::advance(mapping_lifetime).await;
            tokio::time::resume();
        }
    }
    cancel.cancel();
    listener_task.await.unwrap();
    helper_task.abort();
    requester_task.abort();
}
