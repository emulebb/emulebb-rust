//! Compare ordinary discovery with a verified candidate across a real SQLite
//! reopen. Only the fixture maps the public address to loopback. Keep the
//! original ports and identity identical across the UDP and TCP exchanges.
use super::*;
use crate::{
    BuddyLinkEnd, BuddySocketRegistry, Ed2kListenerOptions, OutboundBuddyLinkOptions,
    PortTestRegistry, buddy_hello_identity, build_kad_find_buddy_request,
    ed2k_callback_session_channel, new_ed2k_server_search_channel, run_ed2k_listener,
    run_outbound_buddy_link, tests::admit_scheduler_test_job,
};
use emulebb_ed2k::{ed2k_tcp::encode_kad_callback_relay_frame, networking::EgressBinding};
use emulebb_kad_dht::{DhtConfig, DhtNode, RpcWorkClass};
use emulebb_kad_proto::{
    CallbackReq, KadPacket,
    packet::{FindBuddyRes, Res},
};
use emulebb_kad_routing::Contact;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[tokio::test]
async fn restart_hint_skips_one_lookup_but_still_requires_a_verified_tcp_hello() {
    let mut network = network();
    network.ed2k.obfuscation_enabled = false;
    let listener = Arc::new(TcpListener::bind((LOCAL, 0)).await.unwrap());
    network.listen_port = listener.local_addr().unwrap().port();
    let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let udp = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let mut buddy = offer(1, OffsetDateTime::now_utc());
    buddy.tcp_addr.set_port(tcp.local_addr().unwrap().port());
    buddy.udp_addr.set_port(udp.local_addr().unwrap().port());

    let root = unique_runtime_dir("buddy-hint-recovery");
    let database = root.join("metadata.sqlite");
    let measurement = async |warm: bool, wrong_hash: bool| {
        let core = EmulebbCore::new(
            "test",
            FileIndex::open(&database).unwrap(),
            root.join("transfers"),
        )
        .unwrap();
        let mut state = KadBuddyState::new().with_candidates(
            load_candidates(&core.metadata_store),
            Arc::new(BanStore::new()),
        );
        let now = OffsetDateTime::now_utc();
        let hints = state.eligible_hints(&network, own(), BINDING, now);
        assert_eq!(hints.len(), usize::from(warm));
        assert!(state.should_search(NEED, now));
        assert!(state.outgoing_publication_lease().is_none());

        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some((LOCAL, 0).into()),
            node_id: own(),
            obfuscation_enabled: false,
            max_concurrent_searches: 2,
            ..Default::default()
        })
        .await
        .unwrap();
        let mut contact_id = buddy_search_target(own());
        contact_id.0[15] ^= 1;
        dht.add_contact(Contact::new(
            contact_id,
            LOCAL,
            buddy.udp_addr.port(),
            buddy.tcp_addr.port(),
            9,
        ))
        .await
        .unwrap();
        let receiver = dht.start();
        let request = build_kad_find_buddy_request(
            own(),
            network.user_hash,
            &listener,
            &core.ed2k_reachability,
        )
        .unwrap();
        let target = request.buddy_id;
        let candidates = hints
            .iter()
            .map(|hint| {
                (
                    SocketAddrV4::new(LOCAL, hint.endpoint.port()),
                    hint.tcp_port,
                )
            })
            .collect();
        let walk = dht
            .try_find_buddy_search_with_hints(
                request,
                RpcWorkClass::Interactive,
                HashSet::new(),
                candidates,
                move |endpoint| *endpoint.ip() == LOCAL && warm,
            )
            .unwrap();
        let cancel = if let Some(hint) = hints.first() {
            begin(&mut state, *hint, now)
        } else {
            state.mark_search_started(now, BINDING);
            state.begin_hint_round(Vec::new())
        };
        // Assert packet order and identity, never a wall-clock threshold.
        let started = Instant::now();
        let incoming = dht.subscribe_packets();
        let task = tokio::spawn(walk);
        let (offer, packets) = receive_offer(&dht, &udp, &buddy, target, incoming).await;
        assert!(state.offer_outgoing_buddy(&offer, BINDING, Instant::now()));
        assert!(state.outgoing_buddy_udp_endpoint().is_none());
        let registry = BuddySocketRegistry::new();
        let lease = CancellationToken::new();
        // Stop counting at the first offer. The separate silent-peer test
        // covers the ordinary walk if a candidate never responds.
        task.abort();
        let _ = task.await;
        let (callback_sessions, callback_session_inbox) = ed2k_callback_session_channel();
        let callback_sessions = callback_sessions.track_endpoints(&core.ed2k_transfers);
        let link = run_outbound_buddy_link(
            OutboundBuddyLinkOptions {
                binding: EgressBinding::new(LOCAL, EgressRoute::DirectSystemRoute),
                buddy_addr: tcp.local_addr().unwrap(),
                buddy_user_hash: offer.client_hash.0,
                buddy_connect_options: 0,
                hello_identity: buddy_hello_identity(&network, &core.ed2k_reachability),
                hello_udp_reachability: None,
                dht: dht.clone(),
                transfer_runtime: Arc::clone(&core.ed2k_transfers),
                callback_sessions: callback_sessions.clone(),
                registry: registry.clone(),
                reask_handle: None,
                timeout: Duration::from_secs(5),
                cancel: lease.clone(),
            },
            async {
                assert!(!wrong_hash);
                assert!(state.can_establish_outgoing_buddy(OffsetDateTime::now_utc(), BINDING));
                let token = registry.register_outbound(LOCAL, offer.client_hash.0);
                state.set_outgoing_buddy_with_lease(offer.clone(), lease.clone());
                assert!(cancel.is_cancelled());
                assert!(state.has_outgoing_buddy());
                assert!(registry.is_outbound_buddy(LOCAL, offer.client_hash.0));
                assert_eq!(state.outgoing_publication_lease(), Some(lease.clone()));
                eprintln!(
                    "buddy_recovery warm={warm} udp_requests_to_offer={packets} verified_after={:?}",
                    started.elapsed()
                );
                state.remember_verified_link(&network, own(), BINDING, &offer);
                if !warm {
                    lease.cancel();
                }
                Some(token)
            },
        );
        let peer = async {
            let mut stream = answer(&tcp, network.user_hash, buddy.client_hash.0, wrong_hash).await;
            if warm && !wrong_hash {
                // Installing the fresh lease closes the hint round. Wait for that
                // transition before relaying anything on the recovered connection.
                cancel.cancelled().await;
                assert!(registry.is_outbound_buddy(LOCAL, buddy.client_hash.0));
                let serve = run_ed2k_listener(Ed2kListenerOptions {
                    egress_route: EgressRoute::DirectSystemRoute,
                    listener: Arc::clone(&listener),
                    dht: dht.clone(),
                    server_state: Default::default(),
                    server_search: new_ed2k_server_search_channel(1).0,
                    kad_firewall: Default::default(),
                    secure_ident: Arc::clone(&network.secure_ident),
                    transfer_runtime: Arc::clone(&core.ed2k_transfers),
                    hello_identity: buddy_hello_identity(&network, &core.ed2k_reachability),
                    cancel: lease.clone(),
                    ip_filter: network.ip_filter.clone(),
                    reachability: core.ed2k_reachability.clone(),
                    buddy_registry: registry.clone(),
                    port_test_registry: PortTestRegistry::new(),
                    callback_sessions,
                    callback_session_inbox,
                    callback_timeout: Duration::from_secs(5),
                    detect_tcp_error_flooder: false,
                    tcp_error_flooder_interval: Duration::from_secs(1),
                    tcp_error_flooder_threshold: 1,
                });
                let relay = async {
                    verify_callback(&mut stream, &core, target, network.user_hash).await;
                    lease.cancel();
                };
                tokio::join!(serve, relay);
            }
            stream
        };
        let (result, _peer) = tokio::join!(link, peer);
        if wrong_hash {
            let error = result.unwrap_err();
            assert!(format!("{error:#}").contains("identity does not match FINDBUDDY_RES"));
            assert!(state.outgoing_publication_lease().is_none());
        } else {
            assert!(matches!(result.unwrap(), BuddyLinkEnd::Cancelled));
            let owner = core
                .persistence_owner
                .owner(&core.metadata_store, &core.state)
                .unwrap();
            finish_candidates(&state.hints.cache, &owner).await.unwrap();
        }
        assert!(!registry.has_outbound());
        assert!(state.outgoing_buddy_udp_endpoint().is_none());
        receiver.abort();
        let _ = receiver.await;
        core.drain_persistence().await.unwrap();
        packets
    };
    for (warm, wrong_hash, expected) in [(false, false, 2), (true, false, 1), (true, true, 1)] {
        assert_eq!(
            timeout(Duration::from_secs(15), measurement(warm, wrong_hash))
                .await
                .unwrap(),
            expected
        );
    }
}

async fn receive_offer(
    dht: &DhtNode,
    udp: &UdpSocket,
    buddy: &OutgoingBuddy,
    target: NodeId,
    mut incoming: tokio::sync::broadcast::Receiver<emulebb_kad_dht::ReceivedKadPacket>,
) -> (OutgoingBuddy, usize) {
    let mut packets = 0;
    let mut buffer = [0; 512];
    loop {
        let (n, from) = udp.recv_from(&mut buffer).await.unwrap();
        assert_eq!(from, dht.bind_addr().unwrap());
        packets += 1;
        let packet = match KadPacket::decode(&buffer[..n]).unwrap() {
            KadPacket::Req(req) if req.target == target && packets == 1 => KadPacket::Res(Res {
                target,
                contacts: vec![],
            }),
            KadPacket::FindBuddyReq(req) if req.buddy_id == target => {
                let reply = KadPacket::FindBuddyRes(FindBuddyRes {
                    buddy_id: req.buddy_id,
                    client_hash: buddy.client_hash,
                    tcp_port: buddy.tcp_addr.port(),
                    connect_options: None,
                });
                udp.send_to(&reply.encode().unwrap(), from).await.unwrap();
                break;
            }
            _ => panic!("unexpected discovery packet"),
        };
        udp.send_to(&packet.encode().unwrap(), from).await.unwrap();
    }
    let response = incoming.recv().await.unwrap();
    assert_eq!(response.from, udp.local_addr().unwrap());
    let KadPacket::FindBuddyRes(reply) = response.packet else {
        panic!("expected FINDBUDDY response")
    };
    assert!(find_buddy_res_matches(own(), reply.buddy_id));
    let mut offer = buddy.clone();
    offer.acquired_at = OffsetDateTime::now_utc();
    offer.client_hash = reply.client_hash;
    offer.tcp_addr.set_port(reply.tcp_port);
    offer.udp_addr.set_port(response.from.port());

    (offer, packets)
}

async fn verify_callback(
    stream: &mut TcpStream,
    core: &EmulebbCore,
    buddy_id: NodeId,
    user_hash: [u8; 16],
) {
    let requester = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let file_hash = Ed2kHash::from_bytes(*b"buddy-restart-01");
    admit_scheduler_test_job(
        &core.ed2k_transfers,
        &core.transfer_root,
        file_hash,
        "callback.bin".into(),
        1,
    )
    .await;
    let request = CallbackReq {
        buddy_id,
        file_hash,
        tcp_port: requester.local_addr().unwrap().port(),
        crypt: None,
    };
    let frame = encode_kad_callback_relay_frame(buddy_id.0, &request, LOCAL);
    stream.write_all(&frame).await.unwrap();
    let _callback = accept_hello(&requester, user_hash).await;
}

async fn accept_hello(tcp: &TcpListener, user_hash: [u8; 16]) -> TcpStream {
    let (mut stream, _) = tcp.accept().await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 0xe3);
    let size = stream.read_u32_le().await.unwrap();
    assert!((18..=4096).contains(&size));
    let mut hello = vec![0; size as usize];
    stream.read_exact(&mut hello).await.unwrap();
    assert_eq!(hello[0], 0x01);
    assert_eq!(hello[1], 16);
    assert_eq!(hello[2..18], user_hash);
    stream
}

async fn answer(
    tcp: &TcpListener,
    user_hash: [u8; 16],
    mut hash: [u8; 16],
    wrong_hash: bool,
) -> TcpStream {
    let mut stream = accept_hello(tcp, user_hash).await;
    if wrong_hash {
        hash[0] ^= 1;
    }
    // Legacy OP_HELLOANSWER with no tags or connected server.
    let mut reply = vec![0xe3, 33, 0, 0, 0, 0x4c];
    reply.extend(hash);
    reply.extend(LOCAL.octets());
    reply.extend(tcp.local_addr().unwrap().port().to_le_bytes());
    reply.extend([0; 10]);
    stream.write_all(&reply).await.unwrap();
    stream
}
