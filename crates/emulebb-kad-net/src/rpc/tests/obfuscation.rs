use super::*;

#[tokio::test]
async fn kad_reply_selects_live_keys_and_advertised_hello_port() {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let own_id = NodeId::from_bytes([0x11; 16]);
    let peer_id = NodeId::from_bytes([0x22; 16]);
    let local = ObfuscationLayer::new(own_id, 0x1234_5678, true);
    let peer = ObfuscationLayer::new(peer_id, 0x5566_7788, true);
    let rpc = make_rpc_with_shared_transport(Arc::clone(&transport), local);
    let observed = SocketAddr::from(([127, 0, 0, 1], 4672));
    let advertised = SocketAddr::from(([127, 0, 0, 1], 5672));
    rpc.register_peer_identity(observed, NodeId::from_bytes([0xaa; 16]));
    rpc.register_peer_key(observed, 0xdead_beef);
    let key = peer.verify_key_for_ip(std::net::Ipv4Addr::LOCALHOST);
    let mut request = ReceivedKadPacket {
        packet: KadPacket::Ping,
        from: observed,
        was_obfuscated: true,
        sender_verify_key: Some(key),
        receiver_verify_key_valid: true,
        key_epoch: rpc.inner.obfuscation.peer_key_epoch(),
    };
    let hello = KadPacket::HelloRes(emulebb_kad_proto::HelloRes {
        node_id: own_id,
        tcp_port: 4662,
        version: 10,
        tags: Vec::new(),
    });
    let ack = KadPacket::HelloResAck(emulebb_kad_proto::HelloResAck {
        node_id: own_id,
        tags: Vec::new(),
    });
    let pong = KadPacket::Pong(emulebb_kad_proto::Pong {
        udp_port: observed.port(),
    });
    let reply = request.reply_target();
    let hello_reply = reply.with_port(Some(advertised.port()));
    for (target, packet, endpoint, key_mode) in [
        (reply, &pong, observed, Some(0x02)),
        (hello_reply, &ack, advertised, Some(0x02)),
        (
            hello_reply.for_hello_response(peer_id, 6),
            &hello,
            advertised,
            Some(0x00),
        ),
        (
            hello_reply.for_hello_response(NodeId::ZERO, 10),
            &hello,
            advertised,
            Some(0x02),
        ),
        (
            hello_reply.for_hello_response(peer_id, 5),
            &hello,
            advertised,
            None,
        ),
    ] {
        rpc.send_reply(target, packet, RpcWorkClass::Interactive)
            .await
            .unwrap();
        let [(destination, wire)] = transport.drain_outgoing().try_into().unwrap();
        assert_eq!(destination, endpoint);
        if let Some(expected_mode) = key_mode {
            assert_eq!(wire[0] & 0x03, expected_mode);
            let decoded = peer.decrypt(make_local_addr(), &wire);
            assert!(decoded.was_obfuscated);
            assert!(decoded.receiver_verify_key_valid);
            assert_eq!(decoded.data, packet.encode().unwrap());
        } else {
            assert_eq!(wire, packet.encode().unwrap());
        }
    }
    request.sender_verify_key = None;
    rpc.send_reply(request.reply_target(), &pong, RpcWorkClass::Interactive)
        .await
        .unwrap();
    assert_eq!(
        transport.drain_outgoing(),
        vec![(observed, pong.encode().unwrap())]
    );
}

#[tokio::test]
async fn publish_ack_uses_the_observed_port_and_key_even_without_learning() {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let local = ObfuscationLayer::new(NodeId::ZERO, 0x1234_5678, true);
    let peer = ObfuscationLayer::new(NodeId::from_bytes([0x44; 16]), 0x5566_7788, true);
    let rpc = make_rpc_with_shared_transport(Arc::clone(&transport), local);
    rpc.reset_peer_keys(false);

    let observed = SocketAddr::from(([127, 0, 0, 1], 4672));
    let key = peer.verify_key_for_ip(std::net::Ipv4Addr::LOCALHOST);
    let response = ReceivedKadPacket {
        packet: KadPacket::PublishRes(emulebb_kad_proto::PublishRes {
            target: NodeId::ZERO,
            load: 1,
            options: Some(1),
        }),
        from: observed,
        was_obfuscated: true,
        sender_verify_key: Some(key),
        receiver_verify_key_valid: true,
        key_epoch: rpc.inner.obfuscation.peer_key_epoch(),
    };
    rpc.send_publish_response_ack(&response, RpcWorkClass::Publish)
        .await
        .unwrap();
    let [(destination, payload)] = transport.drain_outgoing().try_into().unwrap();
    assert_eq!(destination, observed);
    let decoded = peer.decrypt(make_local_addr(), &payload);
    assert!(decoded.was_obfuscated);
    assert!(decoded.receiver_verify_key_valid);
    assert!(matches!(
        KadPacket::decode(&decoded.data).unwrap(),
        KadPacket::PublishResAck
    ));

    rpc.reset_peer_keys(false);
    rpc.send_publish_response_ack(&response, RpcWorkClass::Publish)
        .await
        .unwrap();
    assert!(transport.drain_outgoing().is_empty());
}
use emulebb_kad_proto::constants::opcode;
use emulebb_kad_proto::{KadPacket, NodeId};

#[tokio::test]
async fn test_hello_request_leaves_outbound_state_to_contact_admission() {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let inject_tx = transport.injector();
    let obfuscation = ObfuscationLayer::new(NodeId::from_bytes([0xAA; 16]), 0x1234_5678, true);
    let rpc = make_rpc_with_shared_transport(Arc::clone(&transport), obfuscation);
    let mut subscriber = rpc.subscribe();
    let _handle = rpc.start();

    let peer_addr = make_peer_addr();
    let peer_id = NodeId::from_bytes([0x44; 16]);
    let hello = KadPacket::HelloReq(emulebb_kad_proto::HelloReq {
        node_id: peer_id,
        tcp_port: 4662,
        version: 8,
        tags: Vec::new(),
    });
    let encoded_hello = hello.encode().unwrap();
    let _ = inject_tx.send((encoded_hello, peer_addr)).await;

    let received = tokio::time::timeout(Duration::from_secs(1), subscriber.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(received.packet, KadPacket::HelloReq(_)));

    let search = KadPacket::SearchKeyReq(emulebb_kad_proto::SearchKeyReq {
        target: NodeId::from_bytes([0x55; 16]),
        start_position: 0,
        restrictive_payload: Vec::new(),
    });
    rpc.send(peer_addr, &search).await.unwrap();

    let outgoing = transport.drain_outgoing();
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].0, peer_addr);
    assert_eq!(outgoing[0].1[0], emulebb_kad_proto::OP_KADEMLIAHEADER);
}

#[tokio::test]
async fn test_obfuscated_hello_response_preserves_datagram_evidence_without_learning() {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let inject_tx = transport.injector();
    let local_node_id = NodeId::from_bytes([0xAA; 16]);
    let local_udp_key = 0x1234_5678;
    let rpc = make_rpc_with_shared_transport(
        Arc::clone(&transport),
        ObfuscationLayer::new(local_node_id, local_udp_key, true),
    );
    let mut subscriber = rpc.subscribe();
    let _handle = rpc.start();

    let peer_addr = make_peer_addr();
    let peer_node_id = NodeId::from_bytes([0x44; 16]);
    let peer_udp_key = 0x5566_7788;
    let peer_obfuscation = ObfuscationLayer::new(peer_node_id, peer_udp_key, true);
    let local_addr = make_local_addr();
    peer_obfuscation.register_peer_identity(local_addr, local_node_id);
    peer_obfuscation.register_peer_version(local_addr, 8);
    let local_ip = match local_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => unreachable!(),
    };
    let peer_ip = match peer_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => unreachable!(),
    };
    peer_obfuscation.register_peer_key(local_addr, rpc.verify_key_for_ip(peer_ip));

    rpc.send(
        peer_addr,
        &KadPacket::HelloReq(emulebb_kad_proto::HelloReq {
            node_id: local_node_id,
            tcp_port: 4662,
            version: 8,
            tags: Vec::new(),
        }),
    )
    .await
    .unwrap();
    transport.drain_outgoing();

    let hello_res = KadPacket::HelloRes(emulebb_kad_proto::HelloRes {
        node_id: peer_node_id,
        tcp_port: 4662,
        version: 8,
        tags: Vec::new(),
    });
    let encoded_hello_res = hello_res.encode().unwrap();
    let encrypted_hello_res =
        peer_obfuscation.encrypt(local_addr, opcode::HELLO_RES, &encoded_hello_res);
    let _ = inject_tx.send((encrypted_hello_res, peer_addr)).await;

    let received = tokio::time::timeout(Duration::from_secs(1), subscriber.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(received.packet, KadPacket::HelloRes(_)));
    assert!(received.was_obfuscated);
    assert_eq!(
        received.sender_verify_key,
        Some(peer_obfuscation.verify_key_for_ip(local_ip))
    );

    let search = KadPacket::SearchKeyReq(emulebb_kad_proto::SearchKeyReq {
        target: NodeId::from_bytes([0x55; 16]),
        start_position: 0,
        restrictive_payload: Vec::new(),
    });
    rpc.send(peer_addr, &search).await.unwrap();

    let outgoing = transport.drain_outgoing();
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].0, peer_addr);
    assert_eq!(outgoing[0].1[0], emulebb_kad_proto::OP_KADEMLIAHEADER);
}

#[tokio::test]
async fn test_lookup_search_response_does_not_teach_receiver_verify_key() {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let inject_tx = transport.injector();
    let local_node_id = NodeId::from_bytes([0xAA; 16]);
    let rpc = make_rpc_with_shared_transport(
        Arc::clone(&transport),
        ObfuscationLayer::new(local_node_id, 0x1234_5678, true),
    );
    let mut subscriber = rpc.subscribe();
    let _handle = rpc.start();

    let peer_addr = make_peer_addr();
    let peer_node_id = NodeId::from_bytes([0x44; 16]);
    rpc.register_peer_identity(peer_addr, peer_node_id);
    let peer_obfuscation = ObfuscationLayer::new(peer_node_id, 0x5566_7788, true);
    let local_addr = make_local_addr();
    let peer_ip = match peer_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => unreachable!(),
    };
    peer_obfuscation.register_peer_identity(local_addr, local_node_id);
    peer_obfuscation.register_peer_version(local_addr, 8);
    peer_obfuscation.register_peer_key(local_addr, rpc.verify_key_for_ip(peer_ip));

    let target = NodeId::from_bytes([0x55; 16]);
    let _registration = rpc.register_search_response(target, peer_addr);
    let search_res = KadPacket::SearchRes(emulebb_kad_proto::SearchRes {
        sender_id: peer_node_id,
        target,
        results: Vec::new(),
    });
    let encrypted_search_res = peer_obfuscation.encrypt(
        local_addr,
        opcode::SEARCH_RES,
        &search_res.encode().unwrap(),
    );
    let _ = inject_tx.send((encrypted_search_res, peer_addr)).await;

    let received = tokio::time::timeout(Duration::from_secs(1), subscriber.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(received.packet, KadPacket::SearchRes(_)));
    assert_eq!(
        received.sender_verify_key,
        Some(peer_obfuscation.verify_key_for_ip(match local_addr.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => unreachable!(),
        }))
    );

    assert_eq!(rpc.known_peer_key(peer_addr), None);
    let probe = KadPacket::Firewalled2Req(emulebb_kad_proto::Firewalled2Req {
        tcp_port: 4662,
        user_hash: emulebb_kad_proto::Ed2kHash::ZERO,
        connect_options: 0,
    });
    // The codec can still form a NodeID envelope for a negative fixture.
    // The live sender must not count it as a usable modern firewall probe.
    let wire = rpc
        .inner
        .obfuscation
        .encrypt(peer_addr, probe.opcode(), &probe.encode().unwrap());
    assert_ne!(wire[0] & 0x03, 0x02);
    assert_ne!(wire[0], emulebb_kad_proto::OP_KADEMLIAHEADER);
    assert!(matches!(
        rpc.send(peer_addr, &probe).await,
        Err(crate::error::NetError::RequestCancelled)
    ));
    assert!(transport.drain_outgoing().is_empty());

    rpc.send(peer_addr, &KadPacket::Ping).await.unwrap();
    let outgoing = transport.drain_outgoing();
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].0, peer_addr);
    assert_ne!(outgoing[0].1[0] & 0x03, 0x02);
    assert_ne!(outgoing[0].1[0], emulebb_kad_proto::OP_KADEMLIAHEADER);
}

#[tokio::test]
async fn test_plaintext_hello_request_send_keeps_raw_wire_shape() {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let rpc = make_rpc_with_shared_transport(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::from_bytes([0xAA; 16]), 0x1234_5678, false),
    );

    let peer_addr = make_peer_addr();
    rpc.send(
        peer_addr,
        &KadPacket::HelloReq(emulebb_kad_proto::HelloReq {
            node_id: NodeId::from_bytes([0x55; 16]),
            tcp_port: 4662,
            version: emulebb_kad_proto::KAD_VERSION,
            tags: Vec::new(),
        }),
    )
    .await
    .unwrap();

    let outgoing = transport.drain_outgoing();
    assert_eq!(outgoing.len(), 1);
    let (_, wire) = &outgoing[0];
    assert_eq!(wire[0], emulebb_kad_proto::constants::OP_KADEMLIAHEADER);
    assert_eq!(wire[1], opcode::HELLO_REQ);
}
