use super::*;

fn with_obfuscation(mut identity: Ed2kHelloIdentity) -> Ed2kHelloIdentity {
    identity.connect_options = emule_connect_options(true);
    identity
}

#[tokio::test]
async fn listener_negotiates_udp_reask_reply_obfuscation_over_clear_tcp() {
    use crate::ed2k_client_udp::{
        InboundReaskMessage, OP_FILENOTFOUND, OP_REASKACK, encode_reask_file_ping,
        parse_inbound_reask_datagram,
    };

    for obfuscation_enabled in [true, false] {
        let mut local = listener_hello_identity();
        local.connect_options = emule_connect_options(obfuscation_enabled);
        let mut runtime = ListenerTestRuntime::new(
            "ed2k-listener-udp-reask-crypt",
            local,
            [0x39; 16],
            0x1122_3344,
        )
        .await;
        runtime.use_one_slot_upload_queue().await;
        let file = runtime
            .seed_verified_upload_file("queued.bin", vec![0x51; 4096])
            .await;
        let listener = runtime.spawn_listener_loop();
        let active = connect_peer_until_upload_accepted(
            runtime.peer_addr,
            listener_test_identity(0x61, 0x1111_2222, 4661, 4665),
            &file.file_hash,
        )
        .await;
        let peer = with_obfuscation(listener_test_identity(0x62, 0x2222_3333, 4662, 4666));
        let peer_hash = peer.user_hash;
        let peer_udp = SocketAddr::new(runtime.peer_addr.ip(), peer.udp_port);
        let waiting =
            connect_peer_until_queue_rank(runtime.peer_addr, peer, &file.file_hash, 1).await;

        let public_ip = [192, 0, 2, 1];
        let missing = Ed2kHash::from_bytes([0x73; 16]);
        for (file_hash, opcode) in [(file.file_hash, OP_REASKACK), (missing, OP_FILENOTFOUND)] {
            let ping = encode_reask_file_ping(None, &file_hash, None, 0, 4);
            let reply = runtime
                .transfer_runtime
                .reask_reciprocity_reply(&ping, peer_udp, public_ip)
                .await
                .unwrap()
                .expect("reply to waiting peer");
            assert_eq!(reply.opcode, opcode);
            assert_eq!(reply.obfuscated, obfuscation_enabled);
            let message = parse_inbound_reask_datagram(&reply.bytes, public_ip, &peer_hash, 4);
            match opcode {
                OP_REASKACK => assert!(
                    matches!(message, Some(InboundReaskMessage::Ack(ack)) if ack.queue_position == 1)
                ),
                _ => assert!(matches!(message, Some(InboundReaskMessage::FileNotFound))),
            }
        }
        let unknown = SocketAddr::from(([192, 0, 2, 2], 4666));
        let reply = runtime
            .transfer_runtime
            .reask_reciprocity_reply(&missing.0, unknown, public_ip)
            .await
            .unwrap()
            .expect("file-not-found for unknown peer");
        assert_eq!(reply.bytes, [OP_EMULEPROT, OP_FILENOTFOUND]);

        drop((active, waiting));
        listener.abort();
        assert!(listener.await.unwrap_err().is_cancelled());
    }
}

#[tokio::test]
async fn listener_merges_info_and_infoanswer_into_the_live_reask_identity() {
    use crate::ed2k_tcp::{EMULE_PROTOCOL_VERSION, ET_UDPPORT, ET_UDPVER, TAGTYPE_UINT16};

    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-info-udp-reask",
        listener_hello_identity(),
        [0x39; 16],
        0x1122_3344,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file("info.bin", vec![0x51; 4096])
        .await;
    let listener = runtime.spawn_listener_connections(1);
    let peer = peer_hello_identity();
    let peer_hash = peer.user_hash;
    let initial_port = peer.udp_port;
    let replacement_port = initial_port + 1;
    let mut stream =
        connect_peer_until_upload_accepted(runtime.peer_addr, peer, &file.file_hash).await;

    for opcode in [OP_EMULEINFO, OP_EMULEINFOANSWER] {
        for (protocol, fields, expected) in [
            (
                EMULE_PROTOCOL_VERSION,
                Some((initial_port, 4u16)),
                (Some(initial_port), 4),
            ),
            (EMULE_PROTOCOL_VERSION, None, (Some(initial_port), 4)),
            (
                EMULE_PROTOCOL_VERSION,
                Some((replacement_port, 3)),
                (Some(replacement_port), 3),
            ),
            (0xff, Some((0, 0)), (Some(replacement_port), 3)),
            (EMULE_PROTOCOL_VERSION, Some((0, 0)), (None, 0)),
        ] {
            let mut info = vec![
                0x30,
                protocol,
                if fields.is_some() { 2 } else { 0 },
                0,
                0,
                0,
            ];
            if let Some((port, version)) = fields {
                for (tag, value) in [(ET_UDPPORT, port), (ET_UDPVER, version)] {
                    info.extend_from_slice(&[TAGTYPE_UINT16, 1, 0, tag]);
                    info.extend_from_slice(&value.to_le_bytes());
                }
            }
            stream
                .write_all(&encode_packet(OP_EMULEPROT, opcode, &info))
                .await
                .unwrap();
            if opcode == OP_EMULEINFOANSWER {
                // An empty supported INFO is a response barrier without changing the fields.
                stream
                    .write_all(&encode_packet(
                        OP_EMULEPROT,
                        OP_EMULEINFO,
                        &[0x30, EMULE_PROTOCOL_VERSION, 0, 0, 0, 0],
                    ))
                    .await
                    .unwrap();
            }
            tokio::time::timeout(
                Duration::from_secs(3),
                read_until_opcode(&mut stream, OP_EMULEPROT, OP_EMULEINFOANSWER),
            )
            .await
            .unwrap();
            let entry = runtime
                .transfer_runtime
                .upload_queue_snapshot()
                .await
                .into_iter()
                .find(|entry| entry.user_hash == Some(peer_hash))
                .unwrap();
            assert_eq!((entry.udp_port, entry.udp_version), expected);
        }
    }
    drop(stream);
    tokio::time::timeout(Duration::from_secs(3), listener)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_retirement_preserves_the_waiter_behind_a_short_upload() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-local-retirement",
        listener_test_identity(0x22, 0x1234_5678, 41001, 41000),
        [0x3D; 16],
        0x1122_3344,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("waiting.bin", vec![0x51; 4096])
        .await;
    let (cancel, listener) = runtime.spawn_owned_listener();
    let uploader = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x31, 0x0102_0304, 4661, 4665),
        &file.file_hash,
    )
    .await;
    let waiter = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0x32, 0x0506_0708, 4662, 4666),
        &file.file_hash,
        1,
    )
    .await;
    let before = runtime.transfer_runtime.upload_queue_snapshot().await;
    let id = before.iter().find(|e| e.queue_rank == Some(1)).unwrap().id;
    // Let the real one-second slot-opening pacer admit a replacement.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), listener)
        .await
        .unwrap()
        .unwrap();
    let after = runtime.transfer_runtime.upload_queue_snapshot().await;
    assert_eq!(
        after.len(),
        1,
        "lost the remaining waiter on local stop: {after:?}"
    );
    assert_eq!(after[0].id, id);
    assert_eq!(after[0].queue_rank, Some(1));
    assert!(after[0].wait_time_ms >= 1000);
    assert!(!after[0].connected);
    drop((uploader, waiter));
}

#[tokio::test]
async fn listener_upload_queue_promotes_waiter_after_disconnect() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-disconnect",
        listener_test_identity(0x22, 0x1234_5678, 41001, 41000),
        [0x3D; 16],
        0x1122_3344,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("queued.txt", vec![0x51; 4096])
        .await;
    let server = runtime.spawn_listener_connections(2);

    let first_stream = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x31, 0x0102_0304, 4661, 4665),
        &file.file_hash,
    )
    .await;
    let mut second_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0x32, 0x0506_0708, 4662, 4666),
        &file.file_hash,
        1,
    )
    .await;

    drop(first_stream);

    wait_for_upload_accept_timeout(&mut second_stream).await;
    drop(second_stream);
    server.await.unwrap();
}

#[tokio::test]
async fn listener_upload_queue_promotes_waiter_after_cancel_transfer() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-cancel",
        listener_test_identity(0x23, 0x2233_4455, 41002, 41003),
        [0x3E; 16],
        0x5566_7788,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("queued.txt", vec![0x61; 4096])
        .await;
    let server = runtime.spawn_listener_connections(2);

    let mut first_stream = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x41, 0x1111_1111, 4661, 4665),
        &file.file_hash,
    )
    .await;
    let mut second_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0x42, 0x2222_2222, 4662, 4666),
        &file.file_hash,
        1,
    )
    .await;

    send_cancel_transfer(&mut first_stream).await;
    drop(first_stream);

    wait_for_upload_accept_timeout(&mut second_stream).await;
    drop(second_stream);
    server.await.unwrap();
}

#[tokio::test]
async fn listener_upload_queue_obfuscated_waiter_promotes_after_cancel_transfer() {
    let listener_identity =
        with_obfuscation(listener_test_identity(0x2A, 0x3141_2718, 41002, 41003));
    let listener_user_hash = listener_identity.user_hash;
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-obfuscated-cancel",
        listener_identity,
        [0x4A; 16],
        0x1234_8765,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("queued-obfuscated.txt", vec![0x62; 4096])
        .await;
    let server = runtime.spawn_listener_connections(2);

    let mut first_transport = connect_obfuscated_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_user_hash,
        with_obfuscation(listener_test_identity(0x43, 0x1111_3333, 4661, 4665)),
        &file.file_hash,
    )
    .await;
    let mut second_transport = connect_obfuscated_peer_until_queue_rank(
        runtime.peer_addr,
        listener_user_hash,
        with_obfuscation(listener_test_identity(0x44, 0x2222_4444, 4662, 4666)),
        &file.file_hash,
        1,
    )
    .await;

    send_transport_cancel_transfer(&mut first_transport).await;

    wait_for_transport_upload_accept_timeout(&mut second_transport).await;
    drop(second_transport);
    server.await.unwrap();
}

#[tokio::test]
async fn listener_upload_queue_sends_rank_only_on_reask() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-rank-on-reask",
        listener_test_identity(0x51, 0x3141_5926, 41002, 41003),
        [0x4E; 16],
        0x2233_4455,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("queued.txt", vec![0x71; 4096])
        .await;
    let server = runtime.spawn_listener_loop();

    let mut first_stream = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x61, 0x1111_2222, 4661, 4665),
        &file.file_hash,
    )
    .await;
    let mut second_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0x62, 0x2222_3333, 4662, 4666),
        &file.file_hash,
        1,
    )
    .await;
    let mut third_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0x63, 0x3333_4444, 4663, 4667),
        &file.file_hash,
        2,
    )
    .await;

    // No timer push while waiting (the initial rank above was the solicited
    // OP_STARTUPLOADREQ reply).
    assert_queue_rank_silence(&mut second_stream, Duration::from_millis(1200)).await;

    // The slot frees and the second peer is promoted; the third peer's rank
    // just improved to 1, but the oracle never pushes the new rank unsolicited.
    send_cancel_transfer(&mut first_stream).await;
    drop(first_stream);
    wait_for_upload_accept_timeout(&mut second_stream).await;
    assert_queue_rank_silence(&mut third_stream, Duration::from_millis(1200)).await;

    // Only a re-ask earns the fresh rank.
    request_upload_file(&mut third_stream, &file.file_hash).await;
    wait_for_queue_rank_timeout(&mut third_stream, 1).await;

    drop(second_stream);
    drop(third_stream);
    server.abort();
}

#[tokio::test]
async fn listener_upload_queue_keeps_waiter_queued_after_parts_request() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-parts-request",
        listener_test_identity(0x52, 0x4252_5252, 41002, 41003),
        [0x4F; 16],
        0x3344_5566,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("queued-parts.txt", vec![0x72; 4096])
        .await;
    let server = runtime.spawn_listener_loop();

    let mut first_stream = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x63, 0x1111_3333, 4661, 4665),
        &file.file_hash,
    )
    .await;
    let mut queued_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0x64, 0x2222_4444, 4662, 4666),
        &file.file_hash,
        1,
    )
    .await;

    request_upload_parts(&mut queued_stream, &file.file_hash, &[(0, 1024)]).await;
    wait_for_queue_rank_timeout(&mut queued_stream, 1).await;

    send_cancel_transfer(&mut first_stream).await;
    drop(first_stream);

    wait_for_upload_accept_timeout(&mut queued_stream).await;
    drop(queued_stream);
    server.abort();
}

#[tokio::test]
async fn listener_upload_queue_dials_disconnected_waiter_for_slot_grant() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-promote-dial",
        listener_test_identity(0x73, 0x4444_5555, 41002, 41003),
        [0x7E; 16],
        0x8899_AABB,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("promoted.txt", vec![0x5D; 4096])
        .await;
    let server = runtime.spawn_listener_loop();

    // The waiter's own "client" listener: the promote driver must dial this
    // advertised endpoint to deliver the slot grant.
    let waiter_listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let waiter_port = waiter_listener.local_addr().unwrap().port();

    let mut first_stream = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x81, 0x0102_0304, 4661, 4665),
        &file.file_hash,
    )
    .await;
    // HighID waiter advertising the listening port in its hello.
    let waiter_identity = listener_test_identity(0x92, 0x0A0B_0C0D, waiter_port, 4666);
    let queued_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        waiter_identity.clone(),
        &file.file_hash,
        1,
    )
    .await;
    // The waiter disconnects: its queue entry survives detached (master keeps
    // US_ONUPLOADQUEUE clients across disconnects, BaseClient.cpp:1229).
    drop(queued_stream);
    let detach_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = runtime.transfer_runtime.upload_queue_snapshot().await;
        if snapshot
            .iter()
            .any(|entry| entry.user_hash == Some([0x92; 16]) && !entry.connected)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < detach_deadline,
            "the waiter detach was never observed: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Free the slot: the disconnected waiter is promoted and queued for the
    // outbound promote-connect (master AddUpNextClient, UploadQueue.cpp:327-361).
    send_cancel_transfer(&mut first_stream).await;
    drop(first_stream);

    // Drive the promote driver until it dials the waiter's endpoint.
    let driver = runtime.upload_promote_driver();
    let mut workers = tokio::task::JoinSet::new();
    let mut waiter_side = None;
    for _ in 0..50 {
        driver.promote_pending_once(&mut workers).await;
        match tokio::time::timeout(Duration::from_millis(200), waiter_listener.accept()).await {
            Ok(accepted) => {
                waiter_side = Some(accepted.unwrap().0);
                break;
            }
            Err(_) => continue,
        }
    }
    let mut waiter_side = waiter_side.expect("the promote driver never dialed the waiter");

    // The dialed connection announces us, but the grant remains pending until
    // the remote identity completes the HELLO exchange (oracle
    // CheckHandshakeFinished -> ConnectionEstablished).
    let hello = read_until_opcode(&mut waiter_side, OP_EDONKEYPROT, OP_HELLO).await;
    assert!(!hello.is_empty());
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            read_until_opcode(&mut waiter_side, OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ),
        )
        .await
        .is_err(),
        "promoted upload was accepted before HELLO identity binding"
    );

    // Old-style eMule can send its info packet before HELLOANSWER. It receives
    // the normal info answer but must not establish the peer session by itself.
    waiter_side
        .write_all(&encode_emule_info_request(waiter_identity.udp_port))
        .await
        .unwrap();
    let info_answer = read_until_opcode(&mut waiter_side, OP_EMULEPROT, OP_EMULEINFOANSWER).await;
    assert!(!info_answer.is_empty());
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            read_until_opcode(&mut waiter_side, OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ),
        )
        .await
        .is_err(),
        "legacy info prelude established the peer without HELLOANSWER"
    );

    waiter_side
        .write_all(&encode_hello_answer(&waiter_identity))
        .await
        .unwrap();
    let accept = read_until_opcode(&mut waiter_side, OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ).await;
    assert_eq!(accept.len(), 6, "OP_ACCEPTUPLOADREQ carries no payload");
    let snapshot = runtime.transfer_runtime.upload_queue_snapshot().await;
    assert!(
        snapshot.iter().any(|entry| {
            entry.user_hash == Some([0x92; 16])
                && entry.phase == crate::ed2k_transfer::Ed2kUploadSessionPhaseSnapshot::Granted
        }),
        "the dialed waiter must hold the granted slot: {snapshot:?}"
    );

    drop(waiter_side);
    server.abort();
}

#[cfg(feature = "packet-diagnostics")]
mod packet_pressure;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallbackPath {
    Direct,
    Reflected,
    Buddy,
    PendingDirect,
    ServerDownload,
    ChangedPort,
    Cooldown,
    FailedDownload,
    SentDownload,
    UncertainDownload,
    ClaimedDownload,
}

#[tokio::test]
async fn suppressed_low_id_callback_requires_an_ordinary_reask_without_a_live_ticket() {
    check_low_id_upload_callback(0, 0, CallbackPath::Cooldown).await;
}

#[tokio::test]
async fn upload_owned_hello_settles_server_silence_without_consuming_download() {
    check_low_id_upload_callback(0, 0, CallbackPath::ServerDownload).await;
}

#[tokio::test]
async fn shared_low_id_callback_follows_the_actual_download_send() {
    check_low_id_upload_callback(0, 0, CallbackPath::FailedDownload).await;
    check_low_id_upload_callback(0, 0, CallbackPath::SentDownload).await;
    check_low_id_upload_callback(0, 0, CallbackPath::UncertainDownload).await;
}

#[tokio::test]
async fn shared_low_id_callback_cannot_reuse_a_download_hello_already_claimed() {
    check_low_id_upload_callback(0, 0, CallbackPath::ClaimedDownload).await;
}

#[tokio::test]
async fn direct_callback_for_download_also_promotes_only_the_matching_waiter() {
    check_low_id_upload_callback(0, 0, CallbackPath::PendingDirect).await;
    check_low_id_upload_callback(0, 0, CallbackPath::ChangedPort).await;
}

#[tokio::test]
async fn optional_low_id_callback_survives_address_loss_and_claims_at_hello() {
    check_low_id_upload_callback(0, 0, CallbackPath::Direct).await;
}

#[tokio::test]
async fn reflected_callback_preserves_the_upload_waiters_shared_server_route() {
    check_low_id_upload_callback(0, 0, CallbackPath::Reflected).await;
}

#[tokio::test]
async fn required_low_id_callback_uses_shared_server_after_address_loss() {
    use crate::ed2k_tcp::EMULE_CRYPT_REQUIRES;

    check_low_id_upload_callback(EMULE_CRYPT_REQUIRES, 0, CallbackPath::Direct).await;
    check_low_id_upload_callback(0, EMULE_CRYPT_REQUIRES, CallbackPath::Direct).await;
}

#[tokio::test]
async fn kad_buddy_callback_requests_the_source_file_and_grants_the_original_upload() {
    check_low_id_upload_callback(0, 0, CallbackPath::Buddy).await;
}

#[tokio::test]
async fn kad_buddy_callback_sends_companion_first_only_when_crypt_is_required() {
    use crate::ed2k_tcp::EMULE_CRYPT_REQUIRES;
    check_low_id_upload_callback(0, EMULE_CRYPT_REQUIRES, CallbackPath::Buddy).await;
    check_low_id_upload_callback(EMULE_CRYPT_REQUIRES, 0, CallbackPath::Buddy).await;
}

async fn check_low_id_upload_callback(local_required: u8, peer_required: u8, path: CallbackPath) {
    use crate::{
        ed2k_client_udp::{InboundReaskMessage, parse_inbound_reask_datagram},
        ed2k_server::{Ed2kServerState, new_ed2k_server_search_channel},
        ed2k_transfer::{Ed2kUploadPeerIdentity, Ed2kUploadSessionPhaseSnapshot},
        reachability::ReachabilityRuntimeAuthority,
    };

    let via_buddy = path == CallbackPath::Buddy;
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-lowid-callback-hello",
        with_obfuscation(listener_test_identity(0x74, 0x4455_6677, 41002, 41003)),
        [0x83; 16],
        0x99AA_BBCC,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("callback-promoted.txt", vec![0x6D; 4096])
        .await;

    let active_peer = Ed2kUploadPeerIdentity {
        ip: IpAddr::V4(test_bind_ip()),
        tcp_port: 4661,
        classic_sx2_options: None,
        udp_port: Some(4665),
        udp_version: 4,
        should_crypt: false,
        connect_options: 0,
        user_hash: Some([0x84; 16]),
        client_id: Some(0x0A00_0084),
        server_endpoint: None,
        buddy_endpoint: None,
        friend_slot: false,
        ident_verified: false,
        ident_bad_guy: false,
        gpl_evildoer: false,
        banned: false,
        emule_version: 0x99,
        is_emule_client: true,
        kad_port: 0,
        supports_direct_udp_callback: false,
        firewall_context: Default::default(),
        client_software: None,
        stock_software: Default::default(),
    };
    let callback_udp = tokio::net::UdpSocket::bind((test_bind_ip(), 0))
        .await
        .unwrap();
    let callback_hello = with_obfuscation(Ed2kHelloIdentity {
        advertisement: Default::default(),
        direct_udp_callback: !via_buddy,
        ..listener_test_identity(
            0x85,
            0x0000_0085,
            4662,
            callback_udp.local_addr().unwrap().port(),
        )
    });
    let shared_server = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 8), 4661));
    let callback_peer = Ed2kUploadPeerIdentity {
        ip: IpAddr::V4(test_bind_ip()),
        tcp_port: callback_hello.tcp_port,
        classic_sx2_options: None,
        udp_port: Some(callback_hello.udp_port),
        udp_version: 4,
        should_crypt: true,
        connect_options: callback_hello.connect_options | peer_required,
        user_hash: Some(callback_hello.user_hash),
        client_id: Some(callback_hello.client_id),
        server_endpoint: (!via_buddy).then_some(shared_server),
        buddy_endpoint: via_buddy.then(|| callback_udp.local_addr().unwrap()),
        friend_slot: false,
        ident_verified: false,
        ident_bad_guy: false,
        gpl_evildoer: false,
        banned: false,
        emule_version: 0x99,
        is_emule_client: true,
        kad_port: 0,
        supports_direct_udp_callback: !via_buddy,
        firewall_context: Default::default(),
        client_software: None,
        stock_software: Default::default(),
    };

    let source_file = Ed2kHash::from_bytes(*b"ABCDEFGHIJKLMNOP");
    let kad_receiver = if via_buddy {
        let receiver = runtime.bootstrap_promotion_kad(&callback_udp).await;
        let token = if local_required | peer_required == 0 {
            // The production scheduler discovers sources before a usable
            // route earns the download any execution or payload allocation.
            let admission = runtime
                .transfer_runtime
                .admit_download_job(
                    &emulebb_metadata::DownloadJobRequest {
                        file_hash: source_file.to_string(),
                        display_name: "from-waiter.bin".into(),
                        expected_size_bytes: Some(4096),
                        category_id: None,
                        intent: emulebb_metadata::DownloadIntent::Started,
                        piece_size: crate::ed2k_transfer::ED2K_PART_SIZE,
                    },
                    false,
                    &Default::default(),
                    None,
                )
                .await
                .unwrap();
            assert!(admission.job.storage.is_none());
            admission.job.token
        } else {
            let job = crate::ed2k_transfer::test_support::admit_download_job(
                &runtime.transfer_runtime,
                source_file,
                "from-waiter.bin".into(),
                4096,
            );
            drop(runtime.transfer_runtime.ensure_job(&job).await.unwrap());
            job.token
        };
        let source = crate::ed2k_server::Ed2kFoundSource {
            file_hash: source_file,
            ip: test_bind_ip(),
            tcp_port: callback_hello.tcp_port,
            client_id: u32::from(test_bind_ip()),
            low_id: true,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: callback_peer.user_hash,
            source_server: None,
            buddy_id: Some(*b"0123456789ABCDEF"),
            buddy_endpoint: Some((test_bind_ip(), callback_hello.udp_port)),
            source_udp_port: None,
        };
        let runtime = &runtime.transfer_runtime;
        let filter = crate::ipfilter::IpFilter::default();
        assert!(
            runtime
                .upload_buddy_source(&callback_peer, &filter)
                .await
                .is_none()
        );
        runtime
            .remember_discovered_source(
                token,
                &source,
                Some(emulebb_metadata::DownloadDiscoverySource::Kad),
            )
            .await
            .unwrap();
        assert!(
            runtime
                .upload_buddy_source(&callback_peer, &filter)
                .await
                .is_some()
        );
        let busy = runtime.track_peer_endpoint((test_bind_ip(), callback_peer.tcp_port).into());
        assert!(
            runtime
                .upload_buddy_source(&callback_peer, &filter)
                .await
                .is_none()
        );
        drop(busy);
        runtime.retire_callback_tickets();
        assert!(
            runtime
                .upload_buddy_source(&callback_peer, &filter)
                .await
                .is_none()
        );
        runtime
            .remember_discovered_source(
                token,
                &source,
                Some(emulebb_metadata::DownloadDiscoverySource::Kad),
            )
            .await
            .unwrap();
        Some(receiver)
    } else {
        None
    };

    let reachability = ReachabilityRuntimeAuthority::new();
    let mut reachability_lease = reachability.begin_runtime();
    reachability_lease
        .writer()
        .set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 10));
    let mut driver = runtime.upload_promote_driver();
    let (server_search, mut server_inbox) = new_ed2k_server_search_channel(1);
    let config = Arc::get_mut(&mut driver).unwrap();
    config.reachability = reachability.reader();
    config.hello_identity.connect_options |= local_required;
    config.server_search = server_search;
    *config.server_state.write().await = Ed2kServerState {
        endpoint: Some(shared_server),
        client_id: Some(0x4455_6677),
        connected: true,
        session_generation: 7,
        ..Ed2kServerState::default()
    };
    // Another ordinary peer will request the free slot while the relay is silent.
    let next_waiter = Ed2kUploadPeerIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
        user_hash: Some([0x66; 16]),
        client_id: Some(0x0a00_0066),
        ..active_peer.clone()
    };
    let (active, active_status) = runtime
        .transfer_runtime
        .begin_upload_session(active_peer, &file.file_hash)
        .await;
    assert_eq!(
        active_status,
        crate::ed2k_transfer::Ed2kUploadSessionStatus::Granted
    );
    let (waiting, waiting_status) = runtime
        .transfer_runtime
        .begin_upload_session(callback_peer.clone(), &file.file_hash)
        .await;
    assert_eq!(
        waiting_status,
        crate::ed2k_transfer::Ed2kUploadSessionStatus::Waiting { rank: 1 }
    );
    runtime
        .transfer_runtime
        .release_upload_session(&waiting)
        .await;
    let endpoint = SocketAddr::new(callback_peer.ip, callback_peer.tcp_port);
    assert_eq!(
        runtime
            .transfer_runtime
            .known_callback_identity(endpoint)
            .await,
        Some((callback_hello.user_hash, callback_peer.connect_options))
    );
    assert_eq!(
        runtime
            .transfer_runtime
            .known_callback_identity(SocketAddr::new(
                callback_peer.ip,
                callback_peer.tcp_port + 1
            ))
            .await,
        None
    );
    let mut pending_guard = None;
    let mut server_return = None;
    let mut _active_download = None;
    if matches!(
        path,
        CallbackPath::PendingDirect
            | CallbackPath::ServerDownload
            | CallbackPath::ChangedPort
            | CallbackPath::FailedDownload
            | CallbackPath::SentDownload
            | CallbackPath::UncertainDownload
            | CallbackPath::ClaimedDownload
    ) {
        let mut udp = callback_udp.local_addr().unwrap();
        if path == CallbackPath::ChangedPort {
            udp.set_port(if udp.port() == 4665 { 4666 } else { 4665 });
        }
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime.transfer_runtime,
            source_file,
            "from-waiter.bin".into(),
            4096,
        );
        let download = Ed2kCallbackDownload {
            preparation_id: None,
            job_token: job.token,
            file_hash: source_file,
            display_name: "from-waiter.bin".into(),
            file_size: 4096,
            source: Ed2kSourceHint {
                ip: callback_peer.ip.to_string(),
                tcp_port: callback_peer.tcp_port,
                user_hash: Some(hex::encode(callback_hello.user_hash)),
                connect_options: Some(callback_peer.connect_options),
                file_comment: String::new(),
                file_rating: 0,
            },
        };
        let request = if path == CallbackPath::ServerDownload {
            Ed2kCallbackTicketRequest::server(
                shared_server,
                callback_hello.client_id,
                Some(callback_hello.user_hash),
                callback_hello.tcp_port,
                download,
                Duration::from_secs(45),
            )
        } else {
            Ed2kCallbackTicketRequest::direct_udp(
                udp,
                callback_hello.client_id,
                callback_hello.user_hash,
                callback_hello.tcp_port,
                download,
                Duration::from_secs(45),
            )
        }
        .unwrap();
        let reservation = runtime
            .transfer_runtime
            .reserve_callback_ticket(request)
            .await
            .unwrap();
        let Ed2kCallbackReservation::Dispatch(permit) = reservation else {
            panic!("missing download dispatch")
        };
        if path == CallbackPath::ServerDownload {
            let receipt = permit.server_receipt().unwrap();
            let guard = runtime
                .transfer_runtime
                .begin_callback_ticket_dispatch(permit)
                .unwrap();
            server_return = Some((guard.ticket_id(), receipt));
            assert_eq!(guard.mark_dispatched(), Ed2kCallbackDispatchOutcome::Armed);
        } else if matches!(
            path,
            CallbackPath::SentDownload
                | CallbackPath::FailedDownload
                | CallbackPath::UncertainDownload
        ) {
            pending_guard = Some(
                runtime
                    .transfer_runtime
                    .begin_callback_ticket_dispatch(permit)
                    .unwrap(),
            );
        } else {
            assert_eq!(
                runtime
                    .transfer_runtime
                    .mark_callback_ticket_dispatched(permit)
                    .await,
                Ed2kCallbackDispatchOutcome::Armed
            );
        }
        if path == CallbackPath::ClaimedDownload {
            _active_download = Some(
                runtime
                    .transfer_runtime
                    .claim_callback_session(crate::ed2k_transfer::Ed2kCallbackHelloIdentity {
                        user_hash: callback_hello.user_hash,
                        client_id: callback_hello.client_id,
                        server_endpoint: None,
                        peer_ip: Some(test_bind_ip()),
                        tcp_port: callback_hello.tcp_port,
                    })
                    .unwrap()
                    .expect("the download must already own this HELLO"),
            );
        }
    }
    if path == CallbackPath::Cooldown {
        assert!(
            runtime
                .transfer_runtime
                .claim_direct_callback(callback_udp.local_addr().unwrap(), callback_hello.user_hash)
                .unwrap()
                .commit()
        );
    }
    if path == CallbackPath::Reflected {
        let writer = reachability_lease.writer();
        writer.set_fallback_public_ip(test_bind_ip());
        writer.set_peer_confirmed_udp_port(callback_hello.udp_port);
    } else {
        reachability_lease.retire();
    }
    runtime
        .transfer_runtime
        .release_upload_session(&active)
        .await;
    let mut workers = tokio::task::JoinSet::new();
    driver.promote_pending_once(&mut workers).await;
    let mut datagram = [0; 96];
    let required = local_required != 0 || peer_required != 0;
    if let Some(guard) = pending_guard {
        match path {
            CallbackPath::FailedDownload => assert!(guard.cancel()),
            CallbackPath::SentDownload => {
                assert_eq!(guard.mark_dispatched(), Ed2kCallbackDispatchOutcome::Armed)
            }
            CallbackPath::UncertainDownload => drop(guard),
            _ => unreachable!(),
        }
    }
    if matches!(
        path,
        CallbackPath::Cooldown | CallbackPath::FailedDownload | CallbackPath::ClaimedDownload
    ) {
        assert!(workers.is_empty());
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                callback_udp.recv_from(&mut datagram)
            )
            .await
            .is_err(),
            "a peer still in cooldown must not receive a second promotion"
        );
        let id = runtime.transfer_runtime.upload_queue_snapshot().await[0].id;
        assert!(
            matches!(
                runtime
                    .transfer_runtime
                    .claim_upload_callback_promotion(callback_peer.clone())
                    .await,
                crate::ed2k_transfer::Ed2kUploadCallbackClaim::NotMatched
            ),
            "known unsent or suppressed callback cannot claim a HELLO"
        );
        let (_, status) = runtime
            .transfer_runtime
            .begin_upload_session(callback_peer, &file.file_hash)
            .await;
        assert_eq!(
            status,
            crate::ed2k_transfer::Ed2kUploadSessionStatus::Granted
        );
        assert_eq!(
            runtime.transfer_runtime.upload_queue_snapshot().await[0].id,
            id
        );
        return;
    }
    if path == CallbackPath::Reflected || (required && !via_buddy) {
        assert_eq!(workers.len(), 1);
        let command = tokio::time::timeout(
            Duration::from_secs(5),
            server_inbox.confirm_callback_for_test(),
        )
        .await
        .expect("unusable direct route, expected shared server callback");
        assert_eq!(command, (shared_server, 7, callback_hello.client_id));
        workers.join_next().await.unwrap().unwrap();
        assert_eq!(
            callback_udp
                .try_recv_from(&mut datagram)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(matches!(
            runtime
                .transfer_runtime
                .claim_upload_callback_promotion(callback_peer)
                .await,
            crate::ed2k_transfer::Ed2kUploadCallbackClaim::Granted(_)
        ));
        return;
    }
    if let Some(receiver) = kad_receiver {
        assert_eq!(workers.len(), 1);
        workers.join_next().await.unwrap().unwrap();
        if required {
            let (len, from) = tokio::time::timeout(
                Duration::from_secs(5),
                callback_udp.recv_from(&mut datagram),
            )
            .await
            .expect("missing companion")
            .unwrap();
            assert_eq!(from, driver.dht.bind_addr().unwrap());
            assert_eq!(len, 74);
            assert_eq!(&datagram[..2], &[0xc5, 0x94]);
            assert_eq!(&datagram[2..18], b"32107654BA98FEDC");
            assert_eq!(&datagram[18..34], &[0; 16]);
            assert_eq!(datagram[34], 0xad);
            assert_eq!(&datagram[35..51], &driver.hello_identity.user_hash);
            assert_eq!(datagram[51], 3 | local_required);
            assert_eq!(&datagram[52..68], b"ABCDEFGHIJKLMNOP");
            assert_eq!(&datagram[68..72], &[0; 4]);
            assert_eq!(&datagram[72..74], &41002u16.to_le_bytes());
        }
        let (len, from) = tokio::time::timeout(
            Duration::from_secs(5),
            callback_udp.recv_from(&mut datagram),
        )
        .await
        .expect("a queued LowID source must receive a Kad callback")
        .unwrap();
        assert_eq!(from, driver.dht.bind_addr().unwrap());
        assert_eq!(&datagram[..2], &[0xe4, 0x52]);
        assert_eq!(len, 57);
        assert_eq!(&datagram[2..18], b"0123456789ABCDEF");
        assert_eq!(&datagram[18..34], b"DCBAHGFELKJIPONM");
        assert_eq!(&datagram[36..40], &[0; 4]);
        assert_eq!(datagram[40], 3 | local_required);
        assert_eq!(&datagram[41..57], &driver.hello_identity.user_hash);
        assert_eq!(
            runtime
                .transfer_runtime
                .kad_callback_sender()
                .take_control_reply(test_bind_ip(), std::time::Instant::now()),
            required
        );
        receiver.abort();
        let KadPacket::CallbackReq(request) = KadPacket::decode(&datagram[..len]).unwrap() else {
            panic!("expected a callback through the Buddy")
        };
        assert_eq!(request.buddy_id, NodeId::from_bytes(*b"0123456789ABCDEF"));
        assert_eq!(request.file_hash, source_file);
        assert_ne!(request.file_hash, file.file_hash);
        assert_eq!(request.tcp_port, 41002);
        // The initial callback is on the wire. Introduce the other peer
        // only now, so its score cannot affect the original selection.
        let (ready, status) = runtime
            .transfer_runtime
            .begin_upload_session(next_waiter, &file.file_hash)
            .await;
        assert_eq!(
            status,
            crate::ed2k_transfer::Ed2kUploadSessionStatus::Granted
        );
        assert_eq!(
            runtime
                .transfer_runtime
                .poll_upload_session(&ready, false)
                .await,
            crate::ed2k_transfer::Ed2kUploadSessionStatus::Granted
        );
        assert!(
            runtime
                .transfer_runtime
                .upload_queue_snapshot()
                .await
                .iter()
                .any(|entry| entry.user_hash == callback_peer.user_hash
                    && entry.phase == Ed2kUploadSessionPhaseSnapshot::Waiting
                    && !entry.connected)
        );
        // Wrong HELLO evidence must leave the original permit available.
        for (i, mut foreign) in [callback_peer.clone(), callback_peer.clone()]
            .into_iter()
            .enumerate()
        {
            if i == 0 {
                foreign.tcp_port += 1;
            } else {
                foreign.user_hash = Some([0x73; 16]);
            }
            assert!(matches!(
                runtime
                    .transfer_runtime
                    .claim_upload_callback_promotion(foreign)
                    .await,
                crate::ed2k_transfer::Ed2kUploadCallbackClaim::NotMatched
            ));
        }
        driver.promote_pending_once(&mut workers).await;
        assert!(workers.is_empty());
        assert_eq!(
            callback_udp
                .try_recv_from(&mut datagram)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    } else if matches!(
        path,
        CallbackPath::PendingDirect | CallbackPath::SentDownload | CallbackPath::UncertainDownload
    ) {
        assert!(workers.is_empty());
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                callback_udp.recv_from(&mut datagram)
            )
            .await
            .is_err(),
            "the existing download callback already solicited this peer"
        );
    } else {
        assert!(workers.is_empty());
        let (len, _) = tokio::time::timeout(
            Duration::from_secs(5),
            callback_udp.recv_from(&mut datagram),
        )
        .await
        .expect("the optional callback must be sent after address loss")
        .unwrap();
        assert_eq!(datagram[0], OP_EMULEPROT);
        assert!(matches!(
            parse_inbound_reask_datagram(&datagram[..len], [0; 4], &callback_hello.user_hash, 4),
            Some(InboundReaskMessage::DirectCallbackReq(request)) if request.tcp_port == 41002
        ));
        // The upload went first. A download for this route must leave
        // the peer's single callback opportunity alone, even across files.
        let udp = callback_udp.local_addr().unwrap();
        let hash = callback_hello.user_hash;
        assert!(
            runtime
                .transfer_runtime
                .claim_direct_callback(udp, hash)
                .is_none(),
            "upload dispatch must cover the next matching download callback"
        );
        let changed = SocketAddr::new(udp.ip(), if udp.port() == 4665 { 4666 } else { 4665 });
        assert!(
            runtime
                .transfer_runtime
                .claim_direct_callback(changed, hash)
                .unwrap()
                .cancel()
        );
        let mut other_hash = hash;
        other_hash[0] ^= 1;
        assert!(
            runtime
                .transfer_runtime
                .claim_direct_callback(udp, other_hash)
                .unwrap()
                .cancel()
        );
    }

    let server = runtime.spawn_listener_loop();
    if via_buddy && required {
        let mut transport = connect_obfuscated_peer_and_exchange_hello(
            runtime.peer_addr,
            driver.hello_identity.user_hash,
            callback_hello,
        )
        .await;
        wait_for_transport_upload_accept_timeout(&mut transport).await;
        let end = u64::try_from(file.payload.len()).unwrap();
        request_transport_upload_parts(&mut transport, &file.file_hash, &[(0, end)]).await;
        assert_eq!(
            read_transport_upload_bytes(&mut transport, &file.file_hash, 0, end)
                .await
                .0,
            file.payload,
        );
        server.abort();
        return;
    }
    let mut callback_stream = TcpStream::connect(runtime.peer_addr).await.unwrap();
    callback_stream
        .write_all(&encode_hello_request(&callback_hello))
        .await
        .unwrap();
    let hello_answer =
        read_until_opcode(&mut callback_stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;
    assert!(!hello_answer.is_empty());
    let accept = read_until_opcode(&mut callback_stream, OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ).await;
    assert_eq!(
        accept.len(),
        6,
        "callback HELLO must receive OP_ACCEPTUPLOADREQ without OP_STARTUPLOADREQ"
    );
    if let Some((ticket, receipt)) = server_return {
        assert!(
            receipt.peer_returned(),
            "the upload received the matching HELLO"
        );
        assert!(
            runtime.transfer_runtime.matches_pending_server_callback(
                ticket,
                shared_server,
                callback_hello.client_id,
                callback_hello.tcp_port,
                callback_hello.user_hash,
                std::time::Instant::now(),
            ),
            "the upload must not take the queued download"
        );
    }
    let snapshot = runtime.transfer_runtime.upload_queue_snapshot().await;
    assert!(snapshot.iter().any(|entry| {
        entry.user_hash == Some(callback_hello.user_hash)
            && entry.file_hash == file.file_hash.to_string()
            && entry.phase == Ed2kUploadSessionPhaseSnapshot::Granted
            && entry.connected
    }));

    let end = u64::try_from(file.payload.len()).unwrap();
    request_upload_parts(&mut callback_stream, &file.file_hash, &[(0, end)]).await;
    assert_eq!(
        read_upload_bytes(&mut callback_stream, &file.file_hash, 0, end).await,
        file.payload,
    );
    drop(callback_stream);
    server.abort();
}

#[tokio::test]
async fn listener_upload_queue_rejects_unverified_reconnect_claim() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-reconnect-hello",
        listener_test_identity(0x71, 0x4242_2424, 41002, 41003),
        [0x5E; 16],
        0x6677_8899,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let file = runtime
        .seed_verified_upload_file("queued.txt", vec![0x7B; 4096])
        .await;
    let server = runtime.spawn_listener_loop();

    let mut first_stream = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x81, 0x1111_1111, 4661, 4665),
        &file.file_hash,
    )
    .await;

    let queued_identity = listener_test_identity(0x91, 0x3333_3333, 4662, 4666);
    let queued_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        queued_identity.clone(),
        &file.file_hash,
        1,
    )
    .await;
    drop(queued_stream);
    let detach_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = runtime.transfer_runtime.upload_queue_snapshot().await;
        if snapshot
            .iter()
            .any(|entry| entry.user_hash == Some([0x91; 16]) && !entry.connected)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < detach_deadline,
            "the waiter detach was never observed: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut claimant_stream =
        connect_peer_and_request_upload(runtime.peer_addr, queued_identity, &file.file_hash).await;
    assert_start_upload_silence(&mut claimant_stream, Duration::from_millis(250)).await;
    let snapshot = runtime.transfer_runtime.upload_queue_snapshot().await;
    assert!(
        snapshot
            .iter()
            .all(|entry| entry.user_hash != Some([0x91; 16])),
        "two unverified connections claiming one identity must invalidate the queued lease: {snapshot:?}"
    );

    send_cancel_transfer(&mut first_stream).await;
    drop(first_stream);
    drop(claimant_stream);
    server.abort();
}

#[tokio::test]
async fn listener_upload_queue_preserves_waiter_rank_across_file_switch() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-queue-file-switch",
        listener_test_identity(0x71, 0x4343_2525, 41002, 41003),
        [0x6E; 16],
        0x7788_99AA,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let first_file = runtime
        .seed_verified_upload_file("queued-one.txt", vec![0x7B; 4096])
        .await;
    let second_file = runtime
        .seed_verified_upload_file("queued-two.txt", vec![0x8C; 4096])
        .await;
    let server = runtime.spawn_listener_loop();

    let mut first_stream = connect_peer_until_upload_accepted(
        runtime.peer_addr,
        listener_test_identity(0x81, 0x1111_1111, 4661, 4665),
        &first_file.file_hash,
    )
    .await;
    let mut queued_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0x91, 0x3333_3333, 4662, 4666),
        &first_file.file_hash,
        1,
    )
    .await;
    let mut trailing_stream = connect_peer_until_queue_rank(
        runtime.peer_addr,
        listener_test_identity(0xA1, 0x4444_4444, 4663, 4667),
        &first_file.file_hash,
        2,
    )
    .await;

    request_upload_file(&mut queued_stream, &second_file.file_hash).await;
    wait_for_queue_rank(&mut queued_stream, 1).await;
    // The trailing waiter did not re-ask, so no rank is pushed to it; its rank
    // is confirmed via a genuine re-ask below.
    assert_queue_rank_silence(&mut trailing_stream, Duration::from_millis(800)).await;
    request_upload_file(&mut trailing_stream, &first_file.file_hash).await;
    wait_for_queue_rank_timeout(&mut trailing_stream, 2).await;

    send_cancel_transfer(&mut first_stream).await;
    drop(first_stream);

    wait_for_upload_accept_timeout(&mut queued_stream).await;

    drop(queued_stream);
    drop(trailing_stream);
    server.abort();
}

#[tokio::test]
async fn listener_file_description_follows_the_current_upload_file() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-file-description",
        listener_test_identity(0x71, 0x4343_2525, 41002, 41003),
        [0x6E; 16],
        0x7788_99AA,
    )
    .await;
    runtime.use_one_slot_upload_queue().await;
    let first = runtime
        .seed_verified_upload_file("first.txt", vec![0x7B; 4096])
        .await;
    let second = runtime
        .seed_verified_upload_file("second.txt", vec![0x8C; 4096])
        .await;
    for file in [&first, &second] {
        runtime
            .transfer_runtime
            .update_library_file_metadata(&file.file_hash.to_string(), None, Some(("example", 3)))
            .await
            .unwrap()
            .expect("upload file metadata is present");
    }
    let server = runtime.spawn_listener_loop();
    let mut stream =
        connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;

    tokio::time::timeout(Duration::from_secs(5), async {
        stream
            .write_all(&encode_request_filename(
                &first.file_hash,
                first.payload.len() as u64,
                FILENAME_EXTENSION_V2,
                std::iter::empty(),
            ))
            .await
            .unwrap();
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_REQFILENAMEANSWER).await;
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EMULEPROT, OP_FILEDESC));

        request_upload_file(&mut stream, &first.file_hash).await;
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ));

        stream
            .write_all(&encode_multipacket_request(
                &second.file_hash,
                second.payload.len() as u64,
                FILENAME_EXTENSION_V2,
                std::iter::empty(),
                false,
                PeerSourceExchangeRequest::None,
                false,
            ))
            .await
            .unwrap();
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EMULEPROT, OP_MULTIPACKETANSWER));

        request_upload_file(&mut stream, &second.file_hash).await;
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EMULEPROT, OP_FILEDESC));
        let description = decode_file_description_payload(
            &packet[6..],
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
        )
        .unwrap();
        assert_eq!(
            (description.rating, description.comment.as_str()),
            (3, "example")
        );
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ));

        request_upload_file(&mut stream, &second.file_hash).await;
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ));
    })
    .await
    .expect("filename and upload startup exchange completes");
    server.abort();
}

#[tokio::test]
async fn listener_file_description_respects_comment_capability_and_share_withdrawal() {
    for accepts_comments in [true, false] {
        let mut runtime = ListenerTestRuntime::new(
            "ed2k-upload-description-gates",
            listener_hello_identity(),
            [0x39; 16],
            0x1122_3344,
        )
        .await;
        runtime.use_one_slot_upload_queue().await;
        let hidden = runtime
            .seed_verified_upload_file("withdrawn.txt", vec![0x75; 4096])
            .await;
        let visible = runtime
            .seed_verified_upload_file("visible.txt", vec![0x82; 4096])
            .await;
        // The capable peer asks for a file with no description. The other
        // peer declines comments even though the visible file has one.
        let description = if accepts_comments {
            ("", 0)
        } else {
            ("sample", 2)
        };
        for (hash, value) in [
            (hidden.file_hash, ("withdrawn", 3)),
            (visible.file_hash, description),
        ] {
            runtime
                .transfer_runtime
                .update_library_file_metadata(&hash.to_string(), None, Some(value))
                .await
                .unwrap()
                .expect("known upload file");
        }
        let server = runtime.spawn_listener_connections(1);
        let mut stream = TcpStream::connect(runtime.peer_addr).await.unwrap();
        let mut hello = encode_hello_request(&peer_hello_identity());
        if !accepts_comments {
            let tag = [TAGTYPE_UINT32, 1, 0, CT_EMULE_MISCOPTIONS1];
            let offset = hello
                .windows(tag.len())
                .position(|part| part == tag)
                .unwrap()
                + tag.len();
            // Clear only the comment version (MiscOptions1 bits 4..7).
            assert_ne!(hello[offset] & 0xf0, 0);
            hello[offset] &= 0x0f;
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(&hello).await.unwrap();
            read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;
            read_until_opcode(&mut stream, OP_EMULEPROT, OP_SECIDENTSTATE).await;

            stream
                .write_all(&encode_packet(
                    OP_EDONKEYPROT,
                    OP_SETREQFILEID,
                    &hidden.file_hash.0,
                ))
                .await
                .unwrap();
            let reply = read_packet(&mut stream).await;
            assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_FILESTATUS));
            assert_eq!(&reply[6..22], &hidden.file_hash.0);
            assert_eq!(
                runtime
                    .transfer_runtime
                    .set_library_sharing_enabled(hidden.file_hash, false)
                    .await
                    .unwrap(),
                Some(true)
            );
            request_upload_file(&mut stream, &hidden.file_hash).await;

            // Use the next status as a wire barrier. Reading the very next
            // packet catches both leaked descriptions and stale admissions.
            stream
                .write_all(&encode_packet(
                    OP_EDONKEYPROT,
                    OP_SETREQFILEID,
                    &visible.file_hash.0,
                ))
                .await
                .unwrap();
            let reply = read_packet(&mut stream).await;
            assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_FILESTATUS));
            assert_eq!(&reply[6..22], &visible.file_hash.0);
            request_upload_file(&mut stream, &visible.file_hash).await;
            let reply = read_packet(&mut stream).await;
            assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ));

            let end = visible.payload.len() as u64;
            request_upload_parts(&mut stream, &visible.file_hash, &[(0, end)]).await;
            assert_eq!(
                read_upload_bytes(&mut stream, &visible.file_hash, 0, end).await,
                visible.payload
            );
        })
        .await
        .expect("a permitted transfer should follow a withdrawn request");
        drop(stream);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn listener_ignores_start_upload_for_an_unknown_file() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-unknown-file",
        listener_test_identity(0x53, 0x5556_5758, 41002, 41003),
        [0x5B; 16],
        0x99AA_BBCC,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file("served.txt", vec![0x73; 4096])
        .await;
    let server = runtime.spawn_listener_loop();

    let mut stream = connect_peer_and_exchange_hello(
        runtime.peer_addr,
        listener_test_identity(0x65, 0x4444_5555, 4661, 4665),
    )
    .await;

    // OP_STARTUPLOADREQ for a file we do not serve: NOTHING comes back — the
    // oracle only does CheckFailedFileIdReqs bookkeeping
    // (ListenSocket.cpp:706-707). OP_FILEREQANSNOFIL is reserved for the
    // file-request opcodes (OP_REQUESTFILENAME et al.).
    let unknown_hash = Ed2kHash::from_bytes([0xEE; 16]);
    request_upload_file(&mut stream, &unknown_hash).await;
    assert_start_upload_silence(&mut stream, Duration::from_millis(1200)).await;

    // The session survives the silent refusal: a follow-up request for the
    // served file is granted normally.
    request_upload_file(&mut stream, &file.file_hash).await;
    wait_for_upload_accept_timeout(&mut stream).await;

    drop(stream);
    server.abort();
}
