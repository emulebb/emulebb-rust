use super::*;

#[tokio::test]
async fn queue_only_peer_is_accepted_without_counting_as_failure() {
    let root = unique_test_dir("ed2k-queue-only-accepted");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5A; 32_768];
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "captured.epub".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[5], OP_HELLO);

        let hello_answer = encode_hello_answer(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x42; 16],
            client_id: 0x5912_0559,
            tcp_port: peer_addr.port(),
            udp_port: 41010,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        });
        stream.write_all(&hello_answer).await.unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);
        drop(stream);
    });

    let result = download_file_from_peer_test!(
        test_bind_ip(),
        &Ed2kFoundSource {
            file_hash,
            ip: test_bind_ip(),
            tcp_port: peer_addr.port(),
            client_id: u32::from_le_bytes(test_bind_ip().octets()),
            low_id: false,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        },
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        },
        &Arc::new(
            Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap())
                .unwrap(),
        ),
        &transfer_runtime,
        "captured.epub".to_string(),
        payload.len() as u64,
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    assert_eq!(result, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    assert!(!manifest.completed);
    server.await.unwrap();
}

#[tokio::test]
async fn accepted_peer_blocked_by_a_live_lease_is_cancelled_without_nnp() {
    let root = unique_test_dir("ed2k-accepted-empty-window-cancel");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5C; 32_768];
    let payload_len = payload.len() as u64;
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "claimed.epub".to_string(),
        payload_len,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();
    // Hold the file's only block with another live peer.
    let _held_lease = transfer_runtime
        .lease_next_download_block(
            file_hash_job.token,
            "127.0.0.9:4662".parse().unwrap(),
            None,
            None,
            1_000,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap()
        .into_lease()
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[5], OP_HELLO);

        let hello_answer = encode_hello_answer(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x42; 16],
            client_id: 0x5912_0559,
            tcp_port: peer_addr.port(),
            udp_port: 41010,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        });
        stream.write_all(&hello_answer).await.unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);

        let startup_request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2(
            startup_request[0],
            startup_request[5],
            &startup_request[6..],
            &file_hash,
            payload_len,
            false,
        );
        let filename_answer =
            encode_startup_multipacket_ext2_answer(&file_hash, payload_len, "claimed.epub", false);
        stream.write_all(&filename_answer).await.unwrap();

        let start_upload = read_packet(&mut stream).await;
        assert_eq!(start_upload[5], super::OP_STARTUPLOADREQ);
        stream.write_all(&encode_accept_upload_req()).await.unwrap();

        let cancel = read_packet(&mut stream).await;
        assert_eq!(cancel[0], OP_EDONKEYPROT);
        assert_eq!(cancel[5], OP_CANCELTRANSFER);
    });

    let result = download_file_from_peer_test!(
        test_bind_ip(),
        &Ed2kFoundSource {
            file_hash,
            ip: test_bind_ip(),
            tcp_port: peer_addr.port(),
            client_id: u32::from_le_bytes(test_bind_ip().octets()),
            low_id: false,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        },
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        },
        &Arc::new(
            Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap())
                .unwrap(),
        ),
        &transfer_runtime,
        "claimed.epub".to_string(),
        payload_len,
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    assert_eq!(result, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    let names = transfer_runtime
        .download_names_after(file_hash_job.token, 0, 10)
        .await
        .unwrap();
    assert_eq!(names.len(), 1);
    assert_eq!(manifest.display_name, "claimed.epub");
    assert_eq!(names[0].observation.raw_name, "claimed.epub");
    assert_eq!(names[0].observation.normalized_name, "claimed.epub");
    let expected_source_ip = test_bind_ip().to_string();
    assert_eq!(
        names[0].observation.source_ip.as_deref(),
        Some(expected_source_ip.as_str())
    );
    server.await.unwrap();
}

#[tokio::test]
async fn queued_peer_waits_past_read_timeout_for_late_accept_upload() {
    let root = unique_test_dir("ed2k-queued-peer-late-accept");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5A; 32_768];
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "queued.epub".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let payload_for_server = payload.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[5], OP_HELLO);

        let hello_answer = encode_hello_answer(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x42; 16],
            client_id: 0x5912_0559,
            tcp_port: peer_addr.port(),
            udp_port: 41010,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        });
        stream.write_all(&hello_answer).await.unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);

        let startup_request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2(
            startup_request[0],
            startup_request[5],
            &startup_request[6..],
            &file_hash,
            payload.len() as u64,
            false,
        );
        let filename_answer = encode_startup_multipacket_ext2_answer(
            &file_hash,
            payload.len() as u64,
            "queued.epub",
            false,
        );
        stream.write_all(&filename_answer).await.unwrap();

        let start_upload = read_packet(&mut stream).await;
        assert_eq!(start_upload[5], super::OP_STARTUPLOADREQ);

        let file_desc = encode_packet(
            OP_EMULEPROT,
            super::OP_FILEDESC,
            &[0x05, 0x05, 0x00, 0x00, 0x00, b'q', b'u', b'e', b'u', b'e'],
        );
        stream.write_all(&file_desc).await.unwrap();

        let queue_ranking = super::encode_queue_ranking(1);
        stream.write_all(&queue_ranking).await.unwrap();

        tokio::time::sleep(Duration::from_millis(1500)).await;

        stream.write_all(&encode_accept_upload_req()).await.unwrap();

        let request_parts = read_packet(&mut stream).await;
        assert_eq!(request_parts[5], super::OP_REQUESTPARTS);
        let (requested_hash, ranges) =
            decode_request_parts_payload(&request_parts[6..], false).unwrap();
        assert_eq!(requested_hash, file_hash);
        assert_eq!(ranges, vec![(0, payload_for_server.len() as u64)]);

        let sending_part = encode_sending_part(
            &file_hash,
            0,
            payload_for_server.len() as u64,
            &payload_for_server,
            false,
        )
        .unwrap();
        stream.write_all(&sending_part).await.unwrap();
    });

    let (reask_handle, mut reask_rx) = crate::ed2k_client_udp::reask_command_channel();
    let result = download_file_from_peer(Ed2kPeerDownloadOptions {
        hello_udp_reachability: None,
        job_token: file_hash_job.token,
        egress_route: crate::networking::EgressRoute::StrictInterface,
        bind_ip: test_bind_ip(),
        peer: &Ed2kFoundSource {
            file_hash,
            ip: test_bind_ip(),
            tcp_port: peer_addr.port(),
            client_id: u32::from_le_bytes(test_bind_ip().octets()),
            low_id: false,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        },
        hello_identity: Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        },
        secure_ident: &Arc::new(
            Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap())
                .unwrap(),
        ),
        transfer_runtime: &transfer_runtime,
        display_name: "queued.epub".to_string(),
        file_size: 32_768,
        current_source_count: 0,
        timeout: Duration::from_secs(1),
        upload_context: None,
        established_context: None,
        reask_register: Some(reask_handle),
    })
    .await
    .unwrap();

    assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);
    assert!(reask_rx.try_recv().is_err());
    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    assert!(manifest.completed);
    let sources = transfer_runtime
        .download_sources_after(file_hash_job.token, 0, 10)
        .await
        .unwrap();
    let source = sources
        .sources
        .iter()
        .map(|entry| &entry.source)
        .find(|source| source.user_hash.as_deref() == Some(hex::encode([0x42; 16]).as_str()))
        .unwrap();
    assert_eq!(source.file_comment, "queue");
    assert_eq!(source.file_rating, 5);
    server.await.unwrap();
}

#[tokio::test]
async fn clear_tcp_queue_session_negotiates_an_obfuscated_udp_reask() {
    exercise_queued_grant(GrantEnd::Complete).await;
}

#[tokio::test]
async fn returning_grant_preserves_a_reverse_upload_started_before_accept() {
    exercise_queued_grant(GrantEnd::ReverseFirst).await;
}

#[tokio::test]
async fn queued_grant_listener_shutdown_flushes_the_received_prefix() {
    exercise_queued_grant(GrantEnd::Disconnect).await;
}

#[tokio::test]
async fn queued_grant_selection_drains_the_received_prefix_after_udp_stops() {
    exercise_queued_grant(GrantEnd::Retire).await;
}

#[tokio::test]
async fn queued_grant_after_ack_rank_0() {
    exercise_queued_grant(GrantEnd::AfterAck(0)).await;
}

#[tokio::test]
async fn queued_grant_after_ack_rank_1() {
    exercise_queued_grant(GrantEnd::AfterAck(1)).await;
}

#[tokio::test]
async fn queued_grant_after_ack_rank_4() {
    exercise_queued_grant(GrantEnd::AfterAck(4)).await;
}

#[tokio::test]
async fn queued_grant_after_ack_rank_5() {
    exercise_queued_grant(GrantEnd::AfterAck(5)).await;
}

#[tokio::test]
async fn queued_rediscovery_without_a_udp_slot_keeps_the_request_deadline() {
    exercise_queued_grant(GrantEnd::Deadline { refresh: false }).await;
}

#[tokio::test]
async fn queued_rediscovery_after_a_last_second_ack_cancels_the_old_deadline() {
    exercise_queued_grant(GrantEnd::Deadline { refresh: true }).await;
}

async fn assert_queued_deadline(
    mut service: crate::ed2k_client_udp::ReaskService,
    args: crate::ed2k_client_udp::ReaskDetachArgs,
    refresh: bool,
) {
    use crate::ed2k_client_udp::{
        FILE_REASK_TIME, OP_REASKACK, ReaskCommand, ReaskInboundOutcome, TransferReaskInfo,
        reask_event_channel, runtime::apply_reask_command, state::ReaskAction,
    };

    let (events, mut rx) = reask_event_channel();
    let udp = args.endpoint;
    let requested = args.last_tcp_file_request.expect("TCP file request");
    let original = requested + FILE_REASK_TIME;
    let now = || tokio::time::Instant::now().into_std();
    tokio::time::pause();
    // Delayed handoff cannot make registration the start of the interval.
    tokio::time::advance(Duration::from_secs(7)).await;
    let mut due = original;
    let reply_timeout = Duration::from_secs(30);
    loop {
        let stop = if refresh && due == original {
            original - Duration::from_secs(2)
        } else {
            due
        };
        while now() < stop {
            apply_reask_command(&mut service, &events, ReaskCommand::Register(args.clone()));
            let out = service.tick_paced(now(), reply_timeout, |_| None);
            assert!(out.send.is_empty() && out.retry_tcp.is_empty());
            let source = service.source(udp).unwrap();
            assert_eq!(source.tcp_eligible_at, Some(due));
            assert_eq!(source.udp_failed, 0);
            assert!(rx.try_recv().is_err());
            tokio::time::advance((stop - now()).min(Duration::from_secs(40))).await;
        }
        if stop == due {
            break;
        }
        let out = service.tick(now(), reply_timeout, |_| TransferReaskInfo {
            file_size: Some(32_768),
            part_status: None,
            complete_source_count: 0,
        });
        assert_eq!(out.send.len(), 1);
        assert!(out.retry_tcp.is_empty());
        assert!(service.mark_reask_sent(udp, None, now()));
        tokio::time::advance(Duration::from_secs(1)).await;
        let ack = [OP_EMULEPROT, OP_REASKACK, 0, 0, 12, 0];
        assert!(matches!(
            service.handle_inbound(&ack, SocketAddr::from(udp), now()),
            ReaskInboundOutcome::RoutedReply {
                lease_id: Some(93),
                action: ReaskAction::UpdatedRank(12),
                ..
            }
        ));
        due = now() + FILE_REASK_TIME;
        tokio::time::advance(original - now()).await;
        // Reenter at the exact former deadline with no further UDP slots.
    }
    let elapsed = if refresh {
        FILE_REASK_TIME * 2 - Duration::from_secs(1)
    } else {
        FILE_REASK_TIME
    };
    assert_eq!(now() - requested, elapsed);
    let out = service.tick_paced(now(), reply_timeout, |_| None);
    assert_eq!(out.retry_tcp.len(), 1);
    let released = &out.retry_tcp[0];
    assert_eq!(released.lease_id, Some(93));
    assert_eq!(released.job_token, args.job_token);
    assert_eq!(released.file_hash, args.file_hash);
    assert_eq!(released.lease_endpoint, (udp.0, args.tcp_port));
    let repeated = service.tick_paced(now(), reply_timeout, |_| None);
    assert!(repeated.retry_tcp.is_empty());
    assert!(rx.try_recv().is_err());
}

enum GrantEnd {
    Deadline { refresh: bool },
    Complete,
    ReverseFirst,
    AfterAck(u16),
    Disconnect,
    Retire,
}

async fn exercise_queued_grant(end: GrantEnd) {
    use crate::ed2k_client_udp::{
        OutboundReaskTarget, ReaskCommand, build_reask_file_ping_datagram, reask_command_channel,
    };

    const PEER_HASH: [u8; 16] = [0x42; 16];
    const SIZE: u64 = 32_768;
    let root = unique_test_dir("ed2k-clear-queue-keyed-reask");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let payload = vec![0x5a; SIZE as usize];
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        file_hash,
        "queued.bin".to_string(),
        SIZE,
    );
    runtime.ensure_job(&job).await.unwrap();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[0], OP_EDONKEYPROT);
        assert_eq!(hello[5], OP_HELLO);
        stream
            .write_all(&encode_hello_answer(&Ed2kHelloIdentity {
                advertisement: Default::default(),
                user_hash: PEER_HASH,
                client_id: u32::from_le_bytes(test_bind_ip().octets()),
                tcp_port: peer_addr.port(),
                udp_port: 41010,
                server_ip: 0,
                server_port: 0,
                connect_options: emule_connect_options(true),
                direct_udp_callback: false,
            }))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
        let request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2(
            request[0],
            request[5],
            &request[6..],
            &file_hash,
            SIZE,
            false,
        );
        stream
            .write_all(&encode_startup_multipacket_ext2_answer(
                &file_hash,
                SIZE,
                "queued.bin",
                false,
            ))
            .await
            .unwrap();
        assert_eq!(read_packet(&mut stream).await[5], super::OP_STARTUPLOADREQ);
        stream
            .write_all(&super::encode_queue_ranking(1))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        listener
    });
    let (handle, mut commands) = reask_command_channel();
    handle.bind_incoming_grants(&runtime);
    let outcome = download_file_from_peer(Ed2kPeerDownloadOptions {
        hello_udp_reachability: None,
        job_token: job.token,
        bind_ip: test_bind_ip(),
        egress_route: crate::networking::EgressRoute::StrictInterface,
        peer: &Ed2kFoundSource {
            file_hash,
            ip: test_bind_ip(),
            tcp_port: peer_addr.port(),
            client_id: u32::from_le_bytes(test_bind_ip().octets()),
            low_id: false,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        },
        hello_identity: Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(true),
            direct_udp_callback: false,
        },
        secure_ident: &Arc::new(
            Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap())
                .unwrap(),
        ),
        transfer_runtime: &runtime,
        display_name: "queued.bin".to_string(),
        file_size: SIZE,
        current_source_count: 0,
        timeout: Duration::from_secs(3),
        upload_context: None,
        established_context: None,
        reask_register: Some(handle.for_direct_lease(
            job.token,
            file_hash,
            (test_bind_ip(), peer_addr.port()),
            93,
        )),
    })
    .await
    .unwrap();
    let original_listener = server.await.unwrap();
    assert_eq!(outcome, Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask);
    let ReaskCommand::Register(args) = commands.try_recv().unwrap() else {
        panic!("expected the detached source registration");
    };
    assert_eq!(args.user_hash, Some(PEER_HASH));
    assert!(args.should_crypt);
    let public_ip = [192, 0, 2, 50];
    let datagram = build_reask_file_ping_datagram(
        &file_hash,
        None,
        0,
        args.udp_version,
        &OutboundReaskTarget {
            dest_user_hash: args.user_hash.unwrap(),
            our_public_ip: public_ip,
            obfuscate: args.should_crypt,
        },
    );
    let plain = crate::ed2k_client_udp_obfuscation::deobfuscate_client_udp(
        &PEER_HASH, public_ip, &datagram,
    )
    .expect("negotiated peer key should decrypt the UDP datagram");
    assert_eq!(plain[1], crate::ed2k_client_udp::OP_REASKFILEPING);
    assert_eq!(&plain[2..18], &file_hash.0);

    // A real promotion connects back from an ephemeral port. Register
    // the detached waiter, put a UDP reply in flight, then return on TCP.
    use crate::ed2k_client_udp::{
        ReaskEvent, ReaskService, reask_event_channel, runtime::apply_reask_command,
    };
    let authority = crate::reachability::ReachabilityRuntimeAuthority::new();
    let mut service = ReaskService::new([0x11; 16], 4, authority.reader());
    if let GrantEnd::Deadline { refresh } = end {
        assert_queued_deadline(service, args, refresh).await;
        return;
    }
    let (events, mut rx) = reask_event_channel();
    let udp = args.endpoint;
    assert_eq!(args.lease_id, Some(93));
    apply_reask_command(&mut service, &events, ReaskCommand::Register(args));
    let now = std::time::Instant::now();
    assert!(service.mark_reask_sent(udp, None, now));
    let inbound = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let bound = inbound.local_addr().unwrap();
    let dht = test_dht().await;
    let (owner, stop) = start_single_listener_connection(
        inbound,
        dht.clone(),
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        Arc::clone(&runtime),
        listener_hello_identity(),
        crate::PortTestRegistry::new(),
    );
    let identity = Ed2kHelloIdentity {
        user_hash: PEER_HASH,
        tcp_port: peer_addr.port(),
        udp_port: udp.1,
        client_id: u32::from_le_bytes(test_bind_ip().octets()),
        ..peer_hello_identity()
    };
    let mut peer = connect_peer_and_exchange_hello(bound, identity.clone()).await;
    assert_ne!(peer.local_addr().unwrap(), peer_addr);
    let existing_upload = if matches!(end, GrantEnd::ReverseFirst) {
        let reverse = seed_verified_upload(&runtime, "reverse.zip", vec![0xC2; 4096]).await;
        request_upload_file(&mut peer, &reverse.file_hash).await;
        wait_for_upload_accept_timeout(&mut peer).await;
        let slot = runtime.upload_queue_snapshot().await[0].id;
        Some((reverse, slot))
    } else {
        None
    };
    peer.write_all(&encode_accept_upload_req()).await.unwrap();
    let claim = tokio::time::timeout(
        crate::ed2k_tcp::ED2K_CONNECTION_IDLE_TIMEOUT,
        commands.recv(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(claim, ReaskCommand::ClaimGrant(_)));
    let grant_at = std::time::Instant::now();
    if let GrantEnd::AfterAck(rank) = end {
        // The listener already has the grant. Deliver a correlated ACK to
        // the UDP owner before it processes the listener's claim.
        crate::ed2k_client_udp::runtime::deliver_rank_ack(
            &mut service,
            &dht,
            &runtime,
            &events,
            [0x11; 16],
            udp,
            rank,
        )
        .await;
        let early_release = rx.try_recv().ok();
        assert!(
            early_release.is_none(),
            "rank {rank} preempted the waiting grant: {early_release:?}"
        );
        let source = service.source(udp).expect("rank ACK retired the grant");
        assert_eq!(source.last_rank, Some(rank));
        assert_eq!(source.lease_id, Some(93));
    }
    apply_reask_command(&mut service, &events, claim);
    assert!(service.source(udp).is_none());
    assert!(rx.try_recv().is_err());
    let ack = [
        OP_EMULEPROT,
        crate::ed2k_client_udp::OP_REASKACK,
        0,
        0,
        1,
        0,
    ];
    assert!(matches!(
        service.handle_inbound(&ack, SocketAddr::from(udp), now),
        crate::ed2k_client_udp::ReaskInboundOutcome::Ignored(_)
    ));
    loop {
        let frame = read_packet(&mut peer).await;
        assert_ne!(frame[5], super::OP_STARTUPLOADREQ, "already granted");
        if frame[5] == super::OP_REQUESTPARTS {
            let (hash, ranges) = decode_request_parts_payload(&frame[6..], false).unwrap();
            assert_eq!(hash, file_hash);
            assert_eq!(ranges, vec![(0, SIZE)]);
            break;
        }
    }
    assert!(rx.try_recv().is_err());
    if matches!(end, GrantEnd::Complete) {
        let reverse = seed_verified_upload(&runtime, "reverse.zip", vec![0xC2; 4096]).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            start_reverse_upload(&mut peer, &runtime, &reverse, PEER_HASH).await;
            peer.write_all(&encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]))
                .await
                .unwrap();
        })
        .await
        .expect("returning grant must service the reverse upload");
        assert!(
            rx.try_recv().is_err(),
            "upload cancellation retired the grant"
        );
    }
    if let Some((reverse, slot)) = existing_upload {
        assert_eq!(runtime.upload_queue_snapshot().await[0].id, slot);
        request_upload_parts(&mut peer, &reverse.file_hash, &[(0, 4096)]).await;
        assert_eq!(
            read_upload_bytes(&mut peer, &reverse.file_hash, 0, 4096).await,
            reverse.payload
        );
        send_cancel_transfer(&mut peer).await;
    }
    if matches!(
        end,
        GrantEnd::Complete | GrantEnd::ReverseFirst | GrantEnd::AfterAck(_)
    ) {
        let part = encode_sending_part(&file_hash, 0, SIZE, &payload, false).unwrap();
        peer.write_all(&part).await.unwrap();
        peer.shutdown().await.unwrap();
        owner.await.unwrap();
        assert!(runtime.upload_queue_snapshot().await.is_empty());
        assert!(runtime.manifest(job.token).await.unwrap().completed);
        if let GrantEnd::AfterAck(rank) = end {
            println!(
                "rank {rank}: {SIZE} verified bytes after the grant in {:?}",
                grant_at.elapsed()
            );
        }
    } else {
        let prefix = &payload[..4096];
        let part = encode_sending_part(&file_hash, 0, prefix.len() as u64, prefix, false).unwrap();
        peer.write_all(&part).await.unwrap();
        // A reply on this same ordered stream proves the prefix has been read.
        peer.write_all(&encode_hello_request(&identity))
            .await
            .unwrap();
        let _ = read_until_opcode(&mut peer, OP_EDONKEYPROT, OP_HELLOANSWER).await;
        assert_eq!(
            runtime.manifest(job.token).await.unwrap().pieces[0].bytes_written,
            0
        );
        drop(commands);
        if matches!(end, GrantEnd::Disconnect) {
            stop.cancel();
        } else {
            assert!(handle.retire_execution(job.token).await.is_err());
            assert_eq!(
                runtime.manifest(job.token).await.unwrap().pieces[0].bytes_written,
                4096
            );
        }
        owner.await.unwrap();
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert_eq!(manifest.pieces[0].bytes_written, 4096);
        assert!(!manifest.completed);
    }
    let sources = runtime.live_download_sources(job.token);
    assert_eq!(
        sources.len(),
        1,
        "the returning port must not create a second source"
    );
    assert_eq!(sources[0].owner, peer_addr.into());
    assert_eq!(sources[0].user_hash, Some(PEER_HASH));
    tokio::select! {
        biased;
        result = original_listener.accept() => panic!("unexpected second TCP dial: {result:?}"),
        () = std::future::ready(()) => {},
    }
    assert!(matches!(rx.try_recv(), Ok(ReaskEvent::SourceReleased {
        job_token, endpoint, lease_id: Some(93), retry_tcp: None, ..
    }) if job_token == job.token && endpoint == (test_bind_ip(), peer_addr.port())));
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn obfuscated_queued_peer_waits_for_late_accept_upload() {
    let root = unique_test_dir("ed2k-obfuscated-queued-peer-late-accept");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x6B; 32_768];
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "queued-obfuscated.epub".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let peer_user_hash = [0x52; 16];
    let payload_for_server = payload.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut transport = Ed2kTransport::accept(stream, Some(peer_user_hash))
            .await
            .unwrap();
        assert_eq!(transport.mode, Ed2kTransportMode::Obfuscated);

        let hello = transport.read_packet().await.unwrap().unwrap();
        assert_eq!(hello.protocol, OP_EDONKEYPROT);
        assert_eq!(hello.opcode, OP_HELLO);

        let hello_answer = encode_hello_answer(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: peer_user_hash,
            client_id: 0x5912_0559,
            tcp_port: peer_addr.port(),
            udp_port: 0,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(true),
            direct_udp_callback: false,
        });
        transport.write_all(&hello_answer).await.unwrap();

        let secure_ident_probe = transport.read_packet().await.unwrap().unwrap();
        assert_eq!(secure_ident_probe.protocol, OP_EMULEPROT);
        assert_eq!(secure_ident_probe.opcode, OP_SECIDENTSTATE);

        let startup_request = transport.read_packet().await.unwrap().unwrap();
        assert_startup_multipacket_ext2(
            startup_request.protocol,
            startup_request.opcode,
            &startup_request.payload,
            &file_hash,
            payload.len() as u64,
            false,
        );
        let filename_answer = encode_startup_multipacket_ext2_answer(
            &file_hash,
            payload.len() as u64,
            "queued-obfuscated.epub",
            false,
        );
        transport.write_all(&filename_answer).await.unwrap();

        let start_upload = transport.read_packet().await.unwrap().unwrap();
        assert_eq!(start_upload.protocol, OP_EDONKEYPROT);
        assert_eq!(start_upload.opcode, super::OP_STARTUPLOADREQ);

        let file_desc = encode_packet(
            OP_EMULEPROT,
            super::OP_FILEDESC,
            &[0xFF, 0x05, 0x00, 0x00, 0x00, b'q', b'u', b'e', b'u', b'e'],
        );
        transport.write_all(&file_desc).await.unwrap();
        transport
            .write_all(&super::encode_queue_ranking(1))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(1500)).await;
        transport
            .write_all(&encode_accept_upload_req())
            .await
            .unwrap();

        let request_parts = transport.read_packet().await.unwrap().unwrap();
        assert_eq!(request_parts.protocol, OP_EDONKEYPROT);
        assert_eq!(request_parts.opcode, super::OP_REQUESTPARTS);
        let (requested_hash, ranges) =
            decode_request_parts_payload(&request_parts.payload, false).unwrap();
        assert_eq!(requested_hash, file_hash);
        assert_eq!(ranges, vec![(0, payload_for_server.len() as u64)]);

        let sending_part = encode_sending_part(
            &file_hash,
            0,
            payload_for_server.len() as u64,
            &payload_for_server,
            false,
        )
        .unwrap();
        transport.write_all(&sending_part).await.unwrap();
    });

    let result = download_file_from_peer_test!(
        test_bind_ip(),
        &Ed2kFoundSource {
            file_hash,
            ip: test_bind_ip(),
            tcp_port: peer_addr.port(),
            client_id: u32::from_le_bytes(test_bind_ip().octets()),
            low_id: false,
            obfuscated: true,
            obfuscation_options: Some(super::EMULE_CRYPT_SUPPORTS | super::EMULE_CRYPT_REQUESTS,),
            user_hash: Some(peer_user_hash),
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        },
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(true),
            direct_udp_callback: false,
        },
        &Arc::new(
            Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap())
                .unwrap(),
        ),
        &transfer_runtime,
        "queued-obfuscated.epub".to_string(),
        32_768,
        Duration::from_secs(1),
    )
    .await
    .unwrap();

    assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);
    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    assert!(manifest.completed);
    let page = transfer_runtime
        .download_comments_after(file_hash_job.token, 0, 10)
        .await
        .unwrap();
    assert_eq!(page.comments.len(), 1);
    assert_eq!(page.comments[0].comment, "queue");
    assert_eq!(page.comments[0].rating, 0);
    server.await.unwrap();
}
