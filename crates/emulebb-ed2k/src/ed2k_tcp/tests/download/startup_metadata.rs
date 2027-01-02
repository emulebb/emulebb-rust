use super::*;

#[tokio::test]
async fn active_download_applies_callback_but_rejects_outbound_firewall_ack() {
    let root = unique_test_dir("ed2k-hash-only-small-file-download");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x41; 180 * 1024];
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_hex = file_hash.to_string();
    let placeholder_name = file_hash_hex.clone();
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        placeholder_name.clone(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();
    let library = root.join("outbound-browse-library");
    std::fs::create_dir_all(&library).unwrap();
    let local_file = library.join("own-share.bin");
    std::fs::write(&local_file, b"outbound browse fixture").unwrap();
    let shared = transfer_runtime
        .ingest_local_file(&local_file, "own-share.bin")
        .await
        .unwrap();
    crate::ed2k_transfer::test_support::admit_local_share(&transfer_runtime, &library, &local_file)
        .await;
    let shared_hash = shared.file_hash.parse::<Ed2kHash>().unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(test_bind_addr()),
        node_id: NodeId::from_bytes([0x4A; 16]),
        udp_key: 0x1122_3344,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    {
        let now = time::OffsetDateTime::now_utc();
        let mut firewall = kad_firewall.lock().await;
        firewall.begin_tcp_recheck(now);
        assert!(firewall.try_begin_tcp_firewall_probe(peer_addr.ip(), now));
    }
    let (callback_sessions, mut callback_inbox) = ed2k_callback_session_channel();
    let established_context = Ed2kEstablishedPeerContext {
        dht,
        kad_firewall: Arc::clone(&kad_firewall),
        callback_sessions,
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
    };
    let peer_public_key = test_peer_secure_ident();
    let payload_for_server = payload.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        start_plain_download_session(&mut stream, peer_addr, &peer_public_key).await;
        stream
            .write_all(&encode_packet(OP_EMULEPROT, OP_KAD_FWTCPCHECK_ACK, &[]))
            .await
            .unwrap();
        let mut callback_payload = vec![!0x4A; 16];
        callback_payload.extend_from_slice(&file_hash.to_kad_uint128_wire_bytes());
        callback_payload.extend_from_slice(&u32::from_be_bytes([127, 0, 0, 2]).to_le_bytes());
        callback_payload.extend_from_slice(&4662_u16.to_le_bytes());
        stream
            .write_all(&encode_packet(OP_EMULEPROT, OP_CALLBACK, &callback_payload))
            .await
            .unwrap();
        // Unknown established opcodes under a recognized peer protocol are
        // stock-compatible no-ops; the following startup frames must still be
        // processed and neither packet is a bad-peer event.
        stream
            .write_all(&encode_packet(OP_EDONKEYPROT, 0xF1, &[0x01]))
            .await
            .unwrap();
        stream
            .write_all(&encode_packet(OP_EMULEPROT, 0xF2, &[0x01]))
            .await
            .unwrap();
        answer_startup_metadata_with_expected_size(
            &mut stream,
            &file_hash,
            payload_for_server.len() as u64,
            payload_for_server.len() as u64,
            "captured.epub",
            false,
        )
        .await;
        let mut unknown_version = vec![u8::MAX];
        unknown_version.extend_from_slice(&file_hash.0);
        stream
            .write_all(&encode_packet(
                OP_EMULEPROT,
                OP_ANSWERSOURCES2,
                &unknown_version,
            ))
            .await
            .unwrap();
        let mut invalid_count = vec![4];
        invalid_count.extend_from_slice(&file_hash.0);
        invalid_count.extend_from_slice(&1u16.to_le_bytes());
        stream
            .write_all(&encode_packet(
                OP_EMULEPROT,
                OP_ANSWERSOURCES2,
                &invalid_count,
            ))
            .await
            .unwrap();
        let mut source_exchange_payload = vec![4];
        source_exchange_payload.extend_from_slice(&file_hash.0);
        source_exchange_payload.extend_from_slice(&4u16.to_le_bytes());
        for (id, server, user_hash) in [
            (
                u32::from_be_bytes([198, 51, 100, 0]),
                [203, 0, 113, 8],
                0x77,
            ),
            (0x1234, [203, 0, 113, 8], 0x78),
            (0x1234, [203, 0, 113, 9], 0x79),
            (0x1234, [0, 0, 0, 0], 0x7A),
        ] {
            source_exchange_payload.extend_from_slice(&id.to_le_bytes());
            source_exchange_payload.extend_from_slice(&4662u16.to_le_bytes());
            source_exchange_payload.extend_from_slice(&server);
            source_exchange_payload.extend_from_slice(&4242u16.to_le_bytes());
            source_exchange_payload.extend_from_slice(&[user_hash; 16]);
            source_exchange_payload.push(0);
        }
        let source_exchange_answer =
            encode_packet(OP_EMULEPROT, OP_ANSWERSOURCES2, &source_exchange_payload);
        stream.write_all(&source_exchange_answer).await.unwrap();
        let (requested_hash, ranges) =
            accept_upload_and_read_parts_request(&mut stream, false).await;
        assert_eq!(requested_hash, file_hash);
        let udp = tokio::net::UdpSocket::bind((test_bind_ip(), 0))
            .await
            .unwrap();
        let request = FirewallCheckUdpRequest {
            internal_udp_port: udp.local_addr().unwrap().port(),
            external_udp_port: 0,
            sender_udp_key: 0,
        };
        stream
            .write_all(&encode_packet(
                OP_EMULEPROT,
                OP_FWCHECKUDPREQ,
                &request.encode(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_firewall_udp_reply(&udp).await,
            FirewallUdp {
                error_code: 1,
                udp_port: request.internal_udp_port
            },
        );
        stream
            .write_all(&encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDFILES, &[]))
            .await
            .unwrap();
        let browse_reply =
            read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_ASKSHAREDFILESANSWER).await;
        let files = crate::ed2k_tcp::codec::shared_browse::decode_browse_files(
            &browse_reply[6..],
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
            8,
        )
        .unwrap();
        assert!(files.iter().any(|file| file.file_hash == shared_hash));
        let (start, end) = ranges[0];

        let packet = encode_sending_part(
            &file_hash,
            start,
            end,
            &payload_for_server[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()],
            false,
        )
        .unwrap();
        stream.write_all(&packet).await.unwrap();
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
        placeholder_name.clone(),
        payload.len() as u64,
        Duration::from_secs(3),
        established_context: Some(established_context),
    )
    .await
    .unwrap();
    assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);
    assert!(kad_firewall.lock().await.last_helper_ip.is_none());
    let callback_request = callback_inbox
        .try_recv_for_test()
        .expect("active download should dispatch an authorized Kad callback");
    assert_eq!(
        callback_request.peer_addr,
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 4662)),
    );
    assert_eq!(callback_request.origin, Ed2kCallbackSessionOrigin::Kad);

    let manifest = transfer_runtime.manifest(job.token).await.unwrap();
    assert!(manifest.completed);
    assert_eq!(manifest.display_name, placeholder_name);
    let names = transfer_runtime
        .download_names_after(job.token, 0, 10)
        .await
        .unwrap();
    assert!(
        names
            .iter()
            .any(|entry| entry.observation.raw_name == "captured.epub")
    );
    let source_page = transfer_runtime
        .download_sources_after(job.token, 0, 10)
        .await
        .unwrap();
    let sources = &source_page.sources;
    assert_eq!(manifest.file_size, payload.len() as u64);
    assert!(sources.iter().any(|entry| entry.source
        == emulebb_metadata::MetadataTransferSource {
            ip: test_bind_ip().to_string(),
            tcp_port: peer_addr.port(),
            user_hash: Some(hex::encode([0x42; 16])),
            connect_options: Some(emule_connect_options(false)),
            file_comment: String::new(),
            file_rating: 0,
        }));
    assert!(sources.iter().any(|entry| entry.source
        == emulebb_metadata::MetadataTransferSource {
            ip: "198.51.100.0".to_string(),
            tcp_port: 4662,
            user_hash: Some(hex::encode([0x77; 16])),
            connect_options: Some(0),
            file_comment: String::new(),
            file_rating: 0,
        }));
    let endpoints = transfer_runtime
        .download_source_endpoints_after(job.token, 0, 10)
        .await
        .unwrap();
    let hybrid = endpoints
        .iter()
        .find(|row| row.user_hash == Some([0x77; 16]))
        .unwrap();
    assert_eq!(
        hybrid.route,
        Some(
            emulebb_metadata::MetadataDownloadSourceRoute::DirectWithServer(
                "203.0.113.8:4242".parse().unwrap(),
            )
        )
    );
    let callbacks = transfer_runtime
        .download_server_callback_endpoints_after(job.token, 0, 10)
        .await
        .unwrap();
    assert_eq!(callbacks.len(), 2);
    for (entry, server) in callbacks
        .iter()
        .zip(["203.0.113.8:4242", "203.0.113.9:4242"])
    {
        assert_eq!(
            entry.route,
            Some(emulebb_metadata::MetadataDownloadSourceRoute::ServerLowId {
                client_id: 0x1234,
                server: server.parse().unwrap(),
            })
        );
    }
    // FIX 3: the download path attributes credit only to a cryptographically
    // verified peer (eMule CClientCredits::AddDownloaded gates IS_IDFAILED/
    // IDNEEDED when crypto is available). This test peer never completes a secure
    // -ident handshake, so no download credit is attributed to its user hash.
    assert_eq!(
        transfer_runtime
            .peer_credit_by_hash([0x42; 16])
            .unwrap()
            .map(|credit| credit.downloaded_bytes),
        None
    );
    assert!(transfer_runtime.download_speed_bytes_per_sec(job.token) > 0);
    server.await.unwrap();
}

#[tokio::test]
async fn nofile_answer_for_requested_file_is_file_not_found_not_error() {
    let root = unique_test_dir("ed2k-download-nofile-answer");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let file_hash = Ed2kHash::from_bytes([0x6A; 16]);

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let peer_public_key = test_peer_secure_ident();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        start_plain_download_session(&mut stream, peer_addr, &peer_public_key).await;
        stream
            .write_all(&encode_packet(OP_EDONKEYPROT, OP_CHANGE_SLOT, &[]))
            .await
            .unwrap();
        stream
            .write_all(&encode_packet(OP_EDONKEYPROT, OP_END_OF_DOWNLOAD, &[]))
            .await
            .unwrap();
        stream
            .write_all(&encode_file_req_ans_nofil(&file_hash))
            .await
            .unwrap();
        // Hold the socket open until the downloader has processed the FNF answer
        // and closed its side: dropping immediately can RST away the still
        // buffered packets (the downloader keeps writing startup requests this
        // scripted peer never reads).
        let mut sink = [0u8; 256];
        while !matches!(stream.read(&mut sink).await, Ok(0) | Err(_)) {}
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
            user_hash: [0x12; 16],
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
        "missing.bin".to_string(),
        ED2K_PART_SIZE,
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    // OP_FILEREQANSNOFIL is a distinct outcome (oracle ListenSocket.cpp:645-661):
    // the driver dead-lists the (source, file) pair for 45 minutes and drops it.
    assert_eq!(result, Ed2kPeerDownloadOutcome::FileNotFound);
    server.await.unwrap();
}

#[tokio::test]
async fn a4af_switch_requests_two_files_on_one_peer_connection() {
    let root = unique_test_dir("ed2k-download-a4af-connection-switch");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let primary_hash = Ed2kHash::from_bytes([0x6C; 16]);
    let alternate_hash = Ed2kHash::from_bytes([0x6D; 16]);
    let primary_size = ED2K_PART_SIZE;
    let alternate_size = ED2K_PART_SIZE * 2;
    let primary_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        primary_hash,
        "primary-missing.bin".into(),
        primary_size,
    );
    let alternate_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        alternate_hash,
        "alternate-missing.bin".into(),
        alternate_size,
    );
    transfer_runtime.ensure_job(&primary_job).await.unwrap();
    transfer_runtime.ensure_job(&alternate_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // A single accept is intentional: the second file must be negotiated on
        // this same physical connection, without another TCP connect or hello.
        let (mut stream, _) = listener.accept().await.unwrap();
        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[0], OP_EDONKEYPROT);
        assert_eq!(hello[5], OP_HELLO);
        stream
            .write_all(&legacy_hello_answer_without_aich(peer_addr))
            .await
            .unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(secure_ident_probe[0], OP_EMULEPROT);
        assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);

        let primary_request =
            read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKET_EXT).await;
        assert_legacy_multipacket_omits_aich_request(
            &primary_request,
            &primary_hash,
            primary_size,
            false,
            true,
        );
        stream
            .write_all(&encode_file_req_ans_nofil(&primary_hash))
            .await
            .unwrap();

        let alternate_request =
            read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKET_EXT).await;
        assert_legacy_multipacket_omits_aich_request(
            &alternate_request,
            &alternate_hash,
            alternate_size,
            true,
            false, // The first bundle already spent this peer's SX2 interval.
        );
        stream
            .write_all(&encode_file_req_ans_nofil(&alternate_hash))
            .await
            .unwrap();

        let mut sink = [0u8; 256];
        while !matches!(stream.read(&mut sink).await, Ok(0) | Err(_)) {}
    });

    let peer = Ed2kFoundSource {
        file_hash: primary_hash,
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
    };
    let report = download_files_from_peer(
        Ed2kPeerDownloadOptions {
            hello_udp_reachability: None,
            job_token: primary_job.token,
            egress_route: crate::networking::EgressRoute::StrictInterface,
            bind_ip: test_bind_ip(),
            peer: &peer,
            hello_identity: Ed2kHelloIdentity {
                advertisement: Default::default(),
                user_hash: [0x14; 16],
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
            display_name: "primary-missing.bin".to_string(),
            file_size: primary_size,
            current_source_count: 0,
            timeout: Duration::from_secs(3),
            upload_context: None,
            established_context: None,
            reask_register: None,
        },
        vec![Ed2kPeerDownloadFile {
            job_token: alternate_job.token,
            file_hash: alternate_hash,
            display_name: "alternate-missing.bin".to_string(),
            file_size: alternate_size,
            current_source_count: 0,
        }],
    )
    .await
    .unwrap();

    assert_eq!(
        report.file_outcomes,
        vec![
            Ed2kPeerFileDownloadOutcome {
                observed_peer: Some((peer_addr, [0x42; 16])),
                job_token: primary_job.token,
                file_hash: primary_hash,
                outcome: Ed2kPeerDownloadOutcome::FileNotFound,
            },
            Ed2kPeerFileDownloadOutcome {
                observed_peer: Some((peer_addr, [0x42; 16])),
                job_token: alternate_job.token,
                file_hash: alternate_hash,
                outcome: Ed2kPeerDownloadOutcome::FileNotFound,
            },
        ]
    );
    assert_eq!(report.terminal_error, None);
    server.await.unwrap();
}

#[tokio::test]
async fn legacy_peer_without_aich_support_does_not_receive_aich_hash_request() {
    let root = unique_test_dir("ed2k-download-legacy-peer-no-aich");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let file_hash = Ed2kHash::from_bytes([0x6B; 16]);
    let file_size = ED2K_PART_SIZE * 2;

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[0], OP_EDONKEYPROT);
        assert_eq!(hello[5], OP_HELLO);
        stream
            .write_all(&legacy_hello_answer_without_aich(peer_addr))
            .await
            .unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(secure_ident_probe[0], OP_EMULEPROT);
        assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);

        let startup_request = read_packet(&mut stream).await;
        assert_legacy_multipacket_omits_aich_request(
            &startup_request,
            &file_hash,
            file_size,
            true,
            true,
        );
        stream
            .write_all(&encode_file_req_ans_nofil(&file_hash))
            .await
            .unwrap();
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
            user_hash: [0x13; 16],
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
        "legacy-no-aich.bin".to_string(),
        file_size,
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    assert_eq!(result, Ed2kPeerDownloadOutcome::FileNotFound);
    server.await.unwrap();
}

fn legacy_hello_answer_without_aich(peer_addr: SocketAddr) -> Vec<u8> {
    let mut packet = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x42; 16],
        client_id: 0x5912_0559,
        tcp_port: peer_addr.port(),
        udp_port: 0,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    });
    replace_short_u32_tag(
        &mut packet,
        CT_EMULE_MISCOPTIONS1,
        emule_misc_options1() & !(0x07 << 29),
    );
    replace_short_u32_tag(
        &mut packet,
        CT_EMULE_MISCOPTIONS2,
        emule_misc_options2(emule_connect_options(false), false) & !(1 << 13),
    );
    packet
}

pub(super) fn replace_short_u32_tag(packet: &mut [u8], tag_name: u8, value: u32) {
    let header = [TAGTYPE_UINT32, 0x01, 0x00, tag_name];
    let offset = packet
        .windows(header.len())
        .position(|window| window == header)
        .expect("short uint32 hello tag is present")
        + header.len();
    packet[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn assert_legacy_multipacket_omits_aich_request(
    packet: &[u8],
    file_hash: &Ed2kHash,
    file_size: u64,
    expect_set_req_file_id: bool,
    expect_source_request: bool,
) {
    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_MULTIPACKET_EXT);
    let mut remaining = &packet[6..];
    assert_eq!(&remaining[..16], &file_hash.0);
    remaining = &remaining[16..];
    assert_eq!(
        u64::from_le_bytes(remaining[..8].try_into().unwrap()),
        file_size
    );
    remaining = &remaining[8..];

    let mut saw_request_filename = false;
    let mut saw_set_req_file_id = false;
    let mut saw_request_sources2 = false;
    while let Some((&sub_opcode, rest)) = remaining.split_first() {
        remaining = rest;
        match sub_opcode {
            OP_REQUESTFILENAME => {
                remaining = crate::ed2k_tcp::codec::decode_multipacket_filename_ext_info(
                    remaining, file_size, 2,
                )
                .unwrap()
                .1;
                saw_request_filename = true;
            }
            OP_SETREQFILEID => {
                saw_set_req_file_id = true;
            }
            OP_REQUESTSOURCES2 => {
                assert!(!saw_request_sources2, "duplicate SX2 sub-request");
                assert_eq!(&remaining[..3], &encode_request_sources2_subpayload());
                remaining = &remaining[3..];
                saw_request_sources2 = true;
            }
            OP_AICHFILEHASHREQ => panic!("AICH hash request sent to non-AICH peer"),
            unexpected => panic!("unexpected legacy startup sub-op 0x{unexpected:02X}"),
        }
    }
    assert!(saw_request_filename);
    assert_eq!(saw_set_req_file_id, expect_set_req_file_id);
    assert_eq!(saw_request_sources2, expect_source_request);
}
