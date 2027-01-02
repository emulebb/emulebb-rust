use super::*;
use crate::ed2k_string::Ed2kStringEncoding;
use crate::ed2k_tcp::{OP_ASKSHAREDDIRSANS, OP_ASKSHAREDFILESDIRANS};
use crate::ed2k_transfer::Ed2kTransferState;

async fn close_hello_session(mut stream: TcpStream) {
    stream.shutdown().await.unwrap();
    let mut buffer = [0_u8; 512];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if stream.read(&mut buffer).await.unwrap() == 0 {
                break;
            }
        }
    })
    .await
    .expect("HELLO session did not close after the peer write side shut down");
}

#[tokio::test]
async fn listener_keeps_clear_and_obfuscated_sessions_after_a_bad_packed_frame() {
    let mut identity = listener_hello_identity();
    identity.connect_options = emule_connect_options(true);
    let listener_hash = identity.user_hash;
    let mut runtime =
        ListenerTestRuntime::new("ed2k-listener-packed-frame", identity, [0x42; 16], 0x1234).await;
    let listener = runtime.spawn_listener_connections(2);
    for obfuscated in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut peer = Ed2kTransport::connect_outgoing(
                "test",
                crate::networking::EgressBinding::new(
                    test_bind_ip(),
                    crate::networking::EgressRoute::StrictInterface,
                ),
                runtime.peer_addr,
                emule_connect_options(obfuscated),
                Some(listener_hash),
                Some(emule_connect_options(true)),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
            assert_eq!(peer.mode == Ed2kTransportMode::Obfuscated, obfuscated);
            peer.write_all(&encode_hello_request(&peer_hello_identity()))
                .await
                .unwrap();
            read_transport_until_opcode(&mut peer, OP_EDONKEYPROT, OP_HELLOANSWER).await;

            let mut burst = encode_packet(OP_PACKEDPROT, OP_EMULEINFO, &[1, 2, 3]);
            burst.extend(crate::ed2k_tcp::encode_emule_info_request(4672));
            peer.write_all(&burst).await.unwrap();
            read_transport_until_opcode(&mut peer, OP_EMULEPROT, OP_EMULEINFOANSWER).await;
        })
        .await
        .expect("peer session did not process the valid frame that followed the packed frame");
    }
    listener.await.unwrap();
}

#[tokio::test]
async fn listener_applies_obfuscation_setting_before_peer_handshake() {
    for enabled in [false, true] {
        let mut identity = listener_hello_identity();
        identity.connect_options = emule_connect_options(enabled);
        let user_hash = identity.user_hash;
        let mut runtime = ListenerTestRuntime::new(
            "inbound-peer-obfuscation-policy",
            identity,
            [0x42; 16],
            0x1234,
        )
        .await;
        let listener = runtime.spawn_listener_results(2);
        let mut stream = TcpStream::connect(runtime.peer_addr).await.unwrap();

        let nonce = [0x11, 0x22, 0x33, 0x44];
        let mut send = derive_obfuscation_key(user_hash, EMULE_TCP_CRYPT_MAGIC_REQUESTER, nonce);
        let mut receive = derive_obfuscation_key(user_hash, EMULE_TCP_CRYPT_MAGIC_SERVER, nonce);
        let mut request = vec![0x11];
        request.extend_from_slice(&nonce);
        request.extend_from_slice(&EMULE_TCP_CRYPT_MAGIC_SYNC.to_le_bytes());
        request.extend_from_slice(&[
            EMULE_ENCRYPTION_METHOD_OBFUSCATION,
            EMULE_ENCRYPTION_METHOD_OBFUSCATION,
            0,
        ]);
        send.apply(&mut request[5..]);
        stream.write_all(&request).await.unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            if enabled {
                let mut response = [0; 6];
                stream.read_exact(&mut response).await.unwrap();
                receive.apply(&mut response);
                assert_eq!(&response[..4], &EMULE_TCP_CRYPT_MAGIC_SYNC.to_le_bytes());
                assert_eq!(response[4], EMULE_ENCRYPTION_METHOD_OBFUSCATION);
                let mut padding = vec![0; usize::from(response[5])];
                stream.read_exact(&mut padding).await.unwrap();
                receive.apply(&mut padding);
                let mut transport = Ed2kTransport::from_parts(
                    stream,
                    Default::default(),
                    Some(receive),
                    Some(send),
                    Ed2kTransportMode::Obfuscated,
                );
                transport
                    .write_all(&encode_hello_request(&peer_hello_identity()))
                    .await
                    .unwrap();
                read_transport_until_opcode(&mut transport, OP_EDONKEYPROT, OP_HELLOANSWER).await;
                close_hello_session(transport.stream).await;
            } else {
                match stream.read(&mut [0; 1]).await {
                    Ok(0) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) => {}
                    other => panic!("disabled obfuscation must close without reply: {other:?}"),
                }
            }
        })
        .await
        .expect("listener should either close or finish the negotiation promptly");

        let clear = connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;
        close_hello_session(clear).await;
        let mut results = listener.await.unwrap().into_iter();
        let attempted = results.next().unwrap();
        if enabled {
            attempted.unwrap();
        } else {
            assert!(
                format!("{:#}", attempted.unwrap_err())
                    .contains("inbound eD2K peer obfuscation disabled")
            );
        }
        results.next().unwrap().unwrap();
    }
}

#[tokio::test]
async fn listener_signs_secure_ident_v2_with_a_new_server_assignment() {
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let root = unique_test_dir("secure-ident-v2-listener-signing");
    let transfer = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let server_state = Arc::new(RwLock::new(Ed2kServerState {
        connected: true,
        client_id: Some(42),
        ..Default::default()
    }));
    let server = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::clone(&server_state),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        transfer,
        listener_hello_identity(),
    );
    let mut stream = TcpStream::connect(endpoint).await.unwrap();
    let mut hello = encode_hello_request(&peer_hello_identity());
    super::super::common::advertise_secure_ident_v2_only(&mut hello);
    stream.write_all(&hello).await.unwrap();
    read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;
    let assigned_ip = Ipv4Addr::new(203, 0, 113, 9);
    server_state.write().await.client_id = Some(u32::from_le_bytes(assigned_ip.octets()));
    tokio::time::timeout(
        Duration::from_secs(3),
        super::super::common::challenge_high_id_v2_signature(&mut stream, assigned_ip),
    )
    .await
    .unwrap();
    close_hello_session(stream).await;
    server.await.unwrap();
}

#[tokio::test]
async fn accepted_connection_verifies_secure_ident_v2_against_its_local_address() {
    use crate::ed2k_tcp::identity::CRYPT_CIP_REMOTECLIENT;

    let mut runtime = ListenerTestRuntime::new(
        "secure-ident-v2-listener",
        listener_hello_identity(),
        [0x42; 16],
        0x1234,
    )
    .await;
    let peer = peer_hello_identity();
    let ident = Ed2kSecureIdent::generate().unwrap();
    let SocketAddr::V4(local) = runtime.peer_addr else {
        unreachable!()
    };
    {
        let mut state = runtime.server_state.write().await;
        state.connected = true;
        state.endpoint = Some(SocketAddr::from(([192, 0, 2, 40], 4661)));
        state.client_id = Some(u32::from_le_bytes([203, 0, 113, 9]));
    }
    let server = runtime.spawn_listener_connections(1);
    let mut stream = connect_peer_and_exchange_hello(runtime.peer_addr, peer.clone()).await;
    runtime.server_state.write().await.client_id = Some(42);
    stream
        .write_all(&encode_packet(OP_EMULEPROT, super::OP_SIGNATURE, &[0]))
        .await
        .unwrap();
    complete_peer_secure_ident_with_listener(
        &mut stream,
        &ident,
        Some((CRYPT_CIP_REMOTECLIENT, *local.ip())),
    )
    .await;
    close_hello_session(stream).await;
    server.await.unwrap();
    assert_eq!(
        runtime
            .transfer_runtime
            .pinned_secure_ident_public_key(peer.user_hash)
            .unwrap()
            .as_deref(),
        Some(ident.public_key_der()),
    );
}

#[tokio::test]
async fn zero_hash_peers_can_request_uploads_without_a_durable_secure_ident() {
    let mut runtime = ListenerTestRuntime::new(
        "secure-ident-zero-hash-listener",
        listener_hello_identity(),
        [0x42; 16],
        0x1234,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file("example.bin", vec![0x42; 64])
        .await;
    let listener = runtime.spawn_listener_connections(2);
    let first_key = Ed2kSecureIdent::generate().unwrap();
    let second_key = Ed2kSecureIdent::generate().unwrap();
    assert_ne!(first_key.public_key_der(), second_key.public_key_der());
    for (port, key) in [(4662, &first_key), (4663, &second_key)] {
        let mut peer = peer_hello_identity();
        peer.user_hash = [0; 16];
        peer.tcp_port = port;
        let mut stream = connect_peer_and_exchange_hello(runtime.peer_addr, peer).await;
        complete_peer_secure_ident_with_listener(&mut stream, key, None).await;
        request_upload_file(&mut stream, &file.file_hash).await;
        wait_for_upload_accept_timeout(&mut stream).await;
        close_hello_session(stream).await;
    }
    listener.await.unwrap();
    assert!(
        runtime
            .transfer_runtime
            .pinned_secure_ident_public_key([0; 16])
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .transfer_runtime
            .peer_credit_by_hash([0; 16])
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn authenticated_peer_retains_old_credits_without_a_transfer() {
    use crate::ed2k_tcp::ED2K_SECURE_IDENT_SIGNATURE_NEEDED;
    use emulebb_metadata::MetadataStore;

    let root = unique_test_dir("reauthenticated-peer-credit-retention");
    let database = root.join("metadata.sqlite");
    let store = MetadataStore::open(&database).unwrap();
    let transfer =
        Arc::new(Ed2kTransferRuntime::load_or_create_with_metadata(&root, store.clone()).unwrap());
    let peer = peer_hello_identity();
    let ident = Ed2kSecureIdent::generate().unwrap();
    let pinned_key = ident.public_key_der();
    let mismatched_hash = [0x72; 16];
    let untouched_hash = [0x73; 16];
    for hash in [peer.user_hash, mismatched_hash, untouched_hash] {
        assert!(store.pin_verified_secure_ident(hash, pinned_key).unwrap().0);
        store
            .add_peer_credit_delta(&hex::encode(hash), 1_000, 2_000)
            .unwrap();
    }
    let old = time::OffsetDateTime::now_utc().unix_timestamp()
        - time::SignedDuration::days(200).whole_seconds();
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute(
            "UPDATE peer_credits SET first_seen_at_s = ?1, last_seen_at_s = ?1",
            [old],
        )
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let local_ident = listener_secure_ident();
    let server = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        Arc::clone(&local_ident),
        transfer,
        listener_hello_identity(),
    );
    let mut stream = connect_peer_and_exchange_hello(endpoint, peer.clone()).await;
    let probe = read_until_opcode(&mut stream, OP_EMULEPROT, OP_SECIDENTSTATE).await;
    let (state, challenge) = decode_secident_state(&probe[6..]).unwrap();
    assert_eq!(state, ED2K_SECURE_IDENT_SIGNATURE_NEEDED);
    let signature = ident
        .signature_payload_with_challenge_ip(local_ident.public_key_der(), challenge, None)
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_SIGNATURE, &signature))
        .await
        .unwrap();
    close_hello_session(stream).await;
    server.await.unwrap();

    // A different key cannot refresh the credit row even if it reaches the
    // persistence boundary during a concurrent first bind.
    let wrong_key = Ed2kSecureIdent::generate().unwrap();
    assert_eq!(
        store
            .pin_verified_secure_ident(mismatched_hash, wrong_key.public_key_der())
            .unwrap(),
        (false, false, pinned_key.to_vec()),
    );
    drop(store);
    let reopened = MetadataStore::open(&database).unwrap();
    assert_eq!(reopened.prune_aged_peers().unwrap(), 2);
    let hash = hex::encode(peer.user_hash);
    assert_eq!(
        reopened
            .peer_secure_ident_public_key(peer.user_hash)
            .unwrap()
            .as_deref(),
        Some(pinned_key),
    );
    let credit = reopened.peer_credit_by_hash(&hash).unwrap().unwrap();
    assert_eq!(
        (credit.uploaded_bytes, credit.downloaded_bytes),
        (1_000, 2_000)
    );
    for expired in [mismatched_hash, untouched_hash] {
        assert!(
            reopened
                .peer_credit_by_hash(&hex::encode(expired))
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn accepted_inbound_tcp_connection_records_kad_firewall_ack() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-kad-firewall-ack",
        listener_hello_identity(),
        [0x41; 16],
        0x1122_3344,
    )
    .await;
    let helper_ip = runtime.peer_addr.ip();
    {
        let mut firewall = runtime.kad_firewall.lock().await;
        let now = time::OffsetDateTime::now_utc();
        firewall.begin_tcp_recheck(now);
        assert!(firewall.try_begin_tcp_firewall_probe(helper_ip, now));
        assert!(firewall.last_helper_ip.is_none());
    }
    let server = runtime.spawn_listener_connections(1);
    let mut stream =
        connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_KAD_FWTCPCHECK_ACK, &[1]))
        .await
        .unwrap();
    // The INFO response orders this assertion after malformed ACK dispatch.
    stream
        .write_all(&crate::ed2k_tcp::encode_emule_info_request(4672))
        .await
        .unwrap();
    read_until_opcode(&mut stream, OP_EMULEPROT, OP_EMULEINFOANSWER).await;
    assert!(runtime.kad_firewall.lock().await.last_helper_ip.is_none());
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_KAD_FWTCPCHECK_ACK, &[]))
        .await
        .unwrap();
    close_hello_session(stream).await;
    server.await.unwrap();

    let firewall = runtime.kad_firewall.lock().await;
    assert_eq!(firewall.last_helper_ip, Some(helper_ip.to_string()));
    assert!(firewall.last_tcp_check_completed_at.is_some());
}

#[tokio::test]
async fn listener_keeps_shared_nat_peers_and_their_credits_distinct() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-shared-nat",
        listener_hello_identity(),
        [0x42; 16],
        0x2233_4455,
    )
    .await;
    let first_identity = peer_hello_identity();
    let mut second_identity = first_identity.clone();
    second_identity.user_hash = [0x88; 16];
    let first_ident = Ed2kSecureIdent::generate().unwrap();
    let second_ident = Ed2kSecureIdent::generate().unwrap();
    let server = runtime.spawn_listener_connections(3);

    let mut first =
        connect_peer_and_exchange_hello(runtime.peer_addr, first_identity.clone()).await;
    let mut second =
        connect_peer_and_exchange_hello(runtime.peer_addr, second_identity.clone()).await;
    for (stream, ident) in [(&mut first, &first_ident), (&mut second, &second_ident)] {
        tokio::time::timeout(Duration::from_secs(3), async {
            complete_peer_secure_ident_with_listener(stream, ident, None).await;
            stream
                .write_all(&crate::ed2k_tcp::encode_emule_info_request(4672))
                .await
                .unwrap();
            read_until_opcode(stream, OP_EMULEPROT, OP_EMULEINFOANSWER).await;
        })
        .await
        .expect("shared NAT peer did not complete Secure Ident");
    }

    let transfers = &runtime.transfer_runtime;
    let first_hash = first_identity.user_hash;
    let second_hash = second_identity.user_hash;
    for (hash, ident, uploaded, downloaded) in [
        (first_hash, &first_ident, 100, 200),
        (second_hash, &second_ident, 300, 400),
    ] {
        assert_eq!(
            transfers
                .pinned_secure_ident_public_key(hash)
                .unwrap()
                .as_deref(),
            Some(ident.public_key_der())
        );
        transfers
            .record_peer_credit_totals(hash, uploaded, downloaded)
            .unwrap();
    }

    close_hello_session(first).await;
    close_hello_session(second).await;
    let reconnected = connect_peer_and_exchange_hello(runtime.peer_addr, first_identity).await;
    close_hello_session(reconnected).await;

    assert!(!transfers.is_client_banned(Some(test_bind_ip()), None));
    for (hash, expected) in [(first_hash, (100, 200)), (second_hash, (300, 400))] {
        assert!(!transfers.is_client_banned(None, Some(&hash)));
        let credit = transfers.peer_credit_by_hash(hash).unwrap().unwrap();
        assert_eq!((credit.uploaded_bytes, credit.downloaded_bytes), expected);
    }
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_still_bans_a_user_hash_change_on_the_same_socket() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-same-socket-identity-change",
        listener_hello_identity(),
        [0x43; 16],
        0x3344_5566,
    )
    .await;
    let first_identity = peer_hello_identity();
    let mut changed_identity = first_identity.clone();
    changed_identity.user_hash = [0x88; 16];
    let server = runtime.spawn_listener_connections(1);

    let mut stream = connect_peer_and_exchange_hello(runtime.peer_addr, first_identity).await;
    stream
        .write_all(&encode_hello_request(&changed_identity))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match try_read_packet(&mut stream).await {
                Ok(packet) => assert_ne!((packet[0], packet[5]), (OP_EDONKEYPROT, OP_HELLOANSWER)),
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(error) => panic!("failed to read peer response: {error}"),
            }
        }
    })
    .await
    .expect("changed socket identity was not disconnected");

    let transfers = &runtime.transfer_runtime;
    assert!(transfers.is_client_banned(Some(test_bind_ip()), None));
    assert!(transfers.is_client_banned(None, Some(&changed_identity.user_hash)));
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_disconnects_hash_banned_peer_before_hello_reply() {
    let peer_identity = peer_hello_identity();
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-hash-banned-hello",
        listener_hello_identity(),
        [0x3D; 16],
        0x2233_4455,
    )
    .await;
    runtime
        .transfer_runtime
        .ban_client(None, Some(peer_identity.user_hash));
    let server = runtime.spawn_listener_connections(1);
    let mut stream = TcpStream::connect(runtime.peer_addr).await.unwrap();

    stream
        .write_all(&encode_hello_request(&peer_identity))
        .await
        .unwrap();

    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
        .await
        .expect("banned HELLO connection did not close")
        .unwrap();
    assert_eq!(read, 0, "banned identity received a HELLO reply");
    assert!(
        runtime
            .transfer_runtime
            .upload_queue_snapshot()
            .await
            .is_empty(),
        "banned identity reached upload admission"
    );

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_rejects_upload_admission_before_hello() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-pre-hello-upload",
        listener_hello_identity(),
        [0x3E; 16],
        0x3344_5566,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file("pre-hello.bin", vec![0x5A; 4096])
        .await;
    let server = runtime.spawn_listener_connections(1);
    let mut stream = TcpStream::connect(runtime.peer_addr).await.unwrap();

    stream
        .write_all(&encode_start_upload_req(&file.file_hash))
        .await
        .unwrap();

    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
        .await
        .expect("pre-HELLO upload connection did not close")
        .unwrap();
    assert_eq!(read, 0, "pre-HELLO upload request received a reply");
    assert!(
        runtime
            .transfer_runtime
            .upload_queue_snapshot()
            .await
            .is_empty(),
        "pre-HELLO upload request reached queue admission"
    );

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_preserves_unaffiliated_plain_and_packed_port_test() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-pre-hello-port-test",
        listener_hello_identity(),
        [0x3F; 16],
        0x4455_6677,
    )
    .await;
    let server = runtime.spawn_listener_connections(2);
    let packets = [
        encode_packet(OP_EMULEPROT, OP_PORTTEST, &[]),
        encode_packed_packet(OP_PORTTEST, &[]).unwrap(),
    ];

    for packet in packets {
        let mut stream = TcpStream::connect(runtime.peer_addr).await.unwrap();
        stream.write_all(&packet).await.unwrap();

        let answer = read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_PORTTEST).await;
        assert_eq!(&answer[6..], &[0x12]);

        stream
            .write_all(&encode_start_upload_req(&Ed2kHash::from_bytes([0x91; 16])))
            .await
            .unwrap();
        let mut byte = [0_u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .expect("port-test-only connection accepted ordinary peer service")
            .unwrap();
        assert_eq!(read, 0);
    }

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

/// Stock checks `CKademlia::IsRunning()` before it parses `OP_CALLBACK`. A
/// malformed callback received during a Kad pause is therefore request-local
/// and must not close the otherwise valid peer connection.
#[tokio::test]
async fn stopped_kad_ignores_malformed_callback_without_closing_listener_session() {
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-stopped-kad-callback",
        listener_hello_identity(),
        [0x3C; 16],
        0x1122_3344,
    )
    .await;
    runtime.set_kad_running(false);
    let server = runtime.spawn_listener_connections(1);
    let mut stream =
        connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;

    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_CALLBACK, &[0x01]))
        .await
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
        .await
        .unwrap();
    let response = read_until_opcode(&mut stream, OP_EMULEPROT, OP_PUBLICIP_ANSWER).await;
    assert_eq!(
        decode_public_ip_answer_payload(&response[6..]).unwrap(),
        test_bind_ip()
    );

    drop(stream);
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_established_session_tolerates_unknown_opcodes_and_continues() {
    let payload = b"ubuntu linux upload startup handshake".repeat(512);
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let no_sources_payload = b"ubuntu linux no source exchange peers".repeat(512);
    let no_sources_hash = Ed2kHash::from_bytes(Md4::digest(&no_sources_payload).into());
    let root = unique_test_dir("ed2k-upload-listener-startup");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let standby_server: std::net::SocketAddrV4 = "203.0.113.9:4661".parse().unwrap();
    let changed_low_id = 0x0012_3456_u32;
    transfer_runtime.replace_known_server_endpoints([standby_server]);
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "startup.txt".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();
    let no_sources_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        no_sources_hash,
        "no-sources.txt".to_string(),
        no_sources_payload.len() as u64,
    );
    transfer_runtime.ensure_job(&no_sources_job).await.unwrap();
    transfer_runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    let aich_root = [0x7B; 20];
    let proposed = transfer_runtime
        .record_network_aich_root(
            job.token,
            Some(aich_root),
            std::net::IpAddr::from([203, 0, 113, 7]),
        )
        .await
        .unwrap();
    assert!(proposed.aich_root.is_none());
    assert!(proposed.aich_root_origin.is_none());
    assert!(!proposed.aich_hashset_acquired);
    transfer_runtime
        .store_md4_hashset(no_sources_job.token, Vec::new())
        .await
        .unwrap();
    transfer_runtime
        .store_piece_data(job.token, 0, &payload)
        .await
        .unwrap();
    transfer_runtime
        .remember_source(
            job.token,
            Ed2kSourceHint {
                ip: "10.20.30.40".to_string(),
                tcp_port: 4662,
                user_hash: Some(hex::encode([0x61; 16])),
                connect_options: Some(0x03),
                file_comment: String::new(),
                file_rating: 0,
            },
        )
        .await
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let dht = test_dht().await;
    let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let secure_ident = listener_secure_ident();
    let hello_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x31; 16],
        client_id: 0x1357_2468,
        tcp_port: 41011,
        udp_port: 41010,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    };

    let port_test_registry = crate::PortTestRegistry::new();
    let server = spawn_single_listener_connection_with_port_test_registry(
        listener,
        dht,
        server_state,
        kad_firewall,
        secure_ident,
        Arc::clone(&transfer_runtime),
        hello_identity,
        port_test_registry.clone(),
    );

    let peer_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x41; 16],
        client_id: 0x2468_1357,
        tcp_port: 4662,
        udp_port: 4672,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    };
    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_identity.clone()).await;

    let manifest = transfer_runtime.manifest(job.token).await.unwrap();
    stream
        .write_all(&super::encode_request_filename(
            &file_hash,
            manifest.file_size,
            FILENAME_EXTENSION_V2,
            manifest
                .pieces
                .iter()
                .map(|piece| piece.state == Ed2kTransferState::Verified),
        ))
        .await
        .unwrap();
    let filename_answer =
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_REQFILENAMEANSWER).await;
    assert_eq!(&filename_answer[6..22], &file_hash.0);

    stream
        .write_all(&encode_packet(
            OP_EMULEPROT,
            OP_REQUESTSOURCES,
            &file_hash.0,
        ))
        .await
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
        .await
        .unwrap();
    loop {
        let packet = read_packet(&mut stream).await;
        assert_ne!(
            (packet[0], packet[5]),
            (OP_EMULEPROT, OP_ANSWERSOURCES),
            "the excluded SX1 request must remain unanswered"
        );
        if (packet[0], packet[5]) == (OP_EMULEPROT, OP_PUBLICIP_ANSWER) {
            break;
        }
    }

    stream
        .write_all(&super::encode_request_sources2(&file_hash))
        .await
        .unwrap();
    let source_answer =
        read_until_opcode(&mut stream, OP_EMULEPROT, super::OP_ANSWERSOURCES2).await;
    assert_eq!(source_answer[6], super::ED2K_SOURCE_EXCHANGE2_VERSION);
    assert_eq!(&source_answer[7..23], &file_hash.0);
    assert_eq!(
        u16::from_le_bytes([source_answer[23], source_answer[24]]),
        1
    );
    assert_eq!(&source_answer[25..29], &[40, 30, 20, 10]);
    assert_eq!(
        u16::from_le_bytes([source_answer[29], source_answer[30]]),
        4662
    );
    assert_eq!(&source_answer[37..53], &[0x61; 16]);
    assert_eq!(source_answer[53], 0x03);

    let identifier = super::Ed2kFileIdentifier::from_manifest(&manifest).unwrap();
    let mut multipacket_payload = Vec::new();
    identifier.encode_into(&mut multipacket_payload);
    multipacket_payload.push(OP_REQUESTSOURCES2);
    multipacket_payload.extend_from_slice(&encode_request_sources2_subpayload());
    stream
        .write_all(&encode_packet(
            OP_EMULEPROT,
            OP_MULTIPACKET_EXT2,
            &multipacket_payload,
        ))
        .await
        .unwrap();
    loop {
        let packet = read_packet(&mut stream).await;
        assert_ne!(
            (packet[0], packet[5]),
            (OP_EMULEPROT, OP_ANSWERSOURCES2),
            "multipacket SX2 must share the standalone connection throttle"
        );
        if (packet[0], packet[5]) == (OP_EMULEPROT, OP_MULTIPACKETANSWER_EXT2) {
            let (returned_identifier, remaining) =
                super::Ed2kFileIdentifier::decode(&packet[6..]).unwrap();
            assert_eq!(returned_identifier.file_hash, file_hash);
            assert!(remaining.is_empty());
            break;
        }
    }

    let mut invalid_source_request = super::encode_request_sources2(&file_hash);
    invalid_source_request[6] = 0;
    stream.write_all(&invalid_source_request).await.unwrap();

    let no_sources_manifest = transfer_runtime
        .manifest(no_sources_job.token)
        .await
        .unwrap();
    stream
        .write_all(&super::encode_request_sources2(&no_sources_hash))
        .await
        .unwrap();
    let no_sources_hashset_request = super::encode_hashset_request2(
        &super::Ed2kFileIdentifier::from_manifest(&no_sources_manifest).unwrap(),
        super::Ed2kHashsetRequestOptions {
            request_md4: true,
            request_aich: false,
        },
    )
    .unwrap();
    stream.write_all(&no_sources_hashset_request).await.unwrap();
    let no_sources_hashset_answer = read_packet(&mut stream).await;
    assert_eq!(no_sources_hashset_answer[0], OP_EMULEPROT);
    assert_eq!(no_sources_hashset_answer[5], super::OP_HASHSETANSWER2);
    let returned = super::decode_hashset_answer2(&no_sources_hashset_answer[6..], true).unwrap();
    assert_eq!(returned.file_identifier.file_hash, no_sources_hash);

    let modern_hashset_request = super::encode_hashset_request2(
        &super::Ed2kFileIdentifier::from_manifest(&manifest).unwrap(),
        super::Ed2kHashsetRequestOptions {
            request_md4: true,
            request_aich: false,
        },
    )
    .unwrap();
    stream.write_all(&modern_hashset_request).await.unwrap();
    let modern_hashset_answer = read_packet(&mut stream).await;
    assert_eq!(modern_hashset_answer[0], OP_EMULEPROT);
    assert_eq!(modern_hashset_answer[5], super::OP_HASHSETANSWER2);
    let returned = super::decode_hashset_answer2(&modern_hashset_answer[6..], true).unwrap();
    assert_eq!(returned.file_identifier.file_hash, file_hash);
    assert_eq!(
        returned.file_identifier.file_size,
        Some(payload.len() as u64)
    );
    assert!(returned.md4_hashset.is_none());
    assert!(returned.aich_hashset.is_none());

    let request_filename = super::encode_request_filename(
        &file_hash,
        manifest.file_size,
        FILENAME_EXTENSION_V2,
        manifest
            .pieces
            .iter()
            .map(|piece| piece.state == Ed2kTransferState::Verified),
    );
    let mut legacy_multipacket_payload = Vec::new();
    legacy_multipacket_payload.extend_from_slice(&file_hash.0);
    legacy_multipacket_payload.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    legacy_multipacket_payload.push(super::OP_REQUESTFILENAME);
    legacy_multipacket_payload.extend_from_slice(&request_filename[22..]);
    legacy_multipacket_payload.push(super::OP_SETREQFILEID);
    legacy_multipacket_payload.push(super::OP_AICHFILEHASHREQ);
    legacy_multipacket_payload.push(OP_REQUESTSOURCES2);
    legacy_multipacket_payload.extend_from_slice(&encode_request_sources2_subpayload());
    let legacy_multipacket = super::encode_packet(
        OP_EMULEPROT,
        super::OP_MULTIPACKET_EXT,
        &legacy_multipacket_payload,
    );
    stream.write_all(&legacy_multipacket).await.unwrap();
    let legacy_answer = loop {
        let packet = read_packet(&mut stream).await;
        assert_ne!(
            (packet[0], packet[5]),
            (OP_EMULEPROT, OP_ANSWERSOURCES2),
            "legacy multipacket SX2 must share the standalone connection throttle"
        );
        if (packet[0], packet[5]) == (OP_EMULEPROT, super::OP_MULTIPACKETANSWER) {
            break packet;
        }
    };
    assert_eq!(legacy_answer[0], OP_EMULEPROT);
    assert_eq!(legacy_answer[5], super::OP_MULTIPACKETANSWER);
    assert_eq!(&legacy_answer[6..22], &file_hash.0);
    let mut legacy_remaining = &legacy_answer[22..];
    assert_eq!(legacy_remaining[0], super::OP_REQFILENAMEANSWER);
    let name_len = usize::from(u16::from_le_bytes([
        legacy_remaining[1],
        legacy_remaining[2],
    ]));
    assert_eq!(&legacy_remaining[3..3 + name_len], b"startup.txt");
    legacy_remaining = &legacy_remaining[3 + name_len..];
    assert_eq!(legacy_remaining[0], super::OP_FILESTATUS);
    assert_eq!(&legacy_remaining[1..3], &0u16.to_le_bytes());
    legacy_remaining = &legacy_remaining[3..];
    assert!(
        legacy_remaining.is_empty(),
        "file-identifier peers do not receive deprecated multipacket AICH roots"
    );

    stream
        .write_all(&super::encode_aich_file_hash_request(&file_hash))
        .await
        .unwrap();
    let aich_answer = read_packet(&mut stream).await;
    assert_eq!(aich_answer[0], OP_EMULEPROT);
    assert_eq!(aich_answer[5], super::OP_AICHFILEHASHANS);
    let (returned_hash, returned_aich_root) =
        super::decode_aich_file_hash_answer(&aich_answer[6..]).unwrap();
    assert_eq!(returned_hash, file_hash);
    // Completion replaces an unverified peer root with the hashset computed
    // from the verified payload; the stale peer root cannot serve recovery.
    assert!(manifest.aich_hashset_acquired);
    assert_eq!(
        hex::encode(returned_aich_root),
        manifest.aich_root.as_deref().unwrap()
    );
    assert_ne!(returned_aich_root, aich_root);

    let mut aich_recovery_request = Vec::new();
    aich_recovery_request.extend_from_slice(&file_hash.0);
    aich_recovery_request.extend_from_slice(&0u16.to_le_bytes());
    aich_recovery_request.extend_from_slice(&aich_root);
    stream
        .write_all(&super::encode_packet(
            OP_EMULEPROT,
            OP_AICHREQUEST,
            &aich_recovery_request,
        ))
        .await
        .unwrap();
    let aich_recovery_failure = read_packet(&mut stream).await;
    assert_eq!(aich_recovery_failure[0], OP_EMULEPROT);
    assert_eq!(aich_recovery_failure[5], super::OP_AICHANSWER);
    let aich_recovery_answer =
        super::decode_aich_recovery_answer_payload(&aich_recovery_failure[6..]).unwrap();
    assert_eq!(aich_recovery_answer.file_hash, file_hash);
    assert_eq!(aich_recovery_answer.part, None);

    // Stock ignores the retired PeerCache extension opcodes. Sending every
    // variant before a request/reply proves the listener keeps the session.
    for (opcode, payload) in [
        (OP_PEERCACHE_QUERY, &[0x01, 0x02][..]),
        (OP_PEERCACHE_ANSWER, &[0x03][..]),
        (OP_PEERCACHE_ACK, &[][..]),
    ] {
        stream
            .write_all(&super::encode_packet(OP_EMULEPROT, opcode, payload))
            .await
            .unwrap();
    }

    // Stock tolerates unknown opcodes inside recognized peer protocols after
    // HELLO. A following request/reply proves the listener did not close the
    // established session, while transport framing validation remains active.
    stream
        .write_all(&super::encode_packet(OP_EDONKEYPROT, 0xF1, &[0x01]))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(OP_EMULEPROT, 0xF2, &[0x02]))
        .await
        .unwrap();

    stream
        .write_all(&super::encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
        .await
        .unwrap();
    let public_ip_answer = read_packet(&mut stream).await;
    assert_eq!(public_ip_answer[0], OP_EMULEPROT);
    assert_eq!(public_ip_answer[5], OP_PUBLICIP_ANSWER);
    assert_eq!(
        super::decode_public_ip_answer_payload(&public_ip_answer[6..]).unwrap(),
        test_bind_ip()
    );

    stream
        .write_all(&super::encode_packet(OP_EMULEPROT, OP_PORTTEST, &[]))
        .await
        .unwrap();
    let port_test_answer = read_packet(&mut stream).await;
    assert_eq!(port_test_answer[0], OP_EDONKEYPROT);
    assert_eq!(port_test_answer[5], OP_PORTTEST);
    assert_eq!(&port_test_answer[6..], &[0x12]);

    assert!(port_test_registry.acknowledge_udp_probe());
    let port_test_result = read_packet(&mut stream).await;
    assert_eq!(port_test_result[0], OP_EDONKEYPROT);
    assert_eq!(port_test_result[5], OP_PORTTEST);
    assert_eq!(&port_test_result[6..], b"1");
    assert!(!port_test_registry.acknowledge_udp_probe());

    stream
        .write_all(&super::encode_packet(
            OP_EMULEPROT,
            OP_KAD_FWTCPCHECK_ACK,
            &[],
        ))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(OP_EMULEPROT, OP_BUDDYPING, &[]))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(OP_EMULEPROT, OP_BUDDYPONG, &[]))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(OP_EDONKEYPROT, OP_OUTOFPARTREQS, &[]))
        .await
        .unwrap();
    let mut client_id_change_payload = Vec::new();
    client_id_change_payload.extend_from_slice(&changed_low_id.to_le_bytes());
    client_id_change_payload.extend_from_slice(&standby_server.ip().octets());
    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_CHANGE_CLIENT_ID,
            &client_id_change_payload,
        ))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(
            OP_EMULEPROT,
            OP_REQUESTPREVIEW,
            &file_hash.0,
        ))
        .await
        .unwrap();
    let mut preview_answer_payload = file_hash.0.to_vec();
    preview_answer_payload.push(1);
    preview_answer_payload.extend_from_slice(&3u32.to_le_bytes());
    preview_answer_payload.extend_from_slice(b"png");
    stream
        .write_all(&super::encode_packet(
            OP_EMULEPROT,
            OP_PREVIEWANSWER,
            &preview_answer_payload,
        ))
        .await
        .unwrap();
    let mut kad_callback_payload = Vec::new();
    kad_callback_payload.extend_from_slice(&[0x45; 16]);
    kad_callback_payload.extend_from_slice(&file_hash.0);
    kad_callback_payload.extend_from_slice(&u32::from_be_bytes([127, 0, 0, 1]).to_le_bytes());
    kad_callback_payload.extend_from_slice(&4662u16.to_le_bytes());
    stream
        .write_all(&super::encode_packet(
            OP_EMULEPROT,
            OP_CALLBACK,
            &kad_callback_payload,
        ))
        .await
        .unwrap();
    let mut reask_callback_payload = Vec::new();
    reask_callback_payload.extend_from_slice(&u32::from_be_bytes([127, 0, 0, 1]).to_le_bytes());
    reask_callback_payload.extend_from_slice(&4672u16.to_le_bytes());
    reask_callback_payload.extend_from_slice(&file_hash.0);
    reask_callback_payload.extend_from_slice(&1u16.to_le_bytes());
    stream
        .write_all(&super::encode_packet(
            OP_EMULEPROT,
            OP_REASKCALLBACKTCP,
            &reask_callback_payload,
        ))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(
            OP_EMULEPROT,
            OP_CHATCAPTCHAREQ,
            &[0, 0x42, 0x4D],
        ))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(OP_EMULEPROT, OP_CHATCAPTCHARES, &[1]))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(OP_EDONKEYPROT, OP_CHANGE_SLOT, &[]))
        .await
        .unwrap();
    let mut message_payload = Vec::new();
    message_payload.extend_from_slice(&5u16.to_le_bytes());
    message_payload.extend_from_slice(b"hello");
    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_MESSAGE,
            &message_payload,
        ))
        .await
        .unwrap();
    use crate::ed2k_tcp::codec::shared_browse::{
        PeerBrowseEncoding, PeerBrowseFile, decode_browse_dirs, decode_browse_files,
        encode_browse_dir_request, encode_browse_dirs, encode_browse_files, split_browse_directory,
    };
    let library = root.join("private-library");
    std::fs::create_dir_all(&library).unwrap();
    let share = library.join("résumé.bin");
    std::fs::write(&share, b"shared browse fixture").unwrap();
    let local = transfer_runtime
        .ingest_local_file(&share, "résumé.bin")
        .await
        .unwrap();
    crate::ed2k_transfer::test_support::admit_local_share(&transfer_runtime, &library, &share)
        .await;
    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_ASKSHAREDFILES,
            &[],
        ))
        .await
        .unwrap();
    let shared_files_answer = read_packet(&mut stream).await;
    assert_eq!(shared_files_answer[0], OP_EDONKEYPROT);
    assert_eq!(shared_files_answer[5], OP_ASKSHAREDFILESANSWER);
    let shared_files =
        decode_browse_files(&shared_files_answer[6..], Ed2kStringEncoding::Utf8, 8).unwrap();
    let local_hash = local.file_hash.parse().unwrap();
    assert!(
        shared_files
            .iter()
            .any(|file| file.file_hash == local_hash && file.display_name == "résumé.bin")
    );
    assert!(
        !shared_files
            .iter()
            .any(|file| file.display_name.contains("private-library"))
    );

    stream
        .write_all(&super::encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDDIRS, &[]))
        .await
        .unwrap();
    let dirs = read_packet(&mut stream).await;
    assert_eq!(dirs[5], OP_ASKSHAREDDIRSANS);
    let labels = decode_browse_dirs(&dirs[6..], 8).unwrap();
    let label = labels
        .iter()
        .find(|label| label.starts_with(b"Shared "))
        .unwrap();
    stream
        .write_all(&encode_browse_dir_request(label).unwrap())
        .await
        .unwrap();
    let dir_reply = read_packet(&mut stream).await;
    assert_eq!(dir_reply[5], OP_ASKSHAREDFILESDIRANS);
    let (echo, files) = split_browse_directory(&dir_reply[6..]).unwrap();
    assert_eq!(echo, label);
    assert!(
        decode_browse_files(files, Ed2kStringEncoding::Utf8, 8)
            .unwrap()
            .iter()
            .any(|file| file.file_hash == local_hash)
    );

    // The same established connection can be browsed in the reverse direction.
    let registry = transfer_runtime.peer_browse_registry();
    let advertised_peer = SocketAddr::new(peer_addr.ip(), peer_identity.tcp_port);
    let started = registry
        .start(Some(peer_identity.user_hash), advertised_peer)
        .unwrap();
    let request = read_packet(&mut stream).await;
    assert_eq!(request[5], OP_ASKSHAREDDIRS);
    let remote_label = b"Music".to_vec();
    stream
        .write_all(&encode_browse_dirs(std::slice::from_ref(&remote_label)).unwrap())
        .await
        .unwrap();
    let request = read_packet(&mut stream).await;
    assert_eq!(request[5], OP_ASKSHAREDFILESDIR);
    assert_eq!(
        split_browse_directory(&request[6..]).unwrap().0,
        remote_label
    );
    let remote_file = PeerBrowseFile {
        file_hash,
        display_name: "peer-only.bin".into(),
        file_size: 42,
        metadata: None,
    };
    stream
        .write_all(
            &encode_browse_files(
                std::slice::from_ref(&remote_file),
                Some(&remote_label),
                PeerBrowseEncoding {
                    strings: Ed2kStringEncoding::Utf8,
                    compact_tags: true,
                    integer_media_length: true,
                    numeric_media_tags: false,
                    emule_family: true,
                    supports_large_files: true,
                    local_endpoint: None,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let page = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let page = registry.page(started.search_id, 0, 8).unwrap();
            if page.status == crate::ed2k_tcp::PeerBrowseStatus::Complete {
                break page;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(page.files[0].file, remote_file);

    transfer_runtime
        .set_shared_files_visibility(emulebb_settings::product::SharedFilesVisibility::Off);
    stream
        .write_all(&super::encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDDIRS, &[]))
        .await
        .unwrap();
    let shared_dirs_denied = read_packet(&mut stream).await;
    assert_eq!(shared_dirs_denied[0], OP_EDONKEYPROT);
    assert_eq!(shared_dirs_denied[5], OP_ASKSHAREDDENIEDANS);

    let mut dir_request = Vec::new();
    dir_request.extend_from_slice(&5u16.to_le_bytes());
    dir_request.extend_from_slice(b"Music");
    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_ASKSHAREDFILESDIR,
            &dir_request,
        ))
        .await
        .unwrap();
    let shared_dir_denied = read_packet(&mut stream).await;
    assert_eq!(shared_dir_denied[0], OP_EDONKEYPROT);
    assert_eq!(shared_dir_denied[5], OP_ASKSHAREDDENIEDANS);

    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_QUEUERANK,
            &123u32.to_le_bytes(),
        ))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_queue_ranking(7))
        .await
        .unwrap();

    stream
        .write_all(&super::encode_start_upload_req(&file_hash))
        .await
        .unwrap();
    let accept_upload =
        read_until_opcode(&mut stream, OP_EDONKEYPROT, super::OP_ACCEPTUPLOADREQ).await;
    assert_eq!(accept_upload.len(), 6);
    let uploads = transfer_runtime.upload_queue_snapshot().await;
    let upload = uploads
        .iter()
        .find(|entry| entry.user_hash == Some(peer_identity.user_hash))
        .expect("listener queued the established peer");
    assert_eq!(upload.client_id, Some(changed_low_id));

    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_END_OF_DOWNLOAD,
            &[],
        ))
        .await
        .unwrap();
    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_END_OF_DOWNLOAD,
            &file_hash.0,
        ))
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_source_exchange_excludes_requester_and_returns_same_address_peer() {
    let payload = b"source exchange requester identity".repeat(512);
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let root = unique_test_dir("ed2k-listener-sx-self-exclude");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "sx-exclude.txt".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();
    transfer_runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    transfer_runtime
        .store_piece_data(job.token, 0, &payload)
        .await
        .unwrap();

    let requester_ip = test_bind_ip();
    let other_ip = Ipv4Addr::new(10, 20, 30, 41);
    let requester_hash = [0x41; 16];
    let requester_port = 4662;
    for (ip, tcp_port, user_hash, connect_options) in [
        (requester_ip, requester_port, Some(requester_hash), 0x01),
        (requester_ip, 5001, Some([0x71; 16]), 0x01),
        (other_ip, 4662, Some([0x62; 16]), 0x07),
        (other_ip, 5002, None, 0x01),
    ] {
        transfer_runtime
            .remember_source(
                job.token,
                Ed2kSourceHint {
                    ip: ip.to_string(),
                    tcp_port,
                    user_hash: user_hash.map(hex::encode),
                    connect_options: Some(connect_options),
                    file_comment: String::new(),
                    file_rating: 0,
                },
            )
            .await
            .unwrap();
    }
    // A live observation can identify the requester on an otherwise anonymous route.
    transfer_runtime.note_download_source_bytes_at(
        job.token,
        SocketAddr::from((other_ip, 5002)),
        Some(requester_hash),
        Some(0x01),
        1,
        std::time::Instant::now(),
    );

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let dht = test_dht().await;
    let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let secure_ident = listener_secure_ident();
    let hello_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x31; 16],
        client_id: 0x1357_2468,
        tcp_port: 41011,
        udp_port: 41010,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    };
    let server = spawn_single_listener_connection(
        listener,
        dht,
        server_state,
        kad_firewall,
        secure_ident,
        Arc::clone(&transfer_runtime),
        hello_identity,
    );

    let peer_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: requester_hash,
        client_id: u32::from_le_bytes(requester_ip.octets()),
        tcp_port: requester_port,
        udp_port: 4672,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    };
    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_identity).await;

    stream
        .write_all(&super::encode_request_sources2(&file_hash))
        .await
        .unwrap();
    let source_answer =
        read_until_opcode(&mut stream, OP_EMULEPROT, super::OP_ANSWERSOURCES2).await;
    let (returned_hash, sources) =
        crate::ed2k_tcp::codec::decode_answer_sources2_payload(&source_answer[6..]).unwrap();
    assert_eq!(returned_hash, file_hash);
    assert_eq!(sources.len(), 2);
    assert!(sources.iter().all(|source| source.low_client_id.is_none()));
    for (ip, port, hash, options) in [
        (requester_ip, 5001, [0x71; 16], 0x01),
        (other_ip, 4662, [0x62; 16], 0x07),
    ] {
        assert!(sources.iter().any(|source| {
            source.ip == ip.octets()
                && source.tcp_port == port
                && source.user_hash == Some(hash)
                && source.connect_options == Some(options)
        }));
    }

    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_END_OF_DOWNLOAD,
            &file_hash.0,
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_source_exchange_preserves_live_source_connect_options() {
    let payload = b"source exchange live crypt options".repeat(512);
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let root = unique_test_dir("ed2k-listener-sx-live-connect-options");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "sx-live-options.txt".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();
    transfer_runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    transfer_runtime
        .store_piece_data(job.token, 0, &payload)
        .await
        .unwrap();

    let advertised_source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 42)), 4662);
    transfer_runtime.note_download_source_bytes_at(
        job.token,
        advertised_source,
        Some([0x63; 16]),
        Some(0x03),
        1,
        std::time::Instant::now(),
    );

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let dht = test_dht().await;
    let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let secure_ident = listener_secure_ident();
    let hello_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x31; 16],
        client_id: 0x1357_2468,
        tcp_port: 41011,
        udp_port: 41010,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    };
    let server = spawn_single_listener_connection(
        listener,
        dht,
        server_state,
        kad_firewall,
        secure_ident,
        Arc::clone(&transfer_runtime),
        hello_identity,
    );

    let peer_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x41; 16],
        client_id: 0x2468_1357,
        tcp_port: 4662,
        udp_port: 4672,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    };
    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_identity).await;

    stream
        .write_all(&super::encode_request_sources2(&file_hash))
        .await
        .unwrap();
    let source_answer =
        read_until_opcode(&mut stream, OP_EMULEPROT, super::OP_ANSWERSOURCES2).await;
    assert_eq!(&source_answer[7..23], &file_hash.0);
    assert_eq!(
        u16::from_le_bytes([source_answer[23], source_answer[24]]),
        1
    );
    assert_eq!(&source_answer[25..29], &[42, 30, 20, 10]);
    assert_eq!(&source_answer[37..53], &[0x63; 16]);
    assert_eq!(source_answer[53], 0x03);

    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_END_OF_DOWNLOAD,
            &file_hash.0,
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_source_exchange_returns_only_parts_useful_to_requester() {
    let payload = b"source exchange requester part filtering".repeat(512);
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let root = unique_test_dir("ed2k-listener-sx-requester-parts");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "sx-requester-parts.txt".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();
    transfer_runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    transfer_runtime
        .store_piece_data(job.token, 0, &payload)
        .await
        .unwrap();

    let helpful = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 44)), 4662);
    let useless = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 45)), 4663);
    transfer_runtime.note_download_source_part_bitmap(
        job.token,
        helpful,
        Some([0x64; 16]),
        Some(0x07),
        vec![true],
    );
    transfer_runtime.note_download_source_part_bitmap(
        job.token,
        useless,
        Some([0x65; 16]),
        Some(0x03),
        vec![false],
    );
    // A stale persisted copy of the same endpoint has no bitmap. It must not
    // bypass the more authoritative live-state usefulness decision.
    transfer_runtime
        .remember_source(
            job.token,
            Ed2kSourceHint {
                ip: "10.20.30.45".to_string(),
                tcp_port: 4663,
                user_hash: Some(hex::encode([0x65; 16])),
                connect_options: Some(0x03),
                file_comment: String::new(),
                file_rating: 0,
            },
        )
        .await
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        Arc::clone(&transfer_runtime),
        listener_hello_identity(),
    );
    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_hello_identity()).await;

    // The requester lacks the file's only part and reports seven complete
    // sources. This is the stock extended-request shape following the hash.
    let mut request_filename = file_hash.0.to_vec();
    request_filename.extend_from_slice(&1u16.to_le_bytes());
    request_filename.push(0); // requester does not have part 0
    request_filename.extend_from_slice(&7u16.to_le_bytes());
    stream
        .write_all(&encode_packet(
            OP_EDONKEYPROT,
            OP_REQUESTFILENAME,
            &request_filename,
        ))
        .await
        .unwrap();
    let _ = read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_REQFILENAMEANSWER).await;

    stream
        .write_all(&encode_request_sources2(&file_hash))
        .await
        .unwrap();
    let source_answer = read_until_opcode(&mut stream, OP_EMULEPROT, OP_ANSWERSOURCES2).await;
    assert_eq!(
        u16::from_le_bytes([source_answer[23], source_answer[24]]),
        1,
        "the source with an empty bitmap must be filtered"
    );
    assert_eq!(&source_answer[25..29], &[44, 30, 20, 10]);
    assert_eq!(source_answer[53], 0x07);

    stream
        .write_all(&encode_packet(
            OP_EDONKEYPROT,
            OP_END_OF_DOWNLOAD,
            &file_hash.0,
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn listener_multipacket_ext2_source_only_returns_identifier_answer() {
    let hello_identity = listener_hello_identity();
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-listener-ext2-source-only-ack",
        hello_identity,
        [0x3C; 16],
        0x1122_3344,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file(
            "source-only-ext2.txt",
            b"source-only multipacket ext2 request".repeat(512),
        )
        .await;
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime.transfer_runtime,
        file.file_hash,
        "source-only-ext2.txt".into(),
        file.payload.len() as u64,
    );
    runtime.transfer_runtime.ensure_job(&job).await.unwrap();
    runtime
        .transfer_runtime
        .remember_source(
            job.token,
            Ed2kSourceHint {
                ip: "10.20.30.43".to_string(),
                tcp_port: 4662,
                user_hash: Some(hex::encode([0x64; 16])),
                connect_options: Some(0x05),
                file_comment: String::new(),
                file_rating: 0,
            },
        )
        .await
        .unwrap();

    let server = runtime.spawn_listener_connections(1);
    let mut stream =
        connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;
    let manifest = runtime.transfer_runtime.manifest(job.token).await.unwrap();
    let identifier = Ed2kFileIdentifier::from_manifest(&manifest).unwrap();
    let mut payload = Vec::new();
    identifier.encode_into(&mut payload);
    payload.push(OP_REQUESTSOURCES2);
    payload.extend_from_slice(&encode_request_sources2_subpayload());
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_MULTIPACKET_EXT2, &payload))
        .await
        .unwrap();

    let source_answer = read_until_opcode(&mut stream, OP_EMULEPROT, OP_ANSWERSOURCES2).await;
    assert_eq!(&source_answer[7..23], &file.file_hash.0);
    assert_eq!(
        u16::from_le_bytes([source_answer[23], source_answer[24]]),
        1
    );
    assert_eq!(&source_answer[25..29], &[43, 30, 20, 10]);
    assert_eq!(source_answer[53], 0x05);

    let ext2_answer = read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKETANSWER_EXT2).await;
    let (returned_identifier, remaining) = Ed2kFileIdentifier::decode(&ext2_answer[6..]).unwrap();
    assert_eq!(returned_identifier.file_hash, file.file_hash);
    assert!(remaining.is_empty());

    stream
        .write_all(&super::encode_packet(
            OP_EDONKEYPROT,
            OP_END_OF_DOWNLOAD,
            &file.file_hash.0,
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}
