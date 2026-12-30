use super::*;

#[tokio::test]
async fn crossed_hellos_credit_the_known_download_peer() {
    use crate::ed2k_tcp::ED2K_SECURE_IDENT_SIGNATURE_NEEDED;

    let root = unique_test_dir("ed2k-download-crossed-hellos");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = b"sample payload";
    let size = payload.len() as u64;
    let hash = Ed2kHash::from_bytes(Md4::digest(payload).into());
    let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
    let source = test_download_source(hash, listener.local_addr().unwrap().port());
    let peer = Ed2kHelloIdentity {
        tcp_port: source.tcp_port,
        ..peer_hello_identity()
    };
    let local_ident = test_peer_secure_ident();
    let peer_ident = test_peer_secure_ident();
    runtime
        .bind_verified_secure_ident(peer.user_hash, peer_ident.public_key_der())
        .unwrap();

    let serve = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        super::super::protocol::answer_crossed_hellos(
            &mut stream,
            &peer,
            &peer_ident,
            local_ident.public_key_der(),
            ED2K_SECURE_IDENT_SIGNATURE_NEEDED,
        )
        .await;
        answer_startup_metadata(&mut stream, &hash, size, "sample.bin", false).await;
        let (requested, ranges) = accept_upload_and_read_parts_request(&mut stream, false).await;
        assert_eq!(requested, hash);
        assert_eq!(ranges, [(0, size)]);
        stream
            .write_all(&encode_sending_part(&hash, 0, size, payload, false).unwrap())
            .await
            .unwrap();
    };
    let download = download_file_from_peer_test!(
        test_bind_ip(),
        &source,
        test_download_identity(),
        &local_ident,
        &runtime,
        "sample.bin".to_owned(),
        size,
        Duration::from_secs(3),
    );
    let ((), outcome) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(serve, download)
    })
    .await
    .unwrap();
    assert_eq!(outcome.unwrap(), Ed2kPeerDownloadOutcome::Completed);
    assert_eq!(
        runtime
            .peer_credit_by_hash(peer.user_hash)
            .unwrap()
            .map(|credit| credit.downloaded_bytes),
        Some(size)
    );
}

#[tokio::test]
async fn small_file_download_starts_before_peer_secure_ident_key_arrives() {
    run_download_with_delayed_secure_ident([0x42; 16]).await;
}

#[tokio::test]
async fn zero_hash_download_keeps_its_file_and_endpoint_without_a_durable_secure_ident() {
    run_download_with_delayed_secure_ident([0; 16]).await;
}

async fn run_download_with_delayed_secure_ident(peer_hash: [u8; 16]) {
    let root = unique_test_dir("ed2k-small-file-capture");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5A; 2_409_452];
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
    let peer_public_key = Arc::new(
        Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap()).unwrap(),
    );
    let payload_for_server = payload.clone();
    let peer_public_key_for_server = Arc::clone(&peer_public_key);
    let server = tokio::spawn(async move {
        let (mut stream, remote) = listener.accept().await.unwrap();
        let SocketAddr::V4(remote) = remote else {
            unreachable!()
        };

        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[0], OP_EDONKEYPROT);
        assert_eq!(hello[5], OP_HELLO);

        let hello_answer = encode_hello_answer(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: peer_hash,
            client_id: 0x5912_0559,
            tcp_port: peer_addr.port(),
            udp_port: 0,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        });
        stream.write_all(&hello_answer).await.unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(secure_ident_probe[0], OP_EMULEPROT);
        assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);
        let (_, our_challenge) =
            crate::ed2k_tcp::decode_secident_state(&secure_ident_probe[6..]).unwrap();

        let peer_challenge =
            encode_secident_state(ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED, 0x4436_EEAC);
        stream.write_all(&peer_challenge).await.unwrap();

        let startup_request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2(
            startup_request[0],
            startup_request[5],
            &startup_request[6..],
            &file_hash,
            payload_for_server.len() as u64,
            false,
        );

        let public_key = read_packet(&mut stream).await;
        assert_eq!(public_key[0], OP_EMULEPROT);
        assert_eq!(public_key[5], super::OP_PUBLICKEY);
        let our_public_key = crate::ed2k_tcp::decode_public_key_payload(&public_key[6..]).unwrap();

        let peer_public_key_packet = encode_packet(
            OP_EMULEPROT,
            super::OP_PUBLICKEY,
            &peer_public_key_for_server.public_key_payload().unwrap(),
        );
        stream.write_all(&peer_public_key_packet).await.unwrap();

        let signature = read_packet(&mut stream).await;
        assert_eq!(signature[0], OP_EMULEPROT);
        assert_eq!(signature[5], super::OP_SIGNATURE);

        stream
            .write_all(&encode_packet(OP_EMULEPROT, super::OP_SIGNATURE, &[0]))
            .await
            .unwrap();
        let response = peer_public_key_for_server
            .signature_payload_with_challenge_ip(
                &our_public_key,
                our_challenge,
                Some((
                    crate::ed2k_tcp::identity::CRYPT_CIP_REMOTECLIENT,
                    *remote.ip(),
                )),
            )
            .unwrap();
        stream
            .write_all(&encode_packet(OP_EMULEPROT, super::OP_SIGNATURE, &response))
            .await
            .unwrap();

        let filename_answer = encode_startup_multipacket_ext2_answer(
            &file_hash,
            payload_for_server.len() as u64,
            "captured.epub",
            false,
        );
        stream.write_all(&filename_answer).await.unwrap();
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
    assert_eq!(
        transfer_runtime
            .pinned_secure_ident_public_key(peer_hash)
            .unwrap()
            .as_deref(),
        (peer_hash != [0; 16]).then_some(peer_public_key.public_key_der()),
    );
    if peer_hash == [0; 16] {
        assert!(
            transfer_runtime
                .peer_credit_by_hash(peer_hash)
                .unwrap()
                .is_none()
        );
    }

    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    assert!(!manifest.completed);
    server.await.unwrap();
}
