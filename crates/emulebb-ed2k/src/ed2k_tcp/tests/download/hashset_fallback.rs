use super::*;

#[tokio::test]
async fn large_file_download_falls_back_to_upload_request_when_hashset_stalls() {
    run_hashset_stall_case(ED2K_PART_SIZE + 32_768).await;
}

#[tokio::test]
async fn exact_part_size_download_falls_back_to_upload_request_when_hashset_stalls() {
    run_hashset_stall_case(ED2K_PART_SIZE).await;
}

async fn run_hashset_stall_case(file_size: u64) {
    let root = unique_test_dir("ed2k-hashset-stall-fallback");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5A; file_size as usize];
    let (first_part, remainder) = payload.split_at(ED2K_PART_SIZE as usize);
    let md4_hashset: [[u8; 16]; 2] = [
        Md4::digest(first_part).into(),
        Md4::digest(remainder).into(),
    ];
    let needs_file_status = file_size > ED2K_PART_SIZE;
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(
        Md4::digest(md4_hashset.iter().flatten().copied().collect::<Vec<u8>>()).into(),
    );
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "captured-fallback.iso".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let payload_for_server = payload.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[0], OP_EDONKEYPROT);
        assert_eq!(hello[5], OP_HELLO);

        let hello_answer = encode_hello_answer(&Ed2kHelloIdentity {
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
        stream.write_all(&hello_answer).await.unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(secure_ident_probe[0], OP_EMULEPROT);
        assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);

        stream
            .write_all(&encode_secident_state(
                ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED,
                0x4436_EEAC,
            ))
            .await
            .unwrap();

        let startup_request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2(
            startup_request[0],
            startup_request[5],
            &startup_request[6..],
            &file_hash,
            file_size,
            needs_file_status,
        );

        let startup_answer = encode_startup_multipacket_ext2_answer(
            &file_hash,
            file_size,
            "captured.epub",
            needs_file_status,
        );
        stream.write_all(&startup_answer).await.unwrap();

        let public_key = read_packet(&mut stream).await;
        assert_eq!(public_key[0], OP_EMULEPROT);
        assert_eq!(public_key[5], super::OP_PUBLICKEY);

        let hashset_request = read_packet(&mut stream).await;
        assert_eq!(hashset_request[0], OP_EMULEPROT);
        assert_eq!(hashset_request[5], super::OP_HASHSETREQUEST2);
        let (requested_identifier, request_options) =
            super::decode_hashset_request2(&hashset_request[6..]).unwrap();
        assert_eq!(requested_identifier.file_hash, file_hash);
        assert_eq!(
            requested_identifier.file_size,
            Some(payload_for_server.len() as u64)
        );
        assert!(request_options.request_md4);
        assert!(!request_options.request_aich);

        let start_upload = read_packet(&mut stream).await;
        assert_eq!(start_upload[0], OP_EDONKEYPROT);
        assert_eq!(start_upload[5], super::OP_STARTUPLOADREQ);
        assert_eq!(&start_upload[6..22], &file_hash.0);

        let hashset_answer = super::encode_hashset_answer2(
            &super::Ed2kFileIdentifier {
                file_hash,
                file_size: Some(payload_for_server.len() as u64),
                aich_root: None,
            },
            Some(&md4_hashset),
            None,
        )
        .unwrap();
        stream.write_all(&hashset_answer).await.unwrap();

        let accept = encode_accept_upload_req();
        stream.write_all(&accept).await.unwrap();

        let request_parts = read_packet(&mut stream).await;
        let request_uses_i64 = request_parts[5] == super::OP_REQUESTPARTS_I64;
        if request_uses_i64 {
            assert_eq!(request_parts[0], OP_EMULEPROT);
        } else {
            assert_eq!(request_parts[0], OP_EDONKEYPROT);
            assert_eq!(request_parts[5], super::OP_REQUESTPARTS);
        }
        let (requested_hash, ranges) =
            decode_request_parts_payload(&request_parts[6..], request_uses_i64).unwrap();
        assert_eq!(requested_hash, file_hash);
        assert_eq!(
            ranges,
            vec![(
                0,
                super::ED2K_EMBLOCK_SIZE.min(payload_for_server.len() as u64)
            )]
        );
        let (start, end) = ranges[0];
        let start_index = usize::try_from(start).unwrap();
        let end_index = usize::try_from(end).unwrap();
        let sending_part = encode_sending_part(
            &file_hash,
            start,
            end,
            &payload_for_server[start_index..end_index],
            request_uses_i64,
        )
        .unwrap();
        stream.write_all(&sending_part).await.unwrap();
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
        "captured-fallback.iso".to_string(),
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
    assert_eq!(
        manifest.pieces[0].state,
        crate::ed2k_transfer::Ed2kTransferState::Missing
    );
    assert_eq!(manifest.pieces[0].bytes_written, super::ED2K_EMBLOCK_SIZE);
    server.await.unwrap();
}
