use super::*;
use crate::ed2k_tcp::ED2K_SECURE_IDENT_SIGNATURE_NEEDED;

#[tokio::test]
async fn download_credits_clear_data_and_split_compressed_data_in_wire_units() {
    for transfer in [CreditTransfer::Clear, CreditTransfer::SplitCompressed] {
        assert_small_file_download_credit_bytes(transfer).await;
    }
}

#[tokio::test]
async fn download_credits_full_accepted_clear_overlap_and_stores_only_the_new_tail() {
    assert_small_file_download_credit_bytes(CreditTransfer::ClearOverlap).await;
}

#[tokio::test]
async fn download_throttle_charges_only_the_saved_prefix_on_disconnect() {
    assert_small_file_download_credit_bytes(CreditTransfer::ClearPrefix).await;
}

enum CreditTransfer {
    Clear,
    ClearPrefix,
    ClearOverlap,
    SplitCompressed,
}

async fn assert_small_file_download_credit_bytes(transfer: CreditTransfer) {
    let use_compression = matches!(transfer, CreditTransfer::SplitCompressed);
    let partial = matches!(transfer, CreditTransfer::ClearPrefix);
    let root = unique_test_dir("ed2k-small-file-split-compressedpart");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let payload = vec![0x5A; 8 * 1024];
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
    let peer_public_key = test_peer_secure_ident();
    // Test a fresh peer on the clear route and a persisted pin on the compressed route.
    if use_compression {
        assert!(
            transfer_runtime
                .bind_verified_secure_ident([0x42; 16], peer_public_key.public_key_der())
                .unwrap()
                .accepted()
        );
    }
    let local_ident = test_peer_secure_ident();
    let local_public_key = local_ident.public_key_der().to_vec();
    let payload_for_server = payload.clone();
    // One byte occupies one second of the shared cursor. The first actual
    // payload is admitted immediately, even for a highly compressed block.
    transfer_runtime.apply_download_limit(1).await;
    let budget = Arc::clone(&transfer_runtime);
    let before = std::time::Instant::now();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let (state, challenge) =
            start_plain_download_session(&mut stream, peer_addr, &peer_public_key).await;
        if use_compression {
            assert_eq!(state, ED2K_SECURE_IDENT_SIGNATURE_NEEDED);
        } else {
            assert_eq!(state, ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED);
            stream
                .write_all(&encode_packet(
                    OP_EMULEPROT,
                    OP_PUBLICKEY,
                    &peer_public_key.public_key_payload().unwrap(),
                ))
                .await
                .unwrap();
        }
        stream
            .write_all(&encode_packet(
                OP_EMULEPROT,
                OP_SIGNATURE,
                &peer_public_key
                    .signature_payload_with_challenge_ip(&local_public_key, challenge, None)
                    .unwrap(),
            ))
            .await
            .unwrap();
        answer_startup_metadata(
            &mut stream,
            &file_hash,
            payload_for_server.len() as u64,
            "captured.epub",
            false,
        )
        .await;
        let (requested_hash, ranges) =
            accept_upload_and_read_parts_request(&mut stream, false).await;
        assert_eq!(requested_hash, file_hash);
        assert_eq!(ranges, vec![(0, payload_for_server.len() as u64)]);

        // The request proves HELLO, SecureIdent, metadata and the grant have
        // all been processed. Probe from before the exchange so time spent
        // in the handshake cannot conceal even an expired reservation.
        let startup = budget.reserve_download_payload_budget_at(1, before).await;
        assert_eq!(startup.delay, Duration::ZERO);
        budget.apply_download_limit(1).await; // Discard just the probe.

        if partial || matches!(transfer, CreditTransfer::ClearOverlap) {
            let first_end = payload_for_server.len() / 2;
            let overlap_start = first_end / 2;
            let first = encode_sending_part(
                &file_hash,
                0,
                first_end as u64,
                &payload_for_server[..first_end],
                false,
            )
            .unwrap();
            stream.write_all(&first).await.unwrap();
            if partial {
                return first_end as u64;
            }
            // A fully duplicate fragment remains ineligible for credit.
            stream.write_all(&first).await.unwrap();
            let overlap = encode_sending_part(
                &file_hash,
                overlap_start as u64,
                payload_for_server.len() as u64,
                &payload_for_server[overlap_start..],
                false,
            )
            .unwrap();
            stream.write_all(&overlap).await.unwrap();
            return (first_end + payload_for_server.len() - overlap_start) as u64;
        }
        if !use_compression {
            let packet = encode_sending_part(
                &file_hash,
                0,
                payload_for_server.len() as u64,
                &payload_for_server,
                false,
            )
            .unwrap();
            stream.write_all(&packet).await.unwrap();
            return payload_for_server.len() as u64;
        }
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&payload_for_server).unwrap();
        let compressed = encoder.finish().unwrap();
        let split_at = compressed.len() - 4; // Send the zlib checksum on its own.

        let first_fragment = super::encode_compressed_part_fragment(
            &file_hash,
            0,
            compressed.len(),
            &compressed[..split_at],
            false,
        )
        .unwrap();
        stream.write_all(&first_fragment).await.unwrap();

        let second_fragment = super::encode_compressed_part_fragment(
            &file_hash,
            0,
            compressed.len(),
            &compressed[split_at..],
            false,
        )
        .unwrap();
        stream.write_all(&second_fragment).await.unwrap();
        compressed.len() as u64
    });

    let download = download_file_from_peer_test!(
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
        &local_ident,
        &transfer_runtime,
        "captured.epub".to_string(),
        payload.len() as u64,
        Duration::from_secs(3),
    );
    let result = tokio::time::timeout(Duration::from_secs(5), download)
        .await
        .expect("an earlier frame consumed the download budget")
        .unwrap();
    let after = std::time::Instant::now();
    let expected_credit = server.await.unwrap();
    let saved = if partial {
        payload.len() / 2
    } else {
        payload.len()
    } as u64;
    // The first debit occurred somewhere between these two real instants.
    // Probe at the original instant so the result includes the full debit.
    // Even a six-byte frame header costs more than the entire test window.
    let debit = transfer_runtime
        .reserve_download_payload_budget_at(1, before)
        .await
        .delay;
    let expected = Duration::from_secs(saved);
    assert!(
        (expected..=expected + after.duration_since(before)).contains(&debit),
        "expected {saved} payload bytes, observed {debit:?} of cursor debt"
    );

    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    if partial {
        assert_eq!(result, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
        assert!(!manifest.completed);
        assert_eq!(manifest.pieces[0].bytes_written, saved);
    } else {
        assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);
        assert!(manifest.completed);
        assert_eq!(
            manifest.verified_ranges,
            [crate::ed2k_transfer::Ed2kSharedRange {
                start: 0,
                end: saved
            }]
        );
    }
    transfer_runtime.flush_parked_credit().await;
    let database = emulebb_metadata::MetadataStore::open(root.join("metadata.sqlite")).unwrap();
    assert_eq!(
        database
            .peer_credit_by_hash(&hex::encode([0x42; 16]))
            .unwrap()
            .unwrap()
            .downloaded_bytes,
        expected_credit,
    );
}

#[tokio::test]
async fn small_file_download_accepts_obfuscated_packed_startup_and_compressed_part_frames() {
    let root = unique_test_dir("ed2k-small-file-obfuscated-packed-compressedpart");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5A; 8 * 1024];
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
    let peer_user_hash = [0x42; 16];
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
            payload_for_server.len() as u64,
            false,
        );

        let filename_answer = encode_startup_multipacket_ext2_answer(
            &file_hash,
            payload_for_server.len() as u64,
            "captured.epub",
            false,
        );
        transport.write_all(&filename_answer).await.unwrap();

        let start_upload = transport.read_packet().await.unwrap().unwrap();
        assert_eq!(start_upload.protocol, OP_EDONKEYPROT);
        assert_eq!(start_upload.opcode, super::OP_STARTUPLOADREQ);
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

        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&payload_for_server).unwrap();
        let compressed = encoder.finish().unwrap();
        let split_at = (compressed.len() / 2).max(1);

        let first_fragment = super::encode_compressed_part_fragment(
            &file_hash,
            0,
            compressed.len(),
            &compressed[..split_at],
            false,
        )
        .unwrap();
        transport.write_all(&first_fragment).await.unwrap();

        let second_fragment = super::encode_compressed_part_fragment(
            &file_hash,
            0,
            compressed.len(),
            &compressed[split_at..],
            false,
        )
        .unwrap();
        transport.write_all(&second_fragment).await.unwrap();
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
        "captured.epub".to_string(),
        payload.len() as u64,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);

    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    assert!(manifest.completed);
    server.await.unwrap();
}
