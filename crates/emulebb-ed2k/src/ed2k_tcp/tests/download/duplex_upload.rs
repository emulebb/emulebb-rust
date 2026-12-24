use super::*;

#[tokio::test]
async fn outbound_download_connection_serves_file_description_and_cancels_upload_without_closing() {
    let root = unique_test_dir("ed2k-outbound-duplex-upload");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let standby_server: std::net::SocketAddrV4 = "203.0.113.9:4661".parse().unwrap();
    let changed_low_id = 0x0012_3456_u32;
    transfer_runtime.replace_known_server_endpoints([standby_server]);

    let download_payload = vec![0x5A; 32_768];
    let download_hash = Ed2kHash::from_bytes(Md4::digest(&download_payload).into());
    let download_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        download_hash,
        "download.epub".to_string(),
        download_payload.len() as u64,
    );
    transfer_runtime
        .ensure_job(&download_hash_job)
        .await
        .unwrap();

    let upload_payload = vec![0x71; 4096];
    let upload_hash = Ed2kHash::from_bytes(Md4::digest(&upload_payload).into());
    let upload_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        upload_hash,
        "upload.txt".to_string(),
        upload_payload.len() as u64,
    );
    transfer_runtime.ensure_job(&upload_hash_job).await.unwrap();
    transfer_runtime
        .store_md4_hashset(upload_hash_job.token, Vec::new())
        .await
        .unwrap();
    transfer_runtime
        .store_piece_data(upload_hash_job.token, 0, &upload_payload)
        .await
        .unwrap();
    transfer_runtime
        .update_library_file_metadata(
            &upload_hash.to_string(),
            None,
            Some(("locally verified", 4)),
        )
        .await
        .unwrap()
        .expect("upload file metadata is present");

    let cases = seed_hashset_cases(&transfer_runtime).await;
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let payload_for_server = download_payload.clone();
    let runtime_for_server = Arc::clone(&transfer_runtime);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let hello = read_packet(&mut stream).await;
        assert_eq!((hello[0], hello[5]), (OP_EDONKEYPROT, OP_HELLO));
        stream
            .write_all(&encode_hello_answer(&Ed2kHelloIdentity {
                advertisement: Default::default(),
                user_hash: [0x42; 16],
                client_id: 0x5912_0559,
                tcp_port: peer_addr.port(),
                udp_port: 0,
                server_ip: 0,
                server_port: 0,
                connect_options: emule_connect_options(false),
                direct_udp_callback: false,
            }))
            .await
            .unwrap();

        let secure_ident_probe = read_packet(&mut stream).await;
        assert_eq!(
            (secure_ident_probe[0], secure_ident_probe[5]),
            (OP_EMULEPROT, OP_SECIDENTSTATE)
        );
        let startup_request = read_packet(&mut stream).await;
        assert_startup_multipacket_ext2(
            startup_request[0],
            startup_request[5],
            &startup_request[6..],
            &download_hash,
            payload_for_server.len() as u64,
            false,
        );
        stream
            .write_all(&encode_startup_multipacket_ext2_answer(
                &download_hash,
                payload_for_server.len() as u64,
                "download.epub",
                false,
            ))
            .await
            .unwrap();
        stream
            .write_all(&encode_packet(
                OP_EDONKEYPROT,
                super::OP_CHANGE_CLIENT_ID,
                &[changed_low_id.to_le_bytes(), standby_server.ip().octets()].concat(),
            ))
            .await
            .unwrap();
        stream
            .write_all(&encode_start_upload_req(&upload_hash))
            .await
            .unwrap();

        let mut saw_upload_accept = false;
        let mut saw_download_start = false;
        let mut saw_file_description = false;
        while !saw_upload_accept || !saw_download_start {
            let packet = read_packet(&mut stream).await;
            match (packet[0], packet[5]) {
                (OP_EDONKEYPROT, super::OP_ACCEPTUPLOADREQ) => {
                    assert!(saw_file_description);
                    saw_upload_accept = true;
                }
                (OP_EMULEPROT, OP_FILEDESC) => {
                    assert!(!saw_file_description);
                    let description = decode_file_description_payload(
                        &packet[6..],
                        crate::ed2k_string::Ed2kStringEncoding::Utf8,
                    )
                    .unwrap();
                    assert_eq!(
                        (description.rating, description.comment.as_str()),
                        (4, "locally verified")
                    );
                    saw_file_description = true;
                }
                (OP_EDONKEYPROT, super::OP_STARTUPLOADREQ) => {
                    assert_eq!(&packet[6..22], &download_hash.0);
                    saw_download_start = true;
                }
                pair => panic!("unexpected duplex startup packet {pair:?}"),
            }
        }
        // Reasking on the same upload must not repeat the description.
        request_upload_file(&mut stream, &upload_hash).await;
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ));

        runtime_for_server
            .update_library_file_metadata(&upload_hash.to_string(), None, Some(("updated", 4)))
            .await
            .unwrap()
            .unwrap();
        let size = upload_payload.len() as u64;
        stream
            .write_all(&encode_multipacket_ext2_request(
                &Ed2kFileIdentifier {
                    file_hash: upload_hash,
                    file_size: Some(size),
                    aich_root: None,
                },
                size,
                FILENAME_EXTENSION_V2,
                std::iter::empty(),
                PeerSourceExchangeRequest::None,
            ))
            .await
            .unwrap();
        let answer = read_packet(&mut stream).await;
        assert_eq!(
            (answer[0], answer[5]),
            (OP_EMULEPROT, OP_MULTIPACKETANSWER_EXT2)
        );
        // The status reply must arrive before any untagged description.
        stream
            .write_all(&encode_packet(
                OP_EDONKEYPROT,
                OP_SETREQFILEID,
                &upload_hash.0,
            ))
            .await
            .unwrap();
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_FILESTATUS));
        assert_eq!(&reply[6..22], &upload_hash.0);

        // ListenSocket.cpp (0.72a) sends the dirty description at upload
        // startup before serving a renewed grant, even for a bundled filename.
        request_upload_file(&mut stream, &upload_hash).await;
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EMULEPROT, OP_FILEDESC));
        let changed = decode_file_description_payload(
            &reply[6..],
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
        )
        .unwrap();
        assert_eq!((changed.rating, changed.comment.as_str()), (4, "updated"));
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ));

        // The withdrawal probe selects another file with SETREQFILEID.
        // Switching back is a fresh description, unlike the same-file reask.
        check_unavailable_hashsets(&runtime_for_server, &mut stream, &cases).await;
        check_hashset_cases(&mut stream, &cases).await;
        let uploads = runtime_for_server.upload_queue_snapshot().await;
        let upload = uploads
            .iter()
            .find(|entry| entry.user_hash == Some([0x42; 16]))
            .expect("outbound session queued the established peer");
        assert_eq!(upload.client_id, Some(changed_low_id));

        request_upload_file(&mut stream, &upload_hash).await;
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EMULEPROT, OP_FILEDESC));
        let reselected = decode_file_description_payload(
            &reply[6..],
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
        )
        .unwrap();
        assert_eq!(
            (reselected.rating, reselected.comment.as_str()),
            (4, "updated")
        );
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ));

        stream
            .write_all(&encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]))
            .await
            .unwrap();
        stream.write_all(&encode_accept_upload_req()).await.unwrap();

        let request_parts = read_packet(&mut stream).await;
        assert_eq!(
            (request_parts[0], request_parts[5]),
            (OP_EDONKEYPROT, super::OP_REQUESTPARTS)
        );
        let (requested_hash, ranges) =
            decode_request_parts_payload(&request_parts[6..], false).unwrap();
        assert_eq!(requested_hash, download_hash);
        assert_eq!(ranges, vec![(0, payload_for_server.len() as u64)]);
        stream
            .write_all(
                &encode_sending_part(
                    &download_hash,
                    0,
                    payload_for_server.len() as u64,
                    &payload_for_server,
                    false,
                )
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let result = download_file_from_peer_test!(
        test_bind_ip(),
        &Ed2kFoundSource {
            file_hash: download_hash,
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
        "download.epub".to_string(),
        download_payload.len() as u64,
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);
    assert!(
        transfer_runtime
            .manifest(download_hash_job.token)
            .await
            .unwrap()
            .completed
    );
    server.await.unwrap();
}
