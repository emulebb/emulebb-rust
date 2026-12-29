use super::*;

#[tokio::test]
async fn outbound_download_connection_serves_file_description_and_cancels_upload_without_closing() {
    run_duplex_upload(DuplexCase::Cancel).await;
}

#[tokio::test]
async fn outbound_peer_ban_cannot_be_bypassed_by_an_upload_ask_before_hello() {
    run_duplex_upload(DuplexCase::BeforeHello).await;
}

#[tokio::test]
async fn outbound_peer_ban_interrupts_a_throttled_frame_before_dispatch_can_resume() {
    run_duplex_upload(DuplexCase::PartialFrame).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DuplexCase {
    Cancel,
    BeforeHello,
    PartialFrame,
}

async fn run_duplex_upload(case: DuplexCase) {
    let root = unique_test_dir(match case {
        DuplexCase::Cancel => "ed2k-outbound-duplex-upload",
        DuplexCase::BeforeHello => "ed2k-outbound-pre-hello-ban",
        DuplexCase::PartialFrame => "ed2k-outbound-partial-frame-ban",
    });
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    if case == DuplexCase::PartialFrame {
        transfer_runtime
            .configure_upload_queue(crate::ed2k_transfer::Ed2kUploadQueueConfig {
                upload_limit_bytes_per_sec: 1,
                ..Default::default()
            })
            .await;
    }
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
        if case == DuplexCase::PartialFrame {
            "upload.zip"
        } else {
            "upload.txt"
        }
        .to_string(),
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
        if case == DuplexCase::BeforeHello {
            // The outbound connection was opened without a known peer hash.
            runtime_for_server.ban_client(None, Some([0x42; 16]));
            stream
                .write_all(&encode_start_upload_req(&upload_hash))
                .await
                .unwrap();
            let mut buf = [0; 1];
            let end = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::io::AsyncReadExt::read(&mut stream, &mut buf),
            )
            .await
            .unwrap();
            assert_eq!(end.unwrap(), 0, "pre-HELLO upload received a reply");
            return;
        }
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
        if case == DuplexCase::PartialFrame {
            use tokio::io::AsyncReadExt;
            // An uncompressed file and a one-byte/s budget make the second
            // chunk wait. The first chunk proves the socket is mid-frame.
            let request = encode_request_parts_batch(&upload_hash, &[(0, 4096)]).unwrap();
            stream.write_all(&request).await.unwrap();
            let mut header = [0; 6];
            stream.read_exact(&mut header).await.unwrap();
            let size = u32::from_le_bytes(header[1..5].try_into().unwrap()) as usize + 5;
            assert!(size > 536);
            let rows = runtime_for_server.upload_queue_snapshot().await;
            let row = rows
                .iter()
                .find(|row| row.user_hash == Some([0x42; 16]))
                .unwrap();
            let ban = runtime_for_server
                .change_upload_ban(
                    &row.id.to_string(),
                    false,
                    crate::ban_store::BanScope::Peer,
                    true,
                )
                .await
                .unwrap()
                .unwrap();
            assert!(ban.changed && ban.banned);
            assert_eq!(ban.retired_uploads, 1);
            let mut tail = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut tail))
                .await
                .expect("partial frame retained its socket")
                .unwrap();
            assert!(header.len() + tail.len() < size);
            return;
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

        // The same outbound socket serves a compressed block, then honors
        // the peer's INFO veto before sending the next requested range.
        stream
            .write_all(&encode_request_parts_batch(&upload_hash, &[(0, 2048)]).unwrap())
            .await
            .unwrap();
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EMULEPROT, OP_COMPRESSEDPART));
        let (hash, from, size, bytes) =
            decode_compressed_part_fragment(&packet[6..], false).unwrap();
        assert_eq!((hash, from, size), (upload_hash, 0, bytes.len()));
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::ZlibDecoder::new(bytes), &mut plain).unwrap();
        assert_eq!(plain, upload_payload[..2048]);

        stream.write_all(&compression_info_answer(0)).await.unwrap();
        stream
            .write_all(&encode_request_parts_batch(&upload_hash, &[(2048, 4096)]).unwrap())
            .await
            .unwrap();
        let packet = read_packet(&mut stream).await;
        assert_eq!((packet[0], packet[5]), (OP_EDONKEYPROT, OP_SENDINGPART));
        let (hash, from, to, bytes) = decode_sending_part_payload(&packet[6..], false).unwrap();
        assert_eq!((hash, from, to), (upload_hash, 2048, 4096));
        assert_eq!(bytes, &upload_payload[2048..]);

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
    .await;
    if case == DuplexCase::PartialFrame {
        server.await.unwrap();
        assert!(!matches!(result, Ok(Ed2kPeerDownloadOutcome::Completed)));
        assert!(transfer_runtime.upload_queue_snapshot().await.is_empty());
        return;
    }
    if case == DuplexCase::BeforeHello {
        server.await.unwrap();
        assert!(result.is_err(), "pre-HELLO admission must close the socket");
        assert!(transfer_runtime.upload_queue_snapshot().await.is_empty());
        return;
    }
    assert_eq!(result.unwrap(), Ed2kPeerDownloadOutcome::Completed);
    assert!(
        transfer_runtime
            .manifest(download_hash_job.token)
            .await
            .unwrap()
            .completed
    );
    server.await.unwrap();
}
