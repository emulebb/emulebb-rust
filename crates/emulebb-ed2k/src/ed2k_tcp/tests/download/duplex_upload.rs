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

#[tokio::test]
async fn scheduler_yield_retires_a_stalled_partial_upload_without_reusing_the_stream() {
    run_duplex_upload(DuplexCase::YieldPartialFrame).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DuplexCase {
    Cancel,
    BeforeHello,
    PartialFrame,
    YieldPartialFrame,
}

async fn run_duplex_upload(case: DuplexCase) {
    let root = unique_test_dir(match case {
        DuplexCase::Cancel => "ed2k-outbound-duplex-upload",
        DuplexCase::BeforeHello => "ed2k-outbound-pre-hello-ban",
        DuplexCase::PartialFrame => "ed2k-outbound-partial-frame-ban",
        DuplexCase::YieldPartialFrame => "ed2k-outbound-partial-frame-yield",
    });
    let partial = matches!(
        case,
        DuplexCase::PartialFrame | DuplexCase::YieldPartialFrame
    );
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    if partial {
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
        if partial { "upload.zip" } else { "upload.txt" }.to_string(),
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

    // Only the cancellation case requests these five additional jobs.
    // Build them and the identity outside the socket deadline.
    let cases = if case == DuplexCase::Cancel {
        seed_hashset_cases(&transfer_runtime).await
    } else {
        Vec::new()
    };
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let payload_for_server = download_payload.clone();
    let runtime_for_server = Arc::clone(&transfer_runtime);
    let server = Box::pin(async move {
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
        if partial {
            use tokio::io::AsyncReadExt;
            // An uncompressed file and a one-byte/s budget make the second
            // chunk wait. The first chunk proves the socket is mid-frame.
            let request = encode_request_parts_batch(&upload_hash, &[(0, 4096)]).unwrap();
            stream.write_all(&request).await.unwrap();
            let expected =
                encode_sending_part(&upload_hash, 0, 4096, &upload_payload, false).unwrap();
            let mut chunk = [0; 536];
            stream.read_exact(&mut chunk).await.unwrap();
            assert_eq!(chunk, expected[..chunk.len()]);
            if case == DuplexCase::YieldPartialFrame {
                assert!(
                    runtime_for_server
                        .request_download_yield(download_hash_job.token, 0)
                        .await
                        .unwrap()
                );
            } else {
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
            }
            let mut tail = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut tail))
                .await
                .expect("partial frame retained its socket")
                .unwrap();
            assert!(
                tail.is_empty(),
                "no packet may follow a retired partial frame"
            );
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

    let download = async {
        download_file_from_peer_test!(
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
            &secure,
            &transfer_runtime,
            "download.epub".to_string(),
            download_payload.len() as u64,
            Duration::from_secs(3),
        )
        .await
    };
    let exchange = async { tokio::join!(download, server).0 };
    let result = if case == DuplexCase::YieldPartialFrame {
        tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .expect("a paced upload blocked the download scheduler")
    } else {
        exchange.await
    };
    if partial {
        if case == DuplexCase::YieldPartialFrame {
            assert_eq!(
                result.unwrap(),
                Ed2kPeerDownloadOutcome::AcceptedButIncomplete
            );
        } else {
            assert!(!matches!(result, Ok(Ed2kPeerDownloadOutcome::Completed)));
        }
        assert!(transfer_runtime.upload_queue_snapshot().await.is_empty());
        return;
    }
    if case == DuplexCase::BeforeHello {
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
}

#[tokio::test]
async fn completed_download_keeps_upload_until_peer_cancels() {
    run_continuation(false, UploadEnd::Cancel).await;
}

#[tokio::test]
async fn completed_download_does_not_handoff_a_cancelled_upload() {
    run_continuation(false, UploadEnd::CancelledFirst).await;
}

#[tokio::test]
async fn completed_download_preserves_real_upload_disconnect_under_pressure() {
    run_continuation(false, UploadEnd::Disconnect).await;
}

#[tokio::test]
async fn prepared_download_hands_off_the_granted_slot_until_end_of_download() {
    run_continuation(true, UploadEnd::Finish).await;
}

#[tokio::test]
async fn prepared_download_handoff_obeys_listener_shutdown() {
    run_continuation(true, UploadEnd::Shutdown).await;
}

#[tokio::test]
async fn unavailable_handoff_releases_locally_without_a_churn_penalty() {
    run_continuation(false, UploadEnd::Unavailable).await;
}

#[tokio::test]
async fn sibling_completion_preserves_upload_on_a_queued_source() {
    run_continuation(false, UploadEnd::SiblingQueued).await;
}

#[tokio::test]
async fn redundant_block_owner_preserves_upload_on_a_prepared_connection() {
    run_continuation(true, UploadEnd::SiblingLeased).await;
}

#[tokio::test]
async fn scheduler_yield_preserves_a_granted_reverse_upload() {
    run_continuation(false, UploadEnd::SchedulingYield).await;
}

#[tokio::test]
async fn scheduler_yield_without_an_upload_listener_avoids_a_churn_penalty() {
    run_continuation(false, UploadEnd::SchedulingYieldUnavailable).await;
}

#[tokio::test]
async fn sibling_completion_closes_an_idle_source_without_handoff() {
    run_continuation(false, UploadEnd::SiblingIdle).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadEnd {
    Cancel,
    CancelledFirst,
    Disconnect,
    Finish,
    Shutdown,
    Unavailable,
    SiblingQueued,
    SiblingLeased,
    SiblingIdle,
    SchedulingYield,
    SchedulingYieldUnavailable,
}

async fn run_continuation(prepared: bool, end: UploadEnd) {
    tokio::time::timeout(
        Duration::from_secs(15),
        exercise_continuation(prepared, end),
    )
    .await
    .expect("a download or upload owner failed to settle");
}

async fn exercise_continuation(prepared: bool, end: UploadEnd) {
    use crate::ed2k_tcp::{
        Ed2kPeerProbeOptions, Ed2kPeerProbeOutcome, Ed2kPeerUploadContext,
        Ed2kPreparedDownloadOptions, listener::session::upload_peer_identity_from_socket,
        probe_file_from_peer,
    };
    use crate::ed2k_transfer::{DownloadConnectionRoute, Ed2kUploadSessionStatus};

    let fixture = ListenerTestRuntime::new(
        "duplex-continuation",
        listener_hello_identity(),
        [0xA7; 16],
        0x1122_3344,
    )
    .await;
    fixture.use_one_slot_upload_queue().await;
    let runtime = &fixture.transfer_runtime;
    let reverse = fixture
        .seed_verified_upload_file("reverse.zip", vec![0xA1; 4096])
        .await;
    let payload = vec![0x5A; 32_768];
    let size = payload.len() as u64;
    let hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job =
        crate::ed2k_transfer::test_support::admit_download_job(runtime, hash, "A.bin".into(), size);
    runtime.ensure_job(&job).await.unwrap();

    let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let source = test_download_source(hash, addr.port());
    let (sessions, shutdown, supervisor) = fixture.spawn_callback_session_supervisor();
    let yielding = matches!(
        end,
        UploadEnd::SchedulingYield | UploadEnd::SchedulingYieldUnavailable
    );
    let continuation_unavailable = matches!(
        end,
        UploadEnd::Unavailable | UploadEnd::SchedulingYieldUnavailable
    );
    let established_context = Some(Ed2kEstablishedPeerContext {
        dht: fixture.dht.clone(),
        kad_firewall: Arc::clone(&fixture.kad_firewall),
        callback_sessions: if continuation_unavailable {
            callback_session_handle_for_test()
        } else {
            sessions
        },
        server_state: Arc::clone(&fixture.server_state),
    });
    let upload_context = Some(Ed2kPeerUploadContext {
        server_state: Arc::clone(&fixture.server_state),
        kad_firewall: Arc::clone(&fixture.kad_firewall),
    });
    let timeout = Duration::from_secs(5);
    let download = async {
        if prepared {
            let probe = probe_file_from_peer(Ed2kPeerProbeOptions {
                bind_ip: test_bind_ip(),
                egress_route: crate::networking::EgressRoute::StrictInterface,
                peer: &source,
                hello_identity: listener_hello_identity(),
                hello_udp_reachability: None,
                server_state: Some(Arc::clone(&fixture.server_state)),
                secure_ident: Arc::clone(&fixture.secure_ident),
                transfer_runtime: Arc::clone(runtime),
                job_token: Some(job.token),
                file_size: size,
                verified_parts: &[false],
                timeout,
            })
            .await
            .unwrap();
            let Ed2kPeerProbeOutcome::Available(peer) = probe else {
                panic!("missing prepared peer")
            };
            peer.download(Ed2kPreparedDownloadOptions {
                job_token: job.token,
                timeout,
                current_source_count: 0,
                upload_context,
                established_context,
                reask_register: None,
            })
            .await
            .unwrap()
        } else {
            crate::ed2k_tcp::download_files_from_peer_with_selector(
                Ed2kPeerDownloadOptions {
                    job_token: job.token,
                    bind_ip: test_bind_ip(),
                    egress_route: crate::networking::EgressRoute::StrictInterface,
                    peer: &source,
                    hello_identity: listener_hello_identity(),
                    hello_udp_reachability: None,
                    secure_ident: &fixture.secure_ident,
                    transfer_runtime: runtime,
                    display_name: "A.bin".into(),
                    file_size: size,
                    current_source_count: 0,
                    timeout,
                    upload_context,
                    established_context,
                    reask_register: None,
                },
                Vec::new(),
                (end == UploadEnd::Cancel).then_some(
                    &super::late_file::ReverseUpload as &dyn crate::ed2k_tcp::Ed2kPeerFileSelector,
                ),
            )
            .await
            .unwrap()
            .file_outcomes[0]
                .outcome
        }
    };
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
        stream.write_all(&test_peer_hello(addr)).await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
        assert_eq!(read_packet(&mut stream).await[5], OP_MULTIPACKET_EXT2);
        stream
            .write_all(&encode_startup_multipacket_ext2_answer(
                &hash, size, "A.bin", false,
            ))
            .await
            .unwrap();
        if prepared {
            assert_eq!(
                read_packet(&mut stream).await,
                encode_request_sources2(&hash)
            );
        }
        assert_eq!(
            read_packet(&mut stream).await,
            encode_start_upload_req(&hash)
        );
        let queued = matches!(end, UploadEnd::SiblingQueued | UploadEnd::SiblingIdle);
        if queued {
            stream
                .write_all(&super::encode_queue_ranking(1))
                .await
                .unwrap();
        }
        let slot = if end == UploadEnd::SiblingIdle {
            // Fence receipt of the queue rank without opening an upload.
            stream
                .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
                .await
                .unwrap();
            assert_eq!(read_packet(&mut stream).await[5], OP_PUBLICIP_ANSWER);
            uuid::Uuid::nil()
        } else {
            start_reverse_upload(&mut stream, runtime, &reverse, [0x42; 16]).await
        };
        if end == UploadEnd::CancelledFirst {
            stream
                .write_all(&encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]))
                .await
                .unwrap();
        }
        let waiter = if yielding
            || matches!(
                end,
                UploadEnd::Disconnect
                    | UploadEnd::Finish
                    | UploadEnd::Unavailable
                    | UploadEnd::SiblingQueued
                    | UploadEnd::SiblingLeased
            ) {
            let mut other = upload_peer_identity_from_socket("192.0.2.92:4662".parse().unwrap());
            other.user_hash = Some([0x92; 16]);
            other.client_id = Some(0x5912_055A);
            let (waiter, status) = runtime
                .begin_upload_session(other, &reverse.file_hash)
                .await;
            assert!(matches!(status, Ed2kUploadSessionStatus::Waiting { .. }));
            Some(waiter)
        } else {
            None
        };
        if !queued {
            stream.write_all(&encode_accept_upload_req()).await.unwrap();
            let request = read_packet(&mut stream).await;
            assert_eq!(request[5], OP_REQUESTPARTS);
            assert_eq!(
                decode_request_parts_payload(&request[6..], false).unwrap(),
                (hash, vec![(0, size)])
            );
        }
        if yielding {
            // Availability from other peers keeps rarity from vetoing the local yield.
            for last in [2, 3] {
                assert!(runtime.note_download_source_part_bitmap(
                    job.token,
                    format!("192.0.2.{last}:4662").parse().unwrap(),
                    Some([last; 16]),
                    None,
                    vec![true],
                ));
            }
            assert!(runtime.request_download_yield(job.token, 0).await.unwrap());
            assert_eq!(
                read_packet(&mut stream).await,
                encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[])
            );
        } else if queued || end == UploadEnd::SiblingLeased {
            // A different peer delivered the last piece. A queued peer has no
            // lease to retire; a redundant lease can wake before the Core drain.
            runtime
                .store_piece_data(job.token, 0, &payload)
                .await
                .unwrap();
            if end == UploadEnd::SiblingLeased {
                runtime.retire_redundant_piece_leases(
                    job.token,
                    0,
                    "192.0.2.48:4662".parse().unwrap(),
                );
            } else {
                runtime.settle_completed_direct_peers(job.token).await;
            }
            if end != UploadEnd::SiblingIdle {
                assert_eq!(
                    read_packet(&mut stream).await,
                    encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[])
                );
            }
        } else {
            stream
                .write_all(&encode_sending_part(&hash, 0, size, &payload, false).unwrap())
                .await
                .unwrap();
        }
        (stream, slot, waiter)
    };
    // A must settle before the peer asks for the second half of B.
    let (outcome, (mut stream, slot, waiter)) = tokio::join!(Box::pin(download), peer);
    let expected = match end {
        UploadEnd::SiblingQueued
        | UploadEnd::SiblingLeased
        | UploadEnd::SiblingIdle
        | UploadEnd::SchedulingYield
        | UploadEnd::SchedulingYieldUnavailable => Ed2kPeerDownloadOutcome::AcceptedButIncomplete,
        _ => Ed2kPeerDownloadOutcome::Completed,
    };
    assert_eq!(outcome, expected);
    assert_eq!(
        runtime.manifest(job.token).await.unwrap().completed,
        !yielding
    );
    assert_eq!(
        runtime.download_connection_route(job.token, addr.into()),
        DownloadConnectionRoute::Idle
    );
    if !continuation_unavailable
        && !matches!(end, UploadEnd::CancelledFirst | UploadEnd::SiblingIdle)
    {
        assert_eq!(runtime.live_peer_connections_from(addr.ip()), 1);
        let queue = runtime.upload_queue_snapshot().await;
        let active = queue
            .iter()
            .find(|entry| entry.id == slot)
            .expect("lost the upload slot");
        assert_eq!(active.uploaded_bytes, 2048);
        assert_eq!(active.queue_rank, None);
        assert_eq!(queue.len(), 1 + usize::from(waiter.is_some()));
        request_upload_parts(&mut stream, &reverse.file_hash, &[(2048, 4096)]).await;
        assert_eq!(
            read_packet(&mut stream).await,
            encode_sending_part(
                &reverse.file_hash,
                2048,
                4096,
                &reverse.payload[2048..],
                false,
            )
            .unwrap()
        );
        // The ordered response also fences accounting after the last write.
        stream
            .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
            .await
            .unwrap();
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EMULEPROT, OP_PUBLICIP_ANSWER));
        let queue = runtime.upload_queue_snapshot().await;
        let active = queue
            .iter()
            .find(|entry| entry.id == slot)
            .expect("the slot was replaced");
        assert_eq!(active.uploaded_bytes, 4096);
    }
    match end {
        UploadEnd::Cancel
        | UploadEnd::SiblingQueued
        | UploadEnd::SiblingLeased
        | UploadEnd::SchedulingYield => stream
            .write_all(&encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]))
            .await
            .unwrap(),
        UploadEnd::Finish => stream
            .write_all(&encode_packet(
                OP_EDONKEYPROT,
                OP_END_OF_DOWNLOAD,
                &reverse.file_hash.0,
            ))
            .await
            .unwrap(),
        UploadEnd::Disconnect => stream.shutdown().await.unwrap(),
        UploadEnd::Shutdown => shutdown.cancel(),
        UploadEnd::Unavailable
        | UploadEnd::CancelledFirst
        | UploadEnd::SiblingIdle
        | UploadEnd::SchedulingYieldUnavailable => {}
    }
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await.unwrap();
    assert!(
        tail.is_empty(),
        "unexpected response after upload end: {tail:?}"
    );
    while runtime.live_peer_connections_from(addr.ip()) != 0 {
        tokio::task::yield_now().await;
    }
    shutdown.cancel();
    supervisor.await.unwrap();
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
    let queue = runtime.upload_queue_snapshot().await;
    assert_eq!(queue.len(), usize::from(waiter.is_some()));
    assert!(queue.iter().all(|entry| entry.id != slot));
    if let Some(waiter) = waiter {
        assert_eq!(
            runtime.poll_upload_session(&waiter, false).await,
            Ed2kUploadSessionStatus::Granted
        );
        runtime.release_upload_session(&waiter).await;
    }
    assert!(runtime.upload_queue_snapshot().await.is_empty());
    if continuation_unavailable || end == UploadEnd::Disconnect {
        let mut returning = upload_peer_identity_from_socket(addr);
        returning.user_hash = Some([0x42; 16]);
        returning.client_id = Some(0x5912_0559);
        let (handle, status) = runtime
            .begin_upload_session(returning, &reverse.file_hash)
            .await;
        if end == UploadEnd::Disconnect {
            assert!(matches!(status, Ed2kUploadSessionStatus::Waiting { .. }));
        } else {
            assert_eq!(status, Ed2kUploadSessionStatus::Granted);
        }
        runtime.release_upload_session(&handle).await;
    }
    tokio::select! {
        biased;
        result = listener.accept() => panic!("unexpected replacement connection: {result:?}"),
        () = std::future::ready(()) => {},
    }
}
