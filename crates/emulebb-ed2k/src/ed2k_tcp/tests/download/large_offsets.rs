use super::*;
use crate::{
    ed2k_tcp::download::{
        DownloadRequestWindowOutcome, DownloadRequestWindowState, pump_download_request_window,
    },
    ed2k_transfer::{ED2K_LEGACY_FILE_SIZE_MAX, ed2k_part_count, test_support::admit_download_job},
};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn download_window_negotiates_mixed_batches_at_the_exclusive_end_boundary() {
    let root = unique_test_dir("ed2k-offset-batches");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let boundary = 1_u64 << 32;
    for (end, wide) in [
        (boundary - 1, false),
        (boundary, true),
        (boundary + 1, true),
    ] {
        let hash = Ed2kHash::from_bytes(Md4::digest(end.to_le_bytes()).into());
        let job = admit_download_job(&runtime, hash, "offsets.bin".into(), end);
        let manifest = runtime.ensure_job(&job).await.unwrap();
        let mut available = vec![false; manifest.pieces.len()];
        *available.last_mut().unwrap() = true;

        // Another source owns every block except the last three in this part.
        // This puts the width change in the last slot without writing payload.
        let mut held = Vec::new();
        let earlier = (end - ED2K_LEGACY_FILE_SIZE_MAX).div_ceil(ED2K_EMBLOCK_SIZE) - 3;
        for _ in 0..earlier {
            held.push(
                runtime
                    .lease_next_download_block(
                        job.token,
                        "192.0.2.4:4662".parse().unwrap(),
                        Some(&available),
                        None,
                        0,
                        &CancellationToken::new(),
                    )
                    .await
                    .unwrap()
                    .into_lease()
                    .unwrap(),
            );
        }
        let first = ED2K_LEGACY_FILE_SIZE_MAX + earlier * ED2K_EMBLOCK_SIZE;
        let second = first + ED2K_EMBLOCK_SIZE;
        let third = second + ED2K_EMBLOCK_SIZE;
        let ranges = [(first, second), (second, third), (third, end)];
        assert!(third < boundary);

        // A capable peer must reclaim the exact same batch after cancellation.
        for peer_supports_large_files in [false, true] {
            let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
            let mut peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, addr) = listener.accept().await.unwrap();
            let mut transport = Ed2kTransport::from_parts(
                stream,
                VecDeque::new(),
                None,
                None,
                Ed2kTransportMode::Plaintext,
            );
            let mut pending = Vec::new();
            let result = pump_download_request_window(
                &mut transport,
                addr,
                DownloadRequestWindowState {
                    transfer_runtime: &runtime,
                    redundant_peer: &CancellationToken::new(),
                    file_hash: &hash,
                    file_hash_hex: &job.file_hash,
                    manifest: &manifest,
                    active_piece_request: &mut None,
                    pending_part_requests: &mut pending,
                    peer_part_bitmap: Some(&available),
                    peer_user_hash: None,
                    peer_supports_large_files,
                    rare_opportunity: &mut None,
                    upload_accepted_at: tokio::time::Instant::now(),
                    completed_block_count: 1,
                    session_payload_down: ED2K_EMBLOCK_SIZE,
                    part_response_grace: Duration::from_secs(3),
                },
            )
            .await;
            drop(transport);
            let packet = read_packet(&mut peer).await;
            if wide && !peer_supports_large_files {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("OP_REQUESTPARTS_I64")
                );
                assert_eq!(
                    packet,
                    encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[])
                );
                assert!(pending.is_empty());
            } else {
                assert!(matches!(
                    result,
                    Ok(DownloadRequestWindowOutcome::RequestSent(_))
                ));
                let expected = if wide {
                    (OP_EMULEPROT, OP_REQUESTPARTS_I64)
                } else {
                    (OP_EDONKEYPROT, OP_REQUESTPARTS)
                };
                assert_eq!((packet[0], packet[5]), expected);
                assert_eq!(packet.len(), if wide { 70 } else { 46 });
                let (requested, offsets) =
                    decode_request_parts_payload(&packet[6..], wide).unwrap();
                assert_eq!(requested, hash);
                assert_eq!(offsets, ranges);
                assert!(pending.iter().all(|request| request.queued));
            }
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
        assert!(!runtime.requested_download_parts(job.token).is_empty());
        drop(held);
        assert!(runtime.requested_download_parts(job.token).is_empty());
    }
}

#[tokio::test]
async fn a4af_retains_large_file_support_and_reconnect_renegotiates_it() {
    let root = unique_test_dir("ed2k-large-offsets-a4af");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let primary_hash = Ed2kHash::from_bytes([0x35; 16]);
    let primary = admit_download_job(&runtime, primary_hash, "first.bin".into(), 1);
    let start = ED2K_LEGACY_FILE_SIZE_MAX + ED2K_PART_SIZE;
    let end = start + 1;
    let count = ed2k_part_count(end);
    let first_part = vec![0x41; ED2K_PART_SIZE as usize];
    let part_hash: [u8; 16] = Md4::digest(&first_part).into();
    let mut hashes = vec![part_hash; usize::from(count)];
    *hashes.last_mut().unwrap() = Md4::digest([0x41_u8]).into();
    let hash = Ed2kHash::from_bytes(Md4::digest(hashes.as_flattened()).into());
    let job = admit_download_job(&runtime, hash, "offsets.bin".into(), end);
    runtime.ensure_job(&job).await.unwrap();
    runtime.store_md4_hashset(job.token, hashes).await.unwrap();
    runtime
        .store_piece_data(job.token, 0, &first_part)
        .await
        .unwrap();
    drop(first_part);

    // Advertise just the final one-byte part. Its only lease needs I64.
    let status = crate::ed2k_tcp::codec::encode_request_filename_ext_info(
        end,
        crate::ed2k_tcp::codec::FilenameRequestExtension {
            version: 1,
            complete_source_count: 0,
        },
        (0..count).map(|part| part == count - 1),
    );
    let status = crate::ed2k_tcp::encode_file_status(&hash, &status);
    let listener = TcpListener::bind(test_bind_addr()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = Ed2kFoundSource {
        file_hash: primary_hash,
        ip: test_bind_ip(),
        tcp_port: addr.port(),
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
    let ident = test_peer_secure_ident();

    for supports_large_files in [true, false, true] {
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
            let mut hello = test_peer_hello(addr);
            if !supports_large_files {
                let tag = [TAGTYPE_UINT32, 1, 0, CT_EMULE_MISCOPTIONS2];
                let offset = hello.windows(tag.len()).position(|b| b == tag).unwrap() + tag.len();
                hello[offset] &= !0x10;
            }
            stream.write_all(&hello).await.unwrap();
            assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
            let first = read_packet(&mut stream).await;
            assert_eq!(first[5], OP_MULTIPACKET_EXT2);
            stream
                .write_all(&encode_file_req_ans_nofil(&primary_hash))
                .await
                .unwrap();
            let next = read_packet(&mut stream).await;
            assert_eq!(next[5], OP_MULTIPACKET_EXT2);
            assert_eq!(
                Ed2kFileIdentifier::decode(&next[6..]).unwrap().0.file_hash,
                hash
            );
            stream.write_all(&status).await.unwrap();
            assert_eq!(
                read_packet(&mut stream).await,
                encode_start_upload_req(&hash)
            );
            stream.write_all(&encode_accept_upload_req()).await.unwrap();
            let packet = read_packet(&mut stream).await;
            if supports_large_files {
                assert_eq!((packet[0], packet[5]), (OP_EMULEPROT, OP_REQUESTPARTS_I64));
                assert_eq!(
                    decode_request_parts_payload(&packet[6..], true).unwrap(),
                    (hash, vec![(start, end)])
                );
                assert!(
                    runtime
                        .requested_download_parts(job.token)
                        .contains(&u32::from(count - 1))
                );
            } else {
                assert_eq!(
                    packet,
                    encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[])
                );
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
        };
        let download = download_files_from_peer(
            Ed2kPeerDownloadOptions {
                hello_udp_reachability: None,
                job_token: primary.token,
                egress_route: crate::networking::EgressRoute::StrictInterface,
                bind_ip: test_bind_ip(),
                peer: &peer,
                hello_identity: listener_hello_identity(),
                secure_ident: &ident,
                transfer_runtime: &runtime,
                display_name: primary.display_name.clone(),
                file_size: primary.file_size,
                current_source_count: 0,
                timeout: Duration::from_secs(3),
                upload_context: None,
                established_context: None,
                reask_register: None,
            },
            vec![Ed2kPeerDownloadFile {
                job_token: job.token,
                file_hash: hash,
                display_name: job.display_name.clone(),
                file_size: end,
                current_source_count: 0,
            }],
        );
        let ((), report) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server, download)
        })
        .await
        .unwrap();
        let report = report.unwrap();
        assert_eq!(
            report.file_outcomes[0].outcome,
            Ed2kPeerDownloadOutcome::FileNotFound
        );
        if supports_large_files {
            assert_eq!(report.terminal_error, None);
            assert_eq!(
                report.file_outcomes[1].outcome,
                Ed2kPeerDownloadOutcome::AcceptedButIncomplete
            );
        } else {
            assert_eq!(report.file_outcomes.len(), 1);
            assert!(
                report
                    .terminal_error
                    .unwrap()
                    .contains("OP_REQUESTPARTS_I64")
            );
        }
        assert!(runtime.requested_download_parts(job.token).is_empty());
        assert!(runtime.requested_download_parts(primary.token).is_empty());
        assert_eq!(
            runtime.manifest(job.token).await.unwrap().pieces[0].state,
            crate::ed2k_transfer::Ed2kTransferState::Verified
        );
    }
}
