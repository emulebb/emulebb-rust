use super::*;

const PEER_HASH: [u8; 16] = [0x42; 16];

async fn serve_download_startup(
    listener: &TcpListener,
    peer_addr: SocketAddr,
    file_hash: Ed2kHash,
    file_size: u64,
    file_name: &str,
    expect_source_exchange: bool,
) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let hello = read_packet(&mut stream).await;
    assert_eq!(hello[5], OP_HELLO);
    stream
        .write_all(&encode_hello_answer(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: PEER_HASH,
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
    assert_eq!(secure_ident_probe[5], OP_SECIDENTSTATE);
    let startup_request = read_packet(&mut stream).await;
    assert_startup_multipacket_ext2_with_source_exchange(
        startup_request[0],
        startup_request[5],
        &startup_request[6..],
        &file_hash,
        file_size,
        false,
        expect_source_exchange,
    );
    stream
        .write_all(&encode_startup_multipacket_ext2_answer(
            &file_hash, file_size, file_name, false,
        ))
        .await
        .unwrap();
    let start_upload = read_packet(&mut stream).await;
    assert_eq!(start_upload[5], OP_STARTUPLOADREQ);
    stream
}

fn source(file_hash: Ed2kHash, peer_addr: SocketAddr) -> Ed2kFoundSource {
    Ed2kFoundSource {
        file_hash,
        ip: test_bind_ip(),
        tcp_port: peer_addr.port(),
        client_id: u32::from_le_bytes(test_bind_ip().octets()),
        low_id: false,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: Some(PEER_HASH),
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    }
}

fn local_identity() -> Ed2kHelloIdentity {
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
    }
}

async fn run_download(
    transfer_runtime: &Ed2kTransferRuntime,
    peer: &Ed2kFoundSource,
    secure_ident: &Arc<Ed2kSecureIdent>,
    file_size: u64,
) -> anyhow::Result<Ed2kPeerDownloadOutcome> {
    download_file_from_peer_test!(
        test_bind_ip(),
        peer,
        local_identity(),
        secure_ident,
        transfer_runtime,
        "anti-abuse.bin".to_string(),
        file_size,
        Duration::from_secs(3),
    )
    .await
}

#[tokio::test]
async fn unsolicited_queue_rank_bursts_disconnect_then_ban() {
    let root = unique_test_dir("ed2k-download-queue-rank-flood");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0xA5; 32_768];
    let file_size = payload.len() as u64;
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "anti-abuse.bin".to_string(),
        file_size,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for attempt in 0..2 {
            let mut stream = serve_download_startup(
                &listener,
                peer_addr,
                file_hash,
                file_size,
                "anti-abuse.bin",
                attempt == 0,
            )
            .await;
            // One solicited response consumes m_fQueueRankPending; the next
            // three ranks form the flood burst.
            for rank in [7, 8, 9, 10] {
                stream.write_all(&encode_queue_ranking(rank)).await.unwrap();
            }
            let mut eof = [0u8; 1];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), stream.read(&mut eof))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
    });

    let peer = source(file_hash, peer_addr);
    let secure_ident = Arc::new(
        Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap()).unwrap(),
    );
    let first_error = run_download(&transfer_runtime, &peer, &secure_ident, file_size)
        .await
        .unwrap_err();
    assert!(first_error.to_string().contains("QR flood"));
    assert!(!transfer_runtime.is_client_banned(Some(test_bind_ip()), Some(&PEER_HASH)));

    let second_error = run_download(&transfer_runtime, &peer, &secure_ident, file_size)
        .await
        .unwrap_err();
    assert!(second_error.to_string().contains("QR flood"));
    assert!(transfer_runtime.is_client_banned(Some(test_bind_ip()), Some(&PEER_HASH)));
    server.await.unwrap();
}

#[tokio::test]
async fn empty_grants_prefer_a_working_alternative() {
    exercise_empty_grants(true).await;
}

#[tokio::test]
async fn empty_grants_do_not_exclude_the_only_source_and_salvage_clears_history() {
    exercise_empty_grants(false).await;
}

async fn exercise_empty_grants(alternative: bool) {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum GrantEnd {
        FirstTimeout,
        Redundant,
        SchedulingYield,
        SecondTimeout,
    }

    let root = unique_test_dir("ed2k-empty-grants");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let data = vec![0x51; 32_768];
    let size = data.len() as u64;
    let hash = Ed2kHash::from_bytes(Md4::digest(&data).into());
    let mut job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        "anti-abuse.bin".to_owned(),
        size,
    );
    drop(runtime.ensure_job(&job).await.unwrap());
    let silent = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let working = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = silent.local_addr().unwrap();
    let other = working.local_addr().unwrap();
    let first = source(hash, addr);
    let second = source(hash, other);
    let key = Arc::new(
        Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap()).unwrap(),
    );
    for grant in [
        GrantEnd::FirstTimeout,
        GrantEnd::Redundant,
        GrantEnd::SchedulingYield,
        GrantEnd::SecondTimeout,
    ] {
        let peer = async {
            let mut stream = serve_download_startup(
                &silent,
                addr,
                hash,
                size,
                "anti-abuse.bin",
                grant == GrantEnd::FirstTimeout,
            )
            .await;
            stream.write_all(&encode_accept_upload_req()).await.unwrap();
            let request = read_packet(&mut stream).await;
            assert_eq!(request[5], OP_REQUESTPARTS);
            assert_eq!(
                decode_request_parts_payload(&request[6..], false).unwrap(),
                (hash, vec![(0, size)])
            );
            // Every turn has a live request on the wire. Only a genuine
            // timeout advances the peer clock past its response deadline.
            match grant {
                GrantEnd::FirstTimeout | GrantEnd::SecondTimeout => advance_peer_clock(76).await,
                GrantEnd::Redundant => {
                    runtime.retire_redundant_piece_leases(job.token, 0, other);
                }
                GrantEnd::SchedulingYield => {
                    // Keep rare-part protection from vetoing the scheduler.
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
                }
            }
            let mut end = [0; 1];
            let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut end))
                .await
                .expect("the grant must settle without waiting for another deadline");
            assert_eq!(read.unwrap(), 0);
        };
        let (result, ()) = tokio::join!(run_download(&runtime, &first, &key, size), peer);
        assert_eq!(
            result.unwrap(),
            Ed2kPeerDownloadOutcome::AcceptedButIncomplete
        );
        let preference = runtime.download_source_preferences(job.token.job_id);
        assert_eq!(
            preference.repeatedly_empty(&first),
            grant == GrantEnd::SecondTimeout,
            "unexpected empty-grant preference after {grant:?}"
        );
        assert!(!preference.repeatedly_empty(&second));
        if grant == GrantEnd::SchedulingYield {
            // A new execution of the same job must retain the first strike.
            let retired = runtime
                .release_download_job_execution(job.token)
                .await
                .unwrap()
                .unwrap();
            let selected = runtime
                .begin_download_job_execution(retired, None)
                .await
                .unwrap();
            job.token = selected.as_ref().unwrap().token;
        }
    }

    let preference = runtime.download_source_preferences(job.token.job_id);
    // With no alternative the same endpoint can rescue the download.
    // A prefix salvaged on disconnect is enough to clear both strikes.
    let mut candidates = vec![first.clone()];
    if alternative {
        candidates.push(second);
    }
    preference.prefer_alternatives(&mut candidates);
    let (listener, selected) = if alternative {
        (&working, other)
    } else {
        (&silent, addr)
    };
    assert_eq!(candidates[0].tcp_port, selected.port());
    let peer = async {
        let mut stream =
            serve_download_startup(listener, selected, hash, size, "anti-abuse.bin", false).await;
        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        let request = read_packet(&mut stream).await;
        assert_eq!(request[5], OP_REQUESTPARTS);
        let bytes = if alternative {
            &data[..]
        } else {
            &data[..4096]
        };
        stream
            .write_all(&encode_sending_part(&hash, 0, bytes.len() as u64, bytes, false).unwrap())
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(run_download(&runtime, &candidates[0], &key, size), peer);
    let outcome = result.unwrap();
    let manifest = runtime.manifest(job.token).await.unwrap();
    if alternative {
        assert_eq!(outcome, Ed2kPeerDownloadOutcome::Completed);
        assert!(manifest.completed);
    } else {
        assert_eq!(outcome, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
        assert_eq!(manifest.pieces[0].bytes_written, 4096);
        assert!(
            !runtime
                .download_source_preferences(job.token.job_id)
                .repeatedly_empty(&first)
        );
    }
    runtime.drain_local_mutations().await.unwrap();
}

async fn advance_peer_clock(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

async fn peer_frame_barrier(stream: &mut TcpStream) {
    // The reply proves all previous fragments on this socket were handled
    // before the next time jump. Resume time for real loopback I/O.
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
        .await
        .unwrap();
    assert_eq!(read_packet(stream).await[5], OP_PUBLICIP_ANSWER);
}

#[derive(Clone, Copy)]
enum PartProgress {
    Plain,
    Compressed,
    Stalled,
}

#[tokio::test]
async fn plain_fragments_refresh_block_inactivity_past_the_first_deadline() {
    check_part_progress(PartProgress::Plain).await;
}

#[tokio::test]
async fn compressed_header_and_data_refresh_inactivity_until_the_trailer() {
    check_part_progress(PartProgress::Compressed).await;
}

#[tokio::test]
async fn duplicates_and_control_traffic_do_not_refresh_block_inactivity() {
    check_part_progress(PartProgress::Stalled).await;
}

async fn check_part_progress(case: PartProgress) {
    let root = unique_test_dir("ed2k-block-inactivity");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    const FRAGMENT: usize = 10 * 1024;
    let data = vec![0x51; 18 * FRAGMENT];
    let size = data.len() as u64;
    let hash = Ed2kHash::from_bytes(Md4::digest(&data).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        "anti-abuse.bin".to_owned(),
        size,
    );
    drop(runtime.ensure_job(&job).await.unwrap());
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let remote = source(hash, addr);
    let key = Arc::new(
        Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap()).unwrap(),
    );
    let peer = async {
        let mut stream =
            serve_download_startup(&listener, addr, hash, size, "anti-abuse.bin", true).await;
        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        let request = read_packet(&mut stream).await;
        assert_eq!(request[5], OP_REQUESTPARTS);
        assert_eq!(
            decode_request_parts_payload(&request[6..], false).unwrap(),
            (hash, vec![(0, size)])
        );
        match case {
            PartProgress::Plain => {
                for i in 0..18 {
                    advance_peer_clock(if i == 14 { 6 } else { 5 }).await;
                    let start = i * FRAGMENT;
                    let end = start + FRAGMENT;
                    let packet = encode_sending_part(
                        &hash,
                        start as u64,
                        end as u64,
                        &data[start..end],
                        false,
                    )
                    .unwrap();
                    stream.write_all(&packet).await.unwrap();
                    if end < data.len() {
                        peer_frame_barrier(&mut stream).await;
                    }
                }
            }
            PartProgress::Compressed => {
                let mut encoder =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
                std::io::Write::write_all(&mut encoder, &data).unwrap();
                let compressed = encoder.finish().unwrap();
                let trailer = compressed.len() - 4;
                for (start, end) in [(0, 2), (2, trailer), (trailer, compressed.len())] {
                    advance_peer_clock(45).await;
                    let packet = super::encode_compressed_part_fragment(
                        &hash,
                        0,
                        compressed.len(),
                        &compressed[start..end],
                        false,
                    )
                    .unwrap();
                    stream.write_all(&packet).await.unwrap();
                    if end < compressed.len() {
                        peer_frame_barrier(&mut stream).await;
                    }
                }
            }
            PartProgress::Stalled => {
                advance_peer_clock(50).await;
                let prefix =
                    encode_sending_part(&hash, 0, FRAGMENT as u64, &data[..FRAGMENT], false)
                        .unwrap();
                stream.write_all(&prefix).await.unwrap();
                peer_frame_barrier(&mut stream).await;
                advance_peer_clock(50).await;
                stream.write_all(&prefix).await.unwrap();
                peer_frame_barrier(&mut stream).await;
                advance_peer_clock(26).await;
                let mut end = [0; 1];
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(3), stream.read(&mut end))
                        .await
                        .unwrap()
                        .unwrap(),
                    0
                );
            }
        }
    };
    let (result, ()) = tokio::join!(run_download(&runtime, &remote, &key, size), peer);
    let manifest = runtime.manifest(job.token).await.unwrap();
    if matches!(case, PartProgress::Stalled) {
        assert_eq!(
            result.unwrap(),
            Ed2kPeerDownloadOutcome::AcceptedButIncomplete
        );
        assert_eq!(manifest.pieces[0].bytes_written, FRAGMENT as u64);
    } else {
        assert_eq!(result.unwrap(), Ed2kPeerDownloadOutcome::Completed);
        assert!(manifest.completed);
    }
}

#[tokio::test]
async fn recycled_download_releases_block_and_resumes_on_the_same_socket() {
    let root = unique_test_dir("ed2k-download-slot-recycle");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let payload = vec![0x6C; 32_768];
    let file_size = payload.len() as u64;
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "anti-abuse.bin".to_string(),
        file_size,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server_runtime = Arc::clone(&transfer_runtime);
    let job_token = job.token;
    let server = tokio::spawn(async move {
        let mut stream = serve_download_startup(
            &listener,
            peer_addr,
            file_hash,
            file_size,
            "anti-abuse.bin",
            true,
        )
        .await;
        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        let request = read_packet(&mut stream).await;
        assert_eq!(request[5], OP_REQUESTPARTS);
        assert_eq!(
            decode_request_parts_payload(&request[6..], false).unwrap(),
            (file_hash, vec![(0, file_size)])
        );
        assert!(
            server_runtime
                .requested_download_parts(job_token)
                .contains(&0)
        );

        stream
            .write_all(&encode_packet(
                OP_EDONKEYPROT,
                OP_QUEUERANK,
                &3u32.to_le_bytes(),
            ))
            .await
            .unwrap();
        let (prefix, rest) = payload.split_at(4096);
        let prefix_end = prefix.len() as u64;
        stream
            .write_all(&encode_sending_part(&file_hash, 0, prefix_end, prefix, false).unwrap())
            .await
            .unwrap();
        stream
            .write_all(&encode_packet(OP_EDONKEYPROT, OP_OUTOFPARTREQS, &[]))
            .await
            .unwrap();
        stream.write_all(&encode_queue_ranking(7)).await.unwrap();
        stream
            .write_all(
                &encode_sending_part(&file_hash, prefix_end, file_size, rest, false).unwrap(),
            )
            .await
            .unwrap();
        // The reply is a barrier for every preceding frame on this socket.
        stream
            .write_all(&encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
            .await
            .unwrap();
        let reply = read_packet(&mut stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EMULEPROT, OP_PUBLICIP_ANSWER));
        assert!(
            server_runtime
                .requested_download_parts(job_token)
                .is_empty()
        );
        let manifest = server_runtime.manifest(job_token).await.unwrap();
        assert_eq!(manifest.pieces[0].bytes_written, prefix_end);

        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        let request = read_packet(&mut stream).await;
        assert_eq!(request[5], OP_REQUESTPARTS);
        assert_eq!(
            decode_request_parts_payload(&request[6..], false).unwrap(),
            (file_hash, vec![(prefix_end, file_size)])
        );
        stream
            .write_all(
                &encode_sending_part(&file_hash, prefix_end, file_size, rest, false).unwrap(),
            )
            .await
            .unwrap();
    });

    let secure_ident = Arc::new(
        Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap()).unwrap(),
    );
    assert_eq!(
        run_download(
            &transfer_runtime,
            &source(file_hash, peer_addr),
            &secure_ident,
            file_size
        )
        .await
        .unwrap(),
        Ed2kPeerDownloadOutcome::Completed
    );
    server.await.unwrap();
    assert!(
        transfer_runtime
            .manifest(job.token)
            .await
            .unwrap()
            .completed
    );
}

#[tokio::test]
async fn repeated_out_of_part_requests_suppress_later_accept_with_cancel() {
    let root = unique_test_dir("ed2k-download-out-of-part-guard");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x6C; 32_768];
    let file_size = payload.len() as u64;
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "anti-abuse.bin".to_string(),
        file_size,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut stream = serve_download_startup(
            &listener,
            peer_addr,
            file_hash,
            file_size,
            "anti-abuse.bin",
            true,
        )
        .await;
        for _ in 0..3 {
            stream.write_all(&encode_accept_upload_req()).await.unwrap();
            let request = read_packet(&mut stream).await;
            assert_eq!(request[5], OP_REQUESTPARTS);
            stream
                .write_all(&encode_packet(OP_EDONKEYPROT, OP_OUTOFPARTREQS, &[]))
                .await
                .unwrap();
        }
        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        let cancel = read_packet(&mut stream).await;
        assert_eq!((cancel[0], cancel[5]), (OP_EDONKEYPROT, OP_CANCELTRANSFER));
        drop(stream);

        let mut guarded = serve_download_startup(
            &listener,
            peer_addr,
            file_hash,
            file_size,
            "anti-abuse.bin",
            false,
        )
        .await;
        guarded
            .write_all(&encode_accept_upload_req())
            .await
            .unwrap();
        let cancel = read_packet(&mut guarded).await;
        assert_eq!(cancel[0], OP_EDONKEYPROT);
        assert_eq!(cancel[5], OP_CANCELTRANSFER);
    });

    let peer = source(file_hash, peer_addr);
    let secure_ident = Arc::new(
        Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap()).unwrap(),
    );
    assert_eq!(
        run_download(&transfer_runtime, &peer, &secure_ident, file_size)
            .await
            .unwrap(),
        Ed2kPeerDownloadOutcome::AcceptedButIncomplete
    );
    assert_eq!(
        run_download(&transfer_runtime, &peer, &secure_ident, file_size)
            .await
            .unwrap(),
        Ed2kPeerDownloadOutcome::AcceptedButIncomplete
    );
    server.await.unwrap();
}
