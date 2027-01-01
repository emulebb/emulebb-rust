use super::*;
use crate::ed2k_tcp::{
    Ed2kPeerProbeOptions, Ed2kPeerProbeOutcome, Ed2kPreparedDownloadOptions, probe_file_from_peer,
};

mod expected_identity;

fn assert_worker_owned<T: Send + 'static>(_: &T) {}

#[tokio::test]
async fn accepted_probe_preserves_listener_ownership_without_hydration_or_payload() {
    use crate::ed2k_tcp::download::{
        AcceptedFileProbeOptions, AcceptedFileProbeOutcome, DownloadConnectionState,
        probe_accepted_file,
    };
    use crate::ed2k_tcp::{Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher};
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(test_bind_addr()),
        node_id: NodeId::from_bytes([0x61; 16]),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    dht.set_running(true);
    for mode in 0..3 {
        let root = unique_test_dir("accepted-availability-probe");
        let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
        let secure = test_peer_secure_ident();
        let hash = Ed2kHash([0x61; 16]);
        let size = ED2K_PART_SIZE + 1;
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "Accepted.bin".into(),
            size,
        );
        let baseline = runtime.download_resource_snapshot().resident_bytes;
        let mut held = Vec::new();
        if mode == 1 {
            held.push(runtime.try_admit_source_probe().unwrap());
            held.push(runtime.try_admit_source_probe().unwrap());
        }
        let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            if mode == 0 {
                let request = read_packet(&mut stream).await;
                assert_startup_multipacket_ext2_with_source_exchange(
                    request[0],
                    request[5],
                    &request[6..],
                    &hash,
                    size,
                    true,
                    false,
                );
                let browse = read_packet(&mut stream).await;
                assert_eq!(
                    browse,
                    crate::ed2k_tcp::encode_packet(
                        crate::ed2k_tcp::OP_EDONKEYPROT,
                        crate::ed2k_tcp::OP_ASKSHAREDFILES,
                        &[],
                    )
                );
                let udp = tokio::net::UdpSocket::bind((test_bind_ip(), 0))
                    .await
                    .unwrap();
                let port = udp.local_addr().unwrap().port();
                let request = FirewallCheckUdpRequest {
                    internal_udp_port: port,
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
                        udp_port: port
                    },
                );
                stream
                    .write_all(&crate::ed2k_tcp::codec::encode_empty_shared_files_answer())
                    .await
                    .unwrap();
                stream
                    .write_all(
                        &crate::ed2k_tcp::encode_multipacket_ext2_answer(
                            &Ed2kFileIdentifier {
                                file_hash: hash,
                                file_size: Some(size),
                                aich_root: None,
                            },
                            "Accepted.bin",
                            crate::ed2k_string::Ed2kStringEncoding::Utf8,
                            true,
                            Some(&[2, 0, 1]),
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            }
            let mut byte = [0];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0,
                "accepted preparation must not send HELLO, queue, hashset or payload requests"
            );
        });
        let (stream, peer_addr) = listener.accept().await.unwrap();
        let mut dispatcher = Ed2kPeerDispatcher::new(
            Ed2kTransport::from_parts(
                stream,
                VecDeque::new(),
                None,
                None,
                Ed2kTransportMode::Plaintext,
            ),
            peer_addr,
            Ed2kPeerConnectionOrigin::InboundAccepted(tokio::time::Instant::now()),
        );
        let profile = decode_hello_answer_profile(&test_peer_hello(addr)[6..]).unwrap();
        let connection_state = DownloadConnectionState::from_inbound_hello(
            &profile,
            &Ed2kPeerSecureIdentState::default(),
            true,
        );
        let browse = runtime.peer_browse_registry();
        let search = (mode == 0).then(|| {
            dispatcher.browse.session = browse.register(
                [0x42; 16],
                peer_addr,
                true,
                false,
                crate::ed2k_string::Ed2kStringEncoding::Utf8,
            );
            browse.start(Some([0x42; 16]), peer_addr).unwrap()
        });
        let result = probe_accepted_file(AcceptedFileProbeOptions {
            dispatcher: &mut dispatcher,
            peer_addr,
            hello_identity: peer_hello_identity(),
            secure_ident: secure.as_ref(),
            runtime: runtime.as_ref(),
            dht: &dht,
            upload: None,
            job_token: job.token,
            file_hash: if mode == 2 {
                Ed2kHash([0x62; 16])
            } else {
                hash
            },
            file_size: size,
            profile,
            connection_state,
            timeout: Duration::from_secs(3),
        })
        .await;
        match (mode, result) {
            (0, Ok(AcceptedFileProbeOutcome::Available(prepared))) => {
                assert_eq!(prepared.availability().user_hash, [0x42; 16]);
                assert_eq!(
                    prepared.availability().available_parts.as_slice(),
                    [true, false]
                );
                let other = runtime.try_admit_source_probe().unwrap();
                assert!(
                    runtime.try_admit_source_probe().is_none(),
                    "prepared metadata retains its quota"
                );
                drop(other);
                drop(prepared);
            }
            (1, Ok(AcceptedFileProbeOutcome::Deferred)) => {}
            (2, Err(_)) => {}
            _ => panic!("unexpected accepted probe outcome"),
        }
        if let Some(search) = search {
            let page = browse
                .page_for_peer(Some([0x42; 16]), peer_addr, search.search_id, 0, 1)
                .unwrap();
            assert_eq!(
                page.status,
                crate::ed2k_tcp::browse::requests::PeerBrowseStatus::Complete
            );
            assert_eq!(
                browse.peer_state(Some([0x42; 16]), peer_addr),
                (true, false)
            );
        }
        assert_eq!(
            runtime.download_resource_snapshot().resident_bytes,
            baseline
        );
        assert_eq!(runtime.download_resource_snapshot().connections, 0);
        let record = runtime
            .download_job(job.token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.token, job.token);
        assert!(
            record
                .storage
                .as_ref()
                .is_none_or(|storage| !storage.path.exists())
        );
        drop(record);
        drop(held);
        let first = runtime.try_admit_source_probe().unwrap();
        let second = runtime.try_admit_source_probe().unwrap();
        drop((first, second));
        drop(dispatcher);
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn prepared_a4af_keeps_one_socket_and_retains_outcomes_after_a_later_close() {
    use crate::ed2k_tcp::{Ed2kPeerDownloadFile, Ed2kPeerFileDownloadOutcome};
    for termination in 0..3 {
        let has_tail = termination != 0;
        let root = unique_test_dir("prepared-peer-a4af");
        let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
        let secure = test_peer_secure_ident();
        let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let source = source(addr);
        let primary = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            source.file_hash,
            "Primary.bin".into(),
            16,
        );
        let alternate = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            Ed2kHash([0x52; 16]),
            "Alternate.bin".into(),
            32,
        );
        let tail = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            Ed2kHash([0x53; 16]),
            "Tail.bin".into(),
            48,
        );
        drop(runtime.ensure_job(&primary).await.unwrap());
        drop(
            runtime
                .store_md4_hashset(primary.token, Vec::new())
                .await
                .unwrap(),
        );
        let primary_hash: Ed2kHash = primary.file_hash.parse().unwrap();
        let alternate_hash: Ed2kHash = alternate.file_hash.parse().unwrap();
        let tail_hash: Ed2kHash = tail.file_hash.parse().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
            stream.write_all(&test_peer_hello(addr)).await.unwrap();
            assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
            assert_eq!(read_packet(&mut stream).await[5], OP_MULTIPACKET_EXT2);
            let answer = crate::ed2k_tcp::encode_multipacket_ext2_answer(
                &Ed2kFileIdentifier {
                    file_hash: primary_hash,
                    file_size: Some(16),
                    aich_root: None,
                },
                "Primary.bin",
                crate::ed2k_string::Ed2kStringEncoding::Utf8,
                true,
                Some(&[1, 0, 0]),
            )
            .unwrap();
            stream.write_all(&answer).await.unwrap();
            // The next frame must change files, not repeat HELLO, repeat the
            // prepared metadata request, or queue for the no-needed-parts file.
            let request = read_packet(&mut stream).await;
            assert_startup_multipacket_ext2_with_source_exchange(
                request[0],
                request[5],
                &request[6..],
                &alternate_hash,
                32,
                false,
                false,
            );
            stream
                .write_all(&encode_file_req_ans_nofil(&alternate_hash))
                .await
                .unwrap();
            if has_tail {
                let request = read_packet(&mut stream).await;
                assert_startup_multipacket_ext2_with_source_exchange(
                    request[0],
                    request[5],
                    &request[6..],
                    &tail_hash,
                    48,
                    false,
                    false,
                );
                if termination == 1 {
                    drop(stream);
                } else {
                    stream
                        .write_all(&encode_packet(OP_EDONKEYPROT, OP_FILESTATUS, &[0]))
                        .await
                        .unwrap();
                    let mut byte = [0];
                    assert_eq!(
                        tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
                            .await
                            .unwrap()
                            .unwrap(),
                        0
                    );
                }
            } else {
                let mut byte = [0];
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
                        .await
                        .unwrap()
                        .unwrap(),
                    0
                );
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err(),
                "A4AF must retain the original physical connection"
            );
        });
        let mut input = options(&runtime, &source, &secure);
        input.file_size = 16;
        let Ed2kPeerProbeOutcome::Available(prepared) = probe_file_from_peer(input).await.unwrap()
        else {
            panic!("missing prepared peer");
        };
        let mut alternates = vec![Ed2kPeerDownloadFile {
            job_token: alternate.token,
            file_hash: alternate_hash,
            display_name: "Alternate.bin".into(),
            file_size: 32,
            current_source_count: usize::MAX,
        }];
        if has_tail {
            alternates.push(Ed2kPeerDownloadFile {
                job_token: tail.token,
                file_hash: tail_hash,
                display_name: "Tail.bin".into(),
                file_size: 48,
                current_source_count: usize::MAX,
            });
        }
        let report = prepared
            .download_files(
                Ed2kPreparedDownloadOptions {
                    job_token: primary.token,
                    timeout: Duration::from_secs(3),
                    current_source_count: usize::MAX,
                    upload_context: None,
                    established_context: None,
                    reask_register: None,
                },
                alternates,
            )
            .await
            .unwrap();
        let mut expected = vec![
            Ed2kPeerFileDownloadOutcome {
                observed_peer: Some((addr, [0x42; 16])),
                job_token: primary.token,
                file_hash: primary_hash,
                outcome: Ed2kPeerDownloadOutcome::NoNeededParts,
            },
            Ed2kPeerFileDownloadOutcome {
                observed_peer: Some((addr, [0x42; 16])),
                job_token: alternate.token,
                file_hash: alternate_hash,
                outcome: Ed2kPeerDownloadOutcome::FileNotFound,
            },
        ];
        if termination == 1 {
            expected.push(Ed2kPeerFileDownloadOutcome {
                observed_peer: Some((addr, [0x42; 16])),
                job_token: tail.token,
                file_hash: tail_hash,
                outcome: Ed2kPeerDownloadOutcome::AcceptedButIncomplete,
            });
        }
        assert_eq!(report.file_outcomes, expected);
        assert_eq!(report.terminal_error.is_some(), termination == 2);
        assert_eq!(runtime.download_resource_snapshot().connections, 0);
        let first = runtime.try_admit_source_probe().unwrap();
        let second = runtime.try_admit_source_probe().unwrap();
        drop((first, second));
        server.await.unwrap();
    }
}

fn source(peer: SocketAddr) -> Ed2kFoundSource {
    Ed2kFoundSource {
        file_hash: Ed2kHash([0x51; 16]),
        ip: test_bind_ip(),
        tcp_port: peer.port(),
        client_id: u32::from_le_bytes(test_bind_ip().octets()),
        low_id: false,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: None,
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    }
}

fn options<'request>(
    runtime: &Arc<Ed2kTransferRuntime>,
    source: &'request Ed2kFoundSource,
    secure: &Arc<Ed2kSecureIdent>,
) -> Ed2kPeerProbeOptions<'request> {
    Ed2kPeerProbeOptions {
        hello_udp_reachability: None,
        bind_ip: test_bind_ip(),
        egress_route: crate::networking::EgressRoute::StrictInterface,
        peer: source,
        hello_identity: peer_hello_identity(),
        server_state: None,
        secure_ident: Arc::clone(secure),
        transfer_runtime: Arc::clone(runtime),
        job_token: None,
        file_size: ED2K_PART_SIZE + 1,
        verified_parts: &[],
        timeout: Duration::from_secs(3),
    }
}

#[tokio::test]
async fn outbound_probe_signs_secure_ident_v2_with_the_server_assignment() {
    let root = unique_test_dir("secure-ident-v2-outbound-probe");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let source = source(addr);
    let assigned_ip = Ipv4Addr::new(203, 0, 113, 9);
    let server_state = Arc::new(RwLock::new(Ed2kServerState {
        connected: true,
        client_id: Some(u32::from_le_bytes(assigned_ip.octets())),
        ..Default::default()
    }));
    let mut options = options(&runtime, &source, &secure);
    options.server_state = Some(server_state);
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLO).await;
        let mut hello = test_peer_hello(addr);
        super::super::common::advertise_secure_ident_v2_only(&mut hello);
        stream.write_all(&hello).await.unwrap();
        super::super::common::challenge_high_id_v2_signature(&mut stream, assigned_ip).await;
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(probe_file_from_peer(options), peer)
    })
    .await
    .unwrap();
    assert!(
        result.is_err(),
        "peer closes before returning file availability"
    );
}

#[tokio::test]
async fn probe_observes_peer_status_without_job_storage_or_payload_requests() {
    let root = unique_test_dir("source-probe-status");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let source = source(addr);
    let hash = source.file_hash;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let hello = read_packet(&mut stream).await;
        assert_eq!(hello[5], OP_HELLO);
        stream.write_all(&test_peer_hello(addr)).await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
        let request = read_packet(&mut stream).await;
        assert_eq!(request[5], OP_MULTIPACKET_EXT2);
        assert_startup_multipacket_ext2_with_source_exchange(
            request[0],
            request[5],
            &request[6..],
            &hash,
            ED2K_PART_SIZE + 1,
            true,
            false,
        );
        let answer = crate::ed2k_tcp::encode_multipacket_ext2_answer(
            &Ed2kFileIdentifier {
                file_hash: hash,
                file_size: Some(ED2K_PART_SIZE + 1),
                aich_root: None,
            },
            "Sample Probe.bin",
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
            true,
            Some(&[2, 0, 1]),
        )
        .unwrap();
        stream.write_all(&answer).await.unwrap();
        let mut extra = [0; 6];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), stream.read(&mut extra))
                .await
                .unwrap()
                .unwrap(),
            0,
            "probe must close without requesting hashsets or payload"
        );
    });
    let before = runtime.download_resource_snapshot().resident_bytes;
    let result = probe_file_from_peer(options(&runtime, &source, &secure))
        .await
        .unwrap();
    let Ed2kPeerProbeOutcome::Available(prepared) = result else {
        panic!("missing validated status")
    };
    let status = prepared.availability();
    assert_eq!(status.user_hash, [0x42; 16]);
    assert_eq!(status.available_parts.as_slice(), [true, false]);
    assert_eq!(status.file_name.as_deref(), Some("Sample Probe.bin"));
    assert_eq!(runtime.download_resource_snapshot().connections, 1);
    assert!(runtime.try_reserve_kad_tcp_helper(addr).is_none());
    assert!(runtime.try_reserve_inbound_buddy(addr).is_none());
    drop(prepared);
    assert!(runtime.try_reserve_kad_tcp_helper(addr).is_some());
    assert!(runtime.try_reserve_inbound_buddy(addr).is_some());
    server.await.unwrap();
    assert_eq!(runtime.download_resource_snapshot().resident_bytes, before);
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
    assert!(
        runtime
            .download_jobs_after(None, 1, false)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn probe_refuses_excess_preparation_before_opening_socket() {
    let root = unique_test_dir("source-probe-admission");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let source = source(listener.local_addr().unwrap());
    let first = runtime.try_admit_source_probe().unwrap();
    let second = runtime.try_admit_source_probe().unwrap();
    assert!(matches!(
        probe_file_from_peer(options(&runtime, &source, &secure))
            .await
            .unwrap(),
        Ed2kPeerProbeOutcome::Deferred
    ));
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    drop((first, second));
    assert!(runtime.try_admit_source_probe().is_some());
}

#[tokio::test]
async fn dropped_probe_releases_connection_and_preparation_ownership() {
    let root = unique_test_dir("source-probe-cancel");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let source = source(listener.local_addr().unwrap());
    let mut probe = Box::pin(probe_file_from_peer(options(&runtime, &source, &secure)));
    let (mut stream, _) = tokio::select! {
        accepted = listener.accept() => accepted.unwrap(),
        result = &mut probe => panic!("probe ended before connection: {result:?}"),
    };
    assert_eq!(runtime.download_resource_snapshot().connections, 1);
    let addr = listener.local_addr().unwrap();
    assert!(runtime.try_reserve_kad_tcp_helper(addr).is_none());
    assert!(runtime.try_reserve_inbound_buddy(addr).is_none());
    drop(probe);
    assert!(runtime.try_reserve_kad_tcp_helper(addr).is_some());
    assert!(runtime.try_reserve_inbound_buddy(addr).is_some());
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
    let first = runtime.try_admit_source_probe().unwrap();
    let second = runtime.try_admit_source_probe().unwrap();
    let mut bytes = [0; 256];
    tokio::time::timeout(Duration::from_secs(3), async {
        while stream.read(&mut bytes).await.unwrap() != 0 {}
    })
    .await
    .unwrap();
    drop((first, second));
}

#[tokio::test]
async fn probe_deadline_releases_resources_when_peer_never_answers() {
    let root = unique_test_dir("source-probe-deadline");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let source = source(listener.local_addr().unwrap());
    let mut input = options(&runtime, &source, &secure);
    input.timeout = Duration::from_millis(100);
    let error = probe_file_from_peer(input)
        .await
        .expect_err("silent peer must exhaust the total deadline");
    assert!(error.to_string().contains("timed out"));
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
    let first = runtime.try_admit_source_probe().unwrap();
    let second = runtime.try_admit_source_probe().unwrap();
    drop((first, second));
}

#[tokio::test]
async fn probe_retires_under_unrelated_control_packet_flood() {
    let root = unique_test_dir("source-probe-flood");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let source = source(addr);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
        stream.write_all(&test_peer_hello(addr)).await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
        assert_eq!(read_packet(&mut stream).await[5], OP_MULTIPACKET_EXT2);
        let flood = encode_packet(OP_EMULEPROT, OP_BUDDYPONG, &[]).repeat(65);
        stream.write_all(&flood).await.unwrap();
        let mut bytes = [0; 64];
        let _ = stream.read(&mut bytes).await;
    });
    let error = probe_file_from_peer(options(&runtime, &source, &secure))
        .await
        .expect_err("flood must retire the probe");
    assert!(error.to_string().contains("packet allowance"));
    server.await.unwrap();
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
}

#[tokio::test]
async fn prepared_peer_persists_status_and_downloads_on_the_original_socket() {
    for envelope in [OP_MULTIPACKET_EXT2, OP_MULTIPACKET_EXT, OP_MULTIPACKET] {
        prepared_peer_download_with_envelope(envelope).await;
    }
}

async fn prepared_peer_download_with_envelope(envelope: u8) {
    let root = unique_test_dir("prepared-peer-download");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let payload = vec![0x63; 128 * 1024];
    let hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        "Sample.bin".into(),
        payload.len() as u64,
    );
    let other = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        Ed2kHash([0x73; 16]),
        "Other.bin".into(),
        payload.len() as u64,
    );
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut source = source(addr);
    source.file_hash = hash;
    let size = payload.len() as u64;
    let server_payload = payload.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
        let mut hello = test_peer_hello(addr);
        if envelope != OP_MULTIPACKET_EXT2 {
            let mut flags = emule_misc_options2(emule_connect_options(false), false) & !(1 << 13);
            if envelope == OP_MULTIPACKET {
                flags &= !(1 << 5);
            }
            super::startup_metadata::replace_short_u32_tag(
                &mut hello,
                CT_EMULE_MISCOPTIONS2,
                flags,
            );
        }
        stream.write_all(&hello).await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
        assert_eq!(read_packet(&mut stream).await[5], envelope);
        let response = if envelope == OP_MULTIPACKET_EXT2 {
            encode_startup_multipacket_ext2_answer(&hash, size, "Sample.bin", false)
        } else {
            crate::ed2k_tcp::codec::encode_multipacket_answer(
                &hash,
                "Sample.bin",
                crate::ed2k_string::Ed2kStringEncoding::Utf8,
                true,
                None,
                None,
            )
            .unwrap()
        };
        stream.write_all(&response).await.unwrap();
        // Preparation omitted SX2. Admission sends it once before joining the
        // upload queue, without another HELLO or metadata request on this socket.
        let expected = if envelope == OP_MULTIPACKET_EXT2 {
            encode_request_sources2(&hash)
        } else {
            let mut body = hash.0.to_vec();
            if envelope == OP_MULTIPACKET_EXT {
                body.extend_from_slice(&size.to_le_bytes());
            }
            body.extend_from_slice(&[OP_REQUESTSOURCES2, 4, 0, 0]);
            encode_packet(OP_EMULEPROT, envelope, &body)
        };
        assert_eq!(read_packet(&mut stream).await, expected);
        if envelope != OP_MULTIPACKET_EXT2 {
            assert_eq!(
                read_packet(&mut stream).await,
                encode_aich_file_hash_request(&hash)
            );
        }
        let (requested_hash, ranges) =
            accept_upload_and_read_parts_request(&mut stream, false).await;
        assert_eq!(requested_hash, hash);
        for (start, end) in ranges {
            stream
                .write_all(
                    &encode_sending_part(
                        &hash,
                        start,
                        end,
                        &server_payload[start as usize..end as usize],
                        false,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
        }
        let mut bytes = [0; 256];
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while !matches!(stream.read(&mut bytes).await, Ok(0) | Err(_)) {}
        })
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "handoff must not redial"
        );
    });
    let before = runtime.download_resource_snapshot().resident_bytes;
    let prepared = {
        let probe_source = source.clone();
        let verified = vec![false];
        let mut input = options(&runtime, &probe_source, &secure);
        input.file_size = size;
        input.verified_parts = &verified;
        let Ed2kPeerProbeOutcome::Available(prepared) = probe_file_from_peer(input).await.unwrap()
        else {
            panic!("missing prepared peer")
        };
        prepared
    };
    assert_eq!(runtime.download_resource_snapshot().resident_bytes, before);
    assert!(prepared.remember_availability(other.token).await.is_err());
    assert_worker_owned(&prepared);
    prepared.remember_availability(job.token).await.unwrap();
    let observed = runtime
        .download_source_availability_after(job.token, 0, i64::MAX, 0, 256)
        .await
        .unwrap();
    assert_eq!(observed.len(), 1);
    assert!(observed[0].has_part(0));
    drop(observed);
    assert_eq!(runtime.download_resource_snapshot().resident_bytes, before);
    drop(runtime.ensure_job(&job).await.unwrap());
    let result = prepared
        .download(Ed2kPreparedDownloadOptions {
            job_token: job.token,
            timeout: Duration::from_secs(3),
            current_source_count: 0,
            upload_context: None,
            established_context: None,
            reask_register: None,
        })
        .await
        .unwrap();
    assert_eq!(result, Ed2kPeerDownloadOutcome::Completed);
    assert_eq!(runtime.available_sources_per_part(job.token, 1), [1]);
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
    let first = runtime.try_admit_source_probe().unwrap();
    let second = runtime.try_admit_source_probe().unwrap();
    drop((first, second));
    server.await.unwrap();
    assert_eq!(
        runtime.manifest(job.token).await.unwrap().pieces[0].bytes_written,
        size
    );
}

#[tokio::test]
async fn prepared_rare_part_is_the_first_request_parts_offset() {
    for promote_rare in [false, true] {
        let root = unique_test_dir("prepared-rare-part-first-request");
        let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
        let secure = test_peer_secure_ident();
        let size = 2 * ED2K_PART_SIZE + 1;
        let hashes = [[0x10; 16], [0x11; 16], [0x12; 16]];
        let mut master = Md4::new();
        for part in hashes {
            master.update(part);
        }
        let hash = Ed2kHash::from_bytes(master.finalize().into());
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "Sample.bin".into(),
            size,
        );

        // Only the selected socket carries both full parts. The other peer
        // contributes a real probe reply for part zero and then disconnects.
        let mut selected = None;
        for (identity, status, selected_peer) in
            [([0x41; 16], 0b001, false), ([0x42; 16], 0b011, true)]
        {
            let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut source = source(addr);
            source.file_hash = hash;
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
                stream
                    .write_all(&test_peer_hello_with_obfuscation(addr, identity, false))
                    .await
                    .unwrap();
                assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
                let request = read_packet(&mut stream).await;
                assert_startup_multipacket_ext2_with_source_exchange(
                    request[0],
                    request[5],
                    &request[6..],
                    &hash,
                    size,
                    true,
                    false,
                );
                let answer = crate::ed2k_tcp::encode_multipacket_ext2_answer(
                    &Ed2kFileIdentifier {
                        file_hash: hash,
                        file_size: Some(size),
                        aich_root: None,
                    },
                    "Sample.bin",
                    crate::ed2k_string::Ed2kStringEncoding::Utf8,
                    true,
                    Some(&[3, 0, status]),
                )
                .unwrap();
                stream.write_all(&answer).await.unwrap();
                if selected_peer {
                    let (requested_hash, ranges) =
                        accept_upload_and_read_parts_request(&mut stream, false).await;
                    assert_eq!(requested_hash, hash);
                    assert_eq!(
                        ranges.first().map(|range| range.0),
                        Some(if promote_rare { ED2K_PART_SIZE } else { 0 }),
                    );
                } else {
                    let mut byte = [0];
                    assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
                }
            });
            let mut input = options(&runtime, &source, &secure);
            input.file_size = size;
            input.job_token = Some(job.token);
            let Ed2kPeerProbeOutcome::Available(prepared) =
                probe_file_from_peer(input).await.unwrap()
            else {
                panic!("expected prepared availability report");
            };
            prepared.remember_availability(job.token).await.unwrap();
            if selected_peer {
                selected = Some((prepared, server));
            } else {
                drop(prepared);
                server.await.unwrap();
            }
        }
        let (mut prepared, server) = selected.unwrap();
        let availability = prepared.availability();
        let opportunity = runtime
            .download_live_source_rare_opportunity(
                job.token,
                size,
                availability.peer,
                availability.user_hash,
                Arc::clone(&availability.available_parts),
                availability.observed_at,
            )
            .await
            .unwrap();
        assert!(opportunity.is_some());
        if promote_rare {
            prepared.set_rare_opportunity(opportunity);
        }

        let selected = runtime
            .begin_download_job_execution(job.token, None)
            .await
            .unwrap();
        let token = selected.as_ref().unwrap().token;
        drop(selected);
        let execution =
            crate::ed2k_transfer::new_transfer_job(token, hash, "Sample.bin".into(), size);
        drop(runtime.ensure_job(&execution).await.unwrap());
        drop(
            runtime
                .store_md4_hashset(token, hashes.to_vec())
                .await
                .unwrap(),
        );
        let outcome = prepared
            .download(Ed2kPreparedDownloadOptions {
                job_token: token,
                timeout: Duration::from_secs(3),
                current_source_count: usize::MAX,
                upload_context: None,
                established_context: None,
                reask_register: None,
            })
            .await
            .unwrap();
        assert_eq!(outcome, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn prepared_status_is_applied_before_cached_hashes_can_join_the_queue() {
    let root = unique_test_dir("prepared-peer-no-needed-parts");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let secure = test_peer_secure_ident();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let source = source(addr);
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        source.file_hash,
        "Sample.bin".into(),
        16,
    );
    drop(runtime.ensure_job(&job).await.unwrap());
    drop(
        runtime
            .store_md4_hashset(job.token, Vec::new())
            .await
            .unwrap(),
    );
    assert!(runtime.note_download_source_part_bitmap(
        job.token,
        addr,
        Some([0x42; 16]),
        None,
        vec![true],
    ));
    let hash = source.file_hash;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_HELLO);
        stream.write_all(&test_peer_hello(addr)).await.unwrap();
        assert_eq!(read_packet(&mut stream).await[5], OP_SECIDENTSTATE);
        let request = read_packet(&mut stream).await;
        assert_eq!(request[5], OP_MULTIPACKET_EXT2);
        assert!(request.ends_with(&[OP_REQUESTFILENAME, 1, 0, 0, 1, 0]));
        let answer = crate::ed2k_tcp::encode_multipacket_ext2_answer(
            &Ed2kFileIdentifier {
                file_hash: hash,
                file_size: Some(16),
                aich_root: None,
            },
            "Sample.bin",
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
            true,
            Some(&[1, 0, 0]),
        )
        .unwrap();
        stream.write_all(&answer).await.unwrap();
        let mut bytes = [0; 6];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), stream.read(&mut bytes))
                .await
                .unwrap()
                .unwrap(),
            0,
            "no-needed-parts status must prevent an upload-queue request"
        );
    });
    let mut input = options(&runtime, &source, &secure);
    input.file_size = 16;
    input.job_token = Some(job.token);
    let Ed2kPeerProbeOutcome::Available(prepared) = probe_file_from_peer(input).await.unwrap()
    else {
        panic!("missing prepared peer")
    };
    assert_eq!(prepared.availability().available_parts.as_slice(), [false]);
    let result = prepared
        .download(Ed2kPreparedDownloadOptions {
            job_token: job.token,
            timeout: Duration::from_secs(3),
            current_source_count: usize::MAX,
            upload_context: None,
            established_context: None,
            reask_register: None,
        })
        .await
        .unwrap();
    assert_eq!(result, Ed2kPeerDownloadOutcome::NoNeededParts);
    server.await.unwrap();
    assert_eq!(runtime.download_resource_snapshot().connections, 0);
}
