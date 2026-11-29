use super::*;
use crate::ed2k_tcp::tests::listener_fixture::{
    ListenerTestRuntime, connect_peer_and_exchange_hello, listener_hello_identity,
    peer_hello_identity,
};

/// A part that fails MD4 verification must trigger an OP_AICHREQUEST to the
/// peer (master `CPartFile::HashSinglePart` failure -> `RequestAICHRecovery`),
/// instead of silently re-downloading the whole part. The peer here delivers a
/// corrupt single part and then asserts it receives an OP_AICHREQUEST for that
/// part carrying the file's trusted AICH master hash.
#[tokio::test]
async fn corrupt_part_triggers_aich_recovery_request() {
    exercise_recovery(false).await;
}

#[tokio::test]
async fn solicited_recovery_answer_is_consumed_once_on_the_download_session() {
    exercise_recovery(true).await;
}

async fn exercise_recovery(answer_request: bool) {
    let mut inbound = ListenerTestRuntime::new(
        "ed2k-corrupt-part-aich-request",
        listener_hello_identity(),
        [0x25; 16],
        0x1122_3344,
    )
    .await;
    let transfer_runtime = Arc::clone(&inbound.transfer_runtime);
    let inbound_session =
        answer_request.then(|| (inbound.peer_addr, inbound.spawn_listener_connections(1)));
    // 200 KB single-part file: larger than EMBLOCKSIZE so the master recovery
    // guard (file_size > PARTSIZE * part + EMBLOCKSIZE) admits part 0.
    let payload = vec![0x5A; 200 * 1024];
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "corrupt.bin".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();
    // Seed a trusted AICH master root so recovery can be solicited.
    let (trusted_root, proof) =
        crate::ed2k_transfer::test_support::recovery_answer_for_part(&payload, 0);
    transfer_runtime
        .reconcile_aich_root(file_hash_job.token, Some(trusted_root))
        .await
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let peer_public_key = test_peer_secure_ident();
    let payload_len = payload.len() as u64;
    let recovery_runtime = Arc::clone(&transfer_runtime);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        start_plain_download_session(&mut stream, peer_addr, &peer_public_key).await;
        // Advertise the part as present (complete file status) so the downloader
        // both claims the part and is allowed to ask this peer for recovery.
        answer_startup_metadata(&mut stream, &file_hash, payload_len, "corrupt.bin", true).await;
        stream
            .write_all(&encode_aich_file_hash_answer(&file_hash, trusted_root))
            .await
            .unwrap();

        // Accept the upload then answer every requested block with corrupt bytes
        // until the whole part is delivered. The 200 KB part spans two blocks,
        // and the request window may fetch them across several frames, so loop
        // until the local MD4 re-check fails and the downloader reacts.
        let start_upload = read_packet(&mut stream).await;
        assert_eq!(start_upload[0], OP_EDONKEYPROT);
        assert_eq!(start_upload[5], OP_STARTUPLOADREQ);
        stream.write_all(&encode_accept_upload_req()).await.unwrap();

        let request = loop {
            let packet = read_packet(&mut stream).await;
            match (packet[0], packet[5]) {
                (OP_EDONKEYPROT, OP_REQUESTPARTS) => {
                    let (requested_hash, ranges) =
                        decode_request_parts_payload(&packet[6..], false).unwrap();
                    assert_eq!(requested_hash, file_hash);
                    for (start, end) in ranges {
                        let mut corrupt = payload[start as usize..end as usize].to_vec();
                        if start == 0 {
                            corrupt[0] ^= 1;
                        }
                        let frame =
                            encode_sending_part(&file_hash, start, end, &corrupt, false).unwrap();
                        stream.write_all(&frame).await.unwrap();
                    }
                }
                (OP_EMULEPROT, OP_AICHREQUEST) => {
                    break decode_aich_recovery_request_payload(&packet[6..]).unwrap();
                }
                (proto, op) => panic!("unexpected packet 0x{proto:02X}/0x{op:02X} during recovery"),
            }
        };
        assert_eq!(request.file_hash, file_hash);
        assert_eq!(request.part, 0);
        assert_eq!(request.master_hash, trusted_root);
        if let Some((inbound_addr, inbound_task)) = inbound_session {
            let response =
                crate::ed2k_tcp::encode_aich_recovery_answer(&file_hash, 0, trusted_root, &proof);
            let mut other_peer =
                connect_peer_and_exchange_hello(inbound_addr, peer_hello_identity()).await;
            other_peer.write_all(&response).await.unwrap();
            // The INFO reply witnesses that the unrelated listener processed
            // the preceding proof before the requesting session gets it.
            other_peer
                .write_all(&encode_packet(OP_EMULEPROT, OP_EMULEINFO, &[0]))
                .await
                .unwrap();
            read_until_opcode(&mut other_peer, OP_EMULEPROT, OP_EMULEINFOANSWER).await;
            assert_eq!(recovery_runtime.recovery_payload_reads(), 0);
            drop(other_peer);
            inbound_task.await.unwrap();

            let wrong_file = emulebb_kad_proto::Ed2kHash([0; 16]);
            let mismatched =
                crate::ed2k_tcp::encode_aich_recovery_answer(&wrong_file, 0, trusted_root, &proof);
            stream.write_all(&mismatched).await.unwrap();
            stream.write_all(&response).await.unwrap();
            stream.write_all(&response).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut remainder = Vec::new();
            let _ = stream.read_to_end(&mut remainder).await;
        }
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
            user_hash: [0x14; 16],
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
        "corrupt.bin".to_string(),
        payload_len,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    // A proof can salvage the good block; the corrupt block still needs bytes.
    assert_eq!(result, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);

    // The corrupt part was reset for re-download, not left verified.
    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    assert!(!manifest.completed);
    // An MD4 part failure alone must NOT ban the sender: the oracle only gaps
    // the part and requests AICH recovery (PartFile.cpp:5184-5199); a ban
    // requires AICH block attribution crossing the CorruptionBlackBox 32%
    // corrupt-share threshold (CorruptionBlackBox.cpp:233-309).
    if !answer_request {
        assert!(!transfer_runtime.is_client_banned(Some(test_bind_ip()), None));
    }
    assert_eq!(
        transfer_runtime.recovery_payload_reads(),
        usize::from(answer_request)
    );
    server.await.unwrap();
}

#[tokio::test]
async fn unavailable_recovery_retries_on_an_already_connected_idle_source() {
    exercise_alternate_recovery(FirstRecoveryResult::Unavailable).await;
}

#[tokio::test]
async fn invalid_aich_proof_retries_on_an_already_connected_idle_source() {
    exercise_alternate_recovery(FirstRecoveryResult::InvalidProof).await;
}

#[tokio::test]
async fn aich_disconnect_retries_on_an_already_connected_idle_source() {
    exercise_alternate_recovery(FirstRecoveryResult::Disconnected).await;
}

enum FirstRecoveryResult {
    Unavailable,
    InvalidProof,
    Disconnected,
}

async fn exercise_alternate_recovery(first_result: FirstRecoveryResult) {
    let root = unique_test_dir("ed2k-aich-retry-alternate");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5A; 200 * 1024];
    let payload_len = payload.len() as u64;
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        file_hash,
        "retry.bin".into(),
        payload_len,
    );
    runtime.ensure_job(&job).await.unwrap();
    let (master, proof) = crate::ed2k_transfer::test_support::recovery_answer_for_part(&payload, 0);
    runtime
        .reconcile_aich_root(job.token, Some(master))
        .await
        .unwrap();
    let first = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let second = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = second.local_addr().unwrap();

    let identifier = super::super::super::Ed2kFileIdentifier {
        file_hash,
        file_size: Some(payload_len),
        aich_root: Some(master),
    };
    let (asked_first, first_asked) = tokio::sync::oneshot::channel();
    let (idle, alternate_idle) = tokio::sync::oneshot::channel();
    let (asked_second, second_asked) = tokio::sync::oneshot::channel();
    let (declined, unavailable_sent_at) = tokio::sync::oneshot::channel();

    let first_server = async {
        let mut stream = start_recovery_fixture_peer(first, [1; 16], &identifier).await;
        stream.write_all(&encode_accept_upload_req()).await.unwrap();
        loop {
            let packet = read_packet(&mut stream).await;
            match (packet[0], packet[5]) {
                (OP_EDONKEYPROT, OP_REQUESTPARTS) => {
                    let (_, ranges) = decode_request_parts_payload(&packet[6..], false).unwrap();
                    for (start, end) in ranges {
                        let mut corrupt = payload[start as usize..end as usize].to_vec();
                        if start == 0 {
                            corrupt[0] ^= 1;
                        }
                        let frame =
                            encode_sending_part(&file_hash, start, end, &corrupt, false).unwrap();
                        stream.write_all(&frame).await.unwrap();
                    }
                }
                (OP_EMULEPROT, OP_AICHREQUEST) => {
                    let request = decode_aich_recovery_request_payload(&packet[6..]).unwrap();
                    assert_eq!(
                        (request.file_hash, request.part, request.master_hash),
                        (file_hash, 0, master)
                    );
                    break;
                }
                (_, opcode) => panic!("unexpected opcode {opcode:#04x}"),
            }
        }
        asked_first.send(()).unwrap();
        alternate_idle.await.unwrap();
        declined.send(tokio::time::Instant::now()).unwrap();
        match first_result {
            FirstRecoveryResult::Unavailable => {
                stream
                    .write_all(&encode_aich_recovery_failure_answer(&file_hash))
                    .await
                    .unwrap();
                assert!(!runtime.is_client_banned(Some(test_bind_ip()), None));
            }
            FirstRecoveryResult::InvalidProof => stream
                .write_all(&crate::ed2k_tcp::encode_aich_recovery_answer(
                    &file_hash, 0, master, &[0xff; 4],
                ))
                .await
                .unwrap(),
            FirstRecoveryResult::Disconnected => stream.shutdown().await.unwrap(),
        }
        // An answering connection stays open until the alternate receives its
        // request. It cannot release its reservation by disconnecting early.
        second_asked.await.unwrap();
        if !matches!(first_result, FirstRecoveryResult::Disconnected) {
            stream.shutdown().await.unwrap();
        }
        let mut remainder = Vec::new();
        let _ = stream.read_to_end(&mut remainder).await;
    };
    let second_server = async {
        let mut stream = start_recovery_fixture_peer(second, [2; 16], &identifier).await;
        // No further packet (including queue rank) is sent before the retry.
        idle.send(()).unwrap();
        let packet = read_packet(&mut stream).await;
        let received_at = tokio::time::Instant::now();
        assert!(
            received_at.saturating_duration_since(unavailable_sent_at.await.unwrap())
                >= Duration::from_millis(900),
            "alternate sent too early to be a released and delayed retry",
        );
        assert_eq!((packet[0], packet[5]), (OP_EMULEPROT, OP_AICHREQUEST));
        let request = decode_aich_recovery_request_payload(&packet[6..]).unwrap();
        assert_eq!(
            (request.file_hash, request.part, request.master_hash),
            (file_hash, 0, master)
        );
        asked_second.send(()).unwrap();
        stream
            .write_all(&crate::ed2k_tcp::encode_aich_recovery_answer(
                &file_hash, 0, master, &proof,
            ))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut remainder = Vec::new();
        let _ = stream.read_to_end(&mut remainder).await;
    };
    let secure_ident = test_peer_secure_ident();
    let download = |address: SocketAddr| {
        let runtime = &runtime;
        let secure_ident = &secure_ident;
        async move {
            download_file_from_peer_test!(
                test_bind_ip(),
                &Ed2kFoundSource {
                    file_hash,
                    ip: test_bind_ip(),
                    tcp_port: address.port(),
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
                    user_hash: [0x14; 16],
                    client_id: 0,
                    tcp_port: 41001,
                    udp_port: 41000,
                    server_ip: 0,
                    server_port: 0,
                    connect_options: emule_connect_options(false),
                    direct_udp_callback: false,
                },
                secure_ident,
                runtime,
                "retry.bin".to_owned(),
                payload_len,
                Duration::from_secs(15),
            )
            .await
            .unwrap()
        }
    };
    let delayed_second = async {
        first_asked.await.unwrap();
        download(second_addr).await
    };
    let (_, _, first_result, second_result) =
        tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                first_server,
                second_server,
                download(first_addr),
                delayed_second
            )
        })
        .await
        .expect("alternate did not receive the retry");
    assert_eq!(first_result, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
    assert_eq!(
        second_result,
        Ed2kPeerDownloadOutcome::AcceptedButIncomplete
    );
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(manifest.pieces[0].block_bitmap.is_some());
    assert!(!manifest.completed);
    assert_eq!(runtime.recovery_payload_reads(), 1);
}

async fn start_recovery_fixture_peer(
    listener: TcpListener,
    user_hash: [u8; 16],
    identifier: &super::super::super::Ed2kFileIdentifier,
) -> TcpStream {
    let addr = listener.local_addr().unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLO).await;
    stream
        .write_all(&test_peer_hello_with_obfuscation(addr, user_hash, false))
        .await
        .unwrap();
    read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKET_EXT2).await;
    stream
        .write_all(&encode_startup_multipacket_ext2_answer_with_identifier(
            identifier,
            "retry.bin",
            true,
        ))
        .await
        .unwrap();
    read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_STARTUPLOADREQ).await;
    stream
}
