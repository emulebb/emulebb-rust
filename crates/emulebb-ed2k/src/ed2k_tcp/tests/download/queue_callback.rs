use super::*;
use crate::ed2k_tcp::{Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher};

#[tokio::test]
async fn callback_session_with_completed_hello_starts_upload_flow() {
    let root = unique_test_dir("ed2k-callback-session-start-upload");
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let payload = vec![0x5A; 32_768];
    let file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(Md4::digest(&payload).into());
    let file_hash_hex = file_hash.to_string();
    let file_hash_job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "callback.epub".to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&file_hash_job).await.unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut stream = TcpStream::connect(peer_addr).await.unwrap();

        stream
            .write_all(&encode_secident_state(
                ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED,
                0x4436_EEAC,
            ))
            .await
            .unwrap();

        let multipacket_request = tokio::time::timeout(
            Duration::from_secs(3),
            read_until_opcode(&mut stream, OP_EMULEPROT, super::OP_MULTIPACKET_EXT),
        )
        .await
        .unwrap();
        assert_eq!(multipacket_request[0], OP_EMULEPROT);
        assert_eq!(multipacket_request[5], super::OP_MULTIPACKET_EXT);
        assert_eq!(&multipacket_request[6..22], &file_hash.0);

        let startup_answer = encode_multipacket_answer(
            &file_hash,
            "callback.epub",
            crate::ed2k_string::Ed2kStringEncoding::Utf8,
            true,
            Some(&[0, 0]),
            None,
        )
        .unwrap();
        stream.write_all(&startup_answer).await.unwrap();

        let start_upload = tokio::time::timeout(
            Duration::from_secs(3),
            read_until_opcode(&mut stream, OP_EDONKEYPROT, super::OP_STARTUPLOADREQ),
        )
        .await
        .unwrap();
        assert_eq!(start_upload[0], OP_EDONKEYPROT);
        assert_eq!(start_upload[5], super::OP_STARTUPLOADREQ);
        assert_eq!(&start_upload[6..22], &file_hash.0);
    });

    let (stream, remote_addr) = listener.accept().await.unwrap();
    let mut transport = Ed2kPeerDispatcher::new(
        Ed2kTransport::from_parts(
            stream,
            VecDeque::new(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        ),
        remote_addr,
        Ed2kPeerConnectionOrigin::InboundAccepted(tokio::time::Instant::now()),
    );
    let secure_ident = Arc::new(
        Ed2kSecureIdent::from_private_key(generate_stock_ed2k_ident_keypair().unwrap()).unwrap(),
    );

    let result = drive_download_session(DownloadSessionOptions {
        job_token: file_hash_job.token,
        dispatcher: &mut transport,
        peer_addr: remote_addr,
        connection_route: crate::ed2k_transfer::DownloadConnectionRoute::DirectTcp,
        route_source: remote_addr.into(),
        hello_identity: Ed2kHelloIdentity {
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
        secure_ident: secure_ident.as_ref(),
        transfer_runtime: &transfer_runtime,
        file_hash,
        file_hash_hex: &file_hash_hex,
        timeout: Duration::from_secs(3),
        send_initial_requests: true,
        source_exchange_plan: Default::default(),
        initial_hello_complete: true,
        initial_secure_ident_started: true,
        peer_user_hash: None,
        peer_connect_options: None,
        connection_state: None,
        prepared_state: None,
        established_context: None,
        upload_facet: &mut crate::ed2k_tcp::PeerUploadFacet::new(remote_addr),
        upload_context: None,
        reask_register: None,
    })
    .await
    .unwrap();

    assert_eq!(result, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
    let manifest = transfer_runtime
        .manifest(file_hash_job.token)
        .await
        .unwrap();
    assert!(!manifest.completed);
    server.await.unwrap();
}
