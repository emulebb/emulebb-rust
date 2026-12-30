use super::*;
use crate::ed2k_transfer::Ed2kTransferState;

const LARGE_BROWSE_FILES: usize = 100_000;
const BROWSE_FIXTURE_FILE_SIZE: u64 = 32;

// The two fixtures need distinct IPv4 source addresses. Linux and
// Windows route all of 127/8 over loopback without adding an alias.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn two_inbound_buddy_sessions_route_independently_through_one_listener() {
    use crate::buddy_socket::ExpectedInboundBuddy;
    use emulebb_kad_proto::CallbackReq;

    let mut runtime = ListenerTestRuntime::new(
        "two-held-buddies",
        listener_hello_identity(),
        [0x3c; 16],
        0x1122_3344,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file("buddy-upload.bin", vec![0x61; 4096])
        .await;
    let address = runtime.peer_addr;
    let task = runtime.spawn_listener_connections(3);
    let registry = &runtime.buddy_registry;
    let make = |suffix: u8| ExpectedInboundBuddy {
        ip: Ipv4Addr::new(127, 0, 0, suffix),
        user_hash: [0x30 + suffix; 16],
        buddy_id: NodeId::from_bytes([0x50 + suffix; 16]),
    };
    let (first, second) = (make(1), make(2));
    let transfers = &*runtime.transfer_runtime;
    let status = || registry.serving_status(transfers, true);
    let connect = |id: ExpectedInboundBuddy| async move {
        let mut peer = peer_hello_identity();
        peer.client_id = 7;
        peer.user_hash = id.user_hash;
        assert!(
            registry
                .reserve_inbound(id, peer.tcp_port, transfers)
                .unwrap()
                .commit()
        );
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::from((id.ip, 0))).unwrap();
        let mut stream = socket.connect(address).await.unwrap();
        stream
            .write_all(&encode_hello_request(&peer))
            .await
            .unwrap();
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;
        stream
    };
    let send = |id: ExpectedInboundBuddy, suffix: u8| {
        registry.relay_callback(
            &CallbackReq {
                buddy_id: id.buddy_id,
                file_hash: Ed2kHash::from_bytes([suffix; 16]),
                tcp_port: 4662,
                crypt: (suffix == 10)
                    .then(|| emulebb_kad_proto::CallbackCrypt::new(0x07, [0x43; 16])),
            },
            Ipv4Addr::new(192, 0, 2, suffix),
        )
    };
    async fn received(stream: &mut TcpStream, id: ExpectedInboundBuddy, suffix: u8) {
        let packet = tokio::time::timeout(
            Duration::from_secs(5),
            read_until_opcode(stream, OP_EMULEPROT, OP_CALLBACK),
        )
        .await
        .unwrap();
        let len = if suffix == 10 { 56 } else { 39 };
        assert_eq!(&packet[..6], &[0xc5, len, 0, 0, 0, 0x99]);
        assert_eq!(&packet[6..22], &id.buddy_id.0);
        assert_eq!(&packet[22..38], &[suffix; 16]);
        assert_eq!(&packet[38..44], &[suffix, 2, 0, 192, 0x36, 0x12]);
        if suffix == 10 {
            assert_eq!(packet[44], 0x07);
            assert_eq!(&packet[45..], &[0x43; 16]);
        } else {
            assert_eq!(packet.len(), 44);
        }
    }
    let (mut a, mut b) = tokio::join!(connect(first), connect(second));
    assert_eq!(status().active, 2);
    assert!(send(second, 9).is_some());
    assert!(send(first, 7).is_some());
    tokio::join!(received(&mut a, first, 7), received(&mut b, second, 9));
    a.shutdown().await.unwrap();
    a.read_to_end(&mut Vec::new()).await.unwrap();
    assert_eq!(status().active, 1);
    assert!(send(first, 8).is_none());
    assert!(send(second, 10).is_some());
    received(&mut b, second, 10).await;
    let mut next = connect(first).await;
    transfers.apply_kad_buddy_max_slots(1);
    assert!(send(first, 8).is_some());
    received(&mut next, first, 8).await;
    assert_eq!(
        (status().active, status().written, status().forwarded_bytes),
        (2, 4, 193)
    );
    // Only one of the two held sockets has ordinary work at revocation.
    request_upload_file(&mut b, &file.file_hash).await;
    wait_for_upload_accept_timeout(&mut b).await;
    transfers.apply_kad_buddy_max_slots(0);
    registry.clear_inbound();
    transfers.apply_kad_buddy_max_slots(2);
    let count = tokio::time::timeout(Duration::from_secs(5), next.read(&mut [0; 1]))
        .await
        .expect("an idle revoked Buddy must close before the ordinary peer timeout")
        .unwrap();
    assert_eq!(count, 0);
    assert!(!registry.has_inbound());
    request_upload_parts(&mut b, &file.file_hash, &[(0, 4096)]).await;
    assert_eq!(
        read_upload_bytes(&mut b, &file.file_hash, 0, 4096).await,
        file.payload
    );
    b.shutdown().await.unwrap();
    task.await.unwrap();
    assert_eq!(status().active, 0);
}

#[tokio::test]
async fn held_inbound_buddy_revocation_preserves_a_queued_browse() {
    use crate::buddy_socket::ExpectedInboundBuddy;
    use crate::ed2k_tcp::PeerBrowseStatus;

    let mut runtime = ListenerTestRuntime::new(
        "buddy-pending-browse",
        listener_hello_identity(),
        [0x3c; 16],
        0x1122_3344,
    )
    .await;
    let task = runtime.spawn_listener_connections(1);
    let mut peer = peer_hello_identity();
    peer.client_id = 7;
    let id = ExpectedInboundBuddy {
        ip: test_bind_ip(),
        user_hash: peer.user_hash,
        buddy_id: NodeId::from_bytes([0x25; 16]),
    };
    let transfers = &runtime.transfer_runtime;
    let registry = &runtime.buddy_registry;
    assert!(
        registry
            .reserve_inbound(id, peer.tcp_port, transfers)
            .unwrap()
            .commit()
    );
    let mut stream = connect_peer_and_exchange_hello(runtime.peer_addr, peer.clone()).await;
    assert!(registry.has_inbound());

    // Queue the request and revoke the hold before the listener can send it.
    let browse = transfers.peer_browse_registry();
    let endpoint = SocketAddr::from((id.ip, peer.tcp_port));
    let request = browse.start(Some(id.user_hash), endpoint).unwrap();
    transfers.apply_kad_buddy_max_slots(0);
    registry.clear_inbound();
    tokio::time::timeout(Duration::from_secs(5), async {
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_ASKSHAREDDIRS).await;
        stream
            .write_all(&encode_shared_browse_denied_answer())
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        task.await.unwrap();
    })
    .await
    .expect("the pending browse must finish on the original socket");
    assert_eq!(
        browse.page(request.search_id, 0, 1).unwrap().status,
        PeerBrowseStatus::Denied
    );
}

#[tokio::test]
async fn held_inbound_buddy_expires_unless_received_activity_is_valid() {
    use crate::buddy_socket::ExpectedInboundBuddy;

    let mut runtime = ListenerTestRuntime::new(
        "held-inbound-buddy",
        listener_hello_identity(),
        [0x3c; 16],
        0x1122_3344,
    )
    .await;
    let mut peer = peer_hello_identity();
    peer.client_id = 7;
    let ip = test_bind_ip();
    assert!(
        runtime
            .buddy_registry
            .reserve_inbound(
                ExpectedInboundBuddy {
                    ip,
                    user_hash: peer.user_hash,
                    buddy_id: NodeId::from_bytes([0x25; 16]),
                },
                peer.tcp_port,
                &runtime.transfer_runtime
            )
            .unwrap()
            .commit()
    );
    let task = runtime.spawn_listener_connections(2);
    let mut stream = connect_peer_and_exchange_hello(runtime.peer_addr, peer.clone()).await;
    assert!(runtime.buddy_registry.has_inbound());

    // Disable automatic clock advances while the real socket is pending.
    let (clock_guard, clock_release) = std::sync::mpsc::channel::<()>();
    let clock_task = tokio::task::spawn_blocking(move || clock_release.recv());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(20 * 60)).await;
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_BUDDYPONG, &[]))
        .await
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_EMULEINFO, &[0]))
        .await
        .unwrap();
    read_until_opcode(&mut stream, OP_EMULEPROT, OP_EMULEINFOANSWER).await;
    tokio::time::advance(Duration::from_secs(20 * 60)).await;
    assert!(runtime.buddy_registry.has_inbound());

    // The invalid INFO still gets the legacy reply, which also proves both
    // earlier invalid frames were consumed before the next clock advance.
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_BUDDYPONG, &[1]))
        .await
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, 0xFD, &[]))
        .await
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_SIGNATURE, &[]))
        .await
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EMULEPROT, OP_EMULEINFO, &[0]))
        .await
        .unwrap();
    read_until_opcode(&mut stream, OP_EMULEPROT, OP_EMULEINFOANSWER).await;
    tokio::time::advance(Duration::from_secs(5 * 60 + 1)).await;
    tokio::time::resume();
    drop(clock_guard);
    let _ = clock_task.await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
    assert!(!runtime.buddy_registry.has_inbound());

    // After a disconnect only a new accepted offer can claim a new socket.
    assert!(
        runtime
            .buddy_registry
            .reserve_inbound(
                ExpectedInboundBuddy {
                    ip,
                    user_hash: peer.user_hash,
                    buddy_id: NodeId::from_bytes([0x25; 16])
                },
                peer.tcp_port,
                &runtime.transfer_runtime
            )
            .unwrap()
            .commit()
    );
    let mut successor = connect_peer_and_exchange_hello(runtime.peer_addr, peer.clone()).await;
    assert!(runtime.buddy_registry.has_inbound());
    // A retained upload or browse stream must lose Buddy privileges when
    // its peer reports HighID. A later HELLO cannot reclaim the role.
    for id in [0x1020_3040, 7] {
        peer.client_id = id;
        successor
            .write_all(&encode_hello_request(&peer))
            .await
            .unwrap();
        let _ = read_until_opcode(&mut successor, OP_EDONKEYPROT, OP_HELLOANSWER).await;
        assert!(!runtime.buddy_registry.has_inbound());
    }
    successor.shutdown().await.unwrap();
    successor.read_to_end(&mut Vec::new()).await.unwrap();
    task.await.unwrap();
    assert!(!runtime.buddy_registry.has_inbound());
}

#[tokio::test]
async fn inbound_rehello_moves_the_busy_port_without_promoting_the_socket() {
    let mut runtime = ListenerTestRuntime::new(
        "inbound-hello-port-change",
        listener_hello_identity(),
        [0x4a; 16],
        0x1122_3344,
    )
    .await;
    let mut peer = peer_hello_identity();
    peer.tcp_port = 4662;
    let old = SocketAddr::from((test_bind_ip(), 4662));
    let next = SocketAddr::from((test_bind_ip(), 4663));
    let task = runtime.spawn_listener_connections(1);
    let mut stream = connect_peer_and_exchange_hello(runtime.peer_addr, peer.clone()).await;
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(old)
            .is_none()
    );
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(next)
            .is_some()
    );
    peer.tcp_port = 4663;
    stream
        .write_all(&encode_hello_request(&peer))
        .await
        .unwrap();
    let _ = read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(old)
            .is_some()
    );
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(next)
            .is_none()
    );
    stream.shutdown().await.unwrap();
    stream.read_to_end(&mut Vec::new()).await.unwrap();
    task.await.unwrap();
    assert!(
        runtime
            .transfer_runtime
            .try_reserve_kad_tcp_helper(next)
            .is_some()
    );
}

async fn browse_publisher(root: &std::path::Path, file_count: usize) -> Arc<Ed2kTransferRuntime> {
    use emulebb_metadata::{MetadataSharedDirectoryRoot, MetadataStore, NativePath};
    use rusqlite::params;

    let database = root.join("large-browse.sqlite");
    let metadata = MetadataStore::open(&database).unwrap();
    let runtime =
        Ed2kTransferRuntime::load_or_create_with_metadata(root, metadata.clone()).unwrap();
    let library = root.join("private-browse-root");
    std::fs::create_dir(&library).unwrap();
    let template = root.join("unshared-evidence.bin");
    std::fs::write(&template, [0x62; BROWSE_FIXTURE_FILE_SIZE as usize]).unwrap();
    runtime
        .ingest_local_file(&template, "unshared-evidence.bin")
        .await
        .unwrap();
    let fingerprint = metadata
        .local_file_instance(&crate::long_path::long_path(&template))
        .unwrap()
        .unwrap()
        .verified_fingerprint;
    metadata
        .clone()
        .replace_shared_directory_roots(&[MetadataSharedDirectoryRoot {
            path: library.to_path_buf(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        }])
        .unwrap();

    // Seed persisted rows in one transaction. Session visibility is still
    // granted by the production membership admission on the runtime's own
    // connection. Only the browse projection is under test, so the synthetic
    // paths need no payload files.
    let mut writer = rusqlite::Connection::open(&database).unwrap();
    writer.pragma_update(None, "foreign_keys", "ON").unwrap();
    let tx = writer.transaction().unwrap();
    let (native_identity, secondary_identity, stored_fingerprint): (Vec<u8>, Option<Vec<u8>>, Vec<u8>) = tx
        .query_row(
            "SELECT native_identity,secondary_identity,verified_fingerprint FROM local_file_instances",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    {
        let mut known = tx.prepare(
            "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
             VALUES(?1,?2,?3,0,0,0) RETURNING id",
        ).unwrap();
        let mut path = tx.prepare(
            "INSERT INTO local_paths(display_path,native_path,search_key,platform,sort_key,file_name_search_key)
             VALUES(?1,?2,?3,?4,?3,?5) RETURNING id",
        ).unwrap();
        let mut instance = tx.prepare(
            "INSERT INTO local_file_instances(path_id,known_file_id,size_bytes,native_identity,secondary_identity,verified_fingerprint,verified_at_s)
             VALUES(?1,?2,?3,?4,?5,?6,0)",
        ).unwrap();
        let mut verified = tx.prepare(
            "INSERT INTO verified_local_content(known_file_id,display_name,part_size_bytes,part_count)
             VALUES(?1,?2,?3,0)",
        ).unwrap();
        for index in 1..=file_count {
            let name = format!("browse-{index:06}.bin");
            let hash = format!("{index:016}");
            let id: i64 = known
                .query_row(
                    params![hash.as_bytes(), BROWSE_FIXTURE_FILE_SIZE as i64, name],
                    |row| row.get(0),
                )
                .unwrap();
            let native = NativePath::from(library.join(&name));
            let display = native.display_path();
            let path_id: i64 = path
                .query_row(
                    params![
                        display,
                        native.storage_bytes(),
                        display.to_lowercase(),
                        NativePath::platform(),
                        name
                    ],
                    |row| row.get(0),
                )
                .unwrap();
            instance
                .execute(params![
                    path_id,
                    id,
                    BROWSE_FIXTURE_FILE_SIZE as i64,
                    native_identity,
                    secondary_identity,
                    stored_fingerprint
                ])
                .unwrap();
            verified
                .execute(params![id, name, ED2K_PART_SIZE as i64])
                .unwrap();
        }
    }
    tx.commit().unwrap();

    let watermark = metadata.shared_root_scan_watermark(&library).unwrap();
    metadata
        .replace_root_memberships(
            &library,
            &watermark,
            (1..=file_count).map(|index| {
                let relative = std::path::PathBuf::from(format!("browse-{index:06}.bin"));
                (library.join(&relative), relative, fingerprint.clone())
            }),
        )
        .unwrap();
    assert_eq!(metadata.verified_local_share_count().unwrap(), file_count);
    Arc::new(runtime)
}

#[tokio::test]
async fn listener_and_requester_browse_one_hundred_thousand_files_over_tcp() {
    use crate::ed2k_tcp::{
        OP_ASKSHAREDDIRSANS, OP_ASKSHAREDFILESDIRANS,
        browse::{BrowsePeer, requests::PeerBrowseStatus},
        codec::shared_browse::BROWSE_MAX_PAYLOAD,
    };

    let root = tempfile::tempdir_in(unique_test_dir("ed2k-large-browse-tcp")).unwrap();
    let publisher = browse_publisher(root.path(), LARGE_BROWSE_FILES).await;
    let requester = Ed2kTransferRuntime::load_or_create(&root.path().join("requester")).unwrap();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let identity = listener_hello_identity();
    let task = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        publisher,
        identity.clone(),
    );
    let mut socket = TcpStream::connect(endpoint).await.unwrap();
    socket
        .write_all(&encode_hello_request(&peer_hello_identity()))
        .await
        .unwrap();
    let hello = read_until_opcode(&mut socket, OP_EDONKEYPROT, OP_HELLOANSWER).await;
    let hello = decode_hello_answer_profile(&hello[6..]).unwrap();
    let mut session = None;
    BrowsePeer::from_hello(&hello).bind(
        &requester,
        hello.identity.user_hash,
        endpoint,
        &mut session,
    );
    let mut session = session.unwrap();

    socket
        .write_all(&encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDFILES, &[]))
        .await
        .unwrap();
    let flat = tokio::time::timeout(
        Duration::from_secs(30),
        read_until_opcode(&mut socket, OP_EDONKEYPROT, OP_ASKSHAREDDENIEDANS),
    )
    .await
    .unwrap();
    assert!(flat[6..].is_empty());

    let registry = requester.peer_browse_registry();
    let peer_endpoint = SocketAddr::new(endpoint.ip(), identity.tcp_port);
    let browse = registry
        .start(Some(identity.user_hash), peer_endpoint)
        .unwrap();
    let mut directory_replies = 0;
    tokio::time::timeout(Duration::from_secs(90), async {
        let mut request = session.recv().await;
        while let Some(frame) = request {
            let expected = match frame[5] {
                OP_ASKSHAREDDIRS => OP_ASKSHAREDDIRSANS,
                OP_ASKSHAREDFILESDIR => OP_ASKSHAREDFILESDIRANS,
                opcode => panic!("unexpected browse request {opcode:#x}"),
            };
            socket.write_all(&frame).await.unwrap();
            let reply = read_next_edonkey_packet(&mut socket).await;
            assert_eq!(reply[5], expected);
            assert!(reply.len() - 6 <= BROWSE_MAX_PAYLOAD);
            request = session
                .handle_reply_async(expected, reply[6..].to_vec())
                .await;
            directory_replies += usize::from(expected == OP_ASKSHAREDFILESDIRANS);
        }
    })
    .await
    .unwrap();
    assert_eq!(directory_replies, LARGE_BROWSE_FILES.div_ceil(512));

    for offset in (0..LARGE_BROWSE_FILES).step_by(512) {
        let page = registry.page(browse.search_id, offset, 512).unwrap();
        assert_eq!(page.status, PeerBrowseStatus::Complete);
        assert_eq!(page.total, LARGE_BROWSE_FILES);
        assert_eq!(page.files.len(), (LARGE_BROWSE_FILES - offset).min(512));
        let directory = format!("Shared {:04}", offset / 512 + 1);
        for (index, entry) in (offset + 1..).zip(page.files) {
            assert_eq!(entry.directory.as_deref(), Some(directory.as_str()));
            assert_eq!(
                entry.file.file_hash.0.as_slice(),
                format!("{index:016}").as_bytes()
            );
            assert_eq!(entry.file.display_name, format!("browse-{index:06}.bin"));
            assert_eq!(entry.file.file_size, BROWSE_FIXTURE_FILE_SIZE);
        }
    }
    drop(socket);
    task.await.unwrap();
}

#[tokio::test]
async fn listener_denies_invalidated_browse_and_requester_preserves_saved_snapshot() {
    use crate::ed2k_tcp::{
        OP_ASKSHAREDDIRSANS, OP_ASKSHAREDFILESDIRANS, PeerBrowseStatus,
        browse::BrowsePeer,
        codec::shared_browse::{encode_browse_dir_request, split_browse_directory},
    };
    use emulebb_metadata::MetadataStore;

    const FILE_COUNT: usize = 513;
    let root = tempfile::tempdir_in(unique_test_dir("ed2k-invalidated-browse")).unwrap();
    let publisher = browse_publisher(root.path(), FILE_COUNT).await;
    let publisher_store = MetadataStore::open(root.path().join("large-browse.sqlite")).unwrap();
    let requester_store = MetadataStore::in_memory().unwrap();
    let requester = Ed2kTransferRuntime::load_or_create_with_metadata(
        &root.path().join("requester"),
        requester_store.clone(),
    )
    .unwrap();
    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let identity = listener_hello_identity();
    let task = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        publisher,
        identity.clone(),
    );
    let mut socket = TcpStream::connect(endpoint).await.unwrap();
    socket
        .write_all(&encode_hello_request(&peer_hello_identity()))
        .await
        .unwrap();
    let hello = read_until_opcode(&mut socket, OP_EDONKEYPROT, OP_HELLOANSWER).await;
    let hello = decode_hello_answer_profile(&hello[6..]).unwrap();
    let mut session = None;
    BrowsePeer::from_hello(&hello).bind(
        &requester,
        hello.identity.user_hash,
        endpoint,
        &mut session,
    );
    let mut session = session.unwrap();
    let registry = requester.peer_browse_registry();
    let peer_endpoint = SocketAddr::new(endpoint.ip(), identity.tcp_port);

    for expected_status in [PeerBrowseStatus::Complete, PeerBrowseStatus::Denied] {
        let browse = registry
            .start(Some(identity.user_hash), peer_endpoint)
            .unwrap();
        let request = tokio::time::timeout(Duration::from_secs(5), session.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request[5], OP_ASKSHAREDDIRS);
        socket.write_all(&request).await.unwrap();
        let reply = read_next_edonkey_packet(&mut socket).await;
        assert_eq!(reply[5], OP_ASKSHAREDDIRSANS);
        if expected_status == PeerBrowseStatus::Complete {
            let unknown = b"Unknown directory";
            socket
                .write_all(&encode_browse_dir_request(unknown).unwrap())
                .await
                .unwrap();
            let unknown_reply = read_next_edonkey_packet(&mut socket).await;
            assert_eq!(unknown_reply[5], OP_ASKSHAREDFILESDIRANS);
            assert_eq!(
                split_browse_directory(&unknown_reply[6..]).unwrap(),
                (unknown.as_slice(), [0; 4].as_slice())
            );
        }
        let mut request = session
            .handle_reply_async(reply[5], reply[6..].to_vec())
            .await
            .unwrap();
        for label in [b"Shared 0001", b"Shared 0002"] {
            assert_eq!(request[5], OP_ASKSHAREDFILESDIR);
            assert_eq!(split_browse_directory(&request[6..]).unwrap().0, label);
            socket.write_all(&request).await.unwrap();
            let reply = read_next_edonkey_packet(&mut socket).await;
            let next_request = session
                .handle_reply_async(reply[5], reply[6..].to_vec())
                .await;
            if label == b"Shared 0001" {
                assert_eq!(reply[5], OP_ASKSHAREDFILESDIRANS);
                request = next_request.unwrap();
                if expected_status == PeerBrowseStatus::Denied {
                    assert!(
                        publisher_store
                            .set_shared_root_accessible(
                                &root.path().join("private-browse-root"),
                                false,
                            )
                            .unwrap()
                    );
                }
            } else {
                if expected_status == PeerBrowseStatus::Denied {
                    assert_eq!(reply[5], OP_ASKSHAREDDENIEDANS);
                    assert!(reply[6..].is_empty());
                } else {
                    assert_eq!(reply[5], OP_ASKSHAREDFILESDIRANS);
                }
                assert!(next_request.is_none());
            }
        }
        let page = registry.page(browse.search_id, 0, 0).unwrap();
        assert_eq!(page.status, expected_status);
        assert_eq!(
            page.total,
            if expected_status == PeerBrowseStatus::Complete {
                FILE_COUNT
            } else {
                FILE_COUNT - 1
            }
        );
        let peer_id = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let peers = requester_store
                    .list_known_peers(0, None, 1, Some(identity.user_hash))
                    .unwrap();
                if let Some(peer) = peers.first()
                    && peer.browse_status == Some(expected_status)
                {
                    break peer.id;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("browse status was not persisted");
        let saved = requester_store
            .saved_peer_browse(peer_id, "", Some("Shared 0002"), 0, 1)
            .unwrap()
            .unwrap();
        assert_eq!(saved.total, 1);
        assert_eq!(saved.files[0].file_hash, *b"0000000000000513");
    }

    socket
        .write_all(&encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDDIRS, &[]))
        .await
        .unwrap();
    let reply = read_next_edonkey_packet(&mut socket).await;
    assert_eq!(reply[5], OP_ASKSHAREDDIRSANS);
    assert_eq!(reply[6..], [0; 4]);
    drop(socket);
    task.await.unwrap();
}

#[tokio::test]
async fn listener_disconnects_browse_on_oversized_directory_answer() {
    use crate::ed2k_string::Ed2kStringEncoding;
    use crate::ed2k_tcp::{
        OP_ASKSHAREDDIRSANS, OP_ASKSHAREDFILESDIRANS, PeerBrowseStatus,
        codec::shared_browse::{
            PeerBrowseEncoding, PeerBrowseFile, encode_browse_dirs, encode_browse_files,
            split_browse_directory,
        },
    };

    let mut runtime = ListenerTestRuntime::new(
        "ed2k-oversized-browse-answer",
        listener_hello_identity(),
        [0x69; 16],
        0x1122_3344,
    )
    .await;
    let connection = runtime.spawn_listener_results(1);
    let peer = peer_hello_identity();
    let mut stream = connect_peer_and_exchange_hello(runtime.peer_addr, peer.clone()).await;
    let registry = runtime.transfer_runtime.peer_browse_registry();
    let endpoint = SocketAddr::new(runtime.peer_addr.ip(), peer.tcp_port);
    let browse = registry.start(Some(peer.user_hash), endpoint).unwrap();

    let valid_dir = b"Music".to_vec();
    let oversized_dir = b"Videos".to_vec();
    let file = PeerBrowseFile {
        file_hash: Ed2kHash::from_bytes([0x71; 16]),
        display_name: "valid.bin".into(),
        file_size: 42,
        metadata: None,
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_ASKSHAREDDIRS).await;
        let directories = encode_browse_dirs(&[valid_dir.clone(), oversized_dir.clone()]).unwrap();
        assert_eq!(directories[5], OP_ASKSHAREDDIRSANS);
        stream.write_all(&directories).await.unwrap();

        let request = read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_ASKSHAREDFILESDIR).await;
        assert_eq!(split_browse_directory(&request[6..]).unwrap().0, valid_dir);
        let answer = encode_browse_files(
            std::slice::from_ref(&file),
            Some(&valid_dir),
            PeerBrowseEncoding {
                strings: Ed2kStringEncoding::Utf8,
                compact_tags: true,
                integer_media_length: true,
                numeric_media_tags: false,
                emule_family: true,
                supports_large_files: true,
                local_endpoint: None,
            },
        )
        .unwrap();
        stream.write_all(&answer).await.unwrap();

        let request = read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_ASKSHAREDFILESDIR).await;
        assert_eq!(
            split_browse_directory(&request[6..]).unwrap().0,
            oversized_dir
        );
        let interim = registry.page(browse.search_id, 0, 8).unwrap();
        assert_eq!(interim.status, PeerBrowseStatus::Pending);
        assert_eq!(interim.total, 1);

        // The length field includes the opcode. Keep the socket open and omit
        // the body so waiting for an oversized payload fails the deadline.
        let payload_len = 2_000_001_u32;
        let mut header = [OP_EDONKEYPROT, 0, 0, 0, 0, OP_ASKSHAREDFILESDIRANS];
        header[1..5].copy_from_slice(&(payload_len + 1).to_le_bytes());
        stream.write_all(&header).await.unwrap();

        let mut remaining = Vec::new();
        stream.read_to_end(&mut remaining).await.unwrap();
        let results = connection.await.unwrap();
        let error = results.into_iter().next().unwrap().unwrap_err();
        assert!(format!("{error:#}").contains("oversized eD2k peer packet length 2000001"));
    })
    .await
    .expect("browse connection did not reject the oversized directory header");

    let page = registry.page(browse.search_id, 0, 8).unwrap();
    assert_eq!(page.status, PeerBrowseStatus::Disconnected);
    assert_eq!(page.total, 1);
    assert_eq!(page.files.len(), 1);
    assert_eq!(page.files[0].directory.as_deref(), Some("Music"));
    assert_eq!(page.files[0].file, file);
}

async fn read_next_edonkey_packet(stream: &mut TcpStream) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let packet = read_packet(stream).await;
            if packet[0] == OP_EDONKEYPROT {
                break packet;
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn listener_file_status_respects_stock_large_file_capability() {
    use crate::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX;

    let root = unique_test_dir("ed2k-large-file-capability");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let boundary = Ed2kHash::from_bytes([0x71; 16]);
    let large = Ed2kHash::from_bytes([0x72; 16]);
    for (hash, size) in [
        (boundary, ED2K_LEGACY_FILE_SIZE_MAX),
        (large, ED2K_LEGACY_FILE_SIZE_MAX + 1),
    ] {
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "sample.bin".to_string(),
            size,
        );
        runtime.ensure_job(&job).await.unwrap();
    }

    for supports_large_files in [false, true] {
        let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let server = spawn_single_listener_connection(
            listener,
            test_dht().await,
            Arc::new(RwLock::new(Ed2kServerState::default())),
            Arc::new(Mutex::new(KadFirewallState::default())),
            listener_secure_ident(),
            Arc::clone(&runtime),
            listener_hello_identity(),
        );
        let mut hello = encode_hello_request(&peer_hello_identity());
        let misc_header = [TAGTYPE_UINT32, 1, 0, CT_EMULE_MISCOPTIONS2];
        let tag_value = hello
            .windows(4)
            .position(|part| part == misc_header)
            .unwrap()
            + 4;
        assert_ne!(hello[tag_value] & 0x10, 0);
        if !supports_large_files {
            hello[tag_value] &= !0x10;
        }
        let mut stream = TcpStream::connect(peer_addr).await.unwrap();
        stream.write_all(&hello).await.unwrap();
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;

        for (hash, opcode) in [
            (boundary, OP_FILESTATUS),
            (
                large,
                if supports_large_files {
                    OP_FILESTATUS
                } else {
                    OP_FILEREQANSNOFIL
                },
            ),
        ] {
            stream
                .write_all(&encode_packet(OP_EDONKEYPROT, OP_SETREQFILEID, &hash.0))
                .await
                .unwrap();
            let packet = read_next_edonkey_packet(&mut stream).await;
            assert_eq!(packet[5], opcode);
            assert_eq!(&packet[6..22], &hash.0);
        }
        drop(stream);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn listener_refuses_filename_part_count_mismatches_and_keeps_connection() {
    let root = unique_test_dir("ed2k-filename-part-count-refusal");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let file_size = 2 * ED2K_PART_SIZE + 1;
    let part = vec![0x41; ED2K_PART_SIZE as usize];
    let part_hash: [u8; 16] = Md4::digest(&part).into();
    let part_hashes = vec![part_hash, part_hash, Md4::digest([0]).into()];
    let mut file_hasher = Md4::new();
    for part_hash in &part_hashes {
        file_hasher.update(part_hash);
    }
    let hash = Ed2kHash::from_bytes(file_hasher.finalize().into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        "partial.bin".to_string(),
        file_size,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, part_hashes)
        .await
        .unwrap();
    runtime.store_piece_data(job.token, 0, &part).await.unwrap();
    assert!(
        runtime
            .local_file_request_entry(&hash)
            .await
            .unwrap()
            .is_some()
    );

    for version in [1, 2] {
        let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let server = spawn_single_listener_connection(
            listener,
            test_dht().await,
            Arc::new(RwLock::new(Ed2kServerState::default())),
            Arc::new(Mutex::new(KadFirewallState::default())),
            listener_secure_ident(),
            Arc::clone(&runtime),
            listener_hello_identity(),
        );
        let mut hello = encode_hello_request(&peer_hello_identity());
        let misc_header = [TAGTYPE_UINT32, 1, 0, CT_EMULE_MISCOPTIONS1];
        let version_byte = hello
            .windows(4)
            .position(|part| part == misc_header)
            .unwrap()
            + 5;
        hello[version_byte] = (hello[version_byte] & 0xf0) | version;
        let mut stream = TcpStream::connect(peer_addr).await.unwrap();
        stream.write_all(&hello).await.unwrap();
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_HELLOANSWER).await;
        read_until_opcode(&mut stream, OP_EMULEPROT, OP_SECIDENTSTATE).await;

        for (protocol, opcode, expected_reply) in [
            (OP_EDONKEYPROT, OP_REQUESTFILENAME, OP_REQFILENAMEANSWER),
            (OP_EMULEPROT, OP_MULTIPACKET, OP_MULTIPACKETANSWER),
            (OP_EMULEPROT, OP_MULTIPACKET_EXT, OP_MULTIPACKETANSWER),
            (OP_EMULEPROT, OP_MULTIPACKET_EXT2, OP_MULTIPACKETANSWER_EXT2),
        ] {
            let request = |part_count: u16| {
                let mut payload = Vec::new();
                if opcode == OP_MULTIPACKET_EXT2 {
                    Ed2kFileIdentifier {
                        file_hash: hash,
                        file_size: Some(file_size),
                        aich_root: None,
                    }
                    .encode_into(&mut payload);
                } else {
                    payload.extend_from_slice(&hash.0);
                    if opcode == OP_MULTIPACKET_EXT {
                        payload.extend_from_slice(&file_size.to_le_bytes());
                    }
                }
                if protocol == OP_EMULEPROT {
                    payload.extend_from_slice(&[OP_SETREQFILEID, OP_REQUESTFILENAME]);
                }
                payload.extend_from_slice(&part_count.to_le_bytes());
                payload.push(0);
                if version == 2 {
                    payload.extend_from_slice(&0u16.to_le_bytes());
                }
                encode_packet(protocol, opcode, &payload)
            };
            stream.write_all(&request(2)).await.unwrap();
            let refused = tokio::time::timeout(Duration::from_secs(5), read_packet(&mut stream))
                .await
                .unwrap_or_else(|_| {
                    panic!("missing refusal for version {version}, opcode {opcode:#04x}")
                });
            assert_eq!(refused, encode_file_req_ans_nofil(&hash));

            if opcode == OP_MULTIPACKET_EXT2 {
                let mut unsupported = vec![
                    Ed2kFileIdentifier::INCLUDE_MD4 | Ed2kFileIdentifier::MANDATORY_OPTION_BITS,
                ];
                unsupported.extend_from_slice(&hash.0);
                unsupported.push(OP_SETREQFILEID);
                let mut requests = encode_packet(protocol, opcode, &unsupported);
                requests.extend(encode_packet(protocol, opcode, &[0, OP_SETREQFILEID]));
                stream.write_all(&requests).await.unwrap();
            }
            stream.write_all(&request(3)).await.unwrap();
            let accepted = tokio::time::timeout(Duration::from_secs(5), read_packet(&mut stream))
                .await
                .unwrap_or_else(|_| {
                    panic!("missing answer for version {version}, opcode {opcode:#04x}")
                });
            assert_eq!((accepted[0], accepted[5]), (protocol, expected_reply));
            assert!(
                accepted
                    .windows(b"partial.bin".len())
                    .any(|part| part == b"partial.bin")
            );
        }
        drop(stream);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn listener_distinguishes_unknown_filename_and_empty_partial_status() {
    let root = unique_test_dir("ed2k-standalone-file-status");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let partial = Ed2kHash::from_bytes([0x41; 16]);
    let exact = Ed2kHash::from_bytes([0x42; 16]);
    let single = Ed2kHash::from_bytes([0x43; 16]);
    let unknown = Ed2kHash::from_bytes([0x44; 16]);
    for (hash, size) in [
        (partial, ED2K_PART_SIZE + 1),
        (exact, 2 * ED2K_PART_SIZE),
        (single, ED2K_PART_SIZE),
    ] {
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "partial.bin".to_string(),
            size,
        );
        runtime.ensure_job(&job).await.unwrap();
    }
    assert!(
        runtime
            .local_servable_entry(&exact)
            .await
            .unwrap()
            .is_none()
    );

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        runtime,
        listener_hello_identity(),
    );
    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_hello_identity()).await;

    stream
        .write_all(&encode_packet(
            OP_EDONKEYPROT,
            OP_REQUESTFILENAME,
            &unknown.0,
        ))
        .await
        .unwrap();
    for (hash, opcode, body) in [
        (partial, OP_FILESTATUS, &[2, 0, 0][..]),
        (exact, OP_FILESTATUS, &[3, 0, 0b100][..]),
        (single, OP_FILEREQANSNOFIL, &[][..]),
        (unknown, OP_FILEREQANSNOFIL, &[][..]),
    ] {
        stream
            .write_all(&encode_packet(OP_EDONKEYPROT, OP_SETREQFILEID, &hash.0))
            .await
            .unwrap();
        let reply = read_next_edonkey_packet(&mut stream).await;
        assert_eq!(reply[5], opcode);
        assert_eq!(&reply[6..22], &hash.0);
        assert_eq!(&reply[22..], body);
    }

    // A rejected multipacket must not make the rejected hash the active file.
    // A subsequent end notification for that hash must leave the session live.
    let mut rejected_request = unknown.0.to_vec();
    rejected_request.push(OP_SETREQFILEID);
    stream
        .write_all(&encode_packet(
            OP_EMULEPROT,
            OP_MULTIPACKET,
            &rejected_request,
        ))
        .await
        .unwrap();
    let rejected = read_next_edonkey_packet(&mut stream).await;
    assert_eq!(rejected[5], OP_FILEREQANSNOFIL);
    assert_eq!(&rejected[6..], &unknown.0);
    stream
        .write_all(&encode_packet(
            OP_EDONKEYPROT,
            OP_END_OF_DOWNLOAD,
            &unknown.0,
        ))
        .await
        .unwrap();
    stream
        .write_all(&encode_packet(OP_EDONKEYPROT, OP_SETREQFILEID, &exact.0))
        .await
        .unwrap();
    assert_eq!(
        read_next_edonkey_packet(&mut stream).await[5],
        OP_FILESTATUS
    );
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn listener_revalidates_peer_requests_after_share_eligibility_recovers() {
    let root = tempfile::tempdir().unwrap();
    let payload = b"verified file under an independent share";
    let file_name = "verified.bin";
    let path = root.path().join(file_name);
    std::fs::write(&path, payload).unwrap();

    let mut runtime = ListenerTestRuntime::new(
        "peer-eligibility-retry",
        listener_hello_identity(),
        [0x3c; 16],
        0x1122_3344,
    )
    .await;
    let transfer = Arc::clone(&runtime.transfer_runtime);
    transfer.ingest_local_file(&path, file_name).await.unwrap();
    crate::ed2k_transfer::test_support::admit_local_share(&transfer, root.path(), &path).await;
    let hash = Ed2kHash::from_bytes(Md4::digest(payload).into());
    let root_mutation = transfer.begin_category_root_mutation().await.unwrap();
    let waiting = transfer.signal_file_request_eligibility_wait();

    let server = runtime.spawn_listener_connections(1);
    let mut stream =
        connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;
    stream
        .write_all(&super::encode_request_filename(
            &hash,
            payload.len() as u64,
            FILENAME_EXTENSION_V2,
            std::iter::once(true),
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("filename request should defer while eligibility is unresolved")
        .unwrap();
    drop(root_mutation);

    tokio::time::timeout(Duration::from_secs(5), async {
        let reply = read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_REQFILENAMEANSWER).await;
        assert_eq!(&reply[6..22], &hash.0);

        let root_mutation = transfer.begin_category_root_mutation().await.unwrap();
        let waiting = transfer.signal_file_request_eligibility_wait();
        request_upload_file(&mut stream, &hash).await;
        waiting
            .await
            .expect("upload request should defer during publication");
        drop(root_mutation);
        read_until_opcode(&mut stream, OP_EDONKEYPROT, super::OP_ACCEPTUPLOADREQ).await;

        let root_mutation = transfer.begin_category_root_mutation().await.unwrap();
        let waiting = transfer.signal_file_request_eligibility_wait();
        request_upload_parts(&mut stream, &hash, &[(0, payload.len() as u64)]).await;
        waiting
            .await
            .expect("payload request should defer during publication");
        drop(root_mutation);
        assert_eq!(
            read_upload_bytes(&mut stream, &hash, 0, payload.len() as u64).await,
            payload
        );
    })
    .await
    .expect("the same connection should serve the filename and verified bytes");
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn listener_serves_standalone_aich_only_for_shareable_files() {
    let mut runtime = ListenerTestRuntime::new(
        "standalone-aich-share-gate",
        listener_hello_identity(),
        [0x3c; 16],
        0x1122_3344,
    )
    .await;
    let complete = runtime
        .seed_verified_upload_file("complete.bin", vec![0x31; 512])
        .await;
    let transfer = Arc::clone(&runtime.transfer_runtime);
    let first_part = vec![0x32; ED2K_PART_SIZE as usize];
    let first_hash: [u8; 16] = Md4::digest(&first_part).into();
    let last_hash: [u8; 16] = Md4::digest([0x33]).into();
    let mut hashset_hasher = Md4::new();
    hashset_hasher.update(first_hash);
    hashset_hasher.update(last_hash);
    let partial_hash = Ed2kHash::from_bytes(hashset_hasher.finalize().into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer,
        partial_hash,
        "partial.bin".to_string(),
        ED2K_PART_SIZE + 1,
    );
    transfer.ensure_job(&job).await.unwrap();
    let link_root = [0x34; 20];
    transfer
        .reconcile_aich_root(job.token, Some(link_root))
        .await
        .unwrap();
    transfer
        .store_md4_hashset(job.token, vec![first_hash, last_hash])
        .await
        .unwrap();

    let server = runtime.spawn_listener_connections(1);
    let mut stream =
        connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;
    // The completed file's reply fences the silent request on the same stream.
    for hash in [partial_hash, complete.file_hash] {
        stream
            .write_all(&super::encode_aich_file_hash_request(&hash))
            .await
            .unwrap();
    }
    let packet = read_until_opcode(&mut stream, OP_EMULEPROT, super::OP_AICHFILEHASHANS).await;
    let (hash, _) = super::decode_aich_file_hash_answer(&packet[6..]).unwrap();
    assert_eq!(hash, complete.file_hash);

    transfer
        .store_piece_data(job.token, 0, &first_part)
        .await
        .unwrap();
    stream
        .write_all(&super::encode_aich_file_hash_request(&partial_hash))
        .await
        .unwrap();
    let packet = read_until_opcode(&mut stream, OP_EMULEPROT, super::OP_AICHFILEHASHANS).await;
    let (hash, root) = super::decode_aich_file_hash_answer(&packet[6..]).unwrap();
    assert_eq!(hash, partial_hash);
    assert_eq!(root, link_root);

    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn listener_admits_scattered_part_progress_for_metadata_only() {
    let root = unique_test_dir("ed2k-scattered-file-metadata");
    let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let hash = Ed2kHash::from_bytes([0x57; 16]);
    let last_full_block_end = ED2K_PART_SIZE - ED2K_PART_SIZE % ED2K_EMBLOCK_SIZE;
    let first_part_present = last_full_block_end - ED2K_EMBLOCK_SIZE;
    let second_part_prefix = ED2K_PART_SIZE - first_part_present;
    let size = ED2K_PART_SIZE + second_part_prefix + 1;
    let name = "scattered.bin";
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        name.to_string(),
        size,
    );
    runtime.ensure_job(&job).await.unwrap();
    let bytes = vec![0x21; second_part_prefix as usize];
    let mut start = ED2K_EMBLOCK_SIZE;
    while start < last_full_block_end {
        let end = start + ED2K_EMBLOCK_SIZE;
        runtime
            .append_piece_block(
                job.token,
                0,
                start,
                end,
                &bytes[..ED2K_EMBLOCK_SIZE as usize],
            )
            .await
            .unwrap();
        start = end;
    }
    let threshold_byte = ED2K_PART_SIZE + second_part_prefix - 1;
    runtime
        .append_piece_block(
            job.token,
            1,
            ED2K_PART_SIZE,
            threshold_byte,
            &bytes[..(second_part_prefix - 1) as usize],
        )
        .await
        .unwrap();
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert_eq!(manifest.pieces[1].bytes_written, second_part_prefix - 1);
    let identifier = Ed2kFileIdentifier::from_manifest(&manifest).unwrap();
    drop(manifest);

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = spawn_single_listener_connection(
        listener,
        test_dht().await,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        Arc::new(Mutex::new(KadFirewallState::default())),
        listener_secure_ident(),
        Arc::clone(&runtime),
        listener_hello_identity(),
    );
    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_hello_identity()).await;
    let filename =
        encode_request_filename(&hash, size, FILENAME_EXTENSION_V2, [false; 2].into_iter());
    let status = encode_packet(OP_EDONKEYPROT, OP_SETREQFILEID, &hash.0);

    for at_threshold in [false, true] {
        if at_threshold {
            runtime
                .append_piece_block(
                    job.token,
                    1,
                    threshold_byte,
                    threshold_byte + 1,
                    &bytes[..1],
                )
                .await
                .unwrap();
            let manifest = runtime.manifest(job.token).await.unwrap();
            assert_eq!(manifest.pieces[1].bytes_written, second_part_prefix);
            assert!(manifest.durable_present_bytes() < ED2K_PART_SIZE);
            assert!(manifest.verified_ranges.is_empty());
        }
        assert!(runtime.local_servable_entry(&hash).await.unwrap().is_none());
        stream.write_all(&filename).await.unwrap();
        if at_threshold {
            let reply = read_next_edonkey_packet(&mut stream).await;
            assert_eq!(reply[5], OP_REQFILENAMEANSWER);
            assert_eq!(&reply[6..22], &hash.0);
            assert_eq!(&reply[24..], name.as_bytes());
            stream
                .write_all(&encode_start_upload_req(&hash))
                .await
                .unwrap();
        }
        // Use the following status as a marker for filename silence below
        // threshold and upload-request silence at the threshold.
        stream.write_all(&status).await.unwrap();
        let reply = read_next_edonkey_packet(&mut stream).await;
        assert_eq!(reply[5], OP_FILESTATUS);
        assert_eq!(&reply[6..22], &hash.0);
        assert_eq!(&reply[22..], &[2, 0, 0]);

        for opcode in [OP_MULTIPACKET, OP_MULTIPACKET_EXT, OP_MULTIPACKET_EXT2] {
            let mut request = Vec::new();
            if opcode == OP_MULTIPACKET_EXT2 {
                identifier.encode_into(&mut request);
            } else {
                request.extend_from_slice(&hash.0);
                if opcode == OP_MULTIPACKET_EXT {
                    request.extend_from_slice(&size.to_le_bytes());
                }
            }
            request.push(OP_SETREQFILEID);
            stream
                .write_all(&encode_packet(OP_EMULEPROT, opcode, &request))
                .await
                .unwrap();
            if !at_threshold {
                let reply = read_next_edonkey_packet(&mut stream).await;
                assert_eq!(reply[5], OP_FILEREQANSNOFIL);
                assert_eq!(&reply[6..], &hash.0);
            } else if opcode == OP_MULTIPACKET_EXT2 {
                let reply =
                    read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKETANSWER_EXT2).await;
                let (returned, remaining) = Ed2kFileIdentifier::decode(&reply[6..]).unwrap();
                assert_eq!(returned.file_hash, hash);
                assert_eq!(remaining, &[OP_FILESTATUS, 2, 0, 0]);
            } else {
                let reply =
                    read_until_opcode(&mut stream, OP_EMULEPROT, OP_MULTIPACKETANSWER).await;
                assert_eq!(&reply[6..22], &hash.0);
                assert_eq!(&reply[22..], &[OP_FILESTATUS, 2, 0, 0]);
            }
        }
    }
    drop(stream);
    server.await.unwrap();
}

#[test]
fn upload_part_packets_split_large_uncompressed_ranges() {
    let file_hash = Ed2kHash::from_bytes([0x5A; 16]);
    let mut lcg = 0x1234_5678u32;
    let payload = (0..32_768)
        .map(|_| {
            lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (lcg >> 24) as u8
        })
        .collect::<Vec<_>>();

    let packets = super::build_upload_part_packets(
        &file_hash,
        "upload.bin",
        0,
        payload.len() as u64,
        &payload,
        true,
    )
    .unwrap();

    assert!(packets.len() > 1);
    let mut reconstructed = Vec::new();
    let mut expected_start = 0u64;
    for packet in packets {
        assert_eq!(packet.phase, "sending_part");
        let (decoded_hash, start, end, bytes) =
            super::decode_sending_part_payload(&packet.packet[6..], false).unwrap();
        assert_eq!(decoded_hash, file_hash);
        assert_eq!(start, expected_start);
        expected_start = end;
        reconstructed.extend_from_slice(bytes);
    }

    assert_eq!(reconstructed, payload);
}

// RUST-PAR-022 (UploadDiskIOThread.cpp:705 `if (endpos > _UI32_MAX)`): the
// standard SENDINGPART reply opcode is chosen PER PACKET from the fragment's
// exclusive end offset, not once from the request opcode. For a >4GB range a
// fragment ending at or below 4GiB emits the 32-bit OP_SENDINGPART (4-byte
// offsets) while a fragment ending above 4GiB emits OP_SENDINGPART_I64 (8-byte
// offsets). A packet straddling the 4GiB boundary uses I64 (its end > u32::MAX).
#[test]
fn upload_part_packets_select_sending_opcode_per_fragment() {
    const BOUNDARY: u64 = u32::MAX as u64;
    let file_hash = Ed2kHash::from_bytes([0x5A; 16]);
    // Start below 4GiB so the range crosses the boundary; three fragments result:
    // [start, start+10240) entirely below, [+10240, +20480) straddling, and
    // [+20480, +25000) entirely above.
    let start = BOUNDARY - 12_000;
    let range_len = 25_000usize;
    let end = start + range_len as u64;
    let mut lcg = 0x0BAD_F00Du32;
    let payload = (0..range_len)
        .map(|_| {
            lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (lcg >> 24) as u8
        })
        .collect::<Vec<_>>();

    // ".mp4" is in the incompressible exclusion set, so the standard path is used
    // deterministically (no compression attempt).
    let packets =
        super::build_upload_part_packets(&file_hash, "movie.mp4", start, end, &payload, true)
            .unwrap();
    assert_eq!(packets.len(), 3, "25000 bytes split into 10240+10240+4520");

    let expected_i64 = [false, true, true];
    let mut reconstructed = Vec::new();
    let mut expected_start = start;
    for (index, packet) in packets.iter().enumerate() {
        assert_eq!(packet.phase, "sending_part");
        let want_i64 = expected_i64[index];
        if want_i64 {
            assert_eq!(packet.packet[0], OP_EMULEPROT);
            assert_eq!(packet.packet[5], OP_SENDINGPART_I64);
        } else {
            assert_eq!(packet.packet[0], OP_EDONKEYPROT);
            assert_eq!(packet.packet[5], OP_SENDINGPART);
        }
        let (decoded_hash, frag_start, frag_end, bytes) =
            super::decode_sending_part_payload(&packet.packet[6..], want_i64).unwrap();
        assert_eq!(decoded_hash, file_hash);
        assert_eq!(frag_start, expected_start);
        // Confirm the on-wire offset field WIDTH matches the chosen opcode:
        // header = proto(1)+len(4)+opcode(1) + hash(16) + 2 offsets (8 or 16).
        let offset_field_bytes = if want_i64 { 16 } else { 8 };
        assert_eq!(
            packet.packet.len(),
            6 + 16 + offset_field_bytes + bytes.len()
        );
        // The boundary-straddling fragment must be the I64 one.
        assert_eq!(frag_end > BOUNDARY, want_i64);
        expected_start = frag_end;
        reconstructed.extend_from_slice(bytes);
    }
    assert_eq!(expected_start, end);
    assert_eq!(reconstructed, payload);
}

// RUST-PAR-022 (UploadDiskIOThread.cpp:770 `if (uEndOffset > UINT32_MAX)`): the
// COMPRESSEDPART reply opcode is chosen PER BLOCK from the whole range's end
// offset (all fragments share it, since the header advertises the block start +
// total compressed size). A block ending above 4GiB uses OP_COMPRESSEDPART_I64;
// a block entirely at or below 4GiB uses the 32-bit OP_COMPRESSEDPART.
#[test]
fn upload_part_packets_select_compressed_opcode_per_block() {
    const BOUNDARY: u64 = u32::MAX as u64;
    let file_hash = Ed2kHash::from_bytes([0x33; 16]);
    // Highly repetitive payload so compression fires (compressed < original).
    let mut payload = Vec::new();
    for _ in 0..5_000 {
        payload.extend_from_slice(b"parity");
    }

    for start in [1_000, BOUNDARY + 1] {
        let end = start + payload.len() as u64;
        let packets =
            super::build_upload_part_packets(&file_hash, "notes.txt", start, end, &payload, false)
                .unwrap();
        let i64_offsets = start > BOUNDARY;
        let mut plain = Vec::new();
        for reply in packets {
            let packet = reply.packet;
            assert_eq!(
                packet[5],
                if i64_offsets {
                    OP_SENDINGPART_I64
                } else {
                    OP_SENDINGPART
                }
            );
            let (hash, from, to, bytes) =
                super::decode_sending_part_payload(&packet[6..], i64_offsets).unwrap();
            assert_eq!(hash, file_hash);
            assert_eq!(from, start + plain.len() as u64);
            plain.extend_from_slice(bytes);
            assert_eq!(to, start + plain.len() as u64);
        }
        assert_eq!(plain, payload);
    }

    // Block ending above 4GiB -> every fragment is OP_COMPRESSEDPART_I64.
    let start_hi = BOUNDARY - 5_000;
    let end_hi = start_hi + payload.len() as u64;
    let hi =
        super::build_upload_part_packets(&file_hash, "notes.txt", start_hi, end_hi, &payload, true)
            .unwrap();
    assert!(!hi.is_empty());
    for packet in &hi {
        assert_eq!(packet.phase, "compressed_part");
        assert_eq!(packet.packet[0], OP_EMULEPROT);
        assert_eq!(packet.packet[5], OP_COMPRESSEDPART_I64);
        let (decoded_hash, block_start, _len, _frag) =
            super::decode_compressed_part_fragment(&packet.packet[6..], true).unwrap();
        assert_eq!(decoded_hash, file_hash);
        assert_eq!(block_start, start_hi);
    }

    // Block entirely below 4GiB -> every fragment is the 32-bit OP_COMPRESSEDPART.
    let start_lo = 1_000u64;
    let end_lo = start_lo + payload.len() as u64;
    let lo =
        super::build_upload_part_packets(&file_hash, "notes.txt", start_lo, end_lo, &payload, true)
            .unwrap();
    assert!(!lo.is_empty());
    for packet in &lo {
        assert_eq!(packet.phase, "compressed_part");
        assert_eq!(packet.packet[0], OP_EMULEPROT);
        assert_eq!(packet.packet[5], OP_COMPRESSEDPART);
        let (decoded_hash, block_start, _len, _frag) =
            super::decode_compressed_part_fragment(&packet.packet[6..], false).unwrap();
        assert_eq!(decoded_hash, file_hash);
        assert_eq!(block_start, start_lo);
    }
}

#[tokio::test]
async fn listener_credits_clear_and_compressed_uploads_in_wire_units() {
    for (file_name, info, compressed) in [
        ("upload.txt", None, true),
        ("upload.zip", None, false),
        ("upload.txt", Some(0), false),
        ("upload.txt", Some(2), false),
    ] {
        assert_upload_credit_bytes(file_name, info, compressed).await;
    }
}

async fn assert_upload_credit_bytes(file_name: &str, info: Option<u8>, compressed: bool) {
    let mut payload = Vec::new();
    for index in 0..12_000u32 {
        writeln!(
            &mut payload,
            "ubuntu linux upload parity line {:05} repeated request surface",
            index % 1024
        )
        .unwrap();
    }
    let file_hash = Ed2kHash::from_bytes(Md4::digest(&payload).into());

    let root = unique_test_dir("ed2k-upload-listener-compressed");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        file_name.to_string(),
        payload.len() as u64,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();
    transfer_runtime
        .store_md4_hashset(job.token, Vec::new())
        .await
        .unwrap();
    transfer_runtime
        .store_piece_data(job.token, 0, &payload)
        .await
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let dht = test_dht().await;
    let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let secure_ident = listener_secure_ident();
    let hello_identity = listener_hello_identity();

    let server = spawn_single_listener_connection(
        listener,
        dht,
        server_state,
        kad_firewall,
        secure_ident,
        Arc::clone(&transfer_runtime),
        hello_identity,
    );

    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_hello_identity()).await;
    // RSA-verify our identity to the listener so it credits our user hash
    // (B2: credits are attributed only to a verified secure-ident peer).
    let peer_secure_ident = test_peer_secure_ident();
    complete_peer_secure_ident_with_listener(&mut stream, &peer_secure_ident, None).await;

    let manifest = transfer_runtime.manifest(job.token).await.unwrap();
    stream
        .write_all(&super::encode_request_filename(
            &file_hash,
            manifest.file_size,
            FILENAME_EXTENSION_V2,
            manifest
                .pieces
                .iter()
                .map(|piece| piece.state == Ed2kTransferState::Verified),
        ))
        .await
        .unwrap();
    let request_filename_answer =
        read_until_opcode(&mut stream, OP_EDONKEYPROT, OP_REQFILENAMEANSWER).await;
    assert_eq!(&request_filename_answer[6..22], &file_hash.0);

    stream
        .write_all(&super::encode_start_upload_req(&file_hash))
        .await
        .unwrap();
    let accept_upload =
        read_until_opcode(&mut stream, OP_EDONKEYPROT, super::OP_ACCEPTUPLOADREQ).await;
    assert_eq!(accept_upload.len(), 6);
    if let Some(version) = info {
        stream
            .write_all(&compression_info_answer(version))
            .await
            .unwrap();
    }

    let mut reconstructed = Vec::new();
    let mut saw_compressed = false;
    let mut wire_bytes = 0;
    let mut request_start = 0u64;
    while reconstructed.len() < payload.len() {
        let request_end = request_start
            .saturating_add(ED2K_EMBLOCK_SIZE * 3)
            .min(payload.len() as u64);
        stream
            .write_all(
                &super::encode_request_parts_batch(&file_hash, &[(request_start, request_end)])
                    .unwrap(),
            )
            .await
            .unwrap();

        let mut pending = None;
        while reconstructed.len() < request_end as usize {
            let packet = read_packet(&mut stream).await;
            match (packet[0], packet[5]) {
                (OP_EMULEPROT, super::OP_COMPRESSEDPART) => {
                    wire_bytes += packet.len() as u64;
                    saw_compressed = true;
                    let (decoded_hash, start, advertised_len, fragment) =
                        super::decode_compressed_part_fragment(&packet[6..], false).unwrap();
                    assert_eq!(decoded_hash, file_hash);
                    // The serve walks the requested range in EMBLOCKSIZE blocks,
                    // each its own complete zlib stream that may span several
                    // wire fragments (all sharing the same `start`). A new block
                    // opens (pending == None) at the next contiguous offset.
                    if pending.is_none() {
                        assert_eq!(start, reconstructed.len() as u64);
                    }
                    let block_end = (start + ED2K_EMBLOCK_SIZE).min(request_end);
                    let pending_stream =
                        pending.get_or_insert_with(|| super::PendingCompressedPart {
                            piece_index: 0,
                            start,
                            end: block_end,
                            advertised_compressed_len: advertised_len,
                            compressed_received: 0,
                            uncompressed_written: 0,
                            inflater: Decompress::new(true),
                            zstream_error: false,
                        });
                    let (bytes, finished) =
                        super::inflate_compressed_part_fragment(pending_stream, fragment).unwrap();
                    reconstructed.extend_from_slice(&bytes);
                    if finished {
                        pending = None;
                    }
                }
                (OP_EDONKEYPROT, super::OP_SENDINGPART) => {
                    wire_bytes += packet.len() as u64;
                    let (_, _, _, bytes) =
                        super::decode_sending_part_payload(&packet[6..], false).unwrap();
                    reconstructed.extend_from_slice(bytes);
                }
                _ => {}
            }
        }
        request_start = request_end;
    }

    assert_eq!(saw_compressed, compressed);
    assert_eq!(reconstructed, payload);
    let upload_snapshot = transfer_runtime.upload_queue_snapshot().await;
    assert_eq!(upload_snapshot.len(), 1);
    assert_eq!(upload_snapshot[0].uploaded_bytes, payload.len() as u64);
    assert!(upload_snapshot[0].upload_speed_bytes_per_sec > 0);
    drop(stream);
    server.await.unwrap();
    assert_eq!(
        transfer_runtime
            .peer_credit_by_hash(peer_hello_identity().user_hash)
            .unwrap()
            .map(|credit| credit.uploaded_bytes),
        Some(wire_bytes)
    );
}

/// MFC parity: an oversized OP_REQUESTPARTS range is rejected before queuing.
///
/// The seeded file has two parts but only part 0 is verified. The peer requests
/// one range just above MFC's `3 * EMBLOCKSIZE` cap plus one valid block. The
/// oversized range must contribute no bytes, while the valid range still serves.
#[tokio::test]
async fn listener_rejects_oversized_range_and_serves_valid_range() {
    // A two-ED2K-part file (PARTSIZE first part + a short trailing part), with
    // only part 0 stored/verified. Incompressible random bytes so the serve
    // takes the uncompressed OP_SENDINGPART path and fragment sizes are
    // observable on the wire.
    let last_part_len = ED2K_EMBLOCK_SIZE * 2;
    let file_size = ED2K_PART_SIZE + last_part_len;
    let mut lcg = 0x9E37_79B9u32;
    let mut next_byte = || {
        lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (lcg >> 24) as u8
    };
    let first_piece = (0..ED2K_PART_SIZE).map(|_| next_byte()).collect::<Vec<_>>();
    let last_piece = (0..last_part_len).map(|_| next_byte()).collect::<Vec<_>>();
    let first_piece_hash: [u8; 16] = Md4::digest(&first_piece).into();
    let last_piece_hash: [u8; 16] = Md4::digest(&last_piece).into();
    let mut file_hasher = Md4::new();
    file_hasher.update(first_piece_hash);
    file_hasher.update(last_piece_hash);
    let file_hash = Ed2kHash::from_bytes(file_hasher.finalize().into());

    let root = unique_test_dir("ed2k-upload-listener-oversized-range");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &transfer_runtime,
        file_hash,
        "oversized.bin".to_string(),
        file_size,
    );
    transfer_runtime.ensure_job(&job).await.unwrap();
    transfer_runtime
        .store_md4_hashset(job.token, vec![first_piece_hash, last_piece_hash])
        .await
        .unwrap();
    // Only part 0 is verified; part 1 stays missing.
    transfer_runtime
        .store_piece_data(job.token, 0, &first_piece)
        .await
        .unwrap();

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let dht = test_dht().await;
    let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    let secure_ident = listener_secure_ident();
    let hello_identity = listener_hello_identity();

    let server = spawn_single_listener_connection(
        listener,
        dht,
        server_state,
        kad_firewall,
        secure_ident,
        Arc::clone(&transfer_runtime),
        hello_identity,
    );

    let mut stream = connect_peer_and_exchange_hello(peer_addr, peer_hello_identity()).await;
    stream
        .write_all(&super::encode_start_upload_req(&file_hash))
        .await
        .unwrap();
    let accept_upload =
        read_until_opcode(&mut stream, OP_EDONKEYPROT, super::OP_ACCEPTUPLOADREQ).await;
    assert_eq!(accept_upload.len(), 6);

    // One oversized range (must be skipped) plus one valid block (must serve).
    stream
        .write_all(
            &super::encode_request_parts_batch(
                &file_hash,
                &[(0, ED2K_EMBLOCK_SIZE * 3 + 1), (0, ED2K_EMBLOCK_SIZE)],
            )
            .unwrap(),
        )
        .await
        .unwrap();

    let mut served_end = 0u64;
    while served_end < ED2K_EMBLOCK_SIZE {
        let packet = read_packet(&mut stream).await;
        assert_eq!(
            (packet[0], packet[5]),
            (OP_EDONKEYPROT, super::OP_SENDINGPART)
        );
        let (decoded_hash, start, end, bytes) =
            super::decode_sending_part_payload(&packet[6..], false).unwrap();
        assert_eq!(decoded_hash, file_hash);
        assert_eq!(start, served_end);
        assert_eq!(end - start, bytes.len() as u64);
        assert!(end <= ED2K_EMBLOCK_SIZE);
        served_end = end;
    }
    assert_eq!(served_end, ED2K_EMBLOCK_SIZE);

    // Only the valid block was accounted. The oversized range contributed no
    // payload, matching MFC's reject-too-large admission.
    let upload_snapshot = transfer_runtime.upload_queue_snapshot().await;
    assert_eq!(upload_snapshot.len(), 1);
    assert_eq!(upload_snapshot[0].uploaded_bytes, ED2K_EMBLOCK_SIZE);

    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn listener_skips_duplicate_range_within_single_upload_request() {
    let mut lcg = 0xA5A5_1234u32;
    let payload = (0..ED2K_EMBLOCK_SIZE)
        .map(|_| {
            lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (lcg >> 24) as u8
        })
        .collect::<Vec<_>>();

    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-duplicate-range",
        listener_hello_identity(),
        [0x42; 16],
        0xCC33_2211,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file("duplicate-range.bin", payload)
        .await;
    let server = runtime.spawn_listener_connections(1);

    let mut stream =
        connect_peer_and_exchange_hello(runtime.peer_addr, peer_hello_identity()).await;
    request_upload_file(&mut stream, &file.file_hash).await;
    wait_for_upload_accept(&mut stream).await;
    let advertised = SocketAddr::new(
        stream.local_addr().unwrap().ip(),
        peer_hello_identity().tcp_port,
    );
    let transfers = &runtime.transfer_runtime;
    assert!(transfers.try_reserve_kad_tcp_helper(advertised).is_none());
    assert!(transfers.try_reserve_inbound_buddy(advertised).is_none());
    let other = SocketAddr::new(advertised.ip(), advertised.port().wrapping_add(1));
    assert!(transfers.try_reserve_kad_tcp_helper(other).is_some());
    assert!(transfers.try_reserve_inbound_buddy(other).is_some());

    request_upload_parts(
        &mut stream,
        &file.file_hash,
        &[(0, ED2K_EMBLOCK_SIZE), (0, ED2K_EMBLOCK_SIZE)],
    )
    .await;
    let uploaded = read_upload_bytes(&mut stream, &file.file_hash, 0, ED2K_EMBLOCK_SIZE).await;
    assert_eq!(uploaded, file.payload);
    let duplicate_payload =
        tokio::time::timeout(Duration::from_millis(250), read_packet(&mut stream)).await;
    assert!(duplicate_payload.is_err());

    let upload_snapshot = runtime.transfer_runtime.upload_queue_snapshot().await;
    assert_eq!(upload_snapshot.len(), 1);
    assert_eq!(upload_snapshot[0].uploaded_bytes, ED2K_EMBLOCK_SIZE);

    drop(stream);
    server.await.unwrap();
    // The saved credit / upload history does not own a live endpoint.
    assert!(transfers.try_reserve_kad_tcp_helper(advertised).is_some());
    assert!(transfers.try_reserve_inbound_buddy(advertised).is_some());
}

#[tokio::test]
async fn listener_obfuscated_upload_session_serves_verified_file_via_compressed_parts() {
    let mut payload = Vec::new();
    for index in 0..12_000u32 {
        writeln!(
            &mut payload,
            "ubuntu linux obfuscated upload parity line {:05} repeated request surface",
            index % 1024
        )
        .unwrap();
    }
    let listener_identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        connect_options: emule_connect_options(true),
        ..listener_hello_identity()
    };
    let listener_user_hash = listener_identity.user_hash;
    let mut runtime = ListenerTestRuntime::new(
        "ed2k-upload-listener-obfuscated-compressed",
        listener_identity,
        [0x7E; 16],
        0xAA55_9900,
    )
    .await;
    let file = runtime
        .seed_verified_upload_file("upload-obfuscated.txt", payload)
        .await;
    let server = runtime.spawn_listener_connections(1);

    let mut transport = connect_obfuscated_peer_and_exchange_hello(
        runtime.peer_addr,
        listener_user_hash,
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            connect_options: emule_connect_options(true),
            ..peer_hello_identity()
        },
    )
    .await;
    // RSA-verify our identity so the listener credits our user hash (B2).
    let peer_secure_ident = test_peer_secure_ident();
    complete_peer_secure_ident_with_listener_transport(&mut transport, &peer_secure_ident).await;

    transport
        .write_all(&encode_start_upload_req(&file.file_hash))
        .await
        .unwrap();
    wait_for_transport_upload_accept(&mut transport).await;

    let mut reconstructed = Vec::new();
    let mut saw_compressed = false;
    let mut wire_bytes = 0;
    let mut request_start = 0u64;
    while reconstructed.len() < file.payload.len() {
        let request_end = request_start
            .saturating_add(ED2K_EMBLOCK_SIZE * 3)
            .min(file.payload.len() as u64);
        request_transport_upload_parts(
            &mut transport,
            &file.file_hash,
            &[(request_start, request_end)],
        )
        .await;
        let (bytes, compressed, frame_bytes) = read_transport_upload_bytes(
            &mut transport,
            &file.file_hash,
            request_start,
            request_end,
        )
        .await;
        reconstructed.extend_from_slice(&bytes);
        saw_compressed |= compressed;
        wire_bytes += frame_bytes;
        request_start = request_end;
    }

    assert!(saw_compressed);
    assert_eq!(reconstructed, file.payload);
    let upload_snapshot = runtime.transfer_runtime.upload_queue_snapshot().await;
    assert_eq!(upload_snapshot.len(), 1);
    assert_eq!(upload_snapshot[0].uploaded_bytes, file.payload.len() as u64);
    assert!(upload_snapshot[0].upload_speed_bytes_per_sec > 0);
    drop(transport);
    server.await.unwrap();
    assert_eq!(
        runtime
            .transfer_runtime
            .peer_credit_by_hash(peer_hello_identity().user_hash)
            .unwrap()
            .map(|credit| credit.uploaded_bytes),
        Some(wire_bytes)
    );
}
