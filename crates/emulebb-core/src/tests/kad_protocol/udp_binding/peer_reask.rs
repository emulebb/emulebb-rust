//! Real upload waiters and the downloader's normal pending-reply gate.

use super::*;
use crate::tests::download_source_policy::{read_sx2_fixture_frame, write_sx2_fixture_frame};
use emulebb_ed2k::{ReaskCommand, ReaskDetachArgs};
use tokio::net::{TcpSocket, TcpStream};

const WAITER: [u8; 16] = [0x62; 16];
const UDP_VERSION: u8 = 4;

async fn request_upload(tcp: SocketAddr, hash: Ed2kHash, waiter: Option<(u16, bool)>) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((PRIMARY, 0))).unwrap();
    let mut stream = socket.connect(tcp).await.unwrap();
    let (udp, crypt) = waiter.unwrap_or_default();
    // OP_HELLO with the UDP port, UDP version, crypt flags and eMule version.
    let mut hello = vec![16];
    hello.extend(if waiter.is_some() { WAITER } else { [0x61; 16] });
    hello.extend(PRIMARY.octets());
    hello.extend(stream.local_addr().unwrap().port().to_le_bytes());
    hello.extend(4u32.to_le_bytes());
    for (tag, value) in [
        (0xf9, u32::from(udp)),
        (0xfa, u32::from(UDP_VERSION) << 24),
        (0xfe, u32::from(emule_connect_options(crypt)) << 7),
        (0xfb, 72 << 10),
    ] {
        hello.extend([3, 1, 0, tag]);
        hello.extend(value.to_le_bytes());
    }
    hello.extend([0; 6]);
    write_sx2_fixture_frame(&mut stream, 0xe3, 0x01, &hello).await;
    let (protocol, opcode, _) = read_sx2_fixture_frame(&mut stream).await;
    assert_eq!((protocol, opcode), (0xe3, 0x4c)); // OP_HELLOANSWER
    write_sx2_fixture_frame(&mut stream, 0xe3, 0x54, &hash.0).await;
    let (protocol, opcode, body) = read_sx2_fixture_frame(&mut stream).await;
    if waiter.is_some() {
        assert_eq!((protocol, opcode), (0xc5, 0x60)); // OP_QUEUERANKING
        assert_eq!(&body[..2], &1u16.to_le_bytes());
    } else {
        assert_eq!((protocol, opcode), (0xe3, 0x55)); // OP_ACCEPTUPLOADREQ
    }
    stream
}

async fn check_ack_wire(raw: &UdpSocket, local: SocketAddr, hash: Ed2kHash, crypt: bool) {
    // Stock permits a remapped source port for the only waiter at this IP.
    // Inspect the reply directly before asking from its advertised port.
    let mut ping = vec![0xc5, 0x90];
    ping.extend(hash.0);
    ping.extend([1, 0, 0, 7, 0]); // one missing part, seven complete sources
    raw.send_to(&ping, local).await.unwrap();
    let mut data = [0; 64];
    let (len, sender) = timeout(DEADLINE, raw.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender, local);
    if crypt {
        assert_ne!(data[0], 0xc5);
        assert_eq!(data[0] & 1, 1);
        assert_eq!(len, 8 + 6); // client crypt envelope and v4 ACK
    } else {
        assert_eq!(&data[..len], &[0xc5, 0x91, 0, 0, 1, 0]);
    }
}

async fn check_queue_ack(raw: &UdpSocket, source: Ipv4Addr, crypt: bool) {
    let core = binding_core(source, source.into(), EgressRoute::DirectSystemRoute);
    let root = unique_runtime_dir("shared-udp-queue");
    let library = root.join("library");
    fs::create_dir_all(&library).unwrap();
    fs::write(library.join("Sample.bin"), [0x51; 4096]).unwrap();
    core.create_library_root(&library.to_string_lossy(), false)
        .await
        .unwrap()
        .unwrap();
    let shares = core.reload_shared_directories().await.unwrap();
    let hash = shares
        .iter()
        .find(|s| s.name == "Sample.bin")
        .unwrap()
        .hash
        .parse()
        .unwrap();
    drop(shares);
    let runtime = start_listener(&core, source).await;
    let local = runtime.dht.bind_addr().unwrap();
    let endpoints = core
        .ed2k_runtime
        .lock()
        .await
        .as_ref()
        .unwrap()
        .local_endpoints
        .unwrap();
    assert_eq!(endpoints.kad_udp, local);
    let mut policy = core.ed2k_transfers.upload_queue_policy_snapshot().await;
    policy.base_slots = 1;
    policy.elastic_percent = 0;
    core.ed2k_transfers.apply_upload_queue_policy(&policy).await;

    let peer = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((PRIMARY, 0))),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let port = peer.bind_addr().unwrap().port();
    let temp = root.join("downloader");
    let downloads = Arc::new(Ed2kTransferRuntime::load_or_create(&temp).unwrap());
    let token = admit_scheduler_test_job(&downloads, &temp, hash, "Sample.bin".into(), 4096).await;
    let address = ReachabilityRuntimeAuthority::new();
    let lease = address.begin_runtime();
    lease.writer().set_fallback_public_ip(PRIMARY);
    let server = Ed2kServerState {
        connected: true,
        client_id: Some(u32::from_le_bytes(PRIMARY.octets())),
        ..Default::default()
    };
    // A dormant second source at this IP disables the downloader's unique-IP
    // fallback. Only the exact shared IP and UDP port can update this rank.
    let (tx, commands) = tokio::sync::mpsc::channel(2);
    for (udp, delay) in [(local.port() - 1, 600), (local.port(), 1)] {
        tx.try_send(ReaskCommand::Register(ReaskDetachArgs {
            job_token: token,
            file_hash: hash,
            endpoint: (source, udp),
            tcp_port: endpoints.ed2k_peer_tcp.port(),
            udp_version: UDP_VERSION,
            source_exchange: None,
            last_tcp_file_request: None,
            lease_id: None,
            initial_reask_delay: Duration::from_secs(delay),
            user_hash: Some(runtime.network.user_hash),
            should_crypt: crypt,
            low_id: false,
            buddy_endpoint: None,
            buddy_id: None,
        }))
        .unwrap();
    }
    let (events, _rx) = reask_event_channel();
    let reasks = run_ed2k_udp_reask_loop(
        peer.clone(),
        Arc::clone(&downloads),
        commands,
        events,
        WAITER,
        UDP_VERSION,
        address.reader(),
        Arc::new(RwLock::new(server)),
        Arc::new(Mutex::new(KadFirewallState::default())),
        IpFilter::default(),
        BuddySocketRegistry::new(),
        PortTestRegistry::new(),
        true,
        Arc::new(AtomicBool::new(false)),
    );
    tokio::pin!(reasks);
    // Arm the normal 30 s ticker before opening idle TCP sessions. Keep the
    // future parked until the waiter and the raw socket observation are ready.
    tokio::time::pause();
    tokio::select! {
        biased;
        () = &mut reasks => panic!("peer UDP consumer stopped"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(
        tx.capacity(),
        2,
        "both sources must be registered before the tick"
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();

    let public = if crypt {
        source
    } else {
        Ipv4Addr::new(192, 0, 2, 10)
    };
    runtime.reachability_writer.set_fallback_public_ip(public);
    let tcp = endpoints.ed2k_peer_tcp;
    let active = timeout(DEADLINE, request_upload(tcp, hash, None))
        .await
        .unwrap();
    let waiting = timeout(DEADLINE, request_upload(tcp, hash, Some((port, crypt))))
        .await
        .unwrap();
    let search = enqueue_search(&runtime, raw).await;
    check_ack_wire(raw, local, hash, crypt).await;
    let snapshot = core.ed2k_transfers.upload_queue_snapshot().await;
    let queued = snapshot
        .iter()
        .find(|row| row.user_hash == Some(WAITER))
        .unwrap();
    assert_eq!(queued.udp_port, Some(port));
    assert_eq!(queued.udp_version, UDP_VERSION);
    assert_eq!(queued.should_crypt, crypt);
    assert_eq!(queued.requester_complete_source_count, Some(7));

    let receiver = peer.start();
    let rank = || {
        downloads.with_live_download_source_stats(token, tcp.into(), |row| {
            row.and_then(|s| s.queue_rank)
        })
    };
    assert_eq!(rank(), None);
    tokio::select! {
        biased;
        () = &mut reasks => panic!("peer UDP consumer stopped"),
        result = timeout(DEADLINE, async {
            while rank().is_none() {
                tokio::task::yield_now().await;
            }
        }) => result.expect("peer must accept the ACK on its pending UDP endpoint"),
    }
    assert_eq!(rank(), Some(1));
    let refreshed = core.ed2k_transfers.upload_queue_snapshot().await;
    let same_waiter = refreshed.iter().find(|row| row.id == queued.id).unwrap();
    assert_eq!(same_waiter.requester_complete_source_count, Some(0));
    check_search_pages(&runtime, raw, search).await;
    assert_eq!(core.ed2k_reachability.get(), Some(public));
    assert!(!core.ed2k_reachability.udp_port_is_peer_confirmed());
    peer.close_transport();
    timeout(DEADLINE, receiver).await.unwrap().unwrap();
    drop((active, waiting));
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn shared_udp_waiter_accepts_plain_and_obfuscated_ack_while_kad_pages_wait() {
    let raw = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    check_queue_ack(&raw, PRIMARY, false).await;
    check_queue_ack(&raw, NEXT_SOURCE, true).await;
}
