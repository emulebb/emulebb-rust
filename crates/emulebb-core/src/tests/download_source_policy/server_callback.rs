//! A successful global UDP send and a returning LowID peer are separate facts.

use super::*;
use crate::download_callback::{CallbackDownloadTarget, CallbackPreparation};
use emulebb_ed2k::networking::EgressRoute;
use tokio::net::{TcpStream, UdpSocket};

const LOW_ID: u32 = 0x1234;
const PEER: [u8; 16] = [0x77; 16];
const PEER_PORT: u16 = 4664;
const SIZE: u64 = 1024;

pub(super) async fn requester_core(
    label: &str,
    servers: &[SocketAddr],
) -> (EmulebbCore, SocketAddr) {
    let any_loopback = (Ipv4Addr::LOCALHOST, 0);
    let peer_probe = TcpListener::bind(any_loopback).await.unwrap();
    let requester = peer_probe.local_addr().unwrap();
    drop(peer_probe);
    let root = unique_runtime_dir(label);
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.p2p_bind_ip = Some(Ipv4Addr::LOCALHOST);
    network.kad_bind_addr = SocketAddr::from(any_loopback);
    network.listen_port = requester.port();
    network.egress_route = EgressRoute::DirectSystemRoute;
    network.nat_config.enabled = false;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.ed2k.egress_route = EgressRoute::DirectSystemRoute;
    network.ed2k.listen_port = Some(requester.port());
    network.ed2k.server_entries.clear();
    network.ed2k.server_endpoints = servers.iter().map(ToString::to_string).collect();
    network.ed2k.callback_timeout_secs = 12;
    network.ed2k.connect_timeout_secs = 12;
    network.ed2k.obfuscation_enabled = false;
    let core = EmulebbCore::new_with_network(
        "test",
        test_index_with_settings(
            FileIndex::in_memory().unwrap(),
            serde_json::json!({"network": {"kadEnabled": false}}),
        ),
        &root,
        Some(network),
    )
    .unwrap();
    (core, requester)
}

pub(super) async fn return_peer(
    requester: SocketAddr,
    server: SocketAddr,
    low_id: u32,
    user_hash: [u8; 16],
    peer_port: u16,
    file: Ed2kHash,
) -> TcpStream {
    let mut peer = callback_probe(requester, server, low_id, user_hash, peer_port, file).await;
    answer_filename(&mut peer, file).await;
    peer
}

async fn callback_probe(
    requester: SocketAddr,
    server: SocketAddr,
    low_id: u32,
    user_hash: [u8; 16],
    peer_port: u16,
    file: Ed2kHash,
) -> TcpStream {
    let mut peer = tokio::net::TcpStream::connect(requester).await.unwrap();
    let mut hello = vec![16]; // OP_HELLO hash length
    hello.extend_from_slice(&user_hash);
    hello.extend_from_slice(&low_id.to_le_bytes());
    hello.extend_from_slice(&peer_port.to_le_bytes());
    hello.extend_from_slice(&0_u32.to_le_bytes()); // legacy peer, no tags
    hello.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    hello.extend_from_slice(&server.port().to_le_bytes());
    write_sx2_fixture_frame(&mut peer, 0xE3, 0x01, &hello).await;
    loop {
        let (protocol, opcode, payload) = read_sx2_fixture_frame(&mut peer).await;
        if (protocol, opcode) == (0xE3, 0x58) {
            assert_eq!(&payload[..16], &file.0);
            break;
        }
    }
    peer
}

async fn answer_filename(peer: &mut TcpStream, file: Ed2kHash) {
    let name = b"Sample.bin";
    let mut filename = file.0.to_vec();
    filename.extend_from_slice(&(name.len() as u16).to_le_bytes());
    filename.extend_from_slice(name);
    write_sx2_fixture_frame(peer, 0xE3, 0x59, &filename).await;
}

pub(super) async fn connect(core: &EmulebbCore, listener: &TcpListener) -> TcpStream {
    let server = listener.local_addr().unwrap();
    core.connect_ed2k_server(&server.to_string())
        .await
        .unwrap()
        .expect("enabled test server");
    let (mut stream, _) = listener.accept().await.unwrap();
    let (protocol, opcode, _) = read_sx2_fixture_frame(&mut stream).await;
    assert_eq!((protocol, opcode), (0xE3, 0x01));
    write_sx2_fixture_frame(&mut stream, 0xE3, 0x40, &[127, 0, 0, 1]).await;
    while core.connected_ed2k_server_endpoint().await != Some(server) {
        tokio::task::yield_now().await;
    }
    assert!(!core.ed2k_self_tcp_firewalled().await);
    stream
}

pub(super) async fn owner_listeners() -> (TcpListener, UdpSocket) {
    // Reserve both sides of the protocol's remote TCP / UDP+4 convention.
    // Windows can reserve a whole range for one transport. Spread
    // retries across the high ports instead of probing adjacent pairs.
    let mut port = 0_u16;
    for _ in 0..32 {
        if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
            port = udp.local_addr().unwrap().port();
            if let Some(tcp_port) = port.checked_sub(4)
                && tcp_port != 0
                && let Ok(tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, tcp_port)).await
            {
                return (tcp, udp);
            }
        }
        port = port.wrapping_add(1021).max(16_384);
    }
    panic!("no free loopback server port pair");
}

async fn receive_global(udp: &UdpSocket, requester: SocketAddr) {
    let mut expected = vec![0xE3, 0x9C, 127, 0, 0, 1];
    expected.extend_from_slice(&requester.port().to_le_bytes());
    expected.extend_from_slice(&LOW_ID.to_le_bytes());
    loop {
        let mut packet = [0u8; 1024];
        let (len, addr) = udp.recv_from(&mut packet).await.unwrap();
        assert!(
            !packet[..len].starts_with(&[0xE3, 0xA6]),
            "unexpected negotiated request"
        );
        if packet[..len].starts_with(&[0xE3, 0x9C]) {
            assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
            assert_eq!(packet[..len], expected);
            return;
        }
    }
}

async fn receive_connected(stream: &mut TcpStream) {
    loop {
        let (protocol, opcode, payload) = read_sx2_fixture_frame(stream).await;
        if opcode == 0x1C {
            assert_eq!(protocol, 0xE3);
            assert_eq!(payload, LOW_ID.to_le_bytes());
            return;
        }
    }
}

#[tokio::test]
async fn missing_file_on_returning_server_callback_removes_the_hashless_owner() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (listener, _udp) = owner_listeners().await;
        let server = listener.local_addr().unwrap();
        let (core, requester) = requester_core("server-callback-fnf", &[server]).await;
        let hash = Ed2kHash([0x52; 16]);
        let transfer = a4af_test_transfer_with_size(&core, hash, "downloading", SIZE);
        let token = transfer.job_token();
        let guard = core.download_attempts.try_prepare(token, hash).unwrap();
        let source = Ed2kFoundSource {
            client_id: LOW_ID,
            low_id: true,
            source_server: Some(server),
            ..direct_test_source(hash, Ipv4Addr::from(LOW_ID.to_le_bytes()), PEER_PORT)
        };
        core.ed2k_transfers
            .remember_discovered_source(
                token,
                &source,
                Some(emulebb_metadata::DownloadDiscoverySource::ServerTcp),
            )
            .await
            .unwrap();
        assert_eq!(
            core.ed2k_transfers
                .download_server_callback_endpoints_after(token, 0, 2)
                .await
                .unwrap()
                .len(),
            1
        );
        let mut session = connect(&core, &listener).await;
        let stop = CancellationToken::new();
        let script = async {
            receive_connected(&mut session).await;
            let mut peer = callback_probe(requester, server, LOW_ID, PEER, PEER_PORT, hash).await;
            write_sx2_fixture_frame(&mut peer, 0xE3, 0x48, &hash.0).await;
            peer
        };
        let (result, _peer) = tokio::join!(
            core.prepare_callback_source(&guard, &source, &[false], &stop),
            script
        );
        assert!(matches!(
            result.unwrap(),
            CallbackPreparation::SkipAlternate
        ));
        assert!(
            core.ed2k_transfers
                .download_server_callback_endpoints_after(token, 0, 2)
                .await
                .unwrap()
                .is_empty()
        );
        {
            let state = core.state.lock().await;
            assert!(
                state
                    .ed2k_dead_sources
                    .is_dead_source(Instant::now(), hash, &source)
            );
            assert_eq!(
                state
                    .download_source_registry
                    .candidate_count_for_file(Instant::now(), hash),
                0
            );
        }
        core.disconnect_ed2k().await.unwrap();
    })
    .await
    .expect("returning peer did not settle the negative file reply");
}

#[tokio::test]
async fn active_direct_udp_callback_holds_the_peer_without_requesting_an_upload_slot() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (listener, _udp) = owner_listeners().await;
        let server = listener.local_addr().unwrap();
        let (core, requester) = requester_core("active-kad-callback-nnp", &[server]).await;
        let hash = Ed2kHash([0x53; 16]);
        let size = emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE + 1;
        let transfer = a4af_test_transfer_with_size(&core, hash, "downloading", size);
        let token = transfer.job_token();
        let _guard = core.download_attempts.try_enter(token, hash).unwrap();
        let target = CallbackDownloadTarget {
            token,
            hash,
            name: "Sample.bin".into(),
            size_bytes: size,
            preparation_id: None,
        };
        let source = Ed2kFoundSource {
            client_id: LOW_ID,
            low_id: true,
            user_hash: Some(PEER),
            source_udp_port: Some(4672),
            obfuscation_options: Some(0x08),
            ..direct_test_source(hash, Ipv4Addr::LOCALHOST, PEER_PORT)
        };
        let _session = connect(&core, &listener).await;
        assert!(core.admit_callback_source(&target, &source).await);
        let request = Ed2kCallbackTicketRequest::direct_udp(
            SocketAddr::from((source.ip, 4672)),
            LOW_ID,
            PEER,
            PEER_PORT,
            target.download_for_source(&source),
            Duration::from_secs(10),
        )
        .unwrap();
        let Ed2kCallbackReservation::Dispatch(permit) = core
            .ed2k_transfers
            .reserve_callback_ticket(request)
            .await
            .unwrap()
        else {
            panic!("new direct callback must own dispatch");
        };
        core.ed2k_transfers
            .mark_callback_ticket_dispatched(permit)
            .await;
        let mut peer = return_peer(requester, server, LOW_ID, PEER, PEER_PORT, hash).await;
        let mut status = hash.0.to_vec();
        status.extend_from_slice(&[2, 0, 0]); // two parts, neither offered
        write_sx2_fixture_frame(&mut peer, 0xE3, 0x50, &status).await;
        loop {
            let state = core.state.lock().await;
            if state
                .download_source_registry
                .nnp_hold_remaining(Instant::now(), &source, token.job_id)
                .is_some()
            {
                assert!(
                    !state
                        .ed2k_dead_sources
                        .is_dead_source(Instant::now(), hash, &source)
                );
                break;
            }
            drop(state);
            tokio::task::yield_now().await;
        }
        assert!(!core.admit_callback_source(&target, &source).await);
        // The legacy peer may still have a pending OP_SETREQFILEID. Drain
        // through EOF and check every remaining frame for OP_STARTUPLOADREQ.
        use tokio::io::AsyncReadExt;
        let mut tail = Vec::new();
        peer.take(4096).read_to_end(&mut tail).await.unwrap();
        let mut frames = tail.as_slice();
        while !frames.is_empty() {
            let size = u32::from_le_bytes(frames[1..5].try_into().unwrap()) as usize;
            assert_ne!((frames[0], frames[5]), (0xE3, 0x54));
            frames = &frames[5 + size..];
        }
        core.disconnect_ed2k().await.unwrap();
    })
    .await
    .expect("active Kad callback did not settle the empty bitmap");
}

#[tokio::test(start_paused = true)]
async fn callback_deadlines_are_per_job_and_route_after_the_transport_cooldown() {
    use emulebb_ed2k::ed2k_tcp::Ed2kPeerDownloadOutcome::{
        AcceptedButIncomplete, FileNotFound, NoNeededParts,
    };
    use emulebb_metadata::DownloadRouteSource;
    for (index, outcome) in [FileNotFound, NoNeededParts].into_iter().enumerate() {
        let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
        let hash = Ed2kHash([0x61; 16]);
        let other_hash = Ed2kHash([0x62; 16]);
        let guard = a4af_test_owner(&core, hash);
        let other = a4af_test_owner(&core, other_hash);
        let target = CallbackDownloadTarget {
            token: guard.token(),
            hash,
            name: "Sample.bin".into(),
            size_bytes: 1,
            preparation_id: None,
        };
        let alternate = CallbackDownloadTarget {
            token: other.token(),
            hash: other_hash,
            name: "other.bin".into(),
            size_bytes: 1,
            preparation_id: None,
        };
        let server: SocketAddr = "192.0.2.1:4661".parse().unwrap();
        let source = Ed2kFoundSource {
            client_id: LOW_ID,
            low_id: true,
            source_server: Some(server),
            user_hash: Some(PEER),
            ..direct_test_source(hash, Ipv4Addr::LOCALHOST, PEER_PORT)
        };
        let kad = Ed2kFoundSource {
            source_server: None,
            source_udp_port: Some(4672),
            ..source.clone()
        };
        let other_server = Ed2kFoundSource {
            source_server: Some("192.0.2.2:4661".parse().unwrap()),
            ..source.clone()
        };
        for (peer, route) in [
            (
                &source,
                DownloadRouteSource::ServerLowId {
                    server,
                    client_id: LOW_ID,
                },
            ),
            (&kad, DownloadRouteSource::KadLowId(PEER)),
        ] {
            assert!(core.admit_callback_source(&target, peer).await);
            core.observe_callback_download(
                target.download_for_source(peer),
                route,
                AcceptedButIncomplete,
            )
            .await;
            assert!(core.admit_callback_source(&target, peer).await);
            let mut stale = target.download_for_source(peer);
            stale.job_token.generation += 1;
            core.observe_callback_download(stale, route, outcome).await;
            assert!(core.admit_callback_source(&target, peer).await);
            core.observe_callback_download(target.download_for_source(peer), route, outcome)
                .await;
            assert!(!core.admit_callback_source(&target, peer).await);
            assert!(core.admit_callback_source(&alternate, peer).await);
        }
        assert!(core.admit_callback_source(&target, &other_server).await);
        let deadline = [
            crate::ed2k_dead_source_list::DEAD_SOURCE_BLOCK,
            crate::download_source_registry::NNP_REASK_HOLD,
        ][index];
        tokio::time::advance(deadline - Duration::from_secs(1)).await;
        for peer in [&source, &kad] {
            assert!(!core.admit_callback_source(&target, peer).await);
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        for peer in [&source, &kad] {
            assert!(core.admit_callback_source(&target, peer).await);
        }
    }
}

// aMule SRV_UDPFLG_FOREIGN_NAT_CALLBACK, also advertised by ed2k-server
// in the extended status reply. It says nothing about legacy 0x9C delivery.
const FOREIGN_CALLBACK: u32 = 0x0010_0000;
const OWNER_UDP_FLAGS: u32 = FOREIGN_CALLBACK | 0x073B;

async fn advertise_foreign_callback(
    core: &EmulebbCore,
    owner: SocketAddr,
    udp: &UdpSocket,
    alternate_port: u16,
) {
    let mut packet = [0; 64];
    let (len, client) = udp.recv_from(&mut packet).await.unwrap();
    assert_eq!(len, 6);
    assert_eq!(&packet[..2], &[0xE3, 0x96]);
    assert_eq!(&packet[4..6], &[0xAA, 0x55]);
    let mut status = vec![0xE3, 0x97];
    status.extend_from_slice(&packet[2..len]);
    // Users, files, maximum users, soft/hard limits, UDP flags and LowIDs.
    for value in [7, 77, 80, 400, 600, OWNER_UDP_FLAGS, 3] {
        status.extend_from_slice(&value.to_le_bytes());
    }
    status.extend_from_slice(&alternate_port.to_le_bytes());
    status.extend_from_slice(&owner.port().to_le_bytes());
    status.extend_from_slice(&0x1234_5678_u32.to_le_bytes());
    status.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    udp.send_to(&status, client).await.unwrap();

    // The detached poll publishes status after the description transaction.
    // Echo its challenge with zero tags, leaving the server unnamed.
    loop {
        let (len, from) = udp.recv_from(&mut packet).await.unwrap();
        assert_eq!(from, client);
        if packet[..len] == [0xE3, 0xA4] {
            continue; // optional server-list request
        }
        assert_eq!(len, 6);
        assert_eq!(&packet[..2], &[0xE3, 0xA2]);
        let mut description = vec![0xE3, 0xA3];
        description.extend_from_slice(&packet[2..len]);
        description.extend_from_slice(&0_u32.to_le_bytes());
        udp.send_to(&description, client).await.unwrap();
        break;
    }
    let endpoint = owner.to_string();
    while core.server(&endpoint).await.unwrap().udp_flags.is_none() {
        tokio::task::yield_now().await;
    }
}

async fn check_server_change(returns_via_udp: bool, alternate_port: Option<u16>) {
    let (a, a_udp) = owner_listeners().await;
    let (b, b_udp) = owner_listeners().await;
    let server_a = a.local_addr().unwrap();
    let server_b = b.local_addr().unwrap();
    let (core, requester) = requester_core(
        match (returns_via_udp, alternate_port.is_some()) {
            (true, false) => "legacy-global-return",
            (false, false) => "silent-global-expiry",
            (true, true) => "advertised-global-return",
            (false, true) => "advertised-global-expiry",
        },
        &[server_a, server_b],
    )
    .await;
    let hash = Ed2kHash::from_bytes([0x51; 16]);
    let (_, created) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.to_string(),
                name: "Sample.bin".into(),
                size_bytes: Some(SIZE),
            },
            category: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            redownload: false,
        })
        .await
        .unwrap();
    let job = core
        .ed2k_transfers
        .download_job(created.id)
        .await
        .unwrap()
        .unwrap();
    let token = core
        .ed2k_transfers
        .begin_download_job_execution(job.token, Some(&core.transfer_root))
        .await
        .unwrap()
        .as_ref()
        .unwrap()
        .token;
    drop(job);
    drop(created);
    let guard = core.download_attempts.try_prepare(token, hash).unwrap();
    let target = CallbackDownloadTarget {
        token,
        hash,
        name: "Sample.bin".into(),
        size_bytes: SIZE,
        preparation_id: None,
    };
    let source = Ed2kFoundSource {
        file_hash: hash,
        ip: Ipv4Addr::LOCALHOST,
        tcp_port: PEER_PORT,
        client_id: LOW_ID,
        low_id: true,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: Some(PEER),
        source_server: Some(server_b),
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    };
    let shutdown = CancellationToken::new();
    let _session_a = connect(&core, &a).await;
    if let Some(port) = alternate_port {
        advertise_foreign_callback(&core, server_b, &b_udp, port).await;
    }
    let network = core.admitted_ed2k_network().unwrap();
    let config = core.effective_ed2k_config(&network.ed2k).await;
    if let Some(port) = alternate_port {
        let owner = config
            .server_entries
            .iter()
            .find(|row| row.port == server_b.port())
            .unwrap();
        assert_eq!(owner.udp_flags, OWNER_UDP_FLAGS);
        assert_eq!(owner.obfuscation_port_udp, port);
    }
    let send = async |peer: &Ed2kFoundSource| {
        core.send_ed2k_server_callback(
            &network,
            &target,
            peer,
            Duration::from_secs(1),
            &shutdown,
            &config,
        )
        .await
    };
    let prepare = || core.prepare_callback_source(&guard, &source, &[false], &shutdown);
    let return_on_b = || return_peer(requester, server_b, LOW_ID, PEER, PEER_PORT, hash);
    let mut session_b;
    let (prepared, peer) = if returns_via_udp {
        let (result, peer) = tokio::join!(prepare(), async {
            receive_global(&b_udp, requester).await;
            return_on_b().await
        });
        session_b = connect(&core, &b).await;
        (result, peer)
    } else {
        assert!(send(&source).await);
        receive_global(&b_udp, requester).await;
        assert!(send(&source).await, "the pending request must be joined");
        tokio::time::sleep(Duration::from_millis(1050)).await;
        assert!(
            !send(&source).await,
            "another global send must remain throttled"
        );
        assert_eq!(core.connected_ed2k_server_endpoint().await, Some(server_a));
        session_b = connect(&core, &b).await;
        let other = Ed2kFoundSource {
            user_hash: Some([0x72; 16]),
            ..source.clone()
        };
        assert!(
            !send(&other).await,
            "an unrelated peer cannot use this exception"
        );
        // A closed queue proves the TCP callback never reached the writer.
        // Restore the original UDP throttle and allow a subsequent TCP attempt.
        let (closed, inbox) = new_ed2k_server_search_channel(1);
        drop(inbox);
        let replace_handle = async |handle| {
            let mut runtime = core.ed2k_runtime.lock().await;
            std::mem::replace(&mut runtime.as_mut().unwrap().search_handle, handle)
        };
        let live = replace_handle(closed).await;
        assert!(!send(&source).await);
        assert_eq!(
            core.state.lock().await.ed2k_server_callback_last_sent.len(),
            1
        );
        replace_handle(live).await;
        let script = async {
            receive_connected(&mut session_b).await;
            return_on_b().await
        };
        tokio::join!(
            async {
                let result = prepare().await;
                assert!(
                    matches!(&result, Ok(CallbackPreparation::Ready(_))),
                    "the connected owner's viable TCP route was suppressed after silent UDP expiry"
                );
                result
            },
            script
        )
    };
    let CallbackPreparation::Ready(prepared) = prepared.unwrap() else {
        panic!("the callback must prepare the original download")
    };
    assert_eq!(prepared.user_hash, PEER);
    assert_eq!(prepared.file_size, SIZE);
    assert_eq!(prepared.available_parts.as_slice(), &[true]);
    prepared.cancel_and_settle().await;
    drop(peer);
    assert!(
        !send(&source).await,
        "peer contact must retain the ordinary cooldown"
    );
    // The identical numeric LowID on A is a separate namespace.
    let on_a = Ed2kFoundSource {
        source_server: Some(server_a),
        user_hash: Some([0x72; 16]),
        ..source.clone()
    };
    assert!(send(&on_a).await);
    receive_global(&a_udp, requester).await;
    tokio::select! {
        () = receive_global(&b_udp,requester) => panic!("repeated UDP request to owner B"),
        () = receive_connected(&mut session_b) => panic!("duplicate TCP request to owner B"),
        () = tokio::time::sleep(Duration::from_millis(100)) => {}
    }
    core.disconnect_ed2k().await.unwrap();
}

#[tokio::test]
async fn a_silent_global_request_must_not_suppress_the_newly_connected_owner() {
    tokio::time::timeout(Duration::from_secs(15), check_server_change(false, None))
        .await
        .expect("silent UDP then TCP");
}

#[tokio::test]
async fn a_returning_global_peer_keeps_the_cooldown_across_a_server_change() {
    tokio::time::timeout(Duration::from_secs(15), check_server_change(true, None))
        .await
        .expect("legacy UDP return");
}

async fn check_advertised_owner(returns_via_udp: bool) {
    // The requester uses plain classic transport. Observe the advertised
    // endpoint throughout, including the quiet period after peer attachment.
    let alternate = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = alternate.local_addr().unwrap().port();
    let mut packet = [0; 64];
    tokio::select! {
        biased;
        received = alternate.recv_from(&mut packet) => panic!("unexpected alternate request: {received:?}"),
        result = tokio::time::timeout(
            Duration::from_secs(15),
            check_server_change(returns_via_udp, Some(port)),
        ) => result.expect("advertised owner callback"),
    }
}

#[tokio::test]
async fn foreign_callback_advertisement_does_not_disable_a_working_legacy_relay() {
    check_advertised_owner(true).await;
}

#[tokio::test]
async fn foreign_callback_advertisement_preserves_tcp_fallback_after_silence() {
    check_advertised_owner(false).await;
}
