use super::*;

#[test]
fn source_bans_and_ip_filter_never_treat_a_server_low_id_as_a_peer_address() {
    use emulebb_ed2k::ban_store::BanStore;
    let ip = std::net::Ipv4Addr::new(10, 8, 9, 0);
    let direct = Ed2kFoundSource {
        file_hash: Ed2kHash::from_bytes([10; 16]),
        ip,
        tcp_port: 4662,
        client_id: u32::from_le_bytes(ip.octets()),
        low_id: false,
        obfuscated: true,
        obfuscation_options: Some(1),
        user_hash: Some([1; 16]),
        source_server: Some("192.0.2.1:4661".parse().unwrap()),
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    };
    let callback = Ed2kFoundSource {
        low_id: true,
        user_hash: Some([2; 16]),
        ..direct.clone()
    };
    let kad = Ed2kFoundSource {
        source_server: None,
        source_udp_port: Some(4672),
        ..callback.clone()
    };
    let bans = BanStore::new();
    let filter = IpFilter::parse("10.8.9.0 - 10.8.9.255", 127);
    let allowed = |source, filter| crate::source_allowed_by_policy(source, filter, &bans);
    assert!(!allowed(&direct, &filter));
    assert!(allowed(&callback, &filter));
    assert!(!allowed(&kad, &filter));
    let empty = IpFilter::parse("", 127);
    bans.ban(Some(ip), None);
    assert!(!allowed(&direct, &empty));
    assert!(allowed(&callback, &empty));
    assert!(!allowed(&kad, &empty));
    bans.ban(None, callback.user_hash);
    assert!(!allowed(&callback, &empty));
}

pub(super) async fn write_sx2_fixture_frame(
    stream: &mut tokio::net::TcpStream,
    protocol: u8,
    opcode: u8,
    payload: &[u8],
) {
    use tokio::io::AsyncWriteExt;

    let mut frame = vec![protocol];
    frame.extend_from_slice(&u32::try_from(payload.len() + 1).unwrap().to_le_bytes());
    frame.push(opcode);
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await.unwrap();
}

pub(super) async fn read_sx2_fixture_frame(
    stream: &mut tokio::net::TcpStream,
) -> (u8, u8, Vec<u8>) {
    use tokio::io::AsyncReadExt;

    let protocol = stream.read_u8().await.unwrap();
    let length = stream.read_u32_le().await.unwrap();
    assert!((1..=4096).contains(&length));
    let opcode = stream.read_u8().await.unwrap();
    let mut payload = vec![0; length as usize - 1];
    stream.read_exact(&mut payload).await.unwrap();
    (protocol, opcode, payload)
}

#[tokio::test]
async fn solicited_sx2_low_ids_dispatch_to_their_own_servers() {
    use emulebb_ed2k::ed2k_tcp::{
        Ed2kPeerDownloadOptions, Ed2kPeerDownloadOutcome, download_file_from_peer,
    };
    use emulebb_ed2k::networking::EgressRoute;
    use tokio::{io::AsyncWriteExt, net::UdpSocket};

    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let receivers = [
        UdpSocket::bind(bind_addr).await.unwrap(),
        UdpSocket::bind(bind_addr).await.unwrap(),
    ];
    let servers = receivers.each_ref().map(|socket| {
        let udp_port = socket.local_addr().unwrap().port();
        SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port.checked_sub(4).unwrap()))
    });
    let listener = TcpListener::bind(bind_addr).await.unwrap();
    let seed_addr = listener.local_addr().unwrap();
    let root = unique_runtime_dir("ed2k-sx2-low-id-callback-provenance");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = bind_addr;
    network.p2p_bind_ip = None;
    network.egress_route = EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.ed2k.egress_route = EgressRoute::DirectSystemRoute;
    network.ed2k.server_endpoints = servers.iter().map(ToString::to_string).collect();
    network.ed2k.callback_timeout_secs = 10;
    network.ed2k.connect_timeout_secs = 10;
    network.ed2k.obfuscation_enabled = false;
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &root,
        Some(network.clone()),
    )
    .unwrap();
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    reachability
        .writer()
        .set_fallback_public_ip(Ipv4Addr::LOCALHOST);

    let hash = Ed2kHash::from_bytes([0x52; 16]);
    let name = "Sample.bin";
    let size = 1024;
    let low_id = 0x1234_u32;
    let (_, created) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.to_string(),
                name: name.into(),
                size_bytes: Some(size),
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
    drop(created);
    let resident = core
        .ed2k_transfers
        .begin_download_job_execution(job.token, Some(&core.transfer_root))
        .await
        .unwrap();
    let token = resident.as_ref().unwrap().token;
    drop(resident);
    drop(job);
    let seed = Ed2kFoundSource {
        file_hash: hash,
        ip: Ipv4Addr::LOCALHOST,
        tcp_port: seed_addr.port(),
        client_id: u32::from(Ipv4Addr::LOCALHOST),
        low_id: false,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: None,
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    };
    let seed_script = async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (protocol, opcode, _) = read_sx2_fixture_frame(&mut stream).await;
        assert_eq!((protocol, opcode), (0xE3, 0x01)); // OP_HELLO

        let mut hello = vec![0x55; 16];
        hello.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        hello.extend_from_slice(&seed_addr.port().to_le_bytes());
        hello.extend_from_slice(&1_u32.to_le_bytes());
        // UINT32 CT_EMULE_MISCOPTIONS2 with only bit 10 (SX2) enabled.
        hello.extend_from_slice(&[0x03, 1, 0, 0xFE, 0, 4, 0, 0]);
        hello.extend_from_slice(&[0; 6]);
        write_sx2_fixture_frame(&mut stream, 0xE3, 0x4C, &hello).await;

        loop {
            let (protocol, opcode, payload) = read_sx2_fixture_frame(&mut stream).await;
            if (protocol, opcode) == (0xC5, 0x83) {
                // OP_REQUESTSOURCES2
                assert_eq!(&payload[..3], &[4, 0, 0]);
                assert_eq!(&payload[3..], &hash.0);
                break;
            }
        }

        let mut answer = vec![4];
        answer.extend_from_slice(&hash.0);
        answer.extend_from_slice(&2_u16.to_le_bytes());
        // Ordinary stock and aMule SX2 senders omit genuine LowIDs. Supply
        // them here to exercise the receiver's server-qualified route.
        for (server, user_hash) in servers.into_iter().zip([0x77, 0x78]) {
            answer.extend_from_slice(&low_id.to_le_bytes());
            answer.extend_from_slice(&4664_u16.to_le_bytes());
            answer.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            answer.extend_from_slice(&server.port().to_le_bytes());
            answer.extend_from_slice(&[user_hash; 16]);
            answer.push(0);
        }
        write_sx2_fixture_frame(&mut stream, 0xC5, 0x84, &answer).await;
        stream.shutdown().await.unwrap();
        Ok::<_, anyhow::Error>(())
    };
    let download = download_file_from_peer(Ed2kPeerDownloadOptions {
        hello_udp_reachability: None,
        job_token: token,
        bind_ip: network.bind_ip,
        egress_route: network.egress_route.clone(),
        peer: &seed,
        hello_identity: core.ed2k_hello_identity(&network),
        secure_ident: &network.secure_ident,
        transfer_runtime: &core.ed2k_transfers,
        display_name: name.into(),
        file_size: size,
        current_source_count: 1,
        timeout: Duration::from_secs(5),
        upload_context: None,
        established_context: None,
        reask_register: None,
    });
    let (outcome, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(download, seed_script)
    })
    .await
    .expect("seed and downloader must finish the SX2 exchange")
    .unwrap();
    assert_eq!(outcome, Ed2kPeerDownloadOutcome::AcceptedButIncomplete);

    let saved = core
        .ed2k_transfers
        .download_server_callback_endpoints_after(token, 0, 3)
        .await
        .unwrap();
    assert_eq!(saved.len(), 2);
    for (entry, server_endpoint) in saved.iter().zip(servers) {
        let source = found_source_from_endpoint(hash, entry);
        assert_eq!(
            source.identity_key(),
            emulebb_ed2k::ed2k_server::Ed2kFoundSourceKey::ServerLowId {
                server_endpoint,
                client_id: low_id,
            }
        );
    }
    drop(saved);

    let guard = core.download_attempts.try_prepare(token, hash).unwrap();
    let shutdown = CancellationToken::new();
    let (result, ()) = tokio::join!(
        core.prepare_download_sources(&guard, &shutdown, false),
        async {
            let mut expected = vec![0xE3, 0x9C, 127, 0, 0, 1];
            expected.extend_from_slice(&network.listen_port.to_le_bytes());
            expected.extend_from_slice(&low_id.to_le_bytes());
            for (index, receiver) in receivers.iter().enumerate() {
                let mut datagram = [0; 64];
                let (len, _) = tokio::time::timeout(
                    Duration::from_secs(if index == 0 { 5 } else { 18 }),
                    receiver.recv_from(&mut datagram),
                )
                .await
                .expect("each server must receive a callback for its own LowID")
                .unwrap();
                assert_eq!(&datagram[..len], expected);
            }
            shutdown.cancel();
        },
    );
    assert!(matches!(
        result.unwrap(),
        crate::download_preparation::DownloadPreparation::Waiting
    ));
}

mod search_callback;
mod server_callback;

#[tokio::test]
async fn named_server_callback_refusal_advances_only_the_matching_download() {
    use crate::download_preparation::DownloadPreparation;

    const ORIGINAL: u32 = 0x1234;
    const FALLBACK: u32 = 0x1235;
    const SURVIVOR: u32 = 0x1236;
    const SURVIVOR_HASH: [u8; 16] = [0x77; 16];
    const SURVIVOR_PORT: u16 = 4664;
    const SIZE: u64 = 1024;
    const SERVER_PROTOCOL: u8 = 0xE3;
    const CALLBACK_REQUEST: u8 = 0x1C;
    const CALLBACK_FAIL: u8 = 0x36;
    const CALLBACK_NOT_CONNECTED: u8 = 5;

    let any_loopback = (Ipv4Addr::LOCALHOST, 0);
    let server_listener = TcpListener::bind(any_loopback).await.unwrap();
    let server = server_listener.local_addr().unwrap();
    let (core, requester) =
        server_callback::requester_core("ed2k-named-server-callback-refusal", &[server]).await;

    let file_a = Ed2kHash::from_bytes([0x51; 16]);
    let file_b = Ed2kHash::from_bytes([0x52; 16]);
    let admit = async |hash: Ed2kHash, low_ids: &[(u32, [u8; 16])]| {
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
        let resident = core
            .ed2k_transfers
            .begin_download_job_execution(job.token, Some(&core.transfer_root))
            .await
            .unwrap();
        let token = resident.as_ref().unwrap().token;
        drop(resident);
        for &(low_id, user_hash) in low_ids {
            core.ed2k_transfers
                .remember_discovered_source(
                    token,
                    &Ed2kFoundSource {
                        file_hash: hash,
                        ip: Ipv4Addr::LOCALHOST,
                        tcp_port: SURVIVOR_PORT,
                        client_id: low_id,
                        low_id: true,
                        obfuscated: false,
                        obfuscation_options: None,
                        user_hash: Some(user_hash),
                        source_server: Some(server),
                        buddy_id: None,
                        buddy_endpoint: None,
                        source_udp_port: None,
                    },
                    Some(emulebb_metadata::DownloadDiscoverySource::ServerTcp),
                )
                .await
                .unwrap();
        }
        core.download_attempts.try_prepare(token, hash).unwrap()
    };
    // Own both preparations before opening the network and its scheduler.
    let first = admit(file_a, &[(ORIGINAL, [0x75; 16]), (FALLBACK, [0x76; 16])]).await;
    let second = admit(file_b, &[(SURVIVOR, SURVIVOR_HASH)]).await;
    core.connect_ed2k().await.unwrap();
    let (mut server_stream, _) =
        tokio::time::timeout(Duration::from_secs(5), server_listener.accept())
            .await
            .unwrap()
            .unwrap();
    let (protocol, opcode, _) = tokio::time::timeout(
        Duration::from_secs(5),
        read_sx2_fixture_frame(&mut server_stream),
    )
    .await
    .expect("connected Core must send its server login");
    assert_eq!((protocol, opcode), (SERVER_PROTOCOL, 0x01)); // OP_LOGINREQUEST
    write_sx2_fixture_frame(&mut server_stream, SERVER_PROTOCOL, 0x40, &[127, 0, 0, 1]).await; // OP_IDCHANGE
    tokio::time::timeout(Duration::from_secs(5), async {
        while core.connected_ed2k_server_endpoint().await != Some(server) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Core must connect to the scripted server");

    let server_script = async {
        let named_refusal = |client_id: u32| {
            let mut payload = [CALLBACK_NOT_CONNECTED; 5];
            payload[..4].copy_from_slice(&client_id.to_le_bytes());
            payload
        };
        let mut initial = std::collections::BTreeSet::new();
        let fallback_by = loop {
            let (protocol, opcode, payload) = read_sx2_fixture_frame(&mut server_stream).await;
            assert_eq!(protocol, SERVER_PROTOCOL);
            match opcode {
                0x19 | 0x23 => {
                    assert!(payload[..16] == file_a.0 || payload[..16] == file_b.0);
                    let mut empty_sources = payload[..16].to_vec();
                    empty_sources.push(0);
                    // OP_FOUNDSOURCES; the only eligible sources are the stored LowIDs.
                    write_sx2_fixture_frame(
                        &mut server_stream,
                        SERVER_PROTOCOL,
                        0x42,
                        &empty_sources,
                    )
                    .await;
                }
                CALLBACK_REQUEST => {
                    let client_id = u32::from_le_bytes(payload.try_into().unwrap());
                    assert!(matches!(client_id, ORIGINAL | SURVIVOR));
                    assert!(initial.insert(client_id));
                    if initial.len() == 2 {
                        let fallback_by = tokio::time::Instant::now() + Duration::from_secs(4);
                        write_sx2_fixture_frame(
                            &mut server_stream,
                            SERVER_PROTOCOL,
                            CALLBACK_FAIL,
                            &named_refusal(ORIGINAL),
                        )
                        .await;
                        break fallback_by;
                    }
                }
                _ => {}
            }
        };
        let fallback = tokio::time::timeout_at(fallback_by, async {
            loop {
                let (protocol, opcode, payload) = read_sx2_fixture_frame(&mut server_stream).await;
                if opcode == CALLBACK_REQUEST {
                    break (protocol, payload);
                }
            }
        })
        .await
        .expect("a named refusal must release the original preparation before its deadline");
        assert_eq!(fallback, (SERVER_PROTOCOL, FALLBACK.to_le_bytes().to_vec()));
        write_sx2_fixture_frame(
            &mut server_stream,
            SERVER_PROTOCOL,
            CALLBACK_FAIL,
            &named_refusal(FALLBACK),
        )
        .await;

        server_callback::return_peer(
            requester,
            server,
            SURVIVOR,
            SURVIVOR_HASH,
            SURVIVOR_PORT,
            file_b,
        )
        .await
    };
    let shutdown = CancellationToken::new();
    let (first, second, _survivor) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            core.prepare_download_sources(&first, &shutdown, false),
            core.prepare_download_sources(&second, &shutdown, false),
            server_script,
        )
    })
    .await
    .expect("the fallback and surviving callback must both settle before the callback deadline");
    assert!(matches!(first.unwrap(), DownloadPreparation::Waiting));
    let DownloadPreparation::Callback(surviving_source) = second.unwrap() else {
        panic!("the unrelated LowID must still prepare the original second download");
    };
    assert_eq!(surviving_source.user_hash, SURVIVOR_HASH);
    assert_eq!(surviving_source.file_size, SIZE);
    assert_eq!(surviving_source.available_parts.as_slice(), &[true]);
    surviving_source.cancel_and_settle().await;
    core.disconnect_ed2k().await.unwrap();
}

struct CallbackFixture {
    core: EmulebbCore,
    network: Ed2kNetworkConfig,
    target: crate::download_callback::CallbackDownloadTarget,
    source: Ed2kFoundSource,
    receiver: tokio::net::UdpSocket,
}

async fn callback_fixture() -> CallbackFixture {
    let transfer_root = unique_runtime_dir("emulebb-core-direct-callback-without-reask");
    let mut network = test_network_config_with_store(
        &transfer_root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.ed2k.enable_udp_reask = false;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.p2p_bind_ip = Some(Ipv4Addr::LOCALHOST);
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &transfer_root,
        Some(network.clone()),
    )
    .unwrap();
    assert!(core.ed2k_reask_handle.lock().unwrap().is_none());

    let receiver = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let source_udp_port = receiver.local_addr().unwrap().port();
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        node_id: NodeId::from_bytes([0x51; 16]),
        udp_key: 0x1122_3344,
        bootstrap_min_routing_contacts: 1,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    dht.set_running(true);
    let (search_handle, _search_inbox) = new_ed2k_server_search_channel(1);
    *core.ed2k_runtime.lock().await = Some(Ed2kRuntime {
        buddy_registry: crate::BuddySocketRegistry::new(),
        local_endpoints: None,
        search_handle,
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        server_control: test_server_control_handle(),
        dht,
        callback_sessions: ed2k_callback_session_channel().0,
        kad_persistence_finished: true,
        kad_publish_cache_checkpoint: None,
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: Arc::new(parking_lot::Mutex::new(
            core.ed2k_reachability_authority.begin_runtime(),
        )),
        nat: Arc::new(NatManager::default()),
        shutdown: Arc::new(AtomicBool::new(false)),
        listener_task: None,
        vpn_registration: None,
        server_connect_plan: test_server_connect_plan_sender(),
        server_task: test_server_task(),
        kad_firewall_recheck: None,
        tasks: Vec::new(),
    });

    let file_hash = Ed2kHash::from_bytes([0x52; 16]);
    let (_, created) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: file_hash.to_string(),
                name: "Sample.bin".into(),
                size_bytes: Some(1024),
            },
            category: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            redownload: false,
        })
        .await
        .unwrap();
    let job_id = created.id;
    drop(created);
    let job = core
        .ed2k_transfers
        .download_job(job_id)
        .await
        .unwrap()
        .unwrap();
    let token = job.token;
    assert!(job.storage.is_none());
    drop(job);
    let target = crate::download_callback::CallbackDownloadTarget {
        token,
        hash: file_hash,
        name: "Sample.bin".into(),
        size_bytes: 1024,
        preparation_id: None,
    };
    let source = Ed2kFoundSource {
        file_hash,
        ip: Ipv4Addr::LOCALHOST,
        tcp_port: 4662,
        client_id: 0x1234,
        low_id: true,
        obfuscated: true,
        obfuscation_options: Some(0x0B),
        user_hash: Some([0x53; 16]),
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: Some(source_udp_port),
    };

    CallbackFixture {
        core,
        network,
        target,
        source,
        receiver,
    }
}

mod callback_contact;
mod connected_source_batch;
mod verified_listener;

#[tokio::test]
async fn ordinary_download_probes_a_known_peer_before_waiting_for_discovery() {
    for (is_self, prioritise_remembered, first_peer) in [
        (false, false, Some(1)),
        (true, false, None),
        (true, true, Some(2)),
    ] {
        let CallbackFixture {
            core,
            network,
            target,
            ..
        } = callback_fixture().await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let alternate = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        for (peer, own) in [(&listener, is_self), (&alternate, false)] {
            core.ed2k_transfers
                .remember_source(
                    target.token,
                    Ed2kSourceHint {
                        ip: Ipv4Addr::LOCALHOST.to_string(),
                        tcp_port: peer.local_addr().unwrap().port(),
                        user_hash: own.then(|| hex::encode(network.user_hash)),
                        connect_options: None,
                        file_comment: String::new(),
                        file_rating: 0,
                    },
                )
                .await
                .unwrap();
        }
        // Keep a connected server silent. The ordinary job gets only its
        // first hint before discovery. The remembered page can still reach
        // a second eligible endpoint after filtering our own identity.
        let (handle, _silent_server) = new_ed2k_server_search_channel(1);
        {
            let mut runtime = core.ed2k_runtime.lock().await;
            let runtime = runtime.as_mut().unwrap();
            runtime.search_handle = handle;
            runtime.server_state.write().await.connected = true;
        }
        let guard = core
            .download_attempts
            .try_prepare(target.token, target.hash)
            .unwrap();
        let shutdown = CancellationToken::new();
        let preparation = core.prepare_download_sources(&guard, &shutdown, prioritise_remembered);
        tokio::pin!(preparation);
        let search = async {
            let hash = target.hash.to_string();
            while !core
                .state
                .lock()
                .await
                .ed2k_server_source_last_queried
                .contains_key(&hash)
            {
                tokio::task::yield_now().await;
            }
        };
        let accepted = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut preparation => panic!("preparation stopped before dial or discovery: {:?}", result.err()),
                () = search => None,
                result = listener.accept() => Some((1, result.unwrap().0)),
                result = alternate.accept() => Some((2, result.unwrap().0)),
            }
        }).await.expect("neither peer nor server saw progress");
        shutdown.cancel();
        assert!(matches!(
            preparation.await.unwrap(),
            crate::download_preparation::DownloadPreparation::Waiting
        ));
        assert_eq!(
            accepted.map(|(peer, _)| peer),
            first_peer,
            "wrong first contact for self={is_self}, priority={prioritise_remembered}"
        );
    }
}

#[tokio::test]
async fn waiting_kad_preparation_registers_the_real_buddy_before_a_payload_slot() {
    use emulebb_ed2k::{ReaskCommand, reask_command_channel};
    let CallbackFixture {
        core,
        target,
        mut source,
        receiver,
        ..
    } = callback_fixture().await;
    let (handle, mut commands) = reask_command_channel();
    *core.ed2k_reask_handle.lock().unwrap() = Some(handle);
    let guard = core
        .download_attempts
        .try_prepare(target.token, target.hash)
        .unwrap();
    assert!(
        guard.reask.is_none(),
        "the selected payload path has not run"
    );
    let buddy = [
        0x21, 0x43, 0x65, 0x87, 0xaf, 0xfe, 0x13, 0x33, 0xe4, 0x93, 0xac, 0x6a, 0x70, 0xe1, 0x0e,
        0x8f,
    ];
    source.buddy_id = Some(buddy);
    source.buddy_endpoint = Some((Ipv4Addr::LOCALHOST, receiver.local_addr().unwrap().port()));
    source.obfuscation_options = None;
    let cancel = CancellationToken::new();
    let _ = core
        .prepare_callback_source(&guard, &source, &[false], &cancel)
        .await
        .unwrap();
    let ReaskCommand::Register(args) = commands.try_recv().expect("Kad-only queue registration")
    else {
        panic!("unexpected reask command")
    };
    assert_eq!(args.job_token, target.token);
    assert_eq!(args.file_hash, target.hash);
    assert_eq!(args.buddy_id, Some(buddy));
    assert_eq!(args.buddy_endpoint, source.buddy_endpoint);
    assert_eq!(args.endpoint, (source.ip, source.source_udp_port.unwrap()));
    assert_eq!(args.initial_reask_delay, Duration::ZERO);
    assert!(commands.try_recv().is_err());
    cancel.cancel();
    let _ = core
        .prepare_callback_source(&guard, &source, &[false], &cancel)
        .await
        .unwrap();
    assert!(commands.try_recv().is_err());
}

#[tokio::test]
async fn direct_callback_preparation_dispatches_udp_routes_without_hydration_or_udp_reask() {
    let CallbackFixture {
        core,
        network,
        mut target,
        mut source,
        receiver,
    } = callback_fixture().await;
    let token = target.token;
    let job_id = token.job_id;
    let file_hash = target.hash;
    let source_udp_port = source.source_udp_port.unwrap();

    // A firewalled source can be discovered through multiple independent
    // Kad routes. Neither the advertised TCP number nor an accepted socket
    // makes it a direct source.
    {
        use emulebb_metadata::DownloadDiscoverySource::Kad;
        // A zero source setting means unlimited scheduling. It must
        // still accept a callback and keep a bounded diagnostic row.
        core.ed2k_transfers.apply_download_coordinator_config(
            emulebb_ed2k::ed2k_transfer::Ed2kDownloadCoordinatorConfig {
                max_sources_per_file: 0,
                ..Default::default()
            },
        );
        let mut relayed = source.clone();
        relayed.buddy_id = Some([0x34; 16]);
        relayed.buddy_endpoint = Some((Ipv4Addr::LOCALHOST, 4672));
        relayed.obfuscation_options = Some(0x03);
        let mut id = None;
        for candidate in [&source, &relayed] {
            core.ed2k_transfers
                .remember_discovered_source(token, candidate, Some(Kad))
                .await
                .unwrap();
            let page = core
                .download_sources_page(job_id, 0, 2)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(page.sources.len(), 1, "missing serverless Kad source");
            let row = &page.sources[0];
            assert_eq!(row.discovery_source, Some(Kad));
            assert_eq!(row.user_hash, Some(hex::encode([0x53; 16])));
            assert!(
                row.low_id
                    && !row.view_shared_files
                    && row.address.is_empty()
                    && row.server_ip.is_empty()
            );
            assert_eq!((row.port, row.server_port), (0, 0));
            assert_eq!(
                row.connection_route,
                emulebb_ed2k::ed2k_transfer::DownloadConnectionRoute::Idle
            );
            assert_eq!(*id.get_or_insert(row.id), row.id);
            drop(page);
            let detail = core
                .download_source(job_id, id.unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(detail.id, id.unwrap());
            assert!(detail.low_id && !detail.view_shared_files);
            core.ed2k_transfers
                .apply_download_coordinator_config(Default::default());
        }
        assert!(
            core.ed2k_transfers
                .download_source_endpoints_after(token, 0, 1)
                .await
                .unwrap()
                .is_empty()
        );
    }

    let baseline = core
        .ed2k_transfers
        .download_resource_snapshot()
        .resident_bytes;
    let preparation = core
        .ed2k_transfers
        .prepare_callback_download(target.download_for_source(&source), Duration::from_secs(5))
        .unwrap();
    target.preparation_id = preparation.download().preparation_id;
    core.send_ed2k_direct_callbacks(
        &network,
        &target,
        std::slice::from_ref(&source),
        None,
        Duration::from_secs(5),
        &CancellationToken::new(),
    )
    .await;

    let mut datagram = [0_u8; 64];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), receiver.recv_from(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(len, 21);
    assert_eq!(&datagram[..2], &[0xC5, 0x95]);
    assert_eq!(&datagram[2..4], &network.listen_port.to_le_bytes());
    assert_eq!(&datagram[4..20], &network.user_hash);
    assert_eq!(
        datagram[20],
        emule_connect_options(network.ed2k.obfuscation_enabled)
    );
    drop(preparation);

    let server_endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, source_udp_port - 4));
    source.source_server = Some(server_endpoint);
    source.source_udp_port = None;
    source.obfuscation_options = None;
    source.user_hash = Some([0x54; 16]);
    core.ed2k_transfers
        .remember_discovered_source(
            token,
            &source,
            Some(emulebb_metadata::DownloadDiscoverySource::ServerTcp),
        )
        .await
        .unwrap();
    let saved = core
        .ed2k_transfers
        .download_server_callback_endpoints_after(token, 0, 1)
        .await
        .unwrap();
    let mut source = found_source_from_endpoint(file_hash, &saved[0]);
    assert_eq!(
        source.identity_key(),
        emulebb_ed2k::ed2k_server::Ed2kFoundSourceKey::ServerLowId {
            server_endpoint,
            client_id: 0x1234,
        }
    );
    assert!(!source.is_direct_dialable());
    drop(saved);
    let config = Ed2kRuntimeConfig {
        server_endpoints: vec![server_endpoint.to_string()],
        ..network.ed2k.clone()
    };
    let writer = core
        .ed2k_runtime
        .lock()
        .await
        .as_ref()
        .unwrap()
        .reachability
        .lock()
        .writer();
    writer.set_fallback_public_ip(Ipv4Addr::LOCALHOST);
    target.preparation_id = None;
    let preparation = core
        .ed2k_transfers
        .prepare_callback_download(target.download_for_source(&source), Duration::from_secs(5))
        .unwrap();
    target.preparation_id = preparation.download().preparation_id;
    // Stop after the first cancellation gate, while the request is
    // waiting to claim its per-server LowID cooldown. The very next
    // attempt uses the same peer and job, so consuming a cooldown or
    // leaving an armed ticket will suppress a valid callback below.
    #[derive(Clone, Copy, Debug)]
    enum Change {
        Cancel,
        Address,
        Mapping,
    }
    for change in [Change::Cancel, Change::Address, Change::Mapping] {
        let blocked = core.state.lock().await;
        let pending_cancel = CancellationToken::new();
        let dispatch = core.send_ed2k_server_callback(
            &network,
            &target,
            &source,
            Duration::from_secs(5),
            &pending_cancel,
            &config,
        );
        tokio::pin!(dispatch);
        tokio::select! {
            biased;
            _ = &mut dispatch => panic!("sent without the callback claim"),
            () = std::future::ready(()) => {}
        }
        match change {
            Change::Cancel => pending_cancel.cancel(),
            Change::Address => {
                writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 55));
                writer.set_fallback_public_ip(Ipv4Addr::LOCALHOST);
            }
            Change::Mapping => {
                writer.set_nat_mapped_ports(
                    emulebb_ed2k::reachability::NatPortGrant::new(45679, None),
                    None,
                );
            }
        }
        drop(blocked);
        let armed = dispatch.await;
        assert!(
            tokio::time::timeout(Duration::from_millis(30), receiver.recv_from(&mut datagram))
                .await
                .is_err(),
            "stale global UDP callback after {change:?}"
        );
        assert!(!armed, "unsent global callback was armed after {change:?}");
    }

    let cancel = CancellationToken::new();
    core.send_ed2k_server_callback(
        &network,
        &target,
        &source,
        Duration::from_secs(5),
        &cancel,
        &config,
    )
    .await;
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), receiver.recv_from(&mut datagram))
        .await
        .unwrap()
        .unwrap();
    let mut expected = vec![0xE3, 0x9C, 127, 0, 0, 1];
    expected.extend_from_slice(&45679_u16.to_le_bytes());
    expected.extend_from_slice(&source.client_id.to_le_bytes());
    assert_eq!(&datagram[..len], expected);
    core.send_ed2k_server_callback(
        &network,
        &target,
        &source,
        Duration::from_secs(5),
        &cancel,
        &config,
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), receiver.recv_from(&mut datagram))
            .await
            .is_err(),
        "pending callback must not be dispatched twice"
    );
    cancel.cancel();
    source.client_id += 1;
    core.send_ed2k_server_callback(
        &network,
        &target,
        &source,
        Duration::from_secs(5),
        &cancel,
        &config,
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(30), receiver.recv_from(&mut datagram))
            .await
            .is_err(),
        "cancelled callback must not dispatch"
    );
    writer.set_nat_mapped_ports(None, None);
    let job = core
        .ed2k_transfers
        .download_job(job_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.token, token);
    assert!(job.storage.is_none());
    assert_eq!(
        core.ed2k_transfers
            .download_resource_snapshot()
            .resident_bytes,
        baseline
    );
    assert!(core.state.lock().await.transfers.is_empty());
    drop(job);
    drop(preparation);
    use crate::download_callback::CallbackPreparation;
    for (identity, shutdown_requested, retire) in [
        (0x55, false, false),
        (0x56, true, false),
        (0x57, false, true),
    ] {
        source.user_hash = Some([identity; 16]);
        source.source_udp_port = Some(source_udp_port);
        source.source_server = None;
        source.obfuscation_options = Some(0x08);
        let guard = core
            .download_attempts
            .try_prepare(token, file_hash)
            .unwrap();
        let cancel = guard.cancellation();
        let shutdown = CancellationToken::new();
        let prepare = core.prepare_callback_source(&guard, &source, &[false], &shutdown);
        let cancel_waiting = async {
            let mut frame = [0; 64];
            let (len, _) = receiver.recv_from(&mut frame).await.unwrap();
            assert_eq!(len, 21);
            assert_eq!(&frame[..2], &[0xC5, 0x95]);
            let job = core
                .ed2k_transfers
                .download_job(job_id)
                .await
                .unwrap()
                .unwrap();
            assert!(job.storage.is_none());
            assert_eq!(job.token, token);
            if retire {
                core.ed2k_transfers.retire_callback_tickets();
            } else if shutdown_requested {
                shutdown.cancel();
            } else {
                cancel.cancel();
            }
        };
        let (prepared, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(prepare, cancel_waiting)
        })
        .await
        .unwrap();
        let decision = prepared.unwrap();
        if retire {
            // No follow-up on the old binding after its owner defers the request.
            assert!(matches!(decision, CallbackPreparation::SkipAlternate));
        } else {
            assert!(matches!(decision, CallbackPreparation::TryNext));
        }
        assert_eq!(
            core.ed2k_transfers
                .download_resource_snapshot()
                .resident_bytes,
            baseline
        );
        assert!(core.state.lock().await.transfers.is_empty());
        // Cancellation must release the actual Native registration before the
        // Core producer returns, including when no listener ever claimed it.
        target.preparation_id = None;
        let first = core
            .ed2k_transfers
            .prepare_callback_download(target.download_for_source(&source), Duration::from_secs(5))
            .unwrap();
        let second = core
            .ed2k_transfers
            .prepare_callback_download(target.download_for_source(&source), Duration::from_secs(5))
            .unwrap();
        drop((first, second));
    }
    source.source_udp_port = None;
    source.source_server = None;
    source.obfuscation_options = None;
    let guard = core
        .download_attempts
        .try_prepare(token, file_hash)
        .unwrap();
    assert!(
        matches!(
            tokio::time::timeout(
                Duration::from_secs(1),
                core.prepare_callback_source(&guard, &source, &[false], &CancellationToken::new(),)
            )
            .await
            .unwrap()
            .unwrap(),
            crate::download_callback::CallbackPreparation::TryNext
        ),
        "unavailable routes must not occupy preparation until timeout"
    );
}

#[tokio::test]
async fn a4af_ordinary_targets_rank_current_remaining_bytes_then_creation_order() {
    assert_a4af_handoff_order(false).await;
}

#[tokio::test]
async fn a4af_handoffs_rank_measured_rare_parts_before_remaining_bytes() {
    assert_a4af_handoff_order(true).await;
}

async fn assert_a4af_handoff_order(prefer_rare: bool) {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let current = Ed2kHash::from_bytes([0x61; 16]);
    let mut source = direct_test_source(current, Ipv4Addr::new(192, 0, 2, 30), 41009);
    source.user_hash = prefer_rare.then_some([0x77; 16]);
    let mut expected = Vec::new();
    let mut observations = Vec::new();
    {
        let mut state = core.state.lock().await;
        for (index, size, completed, lifecycle) in [
            (0x61, 16, 0, "downloading"),
            (0x62, 1000, 600, "downloading"),
            (0x63, 400, 0, "queued"),
            (0x64, 2000, 1990, "downloading"),
            (0x65, 1, 0, "paused"),
            (0x66, 1, 0, "completed"),
        ] {
            let hash = Ed2kHash::from_bytes([index; 16]);
            let mut transfer = a4af_test_transfer_with_size(&core, hash, lifecycle, size);
            transfer.completed_bytes = completed;
            if matches!(index, 0x62..=0x64) {
                expected.push(transfer.job_token());
                observations.push((transfer.job_token(), size));
            }
            state.transfers.insert(hash, transfer);
            state.download_source_registry.add_candidate(
                Instant::now(),
                DownloadSourceCandidate {
                    file_hash: hash,
                    source: source.clone(),
                    last_seen: Instant::now(),
                },
            );
        }
        assert_eq!(
            wanted_a4af_swap_target(&state, &source, current)
                .unwrap()
                .job_token(),
            expected[2]
        );
    }
    let resident = core
        .ed2k_transfers
        .download_resource_snapshot()
        .resident_bytes;
    if prefer_rare {
        for (index, (token, size)) in observations.into_iter().enumerate() {
            core.ed2k_transfers
                .remember_source_availability(
                    token,
                    Ed2kSourceHint {
                        ip: source.ip.to_string(),
                        tcp_port: source.tcp_port,
                        user_hash: Some("77".repeat(16)),
                        connect_options: None,
                        file_comment: String::new(),
                        file_rating: 0,
                    },
                    size,
                    vec![true],
                    std::time::Instant::now(),
                )
                .await
                .unwrap();
            if index != 0 {
                core.ed2k_transfers
                    .remember_source_availability(
                        token,
                        Ed2kSourceHint {
                            ip: "192.0.2.39".into(),
                            tcp_port: 41008,
                            user_hash: Some("78".repeat(16)),
                            connect_options: None,
                            file_comment: String::new(),
                            file_rating: 0,
                        },
                        size,
                        vec![true],
                        std::time::Instant::now(),
                    )
                    .await
                    .unwrap();
            }
        }
    }
    let plans = core
        .a4af_alternate_download_files(current, std::slice::from_ref(&source), None)
        .await;
    let plans = &plans[&source_endpoint_key(&source)];
    assert_eq!(
        plans.iter().map(|plan| plan.job_token).collect::<Vec<_>>(),
        if prefer_rare {
            [expected[0], expected[2], expected[1]]
        } else {
            [expected[2], expected[0], expected[1]]
        }
    );
    assert_eq!(
        core.ed2k_transfers
            .download_resource_snapshot()
            .resident_bytes,
        resident,
        "handoff ranking must not hydrate execution manifests"
    );
    assert!(
        core.state
            .lock()
            .await
            .active_download_peer_endpoints
            .is_empty()
    );
}

#[tokio::test]
async fn late_file_selection_rechecks_both_jobs_lease_and_source_limits() {
    use crate::direct_file_selector::DirectFileSelector;
    use emulebb_ed2k::ed2k_tcp::{Ed2kPeerFileBoundary, Ed2kPeerFileSelector};
    let root = unique_runtime_dir("late-file-lease");
    let (core, _) = super::download_preparation::local_preparation_core(&root, [0xa1; 16], Some(2));
    let current = Ed2kHash([0x71; 16]);
    let target = Ed2kHash([0x72; 16]);
    let ip = Ipv4Addr::new(192, 0, 2, 34);
    let mut source = direct_test_source(current, ip, 4662);
    let identity = [0x77; 16];
    source.user_hash = Some(identity);
    let endpoint = source_endpoint_key(&source);
    let peer = SocketAddr::from(endpoint);
    with_file_source_limit(&core, 1);
    let enter = async |hash| {
        let mut transfer = a4af_test_transfer_with_size(&core, hash, "downloading", 32_768);
        let selected = core
            .ed2k_transfers
            .begin_download_job_execution(transfer.job_token(), Some(&core.transfer_root))
            .await
            .unwrap();
        let token = selected.as_ref().unwrap().token;
        drop(selected);
        transfer.execution_generation = token.generation;
        let job =
            emulebb_ed2k::ed2k_transfer::new_transfer_job(token, hash, "Sample.bin".into(), 32_768);
        core.ed2k_transfers.ensure_job(&job).await.unwrap();
        let guard = core.download_attempts.try_enter(token, hash).unwrap();
        assert_eq!(guard.reserve_storage(), Some(false));
        core.state.lock().await.transfers.insert(hash, transfer);
        guard
    };
    let a = enter(current).await;
    core.register_download_source_candidates(current, std::slice::from_ref(&source))
        .await;
    let (granted, _, _) = core
        .acquire_direct_download_source_leases(a.token(), current, std::slice::from_ref(&source))
        .await;
    assert_eq!(granted.len(), 1);
    let lease = core
        .state
        .lock()
        .await
        .download_source_registry
        .source_lease_id(&source, current)
        .unwrap();
    let selector = DirectFileSelector {
        core: core.clone(),
        network: core.admitted_ed2k_network().unwrap(),
        primary: a.token(),
        file: current,
        leases: HashMap::from([(endpoint, lease)]),
    };
    let choose = async |boundary| selector.select(peer, identity, boundary).await;
    let completed = Ed2kPeerFileBoundary::Completed;
    assert!(choose(completed).await.is_none());
    let b = enter(target).await;
    let alternate = Ed2kFoundSource {
        file_hash: target,
        ..source.clone()
    };
    core.register_download_source_candidates(target, std::slice::from_ref(&alternate))
        .await;
    assert!(selector.select(peer, [0x78; 16], completed).await.is_none());
    assert!(
        choose(Ed2kPeerFileBoundary::Contended).await.is_none(),
        "no productive backup"
    );
    core.state
        .lock()
        .await
        .transfers
        .get_mut(&target)
        .unwrap()
        .stopped = true;
    assert!(choose(completed).await.is_none());
    core.state
        .lock()
        .await
        .transfers
        .get_mut(&target)
        .unwrap()
        .stopped = false;
    let other = direct_test_source(target, ip, 4663);
    core.register_download_source_candidates(target, std::slice::from_ref(&other))
        .await;
    let (granted, _, _) = core
        .acquire_direct_download_source_leases(b.token(), target, std::slice::from_ref(&other))
        .await;
    assert_eq!(granted.len(), 1);
    assert!(choose(completed).await.is_none(), "file cap reached");
    core.release_direct_download_source_leases(b.token(), &[source_endpoint_key(&other)])
        .await;
    let choice = choose(completed)
        .await
        .expect("the newly admitted target qualifies");
    assert_eq!(choice.file.job_token, b.token());
    assert_eq!(choice.file.file_hash, target);
    {
        let state = core.state.lock().await;
        assert_eq!(state.active_download_peer_endpoints.len(), 1);
        assert_eq!(state.active_download_peer_endpoints[&endpoint], a.token());
        let registry = &state.download_source_registry;
        assert_eq!(registry.leased_peer_count_for_file(current), 1);
        assert_eq!(registry.leased_peer_count_for_file(target), 1);
        assert_eq!(registry.source_lease_id(&source, current), Some(lease));
        assert!(
            registry
                .endpoint_retry_delay(
                    Instant::now(),
                    crate::ed2k_download_retry::ED2K_DIRECT_SOURCE_RETRY_COOLDOWN,
                    &alternate,
                    target,
                    b.token().job_id
                )
                .is_some()
        );
    }
    assert!(
        core.download_attempts
            .begin_peer_handoff(b.token(), a.token())
            .is_none()
    );
    assert!(choose(completed).await.is_none());
    let drain = b.drain_peer_handoff();
    tokio::pin!(drain);
    tokio::select! {
        biased;
        ()=&mut drain=>panic!("target retired before its peer left"),
        ()=choice.cancel[1].cancelled()=>{}
    }
    drop(choice);
    drain.await;
    assert!(!a.cancellation().is_cancelled());
    core.release_direct_download_source_leases(a.token(), &[endpoint])
        .await;
    let state = core.state.lock().await;
    for hash in [current, target] {
        assert_eq!(
            state
                .download_source_registry
                .leased_peer_count_for_file(hash),
            0
        );
    }
    assert!(state.active_download_peer_endpoints.is_empty());
    drop(state);
    // No request for B went out. Both selections remain eligible for
    // another peer once the old dispatcher has released its reservation.
    assert!(a.live_peer_handoff().is_none());
    assert!(b.live_peer_handoff().is_none());
    // Try the same peer through ordinary source admission, not just the
    // scheduler. Only A has actually contacted it.
    let (retried, _, _) = core
        .acquire_direct_download_source_leases(b.token(), target, std::slice::from_ref(&alternate))
        .await;
    assert_eq!(retried.len(), 1, "an unsent switch charged B a reask");
    core.release_direct_download_source_leases(b.token(), &[endpoint])
        .await;
    let (_, retry) = core
        .download_attempts
        .begin_peer_handoff(a.token(), b.token())
        .expect("aborted reservation must allow a later handoff");
    retry.send(true).unwrap();
    drop(retry);
    assert!(b.live_peer_handoff().is_none());
    assert!(
        core.download_attempts
            .begin_peer_handoff(b.token(), a.token())
            .is_none()
    );
}

#[tokio::test]
async fn late_file_needs_a_recent_report_of_the_missing_part_from_the_same_peer() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let transfer = a4af_test_transfer_with_size(&core, Ed2kHash([0x71; 16]), "downloading", 32_768);
    let token = transfer.job_token();
    for (age, parts, rare) in [
        (45, vec![true], false),
        (2, vec![false], false),
        (0, vec![true], true),
    ] {
        core.ed2k_transfers
            .remember_source_availability(
                token,
                Ed2kSourceHint {
                    ip: "192.0.2.44".into(),
                    tcp_port: 4662,
                    user_hash: Some("77".repeat(16)),
                    connect_options: None,
                    file_comment: String::new(),
                    file_rating: 0,
                },
                32_768,
                parts,
                Instant::now() - Duration::from_secs(age),
            )
            .await
            .unwrap();
        assert_eq!(
            core.ed2k_transfers
                .download_source_has_rare_part(token, [0x77; 16])
                .await
                .unwrap(),
            rare
        );
        assert!(
            !core
                .ed2k_transfers
                .download_source_has_rare_part(token, [0x78; 16])
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn a4af_multi_file_peer_is_reused_and_not_double_engaged() {
    // A4AF source-set leg 1: a peer registered for two of our files is engaged for
    // exactly one file at a time; the second file defers the same peer
    // (one active relationship per peer, like eMule) rather than opening a
    // redundant second engagement.
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let file_a = Ed2kHash::from_bytes([0x71; 16]);
    let file_a_owner = a4af_test_owner(&core, file_a);
    let file_b = Ed2kHash::from_bytes([0x72; 16]);
    let file_b_owner = a4af_test_owner(&core, file_b);
    let source = direct_test_source(
        Ed2kHash::from_bytes([0x71; 16]),
        Ipv4Addr::new(192, 0, 2, 31),
        41010,
    );
    {
        let mut state = core.state.lock().await;
        // File A is selected first; the same peer cannot be engaged for B
        // until that owner releases it.
        for hash in [file_a, file_b] {
            state.download_source_registry.add_candidate(
                Instant::now(),
                DownloadSourceCandidate {
                    file_hash: hash,
                    source: source.clone(),
                    last_seen: Instant::now(),
                },
            );
        }
    }

    let (a_sources, a_deferred, a_delay) = core
        .acquire_direct_download_source_leases(
            file_a_owner.token(),
            file_a,
            std::slice::from_ref(&source),
        )
        .await;
    let (b_sources, b_deferred, b_delay) = core
        .acquire_direct_download_source_leases(
            file_b_owner.token(),
            file_b,
            std::slice::from_ref(&source),
        )
        .await;

    // Engaged once for file A, deferred (NOT double-engaged)
    // for file B: one active relationship per peer, like eMule.
    assert_eq!(a_sources, vec![source.clone()]);
    assert_eq!(a_deferred, 0);
    assert!(a_delay.is_none());
    assert!(b_sources.is_empty());
    assert_eq!(b_deferred, 1);
    assert!(b_delay.is_none());

    // The peer holds exactly one active engagement across both files (no
    // double-engage / one relationship per peer).
    assert_eq!(
        core.state.lock().await.active_download_peer_endpoints.len(),
        1
    );

    // After the peer is released, the same endpoint remains cooldown-deferred
    // until the MFC-style retry window expires instead of being redialed.
    core.release_direct_download_source_leases(
        file_a_owner.token(),
        &[source_endpoint_key(&source)],
    )
    .await;
    let (a_again, a_again_deferred, a_again_delay) = core
        .acquire_direct_download_source_leases(
            file_a_owner.token(),
            file_a,
            std::slice::from_ref(&source),
        )
        .await;
    assert!(a_again.is_empty());
    assert_eq!(a_again_deferred, 1);
    assert!(a_again_delay.is_some());
}

#[tokio::test]
async fn fnf_dead_listed_relation_swaps_peer_to_other_file_and_blocks_readmission() {
    // DL-2 (oracle CPartFile::m_DeadSourceList, ListenSocket.cpp:645-661): a
    // source that answered OP_FILEREQANSNOFIL is dead-listed for 45 minutes —
    // its registry candidate is dropped, re-registration is refused
    // (DownloadQueue.cpp:1420/:1530 IsDeadSource admission gates), and lease
    // acquisition skips it WITHOUT deferring (the transfer must not wait on a
    // dead source). The same peer's relationship with another file is
    // untouched (the list is per-(file, source)).
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let dead_file = Ed2kHash::from_bytes([0x74; 16]);
    let dead_file_owner = a4af_test_owner(&core, dead_file);
    let other_file = Ed2kHash::from_bytes([0x75; 16]);
    let source = direct_test_source(
        Ed2kHash::from_bytes([0x74; 16]),
        Ipv4Addr::new(192, 0, 2, 32),
        41011,
    );
    {
        let mut state = core.state.lock().await;
        state.transfers.insert(
            other_file,
            a4af_test_transfer(&core, other_file, "downloading"),
        );
        for hash in [dead_file, other_file] {
            state.download_source_registry.add_candidate(
                Instant::now(),
                DownloadSourceCandidate {
                    file_hash: hash,
                    source: source.clone(),
                    last_seen: Instant::now(),
                },
            );
        }
    }

    assert_eq!(
        core.dead_list_file_not_found_sources(
            dead_file_owner.token(),
            dead_file,
            std::slice::from_ref(&source)
        )
        .await,
        1,
        "FNF removes only the dead file relation and swaps the peer to its other wanted file"
    );
    {
        let now = Instant::now();
        let state = core.state.lock().await;
        assert_eq!(
            state
                .download_source_registry
                .candidate_count_for_file(now, dead_file),
            0,
            "the FNF source's candidate for the dead file must be dropped"
        );
        assert_eq!(
            state
                .download_source_registry
                .candidate_count_for_file(now, other_file),
            1,
            "the same peer's candidate for another file is untouched"
        );
    }

    // Re-registration is refused while the 45-minute block runs.
    core.register_download_source_candidates(dead_file, std::slice::from_ref(&source))
        .await;
    {
        let now = Instant::now();
        let state = core.state.lock().await;
        assert_eq!(
            state
                .download_source_registry
                .candidate_count_for_file(now, dead_file),
            0,
            "a dead-listed source must not be re-admitted to the registry"
        );
    }

    // Lease acquisition skips the dead source without deferring: no retry
    // wait is owed to a dead source.
    let (engaged, deferred, retry_delay) = core
        .acquire_direct_download_source_leases(
            dead_file_owner.token(),
            dead_file,
            std::slice::from_ref(&source),
        )
        .await;
    assert!(engaged.is_empty());
    assert_eq!(deferred, 0);
    assert!(retry_delay.is_none());
}

#[tokio::test]
async fn queued_swap_revalidates_ownership_and_keeps_the_original_retry_on_refusal() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let file = Ed2kHash([0x8c; 16]);
    let alternate = Ed2kHash([0x8d; 16]);
    let current = a4af_test_transfer(&core, file, "downloading");
    let other = a4af_test_transfer(&core, alternate, "paused");
    let token = current.job_token();
    let preferred = (other.job_token(), alternate);
    let source = direct_test_source(file, Ipv4Addr::new(192, 0, 2, 39), 4662);
    let tcp = (source.ip, source.tcp_port);
    let now = Instant::now();
    {
        let mut state = core.state.lock().await;
        state.transfers.insert(file, current);
        state.transfers.insert(alternate, other);
        let registry = &mut state.download_source_registry;
        for hash in [file, alternate] {
            registry.add_candidate(
                now,
                DownloadSourceCandidate {
                    file_hash: hash,
                    source: source.clone(),
                    last_seen: now,
                },
            );
        }
        registry
            .lease_best_for_file(now, Duration::ZERO, &source, file, token.job_id)
            .unwrap();
        let id = registry.source_lease_id(&source, file).unwrap().0;
        assert!(registry.finish_reask(token, tcp, id, Some(file), now));
    }
    assert!(
        core.queued_swap_target(token, tcp, file, preferred)
            .await
            .is_none()
    );
    {
        let mut state = core.state.lock().await;
        assert!(
            state
                .download_source_registry
                .reask_ready(token, &source, file)
        );
        state.transfers.get_mut(&alternate).unwrap().state = "downloading".into();
        state.active_download_peer_endpoints.insert(tcp, token);
    }
    assert!(
        core.queued_swap_target(token, tcp, file, preferred)
            .await
            .is_none()
    );
    core.state
        .lock()
        .await
        .active_download_peer_endpoints
        .remove(&tcp);
    assert!(
        core.queued_swap_target(token, tcp, file, (token, alternate))
            .await
            .is_none()
    );
    let target = core
        .queued_swap_target(token, tcp, file, preferred)
        .await
        .unwrap();
    assert_eq!(target.job_token(), preferred.0);
    assert!(
        core.queued_swap_target(token, tcp, file, preferred)
            .await
            .is_none()
    );
    let state = core.state.lock().await;
    let sources = state
        .download_source_registry
        .ready_reask_sources(preferred.0, alternate, now);
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].file_hash, alternate);
    assert_eq!(sources[0].tcp_port, tcp.1);
    assert!(
        state
            .download_source_registry
            .ready_reask_sources(token, file, now)
            .is_empty()
    );
}

fn with_file_source_limit(core: &EmulebbCore, limit: usize) {
    core.ed2k_transfers.apply_download_coordinator_config(
        emulebb_ed2k::ed2k_transfer::Ed2kDownloadCoordinatorConfig {
            max_sources_per_file: limit,
            ..Default::default()
        },
    );
}

#[tokio::test(start_paused = true)]
async fn file_source_limit_one_allows_the_only_registered_endpoint() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let file = Ed2kHash::from_bytes([0x41; 16]);
    let owner = a4af_test_owner(&core, file);
    with_file_source_limit(&core, 1);
    let source = direct_test_source(file, Ipv4Addr::new(192, 0, 2, 44), 4662);
    let observed = std::slice::from_ref(&source);
    assert_eq!(
        core.register_download_source_candidates(file, observed)
            .await,
        (0, 1)
    );
    assert_eq!(
        core.register_download_source_candidates(file, observed)
            .await,
        (1, 1)
    );
    // No more discovery is needed. The first dial must still be admitted.
    assert!(!core.ed2k_transfers.can_engage_file_source(1));
    let (leased, deferred, delay) = core
        .acquire_direct_download_source_leases(owner.token(), file, observed)
        .await;
    assert_eq!(leased, observed);
    assert_eq!((deferred, delay), (0, None));
}

#[tokio::test(start_paused = true)]
async fn file_source_limit_counts_leases_across_rounds_and_preserves_alternates() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let file = Ed2kHash::from_bytes([0x42; 16]);
    let owner = a4af_test_owner(&core, file);
    let token = owner.token();
    with_file_source_limit(&core, 3);
    let sources = [4662, 4663, 4664, 4665]
        .map(|port| direct_test_source(file, Ipv4Addr::new(192, 0, 2, 45), port));
    assert_eq!(
        core.register_download_source_candidates(file, &sources)
            .await,
        (0, 4)
    );
    let acquire = |slice| core.acquire_direct_download_source_leases(token, file, slice);
    let (first, deferred, _) = acquire(&sources[..1]).await;
    assert_eq!(first, sources[..1]);
    assert_eq!(deferred, 0);
    // The soft cap of two includes the existing lease and the next admission.
    let (next, deferred, _) = acquire(&sources[1..]).await;
    assert_eq!(next, sources[1..2]);
    assert_eq!(deferred, 2);
    core.release_direct_download_source_leases(token, &[source_endpoint_key(&sources[0])])
        .await;

    // The spent endpoint is cooling down. The occupied and cooling endpoints
    // use no new slots. A previously deferred endpoint gets its first turn.
    let (next, deferred, retry) = acquire(&sources).await;
    assert_eq!(next, sources[2..3]);
    assert_eq!(deferred, 3);
    assert!(retry.is_some());
    let state = core.state.lock().await;
    let registry = &state.download_source_registry;
    assert_eq!(registry.leased_peer_count(), 2);
    assert!(registry.source_lease_id(&sources[1], file).is_some());
    assert_eq!(
        registry.candidate_count_for_file(tokio::time::Instant::now().into_std(), file),
        4
    );
}

#[tokio::test(start_paused = true)]
async fn file_source_limit_is_independent_for_two_files_after_a_live_change() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let a = Ed2kHash::from_bytes([0x43; 16]);
    let b = Ed2kHash::from_bytes([0x44; 16]);
    let owner_a = a4af_test_owner(&core, a);
    let owner_b = a4af_test_owner(&core, b);
    let ip = Ipv4Addr::new(192, 0, 2, 46);
    let first = direct_test_source(a, ip, 4662);
    let other = direct_test_source(a, ip, 4663);
    let alternate = direct_test_source(b, ip, 4663);
    core.register_download_source_candidates(a, &[first.clone(), other.clone()])
        .await;
    core.register_download_source_candidates(b, std::slice::from_ref(&alternate))
        .await;
    let leased = core
        .acquire_direct_download_source_leases(owner_a.token(), a, std::slice::from_ref(&first))
        .await;
    assert_eq!(leased.0, std::slice::from_ref(&first));
    with_file_source_limit(&core, 1);
    let denied = core
        .acquire_direct_download_source_leases(owner_a.token(), a, &[other])
        .await;
    assert_eq!(denied, (vec![], 1, None));
    let eligible = core
        .acquire_direct_download_source_leases(owner_b.token(), b, std::slice::from_ref(&alternate))
        .await;
    assert_eq!(eligible.0, [alternate]);
    let state = core.state.lock().await;
    assert!(
        state
            .download_source_registry
            .source_lease_id(&first, a)
            .is_some()
    );
    assert_eq!(state.active_download_peer_endpoints.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn queued_tcp_refresh_is_one_use_even_when_discovery_is_full() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let file = Ed2kHash::from_bytes([0x8b; 16]);
    let owner = a4af_test_owner(&core, file);
    let token = owner.token();
    let source = direct_test_source(file, Ipv4Addr::new(192, 0, 2, 37), 4662);
    let other = direct_test_source(file, source.ip, 4663);
    let tcp = (source.ip, source.tcp_port);
    let start = tokio::time::Instant::now().into_std();
    let first = {
        let mut state = core.state.lock().await;
        let registry = &mut state.download_source_registry;
        registry.add_candidate(
            start,
            DownloadSourceCandidate {
                file_hash: file,
                source: source.clone(),
                last_seen: start,
            },
        );
        registry
            .lease_best_for_file(start, Duration::ZERO, &source, file, token.job_id)
            .unwrap();
        let id = registry.source_lease_id(&source, file).unwrap().0;
        state.active_download_peer_endpoints.insert(tcp, token);
        id
    };
    // Healthy UDP refreshes may outlive the TCP attempt cooldown and
    // candidate TTL. Advance the scheduler as well as the pruning clock.
    tokio::time::advance(Duration::from_secs(2 * 60 * 60)).await;
    let now = tokio::time::Instant::now().into_std();
    {
        let mut state = core.state.lock().await;
        let registry = &mut state.download_source_registry;
        registry.prune_stale_candidates(now);
        registry.add_candidate(
            now,
            DownloadSourceCandidate {
                file_hash: file,
                source: other.clone(),
                last_seen: now,
            },
        );
        assert!(registry.owns_reask(tcp, first, file));
    }
    core.ed2k_transfers.apply_download_coordinator_config(
        emulebb_ed2k::ed2k_transfer::Ed2kDownloadCoordinatorConfig {
            max_sources_per_file: 1,
            ..Default::default()
        },
    );
    assert!(!core.ed2k_transfers.can_engage_file_source(2));
    assert!(
        !core
            .settle_reask_release(token, (tcp.0, 4672), first, Some(file))
            .await
    );
    assert!(
        !core
            .settle_reask_release(token, tcp, first, Some(Ed2kHash([1; 16])))
            .await
    );
    assert!(
        core.settle_reask_release(token, tcp, first, Some(file))
            .await
    );
    assert!(
        !core
            .settle_reask_release(token, tcp, first, Some(file))
            .await
    );
    let ready = core
        .state
        .lock()
        .await
        .download_source_registry
        .ready_reask_sources(token, file, now);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].tcp_port, tcp.1);
    let (acquired, deferred, _) = core
        .acquire_direct_download_source_leases(token, file, &[other, source.clone()])
        .await;
    assert_eq!(acquired.len(), 1);
    assert_eq!(acquired[0].tcp_port, tcp.1);
    assert_eq!(deferred, 1);
    assert!(
        !core
            .settle_reask_release(token, tcp, first, Some(file))
            .await
    );
    assert!(
        !core
            .dead_list_udp_fnf_source(token, file, tcp, None, Some(first))
            .await
    );
    let state = core.state.lock().await;
    assert_eq!(state.active_download_peer_endpoints.get(&tcp), Some(&token));
    let registry = &state.download_source_registry;
    assert_ne!(registry.source_lease_id(&source, file).unwrap().0, first);
    assert!(!registry.reask_ready(token, &source, file));
    assert_eq!(registry.candidate_count_for_file(now, file), 2);
}

#[tokio::test]
async fn udp_fnf_dead_lists_the_exact_registered_source() {
    // UDP reask FNF (oracle UDPReaskFNF): the loop carries the exact TCP lease
    // endpoint, so core dead-lists and drops that candidate even when another
    // peer behind the same IP serves the file.
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let file = Ed2kHash::from_bytes([0x76; 16]);
    let file_owner = a4af_test_owner(&core, file);
    let peer_ip = Ipv4Addr::new(192, 0, 2, 33);
    let source = direct_test_source(Ed2kHash::from_bytes([0x76; 16]), peer_ip, 41012);
    {
        let mut state = core.state.lock().await;
        state.download_source_registry.add_candidate(
            Instant::now(),
            DownloadSourceCandidate {
                file_hash: file,
                source: source.clone(),
                last_seen: Instant::now(),
            },
        );
    }

    core.state
        .lock()
        .await
        .active_download_peer_endpoints
        .insert((peer_ip, 41012), file_owner.token());
    core.dead_list_udp_fnf_source(file_owner.token(), file, (peer_ip, 41012), None, None)
        .await;
    tokio::select! {
        biased;
        () = file_owner.notified() => {},
        () = std::future::ready(()) => panic!("SourceDead must wake the original selection"),
    }
    {
        let now = Instant::now();
        let state = core.state.lock().await;
        assert_eq!(
            state
                .download_source_registry
                .candidate_count_for_file(now, file),
            0,
            "the UDP-FNF source's candidate must be dropped"
        );
    }
    core.register_download_source_candidates(file, std::slice::from_ref(&source))
        .await;
    assert_eq!(
        core.state
            .lock()
            .await
            .download_source_registry
            .candidate_count_for_file(Instant::now(), file),
        0,
        "a UDP-FNF dead-listed source must not be re-admitted"
    );

    // Two distinct peers at one IP are disambiguated by the TCP lease endpoint.
    let shared_ip_file = Ed2kHash::from_bytes([0x77; 16]);
    let shared_ip_file_owner = a4af_test_owner(&core, shared_ip_file);
    let shared_ip = Ipv4Addr::new(192, 0, 2, 34);
    {
        let mut state = core.state.lock().await;
        for tcp_port in [41013u16, 41014] {
            state.download_source_registry.add_candidate(
                Instant::now(),
                DownloadSourceCandidate {
                    file_hash: shared_ip_file,
                    source: direct_test_source(
                        Ed2kHash::from_bytes([0x77; 16]),
                        shared_ip,
                        tcp_port,
                    ),
                    last_seen: Instant::now(),
                },
            );
        }
    }
    core.state
        .lock()
        .await
        .active_download_peer_endpoints
        .insert((shared_ip, 41013), shared_ip_file_owner.token());
    core.dead_list_udp_fnf_source(
        shared_ip_file_owner.token(),
        shared_ip_file,
        (shared_ip, 41013),
        None,
        None,
    )
    .await;
    assert_eq!(
        core.state
            .lock()
            .await
            .download_source_registry
            .candidate_count_for_file(Instant::now(), shared_ip_file),
        1,
        "only the exact TCP endpoint must be dead-listed"
    );

    // A conflicting identity cannot take over an occupied endpoint.
    let reused_file = Ed2kHash::from_bytes([0x78; 16]);
    let reused_file_owner = a4af_test_owner(&core, reused_file);
    let reused_endpoint = (Ipv4Addr::new(192, 0, 2, 35), 41015);
    let selected_hash = [0x81; 16];
    {
        let mut state = core.state.lock().await;
        for user_hash in [selected_hash, [0x82; 16]] {
            let mut candidate_source = direct_test_source(
                Ed2kHash::from_bytes([0x78; 16]),
                reused_endpoint.0,
                reused_endpoint.1,
            );
            candidate_source.user_hash = Some(user_hash);
            state.download_source_registry.add_candidate(
                Instant::now(),
                DownloadSourceCandidate {
                    file_hash: reused_file,
                    source: candidate_source,
                    last_seen: Instant::now(),
                },
            );
        }
    }
    core.state
        .lock()
        .await
        .active_download_peer_endpoints
        .insert(reused_endpoint, reused_file_owner.token());
    assert!(
        !core
            .dead_list_udp_fnf_source(
                reused_file_owner.token(),
                reused_file,
                reused_endpoint,
                Some([0x82; 16]),
                None,
            )
            .await
    );
    assert_eq!(
        core.state
            .lock()
            .await
            .download_source_registry
            .candidate_count_for_file(Instant::now(), reused_file),
        1
    );
    core.dead_list_udp_fnf_source(
        reused_file_owner.token(),
        reused_file,
        reused_endpoint,
        Some(selected_hash),
        None,
    )
    .await;
    assert_eq!(
        core.state
            .lock()
            .await
            .download_source_registry
            .candidate_count_for_file(Instant::now(), reused_file),
        0,
        "the matching reply removes the only live candidate"
    );
}

#[tokio::test]
async fn a4af_nnp_source_is_swapped_to_another_wanted_file() {
    // A4AF source-set leg 2: a source with No Needed Parts for the current file but
    // registered for another WANTED file is swapped to that file (its attempt
    // is queued) instead of being dropped (master SwapToAnotherFile).
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let current = Ed2kHash::from_bytes([0x73; 16]);
    let other = Ed2kHash::from_bytes([0x74; 16]);
    let source = direct_test_source(
        Ed2kHash::from_bytes([0x73; 16]),
        Ipv4Addr::new(192, 0, 2, 32),
        41011,
    );
    {
        let mut state = core.state.lock().await;
        // The other file is a wanted (downloading) transfer.
        state
            .transfers
            .insert(other, a4af_test_transfer(&core, other, "downloading"));
        for hash in [current, other] {
            state.download_source_registry.add_candidate(
                Instant::now(),
                DownloadSourceCandidate {
                    file_hash: hash,
                    source: source.clone(),
                    last_seen: Instant::now(),
                },
            );
        }
    }

    let swapped = core
        .swap_no_needed_parts_sources(current, std::slice::from_ref(&source))
        .await;
    assert_eq!(
        swapped, 1,
        "NNP source must be swapped to the other wanted file"
    );
}

#[tokio::test]
async fn a4af_nnp_source_without_other_wanted_file_is_dropped() {
    // A4AF source-set leg 2 negative: a source with No Needed Parts that serves no
    // OTHER wanted file is not swapped (it stays dropped, as before).
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let current = Ed2kHash::from_bytes([0x75; 16]);
    let source = direct_test_source(
        Ed2kHash::from_bytes([0x75; 16]),
        Ipv4Addr::new(192, 0, 2, 33),
        41012,
    );
    {
        let mut state = core.state.lock().await;
        state.download_source_registry.add_candidate(
            Instant::now(),
            DownloadSourceCandidate {
                file_hash: current,
                source: source.clone(),
                last_seen: Instant::now(),
            },
        );
    }

    let swapped = core
        .swap_no_needed_parts_sources(current, std::slice::from_ref(&source))
        .await;
    assert_eq!(
        swapped, 0,
        "NNP source with no other wanted file must not be swapped"
    );
}

#[tokio::test(start_paused = true)]
async fn a4af_respects_each_target_jobs_nnp_deadline_on_a_shared_socket() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let current = Ed2kHash([0x76; 16]);
    let held = Ed2kHash([0x77; 16]);
    let other = Ed2kHash([0x78; 16]);
    let source = direct_test_source(current, Ipv4Addr::new(192, 0, 2, 34), 41013);
    let now = tokio::time::Instant::now().into_std();
    {
        let mut state = core.state.lock().await;
        for hash in [held, other] {
            state
                .transfers
                .insert(hash, a4af_test_transfer(&core, hash, "downloading"));
            state.download_source_registry.add_candidate(
                now,
                DownloadSourceCandidate {
                    file_hash: hash,
                    source: source.clone(),
                    last_seen: now,
                },
            );
        }
        let job = state.transfers[&held].id;
        assert!(
            state
                .download_source_registry
                .mark_no_needed_parts(now, &source, held, job)
        );
        assert_eq!(
            wanted_a4af_swap_target(&state, &source, current)
                .unwrap()
                .id,
            state.transfers[&other].id
        );
    }
    let plans = async || {
        core.a4af_alternate_download_files(current, std::slice::from_ref(&source), None)
            .await
    };
    let endpoint = source_endpoint_key(&source);
    let before = plans().await;
    assert_eq!(before[&endpoint].len(), 1);
    assert_eq!(before[&endpoint][0].file_hash, other);
    tokio::time::advance(crate::download_source_registry::NNP_REASK_HOLD).await;
    assert_eq!(plans().await[&endpoint].len(), 2);
}

#[tokio::test]
async fn a4af_nnp_swap_skips_terminal_best_candidate_for_live_fallback() {
    // The swap target walk must skip terminal candidates instead of letting a
    // completed file mask another wanted file.
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let current = Ed2kHash::from_bytes([0x76; 16]);
    let other = Ed2kHash::from_bytes([0x77; 16]);
    let fallback = Ed2kHash::from_bytes([0x78; 16]);
    let source = direct_test_source(
        Ed2kHash::from_bytes([0x76; 16]),
        Ipv4Addr::new(192, 0, 2, 34),
        41013,
    );
    {
        let mut state = core.state.lock().await;
        state
            .transfers
            .insert(other, a4af_test_transfer(&core, other, "completed"));
        state
            .transfers
            .insert(fallback, a4af_test_transfer(&core, fallback, "downloading"));
        for hash in [current, other, fallback] {
            state.download_source_registry.add_candidate(
                Instant::now(),
                DownloadSourceCandidate {
                    file_hash: hash,
                    source: source.clone(),
                    last_seen: Instant::now(),
                },
            );
        }
    }

    let swapped = core
        .swap_no_needed_parts_sources(current, std::slice::from_ref(&source))
        .await;
    assert_eq!(
        swapped, 1,
        "completed best candidate must be skipped in favor of a live fallback"
    );
}

#[tokio::test]
async fn remembered_kad_source_survives_same_seeder_lease_handoff() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let completed = Ed2kHash::from_bytes([0x79; 16]);
    let completed_owner = a4af_test_owner(&core, completed);
    let wanted = Ed2kHash::from_bytes([0x7A; 16]);
    let wanted_owner = a4af_test_owner(&core, wanted);
    let peer = Ipv4Addr::new(192, 0, 2, 36);
    let source_id = Ed2kHash::from_bytes([0x7B; 16]);
    for owner in [&completed_owner, &wanted_owner] {
        let source = kad_source_result_to_ed2k_found_source(SourceResult {
            file_hash: owner.hash(),
            source_id,
            ip: peer,
            tcp_port: 41015,
            udp_port: 41016,
            obfuscation_options: Some(0x03),
            source_type: 1,
            buddy_id: None,
            buddy_ip: None,
            buddy_port: 0,
        })
        .expect("map a direct Kad result for each file");
        core.ed2k_transfers
            .remember_discovered_source(
                owner.token(),
                &source,
                Some(emulebb_metadata::DownloadDiscoverySource::Kad),
            )
            .await
            .unwrap();
    }
    let read_source = async |owner: &DownloadAttemptGuard| {
        let token = owner.token();
        let rows = core
            .ed2k_transfers
            .download_sources_after(token, 0, 2)
            .await
            .unwrap();
        assert_eq!(rows.sources.len(), 1);
        assert_eq!(
            rows.sources[0].discovery_source,
            Some(emulebb_metadata::DownloadDiscoverySource::Kad),
        );
        let id = rows.sources[0].id;
        drop(rows);

        // Reconstruct the same direct endpoint that preparation reads before leasing.
        let endpoints = core
            .ed2k_transfers
            .download_source_endpoints_after(token, 0, 2)
            .await
            .unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].ip, peer);
        assert_eq!(endpoints[0].tcp_port, 41015);
        assert_eq!(endpoints[0].user_hash, Some(source_id.0));
        let source = found_source_from_endpoint(owner.hash(), &endpoints[0]);
        assert!(source.is_direct_dialable());
        (id, source)
    };
    let (completed_row, completed_source) = read_source(&completed_owner).await;
    let (wanted_row, wanted_source) = read_source(&wanted_owner).await;
    assert_ne!(
        completed_row, wanted_row,
        "each job owns its own source row"
    );
    let endpoint = source_endpoint_key(&completed_source);
    for source in [&completed_source, &wanted_source] {
        core.register_download_source_candidates(source.file_hash, std::slice::from_ref(source))
            .await;
    }

    // Hold the first job's lease through the second acquisition attempt. This
    // exercises the #538 contention order without timing two socket transfers.
    let (acquired, deferred, retry) = core
        .acquire_direct_download_source_leases(
            completed_owner.token(),
            completed,
            std::slice::from_ref(&completed_source),
        )
        .await;
    assert_eq!(acquired, vec![completed_source.clone()]);
    assert_eq!((deferred, retry), (0, None));
    let first_lease = core
        .capture_download_probe_lease(completed_owner.token(), &completed_source, completed)
        .await
        .expect("the first job holds a lease for its exact file");

    let (acquired, deferred, retry) = core
        .acquire_direct_download_source_leases(
            wanted_owner.token(),
            wanted,
            std::slice::from_ref(&wanted_source),
        )
        .await;
    assert!(acquired.is_empty());
    assert_eq!((deferred, retry), (1, None));
    assert_eq!(
        core.capture_download_probe_lease(completed_owner.token(), &completed_source, completed)
            .await,
        Some(first_lease),
        "the deferred job must leave the first lease intact",
    );

    core.release_download_source_file(completed_owner.token(), completed)
        .await;
    assert!(
        !core
            .state
            .lock()
            .await
            .active_download_peer_endpoints
            .contains_key(&endpoint),
        "completing the first file must release the peer",
    );

    let (remembered_row, remembered_source) = read_source(&wanted_owner).await;
    assert_eq!(remembered_row, wanted_row);
    assert_eq!(remembered_source, wanted_source);
    core.register_download_source_candidates(wanted, std::slice::from_ref(&remembered_source))
        .await;
    let (acquired, deferred, retry) = core
        .acquire_direct_download_source_leases(
            wanted_owner.token(),
            wanted,
            std::slice::from_ref(&remembered_source),
        )
        .await;
    assert_eq!(acquired, vec![wanted_source.clone()]);
    assert_eq!((deferred, retry), (0, None));
    assert!(
        core.capture_download_probe_lease(wanted_owner.token(), &wanted_source, wanted)
            .await
            .is_some_and(|lease| lease != first_lease),
        "the second job must hold a new lease for its own file",
    );
}

#[tokio::test]
async fn nnp_source_is_held_for_the_doubled_reask_cycle_not_dropped_or_dead_listed() {
    // RUST-PAR-017 DL-3: an NNP source stays in the download source registry
    // in an NNP-held state (oracle DS_NONEEDEDPARTS keeps the source in the
    // srclist, DownloadClient.cpp:848-852) — it is neither dropped nor
    // dead-listed (NNP is not FNF), and its next re-ask is deferred by the
    // 58-minute hold rather than the 20-minute endpoint cooldown.
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let file = Ed2kHash::from_bytes([0x78; 16]);
    let file_owner = a4af_test_owner(&core, file);
    let source = direct_test_source(
        Ed2kHash::from_bytes([0x78; 16]),
        Ipv4Addr::new(192, 0, 2, 35),
        41014,
    );
    let now = Instant::now();
    {
        let mut state = core.state.lock().await;
        state.download_source_registry.add_candidate(
            now,
            DownloadSourceCandidate {
                file_hash: file,
                source: source.clone(),
                last_seen: now,
            },
        );
    }

    let held = core
        .hold_no_needed_parts_sources(file_owner.token(), file, std::slice::from_ref(&source))
        .await;
    assert_eq!(held, 1, "the NNP source must be held");

    let mut state = core.state.lock().await;
    assert_eq!(
        state
            .download_source_registry
            .candidate_count_for_file(now, file),
        1,
        "the held source stays a candidate (kept, not dropped)"
    );
    assert!(
        !state.ed2k_dead_sources.is_dead_source(now, file, &source),
        "an NNP source is never dead-listed (that is the FNF path)"
    );
    assert_eq!(state.download_source_registry.nnp_source_count(now), 1);
    // The hold (not the attempt cooldown) gates the redial: even with a zero
    // cooldown the lease defers for the full doubled reask interval.
    assert!(
        state
            .download_source_registry
            .lease_best_for_file(
                now + Duration::from_secs(25 * 60),
                Duration::ZERO,
                &source,
                file,
                file_owner.token().job_id
            )
            .is_none(),
        "NNP-held source must not be redialed before the 58-minute hold"
    );
    assert!(
        state
            .download_source_registry
            .lease_best_for_file(
                now + crate::download_source_registry::NNP_REASK_HOLD + Duration::from_secs(1),
                Duration::ZERO,
                &source,
                file,
                file_owner.token().job_id
            )
            .is_some(),
        "the held source is re-asked after FILEREASKTIME * 2"
    );
}

#[tokio::test]
async fn nnp_hold_purges_one_source_per_window_under_source_cap_pressure() {
    // Oracle retention bound (PartFile.cpp:3056-3062): once the file holds
    // >= maxSources * 4/5 sources, an NNP source is dropped instead of held
    // — but at most one per 40-second purge window; the rest stay held.
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    core.ed2k_transfers.apply_download_coordinator_config(
        emulebb_ed2k::ed2k_transfer::Ed2kDownloadCoordinatorConfig {
            // Threshold = 5 * 4/5 = 4 live sources.
            max_sources_per_file: 5,
            ..emulebb_ed2k::ed2k_transfer::Ed2kDownloadCoordinatorConfig::default()
        },
    );
    let file = Ed2kHash::from_bytes([0x79; 16]);
    let file_owner = a4af_test_owner(&core, file);
    let now = Instant::now();
    let sources: Vec<Ed2kFoundSource> = (0..5u8)
        .map(|index| {
            direct_test_source(
                Ed2kHash::from_bytes([0x79; 16]),
                Ipv4Addr::new(192, 0, 2, 40 + index),
                41020 + u16::from(index),
            )
        })
        .collect();
    {
        let mut state = core.state.lock().await;
        for source in &sources {
            state.download_source_registry.add_candidate(
                now,
                DownloadSourceCandidate {
                    file_hash: file,
                    source: source.clone(),
                    last_seen: now,
                },
            );
        }
    }

    // Two NNP verdicts in one round: the first is purged (5 >= 4 with the
    // purge window open), the second is held (the 40-second window is spent).
    let held = core
        .hold_no_needed_parts_sources(file_owner.token(), file, &sources[0..2])
        .await;
    assert_eq!(held, 1, "only one NNP source is purged per 40s window");

    let mut state = core.state.lock().await;
    assert_eq!(
        state
            .download_source_registry
            .candidate_count_for_file(Instant::now(), file),
        4,
        "exactly one NNP source was dropped under cap pressure"
    );
    assert_eq!(
        state
            .download_source_registry
            .nnp_source_count(Instant::now()),
        1,
        "the non-purged NNP source is held"
    );
    // The purged source is gone entirely; the held one keeps its candidate.
    assert!(
        state
            .download_source_registry
            .lease_best_for_file(
                Instant::now(),
                Duration::ZERO,
                &sources[0],
                file,
                file_owner.token().job_id
            )
            .is_none(),
        "the purged source has no candidate left to lease"
    );
}

#[test]
fn source_requery_skip_waits_for_one_refresh_round_without_progress() {
    assert!(!should_skip_no_progress_source_requery(true, false, 0, 0));
    assert!(should_skip_no_progress_source_requery(true, false, 0, 1));
    assert!(!should_skip_no_progress_source_requery(true, true, 0, 1));
    assert!(!should_skip_no_progress_source_requery(true, false, 1, 1));
    assert!(!should_skip_no_progress_source_requery(false, false, 0, 1));
}

#[test]
fn ed2k_server_source_refresh_is_initial_round_only() {
    assert!(should_refresh_ed2k_server_sources(0));
    assert!(!should_refresh_ed2k_server_sources(1));
    assert!(!should_refresh_ed2k_server_sources(2));
}

#[test]
fn global_udp_source_search_skips_connected_server_only_when_background_is_available() {
    let connected_server = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661));

    assert_eq!(
        global_udp_source_search_excluded_endpoint(false, Some(connected_server)),
        None
    );
    assert_eq!(global_udp_source_search_excluded_endpoint(true, None), None);
    assert_eq!(
        global_udp_source_search_excluded_endpoint(true, Some(connected_server)),
        Some(connected_server)
    );
}

#[test]
fn server_udp_source_supplement_runs_below_the_udp_source_cap() {
    // Stock-compatible gate with the eMuleBB MFC broadband default cap of 100.
    assert!(should_query_server_udp_source_supplement(0, 100));
    assert!(should_query_server_udp_source_supplement(99, 100));
    assert!(!should_query_server_udp_source_supplement(100, 100));
    assert!(!should_query_server_udp_source_supplement(150, 100));
    // 0 = uncapped.
    assert!(should_query_server_udp_source_supplement(10_000, 0));
}

#[test]
fn callback_route_uses_connected_tcp_or_cross_server_udp() {
    let connected_server = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661));
    let other_server = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 11), 4661));

    assert_eq!(
        ed2k_server_callback_route(Some(connected_server), Some(connected_server)),
        Ed2kServerCallbackRoute::BackgroundSession
    );
    assert_eq!(
        ed2k_server_callback_route(Some(other_server), Some(connected_server)),
        Ed2kServerCallbackRoute::GlobalUdp
    );
    assert_eq!(
        ed2k_server_callback_route(None, Some(connected_server)),
        Ed2kServerCallbackRoute::Unavailable
    );
    assert_eq!(
        ed2k_server_callback_route(Some(connected_server), None),
        Ed2kServerCallbackRoute::GlobalUdp
    );
}

#[test]
fn manifest_progress_includes_hashset_and_partial_piece_bytes() {
    let file_hash = Ed2kHash::from_bytes([0x48; 16]);
    let token = emulebb_metadata::JobToken {
        job_id: emulebb_metadata::JobId::new(1).unwrap(),
        generation: 0,
    };
    let job = emulebb_ed2k::ed2k_transfer::new_transfer_job(
        token,
        file_hash,
        "partial.bin".to_string(),
        4096,
    );
    let mut manifest = Ed2kResumeManifest::new(&job);
    assert!(!manifest_has_ed2k_transfer_progress(&manifest));

    manifest.md4_hashset_acquired = true;
    assert!(manifest_has_ed2k_transfer_progress(&manifest));
    manifest.md4_hashset_acquired = false;

    manifest.pieces[0].bytes_written = 512;
    assert!(manifest_has_ed2k_transfer_progress(&manifest));
}

#[tokio::test]
async fn kad_routing_alone_is_unsent_and_releases_the_permit_on_stop() {
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some((Ipv4Addr::LOCALHOST, 0).into()),
        max_concurrent_searches: 1,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let hash = Ed2kHash::from_bytes([0x45; 16]);
    let timeout = Duration::from_secs(45);
    let cancel = CancellationToken::new();
    let lookup = || {
        collect_kad_ed2k_sources(&dht, hash, 1024, timeout, &cancel, |_| {
            std::future::ready(true)
        })
    };
    let no_contacts = tokio::time::timeout(Duration::from_secs(2), lookup())
        .await
        .unwrap();
    assert!(no_contacts.confirmed_unsent());

    let sink = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    dht.add_contact(emulebb_kad_routing::Contact::new(
        NodeId::from_bytes([0x32; 16]),
        Ipv4Addr::LOCALHOST,
        sink.local_addr().unwrap().port(),
        4662,
        9,
    ))
    .await
    .unwrap();
    dht.set_running(false);
    assert!(lookup().await.confirmed_unsent());
    dht.set_running(true);
    let active = lookup();
    tokio::pin!(active);
    let mut packet = [0; 2048];
    tokio::select! {
        result = &mut active => panic!("Kad lookup ended before the first packet: {result:?}"),
        received = tokio::time::timeout(Duration::from_secs(3), sink.recv_from(&mut packet)) => {
            received.unwrap().unwrap();
        }
    }
    assert_eq!(dht.available_search_permits(), 0);
    cancel.cancel();
    assert!(active.await.confirmed_unsent());
    assert!(lookup().await.confirmed_unsent());
    tokio::time::timeout(Duration::from_secs(2), async {
        while dht.available_search_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn start_kad_source_responder(
    dht: &DhtNode,
    peer: &tokio::net::UdpSocket,
) -> tokio::task::JoinHandle<()> {
    let mut contact = emulebb_kad_routing::Contact::new(
        NodeId::from_bytes([0x32; 16]),
        Ipv4Addr::LOCALHOST,
        peer.local_addr().unwrap().port(),
        4662,
        5,
    );
    contact.verified = true;
    contact.mark_alive();
    dht.add_contact(contact).await.unwrap();
    dht.set_running(true);
    dht.start()
}

async fn cancel_on_kad_source_query(
    peer: &tokio::net::UdpSocket,
    hash: Ed2kHash,
    cancel: &CancellationToken,
) {
    use emulebb_kad_proto::Res;
    let mut buf = [0; 2048];
    loop {
        let (len, from) = peer.recv_from(&mut buf).await.unwrap();
        match KadPacket::decode(&buf[..len]).unwrap() {
            KadPacket::Req(req) => {
                let response = KadPacket::Res(Res {
                    target: req.target,
                    contacts: Vec::new(),
                });
                peer.send_to(&response.encode().unwrap(), from)
                    .await
                    .unwrap();
            }
            KadPacket::SearchSourceReq(req) => {
                assert_eq!(req.target, NodeId::from_be_bytes(hash.0));
                cancel.cancel();
                break;
            }
            packet => panic!("unexpected packet {packet:?}"),
        }
    }
}

#[tokio::test]
async fn retained_and_fresh_peers_gate_kad_at_dispatch_and_preserve_known_endpoints() {
    use crate::ed2k_source_batch::{
        DownloadSourceTarget, SourceDelivery, claim_kad_source_refresh,
    };
    use emulebb_metadata::DownloadDiscoverySource;
    for (limit, fresh_port, expect_query) in [(3, 4663, false), (3, 4662, true), (0, 4663, true)] {
        let CallbackFixture {
            core,
            network,
            target,
            receiver,
            ..
        } = callback_fixture().await;
        let hash = target.hash;
        let job = DownloadSourceTarget {
            token: target.token,
            hash: hash.to_string(),
            size_bytes: target.size_bytes,
        };
        let guard = core.download_attempts.try_prepare(job.token, hash).unwrap();
        let cancel = guard.cancellation();
        with_file_source_limit(&core, limit);
        let dht = core.ed2k_dht_node().await.unwrap();
        let driver = start_kad_source_responder(&dht, &receiver).await;

        let ip = Ipv4Addr::new(192, 0, 2, 17);
        let retained = [direct_test_source(hash, ip, 4662)];
        core.register_download_source_candidates(hash, &retained)
            .await;
        assert!(
            core.ed2k_transfers
                .remember_discovered_sources(
                    job.token,
                    hash,
                    &retained,
                    |_| Some(DownloadDiscoverySource::ServerTcp),
                    &cancel,
                )
                .await
                .unwrap()
        );
        let fresh = [direct_test_source(hash, ip, fresh_port)];
        let counts = core.register_download_source_candidates(hash, &fresh).await;
        assert_eq!(counts, (1, if fresh_port == 4662 { 1 } else { 2 }));

        let lookup =
            core.acquire_ed2k_sources(&network, &job, hash, &cancel, false, SourceDelivery::Merged);
        tokio::time::timeout(Duration::from_secs(10), async {
            if expect_query {
                let observe = cancel_on_kad_source_query(&receiver, hash, &cancel);
                let (result, ()) = tokio::join!(lookup, observe);
                assert!(result.unwrap().is_empty());
            } else {
                let known = lookup.await.unwrap();
                assert!(
                    known
                        .iter()
                        .any(|peer| peer.ip == ip && peer.tcp_port == 4662)
                );
                let mut buf = [0; 512];
                assert_eq!(
                    receiver.try_recv_from(&mut buf).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
        })
        .await
        .expect("only the due, under-cap file should reach the Kad peer");
        let mut state = core.state.lock().await;
        assert_eq!(
            claim_kad_source_refresh(&mut state, hash, Instant::now()).is_none(),
            expect_query
        );
        drop(state);
        dht.close_transport();
        driver.abort();
        let _ = driver.await;
    }
}

#[tokio::test]
async fn kad_source_cancellation_charges_a_query_even_without_a_result() {
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some((Ipv4Addr::LOCALHOST, 0).into()),
        search_phase2_fanout: 1,
        obfuscation_enabled: false,
        ..Default::default()
    })
    .await
    .unwrap();
    let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let driver = start_kad_source_responder(&dht, &peer).await;
    let cancel = CancellationToken::new();
    let hash = Ed2kHash([0x45; 16]);
    let observe = cancel_on_kad_source_query(&peer, hash, &cancel);
    let lookup =
        collect_kad_ed2k_sources(&dht, hash, 1024, Duration::from_secs(45), &cancel, |_| {
            std::future::ready(true)
        });
    let (settled, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(lookup, observe)
    })
    .await
    .unwrap();
    assert_eq!(settled.sent, 1);
    assert!(!settled.confirmed_unsent());
    assert!(settled.sources.is_empty());
    dht.close_transport();
    driver.abort();
    let _ = driver.await;
}

#[test]
fn kad_source_supplement_runs_below_the_udp_source_cap() {
    // Same GetMaxSourcePerFileUDP gate as the server UDP walk.
    assert!(should_query_kad_source_supplement(0, 100));
    assert!(should_query_kad_source_supplement(99, 100));
    assert!(!should_query_kad_source_supplement(100, 100));
    // 0 = uncapped.
    assert!(should_query_kad_source_supplement(10_000, 0));
}

#[test]
fn kad_source_result_maps_to_direct_ed2k_source() {
    let file_hash = Ed2kHash::from_bytes([0x49; 16]);
    let source_id = Ed2kHash::from_bytes([0x4a; 16]);
    let source = kad_source_result_to_ed2k_found_source(SourceResult {
        file_hash,
        source_id,
        ip: Ipv4Addr::new(192, 0, 2, 55),
        tcp_port: 4662,
        udp_port: 4672,
        obfuscation_options: Some(0x03),
        source_type: 1,
        buddy_id: None,
        buddy_ip: None,
        buddy_port: 0,
    })
    .expect("mapped source");

    assert_eq!(source.file_hash, file_hash);
    assert_eq!(source.ip, Ipv4Addr::new(192, 0, 2, 55));
    assert_eq!(source.tcp_port, 4662);
    assert_eq!(source.client_id, u32::from(Ipv4Addr::new(192, 0, 2, 55)));
    assert!(!source.low_id);
    assert!(source.obfuscated);
    assert_eq!(source.obfuscation_options, Some(0x03));
    assert_eq!(source.user_hash, Some(source_id.0));
    assert_eq!(source.source_server, None);
    assert_eq!(source.buddy_id, None);
    assert_eq!(source.buddy_endpoint, None);
}

#[test]
fn merge_download_sources_preserves_later_server_provenance() {
    let file_hash = Ed2kHash::from_bytes([0x46; 16]);
    let source_server = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661));
    let mut sources = vec![direct_test_source(
        file_hash,
        Ipv4Addr::new(192, 0, 2, 10),
        41001,
    )];
    let mut sourced = direct_test_source(file_hash, Ipv4Addr::new(192, 0, 2, 10), 41001);
    sourced.source_server = Some(source_server);

    merge_download_sources(&mut sources, vec![sourced]);

    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].source_server, Some(source_server));
}

#[test]
fn drop_self_sources_removes_own_endpoint_and_user_hash() {
    let file_hash = Ed2kHash::from_bytes([0x47; 16]);
    let own_ip = Ipv4Addr::new(203, 0, 113, 7);
    let own_port = 4662u16;
    let own_user_hash = [0xAB; 16];
    let identity = OwnSourceIdentity {
        user_hash: own_user_hash,
        endpoints: vec![(Ipv4Addr::new(192, 168, 50, 2), 4662), (own_ip, own_port)],
    };

    // (1) self by advertised public endpoint, (2) self by local bind endpoint,
    // (3) self by user-hash on a different endpoint, (4) a real foreign source.
    let mut self_by_endpoint = direct_test_source(file_hash, own_ip, own_port);
    self_by_endpoint.user_hash = None;
    let self_by_bind = direct_test_source(file_hash, Ipv4Addr::new(192, 168, 50, 2), 4662);
    let mut self_by_hash = direct_test_source(file_hash, Ipv4Addr::new(198, 51, 100, 9), 5000);
    self_by_hash.user_hash = Some(own_user_hash);
    let foreign = direct_test_source(file_hash, Ipv4Addr::new(198, 51, 100, 22), 4662);

    let mut sources = vec![
        self_by_endpoint,
        self_by_bind,
        self_by_hash,
        foreign.clone(),
    ];
    let dropped = drop_self_sources(&mut sources, &identity);

    assert_eq!(dropped, 3);
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].ip, foreign.ip);
    assert_eq!(sources[0].tcp_port, foreign.tcp_port);
}

#[test]
fn drop_self_sources_keeps_foreign_when_only_port_collides() {
    let file_hash = Ed2kHash::from_bytes([0x48; 16]);
    let identity = OwnSourceIdentity {
        user_hash: [0x01; 16],
        endpoints: vec![(Ipv4Addr::new(203, 0, 113, 7), 4662)],
    };
    // Same port, different IP, different user-hash: a genuine peer, kept.
    let foreign = direct_test_source(file_hash, Ipv4Addr::new(198, 51, 100, 30), 4662);
    let mut sources = vec![foreign];
    assert_eq!(drop_self_sources(&mut sources, &identity), 0);
    assert_eq!(sources.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn drop_self_sources_keeps_independent_routes_on_a_shared_public_ipv4() {
    use emulebb_ed2k::reachability::NatPortGrant;

    let root = unique_runtime_dir("shared-ipv4-sources");
    let network = test_network_config_with_store(&root, Default::default(), Default::default());
    let core = EmulebbCore::new("test", FileIndex::in_memory().unwrap(), &root).unwrap();
    let runtime = core.ed2k_reachability_authority.begin_runtime();
    let writer = runtime.writer();
    let mut server = writer.begin_server_session().unwrap();
    server.activate();
    let shared_ip = Ipv4Addr::new(203, 0, 113, 7);
    server.writer().set_server_public_ip(shared_ip);
    let mapped_port = 45_000;
    let lifetime = Duration::from_secs(5);
    let deadline = tokio::time::Instant::now() + lifetime;
    writer.set_nat_mapped_ports(NatPortGrant::new(mapped_port, Some(deadline)), None);
    let own = core.own_ed2k_source_identity(&network);

    let file = Ed2kHash::from_bytes([0x49; 16]);
    let bound = direct_test_source(file, network.bind_ip, network.listen_port);
    let advertised = direct_test_source(file, shared_ip, mapped_port);
    let mut peer = direct_test_source(file, shared_ip, network.listen_port);
    let mut self_by_hash = peer.clone();
    self_by_hash.user_hash = Some(network.user_hash);
    let sibling = direct_test_source(file, shared_ip, 45_001);
    let mut alternate = direct_test_source(file, Ipv4Addr::new(192, 0, 2, 20), network.listen_port);
    alternate.user_hash = Some([0x55; 16]);
    for hash in [None, alternate.user_hash] {
        peer.user_hash = hash;
        let mut sources = vec![
            bound.clone(),
            advertised.clone(),
            self_by_hash.clone(),
            peer.clone(),
            sibling.clone(),
            alternate.clone(),
        ];
        assert_eq!(drop_self_sources(&mut sources, &own), 3);
        assert_eq!(sources, [peer.clone(), sibling.clone(), alternate.clone()]);
        let attempted = HashSet::from([source_endpoint_key(&peer)]);
        assert_eq!(
            direct_download_candidate_sources(&sources, &attempted),
            [sibling.clone(), alternate.clone()]
        );
    }

    tokio::time::advance(lifetime).await;
    let expired = core.own_ed2k_source_identity(&network);
    assert!(expired.matches(&bound));
    assert!(expired.matches(&peer));
    assert!(!expired.matches(&advertised));
    assert!(!expired.matches(&alternate));
}

#[test]
fn remembered_source_endpoint_becomes_direct_dial_source() {
    let file_hash: Ed2kHash = "00112233445566778899aabbccddeeff".parse().unwrap();
    let source = found_source_from_endpoint(
        file_hash,
        &emulebb_metadata::MetadataDownloadSourceEndpoint {
            id: 1,
            ip: "192.0.2.10".parse().unwrap(),
            tcp_port: 4662,
            user_hash: Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
            connect_options: Some(0x07),
            route: None,
            has_verified_alternative: false,
        },
    );

    assert_eq!(source.file_hash, file_hash);
    assert_eq!(source.ip, "192.0.2.10".parse::<Ipv4Addr>().unwrap());
    assert_eq!(source.tcp_port, 4662);
    assert!(source.is_direct_dialable());
    assert!(source.obfuscated);
    assert_eq!(source.obfuscation_options, Some(0x07));
    assert_eq!(
        source.user_hash,
        Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
    );
}

#[tokio::test]
async fn remembered_endpoint_pages_do_not_hydrate_jobs_or_cross_generations() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let hash = Ed2kHash::from_bytes([0x37; 16]);
    let job = core
        .metadata_store
        .admit_download_job(&emulebb_metadata::DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: "Sample.bin".into(),
            expected_size_bytes: None,
            category_id: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            piece_size: ED2K_PART_SIZE,
        })
        .unwrap()
        .job;
    let sources: Vec<_> = (1..=300)
        .map(|port| direct_test_source(hash, Ipv4Addr::new(192, 0, 2, 37), port))
        .collect();
    let cancel = CancellationToken::new();
    let origin = |_: &Ed2kFoundSource| Some(emulebb_metadata::DownloadDiscoverySource::ServerTcp);
    assert!(
        core.ed2k_transfers
            .remember_discovered_sources(job.token, hash, &sources, origin, &cancel,)
            .await
            .unwrap()
    );
    // A large description must not truncate the fixed-size endpoint pages.
    core.ed2k_transfers
        .remember_source_file_description(
            job.token,
            Ed2kSourceHint {
                ip: sources[0].ip.to_string(),
                tcp_port: sources[0].tcp_port,
                user_hash: None,
                connect_options: None,
                file_comment: "x".repeat(65_536),
                file_rating: 1,
            },
        )
        .await
        .unwrap();
    let mut remembered = Vec::new();
    core.merge_remembered_ed2k_sources(job.token, hash, &mut remembered)
        .await
        .unwrap();
    assert_eq!(remembered.len(), sources.len());
    assert_eq!(
        remembered
            .iter()
            .map(|source| source.tcp_port)
            .collect::<std::collections::BTreeSet<_>>(),
        sources.iter().map(|source| source.tcp_port).collect()
    );
    assert!(
        core.ed2k_transfers
            .download_job(job.token.job_id)
            .await
            .unwrap()
            .unwrap()
            .storage
            .is_none()
    );
    assert!(core.ed2k_transfers.verifying_downloads().await.is_empty());

    assert!(
        core.ed2k_transfers
            .stop_download_job(job.token, None)
            .await
            .unwrap()
    );
    let mut stale = Vec::new();
    core.merge_remembered_ed2k_sources(job.token, hash, &mut stale)
        .await
        .unwrap();
    assert!(stale.is_empty());
    let late_source = direct_test_source(hash, Ipv4Addr::new(192, 0, 2, 38), 301);
    assert!(
        !core
            .ed2k_transfers
            .remember_discovered_sources(job.token, hash, &[late_source], origin, &cancel,)
            .await
            .unwrap()
    );
    let current = core
        .ed2k_transfers
        .download_job(job.token.job_id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(current.token, job.token);
    let mut current_sources = Vec::new();
    core.merge_remembered_ed2k_sources(current.token, hash, &mut current_sources)
        .await
        .unwrap();
    assert_eq!(current_sources.len(), 300);
}

#[test]
fn remembered_source_endpoint_does_not_fabricate_crypt_options_from_user_hash() {
    let file_hash: Ed2kHash = "00112233445566778899aabbccddeeff".parse().unwrap();
    let hint = emulebb_metadata::MetadataDownloadSourceEndpoint {
        id: 1,
        ip: "192.0.2.11".parse().unwrap(),
        tcp_port: 4662,
        user_hash: Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
        connect_options: None,
        route: None,
        has_verified_alternative: false,
    };
    let source = found_source_from_endpoint(file_hash, &hint);

    assert!(!source.obfuscated);
    assert_eq!(source.obfuscation_options, None);
    assert!(source.user_hash.is_some());
}

#[test]
fn remembered_source_endpoint_preserves_every_crypt_bit_combination() {
    let file_hash: Ed2kHash = "00112233445566778899aabbccddeeff".parse().unwrap();

    for connect_options in 0u8..=0x07 {
        let source = found_source_from_endpoint(
            file_hash,
            &emulebb_metadata::MetadataDownloadSourceEndpoint {
                id: 1,
                ip: "192.0.2.12".parse().unwrap(),
                tcp_port: 4662,
                user_hash: Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
                connect_options: Some(connect_options),
                route: None,
                has_verified_alternative: false,
            },
        );

        assert_eq!(source.obfuscation_options, Some(connect_options));
        assert_eq!(source.obfuscated, connect_options & 0x01 != 0);
        assert!(source.is_direct_dialable());
    }
}
