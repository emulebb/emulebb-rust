//! Session and directory ownership through the real Core feedback consumer.
use super::super::download_source_policy::{
    read_sx2_fixture_frame as read_frame, write_sx2_fixture_frame as send,
};
use super::*;
use emulebb_ed2k::networking::EgressRoute;
use tokio::{
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const BUDGET: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(10);
const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);

async fn server_pair(label: &str) -> (EmulebbCore, [TcpListener; 2], std::path::PathBuf) {
    let listeners = [
        TcpListener::bind(LOOPBACK).await.unwrap(),
        TcpListener::bind(LOOPBACK).await.unwrap(),
    ];
    let endpoints = listeners
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());
    let (core, database) = server_directory(label, endpoints, false).await;
    (core, listeners, database)
}

pub(super) fn loopback_network(root: &Path) -> Ed2kNetworkConfig {
    let mut network = test_network_config_with_store(
        root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    // No public bootstrap, gateway probes, STUN, or automatic reconnect.
    network.egress_route = EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.p2p_bind_ip = Some(Ipv4Addr::LOCALHOST);
    network.listen_port = 0;
    network.kad_bind_addr = SocketAddr::from(LOOPBACK);
    network.nat_config.enabled = false;
    network.ed2k.enable_udp_reask = false;
    network.ed2k.egress_route = EgressRoute::DirectSystemRoute;
    network.ed2k.reconnect_enabled = false;
    network.ed2k.safe_server_connect = false;
    network
}

async fn server_directory(
    label: &str,
    endpoints: [SocketAddr; 2],
    auto_connect_static_only: bool,
) -> (EmulebbCore, std::path::PathBuf) {
    let root = unique_runtime_dir(label);
    let database = root.join("profile.sqlite");
    let mut network = loopback_network(&root);
    network.ed2k.auto_connect_static_only = auto_connect_static_only;
    network.ed2k.obfuscation_enabled = false;
    network.ed2k.server_endpoints = endpoints.iter().map(ToString::to_string).collect();
    let core = EmulebbCore::new_with_network(
        "test",
        test_index_with_settings(
            FileIndex::open(&database).unwrap(),
            serde_json::json!({
                "network": {
                    "kadEnabled": false,
                    "servers": {
                        "autoReconnect": false,
                        "safeConnect": false,
                        "staticOnly": auto_connect_static_only,
                    },
                }
            }),
        ),
        root.join("transfers"),
        Some(network),
    )
    .unwrap();
    for (endpoint, name) in endpoints.into_iter().zip(["Saved A", "Saved B"]) {
        core.import_server_resource(&emulebb_metadata::MetadataServerImport {
            address: endpoint.ip().to_string(),
            port: endpoint.port(),
            name: Some(name.into()),
        })
        .await
        .unwrap();
    }
    (core, database)
}

pub(super) async fn login(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (protocol, opcode, _) = read_frame(&mut stream).await;
    assert_eq!((protocol, opcode), (0xe3, 0x01));
    stream
}

async fn accept_login(core: &EmulebbCore, stream: &mut TcpStream, listener: &TcpListener) {
    send(stream, 0xe3, 0x40, &[127, 0, 0, 1]).await;
    let address = listener.local_addr().unwrap();
    while core.connected_ed2k_server_endpoint().await != Some(address) {
        sleep(POLL).await;
    }
}

async fn banner(stream: &mut TcpStream, value: &str) {
    let mut payload = u16::try_from(value.len()).unwrap().to_le_bytes().to_vec();
    payload.extend_from_slice(value.as_bytes());
    send(stream, 0xe3, 0x38, &payload).await;
}

async fn identify(stream: &mut TcpStream, fields: &[(u8, &str)], limits: &[(u8, u32)]) {
    let mut payload = vec![0u8; 22];
    let count = u32::try_from(fields.len() + limits.len()).unwrap();
    payload.extend_from_slice(&count.to_le_bytes());
    for &(tag, value) in fields {
        payload.extend_from_slice(&[2, 1, 0, tag]);
        payload.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        payload.extend_from_slice(value.as_bytes());
    }
    for &(tag, value) in limits {
        payload.extend_from_slice(&[3, 1, 0, tag]);
        payload.extend_from_slice(&value.to_le_bytes());
    }
    send(stream, 0xe3, 0x41, &payload).await;
}

async fn status(stream: &mut TcpStream, users: u32, files: u32) {
    let payload = [users.to_le_bytes(), files.to_le_bytes()].concat();
    send(stream, 0xe3, 0x34, &payload).await;
}

async fn wait_for_saved(core: &EmulebbCore, id: i64, name: &str, version: &str) {
    loop {
        let row = core.server_by_id(id).await.unwrap().unwrap();
        if row.server.name == name && row.server.version == version {
            return;
        }
        drop(row);
        sleep(POLL).await;
    }
}

fn assert_beta(row: &ServerInfo, name: &str, version: &str) {
    assert!(row.current);
    assert_eq!((row.name.as_str(), row.version.as_str()), (name, version));
    assert!(row.description.is_empty());
    assert!(row.dyn_ip.is_empty());
    assert_eq!((row.users, row.files), (7, 77));
    assert_eq!((row.soft_files, row.hard_files), (400, 600));
}

fn sample_range(minimum: u64, large_files: bool) -> Vec<u8> {
    // AND(sample, AND(size >= minimum, size <= 8 GiB)).
    let mut packet = b"\x00\x00\x01\x06\x00sample\x00\x00".to_vec();
    for (size, op) in [(minimum, 3), (8 << 30, 4)] {
        if large_files && size > u64::from(u32::MAX) {
            packet.push(8);
            packet.extend_from_slice(&size.to_le_bytes());
        } else {
            packet.push(3);
            packet.extend_from_slice(&u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes());
        }
        packet.extend_from_slice(&[op, 1, 0, 2]);
    }
    packet
}

async fn udp_destination(a: SocketAddr) -> (SocketAddr, UdpSocket) {
    let mut udp = UdpSocket::bind(LOOPBACK).await.unwrap();
    // A server's UDP search port is its directory port plus four.
    if udp.local_addr().unwrap().port().checked_sub(4) == Some(a.port()) {
        udp = UdpSocket::bind(LOOPBACK).await.unwrap();
    }
    let b = SocketAddr::from((Ipv4Addr::LOCALHOST, udp.local_addr().unwrap().port() - 4));
    (b, udp)
}

#[tokio::test]
async fn global_udp_size_bounds_are_independent_of_the_connected_tcp_server() {
    const LARGEFILES: u32 = 0x100;
    for (tcp_flags, udp_flags, minimum) in [
        (0, LARGEFILES, 5 << 30),
        (LARGEFILES, LARGEFILES, 5 << 30),
        (0, 0, 1),
        (LARGEFILES, 0, 1),
    ] {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let a = listener.local_addr().unwrap();
        let (b, udp) = udp_destination(a).await;
        let (core, _) = server_directory("global-size", [a, b], false).await;
        core.note_ed2k_server_status(
            &b.to_string(),
            7,
            77,
            80,
            3,
            15,
            400,
            600,
            udp_flags,
            0,
            0,
            None,
            0,
        )
        .await
        .unwrap();

        timeout(BUDGET * 2, async {
            core.connect_ed2k_server(&a.to_string())
                .await
                .unwrap()
                .unwrap();
            let mut stream = login(&listener).await;
            let id_change = [Ipv4Addr::LOCALHOST.octets(), tcp_flags.to_le_bytes()].concat();
            send(&mut stream, 0xe3, 0x40, &id_change).await;
            while core.connected_ed2k_server_endpoint().await != Some(a) {
                sleep(POLL).await;
            }

            let request = SearchCreate {
                query: "sample".into(),
                method: "global".into(),
                min_size_bytes: Some(minimum),
                max_size_bytes: Some(8 << 30),
                ..Default::default()
            };
            let cancel = CancellationToken::new();
            let search = core.search_ed2k_servers(
                "1",
                &request,
                Some(SearchNetworkMethod::Ed2kGlobal),
                &cancel,
                None,
            );
            let servers = async {
                let body = read_keyword(&mut stream).await;
                assert_eq!(body, sample_range(minimum, tcp_flags != 0));
                send(&mut stream, 0xe3, 0x33, &0u32.to_le_bytes()).await;
                let mut packet = [0; 128];
                loop {
                    let n = udp.recv(&mut packet).await.unwrap();
                    if packet[..n].starts_with(&[0xe3, 0x98]) {
                        assert_eq!(&packet[2..n], sample_range(minimum, udp_flags != 0));
                        break;
                    }
                }
            };
            let (result, ()) = tokio::join!(search, servers);
            assert!(matches!(
                result.unwrap(),
                Ed2kServerSearchOutcome::Completed {
                    status_reason: None
                }
            ));
            core.disconnect_ed2k().await.unwrap();
        })
        .await
        .expect("connected search and independent UDP sweep");
    }
}

async fn read_keyword(stream: &mut TcpStream) -> Vec<u8> {
    loop {
        let (protocol, opcode, body) = read_frame(stream).await;
        if opcode == 0x16 {
            assert_eq!(protocol, 0xe3);
            return body;
        }
    }
}

async fn retire_during_lookup(clear: bool) {
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let a = listener.local_addr().unwrap();
    let (b, udp) = udp_destination(a).await;
    let (core, _) = server_directory("global-dns-cancel", [a, b], false).await;
    core.note_ed2k_server_metadata(
        &b.to_string(),
        None,
        None,
        Some("localhost".into()),
        None,
        vec![],
    )
    .await
    .unwrap();
    core.connect_ed2k_server(&a.to_string())
        .await
        .unwrap()
        .unwrap();
    let mut stream = login(&listener).await;
    accept_login(&core, &mut stream, &listener).await;

    let request = |query: &str| SearchCreate {
        query: query.into(),
        method: "global".into(),
        ..Default::default()
    };
    let first = core.create_search(request("retired")).await.unwrap();
    let original = read_keyword(&mut stream).await;

    // Tokio runs lookup_host("localhost", port) on the blocking pool. Hold
    // its sole worker before the TCP reply starts the global sweep. Dropping
    // release on test failure also unblocks the worker during runtime shutdown.
    let (ready, started) = tokio::sync::oneshot::channel();
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::task::spawn_blocking(move || {
        ready.send(()).unwrap();
        gate.blocking_recv()
    });
    started.await.unwrap();
    send(&mut stream, 0xe3, 0x33, &0u32.to_le_bytes()).await;
    loop {
        let progress = core
            .search_progress(&first.id)
            .await
            .expect("active search");
        if progress.phase == "global-server-sweep" {
            assert_eq!(
                (progress.completed_units, progress.total_units),
                (0, Some(1))
            );
            break;
        }
        sleep(POLL).await;
    }
    if clear {
        core.clear_searches().await.unwrap();
    } else {
        assert!(core.delete_search(&first.id).await.unwrap());
    }

    // The real queue must dispatch its next search before DNS can finish.
    let second = core.create_search(request("current")).await.unwrap();
    let current = read_keyword(&mut stream).await;
    assert_ne!(original, current);
    release.send(()).unwrap();
    worker.await.unwrap().unwrap();
    send(&mut stream, 0xe3, 0x33, &0u32.to_le_bytes()).await;
    let mut packet = [0; 128];
    loop {
        let n = udp.recv(&mut packet).await.unwrap();
        if packet[..n].starts_with(&[0xe3, 0x98]) {
            assert_eq!(&packet[2..n], current.as_slice(), "late retired search");
            break;
        }
    }
    assert!(core.stop_search(&second.id).await.unwrap());
    while let Ok(n) = udp.try_recv(&mut packet) {
        assert!(
            !packet[..n].starts_with(&[0xe3, 0x98]),
            "extra global query"
        );
    }
    assert!(core.search_progress(&first.id).await.is_none());
    assert!(
        core.metadata_store
            .search_header(first.id.parse().unwrap())
            .unwrap()
            .is_none()
    );
    core.disconnect_ed2k().await.unwrap();
}

fn run_lookup_retirement(clear: bool) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            timeout(BUDGET * 2, retire_during_lookup(clear))
                .await
                .expect("the next search must not wait for the retired lookup");
        });
}

#[test]
fn removing_a_global_search_releases_the_lane_during_dns() {
    run_lookup_retirement(false);
}

#[test]
fn clearing_searches_releases_the_global_lane_during_dns() {
    run_lookup_retirement(true);
}

#[tokio::test]
async fn delayed_automatic_startup_preserves_a_directed_high_id() {
    let selected = TcpListener::bind(LOOPBACK).await.unwrap();
    let other = TcpListener::bind(LOOPBACK).await.unwrap();
    let a = selected.local_addr().unwrap();
    let b = other.local_addr().unwrap();
    let (core, _) = server_directory("delayed-start", [a, b], true).await;
    let endpoint = a.to_string();
    assert!(!core.server(&endpoint).await.unwrap().static_server);
    core.update_server_resource(
        saved_server_id(&core, &b.to_string()).await,
        &MetadataServerUpdate {
            static_server: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // The daemon captures this generation before serving the control API.
    // A manual login can win the startup lock before the first automatic task.
    let generation = core.initial_p2p_generation();
    timeout(BUDGET, async {
        core.connect_ed2k_server(&endpoint).await.unwrap().unwrap();
        let mut stream = login(&selected).await;
        accept_login(&core, &mut stream, &selected).await;
        let (plan, state) = {
            let slot = core.ed2k_runtime.lock().await;
            let runtime = slot.as_ref().unwrap();
            (
                runtime.server_connect_plan.subscribe(),
                runtime.server_state.clone(),
            )
        };
        assert!(plan.borrow().config().auto_connect_static_only);
        assert_eq!(state.read().await.assigned_low_id(), Some(false));

        core.auto_connect_ed2k(generation).await.unwrap();
        status(&mut stream, 9, 909).await;
        tokio::select! {
            _ = login(&other) => panic!("automatic startup replaced the directed HighID"),
            () = async {
                while core.server(&endpoint).await.unwrap().files != 909 {
                    sleep(POLL).await;
                }
            } => {}
        }
        assert_eq!(
            plan.borrow().mode().directed_endpoint(),
            Some(endpoint.as_str())
        );
        assert_eq!(core.connected_ed2k_server_endpoint().await, Some(a));
        core.disconnect_ed2k().await.unwrap();
    })
    .await
    .expect("directed server ownership during automatic startup");
}

#[tokio::test]
async fn directed_switch_never_projects_or_saves_the_previous_servers_metadata() {
    let (core, [first, second], database) = server_pair("directed-metadata").await;
    let a = first.local_addr().unwrap().to_string();
    let b = second.local_addr().unwrap().to_string();
    let a_id = saved_server_id(&core, &a).await;
    let b_id = saved_server_id(&core, &b).await;
    core.note_ed2k_server_status(&b, 7, 77, 80, 3, 15, 400, 600, 0, 0, 0, None, 0)
        .await
        .unwrap();
    timeout(BUDGET, async {
        core.connect_ed2k_server(&a).await.unwrap().unwrap();
        let mut alpha = login(&first).await;
        accept_login(&core, &mut alpha, &first).await;
        status(&mut alpha, 11, 101).await;
        identify(
            &mut alpha,
            &[(1, "Alpha"), (0x0b, "Only A")],
            &[(0x88, 1500), (0x89, 2000)],
        )
        .await;
        banner(&mut alpha, "Server Version: 17.6\r\n[emDynIP: localhost]").await;
        wait_for_saved(&core, a_id, "Alpha", "17.6").await;
        let live = core.server(&a).await.unwrap();
        assert_eq!((live.users, live.files), (11, 101));
        assert_eq!(live.dyn_ip, "localhost");
        assert_eq!(live.description, "Only A");
        assert_eq!((live.soft_files, live.hard_files), (1500, 2000));

        core.connect_ed2k_server(&b).await.unwrap().unwrap();
        let mut beta = login(&second).await;
        let dialing = core.server(&b).await.unwrap();
        assert!(dialing.connecting);
        assert_beta(&dialing, "Saved B", "");
        let item = core.server_resource(b_id).await.unwrap().unwrap();
        assert_beta(&item.server, "Saved B", "");
        drop(item);
        let page = core.server_resource_page(Default::default()).await.unwrap();
        let row = page
            .servers
            .iter()
            .find(|r| r.server.endpoint == b)
            .unwrap();
        assert_beta(&row.server, "Saved B", "");
        drop(page);
        let summary = core.server_connection_summary().await.unwrap();
        assert_beta(summary.current.as_ref().unwrap(), "Saved B", "");
        drop(summary);
        accept_login(&core, &mut beta, &second).await;
        assert_beta(&core.server(&b).await.unwrap(), "Saved B", "");
        // A status already validated for A can finish after B takes over.
        core.note_ed2k_server_status(&a, 44, 404, 50, 0, 3, 800, 900, 0, 0, 0, None, 0)
            .await
            .unwrap();
        assert_eq!(core.server(&a).await.unwrap().files, 404);
        banner(&mut beta, "Server Version: 2.1").await;
        wait_for_saved(&core, b_id, "Saved B", "2.1").await;
        assert_beta(&core.server(&b).await.unwrap(), "Saved B", "2.1");
        let config = core
            .effective_ed2k_config(&Ed2kRuntimeConfig::default())
            .await;
        let next = config
            .server_entries
            .iter()
            .find(|entry| entry.port == dialing.port)
            .unwrap();
        assert!(next.dynamic_host.is_none());
        assert_eq!((next.soft_files, next.hard_files), (400, 600));
        identify(&mut beta, &[(1, "Beta")], &[]).await;
        wait_for_saved(&core, b_id, "Beta", "2.1").await;
        assert_beta(&core.server(&b).await.unwrap(), "Beta", "2.1");
        core.connect_ed2k_server(&a).await.unwrap().unwrap();
        let mut again = login(&first).await;
        accept_login(&core, &mut again, &first).await;
        let selected = core.server(&a).await.unwrap();
        assert_eq!(selected.name, "Alpha");
        assert_eq!(selected.version, "17.6");
        assert_eq!(selected.dyn_ip, "localhost");
        assert_eq!((selected.users, selected.files), (44, 404));
        assert!(!core.server(&b).await.unwrap().current);
        core.disconnect_ed2k().await.unwrap();
    })
    .await
    .expect("directed metadata switch");
    drop(core);

    let saved = FileIndex::open(&database)
        .unwrap()
        .metadata_store()
        .load_servers()
        .unwrap();
    let b = saved.iter().find(|row| row.endpoint() == b).unwrap();
    assert_eq!(b.name, "Beta");
    assert_eq!(b.version, "2.1");
    assert!(b.description.is_empty() && b.dynamic_host.is_empty());
    assert_eq!(
        (b.users, b.files, b.soft_files, b.hard_files),
        (7, 77, 400, 600)
    );
    let a = saved.iter().find(|row| row.endpoint() == a).unwrap();
    assert_eq!(a.dynamic_host, "localhost");
    assert_eq!(a.files, 404);
}

#[tokio::test]
async fn failed_login_counts_do_not_survive_a_retry_on_the_same_endpoint() {
    let (core, [listener, _other], _) = server_pair("failed-login-metadata").await;
    let endpoint = listener.local_addr().unwrap().to_string();
    timeout(BUDGET, async {
        core.connect_ed2k_server(&endpoint).await.unwrap().unwrap();
        let mut first = login(&listener).await;
        status(&mut first, 11, 101).await;
        while core.server(&endpoint).await.unwrap().files != 101 {
            sleep(POLL).await;
        }
        drop(first);
        while core.server(&endpoint).await.unwrap().current {
            sleep(POLL).await;
        }
        core.connect_ed2k_server(&endpoint).await.unwrap().unwrap();
        let mut retry = login(&listener).await;
        accept_login(&core, &mut retry, &listener).await;
        let row = core.server(&endpoint).await.unwrap();
        assert_eq!((row.users, row.files), (0, 0));
        core.disconnect_ed2k().await.unwrap();
    })
    .await
    .expect("failed login and fresh retry");
}

#[tokio::test]
async fn only_the_selected_login_supplies_initial_and_later_counts() {
    let (core, [first, second], _) = server_pair("winner-status").await;
    let b = second.local_addr().unwrap().to_string();
    let id = saved_server_id(&core, &b).await;
    timeout(BUDGET, async {
        core.connect_ed2k().await.unwrap();
        let (mut loser, mut winner) = tokio::join!(login(&first), login(&second));
        status(&mut loser, 11, 101).await;
        status(&mut winner, 22, 202).await;
        status(&mut winner, 33, 303).await;
        send(&mut winner, 0xe3, 0x34, &[1, 2, 3]).await;
        identify(&mut winner, &[(1, "Winning")], &[]).await;
        accept_login(&core, &mut winner, &second).await;
        // The version is a barrier after activation and pending metadata replay.
        banner(&mut winner, "Server Version: 2.2").await;
        loop {
            let row = core.server(&b).await.unwrap();
            if row.version == "2.2" && row.name == "Winning" {
                break;
            }
            sleep(POLL).await;
        }
        let initial = core.server_resource(id).await.unwrap().unwrap();
        assert_eq!((initial.server.users, initial.server.files), (33, 303));
        drop(initial);
        status(&mut winner, 44, 404).await;
        while core.server(&b).await.unwrap().files != 404 {
            sleep(POLL).await;
        }
        let updated = core.server_resource(id).await.unwrap().unwrap();
        assert_eq!((updated.server.users, updated.server.files), (44, 404));
        drop(updated);
        core.disconnect_ed2k().await.unwrap();
    })
    .await
    .expect("two pending logins and one selected server");
}

#[tokio::test]
async fn advertised_listener_is_saved_on_the_base_row_and_never_displaces_a_verified_port() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let endpoint = "server.example:4661";
    core.create_server_resource(&emulebb_metadata::MetadataServerCreate {
        address: "server.example".into(),
        port: 4661,
        priority: "normal".into(),
        static_server: false,
        enabled: true,
    })
    .await
    .unwrap();
    core.note_ed2k_server_connect_succeeded(endpoint, None)
        .await;
    core.note_ed2k_server_tcp_listener(endpoint, 4777).await;
    core.note_ed2k_server_status(endpoint, 1, 2, 0, 0, 1, 0, 0, 0, 0, 0, None, 0)
        .await
        .unwrap();
    let rows = core.metadata_store.load_servers().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].endpoint(), endpoint);
    assert_eq!(rows[0].obfuscation_tcp_port, Some(4777));

    core.note_ed2k_server_connect_succeeded(endpoint, Some(4999))
        .await;
    core.note_ed2k_server_tcp_listener(endpoint, 4777).await;
    let rows = core.metadata_store.load_servers().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].endpoint(), endpoint);
    assert_eq!(rows[0].obfuscation_tcp_port, Some(4999));
    let config = core
        .effective_ed2k_config(&Ed2kRuntimeConfig::default())
        .await;
    assert_eq!(config.server_entries.len(), 1);
    assert_eq!(config.server_entries[0].port, 4661);
    assert_eq!(config.server_entries[0].obfuscation_port_tcp, 4999);
}

#[tokio::test]
async fn resolved_socket_cannot_select_a_different_directory_row_or_persist_live_details() {
    let root = unique_runtime_dir("server-alias-feedback");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    let alias = "Pool.Example:4661";
    let numeric = "192.0.2.47:4661";
    network.ed2k.server_entries = vec![emulebb_ed2k::config::Ed2kServerEntry {
        host: "Pool.Example".into(),
        port: 4661,
        soft_files: 120,
        hard_files: 500,
        dynamic_host: Some("saved.example".into()),
        obfuscation_port_tcp: 4665,
        ..Default::default()
    }];
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &root,
        Some(network),
    )
    .unwrap();
    core.note_ed2k_server_metadata(alias, Some("Saved".into()), None, None, None, Vec::new())
        .await
        .unwrap();
    core.import_server_resource(&emulebb_metadata::MetadataServerImport {
        address: "192.0.2.47".into(),
        port: 4661,
        name: Some("Numeric".into()),
    })
    .await
    .unwrap();
    let _runtime = install_test_server_plan_runtime(
        &core,
        Ed2kServerConnectMode::Directed(alias.into()),
        Ed2kServerState {
            endpoint: Some(numeric.parse().unwrap()),
            directory_key: Some("pool.example:4661".into()),
            connected: true,
            session_generation: 1,
            server_name: Some("Live only".into()),
            server_users: Some(11),
            server_dynamic_host: Some("live.example".into()),
            server_soft_files: Some(999),
            ..Default::default()
        },
    )
    .await;
    assert!(!core.server(numeric).await.unwrap().current);
    let live = core.server(alias).await.unwrap();
    assert!(live.current);
    assert_eq!(live.name, "Live only");
    let current = core
        .servers()
        .await
        .into_iter()
        .filter(|s| s.current)
        .collect::<Vec<_>>();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].endpoint, alias);
    let summary = core.server_connection_summary().await.unwrap();
    assert_eq!(summary.current.as_ref().unwrap().name, "Live only");
    drop(summary);
    core.note_ed2k_server_metadata(alias, None, None, None, Some("2.1".into()), Vec::new())
        .await
        .unwrap();
    core.note_ed2k_server_connect_succeeded(alias, Some(4711))
        .await;
    let rows = core.metadata_store.load_servers().unwrap();
    let saved = rows.iter().find(|s| s.endpoint() == alias).unwrap();
    assert_eq!(saved.name, "Saved");
    assert_eq!(saved.version, "2.1");
    assert_eq!(saved.dynamic_host, "saved.example");
    assert_eq!(saved.obfuscation_tcp_port, Some(4711));
    assert_eq!(
        (saved.users, saved.soft_files, saved.hard_files),
        (0, 120, 500)
    );
    assert_eq!(
        rows.iter().find(|s| s.endpoint() == numeric).unwrap().name,
        "Numeric"
    );
    core.disconnect_ed2k().await.unwrap();
}

#[test]
fn global_search_reasons_distinguish_silence_ineligibility_and_local_failure() {
    use crate::search_queue_runtime::global_status_reason;
    use emulebb_ed2k::ed2k_server::Ed2kUdpKeywordSearchReport;

    let report = |sent, failed, receive_interrupted| {
        Ok(Ed2kUdpKeywordSearchReport {
            sent,
            failed,
            receive_interrupted,
            ..Default::default()
        })
    };
    for (udp, expected) in [
        (report(0, 0, false), Some("global-udp-no-destinations")),
        (report(0, 1, false), Some("global-udp-dispatch-failed")),
        (
            Err(anyhow::anyhow!("socket setup failed")),
            Some("global-udp-dispatch-failed"),
        ),
        (report(1, 1, false), Some("global-udp-partial-dispatch")),
        (report(1, 0, false), None),
        (report(1, 0, true), Some("global-udp-receive-interrupted")),
        (
            report(1, 1, true),
            Some("global-udp-partial-dispatch+global-udp-receive-interrupted"),
        ),
    ] {
        assert_eq!(global_status_reason(None, &udp).as_deref(), expected);
        let prior = "server-page-limit";
        let combined =
            expected.map_or_else(|| prior.to_owned(), |suffix| format!("{prior}+{suffix}"));
        assert_eq!(global_status_reason(Some(prior), &udp), Some(combined));
    }
}

fn server_search_profile(label: &str) -> impl Fn() -> EmulebbCore {
    let root = unique_runtime_dir(label);
    move || {
        EmulebbCore::new_with_network(
            "test",
            FileIndex::open(root.join("metadata.sqlite")).unwrap(),
            root.join("transfers"),
            Some(test_network_config_with_store(
                &root,
                KadLocalStoreConfig::default(),
                SnoopQueueConfig::default(),
            )),
        )
        .unwrap()
    }
}

#[tokio::test]
async fn server_filename_matches_keep_text_tags_unreported_after_restart() {
    use emulebb_metadata::{
        MetadataObservationOrigin::{Global, Server},
        MetadataSearchResultSort, MetadataSearchResultsQuery, MetadataSearchSortOrder,
        MetadataSortedSearchResults,
    };

    let open = server_search_profile("server-media-filename");
    let core = open();
    assert!(core.search_queue.lock().claim_drain_task());
    let request = SearchCreate {
        query: "Sample".into(),
        method: "global".into(),
        artist: "Example".into(),
        ..Default::default()
    };
    let search = core.create_search(request.clone()).await.unwrap();
    let id = &search.id;
    core.update_search_status(id, "running", None, Some("global"))
        .await;
    let name = "Example Artist - Sample.flac";
    for (index, origin, filename, artist) in [
        (1, Server, name, None),
        (2, Global, name, Some("Example Artist")),
        (3, Server, "Sample.flac", Some("Example")),
        (4, Global, name, Some("Someone else")),
        (5, Server, "Counterexample - Sample.flac", None),
    ] {
        let mut raw = crate::search_observations::tests::raw_file();
        raw.file_hash.0[0] = index;
        raw.file_name = Some(filename.into());
        raw.file_size = Some(4096);
        raw.media_artist = artist.map(String::from);
        let reporter = Some("192.0.2.4:4661".parse().unwrap());
        let update = crate::search_observations::ed2k(id, &request, origin, reporter, raw);
        core.apply_search_live_update(id, &request, update)
            .await
            .unwrap();
    }
    core.complete_search_with_results(id, &request, "global", None, None)
        .await;
    let progress = core.search_progress(id).await.unwrap();
    assert_eq!(
        (
            progress.observed_candidates,
            progress.locally_filtered_candidates
        ),
        (5, 2)
    );
    core.drain_persistence().await.unwrap();
    drop(core);

    let core = open();
    let session_id = id.parse().unwrap();
    let page = core
        .search_results_page(MetadataSearchResultsQuery {
            session_id,
            after_claim_id: None,
            sort: MetadataSearchResultSort::FileType,
            order: MetadataSearchSortOrder::Asc,
            limit: 5,
        })
        .await
        .unwrap();
    let MetadataSortedSearchResults::Page(page) = page.value() else {
        panic!("expected the saved search");
    };
    assert_eq!(page.items.len(), 3);
    for row in &page.items {
        let expected = match row.file_hash.get(..2) {
            Some("01") => None,
            Some("02") => Some("Example Artist"),
            Some("03") => Some("Example"),
            _ => panic!("unexpected result {}", row.file_hash),
        };
        assert_eq!(row.summary.media_artist, expected.unwrap_or_default());
        let raw = core
            .search_result_observations_page(session_id, row.claim_id, 0, 4, Default::default())
            .await
            .unwrap();
        let saved = &raw.value().as_ref().unwrap().items;
        assert_eq!(saved.len(), 1);
        assert_eq!(
            saved[0].observation.event.metadata.media_artist.as_deref(),
            expected
        );
    }
}

#[tokio::test]
async fn global_search_retains_tcp_rows_and_both_incomplete_reasons_after_restart() {
    use crate::search_queue_runtime::global_status_reason;
    use emulebb_ed2k::ed2k_server::Ed2kUdpKeywordSearchReport;
    let open = server_search_profile("global-search-partial-coverage");
    let core = open();
    let request = SearchCreate {
        query: "sample query".into(),
        method: "global".into(),
        ..Default::default()
    };
    let search = core.create_search(request.clone()).await.unwrap();
    let raw = crate::search_observations::tests::raw_file();
    let reporter = "192.0.2.4:4661".parse().unwrap();
    let update = crate::search_observations::ed2k(
        &search.id,
        &request,
        emulebb_metadata::MetadataObservationOrigin::Server,
        Some(reporter),
        raw,
    );
    core.apply_search_live_update(&search.id, &request, update)
        .await
        .unwrap();
    let reason = global_status_reason(
        Some("server-continuation-timeout"),
        &Ok(Ed2kUdpKeywordSearchReport {
            failed: 1,
            ..Default::default()
        }),
    );
    core.complete_search_with_results(&search.id, &request, "global", reason.as_deref(), None)
        .await;
    let progress = core.search_progress(&search.id).await.unwrap();
    assert_eq!(
        (
            progress.observed_candidates,
            progress.locally_filtered_candidates
        ),
        (1, 0)
    );
    drop(core);
    let reopened = open();
    assert!(reopened.search_progress(&search.id).await.is_none());
    let row = reopened
        .metadata_store
        .search_header(search.id.parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(row.data.status, "completed");
    assert_eq!(row.data.resolved_method.as_deref(), Some("global"));
    assert_eq!(
        row.data.status_reason.as_deref(),
        Some("server-continuation-timeout+global-udp-dispatch-failed")
    );
    assert_eq!(row.result_count, 1);
}
