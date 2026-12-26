use std::{
    net::{TcpListener, UdpSocket},
    sync::Mutex,
};

use super::*;
use emulebb_core::{AssignmentStatus, InboundDiagnostics, NetworkDiagnostics};
use emulebb_settings::product::{ForwardedPortSource, VpnMode};

fn reserve_pair() -> (TcpListener, UdpSocket) {
    // On Windows a TCP ephemeral range may be excluded for UDP.
    (0..64)
        .find_map(|slot| {
            let port = 20_000 + ((std::process::id() % 27_000 + 997 * slot) % 27_000) as u16;
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
            let udp = UdpSocket::bind(tcp.local_addr().ok()?).ok()?;
            Some((tcp, udp))
        })
        .expect("available TCP and UDP ports")
}

async fn replace_file(dir: &Path, port: u16, previous: &mut u64) {
    let now = loop {
        let now = forwarding::unix_ms();
        if now > *previous {
            break now;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    *previous = now;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).unwrap();
    write!(
        tmp,
        r#"{{"port":{port},"issuedAtUnixMs":{now},"expiresAtUnixMs":{}}}"#,
        now + 120_000
    )
    .unwrap();
    tmp.persist(dir.join("lease.json")).unwrap();
}

async fn wait_for(
    core: &EmulebbCore,
    check: impl Fn(&NetworkDiagnostics) -> bool,
) -> NetworkDiagnostics {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    loop {
        let state = core.network_diagnostics().await;
        if check(&state) {
            return state;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "unmet network condition: {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn active(core: &EmulebbCore, endpoint: SocketAddr) {
    let state = wait_for(core, |s| {
        s.forwarded_port.status == AssignmentStatus::Assigned
            && !s.forwarded_port.bind_conflict
            && s.endpoints.len() == 2
            && s.endpoints.iter().all(|e| e.local_address == endpoint)
    })
    .await;
    assert_eq!(state.forwarded_port.source, ForwardedPortSource::LeaseFile);
    assert_eq!(state.forwarded_port.port.unwrap().get(), endpoint.port());
    assert!(state.forwarded_port.last_changed_at_unix_secs.is_some());
    assert!(state.forwarded_port.last_confirmed_at_unix_secs.is_some());
    for socket in state.endpoints {
        assert_eq!(socket.advertised_port, endpoint.port());
        assert!(socket.gateway_grant.is_none());
        assert_eq!(socket.inbound, InboundDiagnostics::Unknown);
    }
    assert!(UdpSocket::bind(endpoint).is_err());
}

#[tokio::test]
async fn externally_assigned_port_rotates_and_revalidates_on_the_same_tunnel() {
    let root = tempfile::tempdir().unwrap();
    let forwarding_dir = root.path().join("forwarding");
    std::fs::create_dir(&forwarding_dir).unwrap();
    let ip = Ipv4Addr::LOCALHOST;
    let selected = emulebb_ed2k::detect_interfaces()
        .unwrap()
        .into_iter()
        .find(|interface| interface.owns_ipv4(ip) && interface.routing_id.is_some())
        .expect("native loopback adapter");
    let key = selected.routing_id.as_ref().unwrap().key().to_owned();
    let mut profile = profile_with_ed2k_network(root.path().to_path_buf(), Some(ip));
    profile.p2p_bind_interface = Some(key.clone());
    profile.vpn_guard.mode = VpnMode::Block;
    profile.nat.enabled = false;
    profile.nat.require_initial_mapping = false;
    let interfaces = vec![selected.clone()];
    let metadata = metadata_store(&profile);
    edit_settings(
        &metadata,
        serde_json::json!({
            "network":{"autoConnect":true,"p2p":{"bindInterface":key,"forwardedPortSource":"leaseFile"},"nat":{"enabled":false}},
            "security":{"vpnGuard":{"mode":"block"}}
        }),
    );
    let mut network = profile
        .ed2k_network_config_from_interfaces(&metadata, &interfaces)
        .unwrap()
        .unwrap();
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    network.kad_bootstrap_endpoints.clear();
    let core = Arc::new(
        EmulebbCore::new_with_network(
            "test",
            FileIndex::from_metadata_store(metadata),
            root.path(),
            Some(network),
        )
        .unwrap(),
    );
    let generation = core.initial_p2p_generation();
    assert!(core.vpn_guard_status().startup_blocked);
    assert!(core.connect_ed2k().await.is_err());
    let selection = profile.p2p_bind_selection().unwrap();
    let binding = selection.admit(&interfaces).unwrap();
    let snapshot = RouteInventory {
        interfaces,
        ..Default::default()
    };
    let host = HostedRouteChanges::default();
    assert!(host.attach(&core, host.revision()));
    let management = rest_listener::ManagementAddresses::default();
    let bridge = "172.31.5.11:20017".parse().unwrap();
    let client = "172.31.5.1:5000".parse().unwrap();
    let mut monitor = vpn_guard_monitor::monitor_config(
        selection,
        profile.p2p_bind_interface.clone(),
        None,
        Some(&binding),
        &snapshot,
        Some(host.clone()),
    );
    monitor.management = Some(management.clone());
    // An unexpired lease from a previous process cannot authorize startup,
    // even when both route snapshots and the assigned number agree.
    let mut last = 0;
    let first_pair = reserve_pair();
    let first = first_pair.0.local_addr().unwrap();
    replace_file(&forwarding_dir, first.port(), &mut last).await;
    host.invalidate_p2p_route();
    monitor.forwarding = Some(forwarding::Reader::new(
        core.forwarded_port_source(),
        root.path(),
        1,
    ));
    let path = Arc::new(Mutex::new(snapshot.interfaces.clone()));
    path.lock().unwrap().push(emulebb_ed2k::NetworkInterface {
        name: "test-bridge".into(),
        routing_id: None,
        description: None,
        addresses: vec![emulebb_ed2k::NetworkInterfaceAddress {
            family: emulebb_ed2k::InterfaceAddressFamily::Ipv4,
            address: "172.31.5.11".into(),
        }],
        is_vpn_candidate: false,
        is_loopback: false,
        has_default_route: false,
    });
    let inventory = {
        let routes = Arc::clone(&path);
        move || {
            Ok(RouteInventory {
                interfaces: routes.lock().unwrap().clone(),
                ..Default::default()
            })
        }
    };
    let (stop, shutdown) = watch::channel(false);
    let observer = tokio::spawn(vpn_guard_monitor::run(
        Arc::clone(&core),
        monitor,
        inventory,
        Duration::from_millis(40),
        shutdown.clone(),
    ));
    wait_for(&core, |s| {
        s.forwarded_port.status == AssignmentStatus::Expired && s.endpoints.is_empty()
    })
    .await;
    assert!(management.admits(bridge, client));
    host.invalidate_p2p_route();
    assert!(!management.admits(bridge, client));
    assert!(management.admits(
        "127.0.0.1:20017".parse().unwrap(),
        "127.0.0.1:5000".parse().unwrap()
    ));
    std::fs::rename(
        forwarding_dir.join("lease.json"),
        forwarding_dir.join("withdrawn.json"),
    )
    .unwrap();
    wait_for(&core, |s| {
        s.forwarded_port.status == AssignmentStatus::Missing && s.endpoints.is_empty()
    })
    .await;
    let startup = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { automatic_startup(&core, generation, shutdown).await })
    };

    let second_pair = reserve_pair();
    let second = second_pair.0.local_addr().unwrap();
    // The first usable file points at a busy port. Switch to another
    // grant without a manual connect, restart or interface transition.
    replace_file(&forwarding_dir, second.port(), &mut last).await;
    wait_for(&core, |s| {
        s.forwarded_port.bind_conflict && s.endpoints.is_empty()
    })
    .await;
    drop(first_pair);
    replace_file(&forwarding_dir, first.port(), &mut last).await;
    active(&core, first).await;
    startup.await.unwrap();
    core.disconnect_ed2k_server().await.unwrap();

    // Leave both new sockets occupied. A partial install must not keep
    // advertising either port. A retry of the unchanged grant can recover.
    replace_file(&forwarding_dir, second.port(), &mut last).await;
    wait_for(&core, |s| {
        s.forwarded_port.bind_conflict && s.endpoints.is_empty()
    })
    .await;
    drop(second_pair);
    active(&core, second).await;
    assert!(UdpSocket::bind(first).is_ok());

    replace_file(&forwarding_dir, first.port(), &mut last).await;
    active(&core, first).await;
    path.lock().unwrap().clear();
    wait_for(&core, |s| {
        s.forwarded_port.status == AssignmentStatus::RouteUnavailable && s.endpoints.is_empty()
    })
    .await;
    assert!(core.vpn_guard_status().startup_blocked);
    *path.lock().unwrap() = vec![selected];
    wait_for(&core, |s| {
        s.forwarded_port.status == AssignmentStatus::Expired && s.endpoints.is_empty()
    })
    .await;
    last = forwarding::unix_ms();
    replace_file(&forwarding_dir, first.port(), &mut last).await;
    active(&core, first).await;

    core.disconnect_ed2k().await.unwrap();
    replace_file(&forwarding_dir, second.port(), &mut last).await;
    wait_for(&core, |s| {
        s.forwarded_port
            .port
            .is_some_and(|port| port.get() == second.port())
    })
    .await;
    assert!(!core.status().await.ed2k.running);
    assert!(core.network_diagnostics().await.endpoints.is_empty());
    let configured = core.effective_settings().await.unwrap().network.p2p;
    assert_eq!((configured.tcp_port, configured.udp_port), (20019, 20020));
    stop.send(true).unwrap();
    observer.await.unwrap();
    core.drain_persistence().await.unwrap();
}
