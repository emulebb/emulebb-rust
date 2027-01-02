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
    // A route reset retires every grant issued through the sample's
    // millisecond. Observing Missing need not advance that clock.
    *previous = (*previous).max(forwarding::unix_ms());
    issue_lease(dir, port, previous, 120_000).await;
}

async fn issue_lease(dir: &Path, port: u16, previous: &mut u64, validity_ms: u64) {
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
        now + validity_ms
    )
    .unwrap();
    let path = dir.join("lease.json");
    // WHY: A Windows reader can briefly block the simulated provider's rename
    // (access denied or sharing violation). Retry the same staged lease so the
    // old file stays visible and the original expiry still applies.
    let mut retries = 5;
    loop {
        match tmp.persist(&path) {
            Ok(_) => break,
            Err(err)
                if cfg!(windows)
                    && retries > 0
                    && matches!(err.error.raw_os_error(), Some(5 | 32)) =>
            {
                retries -= 1;
                tmp = err.file;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => panic!("failed to publish forwarded port lease: {err}"),
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn lease_replacement_waits_for_a_reader_without_delete_sharing() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lease.json");
    std::fs::write(&path, b"previous lease").unwrap();
    let reader = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
        .unwrap();
    let mut issued = 0;
    {
        // With no previous timestamp the first suspension is the rename retry.
        let mut publish = std::pin::pin!(issue_lease(dir.path(), 20019, &mut issued, 3_000));
        assert!(futures_util::poll!(&mut publish).is_pending());
        assert_eq!(std::fs::read(&path).unwrap(), b"previous lease");
        drop(reader);
        publish.await;
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        format!(
            r#"{{"port":20019,"issuedAtUnixMs":{issued},"expiresAtUnixMs":{}}}"#,
            issued + 3_000
        )
    );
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
    // A synchronous OS inventory can stall independently of the tunnel.
    // The test controls exactly one sample and keeps the controller outside
    // the worker pool. Dropping the sender on panic also unblocks the sample.
    type Pause = (
        tokio::sync::oneshot::Sender<()>,
        std::sync::mpsc::Receiver<()>,
    );
    let pause = Arc::new(Mutex::new(None::<Pause>));
    let inventory = {
        let routes = Arc::clone(&path);
        let pause = Arc::clone(&pause);
        move || {
            let one = pause.lock().unwrap().take();
            if let Some((entered, resume)) = one {
                let _ = entered.send(());
                // This safeguard must work even if the regression blocks
                // the runtime's own timer driver.
                let _ = resume.recv_timeout(Duration::from_secs(12));
            }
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

    // Expiry cannot depend on a new successful interface inventory. Leave the
    // next refresh blocked while checking both the guard and real sockets.
    issue_lease(&forwarding_dir, first.port(), &mut last, 3_000).await;
    active(&core, first).await;
    let (entered, paused) = tokio::sync::oneshot::channel();
    let (resume, blocked) = std::sync::mpsc::channel();
    *pause.lock().unwrap() = Some((entered, blocked));
    tokio::time::timeout(Duration::from_secs(2), paused)
        .await
        .unwrap()
        .unwrap();
    assert!(forwarding::unix_ms() < last + 3_000);
    let withdrawn = tokio::time::timeout(
        Duration::from_secs(8),
        wait_for(&core, |s| {
            s.forwarded_port.status == AssignmentStatus::Expired
                && s.forwarded_port.port.is_none()
                && s.endpoints.is_empty()
        }),
    )
    .await;
    assert!(
        withdrawn.is_ok(),
        "lease expiry waited for the blocked host inventory"
    );
    assert!(core.vpn_guard_status().startup_blocked);
    // Guard withdrawal is synchronous. The listener tasks then drain in
    // the existing retirement supervisor. Require both real sockets to
    // become available together *before* releasing the stalled inventory.
    let released = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let (Ok(tcp), Ok(udp)) = (TcpListener::bind(first), UdpSocket::bind(first)) {
                break (tcp, udp);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the revoked listeners did not finish draining");
    assert!(core.connect_ed2k().await.is_err());
    drop(released);
    assert!(
        resume.send(()).is_ok(),
        "lease expiry waited for the blocked host inventory"
    );
    // Only a fresh grant can restore the same listeners.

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
