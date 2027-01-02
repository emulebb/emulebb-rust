//! Measure OS process exit after real native gateway work, including runtime drop.
use super::*;
use emulebb_ed2k::{
    nat::NatBackend,
    networking::{EgressBinding, EgressRoute},
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command, Stdio},
    time::Instant,
};

mod gateway;
mod translated;

const KEY: &str = "upnp-process-shutdown-fixture-123456789";
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
// The empty local fixture has a 2s NAT allowance plus 4s for all independent
// drains and OS scheduling. Slow disk commits are never cancelled in production.
const EXIT_BUDGET: Duration = Duration::from_secs(6);
const POLL: Duration = Duration::from_millis(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "isolated child selected by run_gateway_children"]
async fn gateway_child() {
    let root = PathBuf::from(env::var_os("UPNP_EXIT_ROOT").unwrap());
    let mode = env::var("UPNP_EXIT_MODE").unwrap();
    let server: SocketAddr = env::var("UPNP_EXIT_SERVER").unwrap().parse().unwrap();
    let igd: SocketAddr = env::var("UPNP_EXIT_GATEWAY").unwrap().parse().unwrap();
    assert!(server.ip().is_loopback() && igd.ip().is_loopback());
    let mut profile = DaemonProfile::load(Some(root.join("profile"))).unwrap();
    let lease = profile.profile_lease.clone();
    let log = logging::init(profile.profile_io_dir()).unwrap();
    let store = profile.open_metadata_store().unwrap();
    if mode == "disabled" {
        edit_settings(
            &store,
            serde_json::json!({"network":{"ed2kEnabled":true,"kadEnabled":false}}),
        );
    } else if mode == "translated" {
        edit_settings(
            &store,
            serde_json::json!({"network":{
                "ed2kEnabled":true, "kadEnabled":false, "publicStun":false,
                "autoSeedDiscovery":false, "autoConnect":false
            }}),
        );
    }
    if mode == "restart" {
        assert!(
            store
                .load_servers()
                .unwrap()
                .iter()
                .any(|record| record.port == 1 && !record.enabled)
        );
    }
    profile.rest.bind_addr = Some(SocketAddr::from((LOCAL, 0)));
    profile.rest.api_key = KEY.into();
    profile.initial_shared_directory_reload = false;
    profile.ed2k.listen_port = Some(env::var("UPNP_EXIT_TCP").unwrap().parse().unwrap());
    profile.kad.listen_port = Some(env::var("UPNP_EXIT_UDP").unwrap().parse().unwrap());
    let mut network = profile
        .build_ed2k_network_config(
            &store,
            &[],
            EgressBinding::new(LOCAL, EgressRoute::DirectSystemRoute),
        )
        .unwrap();
    drop(store);
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.ed2k.enable_udp_reask = false;
    network.ed2k.server_endpoints = vec![server.to_string()];
    network.kad_bootstrap_endpoints.clear();
    network.nat_config = NatConfig {
        enabled: mode != "disabled",
        require_initial_mapping: true,
        backend_order: vec![NatBackend::Upnp],
        igd_ip: Some(igd.to_string()),
        bind_ip: Some(LOCAL.to_string()),
        ..Default::default()
    };
    // Inject only the explicit loopback network. Do not consult native routes,
    // connect automatically, bootstrap public discovery or relax a pinned interface.
    profile.ed2k.listen_port = None;
    profile.kad.listen_port = None;
    let stop = ShutdownRequest::default();
    let (ready, observed) = oneshot::channel();
    let task = tokio::spawn(run_inner(
        profile,
        Some(HostedLifecycle {
            shutdown: stop.subscribe(),
            ready,
            routes: HostedRouteChanges::default(),
        }),
        std::future::pending(),
        || Ok(RouteInventory::default()),
        Duration::from_secs(60),
        move |version, index, root, unconfigured| {
            assert!(unconfigured.is_none());
            EmulebbCore::new_with_network_progressive_catalog(version, index, root, Some(network))
        },
    ));
    let ready = observed.await.unwrap();
    let core = ready.core.upgrade().unwrap();
    if mode == "translated" {
        translated::share(&core, &root).await;
    }
    assert!(core.connect_ed2k().await.unwrap().running);
    if mode == "held" {
        core.create_server_resource(&emulebb_metadata::MetadataServerCreate {
            address: LOCAL.to_string(),
            port: 1,
            priority: "normal".into(),
            static_server: false,
            enabled: false,
        })
        .await
        .unwrap();
    }
    drop(core);
    let staged = root.join("listener.tmp");
    fs::write(&staged, ready.address.to_string()).unwrap();
    fs::rename(staged, root.join(format!("{mode}.ready"))).unwrap();
    let result = task.await.unwrap();
    #[cfg(feature = "packet-diagnostics")]
    tokio::task::spawn_blocking(emulebb_diagnostics::shutdown_writer)
        .await
        .unwrap()
        .unwrap();
    log.shutdown().await;
    drop(lease);
    result.unwrap();
    // The ordinary multi-threaded runtime must drain, including unrelated work.
}

struct Watchdog(Child);

impl Drop for Watchdog {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn request_stop(addr: SocketAddr) -> (Instant, TcpStream) {
    assert!(addr.ip().is_loopback());
    let mut socket = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let body = r#"{"confirmShutdown":true}"#;
    let start = Instant::now();
    write!(socket,"POST /api/v1/app/shutdown HTTP/1.1\r\nHost: {addr}\r\nX-API-Key: {KEY}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    (start, socket)
}

#[test]
fn upnp_process_exit_and_immediate_profile_restart() {
    run_gateway_children(&["disabled", "held", "restart"]);
}

#[test]
fn upnp_igd2_translated_peer_receives_verified_block_and_foreign_grant_survives_shutdown() {
    run_gateway_children(&["translated"]);
}

fn run_gateway_children(modes: &[&str]) {
    let scratch = env::var_os("EMULEBB_RUST_TEST_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
                .map(|root| PathBuf::from(root).join("tmp"))
                .unwrap_or_else(env::temp_dir)
                .join("emulebb-rust-tests")
        });
    assert!(scratch.is_absolute());
    fs::create_dir_all(&scratch).unwrap();
    let temporary = tempfile::Builder::new()
        .prefix("upnp-shutdown-")
        .tempdir_in(scratch)
        .unwrap();
    let root = temporary.path();
    let mut gateway = gateway::Gateway::open();
    let server = TcpListener::bind((LOCAL, 0)).unwrap();
    server.set_nonblocking(true).unwrap();
    let local = TcpListener::bind((LOCAL, 0)).unwrap();
    let tcp = local.local_addr().unwrap().port();
    let mut datagram = UdpSocket::bind((LOCAL, 0)).unwrap();
    if datagram.local_addr().unwrap().port() == tcp {
        // A shared TCP/UDP number explicitly forbids independent translation.
        datagram = UdpSocket::bind((LOCAL, 0)).unwrap();
    }
    let udp = datagram.local_addr().unwrap().port();
    let foreign = modes.contains(&"translated").then(|| {
        let listener = TcpListener::bind((LOCAL, 0)).unwrap();
        gateway.occupy(tcp, listener.local_addr().unwrap().port());
        listener
    });
    drop((local, datagram));
    let mut old_marker: Option<String> = None;
    for &mode in modes {
        let log = root.join(format!("{mode}.log"));
        let output = fs::File::create(&log).unwrap();
        gateway.entered = None;
        let mut child = Watchdog(
            Command::new(env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "tests::upnp_shutdown::gateway_child",
                    "--nocapture",
                ])
                .env("UPNP_EXIT_ROOT", root)
                .env("UPNP_EXIT_MODE", mode)
                .env("UPNP_EXIT_GATEWAY", gateway.address().to_string())
                .env("UPNP_EXIT_SERVER", server.local_addr().unwrap().to_string())
                .env("UPNP_EXIT_TCP", tcp.to_string())
                .env("UPNP_EXIT_UDP", udp.to_string())
                .env("RUST_LOG", "info")
                .env_remove("EMULEBB_RUST_LOG_DIR")
                .stdin(Stdio::null())
                .stdout(output.try_clone().unwrap())
                .stderr(output)
                .spawn()
                .unwrap(),
        );
        let ready = root.join(format!("{mode}.ready"));
        let launch = Instant::now();
        let address = loop {
            assert!(
                child.0.try_wait().unwrap().is_none() && launch.elapsed() < Duration::from_secs(30),
                "daemon {mode} did not start: {}",
                fs::read_to_string(&log).unwrap()
            );
            gateway.poll(mode, false);
            drop(server.accept());
            if let Ok(text) = fs::read_to_string(&ready)
                && let Ok(address) = text.parse()
            {
                break address;
            }
            std::thread::sleep(POLL);
        };
        if mode == "disabled" {
            assert!(gateway.grants.is_empty());
        } else if mode == "translated" {
            gateway.verify_transfer(tcp, udp);
        } else {
            assert_eq!(gateway.grants.len(), 2);
            let tcp_grant = &gateway.grants[&("TCP".into(), tcp)];
            let udp_grant = &gateway.grants[&("UDP".into(), udp)];
            assert_eq!(tcp_grant.0, tcp);
            assert_eq!(udp_grant.0, udp);
            assert_eq!(tcp_grant.1, udp_grant.1);
            if mode == "restart" {
                gateway.verify_old_socket_closed();
                assert_ne!(
                    old_marker.as_ref().unwrap(),
                    &gateway.grants[&("TCP".into(), tcp)].1
                );
                assert_eq!(gateway.deletes, 0);
            }
        }
        let (start, mut response) = request_stop(address);
        let status = loop {
            gateway.poll(mode, true);
            drop(server.accept());
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < EXIT_BUDGET,
                "daemon {mode} still alive: {}",
                fs::read_to_string(&log).unwrap()
            );
            std::thread::sleep(POLL);
        };
        let elapsed = start.elapsed();
        let trace = fs::read_to_string(&log).unwrap();
        assert!(
            status.success() && elapsed <= EXIT_BUDGET,
            "{mode} {status} {elapsed:?}: {trace}"
        );
        // The status prefix is enough. Never copy a raw HTTP response into test logs.
        let mut prefix = [0_u8; 13];
        response.read_exact(&mut prefix).unwrap();
        assert!(prefix == *b"HTTP/1.1 200 ", "expected HTTP 200 on shutdown");
        let pending = trace
            .lines()
            .find(|line| line.contains("NAT cleanup still pending at disconnect"));
        let phase = |name: &str| {
            trace
                .lines()
                .find(|line| {
                    line.contains("shutdown phase")
                        && line.contains(name)
                        && line.contains("complete")
                })
                .unwrap_or_else(|| panic!("missing {name}: {trace}"))
        };
        let drain = phase("persistence_drain");
        let network = phase("phase=\"network\"");
        let entered = gateway.entered.map(|time| time.duration_since(start));
        eprintln!(
            "UPnP {mode}: release_lookup={entered:?} cleanup_timeout={pending:?} network={network} final_drain={drain} process_exit={elapsed:?} budget={EXIT_BUDGET:?}"
        );
        assert_eq!(entered.is_some(), mode != "disabled");
        assert_eq!(pending.is_some(), mode == "held");
        assert!(trace.find(network) < trace.find(drain));
        if let Some(warning) = pending {
            assert!(trace.find(warning) < trace.find(network));
            assert!(elapsed >= Duration::from_secs(2));
            old_marker = Some(gateway.grants[&("TCP".into(), tcp)].1.clone());
            // The old grants expire. Reissue exactly the same port pair on
            // immediate restart while retaining the old withheld HTTP socket.
            gateway.grants.clear();
        }
    }
    assert_eq!(gateway.deletes, 2);
    if let Some(listener) = foreign {
        gateway.verify_only_foreign(tcp, listener.local_addr().unwrap().port());
        return;
    }
    assert!(gateway.grants.is_empty());
    let reopened = DaemonProfile::load(Some(root.join("profile"))).unwrap();
    let servers = reopened
        .open_metadata_store()
        .unwrap()
        .load_servers()
        .unwrap();
    assert!(
        servers
            .iter()
            .any(|server| server.port == 1 && !server.enabled)
    );
}
