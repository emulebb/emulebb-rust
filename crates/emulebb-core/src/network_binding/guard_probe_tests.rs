use std::{
    net::Ipv4Addr,
    sync::{Arc, atomic::AtomicBool},
};

use emulebb_ed2k::public_ip_probe::BoundProbeResult;
use emulebb_settings::product::VpnMode;
use futures_util::poll;
use tokio::sync::oneshot;

use crate::{EmulebbCore, FileIndex, VpnGuardConfig, vpn_guard::EgressProbeReport};

fn guarded_core(mode: VpnMode, with_cidr: bool) -> EmulebbCore {
    let root = crate::unique_runtime_dir("shared-guard-probe");
    let mut network =
        crate::tests::test_network_config_with_store(&root, Default::default(), Default::default());
    network.vpn_guard = VpnGuardConfig {
        mode,
        allowed_public_ip_cidrs: if with_cidr {
            vec!["8.8.8.0/24".parse().unwrap()]
        } else {
            Vec::new()
        },
    };
    network.vpn_interface_bound_runtime = Some(Arc::new(AtomicBool::new(true)));
    EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        root.join("transfers"),
        Some(network),
    )
    .unwrap()
}

fn verified() -> EgressProbeReport {
    let leg = |last| BoundProbeResult {
        attempted: true,
        succeeded: true,
        public_ip: Some(Ipv4Addr::new(8, 8, 8, last)),
        ..Default::default()
    };
    EgressProbeReport {
        stun: leg(8),
        http: leg(9),
    }
}

fn recent_report() -> EgressProbeReport {
    let mut report = verified();
    report.stun.observed_at = Some(tokio::time::Instant::now());
    report.stun.provider = "stun.invalid:3478".to_owned();
    report.http.observed_at = Some(tokio::time::Instant::now());
    report.http.provider = "https://echo.invalid/".to_owned();
    report
}

#[tokio::test(start_paused = true)]
async fn vpn_guard_prefers_only_recent_verified_providers_on_the_current_binding() {
    let core = guarded_core(VpnMode::Block, true);
    let publish = |report| {
        let ticket = core.begin_vpn_guard_probe().unwrap();
        core.finish_vpn_guard_probe(ticket, report);
    };
    let providers = || core.begin_bound_vpn_guard_probe().unwrap().providers;
    let assert_cold = || {
        let hints = providers();
        assert!(hints.stun.is_none() && hints.https.is_none());
    };
    assert_cold();
    publish(recent_report());
    tokio::time::advance(super::GUARD_PROVIDER_MAX_AGE / 2).await;
    let hints = providers();
    assert_eq!(hints.stun.as_deref(), Some("stun.invalid:3478"));
    assert_eq!(hints.https.as_deref(), Some("https://echo.invalid/"));
    tokio::time::advance(super::GUARD_PROVIDER_MAX_AGE / 2).await;
    assert_cold();

    publish(recent_report());
    core.update_vpn_guard_binding(false);
    core.update_vpn_guard_binding(true);
    assert_cold();

    let mut blocked = recent_report();
    blocked.http.public_ip = Some(Ipv4Addr::new(8, 8, 4, 4));
    publish(blocked);
    assert!(core.vpn_guard_status().startup_blocked);
    assert_cold();
    let mut failed = recent_report();
    failed.stun.succeeded = false;
    publish(failed);
    assert_cold();
}

#[tokio::test]
async fn vpn_guard_overlapping_calls_wait_for_one_completed_observation() {
    let core = guarded_core(VpnMode::Block, true);
    let (release, wait) = oneshot::channel();
    let mut monitor = std::pin::pin!(core.run_guard_probe_with(|_, _, _, _| async {
        wait.await.unwrap();
        verified()
    }));
    assert!(poll!(&mut monitor).is_pending());
    let mut manual = std::pin::pin!(core.run_guard_probe_with(|_, _, _, _| async {
        panic!("manual overlap started a second provider round")
    }));
    assert!(poll!(&mut manual).is_pending());
    assert!(core.vpn_guard_status().startup_blocked);
    release.send(()).unwrap();
    monitor.await;
    assert!(poll!(&mut manual).is_ready());
    assert!(core.vpn_guard_status().egress_verified);

    // A later refresh must run even while the completed futures are in scope.
    core.run_guard_probe_with(|_, _, _, _| async { EgressProbeReport::default() })
        .await;
    assert!(core.vpn_guard_status().startup_blocked);
}

#[tokio::test]
async fn vpn_guard_retiring_a_binding_ends_its_round_and_all_joiners() {
    let core = guarded_core(VpnMode::Block, true);
    let mut first = std::pin::pin!(core.run_guard_probe_with(|_, _, _, _| std::future::pending()));
    let mut second = std::pin::pin!(core.run_guard_probe_with(|_, _, _, _| async {
        panic!("a retired binding cannot start a second round")
    }));
    assert!(poll!(&mut first).is_pending());
    assert!(poll!(&mut second).is_pending());
    core.update_vpn_guard_binding(false);
    core.update_vpn_guard_binding(true);
    core.run_guard_probe_with(|_, _, _, _| async { verified() })
        .await;
    assert!(poll!(&mut first).is_ready());
    assert!(poll!(&mut second).is_ready());
    assert!(core.vpn_guard_status().egress_verified);
}

#[tokio::test]
async fn vpn_guard_cancelled_initiator_allows_a_waiter_to_finish() {
    let core = guarded_core(VpnMode::Block, true);
    let mut initiating = Box::pin(core.run_guard_probe_with(|_, _, _, _| std::future::pending()));
    assert!(poll!(&mut initiating).is_pending());
    let mut waiter = std::pin::pin!(core.run_guard_probe_with(|_, _, _, _| async { verified() }));
    assert!(poll!(&mut waiter).is_pending());
    drop(initiating);
    assert!(poll!(&mut waiter).is_ready());
    assert!(core.vpn_guard_status().egress_verified);
}

#[tokio::test]
async fn vpn_guard_inactive_cidr_gate_skips_providers() {
    for (mode, with_cidr) in [(VpnMode::Off, true), (VpnMode::Block, false)] {
        let core = guarded_core(mode, with_cidr);
        core.run_guard_probe_with(|_, _, _, _| async { panic!("unexpected provider request") })
            .await;
    }
}

#[tokio::test]
async fn disallowed_live_exit_revokes_both_transports_before_the_next_inventory_tick() {
    let root = crate::unique_runtime_dir("vpn-exit-change");
    let mut network =
        crate::tests::test_network_config_with_store(&root, Default::default(), Default::default());
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.p2p_bind_ip = Some(Ipv4Addr::LOCALHOST);
    network.vpn_guard = VpnGuardConfig {
        mode: VpnMode::Block,
        allowed_public_ip_cidrs: vec!["8.8.8.0/24".parse().unwrap()],
    };
    network.vpn_interface_bound_runtime = Some(Arc::new(AtomicBool::new(true)));
    network.nat_config.enabled = false;
    network.ed2k.enable_udp_reask = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &root,
        Some(network),
    )
    .unwrap();

    for via_server in [true, false] {
        assert!(core.vpn_guard_status().startup_blocked);
        let ticket = core.begin_vpn_guard_probe().unwrap();
        core.finish_vpn_guard_probe(ticket, verified());
        core.connect_ed2k().await.unwrap();
        core.disconnect_ed2k_server().await.unwrap();
        let (_, permit) = core.standalone_p2p_egress("test").unwrap();
        let stale_probe = core.begin_vpn_guard_probe().unwrap();
        let runtime = core.ed2k_runtime.lock().await;
        let active = runtime.as_ref().unwrap();
        let writer = active.reachability.lock().writer();
        let mut session = writer.begin_server_session().unwrap();
        session.activate();
        let server = session.writer();
        let allowed = Ipv4Addr::new(8, 8, 8, 8);
        let blocked = Ipv4Addr::new(1, 1, 1, 1);
        server.set_server_public_ip(allowed);
        writer.set_fallback_public_ip(Ipv4Addr::new(8, 8, 8, 9));
        assert!(!permit.is_cancelled());
        assert!(active.dht.bind_addr().is_ok());
        if via_server {
            server.set_server_public_ip(blocked);
        } else {
            // The allowed TCP address masks UDP in the advertised snapshot.
            writer.set_fallback_public_ip(blocked);
        }
        assert!(permit.is_cancelled());
        assert!(active.shutdown.load(std::sync::atomic::Ordering::Acquire));
        assert!(active.dht.bind_addr().is_err());
        assert!(active.listener_task.as_ref().unwrap().0.is_cancelled());
        assert!(core.ed2k_reachability.get().is_none());
        assert!(!core.p2p_search_dispatch_ready());
        assert!(poll!(Box::pin(core.wait_for_vpn_probe_binding())).is_pending());
        drop(runtime);
        core.disconnect_ed2k().await.unwrap();
        core.finish_vpn_guard_probe(stale_probe, verified());
        assert!(core.vpn_guard_status().startup_blocked);
        let mut only_udp = verified();
        only_udp.http = Default::default();
        let ticket = core.begin_vpn_guard_probe().unwrap();
        core.finish_vpn_guard_probe(ticket, only_udp);
        assert!(core.vpn_guard_status().startup_blocked);
        assert!(core.standalone_p2p_egress("test").is_err());
    }
    core.drain_persistence().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn allowed_guard_exit_refresh_reaches_kad_without_waiting_for_the_stun_timer() {
    use emulebb_ed2k::networking::EgressBinding;
    use tokio::time::{Duration, advance};

    let core = guarded_core(VpnMode::Block, true);
    let publish = |report| {
        let ticket = core.begin_vpn_guard_probe().unwrap();
        core.finish_vpn_guard_probe(ticket, report);
    };
    publish(recent_report());
    let network = core.admitted_ed2k_network().unwrap();
    let binding = EgressBinding::new(network.bind_ip, network.egress_route.clone());
    let lease = core.ed2k_reachability_authority.begin_runtime();
    let probe = crate::run_ed2k_public_ip_probe(
        binding,
        core.vpn_guard_egress.subscribe(),
        core.ed2k_reachability.clone(),
        lease.writer(),
        Arc::new(AtomicBool::new(false)),
    );
    tokio::pin!(probe);
    assert!(poll!(&mut probe).is_pending());
    assert_eq!(core.observed_public_ipv4(), Some(Ipv4Addr::new(8, 8, 8, 8)));
    advance(Duration::from_secs(300)).await;
    let mut next = recent_report();
    next.stun.public_ip = Some(Ipv4Addr::new(8, 8, 8, 10));
    publish(next);
    assert!(poll!(&mut probe).is_pending());
    assert_eq!(
        core.observed_public_ipv4(),
        Some(Ipv4Addr::new(8, 8, 8, 10))
    );
    assert!(!core.ed2k_reachability.udp_port_is_peer_confirmed());
    assert!(core.vpn_guard_status().egress_verified);
    core.drain_persistence().await.unwrap();
}
