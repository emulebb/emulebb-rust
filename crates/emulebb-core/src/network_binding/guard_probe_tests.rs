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
