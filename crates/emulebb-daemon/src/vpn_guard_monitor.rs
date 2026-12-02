use std::{sync::Arc, time::Duration};

use emulebb_core::{Ed2kNetworkConfig, EmulebbCore, vpn_guard::binding_confirmed};
use emulebb_ed2k::detect_interfaces;
use emulebb_ed2k::networking::EgressBinding;
use tokio::{sync::watch, time::MissedTickBehavior};

const VPN_GUARD_RUNTIME_MONITOR_INTERVAL: Duration = Duration::from_secs(10);

const VPN_GUARD_STARTUP_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const VPN_GUARD_VERIFIED_REPROBE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Process exit code used when the runtime VPN Guard trips (binding lost). A distinct
/// non-zero code lets a supervisor/soak distinguish a fail-closed VPN stop from a crash.
const VPN_GUARD_BINDING_LOSS_EXIT_CODE: i32 = 3;

#[derive(Debug, Clone)]
pub(crate) struct VpnGuardRuntimeMonitor {
    binding: EgressBinding,
    bind_interface: Option<String>,
}

pub(crate) fn monitor_config(network: &Ed2kNetworkConfig) -> Option<VpnGuardRuntimeMonitor> {
    if !network.vpn_guard.mode.is_blocking() {
        return None;
    }
    network.vpn_interface_bound_runtime.as_ref()?;
    Some(VpnGuardRuntimeMonitor {
        binding: EgressBinding::new(network.bind_ip, network.egress_route.clone()),
        bind_interface: network.p2p_bind_interface.clone(),
    })
}

pub(crate) async fn run(
    core: Arc<EmulebbCore>,
    monitor: VpnGuardRuntimeMonitor,
    mut shutdown: watch::Receiver<bool>,
) {
    let verify_egress = !core.vpn_guard_status().allowed_public_ip_cidrs.is_empty();
    // WHY: a slow external probe must not delay detection of local binding loss.
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopping| *stopping) => {}
        () = check_binding(&core, &monitor) => {}
        () = refresh_egress(&core), if verify_egress => {}
    }
}

async fn refresh_egress(core: &EmulebbCore) {
    loop {
        core.run_vpn_guard_egress_probe().await;
        let interval = if core.vpn_guard_status().startup_blocked {
            VPN_GUARD_STARTUP_RETRY_INTERVAL
        } else {
            VPN_GUARD_VERIFIED_REPROBE_INTERVAL
        };
        tokio::time::sleep(interval).await;
    }
}

async fn check_binding(core: &EmulebbCore, monitor: &VpnGuardRuntimeMonitor) {
    let mut interval = tokio::time::interval(VPN_GUARD_RUNTIME_MONITOR_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let confirmed = detect_interfaces()
            .map(|interfaces| {
                binding_confirmed(
                    &monitor.binding,
                    monitor.bind_interface.as_deref(),
                    &interfaces,
                )
            })
            .unwrap_or(false);
        core.update_vpn_guard_binding(confirmed);

        let guard = core.vpn_guard_status();
        if !guard.startup_blocked {
            continue;
        }
        let status = core.status().await;
        if !(status.ed2k.connected || status.kad.running) {
            continue;
        }

        tracing::error!(
            reason = %guard.startup_block_reason,
            "VPN Guard runtime monitor: VPN binding lost — closing P2P and exiting the process (fail-closed)"
        );
        // Fail-closed on runtime VPN binding loss. Close P2P first so nothing is left in
        // flight on a non-tunnel path, then HARD-EXIT the process: keeping the daemon
        // alive (even REST-only) is not leak-proof, because a later config/interface
        // change could resume public P2P off-tunnel. This mirrors eMuleBB-MFC
        // `ExitForVpnGuardFailure` (`::ExitProcess` from the bind-loss watchdog). The
        // supervisor/soak is expected to treat this non-zero exit as a guarded stop.
        core.set_kad_running(false).await;
        let _ = core.disconnect_ed2k().await;
        std::process::exit(VPN_GUARD_BINDING_LOSS_EXIT_CODE);
    }
}
