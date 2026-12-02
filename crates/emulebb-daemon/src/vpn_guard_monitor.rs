use std::{sync::Arc, time::Duration};

use emulebb_core::{Ed2kNetworkConfig, EmulebbCore, vpn_guard::binding_confirmed};
use emulebb_ed2k::detect_interfaces;
use emulebb_ed2k::networking::EgressBinding;
use tokio::{sync::watch, time::MissedTickBehavior};

const VPN_GUARD_RUNTIME_MONITOR_INTERVAL: Duration = Duration::from_secs(10);

const VPN_GUARD_STARTUP_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const VPN_GUARD_VERIFIED_REPROBE_INTERVAL: Duration = Duration::from_secs(5 * 60);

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
        () = core.run_vpn_guard_p2p_revocations() => {}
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
    }
}
