use std::{sync::Arc, time::Duration};

use crate::bind_config::P2pBindSelection;
use emulebb_core::{Ed2kNetworkConfig, EmulebbCore, vpn_guard::binding_confirmed};
use emulebb_ed2k::{
    NetworkInterface,
    networking::{EgressBinding, EgressRoute},
};
use tokio::{sync::watch, time::MissedTickBehavior};

pub(crate) const BINDING_INTERVAL: Duration = Duration::from_secs(10);

const VPN_GUARD_STARTUP_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const VPN_GUARD_VERIFIED_REPROBE_INTERVAL: Duration = Duration::from_secs(5 * 60);

pub(crate) struct VpnGuardRuntimeMonitor {
    selection: P2pBindSelection,
    bind_interface: Option<String>,
    nat_bind_ip: Option<String>,
    watch_after_admission: bool,
}

pub(crate) fn monitor_config(
    network: &Ed2kNetworkConfig,
    selection: P2pBindSelection,
    nat_bind_ip: Option<String>,
) -> Option<VpnGuardRuntimeMonitor> {
    let watch_after_admission =
        network.vpn_guard.mode.is_blocking() || !matches!(selection, P2pBindSelection::Automatic);
    if !watch_after_admission && network.egress_route != EgressRoute::UnavailableInterface {
        return None;
    }
    let mut monitor = VpnGuardRuntimeMonitor {
        selection,
        bind_interface: network.p2p_bind_interface.clone(),
        nat_bind_ip,
        watch_after_admission,
    };
    monitor.retain_native_selection(&EgressBinding::new(
        network.bind_ip,
        network.egress_route.clone(),
    ));
    Some(monitor)
}

impl VpnGuardRuntimeMonitor {
    fn retain_native_selection(&mut self, binding: &EgressBinding) {
        if let EgressRoute::AdmittedInterface(id) = &binding.route {
            self.selection = P2pBindSelection::AdmittedInterface {
                key: id.key().to_owned(),
                address: binding.address,
            };
        }
    }
}

pub(crate) async fn run(
    core: Arc<EmulebbCore>,
    monitor: VpnGuardRuntimeMonitor,
    inventory: impl Fn() -> anyhow::Result<Vec<NetworkInterface>> + Send + Sync,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let guard = core.vpn_guard_status();
    let verify_egress = guard.mode.is_blocking() && !guard.allowed_public_ip_cidrs.is_empty();
    // WHY: a slow external probe must not delay detection of local binding loss.
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopping| *stopping) => {}
        () = check_binding(&core, monitor, &inventory, interval) => {}
        () = core.run_vpn_guard_p2p_revocations() => {}
        () = refresh_egress(&core), if verify_egress => {}
    }
}

async fn refresh_egress(core: &EmulebbCore) {
    while let Some(binding) = core.wait_for_vpn_probe_binding().await {
        core.run_vpn_guard_egress_probe().await;
        let interval = if core.vpn_guard_status().startup_blocked {
            VPN_GUARD_STARTUP_RETRY_INTERVAL
        } else {
            VPN_GUARD_VERIFIED_REPROBE_INTERVAL
        };
        tokio::select! {
            () = binding.cancelled() => {}
            () = tokio::time::sleep(interval) => {}
        }
    }
}

async fn check_binding(
    core: &EmulebbCore,
    mut monitor: VpnGuardRuntimeMonitor,
    inventory: &(impl Fn() -> anyhow::Result<Vec<NetworkInterface>> + Sync),
    interval: Duration,
) {
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let result = inventory().and_then(|interfaces| {
            let binding = monitor.selection.admit(&interfaces)?;
            let confirmed =
                binding_confirmed(&binding, monitor.bind_interface.as_deref(), &interfaces);
            Ok((binding, confirmed))
        });
        match result {
            Ok((binding, confirmed)) => {
                monitor.retain_native_selection(&binding);
                core.publish_p2p_binding(Some(binding), monitor.nat_bind_ip.as_deref(), confirmed);
                if !monitor.watch_after_admission {
                    return;
                }
            }
            Err(_) => {
                core.publish_p2p_binding(None, monitor.nat_bind_ip.as_deref(), false);
            }
        }
    }
}
