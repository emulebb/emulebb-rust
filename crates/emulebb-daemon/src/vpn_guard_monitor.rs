use std::{collections::BTreeSet, net::Ipv4Addr, sync::Arc, time::Duration};

use crate::{bind_config::P2pBindSelection, forwarding};
use emulebb_core::AssignmentStatus;
use emulebb_core::{EmulebbCore, vpn_guard::binding_confirmed};
use emulebb_ed2k::networking::{EgressBinding, EgressRoute, RouteInventory};
use tokio::{sync::watch, time::MissedTickBehavior};

pub(crate) const BINDING_INTERVAL: Duration = Duration::from_secs(10);

const VPN_GUARD_STARTUP_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const VPN_GUARD_VERIFIED_REPROBE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Host notifications for one embedded daemon worker, including startup
/// attempts before REST readiness. A notification can revoke but never admit.
#[derive(Clone, Default)]
pub struct HostedRouteChanges(Arc<std::sync::Mutex<HostedRouteState>>);

#[derive(Default)]
struct HostedRouteState {
    revision: u64,
    core: std::sync::Weak<EmulebbCore>,
    management: Option<crate::rest_listener::ManagementAddresses>,
}

impl HostedRouteChanges {
    fn state(&self) -> std::sync::MutexGuard<'_, HostedRouteState> {
        self.0.lock().expect("hosted route state poisoned")
    }

    pub(crate) fn revision(&self) -> u64 {
        self.state().revision
    }

    /// Retire the current binding and any inventory reading still in flight.
    pub fn invalidate_p2p_route(&self) {
        self.invalidate(None);
    }

    pub(crate) fn invalidate(&self, owner: Option<&std::sync::Weak<EmulebbCore>>) {
        let mut state = self.state();
        if owner.is_some_and(|expected| !expected.ptr_eq(&state.core)) {
            return;
        }
        state.revision = state.revision.wrapping_add(1);
        if let Some(acl) = state.management.take() {
            acl.clear();
        }
        if let Some(core) = state.core.upgrade() {
            core.publish_p2p_binding(None, None, false);
        }
    }

    /// Install the weak target before startup can open any P2P sockets.
    pub(crate) fn attach(&self, core: &Arc<EmulebbCore>, sampled: u64) -> bool {
        let mut state = self.state();
        if let Some(acl) = state.management.take() {
            acl.clear();
        }
        state.core = Arc::downgrade(core);
        if sampled == state.revision {
            return true;
        }
        core.publish_p2p_binding(None, None, false);
        false
    }
}

pub(crate) struct VpnGuardRuntimeMonitor {
    selection: P2pBindSelection,
    bind_interface: Option<String>,
    nat_bind_ip: Option<String>,
    path: BTreeSet<AdapterPath>,
    routes: Option<HostedRouteChanges>,
    pub(crate) forwarding: Option<forwarding::Reader>,
    pub(crate) management: Option<crate::rest_listener::ManagementAddresses>,
}

#[derive(Debug, PartialOrd, Ord, PartialEq, Eq)]
struct AdapterPath {
    key: String,
    index: Option<u32>,
    gateways: BTreeSet<Ipv4Addr>,
}

// A direct binding only records the source address. A replacement adapter or
// router can reuse it, invalidating every old socket and port mapping.
fn selected_path(binding: &EgressBinding, inventory: &RouteInventory) -> BTreeSet<AdapterPath> {
    inventory
        .interfaces
        .iter()
        .filter(|iface| {
            iface.owns_ipv4(binding.address)
                && match &binding.route {
                    EgressRoute::DirectSystemRoute => iface.has_default_route,
                    EgressRoute::AdmittedInterface(id) => iface.routing_id.as_ref() == Some(id),
                    _ => false,
                }
        })
        .map(|iface| {
            let id = iface.routing_id.as_deref();
            let key = id.map_or(iface.name.as_str(), |id| id.key());
            AdapterPath {
                key: key.to_owned(),
                index: id.map(|id| id.index()),
                gateways: inventory.gateways.get(key).cloned().unwrap_or_default(),
            }
        })
        .collect()
}

pub(crate) fn monitor_config(
    mut selection: P2pBindSelection,
    bind_interface: Option<String>,
    nat_bind_ip: Option<String>,
    initial_binding: Option<&EgressBinding>,
    inventory: &RouteInventory,
    routes: Option<HostedRouteChanges>,
) -> VpnGuardRuntimeMonitor {
    // Never adopt the native adapter identity from a superseded sample.
    let path = initial_binding.map_or_else(BTreeSet::new, |binding| {
        selection.retain_native_selection(binding);
        selected_path(binding, inventory)
    });
    VpnGuardRuntimeMonitor {
        selection,
        bind_interface,
        nat_bind_ip,
        path,
        routes,
        forwarding: None,
        management: None,
    }
}

pub(crate) async fn run(
    core: Arc<EmulebbCore>,
    monitor: VpnGuardRuntimeMonitor,
    inventory: impl Fn() -> anyhow::Result<RouteInventory> + Send + Sync + 'static,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let guard = core.vpn_guard_status();
    let verify_egress = guard.mode.is_blocking() && !guard.allowed_public_ip_cidrs.is_empty();
    // A slow probe must not block route loss detection. Revocation owns any
    // in-progress drain, including its final Kad snapshot and gateway release.
    let recovery = core.run_p2p_revocations_until_shutdown(shutdown.clone());
    let observe = async {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopping| *stopping) => {}
            () = check_binding(&core, monitor, Arc::new(inventory), interval) => {}
            () = refresh_egress(&core), if verify_egress => {}
        }
    };
    tokio::join!(observe, recovery);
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
    inventory: Arc<impl Fn() -> anyhow::Result<RouteInventory> + Send + Sync + 'static>,
    interval: Duration,
) {
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let reader = monitor.forwarding.take();
    let mut pending: Option<std::pin::Pin<Box<_>>> = None;
    let mut lease = forwarding::Lease::default();
    let mut previous = None;
    // A file from before startup may belong to the previous tunnel.
    // Establish the cutoff on the first valid inventory as on replacement.
    let mut lost = true;
    let mut retry_at = tokio::time::Instant::now();
    let mut delay = interval;
    loop {
        let deadline = lease.deadline();
        // Keep inventory and lease expiry responsive while reading the
        // control endpoint. At most one read is outstanding.
        let completion = tokio::select! {
            biased;
            _ = ticks.tick() => None,
            () = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => None,
            result = async {
                match &mut pending {
                    Some(read) => read.await,
                    None => std::future::pending().await,
                }
            } => {
                pending = None;
                Some(result)
            }
        };
        let revision = monitor.routes.as_ref().map(HostedRouteChanges::revision);
        // Native adapter enumeration is synchronous. Keep exactly one sample
        // in flight and never let it block revocation, probing or shutdown.
        let host = Arc::clone(&inventory);
        let mut sample = tokio::task::spawn_blocking(move || host());
        let snapshot = tokio::select! {
            biased;
            () = lease.wait_for_expiry(interval) => {
                // This path only withdraws. Discard both the outstanding
                // assignment and the inventory straddling its expiry. On
                // recovery read the current route before accepting any port.
                pending = None;
                delay = interval;
                retry_at = tokio::time::Instant::now();
                core.publish_observed_p2p_endpoints(
                    None, None, false, false, AssignmentStatus::Expired, None,
                );
                let _ = sample.await;
                ticks.reset_immediately();
                continue;
            }
            result = &mut sample => result.map_err(anyhow::Error::from).and_then(|snapshot| snapshot),
        };
        let result = snapshot.as_ref().ok().and_then(|snapshot| {
            let binding = monitor.selection.admit(&snapshot.interfaces).ok()?;
            let confirmed = binding_confirmed(
                &binding,
                monitor.bind_interface.as_deref(),
                &snapshot.interfaces,
            );
            let path = selected_path(&binding, snapshot);
            Some((binding, confirmed, path))
        });
        // Inventory can overlap a host callback. Keep only the commit under
        // the same lock as revocation, including adapter identity and path.
        let mut current = monitor.routes.as_ref().map(HostedRouteChanges::state);
        if current.as_ref().map(|state| state.revision) != revision {
            continue;
        }
        // Never publish a management path from a superseded inventory.
        // Register under the same guard so a subsequent host notification
        // can synchronously withdraw it along with the P2P route.
        if let Some(acl) = &monitor.management {
            if let Some(state) = &mut current {
                state.management.get_or_insert_with(|| acl.clone());
            }
            match &snapshot {
                Ok(current) => acl.refresh(
                    &current.interfaces,
                    &monitor.selection,
                    monitor.bind_interface.as_deref(),
                ),
                Err(_) => acl.clear(),
            }
        }
        match result {
            Some((binding, confirmed, path)) => {
                monitor.selection.retain_native_selection(&binding);
                let changed = monitor.path != path;
                monitor.path = path;
                if let Some(reader) = &reader {
                    let now = tokio::time::Instant::now();
                    let wall = forwarding::unix_ms();
                    if !confirmed {
                        pending = None;
                        previous = None;
                        lost = true;
                        lease.reset(wall);
                        core.publish_p2p_binding(None, None, false);
                        continue;
                    }
                    // A new sample after every completed read fences an
                    // address change while the local control service was slow.
                    let identity = (binding.clone(), revision);
                    let replaced =
                        lost || changed || previous.as_ref().is_some_and(|old| old != &identity);
                    previous = Some(identity);
                    lost = false;
                    let expired = lease.expire(wall, now);
                    let decision = if replaced {
                        pending = None;
                        lease.reset(wall);
                        delay = interval;
                        retry_at = now;
                        Some((AssignmentStatus::Waiting, None))
                    } else if expired {
                        // An in-flight control reply may predate a suspend.
                        // Retire the old owner before admitting a new sample,
                        // even when the provider reuses the same number.
                        pending = None;
                        delay = interval;
                        retry_at = now;
                        Some((AssignmentStatus::Expired, None))
                    } else if let Some(result) = completion {
                        let decision = lease.admit(result, wall, now);
                        // Maintain prompt revalidation while leased. Back off
                        // persistent input errors when no lease remains.
                        delay = if decision.1.is_some()
                            || matches!(
                                decision.0,
                                AssignmentStatus::Missing | AssignmentStatus::Expired
                            ) {
                            interval
                        } else {
                            (delay * 2).min(Duration::from_secs(60))
                        };
                        retry_at = now + delay.saturating_sub(interval);
                        Some(decision)
                    } else {
                        None
                    };
                    if let Some((status, port)) = decision {
                        core.publish_observed_p2p_endpoints(
                            Some(binding),
                            None,
                            true,
                            replaced,
                            status,
                            port,
                        );
                    }
                    if pending.is_none()
                        && (completion.is_none() || replaced || expired)
                        && now >= retry_at
                    {
                        pending = Some(Box::pin(reader.read()));
                    }
                    continue;
                }
                core.publish_observed_p2p_binding(
                    Some(binding),
                    monitor.nat_bind_ip.as_deref(),
                    confirmed,
                    changed,
                );
            }
            None => {
                monitor.path.clear();
                pending = None;
                previous = None;
                lost = true;
                lease.reset(forwarding::unix_ms());
                core.publish_p2p_binding(None, monitor.nat_bind_ip.as_deref(), false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_ed2k::networking::InterfaceRoutingId;
    use emulebb_ed2k::{InterfaceAddressFamily, NetworkInterface, NetworkInterfaceAddress};

    #[test]
    fn only_the_selected_route_changes_the_path_with_a_reused_source() {
        let address = Ipv4Addr::new(192, 0, 2, 10);
        let adapter = |key: &str, index, ip: Ipv4Addr| NetworkInterface {
            name: key.to_owned(),
            description: None,
            routing_id: Some(Arc::new(InterfaceRoutingId::new(key.to_owned(), index))),
            is_vpn_candidate: false,
            is_loopback: false,
            has_default_route: true,
            addresses: vec![NetworkInterfaceAddress {
                family: InterfaceAddressFamily::Ipv4,
                address: ip.to_string(),
            }],
        };
        let binding = EgressBinding::new(address, EgressRoute::DirectSystemRoute);
        let mut snapshot = RouteInventory {
            interfaces: vec![
                adapter("ethernet", 4, address),
                adapter("wifi", 6, Ipv4Addr::new(198, 51, 100, 10)),
            ],
            gateways: [("ethernet".to_owned(), [Ipv4Addr::UNSPECIFIED].into())].into(),
        };
        let original = selected_path(&binding, &snapshot);
        assert_eq!(original.len(), 1);
        snapshot.interfaces.reverse();
        snapshot
            .gateways
            .insert("wifi".to_owned(), [Ipv4Addr::new(198, 51, 100, 1)].into());
        assert_eq!(selected_path(&binding, &snapshot), original);
        snapshot
            .gateways
            .insert("ethernet".to_owned(), [Ipv4Addr::new(192, 0, 2, 1)].into());
        let via_router = selected_path(&binding, &snapshot);
        assert_ne!(via_router, original);
        snapshot.interfaces[1] = adapter("ethernet", 7, address);
        assert_ne!(selected_path(&binding, &snapshot), via_router);
        snapshot.interfaces[1] = adapter("replacement", 4, address);
        assert_ne!(selected_path(&binding, &snapshot), original);
    }
}
