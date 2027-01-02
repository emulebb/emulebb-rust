//! REST-facing P2P bind status derivation.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::{OnceCell, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use emulebb_ed2k::{
    InterfaceAddressFamily, NetworkInterface,
    bound_dns::{BoundDnsHandle, BoundDnsResolver, selected_interface_nameservers},
    networking::{EgressBinding, EgressRoute, detect_local_interfaces},
};
use emulebb_settings::product::NetworkHostnameLookupValues;

use crate::network_api::PeerStartupInterrupted;
use crate::{EmulebbCore, VpnGuardStatus, hostname_lookup::HostNameLookupContext, vpn_guard};

const P2P_RECOVERY_RETRY: Duration = Duration::from_secs(10);

#[derive(Default)]
struct GuardProviders {
    stun: Option<String>,
    https: Option<String>,
}

struct BoundGuardProbe {
    ticket: u64,
    shared: Arc<OnceCell<()>>,
    cancel: CancellationToken,
    binding: EgressBinding,
    dns: Option<BoundDnsHandle>,
    providers: GuardProviders,
}

/// REST-facing snapshot of the configured and resolved P2P network binding.
#[derive(Debug, Clone, Default)]
pub struct NetworkBindingStatus {
    pub tcp_port: u16,
    pub udp_port: u16,
    pub server_udp_port: Option<u16>,
    pub configured_address: String,
    pub configured_interface_id: String,
    pub configured_interface_name: String,
    pub active_configured_address: String,
    pub active_interface_id: String,
    pub active_interface_name: String,
    pub active_interface_index: u32,
    pub resolve_result: String,
}

/// Runtime binding overlaid on the immutable startup profile.
#[derive(Default)]
pub(crate) enum CurrentP2pBinding {
    #[default]
    Startup,
    Waiting,
    Admitted(Arc<crate::Ed2kNetworkConfig>),
}

impl CurrentP2pBinding {
    fn network_for(&self, binding: &EgressBinding) -> Option<&crate::Ed2kNetworkConfig> {
        match self {
            Self::Admitted(network)
                if network.bind_ip == binding.address && network.egress_route == binding.route =>
            {
                Some(network)
            }
            _ => None,
        }
    }

    pub(crate) fn dns_for(&self, binding: &EgressBinding) -> Option<BoundDnsHandle> {
        self.network_for(binding)?.ed2k.dns.clone()
    }
}

impl vpn_guard::EgressProbeState {
    fn verified_report_for(
        &self,
        binding: &EgressBinding,
    ) -> Option<&vpn_guard::EgressProbeReport> {
        let network = self.binding.network_for(binding)?;
        if self.binding_cancel.is_cancelled() || !vpn_guard::requires_probe(network) {
            return None;
        }
        self.verified_report(&network.vpn_guard)
    }

    /// Only the UDP address from a complete, admitted round may seed the
    /// runtime. The mapped port belongs to a different socket.
    pub(crate) fn verified_stun_for(
        &self,
        binding: &EgressBinding,
    ) -> Option<(std::net::Ipv4Addr, Instant)> {
        let stun = &self.verified_report_for(binding)?.stun;
        Some((stun.public_ip?, stun.observed_at?))
    }

    pub(crate) fn with_hostname_lookup(
        network: Option<&crate::Ed2kNetworkConfig>,
        hostname_lookup: NetworkHostnameLookupValues,
    ) -> Self {
        let mut state = Self::default();
        state.hostname_lookup = hostname_lookup;
        if let Some(network) = network.filter(|network| {
            !matches!(
                network.egress_route,
                EgressRoute::DirectSystemRoute | EgressRoute::UnavailableInterface
            )
        }) {
            let mut network = network.clone();
            state.assign_forward_dns(&mut network);
            state.binding = CurrentP2pBinding::Admitted(Arc::new(network));
        }
        state
    }

    fn reset_probe(
        &mut self,
        cache: &crate::hostname_lookup::HostNameLookupCache,
        network: Option<&Arc<crate::Ed2kNetworkConfig>>,
    ) {
        self.invalidate();
        cache.invalidate();
        if let Some(network) = network {
            let mut network = network.as_ref().clone();
            self.assign_forward_dns(&mut network);
            self.binding = CurrentP2pBinding::Admitted(Arc::new(network));
        }
    }

    fn assign_forward_dns(&self, network: &mut crate::Ed2kNetworkConfig) {
        network.ed2k.dns = None;
        if matches!(
            network.egress_route,
            EgressRoute::DirectSystemRoute | EgressRoute::UnavailableInterface
        ) {
            return;
        }
        let binding = EgressBinding::new(network.bind_ip, network.egress_route.clone());
        let discovered;
        let servers = if self.hostname_lookup.dns_servers.is_empty() {
            discovered = selected_interface_nameservers(&binding);
            &discovered
        } else {
            &self.hostname_lookup.dns_servers
        };
        if servers.is_empty() {
            tracing::info!(
                "selected-interface DNS unavailable; set network.hostnameLookup.dnsServers for hostname lookups"
            );
        }
        match BoundDnsResolver::new(binding, servers, &self.binding_cancel) {
            Ok(resolver) => network.ed2k.dns = Some(BoundDnsHandle::from(resolver)),
            Err(error) => tracing::warn!(%error, "selected-interface DNS unavailable"),
        }
    }
}

/// Removes its startup/runtime registration only after that generation retires.
pub(crate) struct VpnP2pRegistration {
    cancel: Arc<CancellationToken>,
    pub(crate) shutdown: Arc<AtomicBool>,
    changes: watch::Sender<vpn_guard::EgressProbeState>,
    network: Arc<crate::Ed2kNetworkConfig>,
    cache: Arc<crate::hostname_lookup::HostNameLookupCache>,
}

impl emulebb_ed2k::reachability::PublicIpObserver for VpnP2pRegistration {
    fn observed(&self, ip: std::net::Ipv4Addr) {
        let Some(reason) = vpn_guard::public_ip_block_reason(&self.network.vpn_guard, Some(ip))
        else {
            return;
        };
        // Never wait for the next inventory tick. A second, permitted address
        // cannot clear this violation or restore an old probe's approval.
        self.changes.send_if_modified(|state| {
            let Some(p2p) = state.p2p.as_ref().filter(|p2p| self.owns(&p2p.cancel)) else {
                return false;
            };
            if self.cancel.is_cancelled() {
                return false;
            }
            tracing::warn!(%reason, "VPN Guard revoked P2P after a live exit change");
            if let Some(nat) = state.route_nat.upgrade() {
                nat.request_route_loss();
            }
            p2p.revoke();
            state.reset_probe(&self.cache, Some(&self.network));
            // A persistent difference between the server and probe exits
            // must not cause a tight probe/login loop on a stable binding.
            state.retry_probe_at = Some(Instant::now() + Duration::from_secs(30));
            true
        });
    }
}

impl VpnP2pRegistration {
    pub(crate) fn owns(&self, cancel: &Arc<CancellationToken>) -> bool {
        Arc::ptr_eq(&self.cancel, cancel)
    }

    pub(crate) fn register_nat(&self, nat: &Arc<emulebb_ed2k::NatManager>) -> bool {
        let mut registered = false;
        self.changes.send_modify(|state| {
            if state.p2p.as_ref().is_some_and(|p2p| self.owns(&p2p.cancel))
                && !self.cancel.is_cancelled()
                && !state.evidence_expired()
            {
                state.route_nat = Arc::downgrade(nat);
                registered = true;
            }
        });
        registered
    }

    pub(crate) fn install_io(&self, io: vpn_guard::GuardedP2pIo) -> bool {
        self.changes.send_if_modified(|state| {
            if state.evidence_expired() {
                return false;
            }
            let Some(p2p) = state.p2p.as_mut().filter(|p2p| self.owns(&p2p.cancel)) else {
                return false;
            };
            if p2p.cancel.is_cancelled() {
                return false;
            }
            io.downloads.start();
            p2p.io = Some(io);
            true
        })
    }
}

impl Drop for VpnP2pRegistration {
    fn drop(&mut self) {
        self.changes.send_if_modified(|state| {
            if state.p2p.as_ref().is_some_and(|p2p| self.owns(&p2p.cancel)) {
                state.p2p = None;
                return true;
            }
            false
        });
    }
}

impl EmulebbCore {
    fn current_p2p_network<'a>(
        &'a self,
        state: &'a vpn_guard::EgressProbeState,
    ) -> Option<&'a Arc<crate::Ed2kNetworkConfig>> {
        match &state.binding {
            CurrentP2pBinding::Startup => self
                .ed2k_network
                .as_ref()
                .filter(|network| network.egress_route != EgressRoute::UnavailableInterface),
            CurrentP2pBinding::Waiting => None,
            CurrentP2pBinding::Admitted(network) => Some(network),
        }
    }

    /// Take one owned snapshot of the admitted P2P sockets' route and source.
    pub(crate) fn admitted_ed2k_network(&self) -> Option<Arc<crate::Ed2kNetworkConfig>> {
        self.current_p2p_network(&self.vpn_guard_egress.borrow())
            .cloned()
    }

    fn standalone_p2p_network<'a>(
        &'a self,
        state: &'a vpn_guard::EgressProbeState,
    ) -> Result<&'a Arc<crate::Ed2kNetworkConfig>, &'static str> {
        let network = self
            .current_p2p_network(state)
            .ok_or("p2p-route-unavailable")?;
        if state.standalone_p2p_cancel.is_cancelled()
            || state
                .p2p
                .as_ref()
                .is_some_and(|p2p| p2p.cancel.is_cancelled())
            || vpn_guard::status(network, self.ed2k_reachability.get(), state).startup_blocked
        {
            return Err("vpn-guard-blocked");
        }
        Ok(network)
    }

    pub(crate) fn p2p_search_dispatch_ready(&self) -> bool {
        self.standalone_p2p_network(&self.vpn_guard_egress.borrow())
            .is_ok()
    }

    /// Take the admitted source, route and guard token in one watch generation.
    pub(crate) fn standalone_p2p_egress(
        &self,
        purpose: &str,
    ) -> Result<(Arc<crate::Ed2kNetworkConfig>, CancellationToken), &'static str> {
        let (network, cancel) = {
            let state = self.vpn_guard_egress.borrow();
            let network = Arc::clone(self.standalone_p2p_network(&state)?);
            (network, state.standalone_p2p_cancel.clone())
        };
        if let Err(error) = network
            .egress_route
            .interface_index(network.bind_ip, purpose)
        {
            tracing::debug!(%purpose, %error, "standalone P2P route unavailable");
            return Err("p2p-route-unavailable");
        }
        Ok((network, cancel))
    }

    /// Read the route and its revocation fence together for an automatic attach.
    pub(super) fn automatic_startup_egress(
        &self,
    ) -> Option<(Arc<crate::Ed2kNetworkConfig>, CancellationToken)> {
        let state = self.vpn_guard_egress.borrow();
        let network = self.standalone_p2p_network(&state).ok()?;
        Some((Arc::clone(network), state.standalone_p2p_cancel.clone()))
    }

    fn invalidate_binding_probe(&self, state: &mut vpn_guard::EgressProbeState) {
        let network = self.current_p2p_network(state).cloned();
        state.reset_probe(&self.hostname_lookup_cache, network.as_ref());
    }

    pub(crate) fn hostname_lookup_context(&self) -> Option<HostNameLookupContext> {
        self.persistence_owner.check_coherent_state().ok()?;
        let state = self.vpn_guard_egress.borrow();
        state
            .hostname_lookup
            .enabled
            .then(|| HostNameLookupContext {
                dns_servers: state.hostname_lookup.dns_servers.clone(),
                network: self.current_p2p_network(&state).cloned(),
                generation: self.hostname_lookup_cache.generation(),
            })
    }

    pub(crate) fn apply_hostname_lookup_settings(
        &self,
        settings: &NetworkHostnameLookupValues,
    ) -> bool {
        self.vpn_guard_egress.send_if_modified(|state| {
            if &state.hostname_lookup == settings {
                return false;
            }
            let dns_changed = state.hostname_lookup.dns_servers != settings.dns_servers;
            state.hostname_lookup = settings.clone();
            if dns_changed
                && let Some(network) = self.current_p2p_network(state).cloned()
                && network.egress_route != EgressRoute::DirectSystemRoute
            {
                self.invalidate_binding_probe(state);
                self.revoke_guarded_p2p_if_blocked(&network, state);
            } else {
                self.hostname_lookup_cache.invalidate();
            }
            true
        })
    }

    /// Update the local bind as one generation, including its derived NAT address.
    pub fn publish_p2p_binding(
        &self,
        binding: Option<EgressBinding>,
        configured_nat_bind_ip: Option<&str>,
        vpn_confirmed: bool,
    ) {
        self.publish_observed_p2p_binding(binding, configured_nat_bind_ip, vpn_confirmed, false);
    }

    /// Replace the binding on an observed link or gateway change even if the
    /// new network assigns exactly the same local address as its predecessor.
    pub fn publish_observed_p2p_binding(
        &self,
        binding: Option<EgressBinding>,
        configured_nat_bind_ip: Option<&str>,
        vpn_confirmed: bool,
        route_changed: bool,
    ) {
        self.publish_observed_p2p_endpoints(
            binding,
            configured_nat_bind_ip,
            vpn_confirmed,
            route_changed,
            crate::AssignmentStatus::RouteUnavailable,
            None,
        );
    }

    /// Immutable for the lifetime of this daemon, like the configured ports.
    pub fn forwarded_port_source(&self) -> emulebb_settings::product::ForwardedPortSource {
        self.vpn_guard_egress.borrow().forwarded_port.source
    }

    /// The route monitor is the sole publisher. Commit the interface and any
    /// assigned peer port together. A route-only update can always revoke,
    /// but can never restore the saved listeners in external mode.
    pub fn publish_observed_p2p_endpoints(
        &self,
        binding: Option<EgressBinding>,
        configured_nat_bind_ip: Option<&str>,
        vpn_confirmed: bool,
        route_changed: bool,
        assignment: crate::AssignmentStatus,
        port: Option<std::num::NonZeroU16>,
    ) {
        use crate::AssignmentStatus;
        let Some(configured) = self.ed2k_network.as_ref() else {
            return;
        };
        let strict = configured.vpn_guard.mode.is_blocking()
            || configured.p2p_bind_ip.is_some()
            || configured
                .p2p_bind_interface
                .as_deref()
                .is_some_and(|name| !name.trim().is_empty());
        self.vpn_guard_egress.send_if_modified(|state| {
            let binding = binding.as_ref().filter(|binding| {
                !binding.address.is_unspecified()
                    && match binding.route {
                        EgressRoute::AdmittedInterface(_) => strict,
                        EgressRoute::DirectSystemRoute => !strict,
                        _ => false,
                    }
            });
            let external = state.forwarded_port.source.is_external();
            let port = port.filter(|port| {
                external
                    && binding.is_some()
                    && vpn_confirmed
                    && (assignment == AssignmentStatus::Assigned
                        || (assignment == AssignmentStatus::RefreshDelayed
                            && !route_changed
                            && state.forwarded_port.port == Some(*port)))
            });
            let binding = binding.filter(|_| !external || port.is_some());
            if external {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|elapsed| elapsed.as_secs());
                if port != state.forwarded_port.port {
                    state.forwarded_port.last_changed_at_unix_secs = now;
                    state.forwarded_port.bind_conflict = false;
                }
                if port.is_some() && assignment == AssignmentStatus::Assigned {
                    state.forwarded_port.last_confirmed_at_unix_secs = now;
                }
                state.forwarded_port.port = port;
                state.forwarded_port.status = match (assignment, port) {
                    (AssignmentStatus::Assigned, None) => AssignmentStatus::RouteUnavailable,
                    _ => assignment,
                };
            }
            let current = self.current_p2p_network(state);
            let changed = match (current, binding) {
                (Some(current), Some(binding)) => {
                    route_changed
                        || current.bind_ip != binding.address
                        || current.egress_route != binding.route
                        || port.is_some_and(|port| {
                            current.listen_port != port.get()
                                || current.kad_bind_addr.port() != port.get()
                        })
                }
                (None, None) => false,
                _ => true,
            };
            let bound_changed =
                configured
                    .vpn_interface_bound_runtime
                    .as_ref()
                    .is_some_and(|bound| {
                        bound.swap(vpn_confirmed && binding.is_some(), Ordering::SeqCst)
                            != (vpn_confirmed && binding.is_some())
                    });

            if changed {
                state.forwarded_port.bind_conflict = false;
                // Cancel native cleanup before revoking the runtime. A gateway
                // URL on the new route may identify a completely different IGD.
                if let Some(nat) = std::mem::take(&mut state.route_nat).upgrade() {
                    nat.request_route_loss();
                }
                state.nat_history = Default::default();
                state.binding = match binding {
                    None => CurrentP2pBinding::Waiting,
                    Some(binding) => {
                        let mut network = configured.as_ref().clone();
                        network.bind_ip = binding.address;
                        network.egress_route = binding.route.clone();
                        network.kad_bind_addr.set_ip(binding.address.into());
                        if let Some(port) = port {
                            network.listen_port = port.get();
                            network.ed2k.listen_port = Some(port.get());
                            network.kad_bind_addr.set_port(port.get());
                        }
                        network.nat_config.bind_ip = Some(
                            configured_nat_bind_ip
                                .map_or_else(|| binding.address.to_string(), str::to_owned),
                        );
                        CurrentP2pBinding::Admitted(Arc::new(network))
                    }
                };
                if let Some(p2p) = &state.p2p {
                    p2p.revoke();
                }
            }
            if changed || bound_changed {
                self.invalidate_binding_probe(state);
            }
            self.revoke_guarded_p2p_if_blocked(configured, state) || changed || bound_changed
        });
    }

    pub(crate) fn record_forwarded_bind_conflict(
        &self,
        network: &Arc<crate::Ed2kNetworkConfig>,
        conflict: bool,
    ) {
        self.vpn_guard_egress.send_if_modified(|state| {
            // Diagnostic only. Do not wake recovery or let an old bind result
            // overwrite a newer assignment, including an A -> B -> A rotation.
            if state.forwarded_port.source.is_external()
                && self
                    .current_p2p_network(state)
                    .is_some_and(|current| Arc::ptr_eq(current, network))
            {
                state.forwarded_port.bind_conflict = conflict;
            }
            false
        });
    }

    pub(crate) fn register_guarded_p2p(
        &self,
        network: &Arc<crate::Ed2kNetworkConfig>,
        cancel: &Arc<CancellationToken>,
    ) -> anyhow::Result<Arc<VpnP2pRegistration>> {
        // WHY: a wildcard Kad socket can answer peer UDP from a different local
        // address. Check the active generation before opening sockets or mapping
        // ports. An offline profile can still wait with an unspecified address.
        let source = network.bind_ip;
        anyhow::ensure!(
            !source.is_unspecified()
                && !source.is_multicast()
                && !source.is_broadcast()
                && network.kad_bind_addr.ip() == source,
            "shared Kad and eD2K UDP listener must use the admitted unicast IPv4 address"
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let registered = self.vpn_guard_egress.send_if_modified(|state| {
            if state.p2p.is_some()
                // Address equality cannot distinguish A -> B -> A during startup.
                || !self.current_p2p_network(state).is_some_and(|current| Arc::ptr_eq(current, network))
                || vpn_guard::status(network, self.ed2k_reachability.get(), state)
                    .startup_blocked
            {
                return false;
            }
            state.p2p = Some(vpn_guard::GuardedP2p {
                cancel: Arc::clone(cancel),
                shutdown: Arc::clone(&shutdown),
                io: None,
            });
            true
        });
        anyhow::ensure!(registered, PeerStartupInterrupted::RegistrationUnavailable);
        Ok(Arc::new(VpnP2pRegistration {
            cancel: Arc::clone(cancel),
            shutdown,
            changes: self.vpn_guard_egress.clone(),
            network: Arc::clone(network),
            cache: Arc::clone(&self.hostname_lookup_cache),
        }))
    }

    /// Replace a revoked runtime only after the current binding and guard admit it.
    pub async fn run_vpn_guard_p2p_revocations(&self) {
        let (_keep_alive, shutdown) = watch::channel(false);
        self.run_p2p_revocations_until_shutdown(shutdown).await;
    }

    /// Keep a started retirement owned through shutdown. Dropping the future
    /// mid-drain could release the registration before native work completes.
    pub async fn run_p2p_revocations_until_shutdown(&self, shutdown: watch::Receiver<bool>) {
        let recovery = self.retire_and_recover_p2p(shutdown);
        let Some(network) = self.ed2k_network.as_deref().filter(|network| {
            network.vpn_guard.mode.is_blocking()
                && !network.vpn_guard.allowed_public_ip_cidrs.is_empty()
        }) else {
            return recovery.await;
        };

        // Keep the same retirement future alive while it holds a runtime
        // lock or waits for native cleanup. A provider round cannot delay
        // this deadline, and a newer observation supersedes the old timer.
        tokio::pin!(recovery);
        let mut changes = self.vpn_guard_egress.subscribe();
        loop {
            let deadline = changes.borrow_and_update().evidence_deadline();
            if deadline.is_some_and(|at| at <= Instant::now()) {
                self.vpn_guard_egress.send_if_modified(|state| {
                    state.evidence_expired() && self.revoke_guarded_p2p_if_blocked(network, state)
                });
                continue;
            }
            tokio::select! {
                () = &mut recovery => return,
                _ = changes.changed() => {}
                () = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {}
            }
        }
    }

    async fn retire_and_recover_p2p(&self, mut shutdown: watch::Receiver<bool>) {
        let mut changes = self.vpn_guard_egress.subscribe();
        let mut recovery = None;
        let mut retry_at = Instant::now();
        loop {
            let (retiring, next_attempt) = {
                let state = changes.borrow_and_update();
                let retiring = state
                    .p2p
                    .as_ref()
                    .filter(|p2p| p2p.cancel.is_cancelled())
                    .map(|p2p| Arc::clone(&p2p.cancel));
                let route_ready = state.p2p.is_none()
                    && self.current_p2p_network(&state).is_some_and(|network| {
                        !vpn_guard::status(network, self.ed2k_reachability.get(), &state)
                            .startup_blocked
                    });
                let due = if route_ready && recovery.is_some() {
                    self.automatic_mapping_start_at(&state)
                        .map(|at| at.max(retry_at))
                } else {
                    None
                };
                (retiring, due)
            };
            if let Some(retiring) = retiring
                && let Some(previous) = self.retire_vpn_guard_runtime(&retiring).await
            {
                recovery = Some(previous);
                retry_at = Instant::now();
                continue;
            }
            if *shutdown.borrow() || shutdown.has_changed().is_err() || self.is_shutting_down() {
                return;
            }
            if next_attempt.is_some_and(|at| Instant::now() >= at)
                && let Some(previous) = recovery.as_ref()
            {
                match self.recover_peer_runtime(previous).await {
                    Ok(()) => recovery = None,
                    Err(error) => {
                        tracing::warn!(%error, "P2P route recovery deferred");
                        retry_at = Instant::now() + P2P_RECOVERY_RETRY;
                    }
                }
                continue;
            }
            tokio::select! {
                _ = shutdown.wait_for(|stopping| *stopping) => return,
                change = changes.changed() => {
                    if change.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep_until(next_attempt.unwrap_or(retry_at)), if next_attempt.is_some() => {}
            }
        }
    }

    fn revoke_guarded_p2p_if_blocked(
        &self,
        network: &crate::Ed2kNetworkConfig,
        state: &mut vpn_guard::EgressProbeState,
    ) -> bool {
        let expired = state.evidence_expired();
        if expired {
            // Cancel the old round and its joiners, even if the binding did
            // not change. Keep the route, NAT history and explicit lane stops.
            tracing::warn!("VPN Guard bound verification expired");
            self.invalidate_binding_probe(state);
        }
        let status = vpn_guard::status(network, self.ed2k_reachability.get(), state);
        if !status.startup_blocked {
            if state.standalone_p2p_cancel.is_cancelled() {
                state.standalone_p2p_cancel = CancellationToken::new();
                return true;
            }
            return false;
        }
        let standalone_revoked = !state.standalone_p2p_cancel.is_cancelled();
        state.standalone_p2p_cancel.cancel();
        if let Some(nat) = state.route_nat.upgrade() {
            nat.request_route_loss();
        }
        let runtime_revoked = state.p2p.as_ref().is_some_and(|p2p| p2p.revoke());
        let revoked = standalone_revoked || runtime_revoked;
        if revoked
            && status.egress_block_reason.is_empty()
            && vpn_guard::interface_confirmed(network)
            && !network.vpn_guard.allowed_public_ip_cidrs.is_empty()
        {
            // A live exit mismatch invalidates earlier probe approval even
            // after retiring the runtime clears its learned public address.
            tracing::warn!(reason = %status.startup_block_reason, "VPN Guard revoked P2P");
            self.invalidate_binding_probe(state);
        }
        revoked || expired
    }

    /// Resolved VPN-guard state for the REST status surfaces.
    pub fn vpn_guard_status(&self) -> VpnGuardStatus {
        let Some(network) = self.ed2k_network.as_ref() else {
            return VpnGuardStatus::off();
        };
        let state = self.vpn_guard_egress.borrow();
        let mut status = vpn_guard::status(network, self.ed2k_reachability.get(), &state);
        if state.forwarded_port.source.is_external() && state.forwarded_port.port.is_none() {
            status.startup_blocked = true;
            status.egress_verified = false;
            if state.forwarded_port.status != crate::AssignmentStatus::RouteUnavailable {
                status.startup_block_reason =
                    "Waiting for a valid externally forwarded port".into();
            }
        }
        if state
            .p2p
            .as_ref()
            .is_some_and(|p2p| p2p.cancel.is_cancelled())
        {
            status.startup_blocked = true;
            status.egress_verified = false;
            if status.startup_block_reason.is_empty() {
                status.startup_block_reason = "The previous P2P runtime is retiring".into();
            }
        }
        status
    }

    /// Wait for the guard to open before an automatic startup attempt.
    pub async fn wait_for_vpn_guard_startup(&self) {
        if self.ed2k_network.is_none() {
            return;
        }
        let mut changes = self.vpn_guard_egress.subscribe();
        loop {
            if self
                .standalone_p2p_network(&changes.borrow_and_update())
                .is_ok()
            {
                return;
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    fn automatic_mapping_start_at(&self, state: &vpn_guard::EgressProbeState) -> Option<Instant> {
        match self.current_p2p_network(state) {
            Some(network) if state.p2p.is_none() => {
                state.nat_history.automatic_start_at(&network.nat_config)
            }
            _ => Some(Instant::now()),
        }
    }

    /// A new route or a manual refresh can supersede a long cooldown.
    pub async fn wait_for_automatic_mapping(&self) {
        let mut changes = self.vpn_guard_egress.subscribe();
        loop {
            let due = self.automatic_mapping_start_at(&changes.borrow_and_update());
            if due.is_some_and(|at| at <= Instant::now()) {
                return;
            }
            tokio::select! {
                _ = changes.changed() => {}
                () = tokio::time::sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => return,
            }
        }
    }

    /// Capture the operator's eD2K stop generation before exposing control APIs.
    pub fn initial_p2p_generation(&self) -> u64 {
        self.ed2k_stop_generation.load(Ordering::Acquire)
    }

    /// Wait for an explicit disconnect to supersede automatic startup.
    pub async fn wait_for_p2p_stop(&self, generation: u64) {
        let mut changes = self.vpn_guard_egress.subscribe();
        while self.initial_p2p_generation() == generation {
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    /// Wait for a verified local binding before scheduling external guard probes.
    pub async fn wait_for_vpn_probe_binding(&self) -> Option<CancellationToken> {
        let mut changes = self.vpn_guard_egress.subscribe();
        loop {
            let binding = {
                let state = changes.borrow_and_update();
                self.current_p2p_network(&state)
                    .filter(|network| vpn_guard::interface_confirmed(network))
                    .map(|_| (state.binding_cancel.clone(), state.retry_probe_at))
            };
            if let Some((binding, retry_at)) = binding {
                if let Some(at) = retry_at.filter(|at| *at > Instant::now()) {
                    tokio::select! {
                        changed = changes.changed() => {
                            changed.ok()?;
                            continue;
                        }
                        () = tokio::time::sleep_until(at) => {}
                    }
                }
                return Some(binding);
            }
            changes.changed().await.ok()?;
        }
    }

    /// Publish a binding confirmation change and invalidate all prior evidence.
    pub fn update_vpn_guard_binding(&self, confirmed: bool) {
        let Some(network) = self.ed2k_network.as_ref() else {
            return;
        };
        let Some(binding) = network.vpn_interface_bound_runtime.as_ref() else {
            return;
        };
        self.vpn_guard_egress.send_if_modified(|state| {
            let changed = binding.swap(confirmed, Ordering::SeqCst) != confirmed;
            if changed {
                self.invalidate_binding_probe(state);
            }
            self.revoke_guarded_p2p_if_blocked(network, state) || changed
        });
    }

    #[cfg(test)]
    pub(crate) fn begin_vpn_guard_probe(&self) -> Option<u64> {
        self.begin_bound_vpn_guard_probe().map(|probe| probe.ticket)
    }

    fn begin_bound_vpn_guard_probe(&self) -> Option<BoundGuardProbe> {
        let configured = self.ed2k_network.as_deref()?;
        let mut probe = None;
        self.vpn_guard_egress.send_if_modified(|state| {
            let expired =
                state.evidence_expired() && self.revoke_guarded_p2p_if_blocked(configured, state);
            let Some(network) = self.current_p2p_network(state) else {
                return expired;
            };
            if vpn_guard::requires_probe(network) {
                let binding = EgressBinding::new(network.bind_ip, network.egress_route.clone());
                let dns = network.ed2k.dns.clone();
                let providers = state
                    .verified_report_for(&binding)
                    .map(|report| GuardProviders {
                        stun: Some(report.stun.provider.clone()),
                        https: Some(report.http.provider.clone()),
                    })
                    .unwrap_or_default();
                let (ticket, shared) = state.begin_or_join();
                probe = Some(BoundGuardProbe {
                    ticket,
                    shared,
                    cancel: state.binding_cancel.clone(),
                    binding,
                    dns,
                    providers,
                });
            }
            expired
        });
        probe
    }

    pub(crate) fn finish_vpn_guard_probe(&self, ticket: u64, report: vpn_guard::EgressProbeReport) {
        let Some(network) = self.ed2k_network.as_ref() else {
            return;
        };
        self.vpn_guard_egress.send_if_modified(|state| {
            // After a long pause the reply can race the expiry wake. Retire
            // the previous authorization before accepting any replacement.
            if state.evidence_expired() {
                return self.revoke_guarded_p2p_if_blocked(network, state);
            }
            if !state.finish(ticket, report) {
                return false;
            }
            self.revoke_guarded_p2p_if_blocked(network, state);
            true
        });
    }

    /// Run the bound dual-plane egress probe (STUN UDP + HTTPS TCP) and store the
    /// result, mirroring eMuleBB's `PublicIpProbe` gate: both legs are source-bound
    /// and egress-pinned to the tunnel interface, so the observed public IP is the
    /// real P2P egress. Called by the VPN Guard monitor (startup + runtime). No-op
    /// (records nothing) when there is no resolved bind IP to probe from.
    pub async fn run_vpn_guard_egress_probe(&self) {
        self.run_guard_probe_with(Self::observe_guard_egress).await;
    }

    async fn run_guard_probe_with<Fut>(
        &self,
        observe: impl FnOnce(
            EgressBinding,
            Option<BoundDnsHandle>,
            CancellationToken,
            GuardProviders,
        ) -> Fut,
    ) where
        Fut: Future<Output = vpn_guard::EgressProbeReport>,
    {
        let Some(probe) = self.begin_bound_vpn_guard_probe() else {
            return;
        };
        let bind_ip = probe.binding.address;
        if bind_ip.is_unspecified() || bind_ip.is_loopback() {
            return;
        }
        // WHY: separate manual probes used to supersede the monitor's pending
        // ticket. Publish once before waking joiners, including on a failed leg.
        probe
            .shared
            .get_or_init(|| async move {
                tokio::select! {
                    biased;
                    () = probe.cancel.cancelled() => {}
                    report = observe(probe.binding, probe.dns, probe.cancel.clone(), probe.providers) => {
                        self.finish_vpn_guard_probe(probe.ticket, report);
                    }
                }
            })
            .await;
    }

    async fn observe_guard_egress(
        binding: EgressBinding,
        dns: Option<BoundDnsHandle>,
        cancel: CancellationToken,
        providers: GuardProviders,
    ) -> vpn_guard::EgressProbeReport {
        let bind_ip = binding.address;
        let timeout = std::time::Duration::from_secs(6);
        tracing::info!(
            bind_ip = %bind_ip,
            "VPN Guard egress probe starting (STUN UDP and HTTPS IPv4)"
        );
        let (stun, http) = tokio::join!(
            emulebb_ed2k::public_ip_probe::stun_probe_bound_with_preference(
                binding.clone(),
                dns.as_ref(),
                timeout,
                providers.stun.as_deref()
            ),
            vpn_guard::https_probe::probe(
                &binding,
                dns.as_ref(),
                timeout,
                &cancel,
                providers.https.as_deref()
            ),
        );
        tracing::info!(
            stun_succeeded = stun.succeeded,
            stun_provider = %stun.provider,
            stun_public_ip = ?stun.public_ip,
            http_succeeded = http.succeeded,
            http_provider = %http.provider,
            http_public_ip = ?http.public_ip,
            "VPN Guard egress probe finished"
        );
        vpn_guard::EgressProbeReport { stun, http }
    }

    /// Current configured/resolved P2P binding snapshot for REST status surfaces.
    pub fn network_binding_status(&self) -> Option<NetworkBindingStatus> {
        let network = self.ed2k_network.as_ref()?;
        let configured_address = network
            .p2p_bind_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let configured_interface = network.p2p_bind_interface.clone().unwrap_or_default();
        let admitted = self.admitted_ed2k_network();
        let (active_interface_name, active_interface_index, resolve_result) =
            admitted.as_ref().map_or_else(
                || (String::new(), 0, "waiting".into()),
                |active| {
                    // Automatic binding status has no adapter to resolve.
                    let interfaces = if active.egress_route == EgressRoute::DirectSystemRoute {
                        Vec::new()
                    } else {
                        detect_local_interfaces().unwrap_or_default()
                    };
                    resolve_network_binding_snapshot(
                        &EgressBinding::new(active.bind_ip, active.egress_route.clone()),
                        network.p2p_bind_interface.as_deref(),
                        &interfaces,
                    )
                },
            );
        let active_interface_id = admitted
            .as_ref()
            .and_then(|active| match &active.egress_route {
                EgressRoute::AdmittedInterface(id) => Some(id.key().to_owned()),
                _ => None,
            })
            .unwrap_or_default();
        Some(NetworkBindingStatus {
            tcp_port: network.listen_port,
            udp_port: network.kad_bind_addr.port(),
            // Rust currently uses ephemeral bound sockets for eD2K server UDP
            // helpers, so there is no stable user-configured server UDP port.
            server_udp_port: None,
            configured_address: configured_address.clone(),
            configured_interface_id: configured_interface.clone(),
            configured_interface_name: configured_interface,
            active_configured_address: admitted
                .as_ref()
                .map_or_else(String::new, |active| active.bind_ip.to_string()),
            active_interface_id,
            active_interface_name,
            active_interface_index,
            resolve_result,
        })
    }
}

fn resolve_network_binding_snapshot(
    binding: &EgressBinding,
    bind_interface: Option<&str>,
    interfaces: &[NetworkInterface],
) -> (String, u32, String) {
    if binding.route == EgressRoute::DirectSystemRoute {
        return (String::new(), 0, "default".to_string());
    }
    if let Some(iface) = binding.interface_in(interfaces)
        && let Some(id) = iface.routing_id.as_ref()
    {
        return (iface.name.clone(), id.index(), "resolved".to_string());
    }
    let configured_interface = bind_interface
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let Some(configured_interface) = configured_interface else {
        return (String::new(), 0, "addressnotfound".to_string());
    };

    let mut matches = interfaces
        .iter()
        .filter(|iface| iface.name.trim().eq_ignore_ascii_case(configured_interface));
    let Some(iface) = matches.next() else {
        return (
            configured_interface.to_string(),
            0,
            "interfacenotfound".to_string(),
        );
    };
    if matches.next().is_some() {
        return (
            configured_interface.to_string(),
            0,
            "interfacenameambiguous".to_string(),
        );
    }

    if !iface
        .addresses
        .iter()
        .any(|address| address.family == InterfaceAddressFamily::Ipv4)
    {
        return (iface.name.clone(), 0, "interfacehasnoaddress".to_string());
    }
    let result = if iface.owns_ipv4(binding.address) {
        "addressnotfound"
    } else {
        "addressnotfoundoninterface"
    };
    (iface.name.clone(), 0, result.to_string())
}

#[cfg(test)]
mod guard_probe_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_ed2k::{NetworkInterfaceAddress, networking::InterfaceRoutingId};
    use std::{net::Ipv4Addr, sync::Arc};

    fn iface(name: &str, ip: &str) -> NetworkInterface {
        NetworkInterface {
            name: name.to_string(),
            routing_id: None,
            description: None,
            addresses: vec![NetworkInterfaceAddress {
                family: InterfaceAddressFamily::Ipv4,
                address: ip.to_string(),
            }],
            is_loopback: false,
            is_vpn_candidate: true,
            has_default_route: false,
        }
    }

    #[test]
    fn status_reports_the_admitted_interface_with_duplicate_addresses() {
        let mut tunnel = iface("hide.me", "10.0.0.2");
        let id = Arc::new(InterfaceRoutingId::new("native-id".into(), 23));
        tunnel.routing_id = Some(Arc::clone(&id));
        let (name, index, result) = resolve_network_binding_snapshot(
            &EgressBinding::new(
                "10.0.0.2".parse().unwrap(),
                EgressRoute::AdmittedInterface(id),
            ),
            Some("hide.me"),
            &[iface("ethernet", "10.0.0.2"), tunnel],
        );

        assert_eq!(name, "hide.me");
        assert_eq!(index, 23);
        assert_eq!(result, "resolved");
    }

    #[test]
    fn interface_and_ip_binding_rejects_mismatch() {
        let (name, index, result) = resolve_network_binding_snapshot(
            &EgressBinding::new(Ipv4Addr::new(192, 0, 2, 10), EgressRoute::StrictInterface),
            Some("hide.me"),
            &[iface("hide.me", "10.0.0.2")],
        );

        assert_eq!(name, "hide.me");
        assert_eq!(index, 0);
        assert_eq!(result, "addressnotfoundoninterface");
    }

    #[tokio::test]
    async fn retiring_the_binding_revokes_a_retained_dns_handle() {
        let root = crate::unique_runtime_dir("retired-dns-binding");
        let mut network = crate::tests::test_network_config_with_store(
            &root,
            Default::default(),
            Default::default(),
        );
        network.egress_route = EgressRoute::StrictInterface;
        let binding = EgressBinding::new(network.bind_ip, network.egress_route.clone());
        let mut state =
            vpn_guard::EgressProbeState::with_hostname_lookup(Some(&network), Default::default());
        let retired = state.binding.dns_for(&binding).unwrap();

        state.invalidate();
        state.assign_forward_dns(&mut network);
        let replacement = network.ed2k.dns.as_ref().unwrap();
        assert_ne!(&retired, replacement);
        assert_eq!(
            emulebb_ed2k::bound_dns::resolve_ipv4_endpoint(
                &binding,
                Some(&retired),
                "unused.invalid.",
                4661,
            )
            .await
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::Interrupted,
        );
    }

    #[test]
    fn missing_binding_reports_default() {
        let (name, index, result) = resolve_network_binding_snapshot(
            &EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::DirectSystemRoute),
            None,
            &[],
        );

        assert_eq!(name, "");
        assert_eq!(index, 0);
        assert_eq!(result, "default");
    }
}
