//! NAT reachability and port-mapping model for the eMuleBB Rust client.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
pub use emulebb_settings::product::NatBackend;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, RwLock, mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::reachability::{NatPortGrant, RuntimeReachabilityWriter};

#[path = "nat/miniupnpc.rs"]
mod miniupnpc;
#[path = "nat/pcpnatpmp.rs"]
mod pcpnatpmp;
mod preferences;
mod retry;

pub use preferences::{AutomaticPortHints, PortScopes};
pub use retry::NatRetryHistory;
use retry::reconcile_once;

pub use miniupnpc::MiniupnpcPortMappingProvider;
pub use pcpnatpmp::PcpNatPmpPortMappingProvider;

mod types {
    use std::{
        net::SocketAddr,
        time::{Duration, SystemTime},
    };

    use super::{Instant, NatBackend};
    use serde::{Deserialize, Serialize};

    /// Transport protocol for one NAT port mapping.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum TransportProtocol {
        Tcp,
        Udp,
    }

    impl TransportProtocol {
        /// Returns the protocol token expected by UPnP IGD APIs.
        #[must_use]
        pub fn as_upnp_token(self) -> &'static str {
            match self {
                Self::Tcp => "TCP",
                Self::Udp => "UDP",
            }
        }
    }

    /// Whether a port mapping is mandatory for reachability or only a best-effort preference.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum MappingExposure {
        #[default]
        Required,
        Preferred,
    }

    /// Desired local listener to expose through NAT traversal.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct MappingSpec {
        pub name: String,
        pub local_addr: SocketAddr,
        pub protocol: TransportProtocol,
        #[serde(default)]
        pub exposure: MappingExposure,
        pub preferred_external_port: Option<u16>,
    }

    /// Gateway selected by a NAT backend during discovery.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SelectedGateway {
        pub backend: NatBackend,
        pub control_url: String,
        pub local_ip: Option<String>,
        pub gateway_ip: Option<String>,
        pub external_ip: Option<String>,
    }

    /// One confirmation, bounded by both clocks. Preserve the original
    /// observation through provider work, publication and server login.
    /// Some OS monotonic clocks stop on suspend. A backward wall adjustment
    /// cannot extend the monotonic lifetime or predate this observation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MappingDeadline {
        monotonic: Instant,
        observed: SystemTime,
        expires: SystemTime,
        // Chosen once per successful PCP/NAT-PMP reply. A sibling's timer
        // must never move the next renewal of this transport.
        renewal_at: Option<Instant>,
    }

    impl MappingDeadline {
        pub(crate) fn from_confirmation(
            monotonic: Instant,
            observed: SystemTime,
            expires: SystemTime,
        ) -> Self {
            Self {
                monotonic,
                observed,
                expires,
                renewal_at: None,
            }
        }

        pub(super) fn native_grant(info: &emulebb_pcpnatpmp::MappingInfo) -> Self {
            use emulebb_pcpnatpmp::ProtocolVersion;
            use rand::RngExt;

            let mut deadline = Self::from_confirmation(
                Instant::from_std(info.expires_at),
                info.observed_wall,
                info.expires_wall,
            );
            let lifetime = info
                .expires_wall
                .duration_since(info.observed_wall)
                .unwrap_or_default();
            // RFC 6886 §3.3 and RFC 6887 §11.2. The request timestamp,
            // not the completion of the entire TCP/UDP batch, starts the lease.
            let after = match info.protocol_version {
                ProtocolVersion::NatPmpV0 => lifetime / 2,
                ProtocolVersion::PcpV1 | ProtocolVersion::PcpV2 => rand::rng()
                    .random_range(lifetime / 2..=lifetime / 2 + lifetime / 8)
                    .max(Duration::from_secs(4)),
            };
            deadline.renewal_at = deadline
                .monotonic
                .checked_sub(lifetime)
                .map(|start| start + after);
            deadline
        }

        pub(super) fn renewal_delay(self, now: Instant, wall: SystemTime) -> Option<Duration> {
            let at = self.renewal_at?;
            let advance = self.monotonic.saturating_duration_since(at);
            let wall_delay = self.remaining_at(now, wall).saturating_sub(advance);
            let lifetime = self
                .expires
                .duration_since(self.observed)
                .unwrap_or_default();
            let earliest = self
                .monotonic
                .checked_sub(lifetime)
                .map(|start| {
                    (start + Duration::from_secs(4))
                        .min(at)
                        .saturating_duration_since(now)
                })
                .unwrap_or_default();
            Some(wall_delay.max(earliest))
        }

        pub(crate) fn after(now: Instant, lifetime: Duration) -> Self {
            let observed = SystemTime::now();
            Self::from_confirmation(
                now + lifetime,
                observed,
                observed.checked_add(lifetime).unwrap_or(observed),
            )
        }

        #[cfg(test)]
        pub(super) fn wall_confirmation(self) -> (SystemTime, SystemTime) {
            (self.observed, self.expires)
        }

        pub(crate) fn remaining_at(self, now: Instant, wall: SystemTime) -> Duration {
            if wall < self.observed {
                return Duration::ZERO;
            }
            self.monotonic
                .saturating_duration_since(now)
                .min(self.expires.duration_since(wall).unwrap_or_default())
        }

        // The route monitor also samples every ten seconds. Check the wall
        // clock only for a live timer. No gateway traffic runs at this rate.
        pub(crate) fn next_check(self, now: Instant, wall: SystemTime) -> Instant {
            now + self.remaining_at(now, wall).min(Duration::from_secs(10))
        }
    }

    /// Validity of one gateway mapping confirmation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MappingLease {
        Finite(MappingDeadline),
        Permanent,
        /// The gateway reported an active entry without a lease duration.
        Unknown(MappingDeadline),
    }

    impl MappingLease {
        #[must_use]
        pub fn finite(remaining: Duration) -> Self {
            Self::Finite(MappingDeadline::after(Instant::now(), remaining))
        }

        pub(crate) fn deadline(self) -> Option<MappingDeadline> {
            match self {
                Self::Finite(deadline) | Self::Unknown(deadline) => Some(deadline),
                Self::Permanent => None,
            }
        }

        /// Original monotonic upper bound for scheduling. Actual validity
        /// additionally depends on the gateway confirmation's wall clock.
        #[must_use]
        pub fn valid_until(self) -> Option<Instant> {
            self.deadline().map(|deadline| deadline.monotonic)
        }

        pub(crate) fn is_current_at(self, now: Instant, wall: SystemTime) -> bool {
            self.deadline()
                .is_none_or(|deadline| !deadline.remaining_at(now, wall).is_zero())
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum MappingLeaseKind {
        Finite,
        Permanent,
        Unknown,
    }

    /// Gateway-confirmed external endpoint with an in-memory validity deadline.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MappedEndpoint {
        pub name: String,
        pub protocol: TransportProtocol,
        pub local_addr: SocketAddr,
        pub external_addr: SocketAddr,
        pub lease: MappingLease,
        pub backend: NatBackend,
    }

    impl MappedEndpoint {
        fn snapshot(&self, now: Instant, wall: SystemTime) -> MappedEndpointSnapshot {
            let (lease_kind, lease_expires_in_secs) = match self.lease {
                MappingLease::Finite(deadline) => {
                    let remaining = deadline.remaining_at(now, wall);
                    // Round a partial second up, as on initial publication
                    // of an integral gateway lifetime.
                    let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0);
                    (MappingLeaseKind::Finite, Some(seconds))
                }
                MappingLease::Permanent => (MappingLeaseKind::Permanent, None),
                MappingLease::Unknown(_) => (MappingLeaseKind::Unknown, None),
            };
            MappedEndpointSnapshot {
                name: self.name.clone(),
                protocol: self.protocol,
                local_addr: self.local_addr,
                external_addr: self.external_addr,
                lease_kind,
                lease_expires_in_secs,
                backend: self.backend,
            }
        }

        pub(super) fn is_current_at(&self, now: Instant) -> bool {
            self.lease.is_current_at(now, SystemTime::now())
        }
    }

    /// Current gateway mapping for diagnostics and REST.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct MappedEndpointSnapshot {
        pub name: String,
        pub protocol: TransportProtocol,
        pub local_addr: SocketAddr,
        pub external_addr: SocketAddr,
        pub lease_kind: MappingLeaseKind,
        pub lease_expires_in_secs: Option<u64>,
        pub backend: NatBackend,
    }

    /// Serializable NAT status view for diagnostics and REST surfaces.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NatStatusSnapshot {
        pub enabled: bool,
        pub gateway_discovered: bool,
        pub backend: Option<NatBackend>,
        pub protocol: Option<String>,
        pub bind_ip: Option<String>,
        pub pcp_server_ip: Option<String>,
        pub igd_ip: Option<String>,
        pub minissdpd_socket: Option<String>,
        pub ssdp_local_port: Option<u16>,
        pub external_ip_override: Option<String>,
        pub gateway: Option<SelectedGateway>,
        #[serde(default)]
        pub mappings: Vec<MappedEndpointSnapshot>,
        #[serde(default)]
        pub observed_external_addresses: Vec<String>,
        pub last_refresh_unix_secs: Option<u64>,
        pub last_error: Option<String>,
    }

    /// Mutable NAT status maintained by the runtime manager.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct NatStatus {
        pub enabled: bool,
        pub gateway_discovered: bool,
        pub backend: Option<NatBackend>,
        pub protocol: Option<String>,
        pub bind_ip: Option<String>,
        pub pcp_server_ip: Option<String>,
        pub igd_ip: Option<String>,
        pub minissdpd_socket: Option<String>,
        pub ssdp_local_port: Option<u16>,
        pub external_ip_override: Option<String>,
        pub gateway: Option<SelectedGateway>,
        pub mappings: Vec<MappedEndpoint>,
        /// Route-local gateway epoch, shared across independently renewed transports.
        pub gateway_generation: u64,
        /// Only automatic grants on a reliably identified gateway have a scope.
        pub port_scopes: super::PortScopes,
        /// Explicitly denied optional grants for the current attempt. Manager-local.
        pub refused_mappings: Vec<MappingSpec>,
        /// Optional mappings the gateway showed absent or reassigned. Manager-local.
        pub invalidated_mappings: Vec<MappingSpec>,
        pub observed_external_addresses: Vec<String>,
        pub last_refresh_unix_secs: Option<u64>,
        pub last_error: Option<String>,
    }

    impl NatStatus {
        /// Returns a detached serializable snapshot of the current NAT state.
        #[must_use]
        pub fn snapshot(&self) -> NatStatusSnapshot {
            let now = Instant::now();
            let wall = SystemTime::now();
            NatStatusSnapshot {
                enabled: self.enabled,
                gateway_discovered: self.gateway_discovered,
                backend: self.backend,
                protocol: self.protocol.clone(),
                bind_ip: self.bind_ip.clone(),
                pcp_server_ip: self.pcp_server_ip.clone(),
                igd_ip: self.igd_ip.clone(),
                minissdpd_socket: self.minissdpd_socket.clone(),
                ssdp_local_port: self.ssdp_local_port,
                external_ip_override: self.external_ip_override.clone(),
                gateway: self.gateway.clone(),
                mappings: self
                    .mappings
                    .iter()
                    .filter(|mapping| mapping.lease.is_current_at(now, wall))
                    .map(|mapping| mapping.snapshot(now, wall))
                    .collect(),
                observed_external_addresses: self.observed_external_addresses.clone(),
                last_refresh_unix_secs: self.last_refresh_unix_secs,
                last_error: self.last_error.clone(),
            }
        }
    }
}

pub use types::{
    MappedEndpoint, MappedEndpointSnapshot, MappingDeadline, MappingExposure, MappingLease,
    MappingLeaseKind, MappingSpec, NatStatus, NatStatusSnapshot, SelectedGateway,
    TransportProtocol,
};

/// NAT traversal configuration loaded from the daemon config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NatConfig {
    pub enabled: bool,
    pub require_initial_mapping: bool,
    pub backend_order: Vec<NatBackend>,
    pub bind_ip: Option<String>,
    pub pcp_server_ip: Option<String>,
    pub igd_ip: Option<String>,
    pub minissdpd_socket: Option<String>,
    pub ssdp_local_port: Option<u16>,
    pub discovery_timeout_secs: u64,
    pub lease_duration_secs: u32,
    pub renew_margin_secs: u64,
    pub external_ip_override: Option<String>,
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            require_initial_mapping: true,
            backend_order: default_nat_backend_order(),
            bind_ip: None,
            pcp_server_ip: None,
            igd_ip: None,
            minissdpd_socket: None,
            ssdp_local_port: None,
            discovery_timeout_secs: 5,
            lease_duration_secs: 3_600,
            renew_margin_secs: 300,
            external_ip_override: None,
        }
    }
}

impl NatConfig {
    /// Check backend selection and the optional PCP server address.
    pub fn validate(&self) -> Result<()> {
        if self.backend_order.is_empty()
            || self
                .backend_order
                .iter()
                .enumerate()
                .any(|(index, backend)| self.backend_order[..index].contains(backend))
        {
            bail!("network.nat.backendOrder must select distinct NAT backends");
        }
        if let Some(server_ip) = self.pcp_server_ip.as_deref() {
            server_ip.parse::<std::net::Ipv4Addr>().with_context(|| {
                format!("nat.pcpServerIp must be an IPv4 address, got {server_ip:?}")
            })?;
        }
        Ok(())
    }
}

/// Agent capability contract for runtimes that can describe NAT mappings.
#[async_trait]
pub trait NatCapableAgent: Send + Sync + 'static {
    fn nat_config(&self) -> NatConfig;
    fn nat_mappings(&self) -> Vec<MappingSpec>;
}

/// Stop new mapping attempts while letting in-flight grants drain to their owner.
#[derive(Clone, Default)]
struct MappingStop(Arc<AtomicBool>);

impl MappingStop {
    fn request(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn check(&self) -> Result<()> {
        anyhow::ensure!(!self.0.load(Ordering::Acquire), MappingStopped);
        Ok(())
    }
}

#[derive(Debug)]
struct MappingStopped;

impl std::fmt::Display for MappingStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NAT mapping stopped")
    }
}

impl std::error::Error for MappingStopped {}

/// Backend interface for UPnP/NAT-PMP-style port mapping providers.
#[async_trait]
pub trait PortMappingProvider: Send + Sync + 'static {
    fn backend(&self) -> NatBackend;

    async fn reconcile(
        &self,
        config: &NatConfig,
        mappings: &[MappingSpec],
        status: Arc<RwLock<NatStatus>>,
    ) -> Result<()>;

    /// Stop issuing new grants and renewals. Keep owned grants available for release.
    fn request_stop(&self) {}

    /// Synchronously forbid further operations on a route which ceased to be safe.
    /// Providers with native operations must also check this during cleanup.
    fn request_route_loss(&self) {}

    /// Releases grants owned by this provider instance.
    async fn release(&self, config: &NatConfig) -> Result<()>;
}

/// Callback surface for components that react to changed NAT reachability.
#[async_trait]
pub trait ReachabilityStrategy: Send + Sync + 'static {
    async fn on_nat_status_changed(&self, _status: NatStatus) {}
}

/// Reachability strategy used when no observer is configured.
#[derive(Debug, Default)]
pub struct NoopReachabilityStrategy;

#[async_trait]
impl ReachabilityStrategy for NoopReachabilityStrategy {}

/// Publishes completed gateway grants into the owning P2P runtime generation.
pub struct NatPortPublisher {
    writer: RuntimeReachabilityWriter,
    tcp_port: u16,
    udp_port: u16,
}

impl NatPortPublisher {
    #[must_use]
    pub fn new(writer: RuntimeReachabilityWriter, tcp_port: u16, udp_port: u16) -> Self {
        Self {
            writer,
            tcp_port,
            udp_port,
        }
    }
}

#[async_trait]
impl ReachabilityStrategy for NatPortPublisher {
    async fn on_nat_status_changed(&self, status: NatStatus) {
        let gateway = status
            .gateway
            .as_ref()
            .and_then(|g| g.gateway_ip.as_deref())
            .and_then(|ip| ip.parse().ok());
        let grant = |protocol, internal| {
            status
                .mappings
                .iter()
                .filter(|mapping| {
                    mapping.protocol == protocol && mapping.local_addr.port() == internal
                })
                .find_map(|mapping| {
                    NatPortGrant::from_mapping(mapping, gateway, status.gateway_generation)
                })
        };
        self.writer.publish_scoped_grants(
            grant(TransportProtocol::Tcp, self.tcp_port),
            grant(TransportProtocol::Udp, self.udp_port),
            status.gateway_generation,
            status.port_scopes,
        );
    }
}

/// Returns the default NAT provider order, with UPnP IGD first.
#[must_use]
pub fn default_nat_backend_order() -> Vec<NatBackend> {
    NatBackend::DEFAULT_ORDER.to_vec()
}

/// Returns compiled-in port mapping providers.
#[must_use]
pub fn built_in_port_mapping_providers() -> Vec<Arc<dyn PortMappingProvider>> {
    vec![
        Arc::new(PcpNatPmpPortMappingProvider::default()),
        Arc::new(MiniupnpcPortMappingProvider::default()),
    ]
}

/// Build providers with the same routing requirements as the P2P sockets.
#[must_use]
pub fn port_mapping_providers_for(
    binding: crate::networking::EgressBinding,
) -> Vec<Arc<dyn PortMappingProvider>> {
    port_mapping_providers_with_hints(binding, None)
}

/// Automatic preferences are only admissible on a direct system route.
#[must_use]
pub fn port_mapping_providers_with_hints(
    binding: crate::networking::EgressBinding,
    hints: Option<Arc<AutomaticPortHints>>,
) -> Vec<Arc<dyn PortMappingProvider>> {
    if matches!(
        binding.route,
        crate::networking::EgressRoute::DirectSystemRoute
    ) {
        return vec![
            Arc::new(PcpNatPmpPortMappingProvider::default()),
            Arc::new(MiniupnpcPortMappingProvider::with_hints(hints)),
        ];
    }
    vec![
        Arc::new(PcpNatPmpPortMappingProvider::for_binding(Some(binding))),
        Arc::new(MiniupnpcPortMappingProvider::for_strict_interface()),
    ]
}

/// Builder for one NAT manager instance.
pub struct NatManagerBuilder {
    retry_history: NatRetryHistory,
    config: NatConfig,
    mappings: Vec<MappingSpec>,
    providers: Vec<Arc<dyn PortMappingProvider>>,
    reachability: Arc<dyn ReachabilityStrategy>,
}

impl NatManagerBuilder {
    /// Creates a NAT manager builder from config.
    #[must_use]
    pub fn new(config: NatConfig) -> Self {
        Self {
            config,
            mappings: Vec::new(),
            retry_history: NatRetryHistory::default(),
            providers: Vec::new(),
            reachability: Arc::new(NoopReachabilityStrategy),
        }
    }

    /// Sets desired local mappings.
    #[must_use]
    pub fn with_mappings(mut self, mappings: Vec<MappingSpec>) -> Self {
        self.mappings = mappings;
        self
    }

    /// Adds one provider implementation.
    #[must_use]
    pub fn with_provider(mut self, provider: Arc<dyn PortMappingProvider>) -> Self {
        self.providers.push(provider);
        self
    }

    /// Adds provider implementations.
    #[must_use]
    pub fn with_providers(mut self, providers: Vec<Arc<dyn PortMappingProvider>>) -> Self {
        self.providers.extend(providers);
        self
    }

    /// Sets an observer for changed reachability status.
    #[must_use]
    pub fn with_reachability(mut self, reachability: Arc<dyn ReachabilityStrategy>) -> Self {
        self.reachability = reachability;
        self
    }

    /// Share failure history across manager replacements on this same route.
    #[must_use]
    pub fn with_retry_history(mut self, history: NatRetryHistory) -> Self {
        self.retry_history = history;
        self
    }

    /// Builds the NAT manager.
    #[must_use]
    pub fn build(self) -> NatManager {
        NatManager {
            retry_history: self.retry_history,
            retirement: Arc::default(),
            config: self.config,
            mappings: self.mappings,
            providers: self.providers,
            reachability: self.reachability,
            status: Arc::new(RwLock::new(NatStatus::default())),
            task: Mutex::new(None),
        }
    }
}

/// Runtime NAT manager shared by the ED2K server session loop.
pub struct NatManager {
    retry_history: NatRetryHistory,
    retirement: Arc<ManagerRetirement>,
    config: NatConfig,
    mappings: Vec<MappingSpec>,
    providers: Vec<Arc<dyn PortMappingProvider>>,
    reachability: Arc<dyn ReachabilityStrategy>,
    status: Arc<RwLock<NatStatus>>,
    task: Mutex<Option<ManagerTask>>,
}

impl Default for NatManager {
    fn default() -> Self {
        NatManagerBuilder::new(NatConfig::default()).build()
    }
}

impl NatManager {
    /// Starts NAT reconciliation and waits for its initial result.
    pub async fn start(&self) -> Result<()> {
        self.request_reconcile(true).await
    }

    /// Requests a reconcile from the owner task and waits for the result.
    /// Cancelling the caller leaves any submitted gateway operation owned.
    pub async fn reconcile_now(&self) -> Result<()> {
        self.request_reconcile(false).await
    }

    async fn request_reconcile(&self, initial_only: bool) -> Result<()> {
        self.config.validate()?;
        if !self.config.enabled || self.mappings.is_empty() {
            self.write_config_status().await;
            return Ok(());
        }

        let (response_tx, response_rx) = oneshot::channel();
        let mut task = self.task.lock().await;
        if self.retirement.is_requested() {
            bail!("NAT manager has stopped");
        }
        if let Some(existing) = task.as_ref() {
            if initial_only {
                return Ok(());
            }
            let refresh = existing.refresh.clone();
            drop(task);
            refresh
                .send(response_tx)
                .await
                .map_err(|_| anyhow!("NAT manager stopped before accepting refresh"))?;
        } else {
            self.write_config_status().await;
            let (refresh, requests) = mpsc::channel(1);
            let state = ManagerLoopState {
                retry_history: self.retry_history.clone(),
                retirement: Arc::clone(&self.retirement),
                config: self.config.clone(),
                mappings: self.mappings.clone(),
                providers: self.providers.clone(),
                status: Arc::clone(&self.status),
                reachability: Arc::clone(&self.reachability),
            };
            let handle = tokio::spawn(run_manager_loop(
                state,
                response_tx,
                requests,
                !initial_only,
            ));
            *task = Some(ManagerTask { handle, refresh });
            drop(task);
        }
        response_rx
            .await
            .map_err(|_| anyhow!("NAT manager stopped before reconciliation completed"))?
            .map_err(anyhow::Error::msg)
    }

    /// Retire the gateway without sending deletes via a replacement route.
    /// The caller must still drain the owner with `stop` before port reuse.
    pub fn request_route_loss(&self) {
        self.retirement.route_lost.store(true, Ordering::Release);
        for provider in &self.providers {
            provider.request_route_loss();
        }
        self.request_stop();
    }

    /// Retire an attempt that exceeded the strict startup deadline. Call
    /// `stop` afterwards to drain the provider and release any late grant.
    pub fn request_initial_timeout(&self) {
        self.retirement
            .initial_timeout
            .store(true, Ordering::Release);
        self.request_stop();
    }

    /// Requests retirement without waiting for an outstanding gateway call.
    pub fn request_stop(&self) {
        self.retirement.requested.cancel();
        for provider in &self.providers {
            provider.request_stop();
        }
    }

    /// Stops reconciliation and waits for the owner task to finish releasing its grants.
    pub async fn stop(&self) -> Result<()> {
        // WHY: aborting an async caller does not stop a native gateway request.
        // Let the owner collect its result and release grants in the same task.
        self.request_stop();
        let mut task = self.task.lock().await;
        let Some(running) = task.as_mut() else {
            return Ok(());
        };
        let result = (&mut running.handle).await;
        *task = None;
        result.context("NAT manager task failed during stop")?
    }

    /// Runs one operator-triggered reconcile and returns the resulting status.
    pub async fn refresh_now(&self) -> NatStatus {
        if let Err(error) = self.reconcile_now().await {
            debug!("NAT refresh could not complete: {error:#}");
        }
        self.status().await
    }

    /// Returns a cloned NAT status with expired confirmations omitted.
    pub async fn status(&self) -> NatStatus {
        let mut status = self.status.read().await.clone();
        let now = Instant::now();
        status.mappings.retain(|mapping| mapping.is_current_at(now));
        status
    }

    async fn write_config_status(&self) {
        let mut status = self.status.write().await;
        status.enabled = self.config.enabled;
        status.bind_ip = self.config.bind_ip.clone();
        status.pcp_server_ip = self.config.pcp_server_ip.clone();
        status.igd_ip = self.config.igd_ip.clone();
        status.minissdpd_socket = self.config.minissdpd_socket.clone();
        status.ssdp_local_port = self.config.ssdp_local_port;
        status.external_ip_override = self.config.external_ip_override.clone();
    }
}

impl Drop for NatManager {
    fn drop(&mut self) {
        // Dropping the join handle detaches the task so it can finish cleanup.
        self.request_stop();
    }
}

type ReconcileReply = oneshot::Sender<std::result::Result<(), String>>;

struct ManagerTask {
    handle: JoinHandle<Result<()>>,
    refresh: mpsc::Sender<ReconcileReply>,
}

#[derive(Default)]
struct ManagerRetirement {
    requested: CancellationToken,
    initial_timeout: AtomicBool,
    route_lost: AtomicBool,
}

impl ManagerRetirement {
    fn is_requested(&self) -> bool {
        self.requested.is_cancelled()
            || self.initial_timeout.load(Ordering::Acquire)
            || self.route_lost.load(Ordering::Acquire)
    }
}

struct ManagerLoopState {
    retry_history: NatRetryHistory,
    retirement: Arc<ManagerRetirement>,
    config: NatConfig,
    mappings: Vec<MappingSpec>,
    providers: Vec<Arc<dyn PortMappingProvider>>,
    status: Arc<RwLock<NatStatus>>,
    reachability: Arc<dyn ReachabilityStrategy>,
}

async fn run_manager_loop(
    state: ManagerLoopState,
    initial_tx: ReconcileReply,
    mut requests: mpsc::Receiver<ReconcileReply>,
    mut manual: bool,
) -> Result<()> {
    let ManagerLoopState {
        retry_history,
        retirement,
        config,
        mappings,
        providers,
        status,
        reachability,
    } = state;
    let shutdown = &retirement.requested;
    let mut consecutive_failures: u32 = 0;
    let mut response = Some(initial_tx);
    // A timed-out disconnect may still be finishing native work. Keep the
    // route's single owner through release so a late delete cannot undo the
    // next manager's grant. A replacement route has its own history.
    let mut history = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        history = retry_history.0.lock() => history,
    };

    while !retirement.is_requested() {
        info!(
            "NAT reconcile starting: bind_ip={} pcp_server_ip={} igd_ip={} backends={} mappings={}",
            option_display(config.bind_ip.as_deref(), "auto"),
            option_display(config.pcp_server_ip.as_deref(), "auto"),
            option_display(config.igd_ip.as_deref(), "auto"),
            backend_order_display(&config.backend_order),
            requested_mappings_display(&mappings)
        );
        // A failed renewal can carry authoritative evidence of a removed
        // mapping. Compare against the grants we actually advertised.
        let (previous, previous_generation) = {
            let old = status.read().await;
            (old.mappings.clone(), old.gateway_generation)
        };
        let (result, next_attempt) = reconcile_once(
            &config,
            &mappings,
            &providers,
            Arc::clone(&status),
            &retirement,
            &mut history,
            manual,
        )
        .await;
        let reply = result.as_ref().map(|_| ()).map_err(ToString::to_string);
        match result {
            Ok(()) => {
                let snapshot = status.read().await.clone();
                info!(
                    "NAT reconcile succeeded via backend {} protocol {}: external_ip={} mappings={}",
                    option_display(snapshot.backend.map(NatBackend::as_str), "unknown"),
                    option_display(snapshot.protocol.as_deref(), "unknown"),
                    observed_external_ip_display(&snapshot.observed_external_addresses),
                    mapped_endpoints_display(&snapshot.mappings)
                );
                if !retirement.is_requested() {
                    reachability.on_nat_status_changed(snapshot).await;
                }
                consecutive_failures = 0;
            }
            Err(error) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures == 1 {
                    warn!("nat mapping reconcile failed: {error:#}");
                } else {
                    debug!(
                        ?next_attempt,
                        "nat mapping reconcile failed ({consecutive_failures} consecutive): {error:#}"
                    );
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let mut guard = status.write().await;
                guard.enabled = config.enabled;
                guard.bind_ip = config.bind_ip.clone();
                guard.pcp_server_ip = config.pcp_server_ip.clone();
                guard.igd_ip = config.igd_ip.clone();
                guard.minissdpd_socket = config.minissdpd_socket.clone();
                guard.ssdp_local_port = config.ssdp_local_port;
                guard.external_ip_override = config.external_ip_override.clone();
                guard.last_error = Some(error.to_string());
                guard.last_refresh_unix_secs = Some(now);
                let changed = (guard.mappings != previous
                    || guard.gateway_generation != previous_generation)
                    .then(|| guard.clone());
                drop(guard);
                if let Some(current) = changed
                    && !retirement.is_requested()
                {
                    reachability.on_nat_status_changed(current).await;
                }
            }
        }
        if let Some(sender) = response.take() {
            let _ = sender.send(reply);
        }
        response = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            request = requests.recv() => match request {
                Some(request) => Some(request),
                None => break,
            },
            () = next_attempt.wait() => None,
        };
        manual = response.is_some();
    }

    let mut cleanup = Ok(());
    for backend in &config.backend_order {
        if retirement.route_lost.load(Ordering::Acquire) {
            break;
        }
        if let Some(provider) = providers
            .iter()
            .find(|provider| provider.backend() == *backend)
            && let Err(error) = provider.release(&config).await
        {
            warn!(%backend, %error, "could not release NAT grants");
            cleanup = Err(error);
        }
    }
    status.write().await.mappings.clear();
    cleanup
}

fn option_display(value: Option<&str>, fallback: &str) -> String {
    value.unwrap_or(fallback).to_string()
}

fn backend_order_display(backends: &[NatBackend]) -> String {
    if backends.is_empty() {
        return "none".to_string();
    }
    backends
        .iter()
        .map(|backend| backend.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn requested_mappings_display(mappings: &[MappingSpec]) -> String {
    if mappings.is_empty() {
        return "none".to_string();
    }
    mappings
        .iter()
        .map(|mapping| {
            format!(
                "{}:{}:{}",
                mapping.name,
                mapping.protocol.as_upnp_token(),
                mapping.local_addr
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn observed_external_ip_display(addresses: &[String]) -> String {
    if addresses.is_empty() {
        return "unknown".to_string();
    }
    addresses.join(",")
}

fn mapped_endpoints_display(mappings: &[MappedEndpoint]) -> String {
    if mappings.is_empty() {
        return "none".to_string();
    }
    mappings
        .iter()
        .map(|mapping| {
            format!(
                "{}:{}:{}->{}",
                mapping.name,
                mapping.protocol.as_upnp_token(),
                mapping.local_addr,
                mapping.external_addr
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests;
