//! NAT reachability and port-mapping model for the eMuleBB Rust client.

use std::{
    sync::Arc,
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

pub use miniupnpc::MiniupnpcPortMappingProvider;
pub use pcpnatpmp::PcpNatPmpPortMappingProvider;

mod types {
    use std::{net::SocketAddr, time::Duration};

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

    /// Validity of one gateway mapping confirmation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MappingLease {
        Finite {
            expires_at: Instant,
        },
        Permanent,
        /// The gateway reported an active entry without a lease duration.
        Unknown {
            recheck_by: Instant,
        },
    }

    impl MappingLease {
        #[must_use]
        pub fn finite(remaining: Duration) -> Self {
            Self::Finite {
                expires_at: Instant::now() + remaining,
            }
        }

        /// Deadline after which this confirmation is no longer current.
        #[must_use]
        pub fn valid_until(self) -> Option<Instant> {
            match self {
                Self::Finite { expires_at } => Some(expires_at),
                Self::Permanent => None,
                Self::Unknown { recheck_by } => Some(recheck_by),
            }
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
        fn snapshot(&self, now: Instant) -> MappedEndpointSnapshot {
            let (lease_kind, lease_expires_in_secs) = match self.lease {
                MappingLease::Finite { expires_at } => (
                    MappingLeaseKind::Finite,
                    Some(expires_at.saturating_duration_since(now).as_secs()),
                ),
                MappingLease::Permanent => (MappingLeaseKind::Permanent, None),
                MappingLease::Unknown { .. } => (MappingLeaseKind::Unknown, None),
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
            self.lease
                .valid_until()
                .is_none_or(|deadline| now < deadline)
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
        pub observed_external_addresses: Vec<String>,
        pub last_refresh_unix_secs: Option<u64>,
        pub last_error: Option<String>,
    }

    impl NatStatus {
        /// Returns a detached serializable snapshot of the current NAT state.
        #[must_use]
        pub fn snapshot(&self) -> NatStatusSnapshot {
            let now = Instant::now();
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
                    .filter(|mapping| mapping.is_current_at(now))
                    .map(|mapping| mapping.snapshot(now))
                    .collect(),
                observed_external_addresses: self.observed_external_addresses.clone(),
                last_refresh_unix_secs: self.last_refresh_unix_secs,
                last_error: self.last_error.clone(),
            }
        }
    }
}

pub use types::{
    MappedEndpoint, MappedEndpointSnapshot, MappingExposure, MappingLease, MappingLeaseKind,
    MappingSpec, NatStatus, NatStatusSnapshot, SelectedGateway, TransportProtocol,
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
        let grant = |protocol, internal| {
            status
                .mappings
                .iter()
                .filter(|mapping| {
                    mapping.protocol == protocol && mapping.local_addr.port() == internal
                })
                .find_map(|mapping| {
                    NatPortGrant::new(mapping.external_addr.port(), mapping.lease.valid_until())
                })
        };
        self.writer.set_nat_mapped_ports(
            grant(TransportProtocol::Tcp, self.tcp_port),
            grant(TransportProtocol::Udp, self.udp_port),
        );
    }
}

/// Returns the preferred NAT providers, trying PCP/NAT-PMP before UPnP IGD.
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

/// Builder for one NAT manager instance.
pub struct NatManagerBuilder {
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

    /// Builds the NAT manager.
    #[must_use]
    pub fn build(self) -> NatManager {
        NatManager {
            config: self.config,
            mappings: self.mappings,
            providers: self.providers,
            reachability: self.reachability,
            status: Arc::new(RwLock::new(NatStatus::default())),
            task: Mutex::new(None),
            shutdown: CancellationToken::new(),
        }
    }
}

/// Runtime NAT manager shared by the ED2K server session loop.
pub struct NatManager {
    config: NatConfig,
    mappings: Vec<MappingSpec>,
    providers: Vec<Arc<dyn PortMappingProvider>>,
    reachability: Arc<dyn ReachabilityStrategy>,
    status: Arc<RwLock<NatStatus>>,
    task: Mutex<Option<ManagerTask>>,
    shutdown: CancellationToken,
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
        if self.shutdown.is_cancelled() {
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
                config: self.config.clone(),
                mappings: self.mappings.clone(),
                providers: self.providers.clone(),
                status: Arc::clone(&self.status),
                reachability: Arc::clone(&self.reachability),
                shutdown: self.shutdown.clone(),
            };
            let handle = tokio::spawn(run_manager_loop(state, response_tx, requests));
            *task = Some(ManagerTask { handle, refresh });
            drop(task);
        }
        response_rx
            .await
            .map_err(|_| anyhow!("NAT manager stopped before reconciliation completed"))?
            .map_err(anyhow::Error::msg)
    }

    /// Requests retirement without waiting for an outstanding gateway call.
    pub fn request_stop(&self) {
        self.shutdown.cancel();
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
        self.shutdown.cancel();
    }
}

type ReconcileReply = oneshot::Sender<std::result::Result<(), String>>;

struct ManagerTask {
    handle: JoinHandle<Result<()>>,
    refresh: mpsc::Sender<ReconcileReply>,
}

struct ManagerLoopState {
    config: NatConfig,
    mappings: Vec<MappingSpec>,
    providers: Vec<Arc<dyn PortMappingProvider>>,
    status: Arc<RwLock<NatStatus>>,
    reachability: Arc<dyn ReachabilityStrategy>,
    shutdown: CancellationToken,
}

async fn run_manager_loop(
    state: ManagerLoopState,
    initial_tx: ReconcileReply,
    mut requests: mpsc::Receiver<ReconcileReply>,
) -> Result<()> {
    let ManagerLoopState {
        config,
        mappings,
        providers,
        status,
        reachability,
        shutdown,
    } = state;
    let refresh_period = Duration::from_secs(
        config
            .lease_duration_secs
            .saturating_sub(u32::try_from(config.renew_margin_secs).unwrap_or(u32::MAX))
            .max(30)
            .into(),
    );

    // Failure backoff: on a point-to-point VPN with no IGD every reconcile fails;
    // a flat 30s retry would warn-spam for the whole session. Start at 30s, double
    // up to a 5-minute cap, and reset on the first success. Only the first failure
    // logs at warn (so it is visible once); subsequent failures drop to debug.
    const BACKOFF_INITIAL: Duration = Duration::from_secs(30);
    const BACKOFF_MAX: Duration = Duration::from_secs(300);
    let mut failure_backoff = BACKOFF_INITIAL;
    let mut consecutive_failures: u32 = 0;
    let mut response = Some(initial_tx);

    while !shutdown.is_cancelled() {
        info!(
            "NAT reconcile starting: bind_ip={} pcp_server_ip={} igd_ip={} backends={} mappings={}",
            option_display(config.bind_ip.as_deref(), "auto"),
            option_display(config.pcp_server_ip.as_deref(), "auto"),
            option_display(config.igd_ip.as_deref(), "auto"),
            backend_order_display(&config.backend_order),
            requested_mappings_display(&mappings)
        );
        let result = reconcile_once(
            &config,
            &mappings,
            &providers,
            Arc::clone(&status),
            &shutdown,
        )
        .await;
        let reply = result.as_ref().map(|_| ()).map_err(ToString::to_string);
        let retry_delay = match result {
            Ok(()) => {
                let snapshot = status.read().await.clone();
                info!(
                    "NAT reconcile succeeded via backend {} protocol {}: external_ip={} mappings={}",
                    option_display(snapshot.backend.map(NatBackend::as_str), "unknown"),
                    option_display(snapshot.protocol.as_deref(), "unknown"),
                    observed_external_ip_display(&snapshot.observed_external_addresses),
                    mapped_endpoints_display(&snapshot.mappings)
                );
                let now = Instant::now();
                let delay =
                    next_mapping_refresh(&config, &mappings, &snapshot, refresh_period, now);
                let mut current = snapshot;
                current
                    .mappings
                    .retain(|mapping| mapping.is_current_at(now));
                reachability.on_nat_status_changed(current).await;
                failure_backoff = BACKOFF_INITIAL;
                consecutive_failures = 0;
                delay
            }
            Err(error) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures == 1 {
                    warn!("nat mapping reconcile failed: {error:#}");
                } else {
                    debug!(
                        "nat mapping reconcile failed ({consecutive_failures} consecutive), \
                         next retry in {}s: {error:#}",
                        failure_backoff.as_secs()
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
                drop(guard);
                let delay = failure_backoff;
                failure_backoff = failure_backoff.saturating_mul(2).min(BACKOFF_MAX);
                delay
            }
        };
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
            () = tokio::time::sleep(retry_delay) => None,
        };
    }

    let mut cleanup = Ok(());
    for backend in &config.backend_order {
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

const PREFERRED_MAPPING_RETRY: Duration = Duration::from_secs(30);
const MIN_MAPPING_REFRESH_DELAY: Duration = Duration::from_millis(250);

fn next_mapping_refresh(
    config: &NatConfig,
    specs: &[MappingSpec],
    status: &NatStatus,
    refresh_period: Duration,
    now: Instant,
) -> Duration {
    let renew_margin = Duration::from_secs(config.renew_margin_secs);
    let mut delay = refresh_period;
    for mapping in &status.mappings {
        let Some(deadline) = mapping.lease.valid_until() else {
            continue;
        };
        let remaining = deadline.saturating_duration_since(now);
        // A short grant can be smaller than the configured margin.
        let margin = renew_margin.min(remaining / 2);
        delay = delay.min(remaining.saturating_sub(margin));
    }
    if specs
        .iter()
        .filter(|spec| spec.exposure == MappingExposure::Preferred)
        .any(|spec| !has_current_mapping(spec, status, now))
    {
        delay = delay.min(PREFERRED_MAPPING_RETRY);
    }
    delay.max(MIN_MAPPING_REFRESH_DELAY)
}

fn has_current_mapping(spec: &MappingSpec, status: &NatStatus, now: Instant) -> bool {
    status.mappings.iter().any(|mapping| {
        mapping.name == spec.name
            && mapping.local_addr == spec.local_addr
            && mapping.protocol == spec.protocol
            && mapping.external_addr.port() != 0
            && mapping.is_current_at(now)
    })
}

async fn reconcile_once(
    config: &NatConfig,
    mappings: &[MappingSpec],
    providers: &[Arc<dyn PortMappingProvider>],
    status: Arc<RwLock<NatStatus>>,
    shutdown: &CancellationToken,
) -> Result<()> {
    config.validate()?;
    let backend_order = &config.backend_order;
    let mut backend_errors = Vec::new();
    for backend_name in backend_order {
        if shutdown.is_cancelled() {
            bail!("NAT manager has stopped");
        }
        let Some(provider) = providers
            .iter()
            .find(|provider| provider.backend() == *backend_name)
        else {
            backend_errors.push(format!(
                "{backend_name}: backend not available in this build"
            ));
            continue;
        };

        match provider
            .reconcile(config, mappings, Arc::clone(&status))
            .await
        {
            Ok(()) => {
                let snapshot = status.read().await;
                let now = Instant::now();
                if let Some(spec) = mappings
                    .iter()
                    .filter(|spec| spec.exposure == MappingExposure::Required)
                    .find(|spec| !has_current_mapping(spec, &snapshot, now))
                {
                    backend_errors.push(format!(
                        "{backend_name}: no current grant for required mapping {}",
                        spec.name
                    ));
                } else {
                    return Ok(());
                }
            }
            Err(error) => backend_errors.push(format!("{backend_name}: {error}")),
        }
    }

    let count = backend_order.len();
    let noun = if count == 1 { "backend" } else { "backends" };
    Err(anyhow!(
        "NAT reconcile failed after {count} {noun}: {}",
        backend_errors.join("; ")
    ))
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
