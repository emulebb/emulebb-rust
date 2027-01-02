use super::*;
use crate::persistence_owner::DiscoverySource;

/// Periodic expiry prune cadence for shared in-memory client state, mirroring
/// eMule `CClientList::Process` `BAN_CLEANUP_TIME` = `MIN2MS(20)` (20 minutes).
const ED2K_BAN_PRUNE_INTERVAL: Duration = Duration::from_secs(20 * 60);

fn kad_ip_filter(
    ip_filter: emulebb_ed2k::ipfilter::IpFilter,
    bans: Arc<emulebb_ed2k::ban_store::BanStore>,
) -> emulebb_kad_dht::traversal::KadIpFilter {
    Arc::new(move |ip| ip_filter.is_filtered(ip) || bans.is_banned(Some(ip), None))
}

/// Isolated packet fixtures supply their own reachability evidence. Keep
/// Guard admission, its independent probes and regular builds unaffected.
fn skip_optional_stun(guarded: bool, requested: impl FnOnce() -> bool) -> bool {
    cfg!(feature = "packet-diagnostics") && !guarded && requested()
}

/// Optional discovery never supplies VPN Guard admission. When a required
/// guard check already observed the exit, also consume it for UDP reasks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StunSource {
    Off,
    GuardOnly,
    Public,
}

impl StunSource {
    fn select(public_stun: bool, guard_probes: bool) -> Self {
        match (public_stun, guard_probes) {
            (true, _) => Self::Public,
            (false, true) => Self::GuardOnly,
            (false, false) => Self::Off,
        }
    }
}

fn start_stun_mapping_sample(
    source: StunSource,
    enable_udp_reask: bool,
    diagnostics_configured: bool,
    start: impl FnOnce(),
) {
    // WHY: Comparing two destinations adds outbound traffic but yields no
    // listener reachability evidence. Gate it before spawning the task.
    if cfg!(feature = "packet-diagnostics")
        && source == StunSource::Public
        && enable_udp_reask
        && diagnostics_configured
    {
        start();
    }
}

struct Ed2kStartupCandidate {
    nat: Option<Arc<NatManager>>,
    reachability: Option<ReachabilityRuntimeLease>,
}

/// The automatic startup lost its admitted route or local address before attaching.
#[derive(Debug)]
pub struct AutomaticStartupRouteInterrupted;

impl std::fmt::Display for AutomaticStartupRouteInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("automatic P2P startup lost its route or local binding")
    }
}

impl std::error::Error for AutomaticStartupRouteInterrupted {}

/// Strict NAT startup can be retried once a provider is eligible, including
/// a fallback that never got a turn before the startup deadline.
#[derive(Debug)]
pub struct InitialMappingUnavailable(String);

impl std::fmt::Display for InitialMappingUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InitialMappingUnavailable {}

#[derive(Debug)]
pub(super) enum PeerStartupInterrupted {
    Cancelled,
    BindingUnavailable,
    GuardBlocked,
    RegistrationUnavailable,
    NoLongerAdmitted,
}

impl std::fmt::Display for PeerStartupInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "P2P startup cancelled",
            Self::BindingUnavailable => "P2P startup binding no longer available",
            Self::GuardBlocked => "P2P startup blocked by VPN Guard",
            Self::RegistrationUnavailable => {
                "P2P startup route is unavailable or blocked by VPN Guard"
            }
            Self::NoLongerAdmitted => "P2P startup no longer admitted",
        })
    }
}

impl std::error::Error for PeerStartupInterrupted {}

fn listener_bind_kind(error: &anyhow::Error) -> Option<std::io::ErrorKind> {
    match error.downcast_ref::<emulebb_kad_dht::DhtError>() {
        Some(emulebb_kad_dht::DhtError::Net(net)) => net.bind_error_kind(),
        Some(_) => None,
        None => error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
    }
}

// Windows exclusions and Unix privileged ports can deny a particular
// assignment. A new grant can recover without relaxing the route policy.
fn forwarded_bind_conflict(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        listener_bind_kind(error),
        Some(ErrorKind::AddrInUse | ErrorKind::PermissionDenied)
    )
}

// WHY: the OS can withdraw an address before the next inventory refresh.
// Only classify socket operations here. Port conflicts, configuration and
// persistence failures must remain visible to the operator.
fn startup_socket_error(error: anyhow::Error) -> anyhow::Error {
    use std::io::ErrorKind;
    if error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                ErrorKind::AddrNotAvailable
                    | ErrorKind::NetworkDown
                    | ErrorKind::NetworkUnreachable
            )
        })
    }) {
        error.context(PeerStartupInterrupted::BindingUnavailable)
    } else {
        error
    }
}

#[derive(Clone, Copy)]
enum ConnectIntent {
    Manual,
    AutomaticInitial(u64),
    AutomaticRetry(u64),
}

impl ConnectIntent {
    fn automatic_generation(self) -> Option<u64> {
        match self {
            Self::Manual => None,
            Self::AutomaticInitial(generation) | Self::AutomaticRetry(generation) => {
                Some(generation)
            }
        }
    }

    fn check_start(self, core: &EmulebbCore, generation: u64) -> Result<()> {
        // An admitted manual REST action still needs the normal closing
        // response. Automatic startup uses its cancellation outcome instead.
        if core.is_shutting_down() {
            if matches!(self, Self::Manual) {
                return Err(crate::PersistenceError::Closing.into());
            }
            return Err(PeerStartupInterrupted::Cancelled.into());
        }
        ensure!(
            core.initial_p2p_generation() == generation,
            PeerStartupInterrupted::Cancelled
        );
        Ok(())
    }
}

pub(super) struct PendingEd2kStartup {
    cancel: CancellationToken,
    nat: Option<Arc<NatManager>>,
}

struct PeerRuntimeStart {
    network: Arc<Ed2kNetworkConfig>,
    mode: Ed2kServerConnectMode,
    kad_enabled: bool,
    server_enabled: bool,
    public_stun: bool,
}

pub(super) struct PeerRuntimeRecovery {
    mode: Ed2kServerConnectMode,
    server_enabled: bool,
    stop_generation: u64,
}

impl PendingEd2kStartup {
    pub(super) fn is_active(&self) -> bool {
        !self.cancel.is_cancelled()
    }

    pub(super) fn nat(&self) -> Option<Arc<NatManager>> {
        self.is_active().then(|| self.nat.clone()).flatten()
    }
}

struct StartupRegistration<'a>(&'a parking_lot::Mutex<Option<PendingEd2kStartup>>);

impl Drop for StartupRegistration<'_> {
    fn drop(&mut self) {
        self.0.lock().take();
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(crate) enum KadStartupPhase {
    InitialNat,
    BeforeAttach,
    #[default]
    AfterAttach,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct KadStartupGate {
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
    pub phase: KadStartupPhase,
}

const P2P_LISTENER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// A pending persistence handoff may retain a DHT clone after cancelled startup.
struct PendingDhtTransport(Option<DhtNode>);

impl Drop for PendingDhtTransport {
    fn drop(&mut self) {
        if let Some(dht) = self.0.take() {
            dht.close_transport();
        }
    }
}

async fn drain_p2p_listener(listener: Option<(CancellationToken, JoinHandle<()>)>) {
    let Some((cancel, mut task)) = listener else {
        return;
    };
    cancel.cancel();
    if tokio::time::timeout(P2P_LISTENER_DRAIN_TIMEOUT, &mut task)
        .await
        .is_err()
    {
        tracing::warn!("eD2K listener exceeded its P2P shutdown deadline");
        task.abort();
        let _ = task.await;
    }
}

struct PendingNetworkTasks(Vec<JoinHandle<()>>);

struct AbortNetworkOnDrop(Vec<tokio::task::AbortHandle>);
impl Drop for AbortNetworkOnDrop {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

impl std::ops::Deref for PendingNetworkTasks {
    type Target = Vec<JoinHandle<()>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for PendingNetworkTasks {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for PendingNetworkTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

impl Ed2kStartupCandidate {
    fn new(nat: Arc<NatManager>, reachability: ReachabilityRuntimeLease) -> Self {
        Self {
            nat: Some(nat),
            reachability: Some(reachability),
        }
    }

    fn nat(&self) -> &Arc<NatManager> {
        self.nat
            .as_ref()
            .expect("ED2K startup candidate must own NAT until installation")
    }

    fn reachability_writer(&self) -> RuntimeReachabilityWriter {
        self.reachability
            .as_ref()
            .expect("ED2K startup candidate must own reachability until installation")
            .writer()
    }

    async fn stop_uninstalled(mut self) -> Result<()> {
        if let Some(reachability) = self.reachability.as_mut() {
            reachability.retire();
        }
        match self.nat.take() {
            Some(nat) => nat.stop().await,
            None => Ok(()),
        }
    }

    async fn rollback(self, startup_error: anyhow::Error) -> anyhow::Error {
        if let Err(cleanup_error) = self.stop_uninstalled().await {
            tracing::warn!(
                %cleanup_error,
                %startup_error,
                "ED2K startup rollback could not stop NAT cleanly"
            );
        }
        startup_error
    }

    fn install(mut self) -> (Arc<NatManager>, ReachabilityRuntimeLease) {
        let nat = self
            .nat
            .take()
            .expect("ED2K startup candidate must own NAT until installation");
        let reachability = self
            .reachability
            .take()
            .expect("ED2K startup candidate must own reachability until installation");
        (nat, reachability)
    }
}

async fn retire_ed2k_server_task(mut server_task: JoinHandle<()>) {
    match tokio::time::timeout(ED2K_SERVER_RETIRE_TIMEOUT, &mut server_task).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) if error.is_cancelled() => {}
        Ok(Err(error)) => {
            tracing::warn!("ED2K server supervisor failed during retirement: {error}")
        }
        Err(_) => {
            tracing::warn!(
                timeout_ms = ED2K_SERVER_RETIRE_TIMEOUT.as_millis(),
                "ED2K server supervisor exceeded retirement deadline; aborting"
            );
            server_task.abort();
            let _ = server_task.await;
        }
    }
}

/// Prune expired bans until shutdown.
async fn run_ed2k_ban_prune_loop(
    ban_store: Arc<emulebb_ed2k::ban_store::BanStore>,
    shutdown: Arc<AtomicBool>,
    interval: Duration,
) {
    run_ed2k_ban_prune_loop_with_clock(ban_store, shutdown, interval, std::time::Instant::now)
        .await;
}

async fn run_ed2k_ban_prune_loop_with_clock(
    ban_store: Arc<emulebb_ed2k::ban_store::BanStore>,
    shutdown: Arc<AtomicBool>,
    interval: Duration,
    mut now: impl FnMut() -> std::time::Instant,
) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        ban_store.prune_expired(now());
    }
}

/// The immediate Tokio tick is not a checkpoint. Wait a full interval first.
pub(super) async fn kad_checkpoint_interval() -> tokio::time::Interval {
    let mut interval = tokio::time::interval(Duration::from_secs(15 * 60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    interval
}

/// A local discovery document can be valid even when it contributes no seeds.
#[derive(Debug, Default)]
pub struct DiscoveryImportReport {
    /// Complete input records before endpoint and routing admission.
    pub records_read: usize,
    /// Committed records or, for edition 1, selected process-local hints.
    pub records_accepted: usize,
    pub bootstrap_only: bool,
}

impl EmulebbCore {
    /// Admit caller-supplied nodes without route selection or a network fetch.
    pub async fn import_kad_nodes_file(&self, data: &[u8]) -> Result<DiscoveryImportReport> {
        if data.len() > crate::NODES_DAT_MAX_BYTES {
            return Err(crate::PersistenceError::TooLarge.into());
        }
        let mut reservation = self.reserve_kad_import()?;
        let bytes = data.to_vec();
        reservation.finish_preparation()?;
        self.persistence_owner
            .owner(&self.metadata_store, &self.state)?
            .import_kad_report(bytes, DiscoverySource::LocalFile, reservation)
            .await?
            .map_err(anyhow::Error::msg)
    }

    /// Merge a local server list and honor explicit empty initialization.
    pub async fn import_server_met_file(&self, data: &[u8]) -> Result<DiscoveryImportReport> {
        self.import_server_met_document(data, DiscoverySource::LocalFile)
            .await
    }

    pub async fn import_kad_nodes_url(&self, url: &str) -> Result<bool> {
        let url = validate_url_import(url)?;
        let mut reservation = self.reserve_kad_import()?;
        let fetched = tokio::select! {
            biased;
            _ = reservation.cancelled() => return Err(crate::PersistenceError::Closing.into()),
            result = self.fetch_p2p_discovery_bytes(&url, crate::NODES_DAT_MAX_BYTES, Duration::from_secs(30), crate::DiscoveryUrlPolicy::OperatorImport) => result,
        };
        match fetched {
            Ok(bytes) => {
                reservation.finish_preparation()?;
                let accepted = self
                    .import_kad_nodes_owned(bytes, false, reservation)
                    .await?;
                anyhow::ensure!(accepted != 0, "nodes.dat contains no usable records");
                Ok(true)
            }
            Err(error) => {
                tracing::warn!("nodes.dat import fetch failed: {error:#}");
                Ok(false)
            }
        }
    }

    /// Reserve bounded discovery ingress before collecting a response body.
    fn reserve_kad_import(&self) -> Result<crate::persistence_owner::DiscoveryImportReservation> {
        Ok(self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?
            .reserve_discovery_ingress(crate::NODES_DAT_MAX_BYTES)?)
    }

    /// Merge ordinary `nodes.dat` contacts into durable routing or replace the
    /// process-local bootstrap hints from an edition-1 archive.
    pub async fn import_kad_nodes_bytes(&self, data: Vec<u8>) -> Result<usize> {
        let mut reservation = self.reserve_kad_import()?;
        reservation.finish_preparation()?;
        self.import_kad_nodes_owned(data, false, reservation).await
    }

    /// Whether fresh-profile Kad discovery still needs its initial import.
    pub async fn kad_discovery_pending(&self) -> Result<bool> {
        let snapshot = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?
            .load_kad()
            .await?;
        Ok(snapshot.snapshot().initialization
            == emulebb_metadata::DiscoveryInitializationStatus::Pending)
    }

    /// Fetch and import the trusted first-run source only while Kad is pending.
    pub async fn initialize_kad_discovery_url(&self, url: &str) -> Result<usize> {
        if !self.kad_discovery_pending().await? {
            return Ok(0);
        }
        let mut reservation = self.reserve_kad_import()?;
        let fetched = tokio::select! {
            biased;
            _ = reservation.cancelled() => return Err(crate::PersistenceError::Closing.into()),
            result = self.fetch_p2p_discovery_bytes(url, crate::NODES_DAT_MAX_BYTES, Duration::from_secs(10), crate::DiscoveryUrlPolicy::TrustedBootstrap) => result,
        }?;
        reservation.finish_preparation()?;
        self.import_kad_nodes_owned(fetched, true, reservation)
            .await
    }

    async fn import_kad_nodes_owned(
        &self,
        data: Vec<u8>,
        pending_only: bool,
        reservation: crate::persistence_owner::DiscoveryImportReservation,
    ) -> Result<usize> {
        self.persistence_owner
            .owner(&self.metadata_store, &self.state)?
            .import_kad_owned(data, pending_only, reservation)
            .await?
            .map_err(anyhow::Error::msg)
    }

    /// Whether the server list has yet to be initialized for this profile.
    pub fn server_discovery_pending(&self) -> Result<bool> {
        use emulebb_metadata::{DiscoveryDomain, DiscoveryInitializationStatus};

        Ok(self
            .metadata_store
            .discovery_initialization_status(DiscoveryDomain::Servers)?
            == DiscoveryInitializationStatus::Pending)
    }

    /// Import one trusted first-run document through the live server-list owner.
    /// Commit only while the domain is pending, including after a slow fetch.
    pub async fn initialize_server_discovery(
        &self,
        fetch: impl std::future::Future<Output = Result<Vec<u8>>>,
    ) -> Result<usize> {
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        let mut reservation = owner.reserve_discovery_ingress(crate::SERVER_MET_MAX_BYTES)?;
        let bytes = tokio::select! {
            biased;
            _ = reservation.cancelled() => return Err(crate::PersistenceError::Closing.into()),
            result = fetch => result,
        }?;
        reservation.finish_preparation()?;
        owner
            .import_server_met_owned(
                bytes,
                DiscoverySource::FirstRun,
                reservation,
                crate::server_list::ServerPlanPublisher::new(self),
            )
            .await?
            .map(|report| report.records_accepted)
            .map_err(anyhow::Error::msg)
    }

    pub async fn import_server_met_url(&self, url: &str) -> Result<bool> {
        let url = validate_url_import(url)?;
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        let mut reservation = owner.reserve_discovery_ingress(crate::SERVER_MET_MAX_BYTES)?;
        let fetched = tokio::select! {
            biased;
            _ = reservation.cancelled() => return Err(crate::PersistenceError::Closing.into()),
            result = self.fetch_p2p_discovery_bytes(&url, crate::SERVER_MET_MAX_BYTES, Duration::from_secs(30), crate::DiscoveryUrlPolicy::OperatorImport) => result,
        };
        match fetched {
            Ok(bytes) => {
                reservation.finish_preparation()?;
                owner
                    .import_server_met_owned(
                        bytes,
                        DiscoverySource::Import,
                        reservation,
                        crate::server_list::ServerPlanPublisher::new(self),
                    )
                    .await?
                    .map_err(anyhow::Error::msg)?;
                Ok(true)
            }
            Err(error) => {
                tracing::warn!(%error, "server.met import fetch failed");
                Ok(false)
            }
        }
    }

    /// Import one bounded document through retained parse/commit/publication.
    pub async fn import_server_met_bytes(&self, data: &[u8]) -> Result<usize> {
        Ok(self
            .import_server_met_document(data, DiscoverySource::Import)
            .await?
            .records_accepted)
    }

    async fn import_server_met_document(
        &self,
        data: &[u8],
        source: DiscoverySource,
    ) -> Result<DiscoveryImportReport> {
        if data.len() > crate::SERVER_MET_MAX_BYTES {
            return Err(crate::PersistenceError::TooLarge.into());
        }
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        let mut reservation = owner.reserve_discovery_ingress(crate::SERVER_MET_MAX_BYTES)?;
        let mut bytes = Vec::with_capacity(crate::SERVER_MET_MAX_BYTES);
        bytes.extend_from_slice(data);
        reservation.finish_preparation()?;
        owner
            .import_server_met_owned(
                bytes,
                source,
                reservation,
                crate::server_list::ServerPlanPublisher::new(self),
            )
            .await?
            .map_err(anyhow::Error::msg)
    }

    pub async fn recheck_kad_firewall(&self) -> NetworkStatus {
        // Both transports consume the latest request independently.
        {
            let runtime = self.ed2k_runtime.lock().await;
            if let Some(signal) = runtime
                .as_ref()
                .and_then(|rt| rt.kad_firewall_recheck.as_ref())
            {
                signal.send_modify(|generation| *generation = generation.wrapping_add(1));
            }
        }
        // Master parity (kad/recheck_firewall -> PostWebGuiInteraction): the recheck
        // request is "queued" whenever Kad is running, independent of whether the
        // live ed2k networking runtime is up (the GUI accepts the interaction post).
        let mut status = kad_status_from_running(self.state.lock().await.kad_requested);
        status.operation_queued = Some(status.running);
        status.already_running = Some(false);
        status
    }

    pub async fn connect_ed2k(&self) -> Result<NetworkStatus> {
        self.connect_ed2k_to_server(None, ConnectIntent::Manual)
            .await
    }

    /// Start the application auto-connect lane. This is distinct from the
    /// operator-facing generic connect action because stock applies its
    /// static-server-only preference only to automatic connection attempts.
    pub async fn auto_connect_ed2k(&self, stop_generation: u64) -> Result<NetworkStatus> {
        self.connect_ed2k_to_server(None, ConnectIntent::AutomaticInitial(stop_generation))
            .await
    }

    /// Retry a revoked initial attach without replacing operator intent.
    pub async fn retry_auto_connect_ed2k(&self, stop_generation: u64) -> Result<NetworkStatus> {
        self.connect_ed2k_to_server(None, ConnectIntent::AutomaticRetry(stop_generation))
            .await
    }

    pub async fn connect_ed2k_server(&self, endpoint: &str) -> Result<Option<NetworkStatus>> {
        let Some(server) = self.server(endpoint).await else {
            return Ok(None);
        };
        if !server.enabled {
            return Ok(None);
        }
        self.connect_ed2k_to_server(Some(endpoint), ConnectIntent::Manual)
            .await
            .map(Some)
    }

    async fn connect_ed2k_to_server(
        &self,
        endpoint: Option<&str>,
        intent: ConnectIntent,
    ) -> Result<NetworkStatus> {
        let automatic_generation = intent.automatic_generation();
        let stop_generation = automatic_generation.unwrap_or_else(|| self.initial_p2p_generation());
        intent.check_start(self, stop_generation)?;
        tracing::info!(
            endpoint = endpoint.unwrap_or("auto"),
            "ED2K connect requested"
        );
        let settings = self.effective_settings().await?;
        let retrying = matches!(intent, ConnectIntent::AutomaticRetry(_));
        ensure!(
            !retrying || settings.network.auto_connect,
            "automatic connection is disabled in effective settings"
        );
        // The eD2k network must be enabled (eMule thePrefs.GetNetworkED2K()); when
        // off, the server connect is refused and no eD2k auto-ops run.
        ensure!(
            settings.network.ed2k_enabled,
            "eD2k network is disabled in effective settings"
        );
        let kad_network_enabled = settings.network.kad_enabled;
        let configured = self
            .ed2k_network
            .as_deref()
            .context("ED2K network is not configured")?;
        let (mut network, route_permit) = if automatic_generation.is_some() {
            self.automatic_startup_egress()
                .map_or((None, None), |(network, permit)| {
                    (Some(network), Some(permit))
                })
        } else {
            let guard = self.vpn_guard_status();
            if guard.startup_blocked {
                tracing::warn!(
                    reason = %guard.startup_block_reason,
                    "ED2K connect blocked by VPN Guard"
                );
                anyhow::bail!("blocked by VPN guard: {}", guard.startup_block_reason);
            }
            let Some(network) = self.admitted_ed2k_network() else {
                anyhow::bail!("P2P has no admitted local route");
            };
            (Some(network), None)
        };
        let route_revoked = || {
            route_permit
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        };
        if let Some(admitted) = &network
            && let Err(error) = admitted
                .egress_route
                .interface_index(admitted.bind_ip, "P2P startup")
            && !route_revoked()
        {
            if automatic_generation.is_some() {
                tracing::debug!(%error, "automatic P2P startup binding needs readmission");
                network = None;
            } else {
                return Err(error);
            }
        }
        if let Some(endpoint) = endpoint {
            let _ = parse_server_endpoint(endpoint)?;
        }
        let config = self
            .bound_ed2k_config(network.as_deref().unwrap_or(configured))
            .await;
        let connect_mode = match endpoint {
            Some(endpoint) => Ed2kServerConnectMode::Directed(endpoint.to_string()),
            None if automatic_generation.is_some() => Ed2kServerConnectMode::Automatic,
            None => Ed2kServerConnectMode::Manual,
        };
        // WHY: router I/O can take seconds. Serialize competing starts here
        // and keep runtime status and disconnect independent of the wait.
        let _start_serial = self.ed2k_startup_serial.lock().await;
        let runtime_guard = self.ed2k_runtime.lock().await;
        intent.check_start(self, stop_generation)?;
        // WHY: the control API can win this lock before even the first startup
        // task. Replacing its directed plan with a static-only automatic plan
        // can drop a healthy HighID. The installed session owns port changes.
        if automatic_generation.is_some() && runtime_guard.is_some() {
            drop(runtime_guard);
            return Ok(self.ed2k_status().await);
        }
        if matches!(intent, ConnectIntent::AutomaticInitial(_)) && kad_network_enabled {
            // Arm Kad once, even if the route closed or the first server list
            // is still pending. Discovery retries respect a later Kad-only stop.
            self.state.lock().await.kad_requested = true;
        }
        if config.server_entries.is_empty() && config.server_endpoints.is_empty() {
            anyhow::bail!("ED2K connect requires at least one configured server");
        }
        let network = network
            .filter(|_| !route_revoked())
            .ok_or(AutomaticStartupRouteInterrupted)?;
        if let Some(runtime) = runtime_guard.as_ref() {
            ensure!(
                !self.vpn_guard_status().startup_blocked
                    && self
                        .admitted_ed2k_network()
                        .is_some_and(|current| Arc::ptr_eq(&current, &network)),
                "P2P startup route changed or blocked by VPN Guard"
            );
            let next_connect_plan = Ed2kServerConnectPlan::new(config, connect_mode);
            runtime.server_control.enable();
            let same_live_endpoint = if let Some(endpoint) = endpoint {
                let requested_endpoint = endpoint.parse::<SocketAddr>().ok();
                {
                    let server_state = runtime.server_state.read().await;
                    requested_endpoint.is_some_and(|requested| {
                        server_state.endpoint == Some(requested)
                            && (server_state.connected || server_state.connecting)
                    })
                }
            } else {
                false
            };
            if same_live_endpoint {
                // WHY: a repeated directed connect to the already-live endpoint
                // is a status-confirming no-op, but still refreshes directory and
                // policy data without canceling the healthy session.
                let current = runtime.server_connect_plan.borrow().clone();
                if current != next_connect_plan {
                    runtime.server_connect_plan.send_replace(next_connect_plan);
                }
            } else {
                // A watch publication is both the complete selection generation
                // and the scheduler wakeup. Pending attempts from the previous
                // generation are canceled before the new mode can select a winner.
                runtime.server_connect_plan.send_replace(next_connect_plan);
            }
            drop(runtime_guard);
            let status = self.ed2k_status().await;
            tracing::info!(
                running = status.running,
                connected = status.connected,
                "ED2K connect request applied to running runtime"
            );
            return Ok(status);
        }

        let result = self
            .start_new_peer_runtime(
                runtime_guard,
                PeerRuntimeStart {
                    network,
                    mode: connect_mode,
                    public_stun: settings.network.public_stun,
                    kad_enabled: kad_network_enabled,
                    server_enabled: true,
                },
            )
            .await;
        match result {
            Err(error)
                if automatic_generation.is_some()
                    && error
                        .downcast_ref::<PeerStartupInterrupted>()
                        .is_some_and(|reason| {
                            matches!(reason, PeerStartupInterrupted::BindingUnavailable)
                                || route_revoked()
                        }) =>
            {
                ensure!(
                    self.initial_p2p_generation() == stop_generation && !self.is_shutting_down(),
                    PeerStartupInterrupted::Cancelled
                );
                Err(error.context(AutomaticStartupRouteInterrupted))
            }
            result => result,
        }
    }

    async fn bound_ed2k_config(
        &self,
        network: &Ed2kNetworkConfig,
    ) -> emulebb_ed2k::config::Ed2kRuntimeConfig {
        let mut config = self.effective_ed2k_config(&network.ed2k).await;
        config.egress_route = network.egress_route.clone();
        config
    }

    pub(super) async fn recover_peer_runtime(&self, recovery: &PeerRuntimeRecovery) -> Result<()> {
        let settings = self.effective_settings().await?.network;
        let network = self
            .admitted_ed2k_network()
            .context("P2P recovery has no admitted local route")?;
        let _start_serial = self.ed2k_startup_serial.lock().await;
        let runtime_guard = self.ed2k_runtime.lock().await;
        if runtime_guard.is_some() || self.is_shutting_down() {
            return Ok(());
        }
        let server_enabled = recovery.server_enabled
            && self.initial_p2p_generation() == recovery.stop_generation
            && settings.ed2k_enabled;
        if !server_enabled && !(settings.kad_enabled && self.state.lock().await.kad_requested) {
            return Ok(());
        }
        self.start_new_peer_runtime(
            runtime_guard,
            PeerRuntimeStart {
                network,
                mode: recovery.mode.clone(),
                public_stun: settings.public_stun,
                kad_enabled: settings.kad_enabled,
                server_enabled,
            },
        )
        .await?;
        Ok(())
    }

    async fn start_new_peer_runtime(
        &self,
        runtime_guard: tokio::sync::MutexGuard<'_, Option<Ed2kRuntime>>,
        startup: PeerRuntimeStart,
    ) -> Result<NetworkStatus> {
        let cancel = Arc::new(CancellationToken::new());
        let vpn_registration = self.register_guarded_p2p(&startup.network, &cancel)?;
        *self.ed2k_startup.lock() = Some(PendingEd2kStartup {
            cancel: (*cancel).clone(),
            nat: None,
        });
        let _registration = StartupRegistration(&self.ed2k_startup);
        drop(runtime_guard);
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            result = self.start_ed2k_runtime(startup, &cancel, vpn_registration) => Some(result),
        };
        if result.as_ref().is_none_or(|result| {
            result
                .as_ref()
                .is_err_and(|error| error.is::<PeerStartupInterrupted>())
        }) {
            // A cancelled future or rejected final attachment can still own a
            // gateway request or grant. Settle it before an attach reuses the port.
            let nat = self
                .ed2k_startup
                .lock()
                .as_ref()
                .and_then(|startup| startup.nat.clone());
            if let Some(nat) = nat
                && let Err(error) = nat.stop().await
            {
                tracing::warn!(%error, "cancelled P2P startup could not finish NAT retirement");
            }
        }
        result.unwrap_or_else(|| Err(PeerStartupInterrupted::Cancelled.into()))
    }

    #[cfg(test)]
    async fn pause_kad_startup(&self, phase: KadStartupPhase) {
        let gate = self.kad_startup_gate.lock().unwrap().clone();
        if let Some(gate) = gate.filter(|gate| gate.phase == phase) {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
    }

    async fn start_ed2k_runtime(
        &self,
        startup: PeerRuntimeStart,
        cancel: &CancellationToken,
        vpn_registration: Arc<network_binding::VpnP2pRegistration>,
    ) -> Result<NetworkStatus> {
        let PeerRuntimeStart {
            network,
            mode,
            kad_enabled: kad_network_enabled,
            server_enabled,
            public_stun,
        } = startup;
        let admitted = network;
        let external = self.forwarded_port_source().is_external();
        let bind_failure = |error: anyhow::Error, operation: String| {
            // Manual connect returns only the outer context. Keep the local
            // listener and OS category there without copying arbitrary causes.
            let message = match listener_bind_kind(&error) {
                Some(kind) => format!("{operation}: {kind}"),
                None => operation,
            };
            let classified = if external && forwarded_bind_conflict(&error) {
                self.record_forwarded_bind_conflict(&admitted, true);
                error.context(PeerStartupInterrupted::BindingUnavailable)
            } else {
                startup_socket_error(error)
            };
            // Keep typed interruption and I/O causes for automatic recovery.
            classified.context(message)
        };
        let network = admitted.as_ref().clone();
        ensure!(
            !self.vpn_guard_status().startup_blocked,
            PeerStartupInterrupted::GuardBlocked
        );
        let startup_interface_index = |purpose| {
            let result = network
                .egress_route
                .interface_index(network.bind_ip, purpose);
            match result {
                Err(_) if cancel.is_cancelled() => Err(PeerStartupInterrupted::Cancelled.into()),
                Err(error) => Err(error.context(PeerStartupInterrupted::BindingUnavailable)),
                result => result,
            }
        };
        let client_udp_version = configure_local_client_udp_version()
            .context("failed to configure the local eD2K client-UDP version")?;
        tracing::info!(client_udp_version, "configured eD2K client-UDP capability");

        // The drain logs checkpoint failures. An unavailable download volume
        // must not block the next network generation.
        let _ = self.finish_disconnected_download_tasks().await;
        // This start owns the serial barrier. A late dispatch from a stopped
        // listener cannot authorize incoming sessions on the replacement.
        self.ed2k_transfers.retire_callback_tickets();

        let (search_handle, search_inbox) = new_ed2k_server_search_channel(32);
        let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
        let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
        let kad_buddy = Arc::new(Mutex::new(KadBuddyState::new().with_candidates(
            Arc::clone(&self.kad_buddy_candidates),
            self.ed2k_transfers.ban_store(),
        )));
        // Persistent Kad buddy-socket registry shared by inbound dispatch,
        // listener, outbound buddy link, and buddy-management loop.
        let buddy_registry = BuddySocketRegistry::new();
        // Cancellation handle for the currently-spawned outbound buddy link task
        // (LOWID-G8). The inbound dispatch (handle_kad_find_buddy_res) installs a
        // fresh token when it spawns a link; the buddy-management loop cancels it
        // when the buddy relationship is no longer warranted (HighID / Kad
        // disconnect), so the link + its keepalive pings stop promptly.
        let buddy_link_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>> =
            Arc::new(std::sync::Mutex::new(None));
        let buddy_manager_wake = Arc::new(tokio::sync::Notify::new());
        let shutdown = Arc::clone(&vpn_registration.shutdown);
        let reachability_lease = self.ed2k_reachability_authority.begin_runtime();
        if vpn_guard::requires_probe(&network) {
            let observer: Arc<dyn emulebb_ed2k::reachability::PublicIpObserver> =
                vpn_registration.clone();
            reachability_lease.observe_public_ips(&observer);
        }
        let port_hints = self.nat_port_hints.as_ref().and_then(|checkpoint| {
            let hints = checkpoint.for_route(&network, external)?;
            reachability_lease.observe_port_hints(Arc::clone(&hints));
            Some((Arc::clone(checkpoint), hints))
        });
        let startup_candidate = Ed2kStartupCandidate::new(
            Arc::new(
                NatManagerBuilder::new(network.nat_config.clone())
                    .with_retry_history(self.vpn_guard_egress.borrow().nat_history.clone())
                    .with_mappings(ed2k_nat_mappings(&network))
                    .with_providers(emulebb_ed2k::nat::port_mapping_providers_with_hints(
                        emulebb_ed2k::networking::EgressBinding::new(
                            network.bind_ip,
                            network.egress_route.clone(),
                        ),
                        port_hints.as_ref().map(|(_, hints)| Arc::clone(hints)),
                    ))
                    .with_reachability(Arc::new(emulebb_ed2k::nat::NatPortPublisher::new(
                        reachability_lease.writer(),
                        network.listen_port,
                        network.kad_bind_addr.port(),
                    )))
                    .build(),
            ),
            reachability_lease,
        );
        if !vpn_registration.register_nat(startup_candidate.nat()) {
            return Err(PeerStartupInterrupted::NoLongerAdmitted.into());
        }
        let reachability_writer = startup_candidate.reachability_writer();
        // WHY: reserve both local endpoints before asking the router to expose them.
        // A failed bind must not forward traffic to a different process. Incoming
        // TCP and the Kad receive loop start only after the initial mapping gate.
        let mut pending_dht = PendingDhtTransport(None);
        let bound_sockets = async {
            let persistence = self
                .persistence_owner
                .owner(&self.metadata_store, &self.state)?;
            let kad_node_id = persistence
                .load_or_create_kad_node_id()
                .await
                .context("load the persistent Kad identity before eD2K startup")?;
            let configured_bootstrap_endpoints_text =
                configured_kad_bootstrap_endpoints_text(&network.kad_bootstrap_endpoints);
            let kad_bind_if_index = startup_interface_index("Kad UDP")?;
            let resources = tokio::task::spawn_blocking(download_admission::publication_resources)
                .await
                .ok()
                .flatten();
            let publishing = kad_publish_capacity::Limits::for_host(resources);
            let dht = DhtNode::new(DhtConfig {
                bind_addr: Some(network.kad_bind_addr),
                node_id: emulebb_kad_proto::NodeId::from_bytes(*kad_node_id.as_bytes()),
                // WHY: Kad UDP envelopes carry receiver proof independently of
                // the eD2K peer obfuscation preference.
                obfuscation_enabled: true,
                bootstrap_min_routing_contacts: network.kad_bootstrap_min_routing_contacts.max(1),
                max_concurrent_searches: publishing.searches(),
                max_outbound_pps: publishing.pps + kad_publish_capacity::FOREGROUND_PPS,
                nodes_text: configured_bootstrap_endpoints_text,
                class_budgets: RpcClassBudgetConfig {
                    publish_max_outbound_pps: publishing.pps,
                    ..kad_rpc_class_budgets()
                },
                // Pin Kad UDP egress to the VPN bind interface (IP_UNICAST_IF).
                bind_if_index: kad_bind_if_index,
                ..DhtConfig::default()
            })
            .await
            .map_err(|error| {
                bind_failure(
                    error.into(),
                    format!(
                        "failed to initialize Kad runtime for ED2K listener: UDP port {}",
                        network.kad_bind_addr.port()
                    ),
                )
            })?;
            dht.set_publish_rate(KAD_PUBLISH_MAX_OUTBOUND_PPS);
            pending_dht.0 = Some(dht.clone());
            // Stock checks the IP policy at UDP ingress and again for referrals
            // carried inside a reply. Both use the live filter and shared bans.
            dht.set_ip_filter(kad_ip_filter(
                network.ip_filter.clone(),
                self.ed2k_transfers.ban_store(),
            ));
            // Seed `CKadUDPKey` binding state before any bootstrap packet can use a
            // restored key. This may be unknown at startup; the sync task below
            // applies server/STUN changes as reachability learns or clears it.
            dht.set_public_ip_for_udp_keys(self.ed2k_reachability.get())
                .await;
            let ed2k_bind_addr = SocketAddr::new(IpAddr::V4(network.bind_ip), network.listen_port);
            let listener_index = startup_interface_index("eD2K TCP listener")?;
            let socket = tokio::net::TcpSocket::new_v4()?;
            #[cfg(not(windows))]
            socket.set_reuseaddr(true)?;
            socket.bind(ed2k_bind_addr).map_err(|error| {
                bind_failure(
                    error.into(),
                    format!("failed to bind eD2k TCP listener on {ed2k_bind_addr}"),
                )
            })?;
            // The listening socket also sends traffic before accept returns.
            emulebb_kad_dht::socket_opts::pin_egress_to_interface(
                socket2::SockRef::from(&socket),
                listener_index,
            )
            .context("failed to pin eD2K TCP listener")
            .map_err(startup_socket_error)?;
            Ok::<_, anyhow::Error>((dht, socket, persistence))
        }
        .await;
        let (dht, socket, persistence) = match bound_sockets {
            Ok(bound_sockets) => bound_sockets,
            Err(error) => return Err(startup_candidate.rollback(error).await),
        };
        if let Some(startup) = self.ed2k_startup.lock().as_mut() {
            startup.nat = Some(Arc::clone(startup_candidate.nat()));
        }
        // Publish gateway-granted ports before the first login can advertise them.
        if network.nat_config.enabled {
            let initial_reconcile =
                tokio::time::timeout(ED2K_NAT_INITIAL_RECONCILE_TIMEOUT, async {
                    #[cfg(test)]
                    self.pause_kad_startup(KadStartupPhase::InitialNat).await;
                    startup_candidate.nat().start().await
                })
                .await;
            match initial_reconcile {
                Ok(Ok(())) => {
                    let ports = self
                        .ed2k_reachability
                        .snapshot()
                        .advertised_ports(network.listen_port, network.kad_bind_addr.port());
                    tracing::info!(
                        "NAT initial reconcile complete before ED2K login: advertised_tcp_port={} advertised_udp_port={}",
                        ports.tcp,
                        ports.udp,
                    );
                }
                Ok(Err(error)) => {
                    if network.nat_config.require_initial_mapping {
                        let message = format!(
                            "NAT initial reconcile failed before ED2K/Kad startup: {error:#}"
                        );
                        // Invalid settings fail before gateway admission and
                        // must not put automatic startup into a retry loop.
                        let error = if network.nat_config.validate().is_ok() {
                            InitialMappingUnavailable(message).into()
                        } else {
                            anyhow::Error::msg(message)
                        };
                        return Err(startup_candidate.rollback(error).await);
                    }
                    tracing::warn!(
                        "NAT initial reconcile failed before ED2K login; connecting with internal ports (may be LowID until mapping succeeds): {error:#}"
                    );
                }
                Err(_) => {
                    if network.nat_config.require_initial_mapping {
                        startup_candidate.nat().request_initial_timeout();
                        let error = InitialMappingUnavailable(format!(
                            "NAT initial reconcile timed out after {}s before ED2K/Kad startup",
                            ED2K_NAT_INITIAL_RECONCILE_TIMEOUT.as_secs()
                        ));
                        return Err(startup_candidate.rollback(error.into()).await);
                    }
                    tracing::warn!(
                        "NAT initial reconcile timed out after {}s before ED2K login; connecting with internal ports (may be LowID until mapping succeeds)",
                        ED2K_NAT_INITIAL_RECONCILE_TIMEOUT.as_secs(),
                    );
                }
            }
        } else {
            if let Err(error) = startup_candidate.nat().start().await {
                return Err(startup_candidate.rollback(error).await);
            }
        }
        let prerequisites = async {
            ensure!(
                !self.vpn_guard_status().startup_blocked,
                PeerStartupInterrupted::GuardBlocked
            );
            let ed2k_listener = Arc::new(socket.listen(1024).map_err(|error| {
                bind_failure(
                    error.into(),
                    format!(
                        "failed to listen for eD2K peers on TCP port {}",
                        network.listen_port
                    ),
                )
            })?);
            if external {
                self.record_forwarded_bind_conflict(&admitted, false);
            }
            let local_endpoints = network_diagnostics::NetworkLocalEndpoints {
                ed2k_peer_tcp: ed2k_listener
                    .local_addr()
                    .context("read eD2K TCP bound address")?,
                kad_udp: dht.bind_addr().context("read Kad UDP bound address")?,
            };
            #[cfg(test)]
            self.pause_kad_startup(KadStartupPhase::BeforeAttach).await;
            let handoff = persistence
                .attach_kad(&dht)
                .await
                .context("attach Kad persistence before eD2K startup")?;
            #[cfg(test)]
            self.pause_kad_startup(KadStartupPhase::AfterAttach).await;
            Ok::<_, anyhow::Error>((dht, ed2k_listener, local_endpoints, handoff))
        }
        .await;
        let (dht, ed2k_listener, local_endpoints, kad_handoff) = match prerequisites {
            Ok(prerequisites) => prerequisites,
            Err(error) => return Err(startup_candidate.rollback(error).await),
        };
        // Hold the runtime slot across the directory snapshot and publication.
        // A publisher either updates the state before this snapshot or sees
        // the installed slot when it refreshes the plan.
        let mut runtime_guard = self.ed2k_runtime.lock().await;
        let config = self.bound_ed2k_config(&network).await;
        let kad_running = kad_network_enabled && self.state.lock().await.kad_requested;
        if self.is_shutting_down() {
            drop(runtime_guard);
            return Err(startup_candidate
                .rollback(crate::PersistenceError::Closing.into())
                .await);
        }
        if cancel.is_cancelled() || self.vpn_guard_status().startup_blocked {
            drop(runtime_guard);
            return Err(startup_candidate
                .rollback(PeerStartupInterrupted::NoLongerAdmitted.into())
                .await);
        }
        let server_enabled = server_enabled
            && (!config.server_entries.is_empty() || !config.server_endpoints.is_empty());
        if !server_enabled && !kad_running {
            drop(runtime_guard);
            startup_candidate.stop_uninstalled().await?;
            return Ok(ed2k_stopped_status());
        }
        let (nat, reachability) = startup_candidate.install();
        let reachability = Arc::new(parking_lot::Mutex::new(reachability));
        // Long-lived listeners and server sessions resolve grants at send time.
        // Keep their fallback tied to the ports actually bound by this runtime.
        let hello_identity = Ed2kHelloIdentity {
            tcp_port: local_endpoints.ed2k_peer_tcp.port(),
            udp_port: local_endpoints.kad_udp.port(),
            ..Self::ed2k_local_hello_identity(&network)
        };
        let (callback_sessions, callback_session_inbox) = ed2k_callback_session_channel();
        let callback_sessions = callback_sessions.track_endpoints(&self.ed2k_transfers);
        let mut tasks = PendingNetworkTasks(Vec::new());
        {
            let persistence = self
                .persistence_owner
                .owner(&self.metadata_store, &self.state)?;
            if let Some((checkpoint, _)) = port_hints {
                tasks.push(tokio::spawn(checkpoint.run(Arc::clone(&persistence))));
            }
            let checkpoint_dht = dht.clone();
            let checkpoint_shutdown = Arc::clone(&shutdown);
            tasks.push(tokio::spawn(async move {
                let mut interval = kad_checkpoint_interval().await;
                loop {
                    interval.tick().await;
                    if checkpoint_shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    if let Err(error) = persistence.checkpoint_kad(&checkpoint_dht, false).await {
                        tracing::warn!(%error, "Kad checkpoint failed");
                    }
                }
            }));
        }
        // The Kad socket is also the stock eD2K client-UDP socket. Its receive
        // loop stays active even when Kad routing itself is disabled so
        // OP_PORTTEST and other client-UDP traffic remain reachable.
        tasks.push(dht.clone().start());
        dht.set_running(kad_running);
        let (recheck_signal, _) = tokio::sync::watch::channel(0_u64);
        tasks.push(tokio::spawn(hostname_lookup::run_hostname_lookup_loop(
            self.clone(),
            Arc::clone(&shutdown),
        )));
        tasks.push(tokio::spawn(run_ed2k_ban_prune_loop(
            self.ed2k_transfers.ban_store(),
            Arc::clone(&shutdown),
            ED2K_BAN_PRUNE_INTERVAL,
        )));
        // The server lane owns callback-port changes. This control channel
        // remains available for explicit enable, retry and retirement.
        let (server_control, server_control_rx) = ed2k_server_control_channel(server_enabled);
        let next_connect_plan = Ed2kServerConnectPlan::new(config.clone(), mode);
        let (server_connect_plan, server_connect_plan_rx) =
            tokio::sync::watch::channel(next_connect_plan);
        // Always drive the bootstrap self-lookup, not only when explicit bootstrap
        // nodes are configured: the routing table can be populated from an imported
        // nodes.dat alone, and eMule (`CKademlia::Process`) bootstraps off the
        // table itself. Gating this on configured nodes left a nodes.dat-only node
        // permanently unbootstrapped, so every downstream loop (firewall check,
        // routing maintenance, hello-intro, publish) stayed dormant behind their
        // `is_bootstrapped()` guards and Kad never reached connected.
        if kad_network_enabled {
            tasks.push(tokio::spawn(run_configured_kad_bootstrap(
                dht.clone(),
                Arc::clone(&shutdown),
            )));
        }
        if kad_network_enabled && network.kad_publish_shared_files {
            tasks.push(tokio::spawn(run_kad_shared_file_publish_loop(
                KadPublishLoopRuntime {
                    ceiling: Arc::clone(&self.kad_publish_ceiling),
                    dht: dht.clone(),
                    reachability: self.ed2k_reachability.clone(),
                    transfer_runtime: Arc::clone(&self.ed2k_transfers),
                    metadata_store: self.metadata_store.clone(),
                    diagnostics: Arc::clone(&self.kad_publish_diagnostics),
                    ed2k_listener: Arc::clone(&ed2k_listener),
                    server_state: Arc::clone(&server_state),
                    kad_firewall: Arc::clone(&kad_firewall),
                    kad_buddy: Arc::clone(&kad_buddy),
                    network: network.clone(),
                    kad_notes_dirty: Arc::clone(&self.kad_notes_dirty),
                    file_publication: self.kad_file_publication.clone(),
                },
                Arc::clone(&self.kad_publish_schedule),
                Arc::clone(&shutdown),
            )));
        }
        // Periodic routing-table maintenance (oracle CRoutingZone timers): bucket
        // refresh (OnBigTimer -> RandomLookup) + dead-contact expiry and
        // stale-contact HELLO re-probe (OnSmallTimer).
        if kad_network_enabled && network.kad_routing_maintenance_enabled {
            tasks.push(tokio::spawn(
                kad_routing_maintenance::run_kad_routing_maintenance_loop(
                    dht.clone(),
                    Arc::clone(&ed2k_listener),
                    Arc::clone(&server_state),
                    Arc::clone(&kad_firewall),
                    self.ed2k_reachability.clone(),
                    Arc::clone(&shutdown),
                ),
            ));
        }
        let mut kad_publish_cache_checkpoint = None;
        if kad_network_enabled
            && let Some(kad_local_store) = self.kad_local_store.as_ref().map(Arc::clone)
        {
            let kad_snoop_queue = self.kad_snoop_queue.as_ref().map(Arc::clone);
            let checkpoint = Arc::new(kad_publish_cache::KadPublishCacheCheckpoint::new(
                Arc::clone(&self.kad_publish_cache_writer),
            ));
            if network.kad_local_store.enabled {
                tasks.push(tokio::spawn(
                    Arc::clone(&checkpoint).run(
                        Arc::clone(&kad_local_store),
                        self.persistence_owner
                            .owner(&self.metadata_store, &self.state)?,
                        Arc::clone(&shutdown),
                    ),
                ));
                kad_publish_cache_checkpoint = Some(Arc::clone(&checkpoint));
            }
            tasks.push(tokio::spawn(run_kad_local_store_loop(
                KadLocalStoreRuntime {
                    dht: dht.clone(),
                    local_store: kad_local_store,
                    publish_cache_checkpoint: checkpoint,
                    snoop_queue: kad_snoop_queue.as_ref().map(Arc::clone),
                    ed2k_listener: Arc::clone(&ed2k_listener),
                    server_state: Arc::clone(&server_state),
                    kad_firewall: Arc::clone(&kad_firewall),
                    reachability: self.ed2k_reachability.clone(),
                    reachability_writer: reachability_writer.clone(),
                    kad_buddy: Arc::clone(&kad_buddy),
                    buddy_registry: buddy_registry.clone(),
                    buddy_link_cancel: Arc::clone(&buddy_link_cancel),
                    buddy_manager_wake: Arc::clone(&buddy_manager_wake),
                    transfer_runtime: Arc::clone(&self.ed2k_transfers),
                    callback_sessions: callback_sessions.clone(),
                    reask_handle: Arc::clone(&self.ed2k_reask_handle),
                    network: network.clone(),
                },
                Arc::clone(&shutdown),
            )));
            if let Some(kad_snoop_queue) = kad_snoop_queue {
                let replay = PassiveReplayRuntime {
                    dht: dht.clone(),
                    snoop_queue: kad_snoop_queue,
                    index: Arc::clone(&self.index),
                    transfer_runtime: Arc::clone(&self.ed2k_transfers),
                    shutdown: Arc::clone(&shutdown),
                    attempts: Arc::clone(&self.download_attempts),
                    observations: self
                        .persistence_owner
                        .owner(&self.metadata_store, &self.state)?,
                };
                tasks.push(tokio::spawn(run_kad_passive_replay_loop(
                    replay.clone(),
                    PassiveReplayWorker::Source,
                )));
                tasks.push(tokio::spawn(run_kad_passive_replay_loop(
                    replay,
                    PassiveReplayWorker::General,
                )));
            }
        }
        // Kad LowID buddy/firewalled-callback driver (default on). It seeks a
        // buddy when we are firewalled; inbound FINDBUDDY/CALLBACK packets are
        // dispatched by the local-store loop above, which owns the same
        // `kad_buddy` state.
        if kad_network_enabled && network.kad_buddy_enabled {
            tasks.push(tokio::spawn(run_kad_buddy_loop(
                KadBuddyRuntime {
                    dht: dht.clone(),
                    reachability: self.ed2k_reachability.clone(),
                    ed2k_listener: Arc::clone(&ed2k_listener),
                    server_state: Arc::clone(&server_state),
                    kad_firewall: Arc::clone(&kad_firewall),
                    kad_buddy: Arc::clone(&kad_buddy),
                    buddy_registry: buddy_registry.clone(),
                    buddy_link_cancel: Arc::clone(&buddy_link_cancel),
                    buddy_manager_wake: Arc::clone(&buddy_manager_wake),
                    network: network.clone(),
                },
                Arc::clone(&self.ed2k_transfers),
                Arc::clone(&shutdown),
            )));
        }
        let port_test_registry = PortTestRegistry::new();
        let listener_task = tokio::spawn(run_ed2k_listener(Ed2kListenerOptions {
            cancel: cancel.clone(),
            egress_route: network.egress_route.clone(),
            listener: Arc::clone(&ed2k_listener),
            dht: dht.clone(),
            server_state: Arc::clone(&server_state),
            server_search: search_handle.clone(),
            kad_firewall: Arc::clone(&kad_firewall),
            secure_ident: Arc::clone(&network.secure_ident),
            transfer_runtime: Arc::clone(&self.ed2k_transfers),
            hello_identity: hello_identity.clone(),
            ip_filter: network.ip_filter.clone(),
            reachability: self.ed2k_reachability.clone(),
            buddy_registry: buddy_registry.clone(),
            port_test_registry: port_test_registry.clone(),
            callback_sessions: callback_sessions.clone().with_download_observer({
                let core = self.clone();
                move |download, route, outcome| {
                    let core = core.clone();
                    async move {
                        core.observe_callback_download(download, route, outcome)
                            .await
                    }
                }
            }),
            callback_session_inbox,
            callback_timeout: Duration::from_secs(network.ed2k.callback_timeout_secs.max(1)),
            detect_tcp_error_flooder: network.ed2k.detect_tcp_error_flooder,
            tcp_error_flooder_interval: Duration::from_secs(
                u64::from(network.ed2k.tcp_error_flooder_interval_minutes).saturating_mul(60),
            ),
            tcp_error_flooder_threshold: network.ed2k.tcp_error_flooder_threshold,
        }));
        // Learned public-IP cell (eMule theApp public IP), shared by the server
        // loop (sets it from OP_IDCHANGE) and the UDP reask loop (obfuscation key).
        let ed2k_public_ip = self.ed2k_reachability.clone();
        let enable_udp_reask = config.enable_udp_reask;
        let reask_user_hash = network.user_hash;
        // Server-list feedback channel (eMule `CServerSocket`/`CServerList`): the
        // session reports discovered servers (OP_SERVERLIST) and connect/ping
        // outcomes; this consumer applies them to the core's persisted store.
        let dead_server_retries = config.dead_server_retries;
        let (server_list_events_tx, server_list_events_rx) = ed2k_server_list_event_channel();
        let server_task = tokio::spawn(run_ed2k_server_loop(Ed2kServerLoopOptions {
            bind_ip: network.bind_ip,
            nat: Arc::clone(&nat),
            server_connect_plan: server_connect_plan_rx,
            hello_identity,
            shared_catalog: self.ed2k_transfers.shared_catalog(),
            state: Arc::clone(&server_state),
            search_inbox,
            kad_firewall: Arc::clone(&kad_firewall),
            shutdown: Arc::clone(&shutdown),
            server_control: server_control_rx,
            public_ip: ed2k_public_ip.clone(),
            udp_poll_schedule: Arc::clone(&self.ed2k_server_udp_poll_schedule),
            reachability_writer: reachability_writer.clone(),
            server_list_events: Some(server_list_events_tx),
            callback_sessions: callback_sessions.clone(),
        }));
        tasks.push(tokio::spawn(
            Self::run_ed2k_shared_catalog_demand_publish_loop(
                self.clone(),
                self.ed2k_transfers.shared_publish_demand_signal(),
                Arc::clone(&shutdown),
            ),
        ));
        tasks.push(tokio::spawn(run_ed2k_server_list_events(
            self.clone(),
            server_list_events_rx,
            dead_server_retries,
            Arc::clone(&shutdown),
        )));
        {
            // The client-UDP ingress uses the same process capability advertised
            // in peer hello. Source-reask commands and ticks remain gated by
            // `enable_udp_reask`.
            let (reask_handle, reask_commands) = reask_command_channel();
            if enable_udp_reask {
                reask_handle.bind_incoming_grants(&self.ed2k_transfers);
                *self.ed2k_reask_handle.lock().unwrap() = Some(reask_handle);
            }
            // Typed client-UDP loop->core event channel (libtorrent-alert style)
            // for source re-engage and direct callbacks.
            let (reask_events_tx, reask_events_rx) = reask_event_channel();
            tasks.push(tokio::spawn(run_ed2k_udp_reask_loop(
                dht.clone(),
                Arc::clone(&self.ed2k_transfers),
                reask_commands,
                reask_events_tx,
                reask_user_hash,
                client_udp_version,
                ed2k_public_ip.clone(),
                Arc::clone(&server_state),
                Arc::clone(&kad_firewall),
                network.ip_filter.clone(),
                buddy_registry.clone(),
                port_test_registry,
                enable_udp_reask,
                Arc::clone(&shutdown),
            )));
            // Always consume client-UDP events: re-engage events exist only when
            // reask is enabled, while direct callbacks remain independent of that
            // optimization and must be handled whenever Kad is live.
            tasks.push(tokio::spawn(run_ed2k_reask_reengage(
                self.clone(),
                reask_events_rx,
                crate::ed2k_net_drivers::ReaskReengageContext {
                    dht: dht.clone(),
                    callback_sessions: callback_sessions.clone(),
                    kad_firewall: Arc::clone(&kad_firewall),
                    direct_callback_limiter: Arc::new(
                        crate::callback_tracker::DirectCallbackRateLimiter::new(),
                    ),
                },
                Arc::clone(&shutdown),
            )));
            // Lookup permission follows the effective restart settings on both
            // initial connect and route recovery. Server observations still win.
            let isolated = skip_optional_stun(network.vpn_guard.mode.is_blocking(), || {
                std::env::var("EMULEBB_RUST_DIAGNOSTIC_DISABLE_PUBLIC_STUN").as_deref() == Ok("1")
            });
            let source = StunSource::select(
                public_stun && !isolated,
                vpn_guard::requires_probe(&network),
            );
            if isolated {
                tracing::info!("isolated diagnostics disabled optional public STUN probes");
            }
            if enable_udp_reask || kad_network_enabled {
                tracing::info!(?source, "eD2K public IPv4 fallback selected");
                if source != StunSource::Off {
                    tasks.push(tokio::spawn(run_ed2k_public_ip_probe(
                        emulebb_ed2k::networking::EgressBinding::new(
                            network.bind_ip,
                            network.egress_route.clone(),
                        ),
                        self.vpn_guard_egress.subscribe(),
                        ed2k_public_ip.clone(),
                        reachability_writer.clone(),
                        (source == StunSource::Public)
                            .then(emulebb_ed2k::stun::StunPublicIpProbe::default),
                        Arc::clone(&shutdown),
                    )));
                }
                start_stun_mapping_sample(
                    source,
                    enable_udp_reask,
                    emulebb_diagnostics::configured_writer_directory().is_some(),
                    || {
                        tasks.push(tokio::spawn(run_ed2k_stun_mapping_sample(
                            emulebb_ed2k::networking::EgressBinding::new(
                                network.bind_ip,
                                network.egress_route.clone(),
                            ),
                            network.ed2k.dns.clone(),
                            Arc::clone(&shutdown),
                        )));
                    },
                );
            }
        }
        // Requester-side Kad UDP firewall self-check driver (oracle CUDPFirewallTester).
        // Drives FIREWALLED2_REQ-independent OP_FWCHECKUDPREQ rounds against open
        // v6+ helpers and feeds the peer-confirmed external UDP port back into
        // reachability. Off only when the operator disables it.
        if kad_network_enabled && network.kad_udp_firewall_check_enabled {
            tasks.push(tokio::spawn(
                kad_udp_firewall_check::run_kad_udp_firewall_check_loop(
                    kad_udp_firewall_check::KadUdpFirewallCheckOptions {
                        dht: dht.clone(),
                        transfer_runtime: Arc::clone(&self.ed2k_transfers),
                        ed2k_listener: Arc::clone(&ed2k_listener),
                        server_state: Arc::clone(&server_state),
                        kad_firewall: Arc::clone(&kad_firewall),
                        reachability: ed2k_public_ip.clone(),
                        reachability_writer: reachability_writer.clone(),
                        network: network.clone(),
                        recheck_signal: recheck_signal.subscribe(),
                        shutdown: Arc::clone(&shutdown),
                    },
                ),
            ));
        }
        // Requester-side Kad TCP firewall recheck driver (oracle FirewalledCheck
        // / GetRecheckIP). Open v7+ helpers receive KADEMLIA2_FIREWALLED2_REQ
        // and confirm TCP reachability on accepted inbound sockets. The Kad
        // verdict is independent of the eD2K server's reachability evidence.
        if kad_network_enabled && network.kad_tcp_firewall_check_enabled {
            tasks.push(tokio::spawn(
                kad_tcp_firewall_check::run_kad_tcp_firewall_check_loop(
                    kad_tcp_firewall_check::KadTcpFirewallCheckOptions {
                        dht: dht.clone(),
                        ed2k_listener: Arc::clone(&ed2k_listener),
                        kad_firewall: Arc::clone(&kad_firewall),
                        reachability: self.ed2k_reachability.clone(),
                        reachability_writer: reachability_writer.clone(),
                        network: network.clone(),
                        recheck_signal: recheck_signal.subscribe(),
                        shutdown: Arc::clone(&shutdown),
                    },
                ),
            ));
        }
        let kad_firewall_recheck = (kad_network_enabled
            && (network.kad_tcp_firewall_check_enabled || network.kad_udp_firewall_check_enabled))
            .then_some(recheck_signal);
        tasks.push(tokio::spawn(run_kad_udp_key_public_ip_sync(
            dht.clone(),
            self.ed2k_reachability.clone(),
            Arc::clone(&kad_firewall),
            kad_firewall_recheck.clone(),
            Arc::clone(&shutdown),
        )));
        {
            let mut abort_handles = Vec::with_capacity(tasks.len() + 1);
            abort_handles.push(server_task.abort_handle());
            abort_handles.extend(tasks.iter().map(|task| task.abort_handle()));
            let installed = vpn_registration.install_io(vpn_guard::GuardedP2pIo {
                dht: dht.clone(),
                tasks: abort_handles,
                reachability: Arc::clone(&reachability),
                nat: Arc::clone(&nat),
                downloads: Arc::clone(&self.ed2k_download_tasks),
            });
            if !installed {
                listener_task.abort();
                server_task.abort();
                anyhow::bail!(PeerStartupInterrupted::NoLongerAdmitted);
            }
        }
        pending_dht.0.take();
        *runtime_guard = Some(Ed2kRuntime {
            buddy_registry,
            local_endpoints: Some(local_endpoints),
            search_handle,
            server_state,
            server_control,
            dht,
            callback_sessions,
            kad_persistence_finished: false,
            kad_publish_cache_checkpoint,
            kad_firewall: Arc::clone(&kad_firewall),
            reachability,
            nat,
            shutdown,
            listener_task: Some((cancel.clone(), listener_task)),
            vpn_registration: Some(vpn_registration),
            server_connect_plan,
            server_task,
            kad_firewall_recheck,
            tasks: std::mem::take(&mut tasks.0),
        });
        self.ed2k_startup.lock().take();
        kad_handoff.commit();
        drop(runtime_guard);
        self.start_download_scheduler();
        self.queue_ed2k_shared_catalog_publish();
        let status = self.ed2k_status().await;
        tracing::info!(
            running = status.running,
            connected = status.connected,
            "ED2K runtime started for connect request"
        );
        Ok(status)
    }

    /// Disconnect only the eD2K server session. Kad, the shared UDP socket,
    /// peer transfers, and NAT state remain available for an independent
    /// server reconnect.
    pub async fn disconnect_ed2k_server(&self) -> Result<NetworkStatus> {
        let runtime_guard = self.ed2k_runtime.lock().await;
        self.cancel_p2p_startup();
        if let Some(runtime) = runtime_guard.as_ref() {
            if runtime.shutdown.load(Ordering::Acquire) {
                runtime.server_control.disable();
            } else {
                let retired = tokio::time::timeout(
                    ED2K_SERVER_RETIRE_TIMEOUT,
                    runtime.server_control.disable_and_wait(),
                )
                .await;
                if !runtime.shutdown.load(Ordering::Acquire) {
                    retired
                        .context("timed out waiting for ED2K server session retirement")?
                        .context("failed to retire ED2K server session")?;
                }
            }
        }
        drop(runtime_guard);
        Ok(self.ed2k_status().await)
    }

    fn cancel_p2p_startup(&self) {
        self.ed2k_stop_generation.fetch_add(1, Ordering::Release);
        self.vpn_guard_egress.send_modify(|_| {});
        if let Some(startup) = self.ed2k_startup.lock().as_ref() {
            startup.cancel.cancel();
        }
    }

    /// Drain the exact retired generation after its socket and task fence has closed.
    pub(super) async fn retire_vpn_guard_runtime(
        &self,
        cancel: &Arc<CancellationToken>,
    ) -> Option<PeerRuntimeRecovery> {
        let _startup = self.ed2k_startup_serial.lock().await;
        let (mut runtime, recovery) = {
            let _finalizing = self.kad_finalization.lock().await;
            let mut slot = self.ed2k_runtime.lock().await;
            if !slot.as_ref().is_some_and(|runtime| {
                runtime
                    .vpn_registration
                    .as_ref()
                    .is_some_and(|guard| guard.owns(cancel))
            }) {
                return None;
            }
            let runtime = slot.take().expect("verified the retiring runtime");
            let recovery = PeerRuntimeRecovery {
                mode: runtime.server_connect_plan.borrow().mode().clone(),
                server_enabled: runtime.server_control.is_enabled(),
                stop_generation: self.initial_p2p_generation(),
            };
            (runtime, recovery)
        };
        let _abort_listener = AbortNetworkOnDrop(
            runtime
                .listener_task
                .iter()
                .map(|(_, task)| task.abort_handle())
                .collect(),
        );
        *self.ed2k_reask_handle.lock().unwrap() = None;
        tracing::warn!("Retired the shared P2P runtime after losing its admitted route");

        drain_p2p_listener(runtime.listener_task.take()).await;
        let _ = (&mut runtime.server_task).await;
        for task in std::mem::take(&mut runtime.tasks) {
            let _ = task.await;
        }

        // Snapshot after senders have stopped while the retired DHT still owns
        // routing data. A failed snapshot must not skip NAT or task cleanup.
        if !runtime.kad_persistence_finished
            && let Err(error) = self
                .finish_runtime_kad_persistence(
                    &runtime.dht,
                    runtime.kad_publish_cache_checkpoint.as_ref(),
                )
                .await
        {
            tracing::warn!(%error, "failed to persist Kad during P2P retirement");
        }
        // Let the old gateway owner finish releasing grants before a replacement
        // reuses its internal ports, including NAT-PMP's address-and-port key.
        if let Err(error) = runtime.nat.stop().await {
            tracing::warn!(%error, "revoked P2P runtime could not finish NAT retirement");
        }
        // Preserve route recovery after a reported checkpoint failure.
        let _ = self.finish_disconnected_download_tasks().await;
        // Release held admissions even while offline. This owner still holds
        // the startup barrier and has drained the old callback producers.
        self.ed2k_transfers.retire_callback_tickets();
        Some(recovery)
    }

    async fn finish_runtime_kad_persistence(
        &self,
        dht: &DhtNode,
        checkpoint: Option<&Arc<crate::kad_publish_cache::KadPublishCacheCheckpoint>>,
    ) -> Result<()> {
        let persistence = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        if let Some(hints) = &self.nat_port_hints
            && let Err(error) = hints.save(&persistence, true).await
        {
            // Like startup, an optional preference must not prevent safe retirement.
            tracing::warn!(%error, "automatic port preferences could not be saved at shutdown");
        }
        let publish_result =
            if let (Some(checkpoint), Some(local_store)) = (checkpoint, &self.kad_local_store) {
                checkpoint.finish(local_store, &persistence).await
            } else {
                Ok(())
            };
        // The clean disconnect owns the last hint snapshot. There is no
        // socket evidence to restore and no detached writer on a retired route.
        let buddy_result =
            kad_buddy::finish_candidates(&self.kad_buddy_candidates, &persistence).await;
        if let Err(error) = &buddy_result {
            tracing::warn!(%error, "Kad Buddy candidate checkpoint failed");
        }
        // WHY: A publish-cache failure must leave routing its own final save attempt.
        let routing_result = persistence.finish_kad(dht).await;
        if let Err(error) = routing_result {
            if let Err(cache_error) = publish_result {
                tracing::warn!(%cache_error, "Kad publish cache final checkpoint failed");
            }
            return Err(error.into());
        }
        publish_result?;
        buddy_result
    }

    /// Finish the upload queue snapshot before daemon network teardown.
    pub async fn finish_upload_wait_checkpoint(&self) -> Result<()> {
        self.ed2k_transfers.finish_upload_wait_checkpoint().await
    }

    /// Finish the final Kad snapshot while its source runtime is still owned.
    pub async fn finish_kad_persistence(&self) -> Result<()> {
        // The persistence owner also publishes committed settings and server
        // plans through the runtime slot. Never wait on it with that slot held.
        // Serialize finalization separately so retirement cannot drop the
        // source and concurrent disconnects still issue just one final save.
        let _finalizing = self.kad_finalization.lock().await;
        let (dht, checkpoint) = {
            let slot = self.ed2k_runtime.lock().await;
            let Some(runtime) = slot.as_ref().filter(|r| !r.kad_persistence_finished) else {
                return Ok(());
            };
            (
                runtime.dht.clone(),
                runtime.kad_publish_cache_checkpoint.clone(),
            )
        };
        self.finish_runtime_kad_persistence(&dht, checkpoint.as_ref())
            .await?;
        if let Some(runtime) = self.ed2k_runtime.lock().await.as_mut()
            && runtime.dht.same_instance(&dht)
        {
            runtime.kad_persistence_finished = true;
        }
        Ok(())
    }

    pub async fn disconnect_ed2k(&self) -> Result<NetworkStatus> {
        let core = self.clone();
        // WHY: Once final persistence seals admission, the runtime must retire
        // even if the save fails or the caller stops waiting.
        tokio::spawn(async move {
            let persisted = core.finish_kad_persistence().await;
            let disconnected = core.disconnect_ed2k_after_persistence().await;
            persisted.and(disconnected)
        })
        .await?
    }

    /// Stop network tasks during daemon exit even if the final snapshot failed.
    pub async fn disconnect_ed2k_after_persistence(&self) -> Result<NetworkStatus> {
        // Drop the reask detach handle so post-disconnect downloads stay on TCP
        // and the closed command channel lets the (aborted) loop wind down.
        *self.ed2k_reask_handle.lock().unwrap() = None;
        let runtime = {
            let _finalizing = self.kad_finalization.lock().await;
            let mut slot = self.ed2k_runtime.lock().await;
            self.cancel_p2p_startup();
            self.state.lock().await.kad_requested = false;
            slot.take()
        };
        if let Some(runtime) = runtime {
            let mut handles = Vec::with_capacity(runtime.tasks.len() + 2);
            handles.push(runtime.server_task.abort_handle());
            handles.extend(runtime.tasks.iter().map(|task| task.abort_handle()));
            handles.extend(
                runtime
                    .listener_task
                    .iter()
                    .map(|(_, task)| task.abort_handle()),
            );
            let _abort_on_drop = AbortNetworkOnDrop(handles);
            runtime.reachability.lock().retire();
            runtime.shutdown.store(true, Ordering::SeqCst);
            runtime.buddy_registry.clear_inbound();
            self.ed2k_download_tasks.quiesce_now();
            runtime.dht.close_transport();
            if let Some((cancel, _)) = &runtime.listener_task {
                cancel.cancel();
            }
            runtime.server_control.wake_supervisor();
            let Ed2kRuntime {
                server_task,
                tasks,
                listener_task,
                vpn_registration: _vpn_registration,
                nat,
                ..
            } = runtime;
            for task in &tasks {
                task.abort();
            }
            drain_p2p_listener(listener_task).await;
            retire_ed2k_server_task(server_task).await;
            for task in tasks {
                let _ = task.await;
            }
            // WHY: REST disconnect must not hang behind network cleanup after a failed
            // server dial; the runtime has already been removed and tasks aborted.
            match tokio::time::timeout(Duration::from_secs(2), nat.stop()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "NAT cleanup failed"),
                Err(_) => {
                    // The manager will outlive its registration. Disable any
                    // remaining deletes before the route can be reused.
                    nat.request_route_loss();
                    tracing::warn!("NAT cleanup still pending at disconnect");
                }
            }
        }
        self.finish_disconnected_download_tasks().await?;
        Ok(self.ed2k_status().await)
    }

    async fn finish_disconnected_download_tasks(&self) -> Result<()> {
        let report = self
            .ed2k_download_tasks
            .stop_and_drain(self.ed2k_transfers.checkpoint_dirty_download_progress())
            .await;
        // Release detached-reask and active-worker source leases only after every
        // tracked download task has stopped, so no worker can reacquire a lease
        // after the reset while disconnect is still completing.
        {
            let mut state = self.state.lock().await;
            for endpoint in state.download_source_registry.reset_leases() {
                state.active_download_peer_endpoints.remove(&endpoint);
            }
        }
        if let Err(error) = &report.checkpoint {
            tracing::warn!(
                forced_task_count = report.forced_task_count,
                "failed to persist final ED2K download progress during shutdown: {error:#}"
            );
        }
        report.checkpoint.map(|_| ())
    }
}

/// Keep persisted Kad receiver-key bindings aligned with the single live
/// public-IP source used by server login, STUN and firewall checks.
async fn run_kad_udp_key_public_ip_sync(
    dht: DhtNode,
    reachability: ExternalReachability,
    firewall: Arc<Mutex<KadFirewallState>>,
    recheck: Option<tokio::sync::watch::Sender<u64>>,
    shutdown: Arc<AtomicBool>,
) {
    let mut observed = reachability.public_ip_cursor();
    observed.address = dht.public_ip_for_udp_keys();
    let mut had_address = observed.address.is_some();
    while !shutdown.load(Ordering::Acquire) {
        reachability.wait_for_public_ip_update(observed).await;
        let mut state = firewall.lock().await;
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        // A route can change again while this task waits for the firewall.
        // Only install the most recent binding. Retain its revision across
        // the asynchronous key update so a fast loss and return is seen.
        let latest = reachability.public_ip_cursor();
        let current = latest.address;
        // Invalidate helper reservations and verdicts under the same lock
        // used by incoming replies. A WAN change does not replace the sockets.
        let needs_recheck = had_address
            || state.udp_verified
            || state.tcp_firewalled_verdict.is_some()
            || state.udp_check_in_progress()
            || state.tcp_recheck_in_progress();
        *state = KadFirewallState::default();
        dht.set_public_ip_for_udp_keys(current).await;
        drop(state);
        observed = latest;
        had_address |= current.is_some();
        if needs_recheck
            && dht.is_running()
            && let Some(signal) = &recheck
        {
            signal.send_modify(|generation| *generation = generation.wrapping_add(1));
        }
    }
}

#[cfg(test)]
mod ed2k_startup_candidate_tests {
    use std::{
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use emulebb_ed2k::{
        MappedEndpoint, MappingExposure, MappingLease, MappingSpec, NatBackend, NatConfig,
        NatStatus, PortMappingProvider, TransportProtocol,
    };

    use super::*;

    #[test]
    fn automatic_startup_classifies_only_transient_socket_failures() {
        use std::io::ErrorKind;
        for (kind, transient) in [
            (ErrorKind::AddrNotAvailable, true),
            (ErrorKind::NetworkUnreachable, true),
            (ErrorKind::NetworkDown, true),
            (ErrorKind::AddrInUse, false),
            (ErrorKind::PermissionDenied, false),
            (ErrorKind::InvalidInput, false),
        ] {
            let io = std::io::Error::from(kind);
            let error = startup_socket_error(anyhow::Error::new(io).context("bind TCP"));
            assert_eq!(error.is::<PeerStartupInterrupted>(), transient, "{kind:?}");
            assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), kind);
            assert_eq!(
                forwarded_bind_conflict(&error),
                matches!(kind, ErrorKind::AddrInUse | ErrorKind::PermissionDenied)
            );
            let kad = emulebb_kad_dht::DhtError::Net(std::io::Error::from(kind).into());
            let error = startup_socket_error(anyhow::Error::new(kad).context("UDP socket options"));
            assert!(!forwarded_bind_conflict(&error));
            assert_eq!(error.is::<PeerStartupInterrupted>(), transient, "{kind:?}");
        }
    }

    #[test]
    fn isolated_diagnostics_never_override_vpn_guard_or_regular_stun() {
        assert!(!skip_optional_stun(true, || panic!("guarded route")));
        assert!(!skip_optional_stun(false, || false));
        assert_eq!(
            skip_optional_stun(false, || true),
            cfg!(feature = "packet-diagnostics"),
        );
    }

    #[test]
    fn disabled_public_stun_can_only_reuse_required_guard_observations() {
        for (guard_probes, expected) in [(false, StunSource::Off), (true, StunSource::GuardOnly)] {
            let source = StunSource::select(false, guard_probes);
            assert_eq!(source, expected);
            start_stun_mapping_sample(source, true, true, || panic!("unexpected public probe"));
            assert_eq!(StunSource::select(true, guard_probes), StunSource::Public);
        }
    }

    #[test]
    fn startup_stun_mapping_sample_requires_reask_and_active_packet_diagnostics() {
        for (reask, configured) in [(true, false), (false, true), (false, false)] {
            start_stun_mapping_sample(StunSource::Public, reask, configured, || {
                panic!("unexpected STUN sample")
            });
        }

        let mut started = false;
        start_stun_mapping_sample(StunSource::Public, true, true, || started = true);
        assert_eq!(started, cfg!(feature = "packet-diagnostics"));
    }

    struct StartupProvider {
        release_calls: AtomicUsize,
    }

    struct TaskDropProbe(Arc<AtomicBool>);

    impl Drop for TaskDropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl PortMappingProvider for StartupProvider {
        fn backend(&self) -> NatBackend {
            NatBackend::PcpNatpmp
        }

        fn reconcile<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            config: &'life1 NatConfig,
            mappings: &'life2 [MappingSpec],
            status: Arc<RwLock<NatStatus>>,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let mut status = status.write().await;
                status.enabled = true;
                status.backend = Some(NatBackend::PcpNatpmp);
                status.mappings = mappings
                    .iter()
                    .map(|mapping| MappedEndpoint {
                        name: mapping.name.clone(),
                        protocol: mapping.protocol,
                        local_addr: mapping.local_addr,
                        external_addr: mapping.local_addr,
                        lease: MappingLease::finite(Duration::from_secs(
                            config.lease_duration_secs.into(),
                        )),
                        backend: NatBackend::PcpNatpmp,
                    })
                    .collect();
                Ok(())
            })
        }

        fn release<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _config: &'life1 NatConfig,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.release_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn failed_post_nat_startup_releases_mapping_and_clears_reachability() {
        let provider = Arc::new(StartupProvider {
            release_calls: AtomicUsize::new(0),
        });
        let nat = Arc::new(
            NatManagerBuilder::new(NatConfig {
                enabled: true,
                backend_order: vec![NatBackend::PcpNatpmp],
                lease_duration_secs: 3_600,
                ..NatConfig::default()
            })
            .with_mappings(vec![MappingSpec {
                name: "ed2k_tcp".to_string(),
                local_addr: "192.0.2.10:4662".parse().unwrap(),
                protocol: TransportProtocol::Tcp,
                exposure: MappingExposure::Required,
                preferred_external_port: None,
            }])
            .with_provider(provider.clone())
            .build(),
        );
        let reachability_authority = ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let candidate = Ed2kStartupCandidate::new(nat, reachability_authority.begin_runtime());
        let reachability_writer = candidate.reachability_writer();
        candidate.nat().start().await.unwrap();
        reachability_writer.set_fallback_public_ip(Ipv4Addr::new(203, 0, 113, 10));
        reachability_writer.set_nat_mapped_ports(
            emulebb_ed2k::reachability::NatPortGrant::new(46_620, None),
            emulebb_ed2k::reachability::NatPortGrant::new(46_630, None),
        );
        reachability_writer.set_peer_confirmed_udp_port(46_640);

        let error = candidate
            .rollback(anyhow::anyhow!("forced post-NAT startup failure"))
            .await;

        assert_eq!(error.to_string(), "forced post-NAT startup failure");
        assert_eq!(provider.release_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            reachability.snapshot(),
            emulebb_ed2k::reachability::ReachabilitySnapshot::default()
        );
        assert_eq!(
            reachability_writer.set_fallback_public_ip(Ipv4Addr::LOCALHOST),
            emulebb_ed2k::reachability::ReachabilityUpdate::RejectedStale
        );
    }

    #[tokio::test]
    async fn reconnect_candidate_rejects_delayed_old_generation_write() {
        let reachability_authority = ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();

        let first = Ed2kStartupCandidate::new(
            Arc::new(NatManager::default()),
            reachability_authority.begin_runtime(),
        );
        let first_writer = first.reachability_writer();
        first_writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 10));
        let (_first_nat, first_lease) = first.install();

        let (release_old_writer, release_old_writer_rx) = tokio::sync::oneshot::channel();
        let delayed_write = tokio::spawn(async move {
            release_old_writer_rx.await.unwrap();
            first_writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 11))
        });

        let second = Ed2kStartupCandidate::new(
            Arc::new(NatManager::default()),
            reachability_authority.begin_runtime(),
        );
        let second_writer = second.reachability_writer();
        second_writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 20));
        let (_second_nat, _second_lease) = second.install();

        release_old_writer.send(()).unwrap();
        assert_eq!(
            delayed_write.await.unwrap(),
            emulebb_ed2k::reachability::ReachabilityUpdate::RejectedStale
        );
        drop(first_lease);
        assert_eq!(reachability.get(), Some(Ipv4Addr::new(198, 51, 100, 20)));
    }

    #[tokio::test(start_paused = true)]
    async fn server_retirement_timeout_aborts_and_joins_supervisor() {
        let task_dropped = Arc::new(AtomicBool::new(false));
        let task_dropped_for_task = Arc::clone(&task_dropped);
        let server_task = tokio::spawn(async move {
            let _drop_probe = TaskDropProbe(task_dropped_for_task);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        let retirement = tokio::spawn(retire_ed2k_server_task(server_task));
        tokio::task::yield_now().await;

        tokio::time::advance(ED2K_SERVER_RETIRE_TIMEOUT + Duration::from_millis(1)).await;
        retirement.await.unwrap();

        assert!(task_dropped.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod ban_prune_tests {
    use super::*;
    use emulebb_ed2k::ban_store::{BanStore, BanStoreRetainedCounts, CLIENT_BAN_TIME};

    #[test]
    fn kad_ip_policy_observes_filter_reload_and_shared_bans() {
        let filters = emulebb_ed2k::ipfilter::IpFilter::default();
        let bans = Arc::new(BanStore::new());
        let policy = kad_ip_filter(filters.clone(), Arc::clone(&bans));
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        assert!(!policy(ip));

        filters.reload_from("192.0.2.10 - 192.0.2.10 , 0 , Example", 127);
        assert!(policy(ip));
        filters.reload_from("", 127);
        assert!(!policy(ip));

        bans.ban(Some(ip), None);
        assert!(policy(ip));
        bans.unban(Some(ip), None);
        assert!(!policy(ip));
    }

    #[tokio::test]
    async fn ban_prune_loop_reclaims_expired_entries_and_honors_shutdown() {
        const EXPIRED_HASH: [u8; 16] = [1; 16];
        const FRESH_HASH: [u8; 16] = [2; 16];

        let ban_store = Arc::new(BanStore::new());
        let start = std::time::Instant::now();
        let expired_ip = Ipv4Addr::new(192, 0, 2, 10);
        let fresh_ip = Ipv4Addr::new(192, 0, 2, 11);
        ban_store.ban_at(Some(expired_ip), Some(EXPIRED_HASH), start);
        ban_store.ban_at(
            Some(fresh_ip),
            Some(FRESH_HASH),
            start + CLIENT_BAN_TIME - Duration::from_secs(10),
        );
        assert_eq!(
            ban_store.retained_entry_counts(),
            BanStoreRetainedCounts {
                ip: 2,
                user_hash: 2,
            }
        );

        let prune_at = start + CLIENT_BAN_TIME + Duration::from_secs(1);
        let shutdown = Arc::new(AtomicBool::new(false));
        let handle = tokio::spawn(run_ed2k_ban_prune_loop_with_clock(
            Arc::clone(&ban_store),
            Arc::clone(&shutdown),
            Duration::from_millis(5),
            move || prune_at,
        ));

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if ban_store.retained_entry_counts()
                    == (BanStoreRetainedCounts {
                        ip: 1,
                        user_hash: 1,
                    })
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("ban prune loop did not reclaim expired entries");

        assert!(!ban_store.is_banned_at(Some(expired_ip), Some(&EXPIRED_HASH), prune_at));
        assert!(ban_store.is_banned_at(Some(fresh_ip), Some(&FRESH_HASH), prune_at));
        assert!(!handle.is_finished());
        shutdown.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("ban prune loop did not stop on shutdown")
            .expect("ban prune loop panicked");
    }
}
