use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use emulebb_pcpnatpmp::{
    Client, ConfigureSocket, GatewayEpochs, MappingInfo, MappingRequest, ServerSelection,
    TransportProtocol as PcpTransportProtocol,
};
#[cfg(test)]
use tokio::time::Instant;
use tokio::{sync::RwLock, task};
use tracing::{info, warn};

use super::{
    MappedEndpoint, MappingDeadline, MappingExposure, MappingLease, MappingSpec, NatBackend,
    NatConfig, NatStatus, PortMappingProvider, SelectedGateway, TransportProtocol,
};
use crate::networking::EgressBinding;

const PCP_PORT: u16 = 5351;

enum WorkerCommand {
    Reconcile {
        config: NatConfig,
        mappings: Vec<MappingSpec>,
        response: mpsc::SyncSender<(u64, Result<ReconcileOutcome>)>,
    },
    Release {
        timeout: Duration,
        response: mpsc::SyncSender<()>,
    },
    Shutdown,
}

#[derive(Debug)]
struct ReconcileOutcome {
    gateway: SelectedGateway,
    observed_external_addresses: Vec<String>,
    mappings: Vec<MappedEndpoint>,
    protocol: String,
    preferred_error: Option<String>,
    refused_mappings: Vec<MappingSpec>,
    invalidated_mappings: Vec<MappingSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MappingFingerprint {
    source_ip: Ipv4Addr,
    selection: ServerSelection,
    mappings: Vec<MappingSpec>,
}

#[derive(Debug)]
pub(super) struct RetainedRenewal;

impl std::fmt::Display for RetainedRenewal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("renewal of retained PCP/NAT-PMP lease failed")
    }
}

struct OwnedMapping {
    spec: MappingSpec,
    client: Client,
    server: Ipv4Addr,
    generation: u64,
    terminal: bool,
}

#[derive(Default)]
struct WorkerState {
    binding: Option<EgressBinding>,
    stopping: super::MappingStop,
    route_lost: Arc<AtomicBool>,
    route: Option<(Ipv4Addr, ServerSelection)>,
    active: Vec<OwnedMapping>,
    epochs: GatewayEpochs,
    generation: u64,
}

impl WorkerState {
    fn check_route(&self, source: Ipv4Addr) -> Result<Option<u32>> {
        if self.route_lost.load(Ordering::Acquire) {
            bail!("PCP/NAT-PMP route retired");
        }
        let Some(binding) = &self.binding else {
            return Ok(None);
        };
        if binding.address != source {
            bail!("PCP/NAT-PMP source differs from the admitted P2P interface");
        }
        binding.interface_index("PCP/NAT-PMP control")
    }

    fn release_all(&mut self, timeout: Duration) {
        if let Some((source, _)) = self.route
            && self.check_route(source).is_err()
        {
            // The old gateway address may now identify a different router.
            self.route_lost.store(true, Ordering::Release);
        }
        for mut mapping in self.active.drain(..).rev() {
            mapping.client.release_all(timeout);
        }
        self.route = None;
        self.epochs = GatewayEpochs::default();
    }

    fn map_or_renew(
        &mut self,
        request: &MappingFingerprint,
        spec: &MappingSpec,
        lifetime: u32,
        timeout: Duration,
    ) -> Result<MappingInfo> {
        let prior = self
            .active
            .iter()
            .find(|entry| entry.spec == *spec)
            .map(|entry| (entry.server, entry.generation));
        let result = self.request_mapping(request, spec, lifetime, timeout);
        // An error can contain the only evidence of a gateway restart. Retire
        // every grant from the old epoch, even an idle sibling transport.
        // Never delete old tuples on a restarted gateway.
        let epochs = &self.epochs;
        let stale = |(ip, generation)| epochs.generation(ip) != generation;
        let mut restarted = prior.is_some_and(stale);
        for entry in self.active.extract_if(.., |entry| {
            stale((entry.server, entry.generation)) && (result.is_err() || entry.spec != *spec)
        }) {
            restarted = true;
            entry.client.retire_replaced();
        }
        if let Ok(info) = &result
            && let Some(entry) = self.active.iter_mut().find(|entry| entry.spec == *spec)
        {
            entry.server = info.server_ip;
            entry.generation = epochs.generation(entry.server);
        }
        if restarted {
            self.generation = self.generation.wrapping_add(1);
            warn!(gateway_generation = self.generation, transport = ?spec.protocol,
                "gateway epoch changed, retired earlier mappings");
        }
        result
    }

    fn request_mapping(
        &mut self,
        request: &MappingFingerprint,
        spec: &MappingSpec,
        lifetime: u32,
        timeout: Duration,
    ) -> Result<MappingInfo> {
        let index = self.check_route(request.source_ip)?;
        let mut prior = self.active.iter_mut().find(|entry| entry.spec == *spec);
        if let Some(entry) = prior.as_deref_mut()
            && !entry.terminal
        {
            let result = entry
                .client
                .renew_tracked(0, lifetime, timeout, &mut self.epochs);
            // Changing the lifetime cannot revive a failed native flow.
            // Retry policy independently gates when the next request may run.
            entry.terminal = result.as_ref().is_err_and(|error| {
                error.is::<emulebb_pcpnatpmp::MappingRefusal>()
                    || error.is::<emulebb_pcpnatpmp::TerminalMappingFailure>()
            });
            return result.context(RetainedRenewal);
        }

        // WHY: pcp_wait drives every timer in its context, including grants
        // omitted from a retry. Give TCP and UDP independent contexts on the
        // same worker so neither can renew or consume the other's response.
        let configure = index.map(|index| {
            let pin: ConfigureSocket = Arc::new(move |sock| {
                emulebb_kad_dht::socket_opts::pin_egress_to_interface(
                    socket2::SockRef::from(&sock),
                    Some(index),
                )
            });
            pin
        });
        let mut client = Client::new_with_socket_config(
            request.source_ip,
            request.selection,
            Arc::clone(&self.route_lost),
            configure,
        )?;
        let info = map_spec(
            &mut client,
            lifetime,
            request.source_ip,
            timeout,
            spec,
            &mut self.epochs,
        )?;
        let entry = OwnedMapping {
            spec: spec.clone(),
            client,
            server: info.server_ip,
            generation: self.epochs.generation(info.server_ip),
            terminal: false,
        };
        if let Some(prior) = prior {
            std::mem::replace(prior, entry).client.retire_replaced();
        } else {
            self.active.push(entry);
        }
        Ok(info)
    }
}

/// PCP v2 / PCP v1 / NAT-PMP v0 provider backed by the shared native fork.
pub struct PcpNatPmpPortMappingProvider {
    stopping: super::MappingStop,
    route_lost: Arc<AtomicBool>,
    sender: mpsc::Sender<WorkerCommand>,
    worker: StdMutex<Option<thread::JoinHandle<()>>>,
}

impl Default for PcpNatPmpPortMappingProvider {
    fn default() -> Self {
        Self::for_binding(None)
    }
}

impl PcpNatPmpPortMappingProvider {
    pub(super) fn for_binding(binding: Option<EgressBinding>) -> Self {
        let (sender, receiver) = mpsc::channel();
        let route_lost = Arc::default();
        let worker_route = Arc::clone(&route_lost);
        let stopping = super::MappingStop::default();
        let worker_stop = stopping.clone();
        let worker = thread::Builder::new()
            .name("emulebb-pcpnatpmp".to_string())
            .spawn(move || worker_loop(receiver, worker_route, binding, worker_stop))
            .expect("failed to start libpcpnatpmp worker");
        Self {
            stopping,
            route_lost,
            sender,
            worker: StdMutex::new(Some(worker)),
        }
    }
}

impl Drop for PcpNatPmpPortMappingProvider {
    fn drop(&mut self) {
        let _ = self.sender.send(WorkerCommand::Shutdown);
        if let Ok(mut worker) = self.worker.lock()
            && let Some(worker) = worker.take()
        {
            let _ = worker.join();
        }
    }
}

#[async_trait]
impl PortMappingProvider for PcpNatPmpPortMappingProvider {
    fn backend(&self) -> NatBackend {
        NatBackend::PcpNatpmp
    }

    fn request_stop(&self) {
        self.stopping.request();
    }

    fn request_route_loss(&self) {
        self.route_lost.store(true, Ordering::Release);
    }

    async fn reconcile(
        &self,
        config: &NatConfig,
        mappings: &[MappingSpec],
        status: std::sync::Arc<RwLock<NatStatus>>,
    ) -> Result<()> {
        if mappings.is_empty() {
            return Ok(());
        }
        let sender = self.sender.clone();
        let config = config.clone();
        let status_config = config.clone();
        let mappings = mappings.to_vec();
        let (generation, result) = task::spawn_blocking(move || {
            let (response_tx, response_rx) = mpsc::sync_channel(1);
            sender
                .send(WorkerCommand::Reconcile {
                    config,
                    mappings,
                    response: response_tx,
                })
                .map_err(|_| anyhow!("libpcpnatpmp worker stopped"))?;
            response_rx
                .recv()
                .map_err(|_| anyhow!("libpcpnatpmp worker dropped its response"))
        })
        .await
        .context("libpcpnatpmp reconcile task failed")??;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = status.write().await;
        // Keep a matched reset visible even on a denied or timed-out MAP.
        guard.backend = Some(NatBackend::PcpNatpmp);
        guard.gateway_generation = generation;
        let outcome = result?;
        guard.enabled = true;
        guard.gateway_discovered = true;
        guard.protocol = Some(outcome.protocol);
        guard.bind_ip = status_config.bind_ip;
        guard.pcp_server_ip = status_config.pcp_server_ip;
        guard.igd_ip = status_config.igd_ip;
        guard.minissdpd_socket = status_config.minissdpd_socket;
        guard.ssdp_local_port = status_config.ssdp_local_port;
        guard.external_ip_override = status_config.external_ip_override;
        guard.gateway = Some(outcome.gateway);
        guard.observed_external_addresses = outcome.observed_external_addresses;
        guard.mappings = outcome.mappings;
        guard.last_refresh_unix_secs = Some(now);
        guard.last_error = outcome.preferred_error;
        guard.refused_mappings = outcome.refused_mappings;
        guard.invalidated_mappings = outcome.invalidated_mappings;
        Ok(())
    }

    async fn release(&self, config: &NatConfig) -> Result<()> {
        let sender = self.sender.clone();
        let timeout = Duration::from_secs(config.discovery_timeout_secs.max(1));
        task::spawn_blocking(move || {
            let (response_tx, response_rx) = mpsc::sync_channel(1);
            sender
                .send(WorkerCommand::Release {
                    timeout,
                    response: response_tx,
                })
                .map_err(|_| anyhow!("libpcpnatpmp worker stopped"))?;
            response_rx
                .recv()
                .map_err(|_| anyhow!("libpcpnatpmp worker dropped its release response"))
        })
        .await
        .context("libpcpnatpmp release task failed")??;
        Ok(())
    }
}

fn worker_loop(
    receiver: mpsc::Receiver<WorkerCommand>,
    route_lost: Arc<AtomicBool>,
    binding: Option<EgressBinding>,
    stopping: super::MappingStop,
) {
    let mut state = WorkerState {
        binding,
        stopping,
        route_lost,
        ..WorkerState::default()
    };
    while let Ok(command) = receiver.recv() {
        match command {
            WorkerCommand::Reconcile {
                config,
                mappings,
                response,
            } => {
                let result = reconcile_blocking(&mut state, &config, &mappings);
                let _ = response.send((state.generation, result));
            }
            WorkerCommand::Release { timeout, response } => {
                state.release_all(timeout);
                let _ = response.send(());
            }
            WorkerCommand::Shutdown => break,
        }
    }
}

fn reconcile_blocking(
    state: &mut WorkerState,
    config: &NatConfig,
    mappings: &[MappingSpec],
) -> Result<ReconcileOutcome> {
    let source_ip = source_ip(config, mappings)?;
    let selection = match config.pcp_server_ip.as_deref() {
        Some(server) => ServerSelection::Explicit(SocketAddrV4::new(
            server
                .parse::<Ipv4Addr>()
                .with_context(|| format!("invalid nat.pcpServerIp {server:?}"))?,
            PCP_PORT,
        )),
        None => ServerSelection::Automatic,
    };
    let fingerprint = MappingFingerprint {
        source_ip,
        selection,
        mappings: mappings.to_vec(),
    };
    reconcile_selected(state, config, fingerprint)
}

fn reconcile_selected(
    state: &mut WorkerState,
    config: &NatConfig,
    fingerprint: MappingFingerprint,
) -> Result<ReconcileOutcome> {
    let timeout = Duration::from_secs(config.discovery_timeout_secs.max(1));
    state.check_route(fingerprint.source_ip)?;
    let route = (fingerprint.source_ip, fingerprint.selection);
    if state.route.is_some_and(|previous| previous != route) {
        state.release_all(timeout);
    }
    state.route = Some(route);
    let initial = state.active.is_empty();
    let result = refresh_mappings(state, config, &fingerprint, timeout);
    state.check_route(fingerprint.source_ip)?;
    if initial && result.is_err() {
        state.release_all(Duration::from_millis(250));
    }
    result
}

fn refresh_mappings(
    state: &mut WorkerState,
    config: &NatConfig,
    request: &MappingFingerprint,
    timeout: Duration,
) -> Result<ReconcileOutcome> {
    let mut infos = Vec::with_capacity(request.mappings.len());
    let mut successful_specs = Vec::with_capacity(request.mappings.len());
    let mut preferred_errors = Vec::new();
    let mut refused_mappings = Vec::new();
    let generation = state.generation;
    'batch: for exposure in [MappingExposure::Required, MappingExposure::Preferred] {
        for spec in request
            .mappings
            .iter()
            .filter(|spec| spec.exposure == exposure)
        {
            // A completed request can still own a grant. Retain it for
            // cleanup without starting a sibling mapping after shutdown.
            state.stopping.check()?;
            let result = state.map_or_renew(request, spec, config.lease_duration_secs, timeout);
            let restarted = generation != state.generation;
            if restarted {
                // A later UDP response can invalidate a TCP success in the
                // same batch. Expose only the post-reset evidence.
                infos.clear();
                successful_specs.clear();
            }
            match result {
                Ok(info) => {
                    infos.push(info);
                    successful_specs.push(spec.clone());
                }
                Err(error) if exposure == MappingExposure::Preferred => {
                    // Keep the native refusal classification on a UDP-only retry.
                    if request.mappings.len() == 1 {
                        return Err(error).with_context(|| {
                            format!("preferred PCP/NAT-PMP mapping {} failed", spec.name)
                        });
                    }
                    if error.is::<emulebb_pcpnatpmp::MappingRefusal>() {
                        refused_mappings.push(spec.clone());
                    }
                    let message = format!("preferred mapping {} failed: {error:#}", spec.name);
                    warn!("PCP/NAT-PMP {message}");
                    preferred_errors.push(message);
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("required PCP/NAT-PMP mapping {} failed", spec.name)
                    });
                }
            }
            if restarted {
                break 'batch;
            }
        }
    }
    if infos.is_empty() {
        bail!("PCP/NAT-PMP did not establish any mappings");
    }
    let outcome = outcome_from_infos(
        &successful_specs,
        &infos,
        preferred_errors,
        refused_mappings,
    )?;
    for spec in &outcome.invalidated_mappings {
        if let Some(index) = state.active.iter().position(|entry| entry.spec == *spec) {
            state.active.swap_remove(index).client.release_all(timeout);
        }
    }
    Ok(outcome)
}

fn map_spec(
    client: &mut Client,
    lifetime_secs: u32,
    source_ip: Ipv4Addr,
    timeout: Duration,
    spec: &MappingSpec,
    epochs: &mut GatewayEpochs,
) -> Result<MappingInfo> {
    let internal_ip = match spec.local_addr.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => ip,
        IpAddr::V4(_) => source_ip,
        IpAddr::V6(_) => bail!("PCP/NAT-PMP supports only IPv4 mapping addresses"),
    };
    let request = MappingRequest {
        internal_addr: SocketAddrV4::new(internal_ip, spec.local_addr.port()),
        protocol: match spec.protocol {
            TransportProtocol::Tcp => PcpTransportProtocol::Tcp,
            TransportProtocol::Udp => PcpTransportProtocol::Udp,
        },
        preferred_external_port: spec
            .preferred_external_port
            .unwrap_or(spec.local_addr.port()),
        lifetime_secs,
    };
    client.map_tracked(request, timeout, epochs)
}

fn outcome_from_infos(
    mappings: &[MappingSpec],
    infos: &[MappingInfo],
    mut preferred_errors: Vec<String>,
    refused_mappings: Vec<MappingSpec>,
) -> Result<ReconcileOutcome> {
    if mappings.len() != infos.len() {
        bail!(
            "libpcpnatpmp returned {} mappings for {} requests",
            infos.len(),
            mappings.len()
        );
    }
    let first = infos
        .first()
        .ok_or_else(|| anyhow!("libpcpnatpmp returned no mapping information"))?;
    let protocol = first.protocol_version.as_str().to_string();
    let mut invalidated_mappings = Vec::new();
    let mut external_addresses = Vec::new();
    let mut mapped = Vec::with_capacity(infos.len());
    for (spec, info) in mappings.iter().zip(infos) {
        if info.server_ip != first.server_ip || info.protocol_version != first.protocol_version {
            if spec.exposure == MappingExposure::Required {
                bail!("required PCP/NAT-PMP mappings selected inconsistent servers or protocols");
            }
            // Never attribute an independently negotiated UDP grant to the TCP gateway.
            invalidated_mappings.push(spec.clone());
            preferred_errors.push(format!(
                "preferred mapping {} used a different gateway or protocol",
                spec.name
            ));
            continue;
        }
        // An operator hint is not a gateway observation. Keep each reported
        // address and port together, including private upstream addresses.
        let external_ip_text = info.external_addr.ip().to_string();
        if !external_addresses.contains(&external_ip_text) {
            external_addresses.push(external_ip_text);
        }
        mapped.push(MappedEndpoint {
            name: spec.name.clone(),
            protocol: spec.protocol,
            local_addr: spec.local_addr,
            external_addr: SocketAddr::V4(info.external_addr),
            lease: MappingLease::Finite(MappingDeadline::native_grant(info)),
            backend: NatBackend::PcpNatpmp,
        });
    }
    let preferred_error = (!preferred_errors.is_empty()).then(|| preferred_errors.join("; "));
    let server_ip = first.server_ip;
    info!(
        "PCP/NAT-PMP reconcile succeeded via {protocol} server {server_ip}: mappings={}",
        mapped.len()
    );
    Ok(ReconcileOutcome {
        gateway: SelectedGateway {
            backend: NatBackend::PcpNatpmp,
            control_url: format!("pcp://{server_ip}:{PCP_PORT}"),
            local_ip: Some(first.internal_addr.ip().to_string()),
            gateway_ip: Some(server_ip.to_string()),
            external_ip: external_addresses.first().cloned(),
        },
        observed_external_addresses: external_addresses,
        mappings: mapped,
        protocol,
        preferred_error,
        refused_mappings,
        invalidated_mappings,
    })
}

fn source_ip(config: &NatConfig, mappings: &[MappingSpec]) -> Result<Ipv4Addr> {
    if let Some(bind_ip) = config.bind_ip.as_deref() {
        return bind_ip
            .parse::<Ipv4Addr>()
            .with_context(|| format!("nat.bindIp must be an IPv4 address, got {bind_ip:?}"));
    }
    mappings
        .iter()
        .find_map(|mapping| match mapping.local_addr.ip() {
            IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
            _ => None,
        })
        .ok_or_else(|| {
            anyhow!("PCP/NAT-PMP requires nat.bindIp or an explicit IPv4 mapping address")
        })
}

#[cfg(test)]
#[path = "pcpnatpmp/tests.rs"]
mod tests;
