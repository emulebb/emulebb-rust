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
    Client, MappingInfo, MappingRequest, ServerSelection, TransportProtocol as PcpTransportProtocol,
};
use tokio::{sync::RwLock, task, time::Instant};
use tracing::{info, warn};

use super::{
    MappedEndpoint, MappingExposure, MappingLease, MappingSpec, NatBackend, NatConfig, NatStatus,
    PortMappingProvider, SelectedGateway, TransportProtocol,
};

const PCP_PORT: u16 = 5351;

enum WorkerCommand {
    Reconcile {
        config: NatConfig,
        mappings: Vec<MappingSpec>,
        response: mpsc::SyncSender<Result<ReconcileOutcome>>,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MappingFingerprint {
    source_ip: Ipv4Addr,
    selection: ServerSelection,
    mappings: Vec<MappingSpec>,
}

#[derive(Default)]
struct WorkerState {
    route_lost: Arc<AtomicBool>,
    client: Option<Client>,
    fingerprint: Option<MappingFingerprint>,
    active_mappings: Vec<MappingSpec>,
}

/// PCP v2 / PCP v1 / NAT-PMP v0 provider backed by the shared native fork.
pub struct PcpNatPmpPortMappingProvider {
    route_lost: Arc<AtomicBool>,
    sender: mpsc::Sender<WorkerCommand>,
    worker: StdMutex<Option<thread::JoinHandle<()>>>,
}

impl Default for PcpNatPmpPortMappingProvider {
    fn default() -> Self {
        let (sender, receiver) = mpsc::channel();
        let route_lost = Arc::default();
        let worker_route = Arc::clone(&route_lost);
        let worker = thread::Builder::new()
            .name("emulebb-pcpnatpmp".to_string())
            .spawn(move || worker_loop(receiver, worker_route))
            .expect("failed to start libpcpnatpmp worker");
        Self {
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
        let outcome = task::spawn_blocking(move || {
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
                .map_err(|_| anyhow!("libpcpnatpmp worker dropped its response"))?
        })
        .await
        .context("libpcpnatpmp reconcile task failed")??;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = status.write().await;
        guard.enabled = true;
        guard.gateway_discovered = true;
        guard.backend = Some(NatBackend::PcpNatpmp);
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

fn worker_loop(receiver: mpsc::Receiver<WorkerCommand>, route_lost: Arc<AtomicBool>) {
    let mut state = WorkerState {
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
                let _ = response.send(result);
            }
            WorkerCommand::Release { timeout, response } => {
                if let Some(client) = state.client.as_mut() {
                    client.release_all(timeout);
                }
                state.client = None;
                state.fingerprint = None;
                state.active_mappings.clear();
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
    let mappings = &fingerprint.mappings;
    let source_ip = fingerprint.source_ip;

    if state.fingerprint.as_ref().is_some_and(|prior| {
        prior.source_ip == source_ip && prior.selection == fingerprint.selection
    }) && let Some(client) = state.client.as_mut()
    {
        return refresh_mappings(
            config,
            mappings,
            source_ip,
            timeout,
            client,
            &mut state.active_mappings,
        );
    }

    if let Some(client) = state.client.as_mut() {
        client.release_all(timeout);
    }
    state.client = None;
    state.fingerprint = None;
    state.active_mappings.clear();
    let mut client = Client::new_for_route(
        source_ip,
        fingerprint.selection,
        Arc::clone(&state.route_lost),
    )?;
    let mut infos = Vec::with_capacity(mappings.len());
    let mut successful_specs = Vec::with_capacity(mappings.len());
    let mut preferred_errors = Vec::new();
    let mut refused_mappings = Vec::new();

    for exposure in [MappingExposure::Required, MappingExposure::Preferred] {
        for spec in mappings.iter().filter(|spec| spec.exposure == exposure) {
            match map_spec(
                &mut client,
                config.lease_duration_secs,
                source_ip,
                timeout,
                spec,
            ) {
                Ok(info) => {
                    infos.push(info);
                    successful_specs.push(spec.clone());
                }
                Err(error) if exposure == MappingExposure::Preferred => {
                    if error.is::<emulebb_pcpnatpmp::MappingRefusal>() {
                        refused_mappings.push(spec.clone());
                    }
                    let message = format!("preferred mapping {} failed: {error:#}", spec.name);
                    warn!("PCP/NAT-PMP {message}");
                    preferred_errors.push(message);
                }
                Err(error) => {
                    client.release_all(Duration::from_millis(250));
                    return Err(error).with_context(|| {
                        format!("required PCP/NAT-PMP mapping {} failed", spec.name)
                    });
                }
            }
        }
    }
    if infos.is_empty() {
        bail!("PCP/NAT-PMP did not establish any mappings");
    }

    let preferred_error = (!preferred_errors.is_empty()).then(|| preferred_errors.join("; "));
    let outcome = match outcome_from_infos(
        config,
        &successful_specs,
        infos,
        preferred_error,
        refused_mappings,
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            client.release_all(Duration::from_millis(250));
            return Err(error);
        }
    };
    state.client = Some(client);
    state.fingerprint = Some(fingerprint);
    state.active_mappings = successful_specs;
    Ok(outcome)
}

fn refresh_mappings(
    config: &NatConfig,
    requested: &[MappingSpec],
    source_ip: Ipv4Addr,
    timeout: Duration,
    client: &mut Client,
    active_mappings: &mut Vec<MappingSpec>,
) -> Result<ReconcileOutcome> {
    // Subsets vary as optional grants cool down. Keep the context and its
    // insertion-ordered flows alive even when skipping a denied UDP mapping.
    let mut confirmed_specs = Vec::with_capacity(requested.len());
    let mut infos = Vec::with_capacity(requested.len());
    let mut preferred_errors = Vec::new();
    let mut refused_mappings = Vec::new();
    for spec in requested {
        let result = if let Some(index) = active_mappings.iter().position(|active| active == spec) {
            client.renew(index, config.lease_duration_secs, timeout)
        } else {
            map_spec(client, config.lease_duration_secs, source_ip, timeout, spec)
                .inspect(|_| active_mappings.push(spec.clone()))
        };
        match result {
            Ok(info) => {
                confirmed_specs.push(spec.clone());
                infos.push(info);
            }
            Err(error) if spec.exposure == MappingExposure::Preferred => {
                if error.is::<emulebb_pcpnatpmp::MappingRefusal>() {
                    refused_mappings.push(spec.clone());
                }
                preferred_errors.push(format!("preferred mapping {} failed: {error:#}", spec.name))
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("required PCP/NAT-PMP mapping {} renewal failed", spec.name)
                });
            }
        }
    }
    let preferred_error = (!preferred_errors.is_empty()).then(|| preferred_errors.join("; "));
    outcome_from_infos(
        config,
        &confirmed_specs,
        infos,
        preferred_error,
        refused_mappings,
    )
}

fn map_spec(
    client: &mut Client,
    lifetime_secs: u32,
    source_ip: Ipv4Addr,
    timeout: Duration,
    spec: &MappingSpec,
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
    client.map(request, timeout)
}

fn outcome_from_infos(
    config: &NatConfig,
    mappings: &[MappingSpec],
    infos: Vec<MappingInfo>,
    preferred_error: Option<String>,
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
    if infos
        .iter()
        .any(|info| info.protocol_version.as_str() != protocol)
    {
        bail!("PCP/NAT-PMP gateway negotiated inconsistent protocol versions");
    }
    let mut external_addresses = Vec::new();
    let mapped = mappings
        .iter()
        .zip(&infos)
        .map(|(spec, info)| {
            let external_ip = config
                .external_ip_override
                .as_deref()
                .map(str::parse)
                .transpose()
                .with_context(|| "invalid nat.externalIpOverride")?
                .unwrap_or_else(|| *info.external_addr.ip());
            let external_ip_text = external_ip.to_string();
            if !external_addresses.contains(&external_ip_text) {
                external_addresses.push(external_ip_text);
            }
            Ok(MappedEndpoint {
                name: spec.name.clone(),
                protocol: spec.protocol,
                local_addr: spec.local_addr,
                external_addr: SocketAddr::V4(SocketAddrV4::new(
                    external_ip,
                    info.external_addr.port(),
                )),
                lease: MappingLease::Finite {
                    expires_at: Instant::from_std(info.expires_at),
                },
                backend: NatBackend::PcpNatpmp,
            })
        })
        .collect::<Result<Vec<_>>>()?;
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
mod tests {
    use std::{collections::BTreeSet, io::ErrorKind, net::UdpSocket};

    use super::*;

    #[test]
    fn translated_nat_pmp_grants_recover_and_cleanup_preserves_unrelated_mappings() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let SocketAddr::V4(endpoint) = socket.local_addr().unwrap() else {
            unreachable!();
        };
        let (stop, stopped) = mpsc::channel();
        let router = thread::spawn(move || {
            let mut buffer = [0; 128];
            let mut tcp_attempts = 0;
            let mut udp_attempts = 0;
            let mut deletes = Vec::new();
            let unrelated = [(1, 42001), (2, 42000)];
            let mut active = BTreeSet::from(unrelated);
            loop {
                if !matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    return (tcp_attempts, udp_attempts, deletes, active, unrelated);
                }
                let (length, sender) = match socket.recv_from(&mut buffer) {
                    Ok(received) => received,
                    Err(error)
                        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        continue;
                    }
                    Err(error) => panic!("fake NAT-PMP router receive failed: {error}"),
                };
                let request = &buffer[..length];
                if request == [0, 0] {
                    socket
                        .send_to(&[0, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 9], sender)
                        .unwrap();
                    continue;
                }
                if length != 12 || request[0] != 0 || !matches!(request[1], 1 | 2) {
                    continue;
                }
                let opcode = request[1];
                let internal_port = u16::from_be_bytes([request[4], request[5]]);
                let mut response = [0; 16];
                response[1] = opcode | 0x80;
                response[7] = 1;
                response[8..10].copy_from_slice(&internal_port.to_be_bytes());
                if request[8..12] == [0; 4] {
                    deletes.push((opcode, internal_port, tcp_attempts, udp_attempts));
                    // NAT-PMP port zero removes every mapping of this transport.
                    active.retain(|(transport, port)| {
                        *transport != opcode || (internal_port != 0 && *port != internal_port)
                    });
                } else {
                    let lease_seconds: u32 = if opcode == 1 {
                        udp_attempts += 1;
                        if matches!(udp_attempts, 1 | 3) {
                            response[3] = 4; // Out of Resources.
                        }
                        5
                    } else {
                        tcp_attempts += 1;
                        7 + tcp_attempts
                    };
                    if response[3] == 0 {
                        active.insert((opcode, internal_port));
                        response[10..12].copy_from_slice(&(internal_port + 1000).to_be_bytes());
                        response[12..16].copy_from_slice(&lease_seconds.to_be_bytes());
                    }
                }
                socket.send_to(&response, sender).unwrap();
            }
        });

        let config = NatConfig {
            discovery_timeout_secs: 1,
            ..NatConfig::default()
        };
        let fingerprint = MappingFingerprint {
            source_ip: Ipv4Addr::LOCALHOST,
            selection: ServerSelection::Explicit(endpoint),
            mappings: vec![
                MappingSpec {
                    name: "ed2k_tcp".into(),
                    protocol: TransportProtocol::Tcp,
                    local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 41000)),
                    exposure: MappingExposure::Required,
                    preferred_external_port: None,
                },
                MappingSpec {
                    name: "kad_udp".into(),
                    protocol: TransportProtocol::Udp,
                    local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 41001)),
                    exposure: MappingExposure::Preferred,
                    preferred_external_port: None,
                },
            ],
        };
        let mut state = WorkerState::default();
        for (expected_tcp_lease, expected_udp) in [(8, false), (9, true), (10, false), (11, true)] {
            let started = Instant::now();
            let outcome = reconcile_selected(&mut state, &config, fingerprint.clone()).unwrap();
            assert_eq!(outcome.mappings[0].protocol, TransportProtocol::Tcp);
            assert_eq!(outcome.mappings.len(), if expected_udp { 2 } else { 1 });
            assert_eq!(outcome.preferred_error.is_none(), expected_udp);
            if expected_udp {
                assert_eq!(outcome.mappings[1].protocol, TransportProtocol::Udp);
            }
            for mapping in outcome.mappings {
                let local_port = mapping.local_addr.port();
                assert_eq!(mapping.external_addr.port(), local_port + 1000);
                let seconds = if mapping.protocol == TransportProtocol::Tcp {
                    expected_tcp_lease
                } else {
                    5
                };
                let MappingLease::Finite { expires_at } = mapping.lease else {
                    panic!("expected a finite NAT-PMP grant");
                };
                let granted = Duration::from_secs(seconds);
                assert!((started + granted..=Instant::now() + granted).contains(&expires_at));
            }
        }

        state
            .client
            .as_mut()
            .unwrap()
            .release_all(Duration::from_secs(1));
        stop.send(()).unwrap();
        let (tcp_attempts, udp_attempts, mut deletes, active, unrelated) = router.join().unwrap();
        assert_eq!((tcp_attempts, udp_attempts), (4, 4));
        deletes.sort_unstable();
        assert_eq!(deletes, [(1, 41001, 4, 4), (2, 41000, 4, 4)]);
        assert_eq!(active, BTreeSet::from(unrelated));
    }
}
