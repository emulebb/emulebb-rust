use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use emulebb_miniupnpc::{
    AddPortMappingError, DiscoveryOptions, Gateway, PortMappingEntry, gateway_from_url,
};
use tokio::{sync::RwLock, time::Instant};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::{
    MappedEndpoint, MappingDeadline, MappingExposure, MappingLease, MappingSpec, MappingStop,
    MappingStopped, NatBackend, NatConfig, NatStatus, PortMappingProvider, SelectedGateway,
    TransportProtocol,
};

#[path = "miniupnpc/scope.rs"]
mod scope;
use scope::{GatewayScope, Selection};

#[path = "miniupnpc/worker.rs"]
mod worker;
pub(super) use worker::Busy;

/// Owns the UPnP grants of one NAT runtime.
pub struct MiniupnpcPortMappingProvider {
    strict_interface: bool,
    hints: Option<Arc<super::AutomaticPortHints>>,
    stop: MappingStop,
    route_lost: CancellationToken,
    marker: String,
    owned: Arc<Mutex<Vec<OwnedGateway>>>,
}

impl Default for MiniupnpcPortMappingProvider {
    fn default() -> Self {
        Self {
            strict_interface: false,
            hints: None,
            stop: MappingStop::default(),
            route_lost: CancellationToken::new(),
            marker: format!("emulebb-{:016x}", rand::random::<u64>()),
            owned: Arc::default(),
        }
    }
}

#[derive(Debug)]
pub(super) struct UnpinnableUpnp;

impl std::fmt::Display for UnpinnableUpnp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UPnP cannot pin gateway HTTP to the selected interface. Use PCP/NAT-PMP or manage forwarding externally.")
    }
}

impl std::error::Error for UnpinnableUpnp {}

impl MiniupnpcPortMappingProvider {
    pub(super) fn with_hints(hints: Option<Arc<super::AutomaticPortHints>>) -> Self {
        Self {
            hints,
            ..Self::default()
        }
    }

    pub(super) fn for_strict_interface() -> Self {
        Self {
            strict_interface: true,
            ..Self::default()
        }
    }
}

struct OwnedGateway {
    identity: GatewayIdentity,
    receipts: Vec<MappingReceipt>,
}

#[derive(PartialEq, Eq)]
struct GatewayIdentity {
    root_description_url: String,
    control_url: String,
    service_type: String,
}

impl From<&Gateway> for GatewayIdentity {
    fn from(gateway: &Gateway) -> Self {
        Self {
            root_description_url: gateway.root_description_url().to_owned(),
            control_url: gateway.control_url().to_owned(),
            service_type: gateway.service_type().to_owned(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct MappingReceipt {
    protocol: TransportProtocol,
    external_port: u16,
    internal_addr: SocketAddrV4,
}

impl MappingReceipt {
    fn matches(self, entry: &PortMappingEntry, marker: &str) -> bool {
        entry.description.as_deref() == Some(marker)
            && existing_mapping_matches(
                entry,
                &self.internal_addr.ip().to_string(),
                self.internal_addr.port(),
            )
    }
}

struct MappingCheck {
    receipt: MappingReceipt,
    invalidated: bool,
}

#[derive(Debug)]
struct ReconcileOutcome {
    gateway: SelectedGateway,
    port_scopes: super::PortScopes,
    gateway_generation: u64,
    observed_external_addresses: Vec<String>,
    mappings: Vec<MappedEndpoint>,
    preferred_error: Option<String>,
    refused_mappings: Vec<MappingSpec>,
    invalidated_mappings: Vec<MappingSpec>,
}

#[async_trait]
impl PortMappingProvider for MiniupnpcPortMappingProvider {
    fn backend(&self) -> NatBackend {
        NatBackend::Upnp
    }

    fn request_stop(&self) {
        self.stop.request();
    }

    fn request_route_loss(&self) {
        self.route_lost.cancel();
    }

    async fn reconcile(
        &self,
        config: &NatConfig,
        mappings: &[MappingSpec],
        status: Arc<RwLock<NatStatus>>,
    ) -> Result<()> {
        if mappings.is_empty() {
            return Ok(());
        }

        // Setting the multicast source does not constrain HTTP description,
        // control or cleanup traffic. Stop before the first discovery packet.
        if self.strict_interface {
            return Err(UnpinnableUpnp.into());
        }
        info!(listeners = mappings.len(), "UPnP discovery started");

        let stop = self.stop.clone();
        let config = config.clone();
        let status_config = config.clone();
        let mappings = mappings.to_vec();
        let owned = Arc::clone(&self.owned);
        let hints = self.hints.clone();
        let marker = self.marker.clone();
        let route_lost = self.route_lost.clone();
        let outcome = worker::call(&status_config, &self.route_lost, move || {
            let mut ledger = owned
                .lock()
                .map_err(|_| anyhow!("UPnP ownership ledger poisoned"))?;
            let (gateway, device) = discover_gateway(&config, &route_lost, &stop)
                .context("gateway discovery failed")?;
            let identity = GatewayIdentity::from(&gateway);
            let owner =
                if let Some(index) = ledger.iter().position(|owner| owner.identity == identity) {
                    &mut ledger[index]
                } else {
                    ledger.push(OwnedGateway {
                        identity,
                        receipts: Vec::new(),
                    });
                    ledger
                        .last_mut()
                        .expect("just recorded the selected gateway")
                };
            let result = reconcile_blocking(
                &stop,
                &config,
                &mappings,
                Selection {
                    gateway: &gateway,
                    device,
                    hints: hints.as_deref(),
                },
                &mut owner.receipts,
                &marker,
                &route_lost,
            );
            ledger.retain(|owner| !owner.receipts.is_empty());
            result
        })
        .await
        .context("miniupnpc reconcile task failed")?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = status.write().await;
        route_available(&self.route_lost)?;
        info!(
            grants = outcome.mappings.len(),
            "UPnP reconciliation complete"
        );
        guard.enabled = true;
        guard.gateway_discovered = true;
        guard.backend = Some(self.backend());
        guard.protocol = Some("upnp_igd".to_string());
        guard.bind_ip = status_config.bind_ip.clone();
        guard.pcp_server_ip = status_config.pcp_server_ip.clone();
        guard.igd_ip = status_config.igd_ip.clone();
        guard.minissdpd_socket = status_config.minissdpd_socket.clone();
        guard.ssdp_local_port = status_config.ssdp_local_port;
        guard.external_ip_override = status_config.external_ip_override.clone();
        guard.gateway = Some(outcome.gateway);
        guard.port_scopes = outcome.port_scopes;
        guard.gateway_generation = outcome.gateway_generation;
        guard.observed_external_addresses = outcome.observed_external_addresses;
        guard.mappings = outcome.mappings;
        guard.last_refresh_unix_secs = Some(now);
        guard.last_error = outcome.preferred_error;
        guard.refused_mappings = outcome.refused_mappings;
        guard.invalidated_mappings = outcome.invalidated_mappings;
        Ok(())
    }

    async fn release(&self, config: &NatConfig) -> Result<()> {
        if self.owned.try_lock().is_ok_and(|ledger| ledger.is_empty()) {
            return Ok(());
        }
        let ledger = Arc::clone(&self.owned);
        let marker = self.marker.clone();
        let route_lost = self.route_lost.clone();
        worker::call(config, &self.route_lost, move || {
            let mut ledger = ledger
                .lock()
                .map_err(|_| anyhow!("UPnP ownership ledger poisoned"))?;
            let mut result = Ok(());
            for owner in ledger.drain(..) {
                if let Err(error) = release_gateway(owner, &marker, &route_lost) {
                    warn!(%error, "could not release owned UPnP grants");
                    result = Err(error);
                }
            }
            result
        })
        .await
        .context("miniupnpc release task failed")
    }
}

fn route_available(route_lost: &CancellationToken) -> Result<()> {
    anyhow::ensure!(!route_lost.is_cancelled(), "UPnP route retired");
    Ok(())
}

fn release_gateway(
    owner: OwnedGateway,
    marker: &str,
    route_lost: &CancellationToken,
) -> Result<()> {
    if route_lost.is_cancelled() {
        return Ok(());
    }
    // WHY: the native gateway handle stays on its blocking thread. Reopen the
    // exact recorded service and confirm identity before inspecting any entry.
    let gateway = gateway_from_url(&owner.identity.root_description_url)?
        .context("recorded UPnP gateway is unavailable")?;
    if GatewayIdentity::from(&gateway) != owner.identity {
        return Err(anyhow!("recorded UPnP service has changed"));
    }
    let mut result = Ok(());
    for receipt in owner.receipts {
        if let Err(error) = release_receipt(&gateway, receipt, marker, route_lost) {
            warn!(external_port = receipt.external_port, %error, "could not release UPnP mapping");
            result = Err(error);
        }
    }
    result
}

fn reconcile_blocking(
    stop: &MappingStop,
    config: &NatConfig,
    mappings: &[MappingSpec],
    selected: Selection<'_>,
    owned: &mut Vec<MappingReceipt>,
    marker: &str,
    route_lost: &CancellationToken,
) -> Result<ReconcileOutcome> {
    route_available(route_lost)?;
    stop.check()?;
    let Selection {
        gateway,
        device,
        hints,
    } = selected;
    let local_ip = gateway_local_ip(config, gateway)?;
    // A configured public hint is not a report from the IGD. Preserve private
    // WAN addresses too, and leave the address unknown when only a port is known.
    let external_ip_text = gateway
        .external_ip()
        .map(ToString::to_string)
        .or_else(|| gateway.fetch_external_ip().ok().flatten());
    let external_ip = external_ip_text
        .as_deref()
        .map_or(Ok(Ipv4Addr::UNSPECIFIED), str::parse)
        .context("invalid UPnP external IPv4")?;
    let identity = device
        .and_then(|id| GatewayScope::from_discovery(gateway.summary(), id, config, external_ip));
    let mut port_scopes = super::PortScopes::default();
    let mut mapped = Vec::with_capacity(mappings.len());
    let mut session = GatewayMappings {
        gateway,
        marker,
        stop,
        route_lost,
        owned,
        lease_secs: config.lease_duration_secs,
        added: Vec::new(),
    };
    let mut preferred_errors = Vec::new();
    let mut refused_mappings = Vec::new();
    let mut invalidated_mappings = Vec::new();
    for exposure in [MappingExposure::Required, MappingExposure::Preferred] {
        for spec in mappings.iter().filter(|spec| spec.exposure == exposure) {
            session.check_attempt()?;
            let internal_addr = SocketAddrV4::new(
                mapping_internal_ip(config, spec, &local_ip),
                spec.local_addr.port(),
            );
            // Renew the actual assignment on this service. An explicit
            // external port always takes precedence over prior automatic grants.
            let external_port = spec.preferred_external_port.unwrap_or_else(|| {
                session
                    .owned
                    .iter()
                    .find(|prior| {
                        prior.protocol == spec.protocol && prior.internal_addr == internal_addr
                    })
                    .map_or(internal_addr.port(), |prior| prior.external_port)
            });
            let mut check = MappingCheck {
                receipt: MappingReceipt {
                    protocol: spec.protocol,
                    external_port,
                    internal_addr,
                },
                invalidated: false,
            };
            let scope = identity.and_then(|id| id.for_listener(spec));
            let suggestion = scope.and_then(|key| {
                if session.owned.iter().any(|prior| {
                    prior.protocol == spec.protocol && prior.internal_addr == internal_addr
                }) {
                    return None;
                }
                hints?.preference(
                    spec.protocol,
                    key,
                    time::OffsetDateTime::now_utc().unix_timestamp(),
                )
            });
            let lease = match session.acquire(
                &mut check,
                spec.preferred_external_port.is_none(),
                suggestion,
            ) {
                Ok(lease) => lease,
                Err(error) if error.is::<MappingStopped>() => return Err(error),
                Err(error) if exposure == MappingExposure::Preferred => {
                    if check.invalidated {
                        invalidated_mappings.push(spec.clone());
                    }
                    if super::retry::permanent_refusal(&error) {
                        refused_mappings.push(spec.clone());
                    }
                    let message = format!("preferred mapping {} failed: {error:#}", spec.name);
                    warn!("UPnP backend {} {message}", NatBackend::Upnp);
                    preferred_errors.push(message);
                    continue;
                }
                Err(error) => {
                    session.rollback();
                    let error = if check.invalidated {
                        error.context(super::retry::InvalidatedMapping(spec.clone()))
                    } else {
                        error
                    };
                    return Err(error)
                        .with_context(|| format!("required UPnP mapping {} failed", spec.name));
                }
            };
            if let Some(key) = scope {
                port_scopes.set(spec.protocol, key);
            }
            if check.receipt.external_port != external_port
                && Some(check.receipt.external_port) != suggestion
            {
                info!(
                    protocol = spec.protocol.as_upnp_token(),
                    port = check.receipt.external_port,
                    "UPnP verified an alternative external port after a conflict"
                );
            }
            mapped.push(MappedEndpoint {
                name: spec.name.clone(),
                protocol: spec.protocol,
                local_addr: spec.local_addr,
                external_addr: SocketAddr::new(
                    IpAddr::V4(external_ip),
                    check.receipt.external_port,
                ),
                lease,
                backend: NatBackend::Upnp,
            });
        }
    }

    route_available(route_lost)?;
    Ok(ReconcileOutcome {
        port_scopes,
        gateway_generation: identity.map_or(0, GatewayScope::generation),
        gateway: SelectedGateway {
            backend: NatBackend::Upnp,
            control_url: gateway.control_url().to_string(),
            local_ip: gateway.local_ip().map(ToString::to_string),
            gateway_ip: gateway.gateway_ip().map(ToString::to_string),
            external_ip: external_ip_text.clone(),
        },
        observed_external_addresses: external_ip_text.into_iter().collect(),
        mappings: mapped,
        refused_mappings,
        invalidated_mappings,
        preferred_error: (!preferred_errors.is_empty()).then(|| preferred_errors.join("; ")),
    })
}

const LEGACY_ALTERNATIVES: usize = 3;
const ALTERNATIVE_PAUSE: Duration = Duration::from_millis(50);

enum Entry {
    Empty,
    Occupied,
    Ours(MappingLease),
}

/// One native worker, one selected service and one ownership ledger. All
/// attempts, including alternate ports, use the same route and description.
struct GatewayMappings<'a> {
    gateway: &'a Gateway,
    marker: &'a str,
    stop: &'a MappingStop,
    route_lost: &'a CancellationToken,
    lease_secs: u32,
    owned: &'a mut Vec<MappingReceipt>,
    added: Vec<MappingReceipt>,
}

impl GatewayMappings<'_> {
    // WHY: a lookup can finish after shutdown starts. Fence the next write
    // while allowing readback and release of a grant already sent to the IGD.
    fn check_attempt(&self) -> Result<()> {
        route_available(self.route_lost)?;
        self.stop.check()
    }

    fn inspect(&mut self, check: &mut MappingCheck) -> Result<Entry> {
        route_available(self.route_lost)?;
        let receipt = check.receipt;
        let entry = self
            .gateway
            .get_specific_port_mapping(receipt.external_port, receipt.protocol.as_upnp_token())?;
        route_available(self.route_lost)?;
        if let Some(entry) = &entry
            && receipt.matches(entry, self.marker)
        {
            return Ok(Entry::Ours(observed_lease(
                entry.lease_duration_secs,
                Instant::now(),
            )));
        }
        // The old receipt cannot justify publishing or deleting a replacement.
        check.invalidated = true;
        self.owned.retain(|other| *other != receipt);
        self.added.retain(|other| *other != receipt);
        Ok(if entry.is_some() {
            Entry::Occupied
        } else {
            Entry::Empty
        })
    }

    /// Only a confirmed conflict returns None. Other errors retain their
    /// native code for the manager's per-protocol denial and retry policy.
    fn confirm(
        &mut self,
        check: &mut MappingCheck,
        result: Result<(), AddPortMappingError>,
    ) -> Result<Option<MappingLease>> {
        // A lost reply may leave a completed add. Keep the known candidate
        // until readback or cleanup can rule out ownership. A SOAP denial is
        // never evidence of ownership.
        if (result.is_ok()
            || result
                .as_ref()
                .is_err_and(|error| error.code.is_some_and(|code| code < 0)))
            && !self.owned.contains(&check.receipt)
        {
            self.owned.push(check.receipt);
            self.added.push(check.receipt);
        }
        let observed = self.inspect(check);
        match (result, observed) {
            (Err(error), Ok(Entry::Empty | Entry::Occupied))
                if error.is_conflict_in_mapping_entry() =>
            {
                Ok(None)
            }
            (_, Err(error)) if super::retry::permanent_refusal(&error) => Err(error),
            // An explicit denial wins even when readback still shows the
            // pre-renewal entry. Do not extend its original deadline.
            (Err(error), _) if error.code.is_none_or(|code| code > 0) => Err(error.into()),
            (_, Err(error)) => Err(error.context("UPnP grant readback failed")),
            (_, Ok(Entry::Ours(lease))) => Ok(Some(lease)),
            (Err(error), _) => Err(error.into()),
            (Ok(()), _) => Err(anyhow!(
                "UPnP grant was absent, disabled or not owned after add"
            )),
        }
    }

    fn exact(&mut self, check: &mut MappingCheck) -> Result<Option<MappingLease>> {
        self.check_attempt()?;
        let receipt = check.receipt;
        let requested_lease = match self.inspect(check)? {
            Entry::Occupied => {
                self.check_attempt()?;
                return Ok(None);
            }
            Entry::Ours(MappingLease::Finite(_))
                if receipt.external_port != receipt.internal_addr.port() =>
            {
                Some(self.lease_secs.clamp(1, 604_800))
            }
            _ => None,
        };
        let internal_ip = receipt.internal_addr.ip().to_string();
        let gateway = self.gateway;
        let marker = self.marker;
        let add = |lease| {
            gateway.add_port_mapping(
                receipt.external_port,
                receipt.internal_addr.port(),
                &internal_ip,
                marker,
                receipt.protocol.as_upnp_token(),
                lease,
            )
        };
        self.check_attempt()?;
        let result = match add(requested_lease) {
            // Some gateways require a finite lease. 501 alone never permits
            // a port change. Recheck ownership before the second write.
            Err(error) if error.code == Some(501) && requested_lease.is_none() => {
                self.check_attempt()?;
                if matches!(self.inspect(check)?, Entry::Occupied) {
                    return Ok(None);
                }
                self.check_attempt()?;
                add(Some(self.lease_secs))
            }
            result => result,
        };
        self.confirm(check, result)
    }

    fn acquire(
        &mut self,
        check: &mut MappingCheck,
        automatic: bool,
        suggestion: Option<u16>,
    ) -> Result<MappingLease> {
        if automatic
            && let Some(port) = suggestion.filter(|p| *p != 0 && *p != check.receipt.external_port)
        {
            let mut trial = MappingCheck {
                receipt: MappingReceipt {
                    external_port: port,
                    ..check.receipt
                },
                invalidated: false,
            };
            let protocol = trial.receipt.protocol.as_upnp_token();
            // Inspect first. A previous success confers no ownership. A lost
            // response can leave an owned grant, so never race it with a new add.
            match self.exact(&mut trial) {
                Ok(Some(lease)) => {
                    info!(
                        protocol,
                        port, "UPnP verified a fresh grant on the previous external port"
                    );
                    *check = trial;
                    return Ok(lease);
                }
                Ok(None) => debug!(
                    protocol,
                    port, "previous UPnP port occupied, using ordinary selection"
                ),
                Err(error)
                    if error
                        .downcast_ref::<AddPortMappingError>()
                        .is_some_and(|error| {
                            matches!(error.code, Some(501 | 724 | 725 | 726 | 727 | 728 | 729))
                        })
                        && !self.owned.contains(&trial.receipt) =>
                {
                    debug!(
                        protocol,
                        port, "previous UPnP port refused, using ordinary selection"
                    );
                }
                Err(error) => return Err(error),
            }
        }
        self.ensure(check, automatic)
    }

    fn ensure(&mut self, check: &mut MappingCheck, automatic: bool) -> Result<MappingLease> {
        let internal = check.receipt.internal_addr;
        anyhow::ensure!(
            internal.port() != 0 && check.receipt.external_port != 0,
            "invalid UPnP port"
        );
        if let Some(lease) = self.exact(check)? {
            return Ok(lease);
        }
        anyhow::ensure!(
            automatic,
            "UPnP requested external port is already assigned"
        );
        let occupied = check.receipt.external_port;
        let protocol = check.receipt.protocol.as_upnp_token();
        if self.gateway.supports_add_any_port_mapping() {
            self.check_attempt()?;
            // A lost AddAny reply gives us no port to verify or clean up.
            // Bound this reservation with an IGDv2 finite lease.
            match self.gateway.add_any_port_mapping(
                internal.port(),
                &internal.ip().to_string(),
                self.marker,
                protocol,
                self.lease_secs.clamp(1, 604_800),
            ) {
                Ok(port) => {
                    anyhow::ensure!(port != occupied, "UPnP gateway returned the occupied port");
                    check.receipt.external_port = port;
                    return self
                        .confirm(check, Ok(()))?
                        .context("UPnP reservation could not be verified");
                }
                // Invalid Action or Optional Action Not Implemented.
                Err(error) if matches!(error.code, Some(401 | 602)) => {
                    debug!(
                        protocol,
                        "UPnP AddAnyPortMapping unsupported, trying fixed alternatives"
                    );
                }
                Err(error) => return Err(error).context("UPnP AddAnyPortMapping failed"),
            }
        }
        // Pick a bounded, distinct run in the dynamic range. Exclude the
        // conflicting grant and the original port even during a renewal.
        use rand::RngExt;
        let span = LEGACY_ALTERNATIVES as u16 + 1;
        let first = rand::rng().random_range(49_152_u16..=u16::MAX - span);
        for port in (first..=first + span)
            .filter(|port| *port != occupied && *port != internal.port())
            .take(LEGACY_ALTERNATIVES)
        {
            self.check_attempt()?;
            // Already on the exclusive native thread. The async waiter is
            // cancelled immediately on route loss, and inspect fences the next request.
            std::thread::sleep(ALTERNATIVE_PAUSE);
            check.receipt.external_port = port;
            if let Some(lease) = self.exact(check)? {
                return Ok(lease);
            }
        }
        Err(anyhow!(
            "UPnP requested port and all bounded alternatives are occupied"
        ))
    }

    fn rollback(&mut self) {
        for receipt in self.added.drain(..).rev() {
            if release_receipt(self.gateway, receipt, self.marker, self.route_lost).is_ok() {
                self.owned.retain(|other| *other != receipt);
            }
        }
    }
}

const UNKNOWN_LEASE_VALIDITY: Duration = Duration::from_secs(60);

fn observed_lease(lease_secs: Option<u32>, now: Instant) -> MappingLease {
    match lease_secs {
        Some(0) => MappingLease::Permanent,
        Some(seconds) => MappingLease::Finite(MappingDeadline::after(
            now,
            Duration::from_secs(seconds.into()),
        )),
        None => MappingLease::Unknown(MappingDeadline::after(now, UNKNOWN_LEASE_VALIDITY)),
    }
}

fn release_receipt(
    gateway: &Gateway,
    receipt: MappingReceipt,
    marker: &str,
    route_lost: &CancellationToken,
) -> Result<()> {
    if route_lost.is_cancelled() {
        return Ok(());
    }
    let protocol = receipt.protocol.as_upnp_token();
    if let Some(entry) = gateway.get_specific_port_mapping(receipt.external_port, protocol)?
        && receipt.matches(&entry, marker)
        && !route_lost.is_cancelled()
    {
        gateway.delete_port_mapping(receipt.external_port, protocol)?;
    }
    Ok(())
}

/// Builds SSDP discovery options from NAT config.
///
/// The multicast interface is pinned to `nat.bind_ip` so UPnP/IGD discovery
/// egresses over the same VPN tunnel as the eD2K/Kad data plane. The VPN guard
/// allows UPnP over the tunnel ([[vpn-guard-allows-upnp-over-vpn]]); discovery
/// must never silently fall back to the unbound default route, which would put
/// SSDP on the clearnet interface even while the data plane is tunnel-pinned.
fn discovery_options(config: &NatConfig) -> DiscoveryOptions {
    DiscoveryOptions {
        timeout: Duration::from_secs(config.discovery_timeout_secs.max(1)),
        multicast_interface: config.bind_ip.clone(),
        minissdpd_socket: config.minissdpd_socket.as_ref().map(PathBuf::from),
        local_port: config.ssdp_local_port,
        ..DiscoveryOptions::default()
    }
}

fn discover_gateway(
    config: &NatConfig,
    route_lost: &CancellationToken,
    stop: &MappingStop,
) -> Result<(Gateway, Option<uuid::Uuid>)> {
    route_available(route_lost)?;
    stop.check()?;
    if config.igd_ip.is_some() {
        let urls = match worker::Gateway::for_config(config)? {
            worker::Gateway::Direct(ip) => candidate_root_description_urls(&ip.to_string()).into(),
            worker::Gateway::Endpoint(endpoint) => vec![format!("http://{endpoint}/root.xml")],
            worker::Gateway::Discovery(_) => unreachable!("direct gateway was configured"),
        };
        for root_description_url in urls {
            route_available(route_lost)?;
            stop.check()?;
            if let Some(gateway) = gateway_from_url(&root_description_url)? {
                debug!("UPnP direct IGD selection succeeded");
                return Ok((gateway, None));
            }
        }
        return Err(anyhow!("no matching IGD found for configured nat.igd_ip"));
    }

    let (discovery, gateway) = emulebb_miniupnpc::discover(&discovery_options(config))?;

    debug!(
        "UPnP backend {} discovery found {} device(s); gateway discovered={}",
        NatBackend::Upnp,
        discovery.devices.len(),
        discovery.gateway.is_some()
    );

    if let Some(gateway) = gateway {
        let identity = scope::device_id(&discovery.devices, gateway.root_description_url());
        return Ok((gateway, identity));
    }

    if config.bind_ip.is_some() {
        Err(anyhow!(
            "no UPnP IGD service discovered for nat.bind_ip. Point-to-point VPNs may require an explicit nat.igd_ip"
        ))
    } else {
        Err(anyhow!("no UPnP IGD service discovered"))
    }
}

fn candidate_root_description_urls(igd_ip: &str) -> [String; 4] {
    [
        format!("http://{igd_ip}:1900/gateDesc.xml"),
        format!("http://{igd_ip}:1900/rootDesc.xml"),
        format!("http://{igd_ip}:5000/rootDesc.xml"),
        format!("http://{igd_ip}:49152/rootDesc.xml"),
    ]
}

fn gateway_local_ip(config: &NatConfig, gateway: &Gateway) -> Result<Ipv4Addr> {
    if let Some(bind_ip) = config.bind_ip.as_deref()
        && let Ok(IpAddr::V4(ip)) = bind_ip.parse::<IpAddr>()
    {
        return Ok(ip);
    }
    if let Some(local_ip) = gateway.local_ip()
        && let Ok(IpAddr::V4(ip)) = local_ip.parse::<IpAddr>()
    {
        return Ok(ip);
    }
    Err(anyhow!(
        "miniupnpc did not provide a usable IPv4 LAN address"
    ))
}

fn mapping_internal_ip(
    config: &NatConfig,
    spec: &MappingSpec,
    gateway_local_ip: &Ipv4Addr,
) -> Ipv4Addr {
    if !spec.local_addr.ip().is_unspecified() {
        return match spec.local_addr.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
        };
    }
    if let Some(bind_ip) = config.bind_ip.as_deref()
        && let Ok(IpAddr::V4(ip)) = bind_ip.parse::<IpAddr>()
    {
        return ip;
    }
    *gateway_local_ip
}

fn existing_mapping_matches(
    entry: &PortMappingEntry,
    expected_internal_ip: &str,
    expected_internal_port: u16,
) -> bool {
    entry.internal_client == expected_internal_ip
        && entry.internal_port == expected_internal_port
        && entry.enabled == Some(true)
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use tokio::time::Instant;

    use emulebb_miniupnpc::PortMappingEntry;

    use super::super::{MappingExposure, MappingSpec, NatConfig, TransportProtocol};
    use super::{
        MappingLease, MappingReceipt, discovery_options, existing_mapping_matches,
        mapping_internal_ip, observed_lease,
    };

    #[test]
    fn upnp_observation_distinguishes_finite_permanent_and_unknown_leases() {
        let now = Instant::now();
        let finite = observed_lease(Some(12), now);
        assert!(matches!(finite, MappingLease::Finite(_)));
        assert_eq!(finite.valid_until(), Some(now + Duration::from_secs(12)));
        assert_eq!(observed_lease(Some(0), now), MappingLease::Permanent);
        let unknown = observed_lease(None, now);
        assert!(matches!(unknown, MappingLease::Unknown(_)));
        assert!(unknown.valid_until().unwrap() > now);
    }

    fn vpn_mapping_spec(local_addr: &str) -> MappingSpec {
        MappingSpec {
            name: "ed2k-tcp".to_string(),
            local_addr: local_addr.parse().unwrap(),
            protocol: TransportProtocol::Tcp,
            exposure: MappingExposure::Required,
            preferred_external_port: None,
        }
    }

    // RUST-FEAT-003: UPnP/IGD discovery must egress over the configured VPN
    // interface, never the unbound default route, so SSDP never lands on the
    // clearnet interface while the data plane is tunnel-pinned.
    #[test]
    fn discovery_pins_multicast_to_configured_vpn_interface() {
        let config = NatConfig {
            bind_ip: Some("192.0.2.34".to_string()),
            ssdp_local_port: Some(45_000),
            ..NatConfig::default()
        };
        let options = discovery_options(&config);
        assert_eq!(options.multicast_interface.as_deref(), Some("192.0.2.34"));
        assert_eq!(options.local_port, Some(45_000));
    }

    #[test]
    fn discovery_without_bind_ip_leaves_multicast_unset() {
        assert_eq!(
            discovery_options(&NatConfig::default()).multicast_interface,
            None
        );
    }

    // RUST-FEAT-003: a wildcard listener forwards to the VPN-side address, so the
    // gateway-reported LAN IP must not win over the configured VPN bind IP.
    #[test]
    fn unspecified_mapping_forwards_to_configured_vpn_bind_ip() {
        let config = NatConfig {
            bind_ip: Some("192.0.2.34".to_string()),
            ..NatConfig::default()
        };
        let internal = mapping_internal_ip(
            &config,
            &vpn_mapping_spec("0.0.0.0:4662"),
            &Ipv4Addr::new(198, 51, 100, 50),
        );
        assert_eq!(internal, Ipv4Addr::new(192, 0, 2, 34));
    }

    #[test]
    fn explicit_mapping_ip_is_preserved_over_bind_ip_and_gateway() {
        let config = NatConfig {
            bind_ip: Some("192.0.2.34".to_string()),
            ..NatConfig::default()
        };
        let internal = mapping_internal_ip(
            &config,
            &vpn_mapping_spec("192.0.2.99:4662"),
            &Ipv4Addr::new(198, 51, 100, 50),
        );
        assert_eq!(internal, Ipv4Addr::new(192, 0, 2, 99));
    }

    #[test]
    fn ownership_requires_our_marker_and_the_exact_internal_endpoint() {
        let receipt = MappingReceipt {
            protocol: TransportProtocol::Tcp,
            external_port: 41000,
            internal_addr: "192.0.2.10:4662".parse().unwrap(),
        };
        let mut entry = PortMappingEntry {
            internal_client: "192.0.2.10".into(),
            internal_port: 4662,
            description: Some("other-mapper".into()),
            enabled: Some(true),
            lease_duration_secs: None,
        };
        assert!(!receipt.matches(&entry, "emulebb-test"));
        entry.description = Some("emulebb-test".into());
        assert!(receipt.matches(&entry, "emulebb-test"));
        entry.internal_port = 4663;
        assert!(!receipt.matches(&entry, "emulebb-test"));
    }

    #[test]
    fn existing_mapping_match_requires_same_ip_and_port() {
        let entry = PortMappingEntry {
            internal_client: "10.54.220.34".to_string(),
            internal_port: 41000,
            description: Some("kad".to_string()),
            enabled: Some(true),
            lease_duration_secs: Some(3600),
        };

        assert!(existing_mapping_matches(&entry, "10.54.220.34", 41000));
        assert!(!existing_mapping_matches(&entry, "10.54.220.35", 41000));
        assert!(!existing_mapping_matches(&entry, "10.54.220.34", 41001));
    }
}

#[cfg(test)]
#[path = "miniupnpc_release_tests.rs"]
mod release_tests;
