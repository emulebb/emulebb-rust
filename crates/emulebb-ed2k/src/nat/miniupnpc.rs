use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use emulebb_miniupnpc::{DiscoveryOptions, Gateway, PortMappingEntry, gateway_from_url};
use tokio::{sync::RwLock, time::Instant};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::{
    MappedEndpoint, MappingDeadline, MappingExposure, MappingLease, MappingSpec, NatBackend,
    NatConfig, NatStatus, PortMappingProvider, SelectedGateway, TransportProtocol,
};

#[path = "miniupnpc/worker.rs"]
mod worker;
pub(super) use worker::Busy;

/// Owns the UPnP grants of one NAT runtime.
pub struct MiniupnpcPortMappingProvider {
    strict_interface: bool,
    route_lost: CancellationToken,
    marker: String,
    owned: Arc<Mutex<Vec<OwnedGateway>>>,
}

impl Default for MiniupnpcPortMappingProvider {
    fn default() -> Self {
        Self {
            strict_interface: false,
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
        info!(
            "UPnP backend {} starting discovery: bind_ip={} igd_ip={} mappings={}",
            self.backend(),
            option_display(config.bind_ip.as_deref(), "auto"),
            option_display(config.igd_ip.as_deref(), "auto"),
            mapping_specs_display(mappings)
        );

        let backend_name = self.backend();
        let config = config.clone();
        let status_config = config.clone();
        let mappings = mappings.to_vec();
        let owned = Arc::clone(&self.owned);
        let marker = self.marker.clone();
        let route_lost = self.route_lost.clone();
        let outcome = worker::call(&status_config, &self.route_lost, move || {
            let mut ledger = owned
                .lock()
                .map_err(|_| anyhow!("UPnP ownership ledger poisoned"))?;
            let gateway =
                discover_gateway(&config, &route_lost).context("gateway discovery failed")?;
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
                backend_name,
                &config,
                &mappings,
                &gateway,
                &mut owner.receipts,
                &marker,
                &route_lost,
            );
            ledger.retain(|owner| !owner.receipts.is_empty());
            result
        })
        .await
        .context("miniupnpc reconcile task failed")?;

        debug!(
            "UPnP backend {} selected gateway {} local_ip={} external_ip={}",
            self.backend(),
            outcome.gateway.control_url,
            option_display(outcome.gateway.local_ip.as_deref(), "unknown"),
            option_display(outcome.gateway.external_ip.as_deref(), "unknown")
        );
        info!(
            "UPnP backend {} reconcile complete: mappings={}",
            self.backend(),
            mapped_endpoints_display(&outcome.mappings)
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut guard = status.write().await;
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
    backend_name: NatBackend,
    config: &NatConfig,
    mappings: &[MappingSpec],
    gateway: &Gateway,
    owned: &mut Vec<MappingReceipt>,
    marker: &str,
    route_lost: &CancellationToken,
) -> Result<ReconcileOutcome> {
    route_available(route_lost)?;
    let local_ip = gateway_local_ip(config, gateway).with_context(|| {
        format!(
            "gateway {} did not provide a usable LAN IPv4",
            gateway.control_url()
        )
    })?;
    let external_ip_text = config
        .external_ip_override
        .clone()
        .or_else(|| gateway.fetch_external_ip().ok().flatten())
        .or_else(|| gateway.external_ip().map(ToString::to_string));

    debug!(
        "UPnP backend {} using gateway {} gateway_ip={} local_ip={}",
        backend_name,
        gateway.control_url(),
        option_display(gateway.gateway_ip(), "unknown"),
        local_ip
    );

    let external_ip = external_ip_text
        .as_deref()
        .map_or(Ok(IpAddr::V4(local_ip)), str::parse)
        .context("invalid UPnP external IP")?;
    let mut mapped = Vec::with_capacity(mappings.len());
    let mut attempted = Vec::new();
    let mut preferred_errors = Vec::new();
    let mut refused_mappings = Vec::new();
    let mut invalidated_mappings = Vec::new();
    for exposure in [MappingExposure::Required, MappingExposure::Preferred] {
        for spec in mappings.iter().filter(|spec| spec.exposure == exposure) {
            let receipt = MappingReceipt {
                protocol: spec.protocol,
                external_port: spec
                    .preferred_external_port
                    .unwrap_or_else(|| spec.local_addr.port()),
                internal_addr: SocketAddrV4::new(
                    mapping_internal_ip(config, spec, &local_ip),
                    spec.local_addr.port(),
                ),
            };
            let mut check = MappingCheck {
                receipt,
                invalidated: false,
            };
            let lease = match ensure_mapping(
                gateway,
                config,
                &mut check,
                marker,
                owned,
                &mut attempted,
                route_lost,
            ) {
                Ok(lease) => lease,
                Err(error) if exposure == MappingExposure::Preferred => {
                    if check.invalidated {
                        invalidated_mappings.push(spec.clone());
                    }
                    if super::retry::permanent_refusal(&error) {
                        refused_mappings.push(spec.clone());
                    }
                    let message = format!("preferred mapping {} failed: {error:#}", spec.name);
                    warn!("UPnP backend {backend_name} {message}");
                    preferred_errors.push(message);
                    continue;
                }
                Err(error) => {
                    for candidate in attempted.into_iter().rev() {
                        if release_receipt(gateway, candidate, marker, route_lost).is_ok() {
                            owned.retain(|receipt| *receipt != candidate);
                        }
                    }
                    let error = if check.invalidated {
                        error.context(super::retry::InvalidatedMapping(spec.clone()))
                    } else {
                        error
                    };
                    return Err(error)
                        .with_context(|| format!("required UPnP mapping {} failed", spec.name));
                }
            };
            mapped.push(MappedEndpoint {
                name: spec.name.clone(),
                protocol: spec.protocol,
                local_addr: spec.local_addr,
                external_addr: SocketAddr::new(external_ip, receipt.external_port),
                lease,
                backend: backend_name,
            });
        }
    }

    debug!(
        "UPnP backend {} reconcile succeeded for gateway {}: external_ip={} mappings={}",
        backend_name,
        gateway.control_url(),
        option_display(external_ip_text.as_deref(), "unknown"),
        mapped_endpoints_display(&mapped)
    );

    Ok(ReconcileOutcome {
        gateway: SelectedGateway {
            backend: backend_name,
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

fn ensure_mapping(
    gateway: &Gateway,
    config: &NatConfig,
    check: &mut MappingCheck,
    marker: &str,
    owned: &mut Vec<MappingReceipt>,
    attempted: &mut Vec<MappingReceipt>,
    route_lost: &CancellationToken,
) -> Result<MappingLease> {
    route_available(route_lost)?;
    let receipt = check.receipt;
    let protocol = receipt.protocol.as_upnp_token();
    let internal_ip = receipt.internal_addr.ip().to_string();
    let internal_port = receipt.internal_addr.port();
    let lookup = || gateway.get_specific_port_mapping(receipt.external_port, protocol);
    if let Some(entry) = lookup()? {
        if !existing_mapping_matches(&entry, &internal_ip, internal_port) {
            check.invalidated = true;
            return Err(anyhow!("UPnP external port is already assigned"));
        }
        if !receipt.matches(&entry, marker) {
            // A matching pre-existing entry can make us reachable but belongs to its creator.
            return Ok(observed_lease(entry.lease_duration_secs, Instant::now()));
        }
    } else {
        check.invalidated = true;
    }

    // WHY: a lost SOAP response can leave a completed add. Remember the candidate
    // before sending it, then verify the description and target before deleting.
    if !owned.contains(&receipt) {
        owned.push(receipt);
        attempted.push(receipt);
    }
    let add = |lease| {
        gateway.add_port_mapping(
            receipt.external_port,
            internal_port,
            &internal_ip,
            marker,
            protocol,
            lease,
        )
    };
    route_available(route_lost)?;
    let (result, requested_lease) = match add(None) {
        // Some IGDs reject indefinite leases with generic 501 but accept finite leases.
        Err(error) if error.code == Some(501) => {
            route_available(route_lost)?;
            let requested = config.lease_duration_secs;
            let requested_lease = observed_lease(Some(requested), Instant::now());
            (add(Some(requested)), requested_lease)
        }
        result => (result, MappingLease::Permanent),
    };

    route_available(route_lost)?;
    match lookup() {
        Ok(Some(entry)) if existing_mapping_matches(&entry, &internal_ip, internal_port) => {
            // WHY: readback can still show the old entry after the IGD
            // denied a renewal. Keep the denial and the original deadline.
            match (result, entry.lease_duration_secs) {
                (Err(error), _) if super::retry::add_refused(&error) => Err(error.into()),
                (Ok(()), None) => Ok(requested_lease),
                (_, duration) => Ok(observed_lease(duration, Instant::now())),
            }
        }
        Ok(_) => {
            check.invalidated = true;
            result.context("gateway rejected UPnP mapping")?;
            Err(anyhow!("gateway did not report the accepted UPnP mapping"))
        }
        Err(query_error) if super::retry::permanent_refusal(&query_error) => Err(query_error),
        Err(query_error) => {
            result.context("gateway rejected UPnP mapping")?;
            debug!(%query_error, "UPnP mapping was accepted but lease readback failed");
            Ok(requested_lease)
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

fn discover_gateway(config: &NatConfig, route_lost: &CancellationToken) -> Result<Gateway> {
    route_available(route_lost)?;
    debug!(
        "UPnP backend {} discovery starting: bind_ip={} igd_ip={}",
        NatBackend::Upnp,
        option_display(config.bind_ip.as_deref(), "auto"),
        option_display(config.igd_ip.as_deref(), "auto")
    );
    if let Some(igd_ip) = config.igd_ip.as_deref() {
        let urls = match worker::Gateway::for_config(config)? {
            worker::Gateway::Direct(ip) => candidate_root_description_urls(&ip.to_string()).into(),
            worker::Gateway::Endpoint(endpoint) => vec![format!("http://{endpoint}/root.xml")],
            worker::Gateway::Discovery(_) => unreachable!("direct gateway was configured"),
        };
        for root_description_url in urls {
            route_available(route_lost)?;
            if let Some(gateway) = gateway_from_url(&root_description_url)? {
                debug!(
                    "UPnP backend {} direct IGD probe succeeded for configured gateway {} via {}",
                    NatBackend::Upnp,
                    igd_ip,
                    root_description_url
                );
                return Ok(gateway);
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
        return Ok(gateway);
    }

    if let Some(bind_ip) = config.bind_ip.as_deref() {
        Err(anyhow!(
            "no UPnP IGD service discovered for nat.bind_ip {bind_ip}; on point-to-point VPNs you may need to set nat.igd_ip explicitly"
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
        && entry.enabled != Some(false)
}

fn mapping_specs_display(mappings: &[MappingSpec]) -> String {
    if mappings.is_empty() {
        return "none".to_string();
    }

    mappings
        .iter()
        .map(|mapping| {
            let external_port = mapping
                .preferred_external_port
                .unwrap_or_else(|| mapping.local_addr.port());
            format!(
                "{} {}/{} -> {}",
                mapping.name,
                mapping.protocol.as_upnp_token(),
                external_port,
                mapping.local_addr
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn mapped_endpoints_display(mappings: &[MappedEndpoint]) -> String {
    if mappings.is_empty() {
        return "none".to_string();
    }

    mappings
        .iter()
        .map(|mapping| {
            format!(
                "{} {}/{} -> {}",
                mapping.name,
                mapping.protocol.as_upnp_token(),
                mapping.external_addr.port(),
                mapping.local_addr
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn option_display<'a>(value: Option<&'a str>, fallback: &'a str) -> &'a str {
    value.unwrap_or(fallback)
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
