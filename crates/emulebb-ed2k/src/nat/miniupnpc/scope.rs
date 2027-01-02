//! Match the selected gateway rather than guessing from a common private IP.
//! Do not persist SSDP identifiers, URLs, WAN addresses or authorization data.
use super::{Gateway, Ipv4Addr, MappingSpec, NatConfig, SocketAddrV4};
use crate::nat::AutomaticPortHints;
use emulebb_miniupnpc::{DiscoveredDevice, GatewayStatus, GatewaySummary};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(super) struct Selection<'a> {
    pub gateway: &'a Gateway,
    pub device: Option<Uuid>,
    pub hints: Option<&'a AutomaticPortHints>,
}

#[cfg(test)]
impl<'a> From<&'a Gateway> for Selection<'a> {
    fn from(gateway: &'a Gateway) -> Self {
        Self {
            gateway,
            device: None,
            hints: None,
        }
    }
}

// An embedded service can have another UUID. Only the IGD itself can
// identify this selection. Reject contradictory or malformed records.
pub(super) fn device_id(devices: &[DiscoveredDevice], description: &str) -> Option<Uuid> {
    let mut selected = None;
    for device in devices
        .iter()
        .filter(|device| device.description_url == description)
    {
        let Some(
            target @ ("urn:schemas-upnp-org:device:InternetGatewayDevice:1"
            | "urn:schemas-upnp-org:device:InternetGatewayDevice:2"
            | "upnp:rootdevice"),
        ) = device.search_target.as_deref()
        else {
            continue;
        };
        let (raw, category) = device.usn.as_deref()?.split_once("::")?;
        let uuid = Uuid::try_parse(raw.strip_prefix("uuid:")?).ok()?;
        if target != category
            || uuid.is_nil()
            || uuid.is_max()
            || selected.is_some_and(|id| id != uuid)
        {
            return None;
        }
        selected = Some(uuid);
    }
    selected
}

#[derive(Clone, Copy)]
pub(super) struct GatewayScope {
    digest: [u8; 32],
    local: Ipv4Addr,
}

fn authority(address: &str) -> Option<Ipv4Addr> {
    let host = address.strip_prefix("http://")?.split_once('/')?.0;
    host.parse()
        .ok()
        .or_else(|| host.parse::<SocketAddrV4>().ok().map(|socket| *socket.ip()))
}

impl GatewayScope {
    pub(super) fn from_discovery(
        gateway: &GatewaySummary,
        uuid: Uuid,
        config: &NatConfig,
        external: Ipv4Addr,
    ) -> Option<Self> {
        let local = gateway.local_ip.as_deref()?.parse::<Ipv4Addr>().ok()?;
        let router = gateway.gateway_ip.as_deref()?.parse::<Ipv4Addr>().ok()?;
        if gateway.status != GatewayStatus::Connected
            || config.igd_ip.is_some()
            || config.external_ip_override.is_some()
            || config.bind_ip.as_deref()?.parse::<Ipv4Addr>().ok()? != local
            || authority(&gateway.root_description_url)? != router
            || authority(&gateway.control_url)? != router
            || [local, router].into_iter().any(|ip| {
                ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast()
            })
            || !emulebb_settings::product::is_public_ipv4_range_only(&external.into())
        {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update(b"emulebb:upnp:ipv4:1");
        hash.update(uuid.as_bytes());
        for ip in [local, router, external] {
            hash.update(ip.octets());
        }
        for value in [
            &gateway.root_description_url,
            &gateway.control_url,
            &gateway.service_type,
        ] {
            if value.is_empty() {
                return None;
            }
            hash.update(u32::try_from(value.len()).ok()?.to_be_bytes());
            hash.update(value.as_bytes());
        }
        Some(Self {
            digest: hash.finalize().into(),
            local,
        })
    }

    pub(super) fn generation(self) -> u64 {
        u64::from_be_bytes(self.digest[..8].try_into().expect("SHA-256 prefix"))
    }

    pub(super) fn for_listener(self, spec: &MappingSpec) -> Option<[u8; 32]> {
        if spec.preferred_external_port.is_some()
            || spec.local_addr.port() == 0
            || spec.local_addr.ip() != self.local
        {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update(self.digest);
        hash.update(spec.local_addr.port().to_be_bytes());
        hash.update(spec.protocol.as_upnp_token().as_bytes());
        Some(hash.finalize().into())
    }
}

#[cfg(test)]
#[path = "scope/tests.rs"]
mod tests;
