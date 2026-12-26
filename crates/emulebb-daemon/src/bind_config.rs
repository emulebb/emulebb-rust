use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
};

use anyhow::{Result, ensure};
#[cfg(test)]
use emulebb_core::vpn_guard::binding_confirmed;
use emulebb_ed2k::networking::{EgressBinding, EgressRoute};
use emulebb_ed2k::{InterfaceAddressFamily, NetworkInterface};

use crate::DaemonProfile;

/// A transient startup prerequisite, distinct from invalid or ambiguous binding settings.
#[derive(Debug, PartialEq, Eq)]
pub enum NetworkStartupError {
    DefaultRouteUnavailable,
    SelectedInterfaceUnavailable {
        selector: String,
    },
    SelectedInterfaceWithoutIpv4 {
        selector: String,
    },
    SelectedSourceUnavailable {
        interface: Option<String>,
        address: Ipv4Addr,
    },
}

impl std::fmt::Display for NetworkStartupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DefaultRouteUnavailable => formatter.write_str(
                "the OS did not select a usable default-route IPv4 source; \
                 set network.p2p.bindInterface or network.p2p.bindIp to select an explicit route",
            ),
            Self::SelectedInterfaceUnavailable { selector } => write!(
                formatter,
                "network.p2p.bindInterface {selector:?} is unavailable",
            ),
            Self::SelectedSourceUnavailable {
                interface: Some(interface),
                address,
            } => write!(
                formatter,
                "network.p2p.bindIp {address} is unavailable on selected interface {interface:?}",
            ),
            Self::SelectedInterfaceWithoutIpv4 { selector } => write!(
                formatter,
                "network.p2p.bindInterface {selector:?} has no usable IPv4 source address",
            ),
            Self::SelectedSourceUnavailable {
                interface: None,
                address,
            } => write!(
                formatter,
                "network.p2p.bindIp {address} is unavailable on local interfaces",
            ),
        }
    }
}

impl std::error::Error for NetworkStartupError {}

/// Owned P2P route intent that can be resolved again after an inventory change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum P2pBindSelection {
    Automatic,
    Address(Ipv4Addr),
    Interface {
        selector: String,
        address: Option<Ipv4Addr>,
    },
    AdmittedInterface {
        key: String,
        address: Option<Ipv4Addr>,
    },
}

impl DaemonProfile {
    pub(crate) fn p2p_bind_selection(&self) -> Result<P2pBindSelection> {
        if let Some(address) = self.p2p_bind_ip {
            ensure!(
                usable_source(address),
                "network.p2p.bindIp {address} is not a usable unicast IPv4 source"
            );
        }
        if let Some(selector) = self
            .p2p_bind_interface
            .as_deref()
            .map(str::trim)
            .filter(|selector| !selector.is_empty())
        {
            return Ok(P2pBindSelection::Interface {
                selector: selector.to_owned(),
                address: self.p2p_bind_ip,
            });
        }
        if let Some(address) = self.p2p_bind_ip {
            return Ok(P2pBindSelection::Address(address));
        }
        ensure!(
            !self.vpn_guard.mode.is_blocking(),
            "network.p2p.bindIp or network.p2p.bindInterface is required when VPN Guard blocks public P2P"
        );
        Ok(P2pBindSelection::Automatic)
    }

    pub(crate) fn admit_egress_binding(
        &self,
        interfaces: &[NetworkInterface],
    ) -> Result<EgressBinding> {
        self.p2p_bind_selection()?.admit(interfaces)
    }

    #[cfg(test)]
    pub(crate) fn resolve_p2p_bind_ip_from_interfaces(
        &self,
        interfaces: &[NetworkInterface],
    ) -> Result<Ipv4Addr> {
        Ok(self.admit_egress_binding(interfaces)?.address)
    }

    #[cfg(test)]
    pub(crate) fn vpn_binding_confirmed(
        &self,
        bind_ip: Ipv4Addr,
        interfaces: &[NetworkInterface],
    ) -> bool {
        self.admit_egress_binding(interfaces).is_ok_and(|binding| {
            binding.address == bind_ip
                && binding_confirmed(&binding, self.p2p_bind_interface.as_deref(), interfaces)
        })
    }
}

impl P2pBindSelection {
    /// Exclude both the persisted selector and the native route identity.
    /// A replacement or renamed tunnel can temporarily match only one.
    pub(crate) fn separate_interface(
        &self,
        interface: &NetworkInterface,
        selector: Option<&str>,
    ) -> bool {
        selector.is_some_and(|s| !matches_interface(interface, s.trim()))
            && match self {
                Self::Interface { selector, .. } => !matches_interface(interface, selector),
                Self::AdmittedInterface { key, .. } => !matches_interface(interface, key),
                _ => false,
            }
    }

    pub(crate) fn retain_native_selection(&mut self, binding: &EgressBinding) {
        let EgressRoute::AdmittedInterface(id) = &binding.route else {
            return;
        };
        let address = match self {
            Self::Automatic | Self::AdmittedInterface { .. } => return,
            Self::Address(address) => Some(*address),
            Self::Interface { address, .. } => *address,
        };
        // Keep the admitted adapter identity while letting an interface-only
        // selection follow a new, unambiguous address after a tunnel reconnect.
        *self = Self::AdmittedInterface {
            key: id.key().to_owned(),
            address,
        };
    }

    pub(crate) fn admit(&self, interfaces: &[NetworkInterface]) -> Result<EgressBinding> {
        match self {
            Self::Automatic => {
                let address = resolve_default_route_ip(interfaces, os_preferred_ipv4_source())?;
                Ok(EgressBinding::new(address, EgressRoute::DirectSystemRoute))
            }
            Self::Address(address) => {
                let mut owners = interfaces.iter().filter(|iface| iface.owns_ipv4(*address));
                let interface =
                    owners
                        .next()
                        .ok_or(NetworkStartupError::SelectedSourceUnavailable {
                            interface: None,
                            address: *address,
                        })?;
                ensure!(
                    owners.next().is_none(),
                    "network.p2p.bindIp {address} is assigned to more than one interface"
                );
                admit_interface(interface, *address, &interface.name)
            }
            Self::Interface { selector, address } => {
                let interface = find_unique_interface(interfaces, selector)?;
                let address = resolve_interface_source(interface, selector, *address)?;
                admit_interface(interface, address, selector)
            }
            Self::AdmittedInterface { key, address } => {
                let mut matches = interfaces.iter().filter(|interface| {
                    interface
                        .routing_id
                        .as_ref()
                        .is_some_and(|id| id.key() == key)
                });
                let interface = matches.next().ok_or_else(|| {
                    NetworkStartupError::SelectedInterfaceUnavailable {
                        selector: key.clone(),
                    }
                })?;
                // WHY: a recreated tunnel must resolve to one current native
                // adapter before any replacement sockets can be admitted.
                ensure!(
                    matches.next().is_none(),
                    "network.p2p.bindInterface {key:?} is ambiguous"
                );
                let address = resolve_interface_source(interface, key, *address)?;
                admit_interface(interface, address, key)
            }
        }
    }
}

fn usable_source(address: Ipv4Addr) -> bool {
    !address.is_unspecified() && !address.is_multicast() && !address.is_broadcast()
}

fn usable_ipv4_sources(interface: &NetworkInterface) -> impl Iterator<Item = Ipv4Addr> + '_ {
    interface
        .addresses
        .iter()
        .filter(|address| address.family == InterfaceAddressFamily::Ipv4)
        .filter_map(|address| address.address.parse::<Ipv4Addr>().ok())
        .filter(|address| usable_source(*address))
}

fn os_preferred_ipv4_source() -> Option<Ipv4Addr> {
    // WHY: UDP connect selects a kernel route and local source without sending a
    // datagram. Use a documentation address to make this a local-only observation.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V4(address) => Some(*address.ip()),
        SocketAddr::V6(_) => None,
    }
}

fn resolve_default_route_ip(
    interfaces: &[NetworkInterface],
    preferred: Option<Ipv4Addr>,
) -> Result<Ipv4Addr> {
    let candidates: BTreeSet<_> = interfaces
        .iter()
        .filter(|iface| iface.has_default_route && !iface.is_loopback)
        .flat_map(usable_ipv4_sources)
        .filter(|address| !address.is_loopback() && !address.is_link_local())
        .collect();
    if let Some(preferred) = preferred.filter(|preferred| candidates.contains(preferred)) {
        return Ok(preferred);
    }
    if candidates.len() == 1 {
        // A route to the sample destination may bypass the sole default source.
        return Ok(*candidates.first().expect("one default IPv4 source"));
    }
    Err(NetworkStartupError::DefaultRouteUnavailable.into())
}

fn resolve_interface_source(
    interface: &NetworkInterface,
    selector: &str,
    address: Option<Ipv4Addr>,
) -> Result<Ipv4Addr> {
    if let Some(address) = address {
        return if interface.owns_ipv4(address) {
            Ok(address)
        } else {
            Err(NetworkStartupError::SelectedSourceUnavailable {
                interface: Some(selector.to_owned()),
                address,
            }
            .into())
        };
    }

    let candidates: BTreeSet<_> = usable_ipv4_sources(interface).collect();
    let address = candidates.first().copied().ok_or_else(|| {
        NetworkStartupError::SelectedInterfaceWithoutIpv4 {
            selector: selector.to_owned(),
        }
    })?;
    ensure!(
        candidates.len() == 1,
        "network.p2p.bindInterface {selector:?} has multiple usable IPv4 sources; set network.p2p.bindIp",
    );
    Ok(address)
}

fn admit_interface(
    interface: &NetworkInterface,
    address: Ipv4Addr,
    selector: &str,
) -> Result<EgressBinding> {
    let id = interface
        .routing_id
        .as_ref()
        .filter(|id| id.index() != 0)
        .cloned()
        .ok_or_else(|| NetworkStartupError::SelectedInterfaceUnavailable {
            selector: selector.to_owned(),
        })?;
    Ok(EgressBinding::new(
        address,
        EgressRoute::AdmittedInterface(id),
    ))
}

fn matches_interface(interface: &NetworkInterface, selector: &str) -> bool {
    let matches_selector = |candidate: &str| {
        if cfg!(windows) {
            candidate.eq_ignore_ascii_case(selector)
        } else {
            candidate == selector
        }
    };
    matches_selector(&interface.name)
        || interface
            .routing_id
            .as_ref()
            .is_some_and(|id| matches_selector(id.key()))
}

fn find_unique_interface<'a>(
    interfaces: &'a [NetworkInterface],
    selector: &str,
) -> Result<&'a NetworkInterface> {
    let mut matches = interfaces
        .iter()
        .filter(|interface| matches_interface(interface, selector));
    let interface =
        matches
            .next()
            .ok_or_else(|| NetworkStartupError::SelectedInterfaceUnavailable {
                selector: selector.to_owned(),
            })?;
    ensure!(
        matches.next().is_none(),
        "network.p2p.bindInterface {selector:?} is ambiguous"
    );
    Ok(interface)
}

#[cfg(test)]
mod route_intent_tests {
    use super::*;
    use emulebb_ed2k::{NetworkInterfaceAddress, networking::InterfaceRoutingId};
    use std::sync::Arc;

    #[test]
    fn retained_interface_follows_renewed_ipv4_only_without_an_explicit_address() {
        let original = Ipv4Addr::new(192, 0, 2, 10);
        let renewed = Ipv4Addr::new(192, 0, 2, 11);
        let interface = |key: &str, index, address: Ipv4Addr| NetworkInterface {
            name: "tunnel".into(),
            routing_id: Some(Arc::new(InterfaceRoutingId::new(key.into(), index))),
            description: None,
            addresses: vec![NetworkInterfaceAddress {
                family: InterfaceAddressFamily::Ipv4,
                address: address.to_string(),
            }],
            is_loopback: false,
            is_vpn_candidate: true,
            has_default_route: false,
        };
        let initial = [interface("native-tunnel", 19, original)];
        let impostor = [interface("unrelated-tunnel", 19, renewed)];
        let recovered = [interface("native-tunnel", 24, renewed)];
        let ambiguous = [
            interface("native-tunnel", 24, renewed),
            interface("native-tunnel", 25, original),
        ];
        for address in [None, Some(original)] {
            let mut selection = P2pBindSelection::Interface {
                selector: "tunnel".into(),
                address,
            };
            let admitted = selection.admit(&initial).unwrap();
            selection.retain_native_selection(&admitted);
            assert!(selection.admit(&[]).is_err());
            assert!(selection.admit(&impostor).is_err());
            assert!(selection.admit(&ambiguous).is_err());
            if address.is_some() {
                assert!(selection.admit(&recovered).is_err());
                assert_eq!(selection.admit(&initial).unwrap(), admitted);
            } else {
                let binding = selection.admit(&recovered).unwrap();
                assert_eq!(binding.address, renewed);
                assert_ne!(binding.route, admitted.route);
                assert_eq!(binding.interface_in(&recovered), Some(&recovered[0]));
            }
        }
    }

    #[test]
    fn named_adapter_keeps_its_identity_when_another_adapter_owns_the_same_ipv4() {
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let interface = |name: &str, key: &str, index| NetworkInterface {
            name: name.into(),
            routing_id: Some(Arc::new(InterfaceRoutingId::new(key.into(), index))),
            description: None,
            addresses: vec![NetworkInterfaceAddress {
                family: InterfaceAddressFamily::Ipv4,
                address: ip.to_string(),
            }],
            is_loopback: false,
            is_vpn_candidate: true,
            has_default_route: false,
        };
        let tunnel = interface("tunnel", "native-tunnel", 19);
        let competing = interface("ethernet", "native-ethernet", 7);
        let mut profile = DaemonProfile {
            p2p_bind_interface: Some("tunnel".into()),
            p2p_bind_ip: Some(ip),
            ..DaemonProfile::default()
        };
        let forward = [tunnel.clone(), competing.clone()];
        let reverse = [competing.clone(), tunnel.clone()];
        let chosen = profile.admit_egress_binding(&forward).unwrap();
        assert_eq!(chosen, profile.admit_egress_binding(&reverse).unwrap());
        assert_eq!(
            chosen
                .interface_in(&reverse)
                .unwrap()
                .routing_id
                .as_ref()
                .unwrap()
                .index(),
            19
        );
        assert!(
            chosen
                .interface_in(&[competing, interface("tunnel", "replacement", 19)])
                .is_none()
        );
        profile.p2p_bind_interface = None;
        assert!(profile.admit_egress_binding(&reverse).is_err());
    }

    #[test]
    fn default_selects_the_os_source_across_adapter_and_address_candidates() {
        let preferred = Ipv4Addr::new(192, 0, 2, 20);
        let first = NetworkInterface {
            name: "first".into(),
            routing_id: None,
            description: None,
            addresses: [Ipv4Addr::new(192, 0, 2, 10), preferred]
                .into_iter()
                .map(|ip| NetworkInterfaceAddress {
                    family: InterfaceAddressFamily::Ipv4,
                    address: ip.to_string(),
                })
                .collect(),
            is_loopback: false,
            is_vpn_candidate: false,
            has_default_route: true,
        };
        let second = NetworkInterface {
            name: "second".into(),
            addresses: vec![NetworkInterfaceAddress {
                family: InterfaceAddressFamily::Ipv4,
                address: "198.51.100.10".into(),
            }],
            ..first.clone()
        };
        assert_eq!(
            resolve_default_route_ip(std::slice::from_ref(&first), Some(preferred)).unwrap(),
            preferred
        );
        let interfaces = [second, first];
        assert_eq!(
            resolve_default_route_ip(&interfaces, Some(preferred)).unwrap(),
            preferred
        );
        let error = resolve_default_route_ip(&interfaces, None).unwrap_err();
        assert_eq!(
            error.downcast_ref::<NetworkStartupError>(),
            Some(&NetworkStartupError::DefaultRouteUnavailable)
        );
    }

    #[test]
    fn only_unconfigured_and_disabled_off_profile_uses_system_route() {
        let mut profile = DaemonProfile::default();
        assert_eq!(
            profile.p2p_bind_selection().unwrap(),
            P2pBindSelection::Automatic
        );
        profile.p2p_bind_interface = Some("  ".into());
        assert_eq!(
            profile.p2p_bind_selection().unwrap(),
            P2pBindSelection::Automatic
        );
        profile.p2p_bind_interface = Some("tunnel".into());
        assert!(matches!(
            profile.p2p_bind_selection().unwrap(),
            P2pBindSelection::Interface { .. },
        ));
        profile.p2p_bind_interface = None;
        profile.p2p_bind_ip = Some(Ipv4Addr::LOCALHOST);
        assert_eq!(
            profile.p2p_bind_selection().unwrap(),
            P2pBindSelection::Address(Ipv4Addr::LOCALHOST)
        );
        profile.p2p_bind_ip = None;
        profile.vpn_guard.mode = emulebb_settings::product::VpnMode::Block;
        let error = profile.p2p_bind_selection().unwrap_err();
        assert!(!error.is::<NetworkStartupError>());
    }
}
