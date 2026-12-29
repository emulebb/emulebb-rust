//! Bind the control listener with enough context to distinguish it from P2P failures.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result};
use tokio::{net::TcpListener, sync::Semaphore};

mod admission;
pub(crate) use admission::{ControlConnection, pace_remote_requests};

pub(crate) async fn bind(address: SocketAddr) -> Result<TcpListener> {
    // WHY: a bare socket error here looks like a P2P/VPN failure during startup;
    // retain its source while identifying the independently configured control listener.
    TcpListener::bind(address).await.with_context(|| {
        format!(
            "failed to bind REST/WebUI TCP listener at {address}; check that the address is local \
             and the port is available, permitted by security software, and outside Windows \
             excluded port ranges; set [rest].bind_addr in {} to select another listener",
            crate::PROFILE_SETTINGS_FILE
        )
    })
}

/// A wildcard REST bind is useful inside Docker, where the bridge address
/// can change. A VPN provider can independently forward the management
/// number to the tunnel, even before the daemon learns the new grant.
/// Admit only loopback or a known private management path in external mode.
#[derive(Clone, Default)]
pub(crate) struct ManagementAddresses(Arc<std::sync::RwLock<BTreeSet<Ipv4Addr>>>);

impl ManagementAddresses {
    pub(crate) fn clear(&self) {
        self.0
            .write()
            .expect("management addresses poisoned")
            .clear();
    }

    pub(crate) fn refresh(
        &self,
        interfaces: &[emulebb_ed2k::NetworkInterface],
        selected: &crate::bind_config::P2pBindSelection,
        selector: Option<&str>,
    ) {
        let mut allowed = BTreeSet::new();
        let mut excluded = BTreeSet::new();
        for iface in interfaces {
            let private_lan = !iface.is_vpn_candidate
                && !iface.is_loopback
                && selected.separate_interface(iface, selector);
            for ip in iface
                .addresses
                .iter()
                .filter_map(|addr| addr.address.parse::<Ipv4Addr>().ok())
            {
                if private_lan && ip.is_private() {
                    allowed.insert(ip);
                } else {
                    excluded.insert(ip);
                }
            }
        }
        // A shared address cannot prove which interface accepted the flow.
        allowed.retain(|ip| !excluded.contains(ip));
        *self.0.write().expect("management addresses poisoned") = allowed;
    }

    pub(crate) fn admits(&self, local: SocketAddr, peer: SocketAddr) -> bool {
        let local = local.ip().to_canonical();
        let peer = peer.ip().to_canonical();
        if local.is_loopback() {
            return peer.is_loopback();
        }
        matches!((local,peer), (IpAddr::V4(addr),IpAddr::V4(other))
            if (other.is_private() || other.is_loopback()) &&
            self.0.read().expect("management addresses poisoned").contains(&addr))
    }
}

pub(crate) struct ControlListener {
    listener: TcpListener,
    management: Option<ManagementAddresses>,
    slots: Arc<Semaphore>,
}

impl ControlListener {
    pub(crate) fn new(listener: TcpListener, management: Option<ManagementAddresses>) -> Self {
        Self {
            listener,
            management,
            slots: Arc::new(Semaphore::new(admission::REMOTE_CONNECTIONS)),
        }
    }
}

impl axum::serve::Listener for ControlListener {
    type Io = admission::ControlIo<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // Reuse Axum's accept error handling. Reject unwanted connections
            // before HTTP parsing, serving static files or allocating a task.
            let (stream, peer) = axum::serve::Listener::accept(&mut self.listener).await;
            if self.management.as_ref().is_none_or(|acl| {
                stream
                    .local_addr()
                    .is_ok_and(|local| acl.admits(local, peer))
            }) && let Some(stream) = admission::ControlIo::admit(stream, peer, &self.slots)
            {
                return (stream, peer);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::bind;

    #[test]
    fn external_assignments_keep_the_wildcard_webui_off_the_tunnel() {
        use crate::bind_config::P2pBindSelection;
        use emulebb_ed2k::{
            InterfaceAddressFamily, NetworkInterface, NetworkInterfaceAddress,
            networking::InterfaceRoutingId,
        };
        let iface = |name: &str, key: &str, addr: &str| NetworkInterface {
            name: name.into(),
            routing_id: Some(std::sync::Arc::new(InterfaceRoutingId::new(key.into(), 10))),
            description: None,
            addresses: vec![NetworkInterfaceAddress {
                family: InterfaceAddressFamily::Ipv4,
                address: addr.into(),
            }],
            is_loopback: false,
            is_vpn_candidate: false,
            has_default_route: false,
        };
        let selector = Some("tun0");
        let selection = P2pBindSelection::AdmittedInterface {
            key: "vpn-id".into(),
            address: None,
        };
        let acl = super::ManagementAddresses::default();
        let local = "127.0.0.1:20017".parse().unwrap();
        let private = "172.25.0.2:20017".parse().unwrap();
        let bridge = "172.25.0.1:45600".parse().unwrap();
        let public = "203.0.113.1:45020".parse().unwrap();
        assert!(acl.admits(local, local));
        assert!(!acl.admits(local, public));
        assert!(!acl.admits(private, bridge));
        let lan = iface("eth0", "lan", "172.25.0.2");
        acl.refresh(
            &[
                lan.clone(),
                iface("renamed", "vpn-id", "10.15.1.3"),
                iface("tun0", "new", "10.15.1.2"),
            ],
            &selection,
            selector,
        );
        assert!(acl.admits(private, bridge));
        assert!(!acl.admits(private, public));
        for addr in [
            "10.15.1.2:20017",
            "10.15.1.3:20017",
            "[::ffff:10.15.1.3]:20017",
            "10.15.1.5:20017",
        ] {
            assert!(!acl.admits(addr.parse().unwrap(), bridge));
        }
        acl.refresh(
            &[lan, iface("tun0", "vpn-id", "172.25.0.2")],
            &selection,
            selector,
        );
        assert!(!acl.admits(private, bridge));
        acl.refresh(&[], &selection, selector);
        assert!(!acl.admits(private, bridge));
        assert!(acl.admits(local, local));
    }

    #[tokio::test]
    async fn unavailable_listener_identifies_control_address_and_preserves_socket_error() {
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        let error = bind(address).await.unwrap_err();

        assert!(error.to_string().contains(&address.to_string()));
        assert!(error.to_string().contains("REST/WebUI TCP listener"));
        assert!(error.to_string().contains("[rest].bind_addr"));
        assert!(error.to_string().contains(crate::PROFILE_SETTINGS_FILE));
        assert!(error.downcast_ref::<std::io::Error>().is_some());
    }
}
