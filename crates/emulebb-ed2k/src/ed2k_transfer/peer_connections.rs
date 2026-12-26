//! Process-local registry of live ED2K peer TCP connections.
//!
//! Upload admission must consider every client connection from an IP, not only
//! entries already present in the upload waiting list.  The registry is owned
//! by one transfer runtime and uses RAII guards so cancellation and error exits
//! cannot leak counts.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Default)]
struct PeerConnections {
    by_ip: HashMap<IpAddr, usize>,
    by_endpoint: HashMap<SocketAddr, EndpointUse>,
}

#[derive(Debug, Default)]
struct EndpointUse {
    peers: usize,
    known_clients: usize,
    helper: Option<CancellationToken>,
    buddy: bool,
}

impl EndpointUse {
    fn idle(&self) -> bool {
        self.known_clients == 0 && !self.occupied()
    }

    fn occupied(&self) -> bool {
        self.peers != 0 || self.helper.is_some() || self.buddy
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Ed2kPeerConnectionRegistry {
    inner: Arc<parking_lot::Mutex<PeerConnections>>,
}

impl Ed2kPeerConnectionRegistry {
    pub(super) fn register(&self, ip: IpAddr) -> Ed2kPeerConnectionGuard {
        *self.inner.lock().by_ip.entry(ip).or_default() += 1;
        Ed2kPeerConnectionGuard {
            registry: self.clone(),
            ip,
        }
    }

    pub(super) fn count(&self, ip: IpAddr) -> usize {
        self.inner
            .lock()
            .by_ip
            .get(&ip)
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn endpoint_in_use(&self, endpoint: SocketAddr) -> bool {
        self.inner
            .lock()
            .by_endpoint
            .get(&endpoint)
            .is_some_and(EndpointUse::occupied)
    }

    fn hold(&self, endpoint: SocketAddr, role: EndpointRole) -> Ed2kPeerEndpointGuard {
        Ed2kPeerEndpointGuard {
            registry: self.clone(),
            endpoint,
            role,
        }
    }

    /// Live queue entries and pending callbacks block Buddy admission
    /// independently of socket ownership. They do not block a fresh TCP check.
    pub(crate) fn known_client(&self, endpoint: SocketAddr) -> Ed2kPeerEndpointGuard {
        self.inner
            .lock()
            .by_endpoint
            .entry(endpoint)
            .or_default()
            .known_clients += 1;
        self.hold(endpoint, EndpointRole::KnownClient)
    }

    fn peer(&self, endpoint: SocketAddr) -> Ed2kPeerEndpointGuard {
        let superseded = {
            let mut inner = self.inner.lock();
            let slot = inner.by_endpoint.entry(endpoint).or_default();
            slot.peers += 1;
            slot.helper.clone()
        };
        // An inbound HELLO may reveal an existing transfer after the helper
        // was admitted. Preserve the transfer and retire the conflicting check.
        if let Some(cancel) = superseded {
            cancel.cancel();
        }
        self.hold(endpoint, EndpointRole::Peer)
    }

    /// Two OP_CALLBACKs on different control sockets may describe the
    /// same dial. Test and take its peer claim under one lock. Waiting
    /// clients (including this command) have no live TCP ownership.
    fn callback(&self, endpoint: SocketAddr) -> Option<Ed2kPeerEndpointGuard> {
        let mut inner = self.inner.lock();
        let slot = inner.by_endpoint.entry(endpoint).or_default();
        if slot.occupied() {
            return None;
        }
        slot.peers = 1;
        Some(self.hold(endpoint, EndpointRole::Peer))
    }

    fn helper(&self, endpoint: SocketAddr) -> Option<Ed2kPeerEndpointGuard> {
        let mut inner = self.inner.lock();
        let slot = inner.by_endpoint.entry(endpoint).or_default();
        if slot.occupied() {
            return None;
        }
        let cancel = CancellationToken::new();
        slot.helper = Some(cancel.clone());
        Some(self.hold(endpoint, EndpointRole::Helper(cancel)))
    }

    pub(super) fn buddy(&self, endpoint: SocketAddr) -> Option<Ed2kPeerEndpointGuard> {
        let mut inner = self.inner.lock();
        let slot = inner.by_endpoint.entry(endpoint).or_default();
        if !slot.idle() {
            return None;
        }
        slot.buddy = true;
        Some(self.hold(endpoint, EndpointRole::Buddy))
    }
}

#[derive(Debug)]
enum EndpointRole {
    Peer,
    KnownClient,
    Helper(CancellationToken),
    Buddy,
}

/// One dial, accepted HELLO, callback reservation or Kad role at the peer's
/// advertised TCP endpoint. Entries exist only as long as their owners.
#[derive(Debug)]
#[must_use]
pub struct Ed2kPeerEndpointGuard {
    registry: Ed2kPeerConnectionRegistry,
    endpoint: SocketAddr,
    role: EndpointRole,
}

impl Ed2kPeerEndpointGuard {
    pub(crate) fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    /// The expected Buddy may attach only on its own fresh peer socket.
    /// Check both guards and every competing live claim under one lock.
    pub(crate) fn permits_buddy_peer(&self, peer: &Self) -> bool {
        if !matches!(self.role, EndpointRole::Buddy)
            || !matches!(peer.role, EndpointRole::Peer)
            || self.endpoint != peer.endpoint
            || !Arc::ptr_eq(&self.registry.inner, &peer.registry.inner)
        {
            return false;
        }
        self.registry
            .inner
            .lock()
            .by_endpoint
            .get(&self.endpoint)
            .is_some_and(|slot| {
                slot.buddy && slot.peers == 1 && slot.known_clients == 0 && slot.helper.is_none()
            })
    }

    /// Stop a helper when a concurrent peer handshake reveals a conflict.
    pub async fn cancelled(&self) {
        if let EndpointRole::Helper(token) = &self.role {
            token.cancelled().await;
        } else {
            std::future::pending().await
        }
    }
}

impl Drop for Ed2kPeerEndpointGuard {
    fn drop(&mut self) {
        let mut inner = self.registry.inner.lock();
        let slot = inner
            .by_endpoint
            .get_mut(&self.endpoint)
            .expect("registered endpoint");
        match &self.role {
            EndpointRole::Peer => slot.peers -= 1,
            EndpointRole::KnownClient => slot.known_clients -= 1,
            EndpointRole::Helper(_) => slot.helper = None,
            EndpointRole::Buddy => slot.buddy = false,
        }
        if slot.idle() {
            inner.by_endpoint.remove(&self.endpoint);
        }
    }
}

impl super::Ed2kTransferRuntime {
    /// Hold before dialing or after validating an inbound HELLO. Separate
    /// per-IP upload accounting starts only once the connection is established.
    pub fn track_peer_endpoint(&self, endpoint: SocketAddr) -> Ed2kPeerEndpointGuard {
        self.peer_connections.peer(endpoint)
    }

    pub(crate) fn try_reserve_kad_callback(
        &self,
        endpoint: SocketAddr,
    ) -> Option<Ed2kPeerEndpointGuard> {
        self.peer_connections.callback(endpoint)
    }

    /// Hold for a leased source, including a TCP waiter detached to UDP.
    pub fn track_download_client(&self, endpoint: SocketAddr) -> Ed2kPeerEndpointGuard {
        self.peer_connections.known_client(endpoint)
    }

    /// Check and reserve one Kad TCP helper endpoint without a socket wait.
    pub fn try_reserve_kad_tcp_helper(
        &self,
        endpoint: SocketAddr,
    ) -> Option<Ed2kPeerEndpointGuard> {
        self.peer_connections.helper(endpoint)
    }

    pub(crate) fn peer_registry(&self) -> Ed2kPeerConnectionRegistry {
        self.peer_connections.clone()
    }
}

#[derive(Debug)]
pub(crate) struct Ed2kPeerConnectionGuard {
    registry: Ed2kPeerConnectionRegistry,
    ip: IpAddr,
}

impl Drop for Ed2kPeerConnectionGuard {
    fn drop(&mut self) {
        let mut inner = self.registry.inner.lock();
        let counts = &mut inner.by_ip;
        let Some(count) = counts.get_mut(&self.ip) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(&self.ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_tracks_and_releases_each_ip_independently() {
        let registry = Ed2kPeerConnectionRegistry::default();
        let first_ip: IpAddr = "198.51.100.7".parse().unwrap();
        let second_ip: IpAddr = "203.0.113.9".parse().unwrap();

        let first = registry.register(first_ip);
        let second = registry.register(first_ip);
        let other = registry.register(second_ip);
        assert_eq!(registry.count(first_ip), 2);
        assert_eq!(registry.count(second_ip), 1);

        drop(second);
        assert_eq!(registry.count(first_ip), 1);
        drop(first);
        drop(other);
        assert_eq!(registry.count(first_ip), 0);
        assert_eq!(registry.count(second_ip), 0);
    }

    #[test]
    fn kad_callback_owns_only_a_free_endpoint_until_the_session_ends() {
        let registry = Ed2kPeerConnectionRegistry::default();
        let endpoint = "192.0.2.9:4662".parse().unwrap();
        let buddy = registry.buddy(endpoint).unwrap();
        assert!(registry.callback(endpoint).is_none());
        drop(buddy);
        let known = registry.known_client(endpoint);
        let helper = registry.helper(endpoint).unwrap();
        assert!(registry.callback(endpoint).is_none());
        drop(helper);
        let owned = registry.callback(endpoint).unwrap();
        assert!(registry.callback(endpoint).is_none());
        assert!(registry.helper(endpoint).is_none());
        assert!(
            registry
                .callback("192.0.2.9:4663".parse().unwrap())
                .is_some()
        );
        drop(owned);
        let transfer = registry.peer(endpoint);
        assert!(registry.callback(endpoint).is_none());
        drop((transfer, known));
        assert!(registry.inner.lock().by_endpoint.is_empty());
    }

    #[test]
    fn peer_and_dial_are_endpoint_scoped_and_release_only_their_own_claim() {
        let registry = Ed2kPeerConnectionRegistry::default();
        let endpoint: SocketAddr = "192.0.2.9:4662".parse().unwrap();
        let other_port: SocketAddr = "192.0.2.9:4663".parse().unwrap();
        let dial = registry.peer(endpoint);
        let hello = registry.peer(endpoint);
        assert_eq!(registry.count(endpoint.ip()), 0);
        let other = registry.helper(other_port).unwrap();
        assert!(registry.helper(endpoint).is_none());
        assert!(registry.buddy(endpoint).is_none());
        drop(hello);
        assert!(registry.helper(endpoint).is_none());
        drop(dial);
        let buddy = registry.buddy(endpoint).unwrap();
        assert!(registry.helper(endpoint).is_none());
        assert!(registry.buddy(endpoint).is_none());
        drop((buddy, other));
        assert!(registry.inner.lock().by_endpoint.is_empty());
    }

    #[tokio::test]
    async fn accepted_peer_cancels_helper_and_duplicate_claims_stay_exclusive_until_drained() {
        let registry = Ed2kPeerConnectionRegistry::default();
        let endpoint = "192.0.2.9:4662".parse().unwrap();
        let pending = registry.known_client(endpoint);
        assert!(registry.buddy(endpoint).is_none());
        let helper = registry.helper(endpoint).unwrap();
        drop(pending);
        assert!(registry.buddy(endpoint).is_none());
        assert!(registry.helper(endpoint).is_none());
        let peer = registry.peer(endpoint);
        helper.cancelled().await;
        drop(peer);
        assert!(registry.helper(endpoint).is_none());
        drop(helper);
        assert!(registry.helper(endpoint).is_some());
        assert!(registry.inner.lock().by_endpoint.is_empty());
    }
}
