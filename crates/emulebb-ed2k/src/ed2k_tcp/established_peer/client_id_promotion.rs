//! The stock eight-byte identity update carries neither listener nor server port.

use crate::reachability::{CallbackEndpoint, PeerAssignment};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{RwLock, watch},
    time::Instant,
};

use crate::{
    ed2k_server::Ed2kServerState,
    ed2k_tcp::{
        Ed2kHelloIdentity, OP_CHANGE_CLIENT_ID, OP_EDONKEYPROT, OP_EMULEPROT, OP_PUBLICIP_REQ,
        codec::encode_packet, hello::ClientIdChangeReader,
    },
    ed2k_transfer::is_low_id_client_id,
};

/// The route an established peer learned in our original LowID HELLO.
#[derive(Debug)]
struct ClientIdPromotion {
    server: SocketAddrV4,
    listener_port: u16,
}

fn usable_address(ip: Ipv4Addr) -> bool {
    // Excludes placeholders, multicast and the all-ones source sentinel.
    (1..224).contains(&ip.octets()[0])
}

impl ClientIdPromotion {
    /// Capture only an assigned LowID sent on this socket. A Kad-only HELLO
    /// has no selected server trailer and cannot establish this route.
    fn from_hello(sent: &Ed2kHelloIdentity) -> Option<Self> {
        let server_ip = Ipv4Addr::from(sent.server_ip.to_le_bytes());
        if !is_low_id_client_id(sent.client_id)
            || sent.tcp_port == 0
            || sent.server_port == 0
            || !usable_address(server_ip)
        {
            return None;
        }
        Some(Self {
            server: SocketAddrV4::new(server_ip, sent.server_port),
            listener_port: sent.tcp_port,
        })
    }

    fn matches(&self, selected: &Ed2kServerState, peer_visible_ip: Ipv4Addr) -> bool {
        selected.connected
            && selected.session_generation != 0
            && selected.endpoint == Some(SocketAddr::V4(self.server))
            && selected.assigned_low_id() == Some(false)
            && usable_address(peer_visible_ip)
            && selected.client_id == Some(u32::from_le_bytes(peer_visible_ip.octets()))
            && selected.login_callback.as_ref().is_some_and(|listener| {
                listener.tcp_port() == self.listener_port && listener.tcp_assignment_current()
            })
    }

    /// The caller owns connection lifetime, reader qualification and the
    /// current selected login. Supply the address visible on this connection
    /// independently of the server's new ID.
    fn frame(
        &self,
        _reader: ClientIdChangeReader,
        selected: &Ed2kServerState,
        peer_visible_ip: Ipv4Addr,
    ) -> Option<Vec<u8>> {
        if !self.matches(selected, peer_visible_ip) {
            return None;
        }

        // Both readers take new ID then new server IP as little-endian
        // words. The HighID and server address therefore appear as octets.
        let mut payload = [0; 8];
        payload[..4].copy_from_slice(&peer_visible_ip.octets());
        payload[4..].copy_from_slice(&self.server.ip().octets());
        Some(encode_packet(OP_EDONKEYPROT, OP_CHANGE_CLIENT_ID, &payload))
    }
}

// A peer's response is relevant only to this TCP stream. Never publish its
// claim as a public address or use it to pick the server or an outbound route.
pub(in crate::ed2k_tcp) struct PromotionWatch {
    route: ClientIdPromotion,
    reader: ClientIdChangeReader,
    prior: CallbackEndpoint,
    state: Arc<RwLock<Ed2kServerState>>,
    assignments: watch::Receiver<Option<PeerAssignment>>,
    request: Option<(PeerAssignment, Instant)>,
}

impl PromotionWatch {
    pub(in crate::ed2k_tcp) async fn subscribe(
        sent: &Ed2kHelloIdentity,
        reader: ClientIdChangeReader,
        state: &Arc<RwLock<Ed2kServerState>>,
    ) -> Option<Box<Self>> {
        let route = ClientIdPromotion::from_hello(sent)?;
        let selected = state.read().await;
        let prior = selected.login_callback.as_ref()?;
        let assignments = prior.peer_assignments();
        let initial = (*assignments.borrow())?;
        if !selected.connected
            || selected.endpoint != Some(route.server.into())
            || initial.generation != selected.session_generation
            || initial.client_id != sent.client_id
            || selected.client_id != Some(sent.client_id)
            || prior.tcp_port() != route.listener_port
            || !prior.tcp_assignment_current()
        {
            return None;
        }
        Some(Box::new(Self {
            route,
            reader,
            prior: prior.clone(),
            state: Arc::clone(state),
            assignments,
            request: None,
        }))
    }

    /// Runs only at the cancellation-safe prefetch boundary. Dispatch the
    /// query later, on the same task that owns all encrypted stream writes.
    pub(in crate::ed2k_tcp) async fn wait(&mut self) {
        while self.assignments.changed().await.is_ok() {
            let assigned = *self.assignments.borrow_and_update();
            if assigned.is_some_and(|a| a.client_id != 0 && !is_low_id_client_id(a.client_id)) {
                return;
            }
        }
        std::future::pending().await
    }

    fn current(&self, selected: &Ed2kServerState, expected: PeerAssignment) -> bool {
        // Recheck under the session lock after awaiting it. An invalidation,
        // including an intervening LowID, cancels a pending answer.
        let active = *self.assignments.borrow();
        active == Some(expected)
            && matches!(self.assignments.has_changed(), Ok(false))
            && selected.session_generation == expected.generation
            && selected.client_id == Some(expected.client_id)
            && self.prior.tcp_assignment_current()
            && self
                .route
                .matches(selected, Ipv4Addr::from(expected.client_id.to_le_bytes()))
    }

    pub(in crate::ed2k_tcp) async fn request(&mut self) -> Option<Vec<u8>> {
        let selected = self.state.read().await;
        let expected = (*self.assignments.borrow())?;
        if self.request.is_some() || !self.current(&selected, expected) {
            return None;
        }
        self.request = Some((expected, Instant::now() + Duration::from_secs(30)));
        Some(encode_packet(OP_EMULEPROT, OP_PUBLICIP_REQ, &[]))
    }

    pub(in crate::ed2k_tcp) async fn answer(&self, seen: Ipv4Addr) -> Option<Vec<u8>> {
        let (expected, until) = self.request?;
        let selected = self.state.read().await;
        if Instant::now() >= until || !self.current(&selected, expected) {
            return None;
        }
        self.route.frame(self.reader, &selected, seen)
    }
}

#[cfg(test)]
mod tests;
