//! Persistent Kad buddy TCP socket registry.
//!
//! A Kad LowID buddy relationship is the one eD2k client-to-client relationship
//! that the oracle keeps *open* across operations: a buddy keeps a TCP socket to
//! the firewalled client it serves so it can relay an `OP_CALLBACK`, and the
//! firewalled client keeps the TCP socket to its buddy so callbacks can be
//! relayed back. The rest of this client is connection-per-operation, so this
//! registry is the single place that holds the long-lived buddy socket handles
//! without owning the sockets themselves.
//!
//! The oracle holds exactly one of each (`ClientList::m_pBuddy` is the single
//! outgoing buddy; an `IncomingBuddy` short-circuits once one is served), so the
//! registry stores at most one inbound slot (a peer we serve) and one outbound
//! slot (the buddy we acquired while firewalled).
//!
//! Ownership split:
//! - The held socket lives in its task (the listener session for the inbound
//!   leg, the outbound buddy task for the outbound leg). The registry only holds
//!   a bounded write channel ([`tokio::sync::mpsc::Sender`]) plus identity, so
//!   `handle_kad_callback_req` (in `emulebb-core`) can push a framed
//!   `OP_CALLBACK` down the held inbound socket without owning it.
//! - The inbound slot is two-phase: the buddy-management layer first records the
//!   *expected* inbound buddy (when it accepts a `KADEMLIA_FINDBUDDY_REQ` and
//!   replies `FINDBUDDY_RES`), then the listener session that the expected buddy
//!   connects on *attaches* its writer once matched. This mirrors the oracle
//!   `KS_INCOMING_BUDDY` -> `KS_CONNECTED_BUDDY` transition.
//!
//! Oracle references (do not modify):
//! - `srchybrid/ClientList.cpp` buddy upkeep (`m_pBuddy`, `IncomingBuddy`,
//!   `RequestBuddy`, buddy-loss `SetFindBuddy`).
//! - `srchybrid/kademlia/net/KademliaUDPListener.cpp`
//!   `Process_KADEMLIA_CALLBACK_REQ` (`pBuddy->socket->SendPacket`).

use crate::ed2k_transfer::{Ed2kPeerEndpointGuard, Ed2kTransferRuntime};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use emulebb_kad_proto::NodeId;
use parking_lot::{Mutex, MutexGuard};
use tokio::sync::mpsc::{Sender, error::TrySendError};
use tokio_util::sync::{CancellationToken, DropGuard};

// Drop excess relays instead of growing an unbounded queue behind a slow client.
const MAX_PENDING_RELAYS: usize = 32;

/// Identity of the inbound buddy we expect to connect to us (we are its buddy).
///
/// The firewalled client connects out to us after we reply `FINDBUDDY_RES`; we
/// recognize that connection by its source IP and the eD2k user hash it sent in
/// the `FINDBUDDY_REQ`, and key the relay on the `buddy_id` it derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedInboundBuddy {
    /// The firewalled client's source IP (the `FINDBUDDY_REQ` source address).
    pub ip: Ipv4Addr,
    /// The firewalled client's eD2k user hash (the `client_hash`/`userID` field).
    pub user_hash: [u8; 16],
    /// The buddy-search id the firewalled client used; callback requests echo it.
    pub buddy_id: NodeId,
}

/// The attached inbound buddy socket: a writer onto the held listener session.
#[derive(Debug)]
struct InboundBuddySocket {
    buddy_id: NodeId,
    sender: Sender<Vec<u8>>,
    _revoke: DropGuard,
    generation: u64,
}

#[derive(Debug)]
struct InboundExpectation {
    identity: ExpectedInboundBuddy,
    endpoint: Ed2kPeerEndpointGuard,
    since: tokio::time::Instant,
    generation: u64,
}

/// Own the expectation while the positive UDP reply is in flight. An interrupted
/// send must also retire a TCP attach racing the reply.
#[must_use]
pub struct InboundBuddyReservation {
    registry: BuddySocketRegistry,
    generation: u64,
    committed: bool,
}

impl InboundBuddyReservation {
    /// Keep the claim only if a network reset has not already revoked it.
    #[must_use]
    pub fn commit(mut self) -> bool {
        self.committed = self
            .registry
            .lock()
            .expected_inbound
            .as_ref()
            .is_some_and(|expected| expected.generation == self.generation);
        self.committed
    }
}

impl Drop for InboundBuddyReservation {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut inner = self.registry.lock();
        if inner
            .expected_inbound
            .as_ref()
            .is_some_and(|expected| expected.generation == self.generation)
        {
            inner.clear_inbound();
        }
    }
}

/// The attached listener session owns both the receiver and its exact writer.
#[derive(Debug)]
pub struct InboundBuddyAttachment {
    registry: BuddySocketRegistry,
    generation: u64,
    pub buddy_id: NodeId,
    receiver: tokio::sync::mpsc::Receiver<Vec<u8>>,
    revoked: CancellationToken,
}

impl InboundBuddyAttachment {
    /// Dropping a channel sender alone still delivers buffered frames.
    /// Retiring a generation must invalidate even queued work.
    pub async fn next_relay(&mut self) -> Option<Vec<u8>> {
        tokio::select! {
            biased;
            () = self.revoked.cancelled() => None,
            frame = self.receiver.recv() => frame,
        }
    }

    pub(crate) async fn while_current<T>(
        &self,
        operation: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        tokio::select! {
            biased;
            () = self.revoked.cancelled() => None,
            result = operation => Some(result),
        }
    }
}

impl Drop for InboundBuddyAttachment {
    fn drop(&mut self) {
        let mut inner = self.registry.lock();
        if inner
            .inbound
            .as_ref()
            .is_some_and(|socket| socket.generation == self.generation)
        {
            inner.inbound = None;
        }
    }
}

/// The outbound buddy (the buddy we acquired because *we* are firewalled). The
/// held socket lives in the outbound buddy task; the registry tracks identity so
/// "is this peer our buddy" checks and eviction are centralized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OutboundBuddy {
    ip: Ipv4Addr,
    user_hash: [u8; 16],
    generation: u64,
}

/// Identity-safe lease for one registered outbound buddy link.
///
/// IP + user hash alone cannot distinguish a replaced TCP link that reconnects
/// to the same buddy. The generation makes stale link tasks unable to process
/// privileged buddy traffic or evict their replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundBuddyToken {
    ip: Ipv4Addr,
    user_hash: [u8; 16],
    generation: u64,
}

#[derive(Debug, Default)]
struct RegistryInner {
    expected_inbound: Option<InboundExpectation>,
    next_inbound_generation: u64,
    inbound: Option<InboundBuddySocket>,
    outbound: Option<OutboundBuddy>,
    next_outbound_generation: u64,
}

impl RegistryInner {
    fn clear_inbound(&mut self) {
        self.expected_inbound = None;
        self.inbound = None;
    }

    fn next_generation(&mut self) -> u64 {
        self.next_inbound_generation = self.next_inbound_generation.wrapping_add(1);
        self.next_inbound_generation
    }
}

/// Shared, cheaply-cloneable handle to the single buddy-socket registry.
#[derive(Debug, Clone, Default)]
pub struct BuddySocketRegistry {
    inner: Arc<Mutex<RegistryInner>>,
}

impl BuddySocketRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, RegistryInner> {
        self.inner.lock()
    }

    /// Claim the exact advertised peer endpoint before replying. The TCP
    /// listener can safely recognize a fast connection even during the send.
    pub fn reserve_inbound(
        &self,
        identity: ExpectedInboundBuddy,
        port: u16,
        transfers: &Ed2kTransferRuntime,
    ) -> Option<InboundBuddyReservation> {
        let endpoint =
            transfers.try_reserve_inbound_buddy(SocketAddr::from((identity.ip, port)))?;
        let mut inner = self.lock();
        if inner.expected_inbound.is_some() || inner.inbound.is_some() {
            return None;
        }
        let generation = inner.next_generation();
        inner.expected_inbound = Some(InboundExpectation {
            identity,
            endpoint,
            since: tokio::time::Instant::now(),
            generation,
        });
        Some(InboundBuddyReservation {
            registry: self.clone(),
            generation,
            committed: false,
        })
    }

    /// Clear the expectation, attached writer and peer endpoint together.
    pub fn clear_inbound(&self) {
        self.lock().clear_inbound();
    }

    /// Synchronize a nonblocking expiry decision with attachment and detach.
    pub fn clear_inbound_if(&self, expired: impl FnOnce(bool) -> bool) -> bool {
        let mut inner = self.lock();
        if !expired(inner.inbound.is_some()) {
            return false;
        }
        inner.clear_inbound();
        true
    }

    /// Never promote a pre-existing peer or a different user behind the same
    /// public IPv4. Match the observed IP and advertised TCP port, never the
    /// ephemeral port on the inbound connection.
    pub fn attach_expected(
        &self,
        peer: &Ed2kPeerEndpointGuard,
        user_hash: [u8; 16],
        accepted_at: tokio::time::Instant,
    ) -> Option<InboundBuddyAttachment> {
        let mut inner = self.lock();
        let expected = inner.expected_inbound.as_ref()?;
        if inner.inbound.is_some()
            || !expected.endpoint.permits_buddy_peer(peer)
            || expected.identity.user_hash != user_hash
            || accepted_at < expected.since
        {
            return None;
        }
        let buddy_id = expected.identity.buddy_id;
        let generation = inner.next_generation();
        let (sender, receiver) = tokio::sync::mpsc::channel(MAX_PENDING_RELAYS);
        let revoked = CancellationToken::new();
        inner.inbound = Some(InboundBuddySocket {
            buddy_id,
            sender,
            generation,
            _revoke: revoked.clone().drop_guard(),
        });
        Some(InboundBuddyAttachment {
            registry: self.clone(),
            generation,
            buddy_id,
            receiver,
            revoked,
        })
    }

    #[cfg(test)]
    pub(crate) fn attach_inbound(&self, buddy_id: NodeId, sender: Sender<Vec<u8>>) -> bool {
        let mut inner = self.lock();
        if inner.inbound.is_some() {
            return false;
        }
        let generation = inner.next_generation();
        inner.inbound = Some(InboundBuddySocket {
            buddy_id,
            sender,
            generation,
            _revoke: CancellationToken::new().drop_guard(),
        });
        true
    }

    /// Push a framed packet down the held inbound buddy socket, keyed on the
    /// callback `buddy_id`. Returns `true` when an attached socket matched and
    /// accepted the bytes (oracle `pBuddy->socket->SendPacket`). A closed
    /// receiver (session gone) drops the stale socket and returns `false`.
    #[must_use]
    pub fn relay_to_inbound(&self, buddy_id: NodeId, frame: Vec<u8>) -> bool {
        let mut inner = self.lock();
        let Some(socket) = inner.inbound.as_ref() else {
            return false;
        };
        if socket.buddy_id != buddy_id {
            return false;
        }
        match socket.sender.try_send(frame) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => false,
            Err(TrySendError::Closed(_)) => {
                inner.inbound = None;
                false
            }
        }
    }

    /// Whether we currently hold an attached inbound buddy socket.
    #[must_use]
    pub fn has_inbound(&self) -> bool {
        self.lock().inbound.is_some()
    }

    /// Register the outbound buddy we acquired while firewalled (oracle
    /// `m_pBuddy` set on `KS_CONNECTED_BUDDY`). Replaces any prior outbound buddy.
    pub fn register_outbound(&self, ip: Ipv4Addr, user_hash: [u8; 16]) -> OutboundBuddyToken {
        let mut inner = self.lock();
        inner.next_outbound_generation = inner.next_outbound_generation.wrapping_add(1);
        if inner.next_outbound_generation == 0 {
            inner.next_outbound_generation = 1;
        }
        let token = OutboundBuddyToken {
            ip,
            user_hash,
            generation: inner.next_outbound_generation,
        };
        inner.outbound = Some(OutboundBuddy {
            ip,
            user_hash,
            generation: token.generation,
        });
        token
    }

    /// Drop the outbound buddy (oracle buddy-loss: `m_pBuddy = NULL`).
    pub fn evict_outbound(&self) {
        self.lock().outbound = None;
    }

    /// Drop the outbound slot only when it still belongs to the specified link.
    /// Returns whether the matching slot was removed.
    pub(crate) fn evict_outbound_if(&self, token: OutboundBuddyToken) -> bool {
        let mut inner = self.lock();
        let matches = inner.outbound.is_some_and(|buddy| {
            buddy.ip == token.ip
                && buddy.user_hash == token.user_hash
                && buddy.generation == token.generation
        });
        if matches {
            inner.outbound = None;
        }
        matches
    }

    /// Whether `token` still owns the current outbound buddy slot.
    #[must_use]
    pub(crate) fn is_current_outbound(&self, token: OutboundBuddyToken) -> bool {
        self.lock().outbound.is_some_and(|buddy| {
            buddy.ip == token.ip
                && buddy.user_hash == token.user_hash
                && buddy.generation == token.generation
        })
    }

    /// Whether a peer (by IP + user hash) is our outbound buddy. Mirrors the
    /// oracle `buddy == client` identity check before answering buddy traffic.
    #[must_use]
    pub fn is_outbound_buddy(&self, ip: Ipv4Addr, user_hash: [u8; 16]) -> bool {
        self.lock()
            .outbound
            .is_some_and(|buddy| buddy.ip == ip && buddy.user_hash == user_hash)
    }

    /// Whether we currently hold an outbound buddy.
    #[must_use]
    pub fn has_outbound(&self) -> bool {
        self.lock().outbound.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    fn buddy_id(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 16])
    }

    fn expected(ip: Ipv4Addr, hash_byte: u8, id_byte: u8) -> ExpectedInboundBuddy {
        ExpectedInboundBuddy {
            ip,
            user_hash: [hash_byte; 16],
            buddy_id: buddy_id(id_byte),
        }
    }

    fn transfers() -> Ed2kTransferRuntime {
        Ed2kTransferRuntime::load_or_create(&crate::paths::unique_test_dir("buddy-registry"))
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_inbound_requires_source_ip_advertised_port_and_user_hash() {
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        let ip = Ipv4Addr::new(198, 51, 100, 9);
        let remote = SocketAddr::from((ip, 4662));
        let id = expected(ip, 0x11, 0x22);
        let old = tokio::time::Instant::now();
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        let reservation = registry.reserve_inbound(id, 4662, &transfers).unwrap();
        let now = tokio::time::Instant::now();
        let peer = transfers.track_peer_endpoint(remote);
        assert!(registry.attach_expected(&peer, id.user_hash, old).is_none());
        assert!(
            registry
                .attach_expected(
                    &transfers.track_peer_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 4662))),
                    id.user_hash,
                    now
                )
                .is_none()
        );
        assert!(
            registry
                .attach_expected(
                    &transfers.track_peer_endpoint(SocketAddr::from((ip, 4663))),
                    id.user_hash,
                    now
                )
                .is_none()
        );
        assert!(registry.attach_expected(&peer, [0x99; 16], now).is_none());
        let mut fast = registry.attach_expected(&peer, id.user_hash, now).unwrap();
        assert!(registry.attach_expected(&peer, id.user_hash, now).is_none());
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_none());
        // A cancelled send rolls back even a fast attachment.
        drop(reservation);
        assert!(fast.next_relay().await.is_none());
        drop(peer);
        assert!(!registry.has_inbound());
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn late_hello_conflict_prevents_attach_and_revocation_stops_pending_relays() {
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        let ip = Ipv4Addr::new(198, 51, 100, 9);
        let remote = SocketAddr::from((ip, 4662));
        let id = expected(ip, 0x11, 0x22);
        let accepted = tokio::time::Instant::now();
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(
            registry
                .reserve_inbound(id, 4662, &transfers)
                .unwrap()
                .commit()
        );
        let now = tokio::time::Instant::now();
        let older = transfers.track_peer_endpoint(remote);
        assert!(
            registry
                .attach_expected(&older, id.user_hash, accepted)
                .is_none()
        );
        let fresh = transfers.track_peer_endpoint(remote);
        assert!(
            registry
                .attach_expected(&fresh, id.user_hash, now)
                .is_none()
        );
        drop(older);
        let mut attached = registry.attach_expected(&fresh, id.user_hash, now).unwrap();
        for _ in 0..MAX_PENDING_RELAYS {
            assert!(registry.relay_to_inbound(id.buddy_id, vec![7]));
        }
        assert!(!registry.relay_to_inbound(id.buddy_id, vec![8]));
        assert!(registry.has_inbound());
        assert_eq!(attached.next_relay().await, Some(vec![7]));
        assert!(registry.relay_to_inbound(id.buddy_id, vec![9]));
        let (written, ()) = tokio::join!(biased;
            attached.while_current(std::future::pending::<()>()),
            async { registry.clear_inbound(); }
        );
        assert!(written.is_none());
        assert_eq!(attached.next_relay().await, None);
        assert!(
            attached
                .while_current(std::future::ready(()))
                .await
                .is_none()
        );
    }

    #[test]
    fn stale_cleanup_cannot_release_replacement_with_same_endpoint_and_buddy_id() {
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        let ip = Ipv4Addr::new(198, 51, 100, 9);
        let remote = SocketAddr::from((ip, 4662));
        let id = expected(ip, 0x11, 0x22);
        let reserve = || registry.reserve_inbound(id, 4662, &transfers).unwrap();
        let attach = || {
            registry
                .attach_expected(
                    &transfers.track_peer_endpoint(remote),
                    id.user_hash,
                    tokio::time::Instant::now(),
                )
                .unwrap()
        };
        let stale = reserve();
        let old = attach();
        registry.clear_inbound();
        assert!(reserve().commit());
        let first = attach();
        assert!(!stale.commit());
        drop(old);
        assert!(registry.has_inbound());
        assert!(!registry.clear_inbound_if(|attached| !attached));
        drop(first);
        let mut second = attach();
        assert!(registry.relay_to_inbound(id.buddy_id, vec![7]));
        assert_eq!(second.receiver.try_recv().unwrap(), vec![7]);
        drop(second);
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_none());
        assert!(registry.clear_inbound_if(|attached| !attached));
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_some());
    }

    #[test]
    fn relay_delivers_only_to_matching_attached_socket() {
        let registry = BuddySocketRegistry::new();
        let (tx, mut rx) = mpsc::channel(2);
        assert!(registry.attach_inbound(buddy_id(0x22), tx));

        // Wrong buddy_id does not deliver.
        assert!(!registry.relay_to_inbound(buddy_id(0x55), vec![1, 2, 3]));
        // Matching buddy_id delivers the exact frame.
        assert!(registry.relay_to_inbound(buddy_id(0x22), vec![9, 8, 7]));
        assert_eq!(rx.try_recv().unwrap(), vec![9, 8, 7]);
    }

    #[test]
    fn relay_to_closed_receiver_evicts_stale_socket() {
        let registry = BuddySocketRegistry::new();
        let (tx, rx) = mpsc::channel(2);
        assert!(registry.attach_inbound(buddy_id(0x22), tx));
        drop(rx);
        assert!(!registry.relay_to_inbound(buddy_id(0x22), vec![1]));
        assert!(!registry.has_inbound());
    }

    #[test]
    fn relay_without_attached_socket_returns_false() {
        let registry = BuddySocketRegistry::new();
        assert!(!registry.relay_to_inbound(buddy_id(0x22), vec![1]));
    }

    #[test]
    fn outbound_register_match_and_evict() {
        let registry = BuddySocketRegistry::new();
        let ip = Ipv4Addr::new(192, 0, 2, 50);
        assert!(!registry.has_outbound());
        let first = registry.register_outbound(ip, [0x77; 16]);
        assert!(registry.has_outbound());
        assert!(registry.is_current_outbound(first));
        assert!(registry.is_outbound_buddy(ip, [0x77; 16]));
        assert!(!registry.is_outbound_buddy(ip, [0x00; 16]));
        assert!(!registry.is_outbound_buddy(Ipv4Addr::new(10, 0, 0, 1), [0x77; 16]));

        // Re-register replaces (single outbound buddy).
        let ip2 = Ipv4Addr::new(192, 0, 2, 51);
        let second = registry.register_outbound(ip2, [0x88; 16]);
        assert!(!registry.is_current_outbound(first));
        assert!(registry.is_current_outbound(second));
        assert!(!registry.is_outbound_buddy(ip, [0x77; 16]));
        assert!(registry.is_outbound_buddy(ip2, [0x88; 16]));

        assert!(!registry.evict_outbound_if(first));
        assert!(registry.is_outbound_buddy(ip2, [0x88; 16]));
        assert!(registry.evict_outbound_if(second));
        assert!(!registry.has_outbound());

        registry.register_outbound(ip2, [0x88; 16]);
        registry.evict_outbound();
        assert!(!registry.has_outbound());
    }

    #[test]
    fn replacement_with_same_identity_invalidates_old_token() {
        let registry = BuddySocketRegistry::new();
        let ip = Ipv4Addr::new(192, 0, 2, 50);
        let first = registry.register_outbound(ip, [0x77; 16]);
        let replacement = registry.register_outbound(ip, [0x77; 16]);

        assert!(!registry.is_current_outbound(first));
        assert!(registry.is_current_outbound(replacement));
        assert!(!registry.evict_outbound_if(first));
        assert!(registry.is_current_outbound(replacement));
    }

    #[test]
    fn clear_inbound_drops_expectation_and_socket() {
        let registry = BuddySocketRegistry::new();
        let ip = Ipv4Addr::new(198, 51, 100, 9);
        let transfers = transfers();
        let endpoint = SocketAddr::from((ip, 4662));
        assert!(
            registry
                .reserve_inbound(expected(ip, 0x11, 0x22), 4662, &transfers)
                .unwrap()
                .commit()
        );
        let now = tokio::time::Instant::now();
        let _attached = registry
            .attach_expected(&transfers.track_peer_endpoint(endpoint), [0x11; 16], now)
            .unwrap();
        registry.clear_inbound();
        assert!(!registry.has_inbound());
        assert!(
            registry
                .attach_expected(&transfers.track_peer_endpoint(endpoint), [0x11; 16], now)
                .is_none()
        );
    }
}
