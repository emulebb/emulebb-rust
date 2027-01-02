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
//! Each firewalled peer sees one classic connection. As in aMule's
//! KadServedBuddyPolicy, a reachable node may hold several of those,
//! independently of the single Buddy it obtains when firewalled.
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

/// Maximum concurrent offers and attachments, independent of our own Buddy.
pub(crate) const MAX_SERVED_BUDDIES: u8 = 8;

mod serving;
pub use serving::{
    BuddyEligibility, BuddyRefusal, BuddyServingLimit, BuddyServingStatus, InboundBuddyAttachment,
    InboundBuddyReservation, RendezvousStatus,
};

use emulebb_kad_proto::NodeId;
use parking_lot::{Mutex, MutexGuard};
use std::net::Ipv4Addr;
use std::sync::Arc;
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

/// The outbound buddy (the buddy we acquired because *we* are firewalled). The
/// held socket lives in the outbound buddy task; the registry tracks identity so
/// "is this peer our buddy" checks and eviction are centralized.
#[derive(Debug)]
struct OutboundBuddy {
    token: OutboundBuddyToken,
    revoked: CancellationToken,
    _revoke: DropGuard,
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
    serving: serving::ServedBuddies,
    outbound: Option<OutboundBuddy>,
    next_outbound_generation: u64,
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
        let revoked = CancellationToken::new();
        inner.outbound = Some(OutboundBuddy {
            token,
            _revoke: revoked.clone().drop_guard(),
            revoked,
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
        let matches = inner
            .outbound
            .as_ref()
            .is_some_and(|buddy| buddy.token == token);
        if matches {
            inner.outbound = None;
        }
        matches
    }

    /// Whether `token` still owns the current outbound buddy slot.
    #[must_use]
    pub(crate) fn is_current_outbound(&self, token: OutboundBuddyToken) -> bool {
        self.lock()
            .outbound
            .as_ref()
            .is_some_and(|buddy| buddy.token == token)
    }

    /// A replacement (even with identical credentials) revokes pending
    /// callback work synchronously. A child cannot cancel the registry.
    pub(crate) fn outbound_lease(&self, token: OutboundBuddyToken) -> Option<CancellationToken> {
        self.lock()
            .outbound
            .as_ref()
            .filter(|buddy| buddy.token == token)
            .map(|buddy| buddy.revoked.child_token())
    }

    /// Whether a peer (by IP + user hash) is our outbound buddy. Mirrors the
    /// oracle `buddy == client` identity check before answering buddy traffic.
    #[must_use]
    pub fn is_outbound_buddy(&self, ip: Ipv4Addr, user_hash: [u8; 16]) -> bool {
        self.lock()
            .outbound
            .as_ref()
            .is_some_and(|buddy| buddy.token.ip == ip && buddy.token.user_hash == user_hash)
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
    use crate::ed2k_transfer::Ed2kTransferRuntime;
    use std::net::SocketAddr;
    use tokio::sync::mpsc;

    mod capacity;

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
        assert!(
            !registry.relay_to_inbound(id.buddy_id, vec![7]),
            "an uncommitted offer cannot relay"
        );
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_none());
        // A cancelled send rolls back even a fast attachment.
        drop(reservation);
        assert!(fast.next_relay().await.is_none());
        drop(peer);
        assert!(!registry.has_inbound());
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn two_slots_under_a_tight_socket_cap_survive_a_day_of_requester_churn() {
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        transfers.apply_download_coordinator_config(
            crate::ed2k_transfer::Ed2kDownloadCoordinatorConfig {
                max_connections: 20,
                ..Default::default()
            },
        );
        let mut sockets: Vec<_> = (0..20)
            .map(|_| transfers.try_admit_inbound_connection().unwrap())
            .collect();
        let make = |i: u8| expected(Ipv4Addr::new(192, 0, 2, i), i, i + 10);
        let (a, b, c) = (make(1), make(2), make(3));
        let reserve = |id| registry.reserve_inbound(id, 4662, &transfers);
        let attach = |id: ExpectedInboundBuddy| {
            registry
                .attach_expected(
                    &transfers.track_peer_endpoint(SocketAddr::from((id.ip, 4662))),
                    id.user_hash,
                    tokio::time::Instant::now(),
                )
                .unwrap()
        };
        assert!(
            reserve(a).is_none(),
            "ordinary sockets already fill the cap"
        );
        sockets.truncate(18);
        assert!(reserve(a).unwrap().commit());
        assert!(reserve(b).unwrap().commit());
        assert!(reserve(c).is_none(), "offers consume the last two slots");
        sockets.push(transfers.try_admit_inbound_connection().unwrap());
        let mut slow = attach(a);
        sockets.push(transfers.try_admit_inbound_connection().unwrap());
        let mut healthy = attach(b);
        assert!(transfers.try_admit_inbound_connection().is_none());
        let sender = |i: u32| Ipv4Addr::from(0xc612_0001 + i);
        let relay = |id, i| {
            registry.relay_reask(
                id,
                std::net::SocketAddrV4::new(sender(i), 4672),
                i.to_be_bytes().to_vec(),
            )
        };
        for i in 0..u32::try_from(MAX_PENDING_RELAYS).unwrap() {
            assert!(relay(a.buddy_id, i));
        }
        // Fill the finite sender table. A later window must recycle entries.
        for i in 0..256 {
            assert!(relay(b.buddy_id, i));
            assert_eq!(healthy.next_relay().await.unwrap(), i.to_be_bytes());
            healthy.record_write(4);
        }
        assert!(!relay(b.buddy_id, 256));
        for minute in 1..=1440 {
            tokio::time::advance(std::time::Duration::from_secs(60)).await;
            registry.reconcile_served();
            assert!(!relay(a.buddy_id, minute));
            for i in (256 + minute * 8)..(264 + minute * 8) {
                assert!(relay(b.buddy_id, i));
                assert_eq!(healthy.next_relay().await.unwrap(), i.to_be_bytes());
                healthy.record_write(4);
            }
        }
        let status = registry.serving_status(&transfers, true);
        assert_eq!(
            (status.capacity, status.active, status.available),
            (2, 2, 0)
        );
        assert_eq!((status.oldest_secs, status.limited), (86400, 1441));
        assert_eq!(status.written, 256 + 1440 * 8);
        assert_eq!(status.forwarded_bytes, status.written * 4);
        registry.clear_inbound();
        assert!(slow.next_relay().await.is_none());
        assert!(healthy.next_relay().await.is_none());
        sockets.truncate(18);
        assert_eq!(registry.serving_status(&transfers, true).available, 2);
        assert!(reserve(c).unwrap().commit());
    }

    #[tokio::test(start_paused = true)]
    async fn independent_slots_isolate_backpressure_expiry_replay_and_disconnect() {
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        let make = |i: u8| expected(Ipv4Addr::new(192, 0, 2, i), i, i + 10);
        let register = |id| registry.reserve_inbound(id, 4662, &transfers);
        let attach = |id: ExpectedInboundBuddy| {
            registry
                .attach_expected(
                    &transfers.track_peer_endpoint(SocketAddr::from((id.ip, 4662))),
                    id.user_hash,
                    tokio::time::Instant::now(),
                )
                .unwrap()
        };
        let (a, b, c) = (make(1), make(2), make(3));
        let offer = register(a).unwrap();
        let first = attach(a);
        assert!(!registry.relay_to_inbound(a.buddy_id, vec![1]));
        assert!(register(b).unwrap().commit());
        let mut second = attach(b);
        assert!(offer.commit());
        assert!(register(c).unwrap().commit());
        for _ in 0..MAX_PENDING_RELAYS {
            assert!(registry.relay_to_inbound(a.buddy_id, vec![1]));
        }
        assert!(!registry.relay_to_inbound(a.buddy_id, vec![2]));
        assert!(registry.relay_to_inbound(b.buddy_id, vec![3]));
        assert_eq!(second.next_relay().await, Some(vec![3]));
        let before = registry.serving_status(&transfers, true);
        assert_eq!((before.active, before.pending, before.limited), (2, 1, 1));
        assert_eq!(before.available, before.capacity - 3);
        tokio::time::advance(std::time::Duration::from_secs(120)).await;
        registry.reconcile_served();
        let after = registry.serving_status(&transfers, true);
        assert_eq!((after.active, after.pending, after.expired), (2, 0, 1));
        drop(first);
        assert!(!registry.relay_to_inbound(a.buddy_id, vec![4]));
        assert!(register(a).unwrap().commit());
        let mut replacement = attach(a);
        assert!(registry.relay_to_inbound(a.buddy_id, vec![5]));
        assert_eq!(replacement.next_relay().await, Some(vec![5]));
        assert!(registry.relay_to_inbound(b.buddy_id, vec![6]));
        assert_eq!(second.next_relay().await, Some(vec![6]));
        registry.clear_inbound();
        assert_eq!(replacement.next_relay().await, None);
        assert_eq!(second.next_relay().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn callback_quota_is_scoped_to_the_slot_not_the_id_layout() {
        use emulebb_kad_proto::{CallbackReq, Ed2kHash};
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        let requester = Ipv4Addr::new(198, 51, 100, 15);
        let hold = |id: ExpectedInboundBuddy| {
            assert!(
                registry
                    .reserve_inbound(id, 4662, &transfers)
                    .unwrap()
                    .commit()
            );
            registry
                .attach_expected(
                    &transfers.track_peer_endpoint(SocketAddr::from((id.ip, 4662))),
                    id.user_hash,
                    tokio::time::Instant::now(),
                )
                .unwrap()
        };
        let mut a = expected(Ipv4Addr::new(192, 0, 2, 41), 1, 3);
        a.buddy_id = NodeId::from_bytes(*b"0123456789abcdef");
        let b = expected(Ipv4Addr::new(192, 0, 2, 42), 2, 4);
        let mut first = hold(a);
        let mut second = hold(b);
        let swapped = NodeId::from_be_bytes(a.buddy_id.0);
        let other = expected(Ipv4Addr::new(192, 0, 2, 43), 8, 9);
        for blocked in [
            ExpectedInboundBuddy { ip: a.ip, ..other },
            ExpectedInboundBuddy {
                user_hash: b.user_hash,
                ..other
            },
            ExpectedInboundBuddy {
                buddy_id: swapped,
                ..other
            },
            ExpectedInboundBuddy {
                buddy_id: a.buddy_id,
                ..other
            },
            ExpectedInboundBuddy {
                buddy_id: NodeId::ZERO,
                ..other
            },
            ExpectedInboundBuddy {
                user_hash: [0; 16],
                ..other
            },
        ] {
            assert!(
                registry
                    .reserve_inbound(blocked, 4669, &transfers)
                    .is_none()
            );
        }
        let send = |id| {
            registry.relay_callback(
                &CallbackReq {
                    buddy_id: id,
                    file_hash: Ed2kHash::from_bytes([0x76; 16]),
                    tcp_port: 4662,
                    crypt: None,
                },
                requester,
            )
        };
        assert_eq!(send(swapped), Some(SocketAddr::from((a.ip, 4662))));
        assert_eq!(&first.next_relay().await.unwrap()[6..22], &a.buddy_id.0);
        assert_eq!(send(a.buddy_id), None);
        assert_eq!(send(b.buddy_id), Some(SocketAddr::from((b.ip, 4662))));
        assert_eq!(&second.next_relay().await.unwrap()[6..22], &b.buddy_id.0);
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
        assert!(send(a.buddy_id).is_some());
        assert_eq!(registry.serving_status(&transfers, true).callbacks, 3);
    }

    #[test]
    fn pending_slots_share_the_socket_budget_and_outbound_registration_survives_revocation() {
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        let cap = registry.serving_status(&transfers, true).capacity;
        assert!((1..=8).contains(&cap));
        let link = registry.register_outbound(Ipv4Addr::new(203, 0, 113, 32), [97; 16]);
        for i in 1..=u8::try_from(cap).unwrap() {
            let peer = expected(Ipv4Addr::new(198, 51, 100, i), i, i + 30);
            assert!(
                registry
                    .reserve_inbound(peer, 4662, &transfers)
                    .unwrap()
                    .commit()
            );
        }
        let extra = expected(Ipv4Addr::new(198, 51, 100, 70), 70, 90);
        assert!(matches!(
            registry.reserve_checked(extra, 4662, &transfers, || BuddyEligibility::Current),
            Err(BuddyRefusal::Capacity)
        ));
        assert_eq!(registry.serving_status(&transfers, true).available, 0);
        registry.clear_inbound();
        assert!(registry.is_current_outbound(link));
        transfers.ban_client(None, Some(extra.user_hash));
        assert!(registry.reserve_inbound(extra, 4662, &transfers).is_none());
        assert_eq!(registry.serving_status(&transfers, true).available, cap);
    }

    #[tokio::test]
    async fn route_and_eligibility_are_rechecked_on_commit_and_dequeue() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let registry = BuddySocketRegistry::new();
        let transfers = transfers();
        let id = expected(Ipv4Addr::new(198, 51, 100, 9), 2, 3);
        let route = Arc::new(AtomicBool::new(true));
        let reserve = || {
            let route = Arc::clone(&route);
            registry
                .reserve_checked(id, 4662, &transfers, move || {
                    if route.load(Ordering::Acquire) {
                        BuddyEligibility::Current
                    } else {
                        BuddyEligibility::Revoked
                    }
                })
                .unwrap()
        };
        let late = reserve();
        route.store(false, Ordering::Release);
        assert!(!late.commit());
        route.store(true, Ordering::Release);
        assert!(reserve().commit());
        let mut link = registry
            .attach_expected(
                &transfers.track_peer_endpoint(SocketAddr::from((id.ip, 4662))),
                id.user_hash,
                tokio::time::Instant::now(),
            )
            .unwrap();
        assert!(registry.relay_to_inbound(id.buddy_id, vec![7]));
        route.store(false, Ordering::Release);
        assert_eq!(link.next_relay().await, None);
        assert!(!registry.has_inbound());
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

    #[tokio::test]
    async fn stale_cleanup_cannot_release_replacement_with_same_endpoint_and_buddy_id() {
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
        registry.reconcile_served();
        assert!(registry.has_inbound());
        drop(first);
        assert!(
            registry
                .attach_expected(
                    &transfers.track_peer_endpoint(remote),
                    id.user_hash,
                    tokio::time::Instant::now()
                )
                .is_none()
        );
        assert!(reserve().commit());
        let mut second = attach();
        assert!(registry.relay_to_inbound(id.buddy_id, vec![7]));
        assert_eq!(second.next_relay().await.unwrap(), vec![7]);
        drop(second);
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
        assert_eq!(rx.try_recv().unwrap().bytes, vec![9, 8, 7]);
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
        let retired = registry.outbound_lease(first).unwrap();
        let replacement = registry.register_outbound(ip, [0x77; 16]);
        assert!(retired.is_cancelled());
        assert!(registry.outbound_lease(first).is_none());
        let current = registry.outbound_lease(replacement).unwrap();
        assert!(!current.is_cancelled());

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
