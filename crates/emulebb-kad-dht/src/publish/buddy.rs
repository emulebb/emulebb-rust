//! Repair a recent index after the advertised Buddy moves. The regular
//! traversal still owns discovery, and a previous ACK never advances a clock.

use super::publish_target_is_within_tolerance;
use crate::traversal::{KadIpFilter, TraversalContact, contact_endpoint_allowed};
use emulebb_kad_net::rpc::DESTINATION_WINDOW;
use emulebb_kad_proto::{KadPacket, NodeId, constants::K};
use emulebb_kad_routing::RoutingTable;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::time::Instant;

// Allow a full destination window for rediscovery and one for paced repair.
// Keep a fixed working set even if a large library or rapid churn fills it.
const MAX_RECEIPTS: usize = 1024;
const MAX_AGE: Duration = Duration::from_secs(2 * DESTINATION_WINDOW.as_secs());

struct Receipt {
    at: Instant,
    target: NodeId,
    publisher: NodeId,
    relay: SocketAddrV4,
    contact: TraversalContact,
}

/// Owned by one publication loop. Contains only recently acknowledged
/// Buddy source destinations, never file data, keys or route leases.
#[derive(Clone, Default)]
pub struct BuddySourceIndexes(Arc<Mutex<VecDeque<Receipt>>>);

impl std::fmt::Debug for BuddySourceIndexes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuddySourceIndexes")
            .field("retained", &self.0.lock().len())
            .finish()
    }
}

#[derive(Clone)]
pub(super) struct BuddyRoute {
    indexes: BuddySourceIndexes,
    relay: SocketAddrV4,
}

impl BuddyRoute {
    pub(super) fn new(indexes: &BuddySourceIndexes, relay: SocketAddrV4) -> Self {
        Self {
            indexes: indexes.clone(),
            relay,
        }
    }

    pub(super) fn remember(
        &self,
        contact: &TraversalContact,
        request: &KadPacket,
        from: SocketAddr,
        reply: &KadPacket,
    ) {
        // A same-IP response from a different port can complete the RPC,
        // but is insufficient evidence for another direct STORE.
        let (KadPacket::PublishSourceReq(source) | KadPacket::LegacyPublishSourceReq(source)) =
            request
        else {
            return;
        };
        let target = match reply {
            KadPacket::PublishRes(r) => r.target,
            KadPacket::LegacyPublishRes(r) => r.target,
            _ => return,
        };
        if from != contact.addr || target != source.target {
            return;
        }
        let mut recent = self.indexes.0.lock();
        let now = Instant::now();
        while recent
            .front()
            .is_some_and(|r| now.duration_since(r.at) >= MAX_AGE)
            || recent.len() >= MAX_RECEIPTS
        {
            recent.pop_front();
        }
        recent.push_back(Receipt {
            at: now,
            target,
            publisher: source.publisher_id,
            relay: self.relay,
            contact: contact.clone(),
        });
    }

    /// Return a previous recipient only if its verified routing entry
    /// still describes the exact destination and version we contacted.
    pub(super) async fn previous_index(
        &self,
        target: NodeId,
        publisher: NodeId,
        fresh: &[TraversalContact],
        table: &tokio::sync::Mutex<RoutingTable>,
        filter: Option<&KadIpFilter>,
    ) -> Option<TraversalContact> {
        let now = Instant::now();
        // Copy at most one fanout before consulting the filter or waiting for
        // the routing table. The shared history lock never crosses an await.
        let recent: Vec<_> = self
            .indexes
            .0
            .lock()
            .iter()
            .rev()
            .take_while(|r| now.saturating_duration_since(r.at) < MAX_AGE)
            .filter(|r| r.target == target && r.publisher == publisher)
            .take(K)
            .map(|r| (r.at, r.relay, r.contact.clone()))
            .collect();

        for (i, (at, relay, contact)) in recent.iter().enumerate() {
            // Responses can match by IP. The most recent receipt for each
            // recipient supersedes all its older ones, even across port changes.
            let same_index =
                |p: &TraversalContact| p.id == contact.id || p.addr.ip() == contact.addr.ip();
            let SocketAddr::V4(addr) = contact.addr else {
                continue;
            };
            if *relay == self.relay
                || fresh.iter().any(same_index)
                || recent[..i].iter().any(|(_, _, peer)| same_index(peer))
                || !contact_endpoint_allowed(*addr.ip(), addr.port(), contact.version, filter)
                || !publish_target_is_within_tolerance(target, contact)
            {
                continue;
            }
            let table = table.lock().await;
            if let Some(live) = table.get(&contact.id)
                && live.verified
                && !live.is_dead()
                && !live.is_expired_at(SystemTime::now())
                && live.ip == *addr.ip()
                && live.udp_port == addr.port()
                && live.kad_version == contact.version
                && at.elapsed() < MAX_AGE
            {
                return Some(contact.clone());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publish::build_source_publish_packet;
    use emulebb_kad_proto::packet::PublishRes;
    use emulebb_kad_routing::Contact;
    use std::net::Ipv4Addr;

    const PUBLISHER: NodeId = NodeId([7; 16]);
    const TARGET: NodeId = NodeId([9; 16]);

    fn index() -> TraversalContact {
        TraversalContact {
            id: NodeId([1; 16]),
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 4672)),
            tcp_port: 4662,
            version: 9,
        }
    }

    fn relay(indexes: &BuddySourceIndexes, port: u16) -> BuddyRoute {
        BuddyRoute::new(indexes, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }

    fn acknowledge(route: &BuddyRoute, peer: &TraversalContact, from: SocketAddr, target: NodeId) {
        let store = build_source_publish_packet(TARGET, PUBLISHER, &[], peer.version);
        let reply = KadPacket::PublishRes(PublishRes {
            target,
            load: 0,
            options: None,
        });
        route.remember(peer, &store, from, &reply);
    }

    fn routes(peer: &TraversalContact, verified: bool) -> tokio::sync::Mutex<RoutingTable> {
        let mut table = RoutingTable::new(PUBLISHER);
        let SocketAddr::V4(addr) = peer.addr else {
            unreachable!()
        };
        let mut contact = Contact::new(
            peer.id,
            *addr.ip(),
            addr.port(),
            peer.tcp_port,
            peer.version,
        );
        contact.mark_alive();
        contact.verified = verified;
        table.add_contact(contact).unwrap();
        tokio::sync::Mutex::new(table)
    }

    #[tokio::test(start_paused = true)]
    async fn buddy_index_requires_recent_matching_receipt_and_live_verified_route() {
        let indexes = BuddySourceIndexes::default();
        let old = relay(&indexes, 4700);
        let next = relay(&indexes, 4701);
        let peer = index();
        let table = routes(&peer, true);
        let lookup = || next.previous_index(TARGET, PUBLISHER, &[], &table, None);
        let mut other = peer.clone();
        other.addr.set_port(peer.addr.port() + 1);
        acknowledge(&old, &peer, other.addr, TARGET);
        acknowledge(&old, &peer, peer.addr, PUBLISHER);
        assert!(lookup().await.is_none());

        acknowledge(&old, &peer, peer.addr, TARGET);
        assert_eq!(lookup().await.unwrap().addr, peer.addr);
        assert!(
            old.previous_index(TARGET, PUBLISHER, &[], &table, None)
                .await
                .is_none()
        );
        assert!(
            next.previous_index(TARGET, NodeId::ZERO, &[], &table, None)
                .await
                .is_none()
        );
        assert!(
            next.previous_index(NodeId::ZERO, PUBLISHER, &[], &table, None)
                .await
                .is_none()
        );
        assert!(
            next.previous_index(TARGET, PUBLISHER, &[], &routes(&peer, false), None)
                .await
                .is_none()
        );
        assert!(
            next.previous_index(TARGET, PUBLISHER, &[], &routes(&other, true), None)
                .await
                .is_none()
        );

        let blocked: KadIpFilter = Arc::new(|_| true);
        assert!(
            next.previous_index(TARGET, PUBLISHER, &[], &table, Some(&blocked))
                .await
                .is_none()
        );
        other.id = NodeId::from_bytes([2; 16]);
        assert!(
            next.previous_index(TARGET, PUBLISHER, &[other], &table, None)
                .await
                .is_none()
        );
        assert_eq!(lookup().await.unwrap().id, peer.id);
        tokio::time::advance(MAX_AGE).await;
        assert!(lookup().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn buddy_refresh_skips_covered_indexes_and_never_replays_an_older_receipt() {
        let indexes = BuddySourceIndexes::default();
        let old = relay(&indexes, 4700);
        let next = relay(&indexes, 4701);
        let first = index();
        let second = TraversalContact {
            id: NodeId([2; 16]),
            addr: SocketAddr::from(([127, 0, 0, 2], 4672)),
            ..first.clone()
        };
        let table = routes(&first, true);
        acknowledge(&old, &first, first.addr, TARGET);
        acknowledge(&old, &second, second.addr, TARGET);

        // A newer receipt can already be covered by the fresh lookup or
        // point at an index that has since left the routing table.
        for fresh in [std::slice::from_ref(&second), &[]] {
            let candidate = next
                .previous_index(TARGET, PUBLISHER, fresh, &table, None)
                .await;
            assert_eq!(candidate.map(|c| c.id), Some(first.id));
        }
        acknowledge(&next, &first, first.addr, TARGET);
        assert!(
            next.previous_index(TARGET, PUBLISHER, &[], &table, None)
                .await
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn buddy_index_history_bounds_churn_and_expires_without_a_timer() {
        let indexes = BuddySourceIndexes::default();
        let route = relay(&indexes, 4700);
        let peer = index();
        for _ in 0..=MAX_RECEIPTS {
            acknowledge(&route, &peer, peer.addr, TARGET);
        }
        assert_eq!(indexes.0.lock().len(), MAX_RECEIPTS);
        tokio::time::advance(MAX_AGE).await;
        acknowledge(&route, &peer, peer.addr, TARGET);
        assert_eq!(indexes.0.lock().len(), 1);
    }
}
