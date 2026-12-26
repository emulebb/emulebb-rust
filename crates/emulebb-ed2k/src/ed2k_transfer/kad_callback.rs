//! Direct Kad callback dispatch shared by downloading and queued upload promotion.
//! A FINDSOURCE walk has no single known relay and keeps its own traversal budget.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use emulebb_kad_dht::{DhtNode, KadReplyTarget};
use emulebb_kad_proto::{CallbackReq, Ed2kHash, KadPacket, NodeId};
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

use super::Ed2kTransferRuntime;
use crate::{ban_store::BanStore, ipfilter::IpFilter};

// Stock PacketTracking allows one 0x52 per requesting address per minute.
// aMule leaves five seconds of margin. Different files, LowIDs and UDP port
// changes at the same Buddy must share that receiver's allowance.
const RELAY_INTERVAL: Duration = Duration::from_secs(65);
const MAX_RECENT_RELAYS: usize = 1024;

#[derive(Debug)]
pub enum KadCallbackDispatch {
    Sent { request_count: usize },
    KnownNotSent(String),
    DeliveryUnknown(String),
}

/// Build the `KADEMLIA_CALLBACK_REQ` (`0x52`) body for the direct callback,
/// byte-identical to oracle `BaseClient.cpp` `CCS_KADCALLBACK`:
/// `[buddy_id u128][file_hash u128][our_tcp_port u16]`.
///
/// - `buddy_id` is the firewalled source's published buddy id (`FT_BUDDYHASH`,
///   the ID it used to find its buddy). The oracle writes it via
///   `WriteUInt128(GetBuddyID())`, which serializes the `CUInt128`'s raw storage
///   (populated by `md4cpy` from the hex string), i.e. the exact `FT_BUDDYHASH`
///   bytes. So we pass the 16 buddy bytes straight into `NodeId`.
/// - `file_hash` remains in canonical MD4 order here. The Kad packet codec owns
///   the stock `CUInt128` per-word conversion at the wire boundary; callers do
///   not carry wire-ordered hashes through application state.
/// - `tcp_port` is our advertised external eD2k TCP port (the address the source
///   connects back to). The oracle uses `thePrefs.GetPort()`; behind NAT/UPnP the
///   externally reachable port is what the source must dial, so we pass the
///   advertised port.
#[must_use]
pub fn build_kad_callback_req(
    buddy_id: [u8; 16],
    file_hash: Ed2kHash,
    our_tcp_port: u16,
) -> CallbackReq {
    CallbackReq {
        buddy_id: NodeId::from_bytes(buddy_id),
        file_hash,
        tcp_port: our_tcp_port,
        crypt: None,
    }
}

#[derive(Debug, Default)]
pub struct KadCallbackSender {
    recent: Mutex<HashMap<Ipv4Addr, Instant>>,
}

impl Ed2kTransferRuntime {
    pub fn kad_callback_sender(&self) -> &KadCallbackSender {
        &self.kad_callbacks
    }
}

impl KadCallbackSender {
    pub fn relay_allowed(
        endpoint: SocketAddr,
        source: Ipv4Addr,
        filter: &IpFilter,
        bans: &BanStore,
    ) -> bool {
        let IpAddr::V4(ip) = endpoint.ip() else {
            return false;
        };
        endpoint.port() != 0
            && ip.octets()[0] != 0
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !ip.is_link_local()
            && (!ip.is_loopback() || source.is_loopback())
            && (!ip.is_private() || source.is_private())
            && !filter.is_filtered(ip)
            && !bans.is_banned(Some(ip), None)
    }

    fn claim(&self, relay: Ipv4Addr, now: Instant) -> bool {
        let mut recent = self.recent.lock();
        recent.retain(|_, at| now.saturating_duration_since(*at) < RELAY_INTERVAL);
        if recent.len() >= MAX_RECENT_RELAYS || recent.contains_key(&relay) {
            return false;
        }
        recent.insert(relay, now);
        true
    }

    fn settle(
        &self,
        relay: Ipv4Addr,
        claimed: Instant,
        outcome: &KadCallbackDispatch,
        now: Instant,
    ) {
        let mut recent = self.recent.lock();
        if recent.get(&relay) != Some(&claimed) {
            return;
        }
        if matches!(outcome, KadCallbackDispatch::KnownNotSent(_)) {
            recent.remove(&relay);
        } else {
            recent.insert(relay, now);
        }
    }

    /// The caller owns the download ticket or upload turn and verifies the
    /// current policy. Dropping an in-progress send conservatively keeps its
    /// provisional charge. A proven local failure releases only its own claim.
    pub async fn send(
        &self,
        dht: &DhtNode,
        buddy_peer: SocketAddr,
        request: CallbackReq,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> KadCallbackDispatch {
        let IpAddr::V4(relay) = buddy_peer.ip() else {
            return KadCallbackDispatch::KnownNotSent("Kad callback needs an IPv4 relay".into());
        };
        let now = Instant::now();
        if cancel.is_cancelled() || now >= deadline {
            return KadCallbackDispatch::KnownNotSent(
                "Kad callback retired before dispatch".into(),
            );
        }
        if !self.claim(relay, now) {
            return KadCallbackDispatch::KnownNotSent("Kad callback relay is paced".into());
        }

        let packet = KadPacket::CallbackReq(request);
        // Published relays have no negotiated UDP transport identity.
        // Stock sends this route clear, independently of cached peer keys.
        let send = dht.send_reply(KadReplyTarget::plaintext(buddy_peer), &packet);
        tokio::pin!(send);
        let outcome = tokio::select! {
            biased;
            outcome = &mut send => match outcome {
                Ok(()) => KadCallbackDispatch::Sent { request_count: 1 },
                Err(error) => KadCallbackDispatch::KnownNotSent(error.to_string()),
            },
            () = cancel.cancelled() => KadCallbackDispatch::DeliveryUnknown(
                "Kad callback cancelled after direct dispatch began".into(),
            ),
            () = tokio::time::sleep_until(deadline.into()) => KadCallbackDispatch::DeliveryUnknown(
                "Kad callback deadline elapsed after direct dispatch began".into(),
            ),
        };
        self.settle(relay, now, &outcome, Instant::now());
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_relay_checks_the_destination_separately_from_the_source() {
        let filter = IpFilter::default();
        let bans = BanStore::new();
        let peer = Ipv4Addr::new(192, 0, 2, 20);
        let allowed =
            |ip| KadCallbackSender::relay_allowed((ip, 4665).into(), peer, &filter, &bans);
        for ip in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(169, 254, 2, 2),
        ] {
            assert!(!allowed(ip));
        }
        let relay = Ipv4Addr::new(198, 51, 100, 50);
        assert!(allowed(relay));
        filter.reload_from("198.51.100.50 - 198.51.100.50, 001, relay", 127);
        assert!(!allowed(relay));
        filter.reload_from("", 127);
        assert!(allowed(relay));
        bans.ban(Some(relay), None);
        assert!(!allowed(relay));
    }

    #[test]
    fn callback_pacing_covers_delivery_uncertainty_and_releases_only_current_unsent() {
        let sender = KadCallbackSender::default();
        let first = Ipv4Addr::new(192, 0, 2, 2);
        let now = Instant::now();
        assert!(sender.claim(first, now));
        let refused = KadCallbackDispatch::KnownNotSent("no socket".into());
        sender.settle(first, now, &refused, now);
        let retry = now + Duration::from_secs(1);
        assert!(sender.claim(first, retry));
        let settled = retry + Duration::from_secs(3);
        sender.settle(
            first,
            retry,
            &KadCallbackDispatch::DeliveryUnknown("cancelled".into()),
            settled,
        );
        sender.settle(first, now, &refused, settled);
        assert!(!sender.claim(first, settled + Duration::from_secs(64)));
        assert!(sender.claim(first, settled + RELAY_INTERVAL));
        sender.settle(first, retry, &refused, settled + RELAY_INTERVAL);
        assert!(!sender.claim(first, settled + RELAY_INTERVAL));
    }

    #[test]
    fn callback_pacing_saturates_without_evicting_an_unexpired_relay() {
        let sender = KadCallbackSender::default();
        let now = Instant::now();
        for n in 1..=MAX_RECENT_RELAYS {
            assert!(sender.claim(Ipv4Addr::from(n as u32), now));
        }
        assert!(!sender.claim(Ipv4Addr::LOCALHOST, now));
        assert!(!sender.claim(Ipv4Addr::from(1_u32), now));
        assert!(sender.claim(Ipv4Addr::LOCALHOST, now + RELAY_INTERVAL));
    }
}
