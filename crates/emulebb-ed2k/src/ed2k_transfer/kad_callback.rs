//! Direct Kad callback dispatch shared by downloading and queued upload promotion.
//! A FINDSOURCE walk has no single known relay and keeps its own traversal budget.

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use emulebb_kad_dht::{DhtNode, KadReplyTarget};
use emulebb_kad_proto::{CallbackCrypt, CallbackReq, Ed2kHash, KadPacket, NodeId};
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

use super::Ed2kTransferRuntime;
use crate::ed2k_client_udp::buddy_relay::send_callback_companion;
use crate::ed2k_tcp::{EMULE_CRYPT_REQUIRES, EMULE_CRYPT_SUPPORTS};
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

/// Both callback directions use the same relay budget, local HELLO identity
/// and target policy. A discovery walk never has this single destination.
#[derive(Clone, Copy)]
pub struct KadCallbackDestination {
    pub relay: SocketAddr,
    pub source: IpAddr,
    pub requester_hash: [u8; 16],
    pub requester_options: u8,
    pub source_options: u8,
}

impl KadCallbackDestination {
    fn required(self) -> bool {
        (self.requester_options | self.source_options) & EMULE_CRYPT_REQUIRES != 0
    }

    fn credentials(self) -> Option<CallbackCrypt> {
        let supports = self.requester_options & EMULE_CRYPT_SUPPORTS != 0;
        (supports && emulebb_metadata::has_usable_peer_user_hash(&self.requester_hash))
            .then(|| CallbackCrypt::new(self.requester_options, self.requester_hash))
    }

    pub fn compatible(self) -> bool {
        !self.required()
            || (self.source_options & EMULE_CRYPT_SUPPORTS != 0 && self.credentials().is_some())
    }
}

// A legacy target answers the zero-hash control reask with FILENOTFOUND.
// Its public UDP port may be translated. Protect one reply per IP for the
// same interval as aMule KadCallbackCrypt::SentReasks.
const CONTROL_REPLY_WINDOW: Duration = Duration::from_secs(30);
const MAX_CONTROL_REPLIES: usize = 64;

#[derive(Default, Debug)]
struct ControlReplies(VecDeque<(Ipv4Addr, Instant)>);

impl ControlReplies {
    fn note(&mut self, ip: Ipv4Addr, sent: Instant) {
        if ip.is_unspecified() {
            return;
        }
        self.0.retain(|&(address, at)| {
            address != ip && sent.saturating_duration_since(at) < CONTROL_REPLY_WINDOW
        });
        if self.0.len() == MAX_CONTROL_REPLIES {
            self.0.pop_front();
        }
        self.0.push_back((ip, sent));
    }

    fn take(&mut self, ip: Ipv4Addr, received: Instant) -> bool {
        let Some(i) = self
            .0
            .iter()
            .position(|&(address, at)| address == ip && at <= received)
        else {
            return false;
        };
        self.0
            .remove(i)
            .is_some_and(|(_, at)| received.duration_since(at) < CONTROL_REPLY_WINDOW)
    }
}

#[derive(Debug, Default)]
pub struct KadCallbackSender {
    recent: Mutex<HashMap<Ipv4Addr, Instant>>,
    controls: Mutex<ControlReplies>,
}

impl Ed2kTransferRuntime {
    pub fn kad_callback_sender(&self) -> &KadCallbackSender {
        &self.kad_callbacks
    }
}

impl KadCallbackSender {
    pub(crate) fn take_control_reply(&self, source: Ipv4Addr, received: Instant) -> bool {
        self.controls.lock().take(source, received)
    }

    pub(super) fn retire_control_replies(&self) {
        self.controls.lock().0.clear();
    }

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
        destination: KadCallbackDestination,
        mut request: CallbackReq,
        endpoint: &crate::reachability::CallbackEndpoint,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> KadCallbackDispatch {
        let buddy_peer = destination.relay;
        let (IpAddr::V4(relay), IpAddr::V4(source)) = (buddy_peer.ip(), destination.source) else {
            return KadCallbackDispatch::KnownNotSent(
                "Kad callback needs an IPv4 relay and source".into(),
            );
        };
        if !destination.compatible() {
            return KadCallbackDispatch::KnownNotSent(
                "Kad callback cannot satisfy the required TCP obfuscation policy".into(),
            );
        }
        request.crypt = destination.credentials();
        let now = Instant::now();
        let current =
            || !cancel.is_cancelled() && Instant::now() < deadline && endpoint.is_current();
        if request.tcp_port != endpoint.tcp_port() || !current() {
            return KadCallbackDispatch::KnownNotSent(
                "Kad callback retired before dispatch".into(),
            );
        }
        if !self.claim(relay, now) {
            return KadCallbackDispatch::KnownNotSent("Kad callback relay is paced".into());
        }

        // Register *before* the socket write. A reply can arrive before the
        // write future is polled to completion on another worker. Once the
        // companion may have left, keep the relay's charge even if 0x52 fails.
        let mut charged = false;
        if let Some(crypt) = request.crypt.as_ref().filter(|_| destination.required()) {
            self.controls.lock().note(source, now);
            let companion = send_callback_companion(dht, buddy_peer, &request, crypt);
            let sent = tokio::select! {
                biased;
                () = endpoint.changed() => None,
                () = cancel.cancelled() => None,
                () = tokio::time::sleep_until(deadline.into()) => None,
                result = companion => Some(result),
            };
            if let Some(Err(error)) = sent {
                self.controls.lock().0.retain(|row| *row != (source, now));
                let failed = KadCallbackDispatch::KnownNotSent(error.to_string());
                self.settle(relay, now, &failed, Instant::now());
                return failed;
            }
            if sent.is_none() || !current() {
                return KadCallbackDispatch::KnownNotSent(
                    "Kad callback retired during companion dispatch".into(),
                );
            }
            charged = true;
        }

        let packet = KadPacket::CallbackReq(request);
        // Published relays have no negotiated UDP transport identity.
        // Stock sends this route clear, independently of cached peer keys.
        let send = dht.send_reply_when(KadReplyTarget::plaintext(buddy_peer), &packet, &current);
        tokio::pin!(send);
        let outcome = tokio::select! {
            biased;
            () = endpoint.changed() => KadCallbackDispatch::DeliveryUnknown(
                "Kad callback endpoint changed during dispatch".into(),
            ),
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
        if !charged || !matches!(outcome, KadCallbackDispatch::KnownNotSent(_)) {
            self.settle(relay, now, &outcome, Instant::now());
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kad_callback_companion_reply_one_shot_is_bounded_and_generation_local() {
        let now = Instant::now();
        let sender = KadCallbackSender::default();
        let ip = Ipv4Addr::LOCALHOST;
        sender.controls.lock().note(ip, now);
        sender
            .controls
            .lock()
            .note(ip, now + Duration::from_secs(1));
        assert!(!sender.take_control_reply(ip, now));
        assert!(!sender.take_control_reply(Ipv4Addr::BROADCAST, now + Duration::from_secs(3)));
        assert!(sender.take_control_reply(ip, now + CONTROL_REPLY_WINDOW));
        assert!(!sender.take_control_reply(ip, now + CONTROL_REPLY_WINDOW));
        sender.controls.lock().note(ip, now);
        assert!(!sender.take_control_reply(ip, now + CONTROL_REPLY_WINDOW));
        for n in 1..=(MAX_CONTROL_REPLIES + 1) as u32 {
            sender.controls.lock().note(n.into(), now);
        }
        assert!(!sender.take_control_reply(1.into(), now));
        assert_eq!(sender.controls.lock().0.len(), MAX_CONTROL_REPLIES);
        sender.retire_control_replies();
        assert!(!sender.take_control_reply(2.into(), now));
    }

    #[test]
    fn kad_callback_companion_requires_supported_policy_and_usable_local_identity() {
        let ip = Ipv4Addr::LOCALHOST;
        let mut route = KadCallbackDestination {
            relay: (ip, 4672).into(),
            source: ip.into(),
            requester_hash: [0x19; 16],
            requester_options: 0,
            source_options: 7,
        };
        assert!(!route.compatible());
        route.requester_options = 3;
        assert!(route.compatible());
        route.requester_hash = [0; 16];
        assert!(!route.compatible());
        route.requester_hash = [0x30; 16];
        route.requester_options = 7;
        route.source_options = 0;
        assert!(!route.compatible());
        route.requester_options = 0;
        assert!(route.compatible());
        assert!(route.credentials().is_none());
    }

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
