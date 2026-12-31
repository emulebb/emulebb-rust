//! Kad LowID buddy / firewalled-callback state machine.
//!
//! A TCP-firewalled (LowID) Kad node cannot be reached directly by peers that
//! want it as a source, so eMule's Kad uses a "buddy" relay: the firewalled node
//! searches Kad for a non-firewalled node near a derived target id, asks it to
//! be its buddy (`KADEMLIA_FINDBUDDY_REQ`), and keeps a TCP connection to that
//! buddy. A peer wanting the firewalled node then sends `KADEMLIA_CALLBACK_REQ`
//! to the buddy, which relays it to the firewalled node, which TCP-connects out
//! to the requester (the standard firewalled callback).
//!
//! This module tracks the single Buddy we seek and the offers we receive.
//! The independent clients we serve belong to the eD2K socket registry.
//! It owns each reservation from the first reply until the connection ends.
//!
//! Oracle references (do not modify):
//! - `srchybrid/kademlia/net/KademliaUDPListener.cpp`
//!   `Process_KADEMLIA_FINDBUDDY_REQ` / `_RES` / `Process_KADEMLIA_CALLBACK_REQ`
//! - `srchybrid/kademlia/kademlia/Search.cpp` (the `FINDBUDDY` search type)
//! - `srchybrid/ClientList.cpp` `RequestBuddy` / `IncomingBuddy` / buddy upkeep
//! - `srchybrid/kademlia/kademlia/Kademlia.cpp` buddy timers
//!   (`m_tNextFindBuddy`, find-buddy delayed 5 min after a firewall recheck).

use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use emulebb_kad_proto::{Ed2kHash, NodeId, Tag, TagName, TagValue, tag_name};
use time::{OffsetDateTime, SignedDuration};
use tokio_util::sync::CancellationToken;

mod candidates;
pub(crate) use candidates::{SharedCandidates, allow_hint, finish_candidates, load_candidates};

const MAX_RESERVE_BUDDY_OFFERS: usize = 8;
const MAX_REFUSED_BUDDY_IPS: usize = 64;
const BUDDY_REFUSAL_COOLDOWN: Duration = Duration::from_secs(60 * 60);
const UNVERIFIED_UDP_BUDDY_DELAY: Duration = Duration::from_secs(6 * 60);

/// The installed public IPv4 and lifecycle epoch for Kad UDP.
pub(crate) type OutgoingBuddyBinding = (Option<Ipv4Addr>, u64);

pub(crate) fn synchronized_outgoing_buddy_binding(
    installed: OutgoingBuddyBinding,
    public_ipv4: Option<Ipv4Addr>,
) -> Option<OutgoingBuddyBinding> {
    (installed.0 == public_ipv4).then_some(installed)
}

/// Read the advertised relay addresses in the stock IPv4 DWORD byte order.
pub(crate) fn source_publish_buddy_ips(tags: &[Tag]) -> impl Iterator<Item = Ipv4Addr> + '_ {
    tags.iter().filter_map(|tag| {
        if tag.name != TagName::Short(tag_name::SERVERIP) {
            return None;
        }
        let value = match tag.value {
            TagValue::UInt(value) | TagValue::U64(value) => u32::try_from(value).ok()?,
            TagValue::U32(value) => value,
            TagValue::U16(value) => u32::from(value),
            TagValue::U8(value) => u32::from(value),
            _ => return None,
        };
        Some(Ipv4Addr::from(value.to_le_bytes()))
    })
}

/// Interval between buddy searches while we still need a buddy, mirroring the
/// oracle `MIN2S(20)` cadence on `m_tNextFindBuddy`.
pub const FIND_BUDDY_RETRY_SECS: i64 = 1_200;

/// The local reachability decision used to own an outgoing buddy relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuddyNeedInput {
    /// We advertise the eD2k/Kad TCP-firewalled (LowID) bit.
    pub tcp_firewalled: bool,
    /// The local node needs a relay because UDP is closed or remains unverified.
    pub udp_requires_relay: bool,
    /// Kad is bootstrapped/connected (a search would actually run).
    pub kad_connected: bool,
}

impl BuddyNeedInput {
    /// True when an outgoing buddy is warranted.
    #[must_use]
    pub fn needs_buddy(self) -> bool {
        self.tcp_firewalled && self.udp_requires_relay && self.kad_connected
    }
}

/// Derive the Kad buddy-search target from our own Kad id.
///
/// The oracle uses `CUInt128(true).Xor(GetKadID())` — `CUInt128(true)` is the
/// all-ones value, so the target is the bitwise complement of our id. Because
/// `NodeId` stores the raw Kad wire layout, complementing every byte is
/// representation-independent and matches the on-wire `m_uTarget`.
#[must_use]
pub fn buddy_search_target(own_id: NodeId) -> NodeId {
    let mut bytes = own_id.0;
    for byte in &mut bytes {
        *byte = !*byte;
    }
    NodeId(bytes)
}

/// Verify an inbound `FINDBUDDY_RES` `buddy_id` echo against our own Kad id.
///
/// The oracle reads the echoed value, XORs it with all-ones, and accepts the
/// response only when the result equals our Kad id
/// (`Process_KADEMLIA_FINDBUDDY_RES`). This is equivalent to checking that the
/// echoed value is exactly our buddy-search target.
#[must_use]
pub fn find_buddy_res_matches(own_id: NodeId, echoed_buddy_id: NodeId) -> bool {
    buddy_search_target(own_id) == echoed_buddy_id
}

/// A buddy we acquired because *we* are firewalled (oracle `RequestBuddy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingBuddy {
    /// The buddy node's eD2k user hash (the `client_hash` it returned in
    /// `FINDBUDDY_RES`).
    pub client_hash: Ed2kHash,
    /// The buddy node's TCP endpoint (its source IP + the TCP port it returned).
    pub tcp_addr: SocketAddr,
    /// The buddy node's Kad UDP endpoint (`FINDBUDDY_RES` source address).
    pub udp_addr: SocketAddr,
    /// Connect-option byte the buddy advertised (0 when the legacy response had
    /// no trailing byte).
    pub connect_options: u8,
    /// When this buddy was accepted.
    pub acquired_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OutgoingBuddyRefusals {
    binding: Option<OutgoingBuddyBinding>,
    retry_at: BTreeMap<Ipv4Addr, Instant>,
}

impl OutgoingBuddyRefusals {
    fn record(&mut self, endpoint: SocketAddr, binding: OutgoingBuddyBinding, now: Instant) {
        let SocketAddr::V4(endpoint) = endpoint else {
            return;
        };
        if self.binding != Some(binding) {
            self.retry_at.clear();
            self.binding = Some(binding);
        }
        self.retry_at.retain(|_, retry_at| now < *retry_at);
        self.retry_at
            .insert(*endpoint.ip(), now + BUDDY_REFUSAL_COOLDOWN);
        if self.retry_at.len() > MAX_REFUSED_BUDDY_IPS
            && let Some((oldest, _)) = self.retry_at.iter().min_by_key(|(_, until)| **until)
        {
            let oldest = *oldest;
            self.retry_at.remove(&oldest);
        }
    }

    fn contains(&self, endpoint: SocketAddr, binding: OutgoingBuddyBinding, now: Instant) -> bool {
        let SocketAddr::V4(endpoint) = endpoint else {
            return false;
        };
        self.binding == Some(binding)
            && self
                .retry_at
                .get(endpoint.ip())
                .is_some_and(|retry_at| now < *retry_at)
    }

    fn active_ips(&self, binding: OutgoingBuddyBinding, now: Instant) -> HashSet<Ipv4Addr> {
        if self.binding != Some(binding) {
            return HashSet::new();
        }
        self.retry_at
            .iter()
            .filter_map(|(ip, retry_at)| (now < *retry_at).then_some(*ip))
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
struct OutgoingSearch {
    started: OffsetDateTime,
    // Cancellation closes reply admission without restarting the cooldown.
    reply_binding: Option<OutgoingBuddyBinding>,
}

/// Process-local state for acquiring our own Buddy.
#[derive(Debug, Clone, Default)]
pub struct KadBuddyState {
    hints: candidates::CandidateRound,
    /// The buddy we acquired for ourselves while firewalled. Also at most one.
    outgoing: Option<OutgoingBuddy>,
    outgoing_connecting: bool,
    reserve_buddy_offers: VecDeque<OutgoingBuddy>,
    outgoing_refusals: OutgoingBuddyRefusals,
    publication_cancel: Option<CancellationToken>,
    last_search: Option<OutgoingSearch>,
    /// Start of continuous missing UDP proof for this binding.
    unverified_since: Option<(OutgoingBuddyBinding, Instant)>,
}

impl KadBuddyState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True when we already hold a buddy of our own.
    #[must_use]
    pub fn has_outgoing_buddy(&self) -> bool {
        self.outgoing.is_some()
            && self
                .publication_cancel
                .as_ref()
                .is_some_and(|lease| !lease.is_cancelled())
    }

    /// Kad UDP endpoint of the buddy we acquired for ourselves, when present —
    /// the relay endpoint a buddy-relayed source publish advertises as
    /// `SERVERIP`/`SERVERPORT` (oracle `GetBuddy()->GetIP()`/`GetUDPPort()`,
    /// both captured from the `FINDBUDDY_RES` datagram source).
    #[must_use]
    pub fn outgoing_buddy_udp_endpoint(&self) -> Option<(Ipv4Addr, u16)> {
        if !self.has_outgoing_buddy() {
            return None;
        }
        self.outgoing
            .as_ref()
            .and_then(|buddy| match buddy.udp_addr.ip() {
                std::net::IpAddr::V4(ip) => Some((ip, buddy.udp_addr.port())),
                std::net::IpAddr::V6(_) => None,
            })
    }

    /// A source publish may hold this lease only while the selected relay is live.
    pub(crate) fn outgoing_publication_lease(&self) -> Option<CancellationToken> {
        self.publication_cancel.clone()
    }

    /// On recovery we stop using our own Buddy. The serving table checks
    /// its independent eligibility on the same maintenance tick.
    pub fn release_buddies_if_unneeded(&mut self, need: BuddyNeedInput) -> bool {
        if !need.needs_buddy() && (self.outgoing.is_some() || self.outgoing_connecting) {
            self.clear_outgoing_buddy();
            return true;
        }
        false
    }

    /// Evaluate one sample of outbound reachability. An absent binding means the
    /// live public address and the Kad key binding have not synchronized.
    pub(crate) fn observe_outgoing_buddy_need(
        &mut self,
        now: Instant,
        binding: Option<OutgoingBuddyBinding>,
        tcp_firewalled: bool,
        kad_connected: bool,
        udp_open: Option<bool>,
    ) -> BuddyNeedInput {
        self.unverified_since = binding
            .filter(|_| tcp_firewalled && kad_connected && udp_open.is_none())
            .map(|binding| {
                self.unverified_since
                    .filter(|(previous_binding, _)| *previous_binding == binding)
                    .unwrap_or((binding, now))
            });
        let unverified_timed_out = self.unverified_since.is_some_and(|(_, since)| {
            now.saturating_duration_since(since) >= UNVERIFIED_UDP_BUDDY_DELAY
        });
        BuddyNeedInput {
            tcp_firewalled,
            udp_requires_relay: binding.is_some()
                && (udp_open == Some(false) || unverified_timed_out),
            kad_connected,
        }
    }

    /// Suppress the IPv4 address from a current route's refused TCP dial.
    pub(crate) fn record_outgoing_buddy_refusal(
        &mut self,
        endpoint: SocketAddr,
        binding: OutgoingBuddyBinding,
        now: Instant,
    ) {
        self.outgoing_refusals.record(endpoint, binding, now);
    }

    pub(crate) fn refused_outgoing_buddy_ips(
        &self,
        binding: OutgoingBuddyBinding,
        now: Instant,
    ) -> HashSet<Ipv4Addr> {
        self.outgoing_refusals.active_ips(binding, now)
    }

    /// Admit an offer from the active search. A single connecting task owns the
    /// attempt sequence and can take a reserve after a failed HELLO.
    pub(crate) fn offer_outgoing_buddy(
        &mut self,
        buddy: &OutgoingBuddy,
        binding: OutgoingBuddyBinding,
        monotonic_now: Instant,
    ) -> bool {
        if self.outgoing.is_some()
            || !self.outgoing_search_is_current(buddy.acquired_at, binding)
            || self
                .outgoing_refusals
                .contains(buddy.tcp_addr, binding, monotonic_now)
            || !self.hints.matches_reply(buddy)
        {
            return false;
        }
        if self.outgoing_connecting {
            if self.reserve_buddy_offers.len() < MAX_RESERVE_BUDDY_OFFERS
                && !self
                    .reserve_buddy_offers
                    .iter()
                    .any(|offer| offer.tcp_addr == buddy.tcp_addr)
            {
                self.reserve_buddy_offers.push_back(buddy.clone());
            }
            return false;
        }
        self.outgoing_connecting = true;
        true
    }

    fn active_search(&self) -> Option<(OffsetDateTime, OutgoingBuddyBinding)> {
        let search = self.last_search?;
        Some((search.started, search.reply_binding?))
    }

    fn close_reply_window(&mut self) {
        if let Some(search) = &mut self.last_search {
            search.reply_binding = None;
        }
        self.hints.clear();
    }

    fn outgoing_search_is_current(
        &self,
        now: OffsetDateTime,
        binding: OutgoingBuddyBinding,
    ) -> bool {
        self.active_search()
            .is_some_and(|(started, search_binding)| {
                binding == search_binding
                    && now >= started
                    && now - started
                        < SignedDuration::seconds(
                            emulebb_kad_proto::constants::SEARCHFINDBUDDY_LIFETIME_SECS as i64,
                        )
            })
    }

    pub(crate) fn can_establish_outgoing_buddy(
        &self,
        now: OffsetDateTime,
        binding: OutgoingBuddyBinding,
    ) -> bool {
        self.outgoing_connecting && self.outgoing_search_is_current(now, binding)
    }

    /// Advance the active attempt sequence or end it at the search deadline.
    pub(crate) fn next_outgoing_buddy_offer(
        &mut self,
        failed_endpoint: SocketAddr,
        now: OffsetDateTime,
        binding: OutgoingBuddyBinding,
        monotonic_now: Instant,
    ) -> Option<OutgoingBuddy> {
        if self.can_establish_outgoing_buddy(now, binding) {
            while let Some(offer) = self.reserve_buddy_offers.pop_front() {
                if offer.tcp_addr != failed_endpoint
                    && !self
                        .outgoing_refusals
                        .contains(offer.tcp_addr, binding, monotonic_now)
                {
                    return Some(offer);
                }
            }
        }
        self.outgoing_connecting = false;
        self.reserve_buddy_offers.clear();
        None
    }

    /// Record the authorized buddy only after its identity-bearing TCP exchange.
    #[cfg(test)]
    pub fn set_outgoing_buddy(&mut self, buddy: OutgoingBuddy) {
        self.set_outgoing_buddy_with_lease(buddy, CancellationToken::new());
    }

    pub(crate) fn set_outgoing_buddy_with_lease(
        &mut self,
        buddy: OutgoingBuddy,
        lease: CancellationToken,
    ) {
        self.close_reply_window();
        self.outgoing_connecting = false;
        self.reserve_buddy_offers.clear();
        if let Some(previous) = self.publication_cancel.replace(lease) {
            previous.cancel();
        }
        self.outgoing = Some(buddy);
    }

    /// Drop our acquired buddy when the persistent buddy TCP link is lost, so the
    /// buddy-management loop re-searches (oracle buddy-loss: `m_pBuddy = NULL` +
    /// `SetFindBuddy()`). The next [`Self::should_search`] is also forced by
    /// clearing the search cooldown so the re-search happens promptly.
    pub fn clear_outgoing_buddy(&mut self) {
        self.hints.clear();
        self.outgoing = None;
        self.outgoing_connecting = false;
        self.reserve_buddy_offers.clear();
        if let Some(cancel) = self.publication_cancel.take() {
            cancel.cancel();
        }
        self.last_search = None;
    }

    /// Drop the acquired buddy only when it still belongs to the completed link.
    /// Returns whether the matching relationship was removed.
    pub fn clear_outgoing_buddy_if(&mut self, buddy: &OutgoingBuddy) -> bool {
        if self.outgoing.as_ref() != Some(buddy) {
            return false;
        }
        self.clear_outgoing_buddy();
        true
    }

    /// Whether we should launch a buddy search now.
    ///
    /// Mirrors the oracle upkeep: only when we need a buddy, do not already have
    /// one, and the per-search cooldown ([`FIND_BUDDY_RETRY_SECS`]) has elapsed.
    #[must_use]
    pub fn should_search(&self, need: BuddyNeedInput, now: OffsetDateTime) -> bool {
        if !need.needs_buddy() || self.outgoing.is_some() || self.outgoing_connecting {
            return false;
        }
        match self.last_search {
            None => true,
            Some(last) => now - last.started >= SignedDuration::seconds(FIND_BUDDY_RETRY_SECS),
        }
    }

    /// Remember the search deadline and the binding that may accept its offers.
    pub(crate) fn mark_search_started(
        &mut self,
        now: OffsetDateTime,
        binding: OutgoingBuddyBinding,
    ) {
        self.last_search = Some(OutgoingSearch {
            started: now,
            reply_binding: Some(binding),
        });
    }
}

#[cfg(test)]
mod admission_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(last: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), port)
    }

    fn own() -> NodeId {
        NodeId::from_bytes([0xAB; 16])
    }

    #[test]
    fn buddy_target_is_bitwise_complement() {
        let target = buddy_search_target(own());
        assert_eq!(target.0, [!0xABu8; 16]);
    }

    #[test]
    fn find_buddy_res_accepts_complement_echo() {
        let echoed = buddy_search_target(own());
        assert!(find_buddy_res_matches(own(), echoed));
    }

    #[test]
    fn find_buddy_res_rejects_wrong_echo() {
        assert!(!find_buddy_res_matches(
            own(),
            NodeId::from_bytes([0x01; 16])
        ));
        // Echoing our own id (instead of the complement) must be rejected.
        assert!(!find_buddy_res_matches(own(), own()));
    }

    #[test]
    fn needs_buddy_requires_all_three_conditions() {
        let base = BuddyNeedInput {
            tcp_firewalled: true,
            udp_requires_relay: true,
            kad_connected: true,
        };
        assert!(base.needs_buddy());
        assert!(
            !BuddyNeedInput {
                tcp_firewalled: false,
                ..base
            }
            .needs_buddy()
        );
        assert!(
            !BuddyNeedInput {
                udp_requires_relay: false,
                ..base
            }
            .needs_buddy()
        );
        assert!(
            !BuddyNeedInput {
                kad_connected: false,
                ..base
            }
            .needs_buddy()
        );
    }

    fn outgoing() -> OutgoingBuddy {
        OutgoingBuddy {
            client_hash: Ed2kHash::from_bytes([0x55; 16]),
            tcp_addr: addr(7, 4662),
            udp_addr: addr(7, 4672),
            connect_options: 0,
            acquired_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn only_a_verified_offer_can_activate_the_relay_and_its_publication_lease() {
        let first = outgoing();
        let mut second = outgoing();
        second.tcp_addr = addr(8, 4662);
        second.udp_addr = addr(8, 4672);
        let mut state = KadBuddyState::new();
        let binding = (None, 1);
        let replacement_binding = (None, 2);
        let now = Instant::now();
        state.mark_search_started(first.acquired_at, binding);
        assert!(!state.offer_outgoing_buddy(&first, replacement_binding, now));
        assert!(state.offer_outgoing_buddy(&first, binding, now));
        assert!(!state.offer_outgoing_buddy(&second, binding, now));
        assert!(!state.can_establish_outgoing_buddy(second.acquired_at, replacement_binding));
        assert!(state.outgoing_buddy_udp_endpoint().is_none());
        assert!(state.outgoing_publication_lease().is_none());

        let replacement = state
            .next_outgoing_buddy_offer(first.tcp_addr, second.acquired_at, binding, now)
            .unwrap();
        assert_eq!(replacement, second);
        assert!(state.can_establish_outgoing_buddy(second.acquired_at, binding));
        state.set_outgoing_buddy(replacement.clone());
        let lease = state.outgoing_publication_lease().unwrap();
        assert_eq!(
            state.outgoing_buddy_udp_endpoint(),
            Some((Ipv4Addr::new(10, 0, 0, 8), 4672))
        );
        assert!(!state.clear_outgoing_buddy_if(&first));
        assert!(!lease.is_cancelled());
        lease.cancel();
        assert!(state.outgoing_buddy_udp_endpoint().is_none());
        assert!(state.clear_outgoing_buddy_if(&replacement));
        assert!(lease.is_cancelled());
    }

    #[test]
    fn refused_buddy_ip_is_skipped_across_ports_and_attempts_until_cooldown_expires() {
        let mut state = KadBuddyState::new();
        let first = outgoing();
        let alternate_port = OutgoingBuddy {
            tcp_addr: addr(7, 4663),
            udp_addr: addr(7, 4673),
            ..first.clone()
        };
        let next_peer = OutgoingBuddy {
            tcp_addr: addr(8, 4662),
            udp_addr: addr(8, 4672),
            ..first.clone()
        };
        let now = Instant::now();
        let binding = (None, 1);

        state.mark_search_started(first.acquired_at, binding);
        assert!(state.offer_outgoing_buddy(&first, binding, now));
        assert!(!state.offer_outgoing_buddy(&alternate_port, binding, now));
        assert!(!state.offer_outgoing_buddy(&next_peer, binding, now));

        state.record_outgoing_buddy_refusal(first.tcp_addr, binding, now);
        assert_eq!(
            state.next_outgoing_buddy_offer(first.tcp_addr, first.acquired_at, binding, now),
            Some(next_peer.clone())
        );
        assert!(
            state
                .next_outgoing_buddy_offer(next_peer.tcp_addr, first.acquired_at, binding, now)
                .is_none()
        );
        assert!(!state.offer_outgoing_buddy(&alternate_port, binding, now));
        assert_eq!(
            state.refused_outgoing_buddy_ips(binding, now),
            [Ipv4Addr::new(10, 0, 0, 7)].into_iter().collect()
        );
        assert!(state.refused_outgoing_buddy_ips((None, 2), now).is_empty());

        let expired_at = now + BUDDY_REFUSAL_COOLDOWN;
        let later_offer = OutgoingBuddy {
            acquired_at: first.acquired_at + SignedDuration::hours(1),
            ..alternate_port
        };
        state.mark_search_started(later_offer.acquired_at, binding);
        assert!(!state.offer_outgoing_buddy(
            &later_offer,
            binding,
            expired_at - Duration::from_millis(1)
        ));
        assert!(state.offer_outgoing_buddy(&later_offer, binding, expired_at));
    }

    #[test]
    fn unknown_udp_allows_buddy_search_only_after_six_continuous_minutes() {
        let mut state = KadBuddyState::new();
        let start = Instant::now();
        let binding = Some((Some(Ipv4Addr::new(192, 0, 2, 1)), 1));
        let mut needs_buddy = |seconds, udp_open| {
            state
                .observe_outgoing_buddy_need(
                    start + Duration::from_secs(seconds),
                    binding,
                    true,
                    true,
                    udp_open,
                )
                .needs_buddy()
        };
        for seconds in [0, 180, 359] {
            assert!(!needs_buddy(seconds, None));
        }
        assert!(needs_buddy(360, None));
        assert!(!needs_buddy(361, Some(true)));
        assert!(!needs_buddy(361, None));
        assert!(needs_buddy(361, Some(false)));
        assert!(!crate::kad_publish_schedule::kad_publish_allowed(
            crate::kad_publish_schedule::KadPublishGateInput {
                kad_connected: true,
                tcp_firewalled: true,
                buddy_connected: state.has_outgoing_buddy(),
                udp_open: false,
            },
        ));
    }

    #[test]
    fn unknown_udp_buddy_window_restarts_after_tcp_kad_or_binding_changes() {
        let mut state = KadBuddyState::new();
        let start = Instant::now();
        let mut needs_buddy = |seconds, binding, tcp_firewalled, kad_connected| {
            state
                .observe_outgoing_buddy_need(
                    start + Duration::from_secs(seconds),
                    binding,
                    tcp_firewalled,
                    kad_connected,
                    None,
                )
                .needs_buddy()
        };
        let address_a = Some(Ipv4Addr::new(192, 0, 2, 1));
        let address_b = Some(Ipv4Addr::new(192, 0, 2, 2));
        let binding_a = Some((address_a, 1));
        let binding_b = Some((address_b, 2));
        assert!(!needs_buddy(0, binding_a, true, true));
        assert!(needs_buddy(360, binding_a, true, true));

        // Fail closed while the new public address is ahead of Kad key sync.
        let unsynchronized = synchronized_outgoing_buddy_binding((address_a, 1), address_b);
        assert_eq!(unsynchronized, None);
        assert!(!needs_buddy(360, unsynchronized, true, true));
        assert!(!needs_buddy(360, binding_b, true, true));
        assert!(needs_buddy(720, binding_b, true, true));

        // Returning to the previous address still starts a new window.
        let binding_a_again = Some((address_a, 3));
        assert!(!needs_buddy(720, binding_a_again, true, true));
        assert!(!needs_buddy(1080, binding_a_again, false, true));
        assert!(!needs_buddy(1080, binding_a_again, true, true));
        assert!(!needs_buddy(1440, binding_a_again, true, false));
        assert!(!needs_buddy(1440, binding_a_again, true, true));
        assert!(needs_buddy(1800, binding_a_again, true, true));
        assert!(!needs_buddy(1800, Some((address_a, 4)), true, true));
    }

    #[test]
    fn should_search_only_when_needed_and_without_buddy() {
        let need = BuddyNeedInput {
            tcp_firewalled: true,
            udp_requires_relay: true,
            kad_connected: true,
        };
        let now = OffsetDateTime::now_utc();
        let mut state = KadBuddyState::new();
        assert!(state.should_search(need, now));

        state.set_outgoing_buddy(outgoing());
        assert!(!state.should_search(need, now));

        // Becoming reachable releases our buddy and re-enables searching when we
        // are firewalled again.
        let not_needed = BuddyNeedInput {
            tcp_firewalled: false,
            udp_requires_relay: false,
            ..need
        };
        assert!(state.release_buddies_if_unneeded(not_needed));
        assert!(!state.has_outgoing_buddy());
        assert!(state.should_search(need, now));
        assert!(!state.should_search(not_needed, now));
    }

    #[test]
    fn clear_outgoing_buddy_reenables_prompt_research() {
        let need = BuddyNeedInput {
            tcp_firewalled: true,
            udp_requires_relay: true,
            kad_connected: true,
        };
        let now = OffsetDateTime::now_utc();
        let mut state = KadBuddyState::new();
        state.mark_search_started(now, (None, 0));
        state.set_outgoing_buddy(outgoing());
        assert!(state.has_outgoing_buddy());
        assert!(!state.should_search(need, now));

        // Losing the buddy link drops the buddy and clears the cooldown so the
        // next upkeep re-searches immediately (oracle buddy-loss SetFindBuddy).
        state.clear_outgoing_buddy();
        assert!(!state.has_outgoing_buddy());
        assert!(state.should_search(need, now));
    }

    #[test]
    fn stale_outgoing_link_cannot_clear_its_replacement() {
        let mut state = KadBuddyState::new();
        let stale = outgoing();
        let mut replacement = outgoing();
        replacement.tcp_addr = addr(8, 4662);
        replacement.udp_addr = addr(8, 4672);
        state.set_outgoing_buddy(replacement.clone());

        assert!(!state.clear_outgoing_buddy_if(&stale));
        assert!(state.has_outgoing_buddy());
        assert!(state.clear_outgoing_buddy_if(&replacement));
        assert!(!state.has_outgoing_buddy());
    }

    #[test]
    fn should_search_respects_retry_cooldown() {
        let need = BuddyNeedInput {
            tcp_firewalled: true,
            udp_requires_relay: true,
            kad_connected: true,
        };
        let now = OffsetDateTime::now_utc();
        let mut state = KadBuddyState::new();
        state.mark_search_started(now, (None, 0));
        assert!(!state.should_search(need, now));
        assert!(!state.should_search(
            need,
            now + SignedDuration::seconds(FIND_BUDDY_RETRY_SECS - 1)
        ));
        assert!(state.should_search(need, now + SignedDuration::seconds(FIND_BUDDY_RETRY_SECS)));
    }
}
