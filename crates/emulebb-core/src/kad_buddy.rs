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
//! This module holds the protocol-faithful *decisions and state*; the network
//! drivers (UDP dispatch arms, the buddy-management task, and the TCP callback
//! completion) live in the core runtime and the eD2k client-TCP layer. Keeping
//! the policy here makes every oracle-parity rule independently unit-testable.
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

/// Bounded window we keep an accepted incoming-buddy claim while no buddy TCP
/// session is attached, before releasing the slot so a later `FINDBUDDY_REQ` can
/// be answered again (LOWID-G2).
///
/// The oracle's served buddy is a normal `CUpDownClient` (`KS_INCOMING_BUDDY`),
/// cleared on the next `CClientList::Process` once its buddy socket is gone
/// (`ClientList.cpp:736-748`); there is no dedicated incoming-buddy timer, so we
/// bound the unconnected/abandoned claim by the Kad-wide staleness delay
/// `KADEMLIADISCONNECTDELAY` (`MIN2S(20)`, `Opcodes.h`). That is comfortably
/// longer than any buddy connect attempt, so a genuine buddy always attaches
/// first, yet short enough that an abandoned slot is reusable within one window.
pub const INCOMING_BUDDY_ATTACH_TIMEOUT_SECS: i64 = 20 * 60;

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

/// A client we have agreed to be a buddy for (oracle `IncomingBuddy`).
///
/// We hold this so an inbound `KADEMLIA_CALLBACK_REQ` whose `buddy_id` matches
/// can be relayed to the right firewalled client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingBuddy {
    /// Local address and socket epoch that admitted this relay.
    pub(crate) binding: OutgoingBuddyBinding,
    /// The firewalled client's contact id (its eD2k user hash, sent as the
    /// `client_hash`/`userID` field of the `FINDBUDDY_REQ`).
    pub client_hash: Ed2kHash,
    /// The buddy-search id the firewalled client used (the `buddy_id` field of
    /// its `FINDBUDDY_REQ`). Callback requests echo this so we can match.
    pub buddy_id: NodeId,
    /// The firewalled client's TCP endpoint (its source IP + advertised TCP
    /// port) for the relay/callback bookkeeping.
    pub tcp_addr: SocketAddr,
    /// The firewalled client's Kad UDP endpoint (request source address).
    pub udp_addr: SocketAddr,
    /// When the buddy relationship was registered.
    pub registered_at: OffsetDateTime,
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

/// Process-local buddy/callback subsystem state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KadBuddyState {
    /// The single client we are currently a buddy for. The oracle is a buddy for
    /// at most one client at a time (`GetBuddyStatus() == Connected` short-circuits
    /// `Process_KADEMLIA_FINDBUDDY_REQ`).
    incoming: Option<IncomingBuddy>,
    /// The buddy we acquired for ourselves while firewalled. Also at most one.
    outgoing: Option<OutgoingBuddy>,
    outgoing_connecting: bool,
    reserve_buddy_offers: VecDeque<OutgoingBuddy>,
    outgoing_refusals: OutgoingBuddyRefusals,
    publication_cancel: Option<CancellationToken>,
    /// Timestamp and binding of the last outgoing search.
    last_search: Option<(OffsetDateTime, OutgoingBuddyBinding)>,
    /// Start of continuous missing UDP proof for this binding.
    unverified_since: Option<(OutgoingBuddyBinding, Instant)>,
    /// Liveness watermark for the [`Self::incoming`] claim: the last time we
    /// either registered it or observed its buddy TCP session attached. Drives
    /// the LOWID-G2 expiry of a claim whose buddy never connects, or whose held
    /// session ended and never returned.
    incoming_attach_watermark: Option<OffsetDateTime>,
}

/// Why an inbound `FINDBUDDY_REQ` was refused (so the caller knows to stay
/// silent, matching the oracle's early `return`s without a response).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindBuddyReqRefusal {
    /// We are firewalled ourselves, so we cannot serve as a relay.
    SelfFirewalled,
    /// We already have an incoming buddy (the oracle serves only one).
    AlreadyHaveBuddy,
}

impl KadBuddyState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True when we already serve a client as its buddy.
    #[must_use]
    pub fn has_incoming_buddy(&self) -> bool {
        self.incoming.is_some()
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

    /// Release any buddy relationships that are no longer warranted, mirroring
    /// the oracle `ClientList` upkeep: when we are no longer firewalled we do not
    /// need a buddy of our own (the oracle drops `m_pBuddy`), and we stop
    /// serving as a buddy for others once we ourselves become firewalled (the
    /// oracle refuses new buddy requests in that state). Returns `true` when a
    /// relationship was dropped so the caller can log/refresh.
    pub fn release_buddies_if_unneeded(&mut self, need: BuddyNeedInput) -> bool {
        let mut changed = false;
        if !need.needs_buddy() && (self.outgoing.is_some() || self.outgoing_connecting) {
            self.clear_outgoing_buddy();
            changed = true;
        }
        // If we became firewalled we can no longer relay for an incoming buddy.
        if need.tcp_firewalled && self.has_incoming_buddy() {
            self.incoming = None;
            self.incoming_attach_watermark = None;
            changed = true;
        }
        changed
    }

    /// Reconcile the incoming-buddy claim against whether a buddy TCP session is
    /// currently attached (LOWID-G2).
    ///
    /// While a session is attached the liveness watermark is refreshed and the
    /// claim is kept. With no session attached, the claim is released once the
    /// watermark is older than `timeout`, so a buddy that never TCP-connects — or
    /// whose held session ended without re-attaching — no longer blocks later
    /// `FINDBUDDY_REQ`s (the oracle clears the served buddy on the next `Process`
    /// once its socket is gone, `ClientList.cpp:736-748`). Returns `true` when the
    /// claim was released so the caller can also drop the registry expectation.
    pub fn reconcile_incoming_buddy(
        &mut self,
        attached: bool,
        now: OffsetDateTime,
        timeout: SignedDuration,
    ) -> bool {
        if self.incoming.is_none() {
            return false;
        }
        if attached {
            self.incoming_attach_watermark = Some(now);
            return false;
        }
        let stale = match self.incoming_attach_watermark {
            Some(watermark) => now - watermark >= timeout,
            None => true,
        };
        if stale {
            self.incoming = None;
            self.incoming_attach_watermark = None;
        }
        stale
    }

    /// Retire a served buddy as soon as the address or UDP socket epoch
    /// changes, including while the new address is still being installed.
    pub(crate) fn invalidate_incoming_binding(
        &mut self,
        binding: Option<OutgoingBuddyBinding>,
    ) -> bool {
        if self
            .incoming
            .as_ref()
            .is_some_and(|buddy| Some(buddy.binding) != binding)
        {
            self.incoming = None;
            self.incoming_attach_watermark = None;
            return true;
        }
        false
    }

    pub(crate) fn can_accept_incoming_buddy(
        &self,
        self_firewalled: bool,
    ) -> Result<(), FindBuddyReqRefusal> {
        if self_firewalled {
            return Err(FindBuddyReqRefusal::SelfFirewalled);
        }
        if self.incoming.is_some() {
            return Err(FindBuddyReqRefusal::AlreadyHaveBuddy);
        }
        Ok(())
    }

    /// Decide whether to accept an inbound `FINDBUDDY_REQ` and become this
    /// client's buddy.
    ///
    /// Mirrors `Process_KADEMLIA_FINDBUDDY_REQ`: refuse (silently) if we are
    /// firewalled ourselves, or if we already have a buddy. On acceptance the
    /// caller registers the [`IncomingBuddy`] and replies `FINDBUDDY_RES`.
    ///
    /// # Errors
    ///
    /// Returns the [`FindBuddyReqRefusal`] reason when the request must be
    /// ignored without a response.
    pub fn accept_incoming_buddy(
        &mut self,
        self_firewalled: bool,
        buddy: IncomingBuddy,
    ) -> Result<(), FindBuddyReqRefusal> {
        self.can_accept_incoming_buddy(self_firewalled)?;
        // Start the LOWID-G2 liveness watermark at registration; it is refreshed
        // once a buddy TCP session attaches (`reconcile_incoming_buddy`).
        self.incoming_attach_watermark = Some(buddy.registered_at);
        self.incoming = Some(buddy);
        Ok(())
    }

    /// Roll back only our own claim when the reservation was concurrently
    /// revoked while the reply was in flight.
    pub fn release_incoming_buddy(&mut self, buddy: &IncomingBuddy) {
        if self.incoming.as_ref() == Some(buddy) {
            self.incoming = None;
            self.incoming_attach_watermark = None;
        }
    }

    /// Look up the incoming buddy a `CALLBACK_REQ` should be relayed to.
    ///
    /// The oracle relays any callback to its single current buddy
    /// (`Process_KADEMLIA_CALLBACK_REQ` uses `GetBuddy()` directly and only
    /// `JOHNTODO`-comments the buddy-id filter). We additionally require the
    /// echoed `buddy_id` to match the buddy we registered, which is strictly
    /// safer and never rejects a well-formed stock callback.
    #[must_use]
    pub fn callback_relay_target(&self, callback_buddy_id: NodeId) -> Option<&IncomingBuddy> {
        self.incoming
            .as_ref()
            .filter(|buddy| buddy.buddy_id == callback_buddy_id)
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

    fn outgoing_search_is_current(
        &self,
        now: OffsetDateTime,
        binding: OutgoingBuddyBinding,
    ) -> bool {
        self.last_search.is_some_and(|(started, search_binding)| {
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
            Some((last, _)) => now - last >= SignedDuration::seconds(FIND_BUDDY_RETRY_SECS),
        }
    }

    /// Remember the search deadline and the binding that may accept its offers.
    pub(crate) fn mark_search_started(
        &mut self,
        now: OffsetDateTime,
        binding: OutgoingBuddyBinding,
    ) {
        self.last_search = Some((now, binding));
    }
}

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

    fn incoming(buddy_id: NodeId) -> IncomingBuddy {
        IncomingBuddy {
            binding: (None, 3),
            client_hash: Ed2kHash::from_bytes([0x11; 16]),
            buddy_id,
            tcp_addr: addr(5, 4662),
            udp_addr: addr(5, 4672),
            registered_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn incoming_buddy_ownership_ends_on_address_change_or_binding_replacement() {
        for current in [None, Some((None, 4)), Some((Some(Ipv4Addr::LOCALHOST), 3))] {
            let mut state = KadBuddyState::new();
            state
                .accept_incoming_buddy(false, incoming(NodeId::from_bytes([0x62; 16])))
                .unwrap();
            assert!(!state.invalidate_incoming_binding(Some((None, 3))));
            assert!(state.invalidate_incoming_binding(current));
            assert!(!state.has_incoming_buddy());
        }
    }

    #[test]
    fn accept_incoming_buddy_refuses_when_self_firewalled() {
        let mut state = KadBuddyState::new();
        let result = state.accept_incoming_buddy(true, incoming(NodeId::from_bytes([0x22; 16])));
        assert_eq!(result, Err(FindBuddyReqRefusal::SelfFirewalled));
        assert!(!state.has_incoming_buddy());
    }

    #[test]
    fn accept_incoming_buddy_refuses_second_buddy() {
        let mut state = KadBuddyState::new();
        state
            .accept_incoming_buddy(false, incoming(NodeId::from_bytes([0x22; 16])))
            .unwrap();
        let result = state.accept_incoming_buddy(false, incoming(NodeId::from_bytes([0x33; 16])));
        assert_eq!(result, Err(FindBuddyReqRefusal::AlreadyHaveBuddy));
    }

    #[test]
    fn release_incoming_buddy_frees_slot_after_failed_send() {
        // Mirrors the lib.rs FINDBUDDY_RES send-failure rollback: an accepted
        // buddy whose response could not be sent must be released so the slot is
        // reusable instead of permanently held.
        let mut state = KadBuddyState::new();
        let buddy = incoming(NodeId::from_bytes([0x22; 16]));
        state.accept_incoming_buddy(false, buddy.clone()).unwrap();
        assert!(state.has_incoming_buddy());

        state.release_incoming_buddy(&buddy);
        assert!(!state.has_incoming_buddy());

        // A later request can now be accepted again.
        assert!(
            state
                .accept_incoming_buddy(false, incoming(NodeId::from_bytes([0x33; 16])))
                .is_ok()
        );
    }

    #[test]
    fn incoming_claim_expires_when_no_session_attaches() {
        // LOWID-G2 (a): a buddy that never TCP-connects must not hold the slot
        // forever; after the attach window the claim is released and re-answerable.
        let timeout = SignedDuration::seconds(INCOMING_BUDDY_ATTACH_TIMEOUT_SECS);
        let t0 = OffsetDateTime::now_utc();
        let mut buddy = incoming(NodeId::from_bytes([0x22; 16]));
        buddy.registered_at = t0;
        let mut state = KadBuddyState::new();
        state.accept_incoming_buddy(false, buddy).unwrap();

        // Not yet stale: still held.
        assert!(!state.reconcile_incoming_buddy(
            false,
            t0 + timeout - SignedDuration::seconds(1),
            timeout
        ));
        assert!(state.has_incoming_buddy());

        // At the window: released.
        assert!(state.reconcile_incoming_buddy(false, t0 + timeout, timeout));
        assert!(!state.has_incoming_buddy());

        // A later request can be accepted again.
        assert!(
            state
                .accept_incoming_buddy(false, incoming(NodeId::from_bytes([0x33; 16])))
                .is_ok()
        );
    }

    #[test]
    fn incoming_claim_kept_while_attached_then_released_after_session_end() {
        // LOWID-G2 (b): while a buddy TCP session is attached the claim is kept
        // indefinitely; once the held session ends and never returns, the claim is
        // released within one window (measured from the last attached observation).
        let timeout = SignedDuration::seconds(INCOMING_BUDDY_ATTACH_TIMEOUT_SECS);
        let t0 = OffsetDateTime::now_utc();
        let mut buddy = incoming(NodeId::from_bytes([0x22; 16]));
        buddy.registered_at = t0;
        let mut state = KadBuddyState::new();
        state.accept_incoming_buddy(false, buddy).unwrap();

        // Attached far past the original registration: refreshed, never expired.
        let attached_at = t0 + timeout + SignedDuration::hours(1);
        assert!(!state.reconcile_incoming_buddy(true, attached_at, timeout));
        assert!(state.has_incoming_buddy());

        // Session still alive shortly after: not expired even though registration
        // is now ancient (watermark tracks the last attached observation).
        assert!(!state.reconcile_incoming_buddy(
            false,
            attached_at + SignedDuration::seconds(30),
            timeout
        ));
        assert!(state.has_incoming_buddy());

        // Session gone for a full window without re-attaching: released.
        assert!(state.reconcile_incoming_buddy(false, attached_at + timeout, timeout));
        assert!(!state.has_incoming_buddy());
    }

    #[test]
    fn reconcile_incoming_buddy_is_noop_without_a_claim() {
        let mut state = KadBuddyState::new();
        assert!(!state.reconcile_incoming_buddy(
            false,
            OffsetDateTime::now_utc(),
            SignedDuration::seconds(INCOMING_BUDDY_ATTACH_TIMEOUT_SECS)
        ));
    }

    #[test]
    fn release_incoming_buddy_keeps_a_different_buddy() {
        // A rollback must not clobber a buddy slot that was meanwhile re-claimed
        // by a different relationship.
        let mut state = KadBuddyState::new();
        let stale = incoming(NodeId::from_bytes([0x22; 16]));
        let current = incoming(NodeId::from_bytes([0x33; 16]));
        state.accept_incoming_buddy(false, current.clone()).unwrap();
        state.release_incoming_buddy(&stale);
        assert!(state.has_incoming_buddy());
        assert!(state.callback_relay_target(current.buddy_id).is_some());
    }

    #[test]
    fn callback_relay_matches_registered_buddy_id_only() {
        let buddy_id = NodeId::from_bytes([0x44; 16]);
        let mut state = KadBuddyState::new();
        assert!(state.callback_relay_target(buddy_id).is_none());
        state
            .accept_incoming_buddy(false, incoming(buddy_id))
            .unwrap();
        assert!(state.callback_relay_target(buddy_id).is_some());
        assert!(
            state
                .callback_relay_target(NodeId::from_bytes([0x99; 16]))
                .is_none()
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
    fn release_drops_incoming_buddy_when_we_become_firewalled() {
        let mut state = KadBuddyState::new();
        state
            .accept_incoming_buddy(false, incoming(NodeId::from_bytes([0x22; 16])))
            .unwrap();
        let reachable = BuddyNeedInput {
            tcp_firewalled: false,
            udp_requires_relay: false,
            kad_connected: true,
        };
        assert!(!state.release_buddies_if_unneeded(reachable));
        assert!(state.has_incoming_buddy());

        let firewalled = BuddyNeedInput {
            tcp_firewalled: true,
            udp_requires_relay: true,
            kad_connected: true,
        };
        assert!(state.release_buddies_if_unneeded(firewalled));
        assert!(!state.has_incoming_buddy());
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
