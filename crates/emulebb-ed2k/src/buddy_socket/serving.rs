//! Served connections are independent of the single Buddy we acquire.
//! Slots are never persisted or carried across a network installation.
use super::{BuddySocketRegistry, ExpectedInboundBuddy, MAX_PENDING_RELAYS};
use crate::ed2k_transfer::{Ed2kPeerEndpointGuard, Ed2kTransferRuntime};
use emulebb_kad_proto::NodeId;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::sync::mpsc::{Sender, error::TrySendError};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

mod assistance;
mod capacity;
mod limits;
use assistance::{Assistance, Delivery};
pub use capacity::BuddyServingLimit;
use capacity::ServingCapacity;

/// Availability of the selected route for one offered relationship.
/// Transient lock contention cannot grant access or evict an unrelated peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuddyEligibility {
    Current,
    Busy,
    Revoked,
}

/// Refusals are scoped to one applicant. The existing listener admission
/// limit remains authoritative when the connection actually arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuddyRefusal {
    Ineligible,
    Conflict,
    Capacity,
}

const MAX_SERVED: usize = super::MAX_SERVED_BUDDIES as usize;
const OFFER_TTL: Duration = Duration::from_secs(120);
const RELAY_WINDOW: Duration = Duration::from_secs(60);
const MAX_REQUESTERS: usize = 256;
const SLOT_BYTES: usize = 64 * 1024;
const AGGREGATE_RELAY_BYTES: usize = 512 * 1024;
const _: () = assert!(MAX_SERVED * SLOT_BYTES <= AGGREGATE_RELAY_BYTES);

/// A single identity and endpoint claim from the offer through socket close.
/// The listener may attach before the UDP send completes. In that case only
/// the reservation's owner can make the relationship usable.
struct ServedBuddy {
    identity: ExpectedInboundBuddy,
    endpoint: Ed2kPeerEndpointGuard,
    since: Instant,
    generation: u64,
    committed: bool,
    enabled: CancellationToken,
    eligible: Box<dyn Fn() -> BuddyEligibility + Send + Sync>,
    socket: Option<InboundBuddySocket>,
    traffic: RelayBudget,
    assist: Assistance,
}

impl std::fmt::Debug for ServedBuddy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServedBuddy")
            .field("generation", &self.generation)
            .field("active", &self.active())
            .finish_non_exhaustive()
    }
}

impl ServedBuddy {
    fn matches(&self, id: NodeId) -> bool {
        self.identity.buddy_id == id || self.identity.buddy_id.to_be_bytes() == id.0
    }

    fn active(&self) -> bool {
        self.committed && self.socket.is_some()
    }

    fn eligibility(&self) -> BuddyEligibility {
        if self.enabled.is_cancelled() {
            BuddyEligibility::Revoked
        } else {
            (self.eligible)()
        }
    }

    fn expired(&self, now: Instant) -> bool {
        !self.active() && now.saturating_duration_since(self.since) >= OFFER_TTL
    }
}

#[derive(Debug)]
struct InboundBuddySocket {
    sender: Sender<Delivery>,
    revoked: CancellationToken,
    _revoke: DropGuard,
    attached_at: Instant,
}

/// Limit each control family independently, sharing the slot byte budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayKind {
    Callback {
        tcp_port: u16,
        user_hash: Option<[u8; 16]>,
    },
    Reask {
        udp_port: u16,
    },
    Rendezvous,
}

impl RelayKind {
    // Clients behind one NAT share a sender budget. Their classic
    // requests can still identify different transport endpoints.
    fn distinct_endpoint(self, slot: &ServedBuddy, from: Ipv4Addr) -> bool {
        if slot.identity.ip != from {
            return true;
        }
        match self {
            Self::Callback {
                tcp_port,
                user_hash,
            } => {
                tcp_port != slot.endpoint.endpoint().port()
                    && user_hash != Some(slot.identity.user_hash)
            }
            Self::Reask { udp_port } => slot.assist.distinct_udp_port(udp_port, Instant::now()),
            Self::Rendezvous => false,
        }
    }
}

#[derive(Default, Debug)]
struct RelayBudget {
    senders: Vec<Requester>,
    introductions: ByteBudget,
    bytes: ByteBudget,
}

#[derive(Debug)]
struct Requester {
    ip: Ipv4Addr,
    last_callback: Option<Instant>,
    reasks: u8,
    reask_start: Instant,
}

impl RelayBudget {
    fn admit(&mut self, ip: Ipv4Addr, kind: RelayKind, now: Instant, size: usize) -> bool {
        if !self.bytes.permits(now, size, SLOT_BYTES) {
            return false;
        }
        if kind == RelayKind::Rendezvous {
            // A rendezvous does not spend the peer's classic callback quota.
            if !self.introductions.permits(now, 1, 48) {
                return false;
            }
            self.introductions.used += 1;
            return true;
        }
        let recent = |at: Instant| now.saturating_duration_since(at) < RELAY_WINDOW;
        let sender = if let Some(index) = self.senders.iter().position(|s| s.ip == ip) {
            &mut self.senders[index]
        } else {
            if self.senders.len() >= MAX_REQUESTERS {
                self.senders.retain(|s| {
                    s.last_callback.is_some_and(recent) || (s.reasks > 0 && recent(s.reask_start))
                });
                if self.senders.len() >= MAX_REQUESTERS {
                    return false;
                }
            }
            self.senders.push(Requester {
                ip,
                last_callback: None,
                reasks: 0,
                reask_start: now,
            });
            self.senders.last_mut().expect("just added a requester")
        };
        match kind {
            RelayKind::Callback { .. } => {
                if sender.last_callback.is_some_and(recent) {
                    return false;
                }
                sender.last_callback = Some(now);
            }
            RelayKind::Reask { .. } => {
                if !recent(sender.reask_start) {
                    sender.reask_start = now;
                    sender.reasks = 0;
                }
                if sender.reasks >= 8 {
                    return false;
                }
                sender.reasks += 1;
            }
            RelayKind::Rendezvous => unreachable!("separate introduction budget"),
        }
        true
    }
}

#[derive(Debug, Default)]
struct ByteBudget {
    start: Option<Instant>,
    used: usize,
}

impl ByteBudget {
    fn permits(&mut self, now: Instant, bytes: usize, ceiling: usize) -> bool {
        if self
            .start
            .is_none_or(|start| now.saturating_duration_since(start) >= RELAY_WINDOW)
        {
            self.start = Some(now);
            self.used = 0;
        }
        bytes <= ceiling.saturating_sub(self.used)
    }
}

/// Counts for this network installation. A write confirms only the
/// intermediary's send to the associated Buddy stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RendezvousStatus {
    pub received: u64,
    pub queued: u64,
    pub written: u64,
    pub hints: u64,
    pub punches: u64,
    pub failures: u64,
    pub incompatible: u64,
    pub refused: u64,
    pub unknown: u64,
    pub limited: u64,
    pub malformed: u64,
    pub expired: u64,
}

/// Only counts and ages are exposed. No peer addresses, hashes or Buddy IDs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuddyServingStatus {
    pub eligible: bool,
    /// Effective offer limit. Existing commitments can exceed a reduced limit.
    pub capacity: usize,
    pub limiting_factor: BuddyServingLimit,
    pub pending: usize,
    pub active: usize,
    pub available: usize,
    pub oldest_secs: u64,
    pub admitted: u64,
    pub refused: u64,
    pub expired: u64,
    pub callbacks: u64,
    pub reasks: u64,
    pub dropped: u64,
    pub limited: u64,
    pub written: u64,
    pub forwarded_bytes: u64,
    pub rendezvous: RendezvousStatus,
}

impl BuddyServingStatus {
    fn record_limit(&mut self, kind: RelayKind) {
        self.limited = self.limited.saturating_add(1);
        if kind == RelayKind::Rendezvous {
            self.rendezvous.limited = self.rendezvous.limited.saturating_add(1);
        }
    }
}

#[derive(Default, Debug)]
pub(super) struct ServedBuddies {
    slots: Vec<ServedBuddy>,
    next_generation: u64,
    totals: BuddyServingStatus,
    traffic: ByteBudget,
    limits: limits::Limits,
}

impl ServedBuddies {
    fn sweep(&mut self, now: Instant) {
        self.limits.prune(now);
        self.slots.retain_mut(|slot| {
            slot.assist.prune(now);
            if slot.expired(now) {
                self.totals.expired = self.totals.expired.saturating_add(1);
                return false;
            }
            slot.eligibility() != BuddyEligibility::Revoked
        });
    }

    fn get_mut(&mut self, generation: u64) -> Option<&mut ServedBuddy> {
        self.slots
            .iter_mut()
            .find(|entry| entry.generation == generation)
    }

    fn remove(&mut self, generation: u64) {
        self.slots.retain(|slot| slot.generation != generation);
    }

    fn reserve(
        &mut self,
        id: ExpectedInboundBuddy,
        port: u16,
        transfers: &Ed2kTransferRuntime,
        assist: Assistance,
        eligible: impl Fn() -> BuddyEligibility + Send + Sync + 'static,
    ) -> Result<u64, BuddyRefusal> {
        let now = Instant::now();
        self.sweep(now);
        if port == 0
            || !usable_address(id.ip)
            || id.buddy_id == NodeId::ZERO
            || id.user_hash == [0; 16]
            || eligible() != BuddyEligibility::Current
            || transfers.is_client_banned(Some(id.ip), Some(&id.user_hash))
        {
            return Err(BuddyRefusal::Ineligible);
        }
        if self.slots.iter().any(|slot| {
            slot.identity.ip == id.ip
                || slot.identity.user_hash == id.user_hash
                || slot.matches(id.buddy_id)
        }) {
            return Err(BuddyRefusal::Conflict);
        }
        // aMule KadServedBuddyPolicy.h reserves the last third for
        // transport-capable peers when this daemon can actually help them.
        // Existing slots are never displaced. Small budgets reserve zero.
        let capacity = ServingCapacity::current(transfers);
        let cap = capacity.slots;
        let reserved = assist.relays
            && assist.transports == 0
            && self
                .slots
                .iter()
                .filter(|s| s.assist.transports == 0)
                .count()
                >= cap - cap / 3;
        if reserved || self.available(&capacity) == 0 {
            return Err(BuddyRefusal::Capacity);
        }
        let endpoint = transfers
            .try_reserve_inbound_buddy(SocketAddr::from((id.ip, port)))
            .ok_or(BuddyRefusal::Conflict)?;
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.slots.push(ServedBuddy {
            identity: id,
            endpoint,
            since: now,
            generation,
            committed: false,
            enabled: capacity.enabled,
            eligible: Box::new(eligible),
            socket: None,
            traffic: RelayBudget::default(),
            assist,
        });
        Ok(generation)
    }

    fn available(&self, capacity: &ServingCapacity) -> usize {
        // A reduction stops new offers. Pending reservations keep their
        // existing expiry and attached peers keep their eligibility checks.
        let mut free = capacity.slots;
        let mut headroom = capacity.inbound_headroom;
        for entry in &self.slots {
            if entry.enabled.is_cancelled() {
                continue;
            }
            free = free.saturating_sub(1);
            // Attached sockets already count against the listener.
            if entry.socket.is_none() {
                headroom = headroom.saturating_sub(1);
            }
        }
        free.min(headroom)
    }

    fn usable(&mut self, generation: u64) -> bool {
        self.eligibility(generation) == BuddyEligibility::Current
    }

    fn eligibility(&mut self, generation: u64) -> BuddyEligibility {
        let Some(slot) = self.get_mut(generation) else {
            return BuddyEligibility::Revoked;
        };
        let state = if slot.expired(Instant::now()) {
            self.totals.expired = self.totals.expired.saturating_add(1);
            BuddyEligibility::Revoked
        } else {
            slot.eligibility()
        };
        if state == BuddyEligibility::Revoked {
            self.remove(generation);
        }
        state
    }
}

fn usable_address(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

/// The first matching TCP HELLO may arrive while the FINDBUDDY response
/// is being dispatched. Until commit only that reservation owns the entry.
#[must_use]
pub struct InboundBuddyReservation {
    registry: BuddySocketRegistry,
    generation: u64,
    committed: bool,
}

impl InboundBuddyReservation {
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.registry.lock().serving.usable(self.generation)
    }

    #[must_use]
    pub fn commit(mut self) -> bool {
        let mut inner = self.registry.lock();
        let serving = &mut inner.serving;
        if !serving.usable(self.generation) {
            return false;
        }
        if let Some(slot) = serving.get_mut(self.generation) {
            slot.committed = true;
            self.committed = true;
            serving.totals.admitted = serving.totals.admitted.saturating_add(1);
        }
        self.committed
    }
}

impl Drop for InboundBuddyReservation {
    fn drop(&mut self) {
        if !self.committed {
            self.registry.lock().serving.remove(self.generation);
        }
    }
}

#[derive(Debug)]
pub struct InboundBuddyAttachment {
    registry: BuddySocketRegistry,
    generation: u64,
    pub buddy_id: NodeId,
    receiver: tokio::sync::mpsc::Receiver<Delivery>,
    revoked: CancellationToken,
}

impl InboundBuddyAttachment {
    /// A completed signalling write says nothing about the two external
    /// peers' ability to connect or finish a transfer.
    pub(crate) fn record_write(&self, bytes: usize) {
        let mut inner = self.registry.lock();
        let status = &mut inner.serving.totals;
        status.written = status.written.saturating_add(1);
        status.forwarded_bytes = status.forwarded_bytes.saturating_add(bytes as u64);
    }

    pub(crate) fn still_matches(&self, user_hash: [u8; 16]) -> bool {
        self.registry
            .lock()
            .serving
            .slots
            .iter()
            .any(|slot| slot.generation == self.generation && slot.identity.user_hash == user_hash)
    }

    /// Check the exact generation again after queueing. A temporarily
    /// unavailable verdict must never authorize stale traffic.
    pub async fn next_relay(&mut self) -> Option<Vec<u8>> {
        self.next_delivery().await.map(|frame| frame.bytes)
    }

    pub(crate) async fn next_delivery(&mut self) -> Option<Delivery> {
        loop {
            let frame = tokio::select! {
                biased;
                () = self.revoked.cancelled() => return None,
                frame = self.receiver.recv() => frame?,
            };
            let mut inner = self.registry.lock();
            let serving = &mut inner.serving;
            if !serving.usable(self.generation) {
                continue;
            }
            if let Some(request) = frame.requester() {
                let counts = &mut serving.totals.rendezvous;
                if frame.stale(Instant::now()) {
                    counts.expired = counts.expired.saturating_add(1);
                    continue;
                }
                if !serving
                    .slots
                    .iter()
                    .any(|slot| slot.generation == self.generation && slot.assist.allowed(request))
                {
                    counts.refused = counts.refused.saturating_add(1);
                    continue;
                }
            }
            return Some(frame);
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
        // Reconnecting requires a fresh offer. A stale task never clears a
        // successor, including one with exactly the same peer credentials.
        self.registry.lock().serving.remove(self.generation);
    }
}

impl BuddySocketRegistry {
    /// All acceptance paths share the same slot and exact endpoint claim.
    pub fn reserve_checked(
        &self,
        identity: ExpectedInboundBuddy,
        port: u16,
        transfers: &Ed2kTransferRuntime,
        eligible: impl Fn() -> BuddyEligibility + Send + Sync + 'static,
    ) -> Result<InboundBuddyReservation, BuddyRefusal> {
        self.reserve_with_assistance(identity, port, transfers, Assistance::default(), eligible)
    }

    fn reserve_with_assistance(
        &self,
        identity: ExpectedInboundBuddy,
        port: u16,
        transfers: &Ed2kTransferRuntime,
        assist: Assistance,
        eligible: impl Fn() -> BuddyEligibility + Send + Sync + 'static,
    ) -> Result<InboundBuddyReservation, BuddyRefusal> {
        let mut inner = self.lock();
        let serving = &mut inner.serving;
        let generation = serving
            .reserve(identity, port, transfers, assist, eligible)
            .inspect_err(|_| {
                serving.totals.refused = serving.totals.refused.saturating_add(1);
            })?;
        Ok(InboundBuddyReservation {
            registry: self.clone(),
            generation,
            committed: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn reserve_inbound(
        &self,
        identity: ExpectedInboundBuddy,
        port: u16,
        transfers: &Ed2kTransferRuntime,
    ) -> Option<InboundBuddyReservation> {
        self.reserve_checked(identity, port, transfers, || BuddyEligibility::Current)
            .ok()
    }

    pub fn clear_inbound(&self) {
        let mut inner = self.lock();
        inner.serving.slots.clear();
        inner.serving.limits = limits::Limits::default();
    }

    /// Called on the existing Kad maintenance tick, also checked on demand.
    pub fn reconcile_served(&self) {
        self.lock().serving.sweep(Instant::now());
    }

    #[must_use]
    pub fn serving_status(
        &self,
        transfers: &Ed2kTransferRuntime,
        eligible: bool,
    ) -> BuddyServingStatus {
        let inner = self.lock();
        let serving = &inner.serving;
        let capacity = ServingCapacity::current(transfers);
        let mut status = serving.totals;
        status.eligible = eligible && capacity.limiting_factor != BuddyServingLimit::Disabled;
        status.capacity = capacity.slots;
        status.limiting_factor = capacity.limiting_factor;
        status.available = if status.eligible {
            serving.available(&capacity)
        } else {
            0
        };
        let now = Instant::now();
        for slot in &serving.slots {
            if slot.enabled.is_cancelled() {
                continue;
            }
            if slot.active()
                && let Some(socket) = &slot.socket
            {
                status.active += 1;
                status.oldest_secs = status
                    .oldest_secs
                    .max(now.saturating_duration_since(socket.attached_at).as_secs());
            } else {
                status.pending += 1;
            }
        }
        status
    }

    #[must_use]
    pub fn has_inbound(&self) -> bool {
        self.lock()
            .serving
            .slots
            .iter()
            .any(|slot| slot.active() && !slot.enabled.is_cancelled())
    }

    #[must_use]
    pub fn knows_inbound(&self, id: NodeId) -> bool {
        self.lock()
            .serving
            .slots
            .iter()
            .any(|slot| slot.matches(id) && !slot.enabled.is_cancelled())
    }

    pub fn attach_expected(
        &self,
        peer: &Ed2kPeerEndpointGuard,
        user_hash: [u8; 16],
        accepted_at: Instant,
    ) -> Option<InboundBuddyAttachment> {
        let mut inner = self.lock();
        let serving = &mut inner.serving;
        let generation = serving
            .slots
            .iter()
            .find(|slot| {
                slot.identity.user_hash == user_hash
                    && slot.socket.is_none()
                    && accepted_at >= slot.since
                    && slot.endpoint.permits_buddy_peer(peer)
            })?
            .generation;
        if !serving.usable(generation) {
            return None;
        }
        let slot = serving.get_mut(generation)?;
        let (sender, receiver) = tokio::sync::mpsc::channel(MAX_PENDING_RELAYS);
        let revoked = slot.enabled.child_token();
        slot.socket = Some(InboundBuddySocket {
            sender,
            revoked: revoked.clone(),
            attached_at: Instant::now(),
            _revoke: revoked.clone().drop_guard(),
        });
        Some(InboundBuddyAttachment {
            registry: self.clone(),
            generation,
            buddy_id: slot.identity.buddy_id,
            receiver,
            revoked,
        })
    }

    /// Match and encode under the same small registry lock. Forward the
    /// enrolled ID even when a compatible requester used the other layout.
    pub fn relay_callback(
        &self,
        request: &emulebb_kad_proto::CallbackReq,
        requester: Ipv4Addr,
    ) -> Option<SocketAddr> {
        if request.tcp_port == 0 || request.file_hash.0 == [0; 16] {
            return None;
        }
        let kind = RelayKind::Callback {
            tcp_port: request.tcp_port,
            user_hash: request.crypt.as_ref().map(|fields| fields.user_hash),
        };
        self.enqueue(request.buddy_id, requester, kind, |id| {
            crate::ed2k_tcp::encode_kad_callback_relay_frame(id.0, request, requester)
        })
    }

    pub(crate) fn relay_reask(
        &self,
        buddy_id: NodeId,
        requester: SocketAddrV4,
        frame: Vec<u8>,
    ) -> bool {
        let kind = RelayKind::Reask {
            udp_port: requester.port(),
        };
        requester.port() != 0
            && self
                .enqueue(buddy_id, *requester.ip(), kind, |_| frame)
                .is_some()
    }

    fn enqueue(
        &self,
        id: NodeId,
        from: Ipv4Addr,
        kind: RelayKind,
        encode: impl FnOnce(NodeId) -> Vec<u8>,
    ) -> Option<SocketAddr> {
        let mut inner = self.lock();
        let serving = &mut inner.serving;
        let result = serving.forward(id, from, kind, |matched| Delivery::classic(encode(matched)));
        if result.is_none() {
            serving.totals.dropped = serving.totals.dropped.saturating_add(1);
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn relay_to_inbound(&self, id: NodeId, frame: Vec<u8>) -> bool {
        // A distinct requester for each queue entry in the backpressure tests.
        let serial = self.lock().serving.totals.reasks;
        self.relay_reask(
            id,
            SocketAddrV4::new(
                Ipv4Addr::new(203, 0, 113, u8::try_from(serial + 1).unwrap()),
                4672,
            ),
            frame,
        )
    }

    #[cfg(test)]
    pub(crate) fn attach_inbound(&self, buddy_id: NodeId, sender: Sender<Delivery>) -> bool {
        let dir = tempfile::tempdir().unwrap();
        let transfers = Ed2kTransferRuntime::load_or_create(dir.path()).unwrap();
        let identity = ExpectedInboundBuddy {
            ip: Ipv4Addr::new(192, 0, 2, 41),
            user_hash: [0x52; 16],
            buddy_id,
        };
        let Some(offer) = self.reserve_inbound(identity, 4662, &transfers) else {
            return false;
        };
        let generation = offer.generation;
        if !offer.commit() {
            return false;
        }
        let revoked = CancellationToken::new();
        self.lock().serving.get_mut(generation).unwrap().socket = Some(InboundBuddySocket {
            sender,
            attached_at: Instant::now(),
            _revoke: revoked.clone().drop_guard(),
            revoked,
        });
        true
    }
}

impl ServedBuddies {
    fn forward(
        &mut self,
        id: NodeId,
        from: Ipv4Addr,
        kind: RelayKind,
        encode: impl FnOnce(NodeId) -> Delivery,
    ) -> Option<SocketAddr> {
        if !usable_address(from) {
            return None;
        }
        let index = self
            .slots
            .iter()
            .position(|entry| entry.matches(id) && entry.active())?;
        let generation = self.slots[index].generation;
        if !self.usable(generation) {
            return None;
        }
        let slot = &mut self.slots[index];
        if !kind.distinct_endpoint(slot, from) {
            return None;
        }
        let socket = slot.socket.as_ref()?;
        let sender = socket.sender.clone();
        let permit = match sender.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Full(())) => {
                self.totals.record_limit(kind);
                return None;
            }
            Err(TrySendError::Closed(())) => {
                self.remove(generation);
                return None;
            }
        };
        let frame = encode(slot.identity.buddy_id);
        let now = Instant::now();
        let len = frame.bytes.len();
        if !self.traffic.permits(now, len, AGGREGATE_RELAY_BYTES)
            || !slot.traffic.admit(from, kind, now, len)
        {
            self.totals.record_limit(kind);
            return None;
        }
        permit.send(frame);
        slot.traffic.bytes.used += len;
        self.traffic.used += len;
        let count = match kind {
            RelayKind::Callback { .. } => &mut self.totals.callbacks,
            RelayKind::Reask { .. } => &mut self.totals.reasks,
            RelayKind::Rendezvous => &mut self.totals.rendezvous.queued,
        };
        *count = count.saturating_add(1);
        Some(slot.endpoint.endpoint())
    }
}
