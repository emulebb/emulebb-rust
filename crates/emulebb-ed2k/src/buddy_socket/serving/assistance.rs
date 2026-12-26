//! NAT rendezvous belongs to one live served connection. Neither an offer
//! nor retaining the same address across reconnects transfers authority.

use super::{
    BuddyEligibility, BuddySocketRegistry, InboundBuddyAttachment, ServedBuddies, ServedBuddy,
};
use crate::ed2k_client_udp::rendezvous::{self, Failure, Request, Requester, Response, TRANSPORTS};
use crate::ed2k_transfer::Ed2kTransferRuntime;
use crate::{ban_store::BanStore, ipfilter::IpFilter};
use emulebb_kad_dht::DhtNode;
use emulebb_kad_proto::FindBuddyReq;
use std::sync::Arc;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const REFRESH_WINDOW: Duration = Duration::from_secs(3);
const QUEUE_VALIDITY: Duration = Duration::from_secs(12);
// aMule refreshes with OP_BUDDYPING every ten minutes. A missed refresh
// must not give an old NAT port a new lifetime.
const OBSERVATION_TTL: Duration = Duration::from_secs(12 * 60);
const MAX_HINTS: usize = 8;
const SEND_WINDOW: Duration = Duration::from_millis(250);

/// An elapsed deadline can pause across suspend. Never renew endpoint
/// evidence or an outstanding introduction merely because a host woke up.
#[derive(Clone, Copy, Debug)]
struct Stamp {
    monotonic: Instant,
    wall: std::time::SystemTime,
}
impl Stamp {
    fn new(now: Instant) -> Self {
        Self {
            monotonic: now,
            wall: std::time::SystemTime::now(),
        }
    }

    fn valid(self, now: Instant, lifetime: Duration) -> bool {
        now.saturating_duration_since(self.monotonic) < lifetime
            && self.wall.elapsed().is_ok_and(|elapsed| elapsed < lifetime)
    }
}

#[derive(Debug)]
pub(crate) struct Delivery {
    pub bytes: Vec<u8>,
    rendezvous: Option<(Requester, Stamp)>,
}

impl Delivery {
    pub(super) fn classic(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            rendezvous: None,
        }
    }

    pub(crate) fn requester(&self) -> Option<Requester> {
        self.rendezvous.map(|(peer, _)| peer)
    }

    pub(super) fn stale(&self, now: Instant) -> bool {
        self.rendezvous
            .is_some_and(|(_, at)| !at.valid(now, QUEUE_VALIDITY))
    }
}

/// Check the wall clock as well as the executor deadline after every wake.
/// A writer can become writable in the same poll in which its timer expires.
async fn authorized_write<T>(
    deadline: Instant,
    mut current: impl FnMut() -> BuddyEligibility,
    write: impl std::future::Future<Output = T>,
) -> Option<T> {
    use std::ops::ControlFlow::{Break, Continue};
    use std::task::Poll;

    let mut write = std::pin::pin!(write);
    let guarded = async {
        loop {
            let step = std::future::poll_fn(|cx| {
                if Instant::now() >= deadline {
                    return Poll::Ready(Break(None));
                }
                match current() {
                    BuddyEligibility::Current => {
                        write.as_mut().poll(cx).map(|done| Break(Some(done)))
                    }
                    BuddyEligibility::Revoked => Poll::Ready(Break(None)),
                    BuddyEligibility::Busy => Poll::Ready(Continue(())),
                }
            })
            .await;
            if let Break(result) = step {
                return result;
            }
            // Core uses try_lock. A contended verdict grants no permission,
            // but closing a partially written session here loses a healthy Buddy.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout_at(deadline, guarded)
        .await
        .ok()
        .flatten()
}

impl InboundBuddyAttachment {
    pub(crate) async fn write_until<T>(
        &self,
        delivery: &Delivery,
        read_deadline: Instant,
        write: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        let deadline = delivery.rendezvous.map_or(read_deadline, |(_, received)| {
            read_deadline.min(received.monotonic + QUEUE_VALIDITY)
        });
        let allowed = || {
            let mut inner = self.registry.lock();
            let serving = &mut inner.serving;
            let state = serving.eligibility(self.generation);
            if state != BuddyEligibility::Current {
                return state;
            }
            if delivery.stale(Instant::now())
                || delivery.requester().is_some_and(|request| {
                    !serving
                        .get_mut(self.generation)
                        .is_some_and(|slot| slot.assist.allowed(request))
                })
            {
                return BuddyEligibility::Revoked;
            }
            BuddyEligibility::Current
        };
        let result = self
            .while_current(authorized_write(deadline, allowed, write))
            .await
            .flatten();
        if result.is_none() && delivery.stale(Instant::now()) {
            let mut inner = self.registry.lock();
            let count = &mut inner.serving.totals.rendezvous.expired;
            *count = count.saturating_add(1);
        }
        result
    }
}

#[derive(Default)]
pub(super) struct Assistance {
    filter: IpFilter,
    bans: Option<Arc<BanStore>>,
    pub(super) transports: u8,
    pub(super) relays: bool,
    pub(super) local_options: u8,
    target_crypt: u8,
    observed: Option<(u16, Stamp)>,
    block: Vec<u8>,
    sent: Vec<(Requester, Stamp)>,
    revision: CancellationToken,
    last_wait: Option<Stamp>,
}

impl Assistance {
    pub(super) fn offer(options: u8, local: u8, port: u16, now: Instant) -> Self {
        Self {
            relays: true,
            transports: options & TRANSPORTS,
            local_options: local,
            observed: (port != 0).then_some((port, Stamp::new(now))),
            ..Self::default()
        }
    }

    /// After 45 seconds aMule can immediately refresh in response to an
    /// introduction. A normal 77-byte request pays for a hint and punch,
    /// seldom for two hints. Give a changed port a short chance to arrive
    /// before using that credit. At most one wait per slot per interval.
    fn await_refresh(&mut self, now: Instant) -> Option<CancellationToken> {
        const MIN_INTERVAL: Duration = Duration::from_secs(45);
        if self
            .observed
            .is_some_and(|(_, at)| at.valid(now, MIN_INTERVAL))
            || self.last_wait.is_some_and(|at| at.valid(now, MIN_INTERVAL))
        {
            return None;
        }
        self.last_wait = Some(Stamp::new(now));
        Some(self.revision.clone())
    }

    pub(super) fn prune(&mut self, now: Instant) {
        self.sent.retain(|(_, at)| at.valid(now, REFRESH_WINDOW));
        if self
            .observed
            .is_some_and(|(_, at)| !at.valid(now, OBSERVATION_TTL))
        {
            std::mem::take(&mut self.revision).cancel();
            self.observed = None;
            self.block.clear();
            self.sent.clear();
        }
    }

    pub(super) fn distinct_udp_port(&self, port: u16, now: Instant) -> bool {
        self.observed
            .is_some_and(|(seen, stamp)| seen != port && stamp.valid(now, OBSERVATION_TTL))
    }

    pub(super) fn allowed(&self, requester: Requester) -> bool {
        let ip = *requester.address.ip();
        !self.filter.is_filtered(ip)
            && !self
                .bans
                .as_ref()
                .is_some_and(|store| store.is_banned(Some(ip), Some(&requester.hash)))
    }

    fn update(&mut self, port: u16, block: Vec<u8>, now: Instant) -> Vec<(Requester, Stamp)> {
        self.prune(now);
        let moved = self.observed.map(|(old, _)| old) != Some(port) || self.block != block;
        self.observed = Some((port, Stamp::new(now)));
        self.block = block;
        if !moved {
            return Vec::new();
        }
        std::mem::take(&mut self.revision).cancel();
        std::mem::take(&mut self.sent)
    }
}

struct Signal {
    request: Requester,
    generation: u64,
    endpoint_revision: CancellationToken,
    kind: Response,
    payload: Vec<u8>,
    expires: Instant,
    created: Stamp,
}

impl Signal {
    async fn dispatch(
        &self,
        cancel: &CancellationToken,
        current: impl Fn() -> bool,
        write: impl std::future::Future<Output = bool>,
    ) -> bool {
        // A keyed refresh cancels the pending write immediately, even if
        // the Buddy connection, route and transport are all still alive.
        tokio::select! {
            biased;
            ()=cancel.cancelled()=>false,
            ()=self.endpoint_revision.cancelled()=>false,
            sent = authorized_write(self.expires, || {
                if self.created.valid(Instant::now(), SEND_WINDOW) && current() {
                    BuddyEligibility::Current
                } else {
                    BuddyEligibility::Revoked
                }
            }, write) => sent.unwrap_or(false),
        }
    }
}

impl ServedBuddy {
    fn hint(&mut self, request: Requester, now: Instant, expires: Instant) -> Option<Signal> {
        let target = self.identity;
        self.assist.prune(now);
        if !request.wants_hint()
            || !rendezvous::public(target.ip)
            || !rendezvous::public(*request.address.ip())
            || request.hash == target.user_hash
            || expires <= now
        {
            return None;
        }
        let (port, observed) = self.assist.observed?;
        let endpoint = SocketAddrV4::new(target.ip, port);
        let options = self.assist.transports | self.assist.target_crypt;
        Some(Signal {
            request,
            generation: self.generation,
            endpoint_revision: self.assist.revision.clone(),
            kind: Response::Hint,
            created: Stamp::new(now),
            payload: request.hint(target.user_hash, endpoint, options, &self.assist.block),
            expires: expires.min(observed.monotonic + OBSERVATION_TTL),
        })
    }
}

enum Admission {
    Queued,
    Declined(Option<Signal>),
}

impl ServedBuddies {
    fn refuse(
        &mut self,
        request: Requester,
        reason: Failure,
        generation: u64,
        now: Instant,
    ) -> Option<Signal> {
        let counts = &mut self.totals.rendezvous;
        match reason {
            Failure::Incompatible => counts.incompatible = counts.incompatible.saturating_add(1),
            Failure::Refused => counts.refused = counts.refused.saturating_add(1),
            Failure::Unknown => counts.unknown = counts.unknown.saturating_add(1),
        }
        let slot = self.get_mut(generation)?;
        Some(Signal {
            request,
            generation,
            endpoint_revision: slot.assist.revision.clone(),
            kind: Response::Failed(reason),
            payload: Vec::new(),
            created: Stamp::new(now),
            expires: now + SEND_WINDOW,
        })
    }

    fn enqueue_request(&mut self, req: &Request, now: Instant) -> Admission {
        let requester = req.requester;
        let from = *requester.address.ip();
        let generation = self
            .slots
            .iter()
            .find(|s| s.active() && s.matches(req.id))
            .map(|s| s.generation);
        if !self
            .limits
            .accept(requester.address, requester.received_bytes, now)
        {
            let counts = &mut self.totals.rendezvous;
            counts.limited = counts.limited.saturating_add(1);
            return Admission::Declined(None);
        }
        let Some(generation) = generation else {
            // Reflect nothing when not currently serving, including during
            // disabled service, startup, route retirement and Guard loss.
            let current = self
                .slots
                .iter()
                .find(|s| s.active() && s.assist.relays)
                .map(|s| s.generation);
            return Admission::Declined(match current {
                Some(g) => self.refuse(requester, Failure::Unknown, g, now),
                None => {
                    self.totals.rendezvous.unknown =
                        self.totals.rendezvous.unknown.saturating_add(1);
                    None
                }
            });
        };
        let Some(slot) = self.get_mut(generation) else {
            return Admission::Declined(None);
        };
        if !slot.assist.relays
            || !slot.assist.allowed(requester)
            || (rendezvous::public(slot.identity.ip) && !rendezvous::public(from))
            || slot.identity.ip == from
            || slot.identity.user_hash == requester.hash
        {
            self.totals.rendezvous.refused = self.totals.rendezvous.refused.saturating_add(1);
            return Admission::Declined(None);
        }
        if !req.compatible(slot.assist.transports) {
            return Admission::Declined(self.refuse(
                requester,
                Failure::Incompatible,
                generation,
                now,
            ));
        }
        if self
            .forward(req.id, from, super::RelayKind::Rendezvous, |_| Delivery {
                bytes: req.frame(),
                rendezvous: Some((requester, Stamp::new(now))),
            })
            .is_none()
        {
            self.totals.dropped = self.totals.dropped.saturating_add(1);
            return Admission::Declined(self.refuse(requester, Failure::Refused, generation, now));
        }
        Admission::Queued
    }
}

impl ServedBuddies {
    fn packet(
        &mut self,
        reply: &Signal,
        now: Instant,
        our_ip: Ipv4Addr,
    ) -> Option<(crate::ed2k_client_udp::ClientUdpDatagram, CancellationToken)> {
        let from = reply.request.address;
        if !reply.created.valid(now, SEND_WINDOW)
            || now >= reply.expires
            || !rendezvous::public(*from.ip())
            || *from.ip() == our_ip
            || !self.usable(reply.generation)
        {
            return None;
        }
        let slot = self.get_mut(reply.generation)?;
        if !slot.active()
            || !slot.assist.relays
            || reply.endpoint_revision.is_cancelled()
            || !slot.assist.allowed(reply.request)
        {
            return None;
        }
        let cancel = slot.socket.as_ref()?.revoked.clone();
        let local_options = slot.assist.local_options;
        let mut packet = reply.kind.packet(
            reply.request,
            local_options,
            our_ip.octets(),
            &reply.payload,
        )?;
        // Do not let optional extension bytes crowd out the IPv4 core.
        if matches!(reply.kind, Response::Hint)
            && reply.payload.len() > 56
            && packet.bytes.len() > self.limits.remaining(from, now)
        {
            packet = reply.kind.packet(
                reply.request,
                local_options,
                our_ip.octets(),
                &reply.payload[..56],
            )?;
        }
        if !self.limits.spend(from, packet.bytes.len(), now) {
            let counts = &mut self.totals.rendezvous;
            counts.limited = counts.limited.saturating_add(1);
            return None;
        }
        Some((packet, cancel))
    }

    fn replied(&mut self, signal: &Signal, remember: bool, now: Instant) {
        let counts = &mut self.totals.rendezvous;
        let value = match signal.kind {
            Response::Hint => &mut counts.hints,
            Response::Punch => &mut counts.punches,
            Response::Failed(_) => &mut counts.failures,
        };
        *value = value.saturating_add(1);
        if remember
            && let Some(slot) = self.get_mut(signal.generation)
            && !signal.endpoint_revision.is_cancelled()
        {
            slot.assist.prune(now);
            if slot.assist.sent.len() < MAX_HINTS {
                slot.assist.sent.push((signal.request, Stamp::new(now)));
            }
        }
    }
}

impl BuddySocketRegistry {
    async fn respond(&self, dht: &DhtNode, signal: &Signal, remember: bool) -> bool {
        let Some(ip) = dht.public_ip_for_udp_keys() else {
            return false;
        };
        let Some((packet, cancel)) = self.lock().serving.packet(signal, Instant::now(), ip) else {
            return false;
        };
        let sent = signal
            .dispatch(
                &cancel,
                || {
                    if dht.public_ip_for_udp_keys() != Some(ip) {
                        return false;
                    }
                    let mut inner = self.lock();
                    let serving = &mut inner.serving;
                    serving.usable(signal.generation)
                        && serving
                            .get_mut(signal.generation)
                            .is_some_and(|slot| slot.assist.allowed(signal.request))
                },
                rendezvous::send_response(dht, signal.request.address, &packet),
            )
            .await;
        if sent {
            self.lock()
                .serving
                .replied(signal, remember, Instant::now());
        }
        sent
    }

    pub(crate) async fn deliver_rendezvous(
        &self,
        dht: &DhtNode,
        request: Option<Request>,
        transfers: &Ed2kTransferRuntime,
        our_hash: [u8; 16],
    ) -> bool {
        let result = {
            let mut inner = self.lock();
            let serving = &mut inner.serving;
            let counts = &mut serving.totals.rendezvous;
            counts.received = counts.received.saturating_add(1);
            let Some(request) = request else {
                counts.malformed = counts.malformed.saturating_add(1);
                return false;
            };
            let sender = request.requester;
            let ip = *sender.address.ip();
            if !super::usable_address(ip)
                || sender.hash == our_hash
                || transfers.is_client_banned(Some(ip), Some(&sender.hash))
                || dht.public_ip_for_udp_keys() == Some(ip)
            {
                counts.refused = counts.refused.saturating_add(1);
                return false;
            }
            serving.enqueue_request(&request, Instant::now())
        };
        match result {
            Admission::Queued => true,
            Admission::Declined(signal) => {
                if let Some(signal) = signal {
                    self.respond(dht, &signal, false).await;
                }
                false
            }
        }
    }
}

impl BuddySocketRegistry {
    /// The advertised TCP endpoint is the ownership key. UDP observations
    /// come exclusively from the accepted Kad packet's source address.
    /// A disabled UDP reask service also disables rendezvous reservations.
    ///
    /// # Errors
    /// Returns the applicable eligibility, capacity or ownership refusal.
    pub fn reserve_served_client(
        &self,
        req: &FindBuddyReq,
        from: SocketAddrV4,
        local_options: Option<u8>,
        filter: &IpFilter,
        transfers: &Ed2kTransferRuntime,
        eligible: impl Fn() -> super::BuddyEligibility + Send + Sync + 'static,
    ) -> Result<super::InboundBuddyReservation, super::BuddyRefusal> {
        let id = super::ExpectedInboundBuddy {
            ip: *from.ip(),
            user_hash: req.client_hash.0,
            buddy_id: req.buddy_id,
        };
        let Some(local_options) = local_options else {
            return self.reserve_checked(id, req.tcp_port, transfers, eligible);
        };
        let mut assist = Assistance::offer(
            req.connect_options.unwrap_or(0),
            local_options,
            from.port(),
            Instant::now(),
        );
        assist.filter = filter.clone();
        assist.bans = Some(transfers.ban_store());
        self.reserve_with_assistance(id, req.tcp_port, transfers, assist, eligible)
    }

    /// Consume a keyed repeat for an already attached client. No new slot,
    /// owner transfer, transport renegotiation or FINDBUDDY_RES is implied.
    pub async fn refresh_served_endpoint(
        &self,
        dht: &DhtNode,
        request: &FindBuddyReq,
        from: SocketAddrV4,
        receiver_key_valid: bool,
    ) -> bool {
        if !receiver_key_valid || from.port() == 0 {
            return false;
        }
        let now = Instant::now();
        let signals = {
            let mut inner = self.lock();
            let serving = &mut inner.serving;
            let Some(generation) = serving
                .slots
                .iter()
                .find(|s| {
                    s.active()
                        && s.identity.user_hash == request.client_hash.0
                        && s.identity.ip == *from.ip()
                        && s.identity.buddy_id == request.buddy_id
                })
                .map(|s| s.generation)
            else {
                return false;
            };
            if !serving.usable(generation) {
                return true;
            }
            let Some(slot) = serving.get_mut(generation) else {
                return true;
            };
            if !slot.assist.relays {
                return true;
            }
            let block = rendezvous::served_block(&request.extensions);
            let recent = slot.assist.update(from.port(), block, now);
            recent
                .into_iter()
                .filter_map(|(req, at)| {
                    slot.hint(
                        req,
                        now,
                        (at.monotonic + REFRESH_WINDOW).min(now + SEND_WINDOW),
                    )
                })
                .collect::<Vec<_>>()
        };
        for moved in signals {
            // A port change can correct a recent hint once. Do not send
            // another punch and do not renew the refresh window.
            self.respond(dht, &moved, false).await;
        }
        true
    }
}

impl InboundBuddyAttachment {
    pub(crate) fn observe_peer_crypt(&self, options: u8) {
        if let Some(slot) = self.registry.lock().serving.get_mut(self.generation) {
            slot.assist.target_crypt = options & 7;
        }
    }

    async fn hint_after_write(&self, delivery: &Delivery) -> Option<Signal> {
        let (request, received) = delivery.rendezvous?;
        let now = Instant::now();
        let expires = received.monotonic + QUEUE_VALIDITY;
        let refreshing = {
            let mut inner = self.registry.lock();
            let serving = &mut inner.serving;
            let counts = &mut serving.totals.rendezvous;
            counts.written = counts.written.saturating_add(1);
            if delivery.stale(now) {
                counts.expired = counts.expired.saturating_add(1);
                return None;
            }
            if !serving.usable(self.generation) {
                return None;
            }
            let slot = serving.get_mut(self.generation)?;
            if !request.wants_hint()
                || !rendezvous::public(slot.identity.ip)
                || !rendezvous::public(*request.address.ip())
                || !slot.assist.allowed(request)
            {
                return None;
            }
            slot.assist.await_refresh(now)
        };
        if let Some(changed) = refreshing {
            tokio::select! {
                biased;
                ()=self.revoked.cancelled()=>return None,
                ()=changed.cancelled()=>{},
                ()=tokio::time::sleep_until(expires.min(Instant::now()+SEND_WINDOW))=>{},
            }
        }
        let now = Instant::now();
        let mut inner = self.registry.lock();
        let serving = &mut inner.serving;
        if delivery.stale(now) || !serving.usable(self.generation) {
            return None;
        }
        serving
            .get_mut(self.generation)?
            .hint(request, now, expires.min(now + SEND_WINDOW))
    }

    pub(crate) async fn completed(&self, dht: &DhtNode, delivery: &Delivery) {
        self.record_write(delivery.bytes.len());
        if let Some(mut hint) = self.hint_after_write(delivery).await
            && self.registry.respond(dht, &hint, true).await
        {
            hint.kind = Response::Punch;
            self.registry.respond(dht, &hint, false).await;
        }
    }
}

#[cfg(test)]
mod tests;
