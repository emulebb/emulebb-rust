//! Previously authorized outgoing peers are scheduling hints for the next
//! admitted search. Only the normal response and HELLO path creates a lease.
use super::*;
use crate::{
    Ed2kNetworkConfig, KadBuddyRuntime, outgoing_buddy_binding, persistence_owner::PersistenceOwner,
};
use emulebb_ed2k::{ban_store::BanStore, networking::EgressRoute};
use emulebb_metadata::{KadBuddyCandidate, MetadataStore};
use emulebb_settings::product::is_public_ipv4_range_only;
use std::{net::SocketAddrV4, sync::Arc};

const RETENTION_S: i64 = 14 * 24 * 60 * 60;

pub(crate) type SharedCandidates = Arc<parking_lot::Mutex<CandidateCache>>;

#[derive(Debug, Default)]
pub(crate) struct CandidateCache {
    entries: Vec<KadBuddyCandidate>,
    dirty: bool,
}

impl CandidateCache {
    /// Count unexpired local hints. This does not test reachability or imply
    /// that the current route, policy or cooldown permits a request.
    pub(crate) fn counts(&self, now_s: i64) -> (usize, usize) {
        let mut retained = 0;
        let mut silent = 0;
        for entry in &self.entries {
            if (0..RETENTION_S).contains(&now_s.saturating_sub(entry.verified_at_s)) {
                retained += 1;
                silent += usize::from(entry.unanswered != 0);
            }
        }
        (retained, silent)
    }

    fn prune(&mut self, now_s: i64) {
        let before = self.entries.len();
        self.entries
            .retain(|item| (0..RETENTION_S).contains(&now_s.saturating_sub(item.verified_at_s)));
        self.dirty |= before != self.entries.len();
    }

    fn forget(&mut self, ip: Ipv4Addr) {
        let before = self.entries.len();
        self.entries.retain(|item| *item.endpoint.ip() != ip);
        self.dirty |= before != self.entries.len();
    }

    fn remember(&mut self, candidate: KadBuddyCandidate) {
        self.entries.retain(|item| {
            item.endpoint.ip() != candidate.endpoint.ip()
                && item.client_hash != candidate.client_hash
        });
        self.entries.truncate(KadBuddyCandidate::CAPACITY - 1);
        self.entries.insert(0, candidate);
        self.dirty = true;
    }

    fn unanswered(&mut self, item: KadBuddyCandidate, started_at_s: i64) {
        let Some(index) = self.entries.iter().position(|current| *current == item) else {
            return;
        };
        let mut item = self.entries.remove(index);
        item.unanswered += 1;
        if item.unanswered < KadBuddyCandidate::MAX_UNANSWERED {
            item.retry_at_s = started_at_s.saturating_add(FIND_BUDDY_RETRY_SECS);
            // Give previously untried candidates the next early turns.
            self.entries.push(item);
        }
        self.dirty = true;
    }
}

pub(crate) fn load_candidates(store: &MetadataStore) -> SharedCandidates {
    let entries = store.load_kad_buddy_candidates().unwrap_or_else(|_| {
        tracing::warn!("Kad Buddy hints unavailable, using ordinary discovery");
        Vec::new()
    });
    let mut cache = CandidateCache {
        entries,
        dirty: false,
    };
    cache.prune(OffsetDateTime::now_utc().unix_timestamp());
    Arc::new(parking_lot::Mutex::new(cache))
}

pub(crate) async fn finish_candidates(
    shared: &SharedCandidates,
    owner: &PersistenceOwner,
) -> anyhow::Result<()> {
    let snapshot = {
        let mut cache = shared.lock();
        cache.prune(OffsetDateTime::now_utc().unix_timestamp());
        if !cache.dirty {
            return Ok(());
        }
        cache.entries.clone()
    };
    owner.finish_kad_buddy_candidates(&snapshot).await?;
    let mut cache = shared.lock();
    if cache.entries == snapshot {
        cache.dirty = false;
    }
    Ok(())
}

/// The epoch is process-local. Compare it separately on every live use.
fn route_key(
    network: &Ed2kNetworkConfig,
    own: NodeId,
    binding: OutgoingBuddyBinding,
) -> Option<[u8; 32]> {
    let public = binding.0?;
    if !network.kad_buddy_enabled
        || !is_public_ipv4_range_only(&public.into())
        || (network.vpn_guard.mode.is_blocking()
            && (!crate::vpn_guard::interface_confirmed(network)
                || crate::vpn_guard::public_ip_block_reason(&network.vpn_guard, Some(public))
                    .is_some()))
    {
        return None;
    }
    let (route, adapter) = match &network.egress_route {
        EgressRoute::UnavailableInterface => return None,
        EgressRoute::DirectSystemRoute => ("direct", ""),
        EgressRoute::StrictInterface => (
            "strict",
            network.p2p_bind_interface.as_deref().unwrap_or_default(),
        ),
        EgressRoute::AdmittedInterface(interface) => ("pinned", interface.key()),
    };
    Some(KadBuddyCandidate::route_key(
        &own.0,
        &network.user_hash,
        network.bind_ip,
        public,
        route.as_bytes(),
        adapter,
    ))
}

#[derive(Debug, Clone, Default)]
pub(super) struct CandidateRound {
    cache: SharedCandidates,
    bans: Option<Arc<BanStore>>,
    pending: Vec<Probe>,
    cancel: Option<CancellationToken>,
}

#[derive(Debug, Clone)]
struct Probe {
    candidate: KadBuddyCandidate,
    status: ProbeStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeStatus {
    Ready,
    Armed,
    Sent,
    Replied,
    Rejected,
}

impl CandidateRound {
    pub(super) fn clear(&mut self) {
        self.pending.clear();
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
    }

    fn allowed(
        &self,
        network: &Ed2kNetworkConfig,
        binding: OutgoingBuddyBinding,
        ip: Ipv4Addr,
        hash: &[u8; 16],
    ) -> bool {
        is_public_ipv4_range_only(&ip.into())
            && Some(ip) != binding.0
            && ip != network.bind_ip
            && *hash != [0; 16]
            && *hash != network.user_hash
            && !network.ip_filter.is_filtered(ip)
            && self
                .bans
                .as_ref()
                .is_some_and(|bans| !bans.is_banned(Some(ip), Some(hash)))
    }

    pub(super) fn matches_reply(&mut self, buddy: &OutgoingBuddy) -> bool {
        let SocketAddr::V4(endpoint) = buddy.udp_addr else {
            return true;
        };
        let Some(probe) = self.pending.iter_mut().find(|probe| {
            probe.status != ProbeStatus::Ready && probe.candidate.endpoint.ip() == endpoint.ip()
        }) else {
            return true;
        };
        if matches!(probe.status, ProbeStatus::Rejected | ProbeStatus::Replied) {
            return false;
        }
        let previous = probe.candidate;
        if previous.endpoint != endpoint
            || previous.tcp_port != buddy.tcp_addr.port()
            || previous.client_hash != buddy.client_hash.0
        {
            probe.status = ProbeStatus::Rejected;
            self.cache.lock().forget(*endpoint.ip());
            tracing::debug!("discarded a changed Kad Buddy hint");
            return false;
        }
        probe.status = ProbeStatus::Replied;
        true
    }
}

impl KadBuddyState {
    pub(crate) fn with_candidates(mut self, cache: SharedCandidates, bans: Arc<BanStore>) -> Self {
        self.hints.cache = cache;
        self.hints.bans = Some(bans);
        self
    }

    pub(crate) fn remember_verified_link(
        &mut self,
        network: &Ed2kNetworkConfig,
        own: NodeId,
        binding: OutgoingBuddyBinding,
        buddy: &OutgoingBuddy,
    ) {
        let (Some(route_key), SocketAddr::V4(endpoint)) =
            (route_key(network, own, binding), buddy.udp_addr)
        else {
            return;
        };
        if buddy.udp_addr.ip() != buddy.tcp_addr.ip()
            || endpoint.port() == 0
            || buddy.tcp_addr.port() == 0
            || !self
                .hints
                .allowed(network, binding, *endpoint.ip(), &buddy.client_hash.0)
        {
            return;
        }
        self.hints.cache.lock().remember(KadBuddyCandidate {
            route_key,
            endpoint,
            tcp_port: buddy.tcp_addr.port(),
            client_hash: buddy.client_hash.0,
            verified_at_s: buddy.acquired_at.unix_timestamp(),
            retry_at_s: 0,
            unanswered: 0,
        });
        tracing::debug!("remembered a verified outgoing Kad Buddy");
    }

    pub(crate) fn forget_failed_link(&self, buddy: &OutgoingBuddy) {
        if let SocketAddr::V4(endpoint) = buddy.udp_addr {
            self.hints.cache.lock().forget(*endpoint.ip());
        }
    }

    pub(crate) fn eligible_hints(
        &self,
        network: &Ed2kNetworkConfig,
        own: NodeId,
        binding: OutgoingBuddyBinding,
        now: OffsetDateTime,
    ) -> Vec<KadBuddyCandidate> {
        let Some(key) = route_key(network, own, binding) else {
            return Vec::new();
        };
        let mut cache = self.hints.cache.lock();
        cache.prune(now.unix_timestamp());
        cache
            .entries
            .iter()
            .filter(|item| {
                item.route_key == key
                    && item.retry_at_s <= now.unix_timestamp()
                    && self
                        .hints
                        .allowed(network, binding, *item.endpoint.ip(), &item.client_hash)
            })
            .copied()
            .collect()
    }

    pub(crate) fn begin_hint_round(&mut self, hints: Vec<KadBuddyCandidate>) -> CancellationToken {
        self.hints.clear();
        self.hints.pending = hints
            .into_iter()
            .map(|candidate| Probe {
                candidate,
                status: ProbeStatus::Ready,
            })
            .collect();
        let cancel = CancellationToken::new();
        self.hints.cancel = Some(cancel.clone());
        cancel
    }

    pub(crate) fn note_hint_dispatch(
        &mut self,
        started: OffsetDateTime,
        binding: OutgoingBuddyBinding,
        sent: &[SocketAddrV4],
    ) {
        if self.active_search() != Some((started, binding)) {
            return;
        }
        for probe in &mut self.hints.pending {
            if probe.status == ProbeStatus::Armed && sent.contains(&probe.candidate.endpoint) {
                probe.status = ProbeStatus::Sent;
            }
        }
    }

    pub(crate) fn age_hints(
        &mut self,
        need: BuddyNeedInput,
        binding: Option<OutgoingBuddyBinding>,
        now: OffsetDateTime,
    ) {
        let Some((started, previous)) = self.active_search() else {
            return;
        };
        if !need.needs_buddy() || binding != Some(previous) || now < started {
            self.close_reply_window();
            return;
        }
        if self.outgoing_search_is_current(now, previous) {
            return;
        }
        let mut unanswered = 0usize;
        for probe in &self.hints.pending {
            if probe.status == ProbeStatus::Sent {
                self.hints
                    .cache
                    .lock()
                    .unanswered(probe.candidate, started.unix_timestamp());
                unanswered += 1;
            }
        }
        if unanswered > 0 {
            tracing::debug!(unanswered, "expired unanswered Kad Buddy probes");
        }
        self.close_reply_window();
    }
}

/// Called again inside normal RPC dispatch after both rate reservations.
/// Busy policy owners defer a hint, never authorizing an uncertain route.
pub(crate) fn allow_hint(
    runtime: &KadBuddyRuntime,
    started: OffsetDateTime,
    binding: OutgoingBuddyBinding,
    endpoint: SocketAddrV4,
) -> bool {
    if !runtime.dht.is_running()
        || !runtime.dht.is_bootstrapped()
        || outgoing_buddy_binding(&runtime.dht, &runtime.reachability) != Some(binding)
    {
        return false;
    }
    let now = OffsetDateTime::now_utc();
    let (tcp, udp) = {
        let Ok(firewall) = runtime.kad_firewall.try_lock() else {
            return false;
        };
        (
            firewall.tcp_firewalled(),
            firewall.current_udp_verdict(binding, now),
        )
    };
    let firewalled = tcp.or_else(|| runtime.server_state.try_read().ok()?.tcp_firewalled());
    if firewalled != Some(true) {
        return false;
    }
    let Ok(mut state) = runtime.kad_buddy.try_lock() else {
        return false;
    };
    if state.active_search() != Some((started, binding))
        || !state.outgoing_search_is_current(now, binding)
        || state.outgoing.is_some()
        || state.outgoing_connecting
        || state
            .outgoing_refusals
            .contains(endpoint.into(), binding, Instant::now())
        || !state
            .observe_outgoing_buddy_need(Instant::now(), Some(binding), true, true, udp)
            .needs_buddy()
    {
        return false;
    }
    let Some(index) = state
        .hints
        .pending
        .iter()
        .position(|probe| probe.candidate.endpoint == endpoint)
    else {
        return false;
    };
    let probe = &state.hints.pending[index];
    if !matches!(probe.status, ProbeStatus::Ready | ProbeStatus::Armed) {
        return false;
    }
    let candidate = probe.candidate;
    if route_key(&runtime.network, runtime.dht.own_id(), binding) != Some(candidate.route_key)
        || !(0..RETENTION_S).contains(&now.unix_timestamp().saturating_sub(candidate.verified_at_s))
        || !state.hints.allowed(
            &runtime.network,
            binding,
            *endpoint.ip(),
            &candidate.client_hash,
        )
    {
        return false;
    }
    state.hints.pending[index].status = ProbeStatus::Armed;
    true
}

#[cfg(test)]
mod tests;
