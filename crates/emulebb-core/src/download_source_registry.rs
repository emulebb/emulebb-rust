use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use emulebb_ed2k::ed2k_server::{Ed2kFoundSource, Ed2kFoundSourceKey};
use emulebb_ed2k::ed2k_tcp::Ed2kPeerFileReservation;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobId, JobToken};

/// Liveness TTL for a per-file source candidate. A candidate is "live" while it
/// was last refreshed (re-seen on a requery / source-exchange round) within this
/// window; older candidates are stale and excluded from the per-file source
/// count and pruned opportunistically. Chosen on the order of the source
/// requery/reask window (eMule re-asks/requeries a source's availability on the
/// order of tens of minutes) so an actively tracked live source stays counted
/// across rounds while an old observation ages out of discovery limits.
const CANDIDATE_LIVENESS_TTL: Duration = Duration::from_secs(60 * 60);

/// No-Needed-Parts reask hold: a source whose file status showed no part we
/// still need is HELD (kept registered but not re-dialed) for the doubled
/// reask interval — `FILEREASKTIME * 2` = 58 minutes (oracle
/// `CUpDownClient::GetTimeUntilReask`, DownloadClient.cpp:2425-2431) — before
/// the next TCP re-ask rechecks whether the peer has acquired needed parts
/// since (oracle `CPartFile::Process` `DS_NONEEDEDPARTS` branch,
/// PartFile.cpp:3064-3068).
pub(crate) const NNP_REASK_HOLD: Duration = Duration::from_secs(2 * 29 * 60);

/// Throttle between No-Needed-Parts retention purges for one file (oracle
/// `m_lastpurgetime + SEC2MS(40)`, PartFile.cpp:3056): even under source-cap
/// pressure at most one NNP source is dropped per 40-second window.
const NNP_PURGE_INTERVAL: Duration = Duration::from_secs(40);

/// File-scoped source candidate retained by the peer-centric download registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DownloadSourceCandidate {
    pub file_hash: Ed2kHash,
    pub source: Ed2kFoundSource,
    /// When this candidate was last added/refreshed. Stamped by
    /// [`DownloadSourceRegistry::add_candidate`]; the value supplied at
    /// construction is overwritten, so callers may use any placeholder.
    pub last_seen: Instant,
}

/// Unique reservation identity, independent of job generation and clock ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DownloadSourceLeaseId(pub(crate) u64);

#[cfg(test)]
#[derive(Debug, Default)]
struct ScanCounts {
    candidates: usize,
    attempts: usize,
    file_counts: std::sync::atomic::AtomicUsize,
}

pub(super) enum DirectSourceAdmission {
    Dead,
    Deferred(Option<Duration>),
    Granted(DownloadSourceLeaseId),
}

#[derive(Debug)]
struct SourceAttempt {
    at: Instant,
    lease_id: DownloadSourceLeaseId,
}

/// A lease owns the exact live client until release, replacement or reset.
/// The candidate may live longer but is then only a stored observation.
#[derive(Debug)]
pub(crate) struct DownloadSourceLease {
    id: DownloadSourceLeaseId,
    file_hash: Ed2kHash,
    alternate: Option<(Ed2kHash, Ed2kPeerFileReservation)>,
    // A queued job observed this exact occupied endpoint. A hint never
    // reserves a slot, starts storage or survives release of the lease.
    waiting: Option<(JobToken, Ed2kHash)>,
    client: Option<emulebb_ed2k::ed2k_transfer::Ed2kPeerEndpointGuard>,
}

impl DownloadSourceLease {
    pub(crate) fn track_client(
        &mut self,
        client: emulebb_ed2k::ed2k_transfer::Ed2kPeerEndpointGuard,
    ) -> DownloadSourceLeaseId {
        self.client = Some(client);
        self.id
    }
}

/// Peer leases and per-file reask state owned by the download coordinator.
#[derive(Debug, Default)]
pub(crate) struct DownloadSourceRegistry {
    peers: HashMap<Ed2kFoundSourceKey, Vec<DownloadSourceCandidate>>,
    leased_peers: HashMap<Ed2kFoundSourceKey, DownloadSourceLease>,
    /// Occupied slots only. Observations and unleased waiters never consume a slot.
    leased_per_file: HashMap<Ed2kHash, usize>,
    #[cfg(test)]
    scans: ScanCounts,
    /// One ordinary refresh for a known waiter can pass the discovery cap.
    /// The connection budget, cooldown, dead list and NNP hold still apply.
    ready_reasks: HashMap<(Ed2kFoundSourceKey, Ed2kHash), JobToken>,
    next_lease: u64,
    /// Per-(endpoint, file) attempt stamps backing the anti-churn retry
    /// cooldown. WHY keyed by file and not by endpoint alone: the cooldown
    /// exists to stop reconnect-hammering one endpoint for the SAME file
    /// (eMule MIN_REQUEST_TIME is a per client-file relation). A bare-endpoint
    /// key made a peer that had just SUCCESSFULLY served file A unleasable for
    /// file B for the whole cooldown, serializing multi-file downloads from
    /// one peer with 20-minute gaps and dead-locking the A4AF NNP swap (the
    /// swapped-to file deferred against the stamp the swapped-from file left).
    last_attempted_endpoints: HashMap<((Ipv4Addr, u16), Ed2kHash), SourceAttempt>,
    /// A job can yield and re-enter with a new execution generation. Only
    /// its retry deadlines survive, never its peer leases or ready grants.
    nnp: HashMap<JobId, NoNeededParts>,
}

#[derive(Debug, Default)]
struct NoNeededParts {
    held: HashMap<Ed2kFoundSourceKey, Instant>,
    last_purge: Option<Instant>,
}

impl NoNeededParts {
    fn prune(&mut self, now: Instant) -> bool {
        self.held
            .retain(|_, at| now.saturating_duration_since(*at) < NNP_REASK_HOLD);
        self.last_purge = self
            .last_purge
            .filter(|at| now.saturating_duration_since(*at) < NNP_PURGE_INTERVAL);
        !self.held.is_empty() || self.last_purge.is_some()
    }
}

impl DownloadSourceRegistry {
    pub(crate) fn add_candidate(
        &mut self,
        now: Instant,
        mut candidate: DownloadSourceCandidate,
    ) -> bool {
        candidate.last_seen = now;
        let candidates = self
            .peers
            .entry(candidate.source.identity_key())
            .or_default();
        // A conflicting known hash may indicate endpoint reuse. Never let an
        // unverified refresh inherit a live peer's leases, files or waiter.
        // Once the old observation expires the new identity can enter normally.
        if !compatible_peer(candidates, candidate.source.user_hash) {
            return false;
        }
        if let Some(existing) = candidates
            .iter_mut()
            .find(|existing| existing.file_hash == candidate.file_hash)
        {
            if !candidate.source.low_id
                || (candidate.source.source_server.is_some()
                    && candidate.source.tcp_port == existing.source.tcp_port)
            {
                candidate
                    .source
                    .merge_discovery_metadata_from(&existing.source);
            }
            *existing = candidate;
        } else {
            candidates.push(candidate);
        }
        true
    }

    /// Recover the original callback relationship, never a different server's
    /// LowID or the remote TCP socket used for the incoming connection.
    pub(crate) fn callback_source(
        &self,
        route: emulebb_metadata::DownloadRouteSource,
        download: &emulebb_ed2k::ed2k_transfer::Ed2kCallbackDownload,
    ) -> Option<Ed2kFoundSource> {
        use emulebb_metadata::DownloadRouteSource;
        let key = match route {
            DownloadRouteSource::ServerLowId { server, client_id } => {
                Ed2kFoundSourceKey::ServerLowId {
                    server_endpoint: server,
                    client_id,
                }
            }
            DownloadRouteSource::KadLowId(user_hash) => {
                Ed2kFoundSourceKey::HashedLowId { user_hash }
            }
            DownloadRouteSource::Endpoint(_) => return None,
        };
        let rows = self.peers.get(&key)?;
        let observed_hash = download
            .source
            .user_hash
            .as_ref()
            .map(|hash| {
                let mut user = [0; 16];
                hex::decode_to_slice(hash, &mut user).map(|()| user)
            })
            .transpose()
            .ok()?;
        if !compatible_peer(rows, observed_hash) {
            return None;
        }
        let candidate = rows.iter().find(|row| {
            row.file_hash == download.file_hash && row.source.tcp_port == download.source.tcp_port
        })?;
        let mut source = candidate.source.clone();
        source.user_hash = source.user_hash.or(observed_hash);
        Some(source)
    }

    /// Drop every candidate not seen within [`CANDIDATE_LIVENESS_TTL`] of `now`
    /// and forget peers left with no candidates, so the `peers` map stays bounded
    /// over many requery rounds (it otherwise grew with every distinct peer ever
    /// seen). Leases are untouched: a leased (engaged/detached) source is being
    /// actively worked and its lease is released through its own lifecycle.
    pub(crate) fn prune_stale_candidates(&mut self, now: Instant) {
        #[cfg(test)]
        {
            self.scans.candidates += 1;
        }
        // Marking NNP refreshes the candidate. Its hold always expires first.
        const { assert!(CANDIDATE_LIVENESS_TTL.as_secs() >= NNP_REASK_HOLD.as_secs()) };
        self.nnp.retain(|_, schedule| schedule.prune(now));
        self.peers.retain(|peer, candidates| {
            candidates.retain(|candidate| {
                if is_stale(candidate, now)
                    && !self
                        .leased_peers
                        .get(peer)
                        .is_some_and(|lease| lease.file_hash == candidate.file_hash)
                {
                    self.ready_reasks.remove(&(*peer, candidate.file_hash));
                    // Genuine source removal: the candidate aged out of the liveness
                    // window and is dropped from tracking. This is the rust analogue
                    // of the MFC oracle source_dropped (source removed from a part
                    // file's srclist) — the only place it should fire.
                    crate::diag_sched::source_dropped(candidate.file_hash, &candidate.source);
                    false
                } else {
                    true
                }
            });
            !candidates.is_empty()
        });
    }

    #[cfg(test)]
    pub(crate) fn candidate_count_for_peer(&self, source: &Ed2kFoundSource) -> usize {
        self.peers.get(&source.identity_key()).map_or(0, Vec::len)
    }

    pub(crate) fn candidate_count(&self) -> usize {
        self.peers.values().map(Vec::len).sum()
    }

    /// Live candidates guide source discovery, supplementation and A4AF.
    /// An observation alone does not occupy a download lease.
    pub(crate) fn candidate_count_for_file(&self, now: Instant, file_hash: Ed2kHash) -> usize {
        #[cfg(test)]
        self.scans
            .file_counts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.peers
            .values()
            .flat_map(|candidates| candidates.iter())
            .filter(|candidate| candidate.file_hash == file_hash && !is_stale(candidate, now))
            .count()
    }

    /// One row per live (peer identity, file) pair, irrespective of how
    /// many times TCP, UDP or Kad reported it. Shared peers count once per file.
    pub(crate) fn live_candidate_files(&self, now: Instant) -> impl Iterator<Item = Ed2kHash> + '_ {
        self.peers
            .values()
            .flatten()
            .filter(move |candidate| !is_stale(candidate, now))
            .map(|candidate| candidate.file_hash)
    }

    pub(crate) fn a4af_candidate_count(&self) -> usize {
        self.peers
            .values()
            .filter(|candidates| candidates.len() > 1)
            .map(|candidates| candidates.len().saturating_sub(1))
            .sum()
    }

    /// Number of distinct files that have at least one A4AF source, i.e. a source
    /// (peer) that is also a candidate for another file. This is the MFC oracle
    /// `a4afFileCount` semantic (a per-FILE count of files with `GetSrcA4AFCount()>0`),
    /// as distinct from [`Self::a4af_candidate_count`] which sums A4AF source
    /// relationships.
    pub(crate) fn a4af_file_count(&self) -> usize {
        let mut a4af_files = HashSet::new();
        for candidates in self.peers.values() {
            if candidates.len() > 1 {
                for candidate in candidates {
                    a4af_files.insert(candidate.file_hash);
                }
            }
        }
        a4af_files.len()
    }

    pub(crate) fn leased_peer_count(&self) -> usize {
        self.leased_peers.len()
    }

    pub(crate) fn leased_peer_count_for_file(&self, file: Ed2kHash) -> usize {
        self.leased_per_file.get(&file).copied().unwrap_or_default()
    }

    /// A queued refresh gets first choice of the available slots. If it
    /// cannot run, keep trying the other peers in their original order.
    pub(crate) fn lease_order<'a>(
        &self,
        token: JobToken,
        file: Ed2kHash,
        sources: &'a [Ed2kFoundSource],
        now: Instant,
    ) -> impl Iterator<Item = &'a Ed2kFoundSource> + use<'a> {
        let mut direct = sources.iter();
        let mut ordered: Vec<&Ed2kFoundSource> = Vec::new();
        // Only materialize references for a mixed round with a ready waiter.
        if sources.len() > 1 && self.has_ready_reask(token, now) {
            ordered.extend(direct.by_ref());
            ordered.sort_by_key(|source| !self.reask_ready(token, source, file));
        }
        ordered.into_iter().chain(direct)
    }

    /// Reclaim unrelated history once per direct round or remembered page.
    /// Individual attempts and holds still use the current instant on every row.
    pub(crate) fn begin_lease_pass(&mut self, now: Instant, retry_cooldown: Duration) {
        self.prune_stale_candidates(now);
        #[cfg(test)]
        {
            self.scans.attempts += 1;
        }
        self.last_attempted_endpoints.retain(|_, last_attempted| {
            now.saturating_duration_since(last_attempted.at) < retry_cooldown
        });
    }

    pub(crate) fn lease_best_for_file(
        &mut self,
        now: Instant,
        retry_cooldown: Duration,
        source: &Ed2kFoundSource,
        file_hash: Ed2kHash,
        job: JobId,
    ) -> Option<&mut DownloadSourceLease> {
        let peer_key = source.identity_key();
        let endpoint = direct_endpoint(&peer_key)?;
        if self
            .last_attempted_endpoints
            .get(&(endpoint, file_hash))
            .is_some_and(|last_attempted| {
                now.saturating_duration_since(last_attempted.at) < retry_cooldown
            })
        {
            return None;
        }
        if self.nnp_hold_remaining(now, source, job).is_some() {
            return None;
        }
        let candidates = self.peers.get(&peer_key)?;
        if !compatible_peer(candidates, source.user_hash)
            || !candidates
                .iter()
                .any(|candidate| candidate.file_hash == file_hash)
        {
            return None;
        }
        let std::collections::hash_map::Entry::Vacant(slot) = self.leased_peers.entry(peer_key)
        else {
            return None;
        };
        self.next_lease = self.next_lease.checked_add(1)?;
        let lease_id = DownloadSourceLeaseId(self.next_lease);
        self.ready_reasks.remove(&(peer_key, file_hash));
        *self.leased_per_file.entry(file_hash).or_default() += 1;
        let lease = slot.insert(DownloadSourceLease {
            id: lease_id,
            file_hash,
            alternate: None,
            waiting: None,
            client: None,
        });
        self.last_attempted_endpoints
            .insert((endpoint, file_hash), SourceAttempt { at: now, lease_id });
        Some(lease)
    }

    pub(super) fn remember_waiting_job(
        &mut self,
        source: &Ed2kFoundSource,
        token: JobToken,
        hash: Ed2kHash,
    ) {
        if let Some(lease) = self.leased_peers.get_mut(&source.identity_key())
            && lease.file_hash != hash
            && lease.alternate.is_none()
        {
            lease.waiting = Some((token, hash));
        }
    }

    pub(super) fn waiting_job(
        &self,
        endpoint: (Ipv4Addr, u16),
        lease: DownloadSourceLeaseId,
    ) -> Option<(JobToken, Ed2kHash)> {
        self.leased_peers
            .get(&direct_peer(endpoint))
            .filter(|row| row.id == lease && row.alternate.is_none())?
            .waiting
    }

    /// One physical endpoint and one owner. The borrowed file occupies
    /// its own source slot. Only an admitted handoff keeps the reask clock.
    pub(crate) fn reserve_peer_handoff(
        &mut self,
        endpoint: (Ipv4Addr, u16),
        lease_id: DownloadSourceLeaseId,
        file: Ed2kHash,
        now: Instant,
    ) -> Option<Ed2kPeerFileReservation> {
        let lease = self
            .leased_peers
            .get_mut(&direct_peer(endpoint))
            .filter(|lease| {
                lease.id == lease_id && lease.file_hash != file && lease.alternate.is_none()
            })?;
        let reservation = Ed2kPeerFileReservation::default();
        lease.alternate = Some((file, reservation.clone()));
        *self.leased_per_file.entry(file).or_default() += 1;
        self.last_attempted_endpoints
            .insert((endpoint, file), SourceAttempt { at: now, lease_id });
        Some(reservation)
    }

    pub(crate) fn source_lease_id(
        &self,
        source: &Ed2kFoundSource,
        file_hash: Ed2kHash,
    ) -> Option<DownloadSourceLeaseId> {
        let key = source.identity_key();
        let lease = self.leased_peers.get(&key)?;
        if !compatible_peer(self.peers.get(&key)?, source.user_hash) {
            return None;
        }
        (lease.file_hash == file_hash).then_some(lease.id)
    }

    pub(crate) fn owns_reask(
        &self,
        endpoint: (Ipv4Addr, u16),
        id: u64,
        file_hash: Ed2kHash,
    ) -> bool {
        self.leased_peers
            .get(&direct_peer(endpoint))
            .is_some_and(|lease| lease.id.0 == id && lease.file_hash == file_hash)
    }

    /// A detached wait can outlive the per-endpoint attempt stamp. Consult
    /// the actual lease, including its serial, instead of the cooldown cache.
    pub(crate) fn finish_reask(
        &mut self,
        token: JobToken,
        endpoint: (Ipv4Addr, u16),
        id: u64,
        retry: Option<Ed2kHash>,
        now: Instant,
    ) -> bool {
        let peer = direct_peer(endpoint);
        let Some(lease) = self
            .leased_peers
            .get(&peer)
            .filter(|lease| lease.id.0 == id)
        else {
            return false;
        };
        let file = lease.file_hash;
        if retry.is_some_and(|hash| hash != file) {
            return false;
        }
        self.release_lease(peer);
        if retry.is_some()
            && let Some(candidate) = self.peers.get_mut(&peer).and_then(|candidates| {
                candidates
                    .iter_mut()
                    .find(|candidate| candidate.file_hash == file)
            })
        {
            candidate.last_seen = now;
            self.ready_reasks.insert((peer, file), token);
        }
        true
    }

    pub(crate) fn reask_ready(
        &self,
        token: JobToken,
        source: &Ed2kFoundSource,
        file: Ed2kHash,
    ) -> bool {
        self.ready_reasks.get(&(source.identity_key(), file)) == Some(&token)
    }

    /// The waiter has been released, but the same endpoint may already
    /// have been acquired by an incoming grant or an ordinary scheduler.
    pub(crate) fn ready_swap_source(
        &self,
        token: JobToken,
        endpoint: (Ipv4Addr, u16),
        file: Ed2kHash,
        other_file: Ed2kHash,
        now: Instant,
    ) -> Option<Ed2kFoundSource> {
        let peer = direct_peer(endpoint);
        if self.ready_reasks.get(&(peer, file)) != Some(&token) {
            return None;
        }
        self.peers
            .get(&peer)?
            .iter()
            .find(|candidate| candidate.file_hash == other_file && !is_stale(candidate, now))
            .map(|candidate| candidate.source.clone())
    }

    pub(crate) fn has_ready_reask(&self, token: JobToken, now: Instant) -> bool {
        self.ready_reasks.iter().any(|((peer, file), owner)| {
            *owner == token
                && self.peers.get(peer).is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|item| item.file_hash == *file && !is_stale(item, now))
                })
        })
    }

    pub(crate) fn move_ready_reask(
        &mut self,
        source: &Ed2kFoundSource,
        file: Ed2kHash,
        target: JobToken,
        hash: Ed2kHash,
    ) {
        let peer = source.identity_key();
        if self.ready_reasks.remove(&(peer, file)).is_some() {
            self.ready_reasks.insert((peer, hash), target);
        }
    }

    /// Retry known waiters even if discovery is full or the server no
    /// longer advertises them. Normal candidate and transport gates follow.
    pub(crate) fn ready_reask_sources(
        &self,
        token: JobToken,
        file: Ed2kHash,
        now: Instant,
    ) -> Vec<Ed2kFoundSource> {
        self.ready_reasks
            .iter()
            .filter(|((_, hash), owner)| *hash == file && **owner == token)
            .filter_map(|((peer, _), _)| {
                let mut source = self
                    .peers
                    .get(peer)?
                    .iter()
                    .find(|item| item.file_hash == file && !is_stale(item, now))?
                    .source
                    .clone();
                source.file_hash = file;
                Some(source)
            })
            .collect()
    }

    /// Settle only the captured lease. A refusal before socket admission did
    /// not contact the peer and must not consume its network reask cooldown.
    pub(crate) fn finish_probe_lease(
        &mut self,
        source: &Ed2kFoundSource,
        file_hash: Ed2kHash,
        id: DownloadSourceLeaseId,
        not_started: bool,
    ) -> bool {
        let peer = source.identity_key();
        if !self
            .leased_peers
            .get(&peer)
            .is_some_and(|lease| lease.id == id && lease.file_hash == file_hash)
        {
            return false;
        }
        self.release_lease(peer);
        if not_started {
            self.forget_unsent_attempt((source.ip, source.tcp_port), file_hash, id);
        }
        true
    }

    fn forget_unsent_attempt(
        &mut self,
        endpoint: (Ipv4Addr, u16),
        file: Ed2kHash,
        id: DownloadSourceLeaseId,
    ) {
        // The same job can reacquire this peer within one clock tick.
        let key = (endpoint, file);
        if self
            .last_attempted_endpoints
            .get(&key)
            .is_some_and(|attempt| attempt.lease_id == id)
        {
            self.last_attempted_endpoints.remove(&key);
        }
    }

    /// How long until `(source, file_hash)` may be re-dialed: the remainder of
    /// the anti-churn attempt cooldown and/or of an active No-Needed-Parts hold,
    /// whichever ends later (an NNP-held source waits the full doubled reask
    /// interval, not the 20-minute redial floor). `None` when neither applies.
    pub(crate) fn endpoint_retry_delay(
        &self,
        now: Instant,
        retry_cooldown: Duration,
        source: &Ed2kFoundSource,
        file_hash: Ed2kHash,
        job: JobId,
    ) -> Option<Duration> {
        let cooldown_remaining = self
            .last_attempted_endpoints
            .get(&((source.ip, source.tcp_port), file_hash))
            .and_then(|last| retry_cooldown.checked_sub(now.saturating_duration_since(last.at)))
            .filter(|delay| !delay.is_zero());
        let nnp_remaining = self.nnp_hold_remaining(now, source, job);
        match (cooldown_remaining, nnp_remaining) {
            (Some(cooldown), Some(nnp)) => Some(cooldown.max(nnp)),
            (cooldown, nnp) => cooldown.or(nnp),
        }
    }

    /// Hold a No-Needed-Parts source for the doubled reask cycle instead of
    /// dropping it (oracle: the source stays in the file's srclist in
    /// `DS_NONEEDEDPARTS` with `SetLastAskedTime` stamped,
    /// DownloadClient.cpp:848-852, and is re-asked after `FILEREASKTIME * 2`
    /// because it may have acquired needed parts since,
    /// DownloadClient.cpp:2425-2431). Also refreshes the candidate's liveness so
    /// the held source survives its own hold window rather than aging out of
    /// [`CANDIDATE_LIVENESS_TTL`] before the re-ask. Returns whether the peer
    /// had a candidate for `file_hash` (no candidate -> nothing to hold).
    pub(crate) fn mark_no_needed_parts(
        &mut self,
        now: Instant,
        source: &Ed2kFoundSource,
        file_hash: Ed2kHash,
        job: JobId,
    ) -> bool {
        let peer_key = source.identity_key();
        let Some(candidate) = self
            .peers
            .get_mut(&peer_key)
            .filter(|rows| compatible_peer(rows, source.user_hash))
            .and_then(|candidates| {
                candidates.iter_mut().find(|candidate| {
                    candidate.file_hash == file_hash && candidate.source.tcp_port == source.tcp_port
                })
            })
        else {
            return false;
        };
        candidate.last_seen = now;
        self.nnp
            .entry(job)
            .or_default()
            .held
            .insert(source.identity_key(), now);
        true
    }

    pub(crate) fn nnp_hold_remaining(
        &self,
        now: Instant,
        source: &Ed2kFoundSource,
        job: JobId,
    ) -> Option<Duration> {
        let held_at = self.nnp.get(&job)?.held.get(&source.identity_key())?;
        NNP_REASK_HOLD
            .checked_sub(now.saturating_duration_since(*held_at))
            .filter(|remaining| !remaining.is_zero())
    }

    pub(crate) fn nnp_source_count(&self, now: Instant) -> usize {
        self.nnp
            .values()
            .flat_map(|schedule| schedule.held.values())
            .filter(|held_at| now.saturating_duration_since(**held_at) < NNP_REASK_HOLD)
            .count()
    }

    /// Completion and durable removal end the job, even if no execution is active.
    pub(crate) fn forget_job(&mut self, job: JobId) {
        self.nnp.remove(&job);
    }

    /// Whether an NNP retention purge may run for `file_hash` now (oracle
    /// per-file `m_lastpurgetime + SEC2MS(40)` throttle, PartFile.cpp:3056-3057:
    /// at most one NNP source is purged per 40-second window even under
    /// source-cap pressure). Stamps the window when it grants.
    pub(crate) fn try_nnp_purge(&mut self, now: Instant, job: JobId) -> bool {
        let schedule = self.nnp.entry(job).or_default();
        if schedule
            .last_purge
            .is_some_and(|last| now.saturating_duration_since(last) < NNP_PURGE_INTERVAL)
        {
            return false;
        }
        schedule.last_purge = Some(now);
        true
    }

    /// Borrow this peer's other files without copying its entire source set.
    /// Core filters lifecycle and ranks eligible work using current job state;
    /// a source registration alone carries no scheduling priority.
    pub(crate) fn swap_targets_for_peer<'a>(
        &'a self,
        source: &Ed2kFoundSource,
        current_file_hash: Ed2kHash,
    ) -> impl Iterator<Item = &'a DownloadSourceCandidate> {
        let peer_key = source.identity_key();
        self.peers
            .get(&peer_key)
            .filter(|rows| compatible_peer(rows, source.user_hash))
            .into_iter()
            .flatten()
            .filter(move |candidate| candidate.file_hash != current_file_hash)
    }

    /// A learned HELLO hash may fill missing discovery metadata. A conflict
    /// cannot authorize removal of the current endpoint's candidate.
    pub(crate) fn sole_candidate_source_by_endpoint(
        &self,
        endpoint: (Ipv4Addr, u16),
        user_hash: Option<[u8; 16]>,
        file_hash: Ed2kHash,
    ) -> Option<Ed2kFoundSource> {
        self.peers
            .get(&direct_peer(endpoint))
            .filter(|rows| compatible_peer(rows, user_hash))?
            .iter()
            .find(|candidate| candidate.file_hash == file_hash)
            .map(|candidate| candidate.source.clone())
    }

    /// Remove this peer's candidate for `file_hash` (a genuine source removal:
    /// the source answered FNF and was dead-listed, the rust analogue of the
    /// oracle `RemoveSource` after `AddDeadSource`, `ListenSocket.cpp:645-661`).
    /// Emits `source_dropped` per removed candidate like the other genuine
    /// removal paths; the peer is forgotten when no candidate remains. Its
    /// lease, if held, stays with the caller's endpoint-release lifecycle.
    /// Returns whether a candidate was removed.
    pub(crate) fn remove_candidate(
        &mut self,
        source: &Ed2kFoundSource,
        file_hash: Ed2kHash,
        job: JobId,
    ) -> bool {
        let peer_key = source.identity_key();
        let Some(candidates) = self.peers.get_mut(&peer_key) else {
            return false;
        };
        if !compatible_peer(candidates, source.user_hash) {
            return false;
        }
        let before = candidates.len();
        candidates.retain(|candidate| {
            if candidate.file_hash == file_hash && candidate.source.tcp_port == source.tcp_port {
                crate::diag_sched::source_dropped(candidate.file_hash, &candidate.source);
                false
            } else {
                true
            }
        });
        let removed = candidates.len() != before;
        if candidates.is_empty() {
            self.peers.remove(&peer_key);
        }
        if removed {
            self.ready_reasks.remove(&(peer_key, file_hash));
            if let Some(schedule) = self.nnp.get_mut(&job) {
                schedule.held.remove(&peer_key);
            }
        }
        removed
    }

    fn release_lease(&mut self, peer: Ed2kFoundSourceKey) {
        let Some(lease) = self.leased_peers.remove(&peer) else {
            return;
        };
        let alternate = lease.alternate.map(|(file, reservation)| {
            if !reservation.close()
                && let Some(endpoint) = direct_endpoint(&peer)
            {
                self.forget_unsent_attempt(endpoint, file, lease.id);
            }
            file
        });
        for file in std::iter::once(lease.file_hash).chain(alternate) {
            let count = self
                .leased_per_file
                .get_mut(&file)
                .expect("each leased peer occupies one slot for its file");
            *count -= 1;
            if *count == 0 {
                self.leased_per_file.remove(&file);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn release_peer(&mut self, source: &Ed2kFoundSource) {
        self.release_lease(source.identity_key());
    }

    pub(crate) fn release_endpoint(&mut self, endpoint: (Ipv4Addr, u16)) {
        self.release_lease(direct_peer(endpoint));
    }

    /// Release execution-specific observations. A shared peer serving another
    /// file keeps its lease. Job-scoped reask deadlines outlive retirement.
    pub(crate) fn retire_file(&mut self, file_hash: Ed2kHash) -> Vec<(Ipv4Addr, u16)> {
        self.peers.retain(|_, candidates| {
            candidates.retain(|candidate| {
                if candidate.file_hash == file_hash {
                    crate::diag_sched::source_dropped(candidate.file_hash, &candidate.source);
                    false
                } else {
                    true
                }
            });
            !candidates.is_empty()
        });
        self.ready_reasks.retain(|(_, file), _| *file != file_hash);
        // Release the lease of every peer that no longer has any candidate (it was
        // engaged only for the file just cleared). A peer still present in `peers`
        // serves another file and keeps its lease.
        let cleared: Vec<_> = self
            .leased_peers
            .keys()
            .filter(|peer| !self.peers.contains_key(*peer))
            .filter_map(direct_endpoint)
            .collect();
        for &endpoint in &cleared {
            self.release_endpoint(endpoint);
        }
        cleared
    }

    /// Drop every outstanding source lease (FIX: detached-reask lease leak on
    /// disconnect/shutdown). Detached sources live on the UDP reask loop and free
    /// their lease only via a `SourceReleased` event; when the loop breaks on
    /// shutdown / command-channel close the still-detached sources never emit it,
    /// so those endpoints stay leased forever and `acquire_*_leases` defers them
    /// indefinitely. `disconnect_ed2k` tears the whole download stack down before
    /// any reconnect rebuilds it, so a full lease reset here is correct and cannot
    /// race a fresh connect; the candidate map is left intact (it is rebuilt on
    /// requery and pruned by TTL). Returns the leased peer endpoints cleared so
    /// the caller can drop the matching `active_download_peer_endpoints` entries.
    pub(crate) fn reset_leases(&mut self) -> Vec<(Ipv4Addr, u16)> {
        // Settle the borrowed source on disconnect just as on ordinary exit.
        let cleared: Vec<_> = self
            .leased_peers
            .keys()
            .filter_map(direct_endpoint)
            .collect();
        for &endpoint in &cleared {
            self.release_endpoint(endpoint);
        }
        debug_assert!(self.leased_peers.is_empty());
        debug_assert!(self.leased_per_file.is_empty());
        self.ready_reasks.clear();
        cleared
    }
}

fn direct_peer((ip, tcp_port): (Ipv4Addr, u16)) -> Ed2kFoundSourceKey {
    Ed2kFoundSourceKey::HighIdEndpoint { ip, tcp_port }
}

fn direct_endpoint(key: &Ed2kFoundSourceKey) -> Option<(Ipv4Addr, u16)> {
    match *key {
        Ed2kFoundSourceKey::HighIdEndpoint { ip, tcp_port } => Some((ip, tcp_port)),
        _ => None,
    }
}

fn compatible_peer(rows: &[DownloadSourceCandidate], hash: Option<[u8; 16]>) -> bool {
    hash.is_none_or(|hash| {
        rows.iter()
            .all(|row| row.source.user_hash.is_none_or(|known| known == hash))
    })
}

/// Whether `candidate` has not been refreshed within [`CANDIDATE_LIVENESS_TTL`]
/// of `now` (a saturating elapsed so a future `last_seen` never reads as stale).
pub(crate) fn is_stale(candidate: &DownloadSourceCandidate, now: Instant) -> bool {
    now.saturating_duration_since(candidate.last_seen) > CANDIDATE_LIVENESS_TTL
}

#[cfg(test)]
mod tests;
