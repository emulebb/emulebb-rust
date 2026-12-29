//! SX2 uses two clocks. A sent packet belongs to the logical peer across
//! files and addresses. A useful answer belongs to one file execution.
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use emulebb_metadata::JobToken;
use parking_lot::Mutex;

const RARE_PEER: Duration = Duration::from_secs(40 * 60);
const COMMON_PEER: Duration = Duration::from_secs(160 * 60);
const RARE_FILE: Duration = Duration::from_secs(5 * 60);
const COMMON_FILE: Duration = Duration::from_secs(20 * 60);
// Stock DownloadClient::IsSourceRequestAllowed adds CONNECTION_LATENCY to now.
const LATENCY: Duration = Duration::from_millis(22_050);

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SourceExchangeCounts {
    pub total: usize,
    pub valid: usize,
    pub complete: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SourceExchangeRequest {
    pub token: JobToken,
    pub endpoint: SocketAddr,
    pub user_hash: Option<[u8; 16]>,
    pub counts: SourceExchangeCounts,
}

impl SourceExchangeRequest {
    fn hash(self) -> Option<[u8; 16]> {
        self.user_hash.filter(|hash| *hash != [0; 16])
    }
}

#[derive(Debug, Clone, Copy)]
struct EndpointStamp {
    hash: Option<[u8; 16]>,
    at: Instant,
}

#[derive(Debug, Default)]
struct History {
    peers: HashMap<[u8; 16], Instant>,
    endpoints: HashMap<SocketAddr, EndpointStamp>,
    answers: HashMap<JobToken, Instant>,
    sending: HashSet<SocketAddr>,
    sending_hashes: HashSet<[u8; 16]>,
    pruned_at: Option<Instant>,
}

fn ready(now: Instant, last: Option<Instant>, interval: Duration) -> bool {
    last.is_none_or(|at| now.saturating_duration_since(at).saturating_add(LATENCY) > interval)
}

impl History {
    fn prune(&mut self, now: Instant) {
        if self
            .pruned_at
            .is_some_and(|last| now.saturating_duration_since(last) < RARE_FILE)
        {
            return;
        }
        self.pruned_at = Some(now);
        self.peers
            .retain(|_, at| !ready(now, Some(*at), COMMON_PEER));
        self.endpoints
            .retain(|_, stamp| !ready(now, Some(stamp.at), COMMON_PEER));
        self.answers
            .retain(|_, at| !ready(now, Some(*at), COMMON_FILE));
    }

    fn allowed(
        &self,
        request: SourceExchangeRequest,
        now: Instant,
        swap_from_valid: Option<usize>,
    ) -> bool {
        let hash = request.hash();
        if self.sending.contains(&request.endpoint)
            || hash.is_some_and(|hash| self.sending_hashes.contains(&hash))
        {
            return false;
        }
        // A newly learned hash inherits an anonymous attempt on this exact
        // socket address. Never use the shared IPv4 alone as a peer key.
        let previous = hash.and_then(|hash| self.peers.get(&hash).copied()).max(
            self.endpoints
                .get(&request.endpoint)
                .filter(|stamp| stamp.hash.is_none() || hash.is_none() || stamp.hash == hash)
                .map(|stamp| stamp.at),
        );
        let answer = self.answers.get(&request.token).copied();
        let SourceExchangeCounts {
            total,
            valid,
            complete,
        } = request.counts;
        let partial_ready = !complete && ready(now, previous, RARE_PEER);
        // A swap candidate includes this peer. Very rare partial files can
        // ignore the answer clock, with stock's stricter alternate comparison.
        if partial_ready
            && total <= 10
            && swap_from_valid.is_none_or(|current| current > 3 && valid < current)
        {
            return true;
        }
        if swap_from_valid.is_some_and(|current| valid >= 8 || valid >= current) {
            return false;
        }
        if partial_ready
            && (total <= 50 || (swap_from_valid.is_none() && total.saturating_sub(valid) <= 25))
            && ready(now, answer, RARE_FILE)
        {
            return true;
        }
        ready(now, previous, COMMON_PEER) && ready(now, answer, COMMON_FILE)
    }
}

#[derive(Debug, Default, Clone)]
pub(super) struct SourceExchangeState(Arc<Mutex<History>>);

impl SourceExchangeState {
    pub(super) fn can_request(
        &self,
        request: SourceExchangeRequest,
        now: Instant,
        swap_from_valid: Option<usize>,
    ) -> bool {
        let mut history = self.0.lock();
        history.prune(now);
        history.allowed(request, now, swap_from_valid)
    }

    pub(super) fn reserve(
        &self,
        request: SourceExchangeRequest,
        now: Instant,
    ) -> Option<SourceExchangePermit> {
        let mut history = self.0.lock();
        history.prune(now);
        if !history.allowed(request, now, None) {
            return None;
        }
        history.sending.insert(request.endpoint);
        if let Some(hash) = request.hash() {
            history.sending_hashes.insert(hash);
        }
        Some(SourceExchangePermit {
            state: self.clone(),
            request,
        })
    }

    pub(super) fn clear(&self, token: JobToken) {
        self.0.lock().answers.remove(&token);
    }

    pub(super) fn note_answer(&self, token: JobToken, now: Instant) {
        let mut history = self.0.lock();
        history.prune(now);
        history.answers.insert(token, now);
    }
}

/// Own only the send reservation across the socket await. An error, a dropped
/// future or a session that did not actually send SX2 consumes no interval.
pub(crate) struct SourceExchangePermit {
    state: SourceExchangeState,
    request: SourceExchangeRequest,
}

impl SourceExchangePermit {
    pub(crate) fn sent(self, now: Instant) {
        let hash = self.request.hash();
        let mut history = self.state.0.lock();
        if let Some(hash) = hash {
            history.peers.insert(hash, now);
        }
        history
            .endpoints
            .insert(self.request.endpoint, EndpointStamp { hash, at: now });
    }
}

impl Drop for SourceExchangePermit {
    fn drop(&mut self) {
        let mut history = self.state.0.lock();
        history.sending.remove(&self.request.endpoint);
        if let Some(hash) = self.request.hash() {
            history.sending_hashes.remove(&hash);
        }
    }
}
