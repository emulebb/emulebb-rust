//! Connection-aware queued-search state machine for `/api/v1/searches`.
//!
//! Operator directive (2026-07-06 parity audit): a search submitted while the
//! relevant backend is not ready (eD2k server session connecting/absent for the
//! `server`/`global` methods, Kad not bootstrapped for `kad`) must be QUEUED —
//! not fired into a stale handle and not silently completed with local-only
//! results. When the backend becomes ready the queue drains automatically, one
//! search per network lane at a time, with gentle spacing between dispatches.
//!
//! This module is the pure state machine (no I/O, no tokio time): callers pass
//! `Instant`s in, so every rule is unit-testable. The async glue (readiness
//! probing, the drain task, dispatch execution) lives in
//! `search_queue_runtime.rs`.
//!
//! Oracle grounding: eMuleBB MFC already queues searches
//! (`SearchResultsWnd.cpp` `m_queuedSearches` + `ProcessSearchQueue`):
//! `SEARCH_QUEUE_SLOT_MS = SEC2MS(5)` spaces queued search starts and a blocked
//! head re-checks at `SEC2MS(1)`. MFC fails a queued search outright when the
//! backend is disconnected at drain time; per the operator directive rust
//! instead keeps waiting for readiness, bounded by `SEARCH_QUEUE_MAX_WAIT`.

use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};

use crate::SearchCreate;

/// Minimum spacing between queued search dispatches on the SAME network lane
/// while draining. Oracle: MFC `SEARCH_QUEUE_SLOT_MS` (`SearchResultsWnd.cpp`)
/// = `SEC2MS(5)`.
pub(crate) const SEARCH_QUEUE_DRAIN_SLOT: Duration = Duration::from_secs(5);

/// Poll interval of the drain task while queued searches wait for backend
/// readiness or an open lane slot. Oracle: MFC `ProcessSearchQueue` re-arms the
/// queue timer with `SEC2MS(1)` when the head is blocked.
pub(crate) const SEARCH_QUEUE_RECHECK: Duration = Duration::from_secs(1);

/// Cap on simultaneously queued searches. Beyond it the POST fails with an
/// explicit error instead of growing an unbounded backlog (an unattended
/// controller retry-looping POSTs must not amass wire traffic for later).
pub(crate) const SEARCH_QUEUE_CAP: usize = 16;

/// Upper bound on how long a search may wait in the queue for its backend.
/// Expired searches fail with an explicit error status — never a fake
/// "completed". Conservative rust-side bound; no MFC oracle (MFC fails a
/// disconnected queued search immediately instead of waiting).
pub(crate) const SEARCH_QUEUE_MAX_WAIT: Duration = Duration::from_secs(10 * 60);

/// Bounded mid-flight retries: how many times one search may be handed to the
/// server session in total. A dispatch whose send fails on a stale/closing
/// session re-queues and retries on a fresh session; beyond this the search
/// fails with an explicit error (never silently completed-empty).
pub(crate) const SEARCH_QUEUE_MAX_SEND_ATTEMPTS: u32 = 3;

/// Which backend a queued search waits for, from the request `method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchQueueLane {
    /// `server` / `global`: needs the connected eD2k server session.
    Server,
    /// `kad`: needs a bootstrapped Kad node.
    Kad,
    /// `automatic` / empty: dispatches on whichever backend is ready first,
    /// preferring the eD2k server (mirrors `resolve_search_network_method`).
    Auto,
}

impl SearchQueueLane {
    /// Queue lane for a request `method`; `None` for methods that never touch
    /// the network (they keep the immediate local-index-only completion path).
    pub(crate) fn for_method(method: &str) -> Option<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "server" | "global" => Some(Self::Server),
            "kad" => Some(Self::Kad),
            "" | "automatic" => Some(Self::Auto),
            _ => None,
        }
    }

    /// Honest `statusReason` token surfaced while a search waits in the queue.
    pub(crate) fn waiting_reason(self) -> &'static str {
        match self {
            Self::Server => "waiting-for-server-connection",
            Self::Kad => "waiting-for-kad",
            Self::Auto => "waiting-for-search-network",
        }
    }
}

/// Live readiness snapshot of the two search backends.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SearchBackendReadiness {
    /// Connected eD2k server session with a usable search handle.
    pub(crate) server: bool,
    /// Kad node bootstrapped.
    pub(crate) kad: bool,
}

/// Concrete network lane a dispatch resolved to (`Auto` collapses here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConcreteSearchLane {
    Server,
    Kad,
}

/// One search waiting in (or re-queued to) the connection-aware queue.
#[derive(Debug, Clone)]
pub(crate) struct QueuedSearch {
    pub(crate) search_id: String,
    pub(crate) request: SearchCreate,
    fingerprint: SearchQueueFingerprint,
    pub(crate) lane: SearchQueueLane,
    pub(crate) enqueued_at: Instant,
    /// Times this search has been dispatched to a backend (1 after the first
    /// dispatch). Bounded by [`SEARCH_QUEUE_MAX_SEND_ATTEMPTS`].
    pub(crate) send_attempts: u32,
}

/// Canonical identity of one queued wire search.
///
/// The method remains part of the identity even though `server` and `global`
/// share a queue lane: they produce materially different eD2k traffic. Every
/// request-side constraint is included so a broad search cannot suppress a
/// distinct, more selective search for the same words.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchQueueFingerprint {
    lane: SearchQueueLane,
    query: String,
    method: String,
    file_type: String,
    extension: String,
    min_size_bytes: Option<u64>,
    max_size_bytes: Option<u64>,
    min_availability: Option<u32>,
    min_complete_sources: Option<u32>,
    min_bitrate_kbps: Option<u32>,
    min_length_seconds: Option<u32>,
    codec: String,
    title: String,
    album: String,
    artist: String,
}

impl SearchQueueFingerprint {
    fn new(request: &SearchCreate, lane: SearchQueueLane) -> Self {
        Self {
            lane,
            query: normalized_queue_query(&request.query),
            method: normalized_token(&request.method),
            file_type: normalized_token(&request.r#type),
            extension: normalized_extension(&request.extension),
            // Zero is an inclusive bound. Even a zero minimum requires a
            // reported size, whereas an omitted bound permits unknown sizes.
            min_size_bytes: request.min_size_bytes,
            max_size_bytes: request.max_size_bytes,
            min_availability: nonzero(request.min_availability),
            min_complete_sources: nonzero(request.min_complete_sources),
            min_bitrate_kbps: nonzero(request.min_bitrate_kbps),
            min_length_seconds: nonzero(request.min_length_seconds),
            codec: normalized_text_filter(&request.codec),
            title: normalized_text_filter(&request.title),
            album: normalized_text_filter(&request.album),
            artist: normalized_text_filter(&request.artist),
        }
    }
}

/// Explicit enqueue rejections surfaced as POST errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchEnqueueError {
    /// An identical query is already waiting on the same lane.
    DuplicateQueued,
    /// The queue is at [`SEARCH_QUEUE_CAP`].
    QueueFull,
}

impl fmt::Display for SearchEnqueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateQueued => {
                write!(f, "an identical search is already queued for this network")
            }
            Self::QueueFull => write!(
                f,
                "search queue is full ({SEARCH_QUEUE_CAP} waiting searches)"
            ),
        }
    }
}

/// One dispatch produced by [`SearchQueue::tick`].
#[derive(Debug)]
pub(crate) struct SearchDispatch {
    pub(crate) entry: QueuedSearch,
    pub(crate) lane: ConcreteSearchLane,
}

/// Result of one drain tick.
#[derive(Debug, Default)]
pub(crate) struct SearchQueueTick {
    /// At most one dispatch per concrete lane per tick.
    pub(crate) dispatches: Vec<SearchDispatch>,
    /// Entries that exceeded [`SEARCH_QUEUE_MAX_WAIT`]; fail them explicitly.
    pub(crate) expired: Vec<QueuedSearch>,
}

/// Queue entry validated for insertion but not yet visible to the drain.
///
/// Search creation persists its durable session after preparation and commits
/// this entry only when persistence succeeds. Dropping a prepared entry is the
/// rollback path: it leaves queue membership and drain ownership unchanged.
#[derive(Debug)]
pub(crate) struct PreparedQueuedSearch {
    request: SearchCreate,
    fingerprint: SearchQueueFingerprint,
    lane: SearchQueueLane,
    enqueued_at: Instant,
}

/// Connection-aware search queue: FIFO within each lane, single in-flight
/// search per concrete lane, [`SEARCH_QUEUE_DRAIN_SLOT`] spacing between
/// dispatches on the same lane.
#[derive(Debug, Default)]
pub(crate) struct SearchQueue {
    pending: VecDeque<QueuedSearch>,
    server_in_flight: bool,
    kad_in_flight: bool,
    last_server_dispatch: Option<Instant>,
    last_kad_dispatch: Option<Instant>,
    drain_task_running: bool,
}

impl SearchQueue {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Number of waiting (not in-flight) searches.
    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    pub(crate) fn drain_task_running(&self) -> bool {
        self.drain_task_running
    }

    /// Removes a search that has not been dispatched yet.
    pub(crate) fn remove_pending(&mut self, search_id: &str) -> bool {
        let Some(index) = self
            .pending
            .iter()
            .position(|entry| entry.search_id == search_id)
        else {
            return false;
        };
        self.pending.remove(index);
        true
    }

    /// Removes every search that has not been dispatched yet.
    pub(crate) fn clear_pending(&mut self) {
        self.pending.clear();
    }

    /// Queues a search for dispatch when its backend becomes ready.
    ///
    /// Rejects semantically duplicate complete requests and enforces
    /// [`SEARCH_QUEUE_CAP`]; both surface as explicit POST errors, never
    /// silent drops.
    #[cfg(test)]
    pub(crate) fn enqueue(
        &mut self,
        search_id: String,
        request: SearchCreate,
        lane: SearchQueueLane,
        now: Instant,
    ) -> Result<(), SearchEnqueueError> {
        let prepared = self.prepare_enqueue(request, lane, now)?;
        self.commit_enqueue(prepared, search_id);
        Ok(())
    }

    /// Validates an enqueue without making the search runnable.
    ///
    /// A caller that releases the queue lock before [`Self::commit_enqueue`]
    /// must serialize queue producers across the gap. Search creation does so
    /// with the core state lock; the drain may only remove entries meanwhile.
    pub(crate) fn prepare_enqueue(
        &self,
        request: SearchCreate,
        lane: SearchQueueLane,
        now: Instant,
    ) -> Result<PreparedQueuedSearch, SearchEnqueueError> {
        if self.pending.len() >= SEARCH_QUEUE_CAP {
            return Err(SearchEnqueueError::QueueFull);
        }
        let fingerprint = SearchQueueFingerprint::new(&request, lane);
        if self
            .pending
            .iter()
            .any(|entry| entry.fingerprint == fingerprint)
        {
            return Err(SearchEnqueueError::DuplicateQueued);
        }
        Ok(PreparedQueuedSearch {
            request,
            fingerprint,
            lane,
            enqueued_at: now,
        })
    }

    /// Makes a previously validated search visible to the queue drain.
    pub(crate) fn commit_enqueue(&mut self, prepared: PreparedQueuedSearch, search_id: String) {
        self.pending.push_back(QueuedSearch {
            search_id,
            request: prepared.request,
            fingerprint: prepared.fingerprint,
            lane: prepared.lane,
            enqueued_at: prepared.enqueued_at,
            send_attempts: 0,
        });
    }

    /// Claims the single drain-task slot; the caller that receives `true`
    /// must spawn the drain task. Called under the queue lock right after a
    /// successful enqueue so exactly one task runs at a time.
    pub(crate) fn claim_drain_task(&mut self) -> bool {
        if self.drain_task_running {
            return false;
        }
        self.drain_task_running = true;
        true
    }

    /// Releases the drain-task slot when there is nothing left to drive.
    /// Returns `true` when the caller (the drain task) should exit. Checked
    /// under the queue lock so an enqueue racing the exit either sees the slot
    /// still claimed or claims it itself — never both, never neither.
    pub(crate) fn release_drain_task_if_idle(&mut self) -> bool {
        if self.pending.is_empty() && !self.server_in_flight && !self.kad_in_flight {
            self.drain_task_running = false;
            return true;
        }
        false
    }

    /// One drain tick: expire over-age entries, then dispatch at most one
    /// ready search per concrete lane (FIFO order, honoring the single
    /// in-flight search and the drain slot spacing per lane).
    pub(crate) fn tick(
        &mut self,
        now: Instant,
        readiness: SearchBackendReadiness,
    ) -> SearchQueueTick {
        let mut tick = SearchQueueTick::default();

        // Expire first so a stale entry can never consume a dispatch slot.
        let mut index = 0;
        while index < self.pending.len() {
            if now.duration_since(self.pending[index].enqueued_at) > SEARCH_QUEUE_MAX_WAIT {
                if let Some(entry) = self.pending.remove(index) {
                    tick.expired.push(entry);
                }
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.pending.len() {
            let lane = self.pending[index].lane;
            let concrete = match lane {
                SearchQueueLane::Server => self
                    .server_lane_open(now, readiness)
                    .then_some(ConcreteSearchLane::Server),
                SearchQueueLane::Kad => self
                    .kad_lane_open(now, readiness)
                    .then_some(ConcreteSearchLane::Kad),
                // Auto prefers the eD2k server, like resolve_search_network_method.
                SearchQueueLane::Auto => {
                    if self.server_lane_open(now, readiness) {
                        Some(ConcreteSearchLane::Server)
                    } else if self.kad_lane_open(now, readiness) {
                        Some(ConcreteSearchLane::Kad)
                    } else {
                        None
                    }
                }
            };
            let Some(concrete) = concrete else {
                index += 1;
                continue;
            };
            let Some(mut entry) = self.pending.remove(index) else {
                break;
            };
            entry.send_attempts += 1;
            match concrete {
                ConcreteSearchLane::Server => {
                    self.server_in_flight = true;
                    self.last_server_dispatch = Some(now);
                }
                ConcreteSearchLane::Kad => {
                    self.kad_in_flight = true;
                    self.last_kad_dispatch = Some(now);
                }
            }
            tick.dispatches.push(SearchDispatch {
                entry,
                lane: concrete,
            });
            // Don't advance `index`: the removed slot now holds the next entry.
        }

        tick
    }

    /// Marks the concrete lane's in-flight search as finished (any outcome).
    pub(crate) fn finish(&mut self, lane: ConcreteSearchLane) {
        match lane {
            ConcreteSearchLane::Server => self.server_in_flight = false,
            ConcreteSearchLane::Kad => self.kad_in_flight = false,
        }
    }

    /// Puts a dispatched search whose send failed mid-flight (stale handle /
    /// session died before answering) back at the FRONT of the queue for a
    /// bounded retry on a fresh session. Returns `false` (dropping the entry)
    /// when the attempt budget is exhausted — the caller must then fail the
    /// search with an explicit error, never a fake "completed".
    #[must_use]
    pub(crate) fn requeue_for_retry(&mut self, entry: QueuedSearch) -> bool {
        if entry.send_attempts >= SEARCH_QUEUE_MAX_SEND_ATTEMPTS {
            return false;
        }
        // Front, not back: the retried search was first in line; re-appending
        // would let later submissions leapfrog it on every session flap.
        self.pending.push_front(entry);
        true
    }

    fn server_lane_open(&self, now: Instant, readiness: SearchBackendReadiness) -> bool {
        readiness.server
            && !self.server_in_flight
            && slot_elapsed(self.last_server_dispatch, now)
            && !self.dispatched_lane_this_tick(ConcreteSearchLane::Server, now)
    }

    fn kad_lane_open(&self, now: Instant, readiness: SearchBackendReadiness) -> bool {
        readiness.kad
            && !self.kad_in_flight
            && slot_elapsed(self.last_kad_dispatch, now)
            && !self.dispatched_lane_this_tick(ConcreteSearchLane::Kad, now)
    }

    /// A lane that dispatched at `now` already used its slot this tick (the
    /// in-flight flag covers it anyway; this keeps the invariant local).
    fn dispatched_lane_this_tick(&self, lane: ConcreteSearchLane, now: Instant) -> bool {
        match lane {
            ConcreteSearchLane::Server => self.last_server_dispatch == Some(now),
            ConcreteSearchLane::Kad => self.last_kad_dispatch == Some(now),
        }
    }
}

fn slot_elapsed(last_dispatch: Option<Instant>, now: Instant) -> bool {
    last_dispatch.is_none_or(|last| now.duration_since(last) >= SEARCH_QUEUE_DRAIN_SLOT)
}

/// Duplicate detection key for query text. REST already collapses ASCII
/// whitespace; doing it here too keeps direct core callers equivalent.
fn normalized_queue_query(query: &str) -> String {
    query
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn normalized_token(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn normalized_extension(value: &str) -> String {
    value.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn normalized_text_filter(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn nonzero<T>(value: Option<T>) -> Option<T>
where
    T: PartialEq + From<u8>,
{
    value.filter(|candidate| *candidate != T::from(0))
}

#[cfg(test)]
mod tests;
