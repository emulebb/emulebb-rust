use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant as TokioInstant,
};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use emulebb_kad_proto::Ed2kHash;

pub(super) mod source_batch;
use super::packet_handler::CallbackRefusal;
use super::{
    Ed2kFoundSource, Ed2kSearchFile, Ed2kServerSearchObservation, Ed2kServerState,
    Ed2kServerUdpStatusEvidence, OP_CALLBACKREQUEST, OP_GLOBSERVSTATRES, OP_SEARCHREQUEST,
    OfferFilesPublishStats, ResolvedServerEntry, SERVER_TCP_FLAG_LARGEFILES, SearchCriteria,
    ServerSession, ServerSessionPhase, ServerUdpPacket, encode_search_request_with_criteria,
    encode_source_request, is_low_id, send_due_offer_files_advertisement, source_request_opcode,
    supports_tcp_source_size, wait_for_offer_files_settle,
};
use crate::ed2k_transfer::Ed2kSharedCatalog;
use source_batch::SourceBatchAdmission;

type BackgroundKeywordSearchResponse =
    std::result::Result<Ed2kBackgroundKeywordSearchOutcome, BackgroundSearchFailure>;
type BackgroundSourceSearchResponse =
    std::result::Result<Vec<Ed2kFoundSource>, BackgroundSearchFailure>;
type BackgroundSourceBatchSearchResponse = std::result::Result<(), BackgroundSearchFailure>;
type BackgroundCallbackRequestResponse =
    std::result::Result<oneshot::Receiver<()>, BackgroundSearchFailure>;
type BackgroundPublishResponse =
    std::result::Result<OfferFilesPublishStats, BackgroundSearchFailure>;

/// Marker error surfaced by the background-session request wrappers when the
/// request never ran to completion on a live connected server session: the
/// request channel was closed (stale handle after a runtime teardown), the
/// responder was dropped, or the session shut down / rotated / reconnected /
/// lost the connection mid-flight. Callers must treat the search as
/// NOT-ATTEMPTED (e.g. requeue it for a fresh session), never as a
/// completed-empty result - that silent-empty mapping is exactly the failure
/// mode the connection-aware search queue exists to remove. Detect it with
/// `anyhow::Error::downcast_ref::<Ed2kBackgroundSearchInterrupted>()`.
#[derive(Debug)]
pub struct Ed2kBackgroundSearchInterrupted(String);

impl std::fmt::Display for Ed2kBackgroundSearchInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Ed2kBackgroundSearchInterrupted {}

/// Outcome on the connected server. A valid final page can be empty.
/// Partial outcomes retain the pages already emitted as observations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ed2kBackgroundKeywordSearchOutcome {
    Replied(Vec<Ed2kSearchFile>),
    /// No valid page arrived before the original query deadline.
    TimedOut,
    /// At least one page arrived but the next one missed that deadline.
    ContinuationTimedOut(Vec<Ed2kSearchFile>),
    /// The server offered more pages after the last permitted follow-up.
    PageLimitReached(Vec<Ed2kSearchFile>),
}

/// Failure detail carried on the background response channels. `interrupted`
/// separates session-transition failures (the request never completed on a
/// live session; retryable, see [`Ed2kBackgroundSearchInterrupted`]) from a
/// genuine on-session wait that timed out (the server just never answered).
#[derive(Debug, Clone)]
pub(super) struct BackgroundSearchFailure {
    message: String,
    interrupted: bool,
}

impl BackgroundSearchFailure {
    pub(super) fn interrupted(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            interrupted: true,
        }
    }

    pub(super) fn timed_out(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            interrupted: false,
        }
    }

    fn into_anyhow(self) -> anyhow::Error {
        if self.interrupted {
            anyhow::Error::new(Ed2kBackgroundSearchInterrupted(self.message))
        } else {
            anyhow::Error::msg(self.message)
        }
    }
}

fn interrupted_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Ed2kBackgroundSearchInterrupted(message.into()))
}

/// A command submitted to a retired session must never cross a reconnect.
/// Each call takes one sender snapshot before waiting for channel capacity.
#[derive(Clone)]
pub struct Ed2kServerSearchHandle {
    senders: Arc<parking_lot::Mutex<BackgroundCommandSenders>>,
    observation_lane: Arc<tokio::sync::Mutex<()>>,
    pub(crate) probes: Arc<super::probe_admission::ServerProbes>,
}

/// The lane follows the handle across reconnects. If a slow page outlives
/// cancellation or retirement, its remaining observations still have one
/// owner. No later search can accumulate another backlog behind it.
#[derive(Debug)]
pub(super) struct KeywordObservationSink {
    sender: mpsc::Sender<Ed2kServerSearchObservation>,
    _lane: tokio::sync::OwnedMutexGuard<()>,
}

struct BackgroundCommandSenders {
    searches: mpsc::Sender<BackgroundServerSearchRequest>,
    callbacks: mpsc::Sender<BackgroundServerSearchRequest>,
}

impl Ed2kServerSearchHandle {
    fn searches(&self) -> mpsc::Sender<BackgroundServerSearchRequest> {
        self.senders.lock().searches.clone()
    }

    fn callbacks(&self) -> mpsc::Sender<BackgroundServerSearchRequest> {
        self.senders.lock().callbacks.clone()
    }
}

/// Inbox owned by the long-lived ED2K background server task.
pub struct Ed2kServerSearchInbox {
    pub(super) receiver: mpsc::Receiver<BackgroundServerSearchRequest>,
    callbacks: mpsc::Receiver<BackgroundServerSearchRequest>,
    senders: std::sync::Weak<parking_lot::Mutex<BackgroundCommandSenders>>,
    pub(super) probes: Arc<super::probe_admission::ServerProbes>,
}

impl Ed2kServerSearchInbox {
    pub(super) fn idle_for_relogin(&self) -> bool {
        self.receiver.capacity() == self.receiver.max_capacity()
            && self.callbacks.capacity() == self.callbacks.max_capacity()
    }

    /// WHY: the supervisor outlives every physical login. A search waiting
    /// behind another command is already in flight in core, outside its
    /// queue timeout. Close both lanes before waiting for a reconnect so
    /// blocked senders and queued responders all observe this retirement.
    pub(super) async fn retire(&mut self) {
        self.receiver.close();
        self.callbacks.close();
        // A reservation taken just before close can finish its send. Drain
        // through None to include it before acknowledging disconnection.
        while self.receiver.recv().await.is_some() {}
        while self.callbacks.recv().await.is_some() {}
    }

    pub(super) fn reopen(&mut self) {
        if self.receiver.is_closed()
            && let Some(senders) = self.senders.upgrade()
        {
            let (searches, receiver) = mpsc::channel(self.receiver.max_capacity());
            let (callbacks, incoming) = mpsc::channel(self.callbacks.max_capacity());
            self.receiver = receiver;
            self.callbacks = incoming;
            *senders.lock() = BackgroundCommandSenders {
                searches,
                callbacks,
            };
        }
    }

    /// A callback has no search reply. Keep the same socket writer available
    /// to it even when an entire queue of searches is waiting for one page.
    pub(super) async fn recv(
        &mut self,
        allow_search: bool,
    ) -> Option<BackgroundServerSearchRequest> {
        tokio::select! {
            Some(request) = self.callbacks.recv() => Some(request),
            Some(request) = self.receiver.recv(), if allow_search => Some(request),
            // The owner may drop both senders just before setting shutdown.
            // Never spin on a closed inbox while awaiting that final signal.
            else => {
                tokio::time::sleep(Duration::from_millis(250)).await;
                None
            }
        }
    }
}

#[cfg(test)]
impl Ed2kServerSearchInbox {
    /// Confirm one queued callback command without standing up a server socket.
    /// Cross-module producer tests use this to verify that they selected the
    /// live background-session path and retained their admission state after a
    /// definitive send acknowledgement.
    pub(crate) async fn confirm_callback_for_test(&mut self) -> (SocketAddr, u64, u32) {
        let request = self
            .callbacks
            .recv()
            .await
            .expect("background callback command");
        let BackgroundServerSearchRequest::Callback {
            expected_server_endpoint,
            expected_session_generation,
            target,
            started,
            response,
            ..
        } = request
        else {
            panic!("expected background callback command")
        };
        started.send(()).expect("callback dispatch");
        response
            .send(Ok(oneshot::channel().1))
            .expect("callback acknowledgement");
        (
            expected_server_endpoint,
            expected_session_generation,
            target.client_id,
        )
    }
}

/// Provenance for deduplicating opposite transfer directions on one login.
/// Protocol-only callers without an active owner retain independent sends.
#[derive(Debug)]
pub struct Ed2kBackgroundCallbackTarget {
    pub(super) client_id: u32,
    owner: Option<CallbackOwner>,
}

#[derive(Debug)]
enum CallbackOwner {
    Upload {
        hash: [u8; 16],
        tcp: u16,
        cancel: CancellationToken,
    },
    Download {
        transfers: std::sync::Weak<crate::ed2k_transfer::Ed2kTransferRuntime>,
        ticket: crate::ed2k_transfer::Ed2kCallbackTicketId,
    },
}

impl From<u32> for Ed2kBackgroundCallbackTarget {
    fn from(client_id: u32) -> Self {
        Self {
            client_id,
            owner: None,
        }
    }
}

impl Ed2kBackgroundCallbackTarget {
    pub(crate) fn upload(
        client_id: u32,
        hash: Option<[u8; 16]>,
        tcp: u16,
        cancel: &CancellationToken,
    ) -> Self {
        let owner = hash
            .filter(emulebb_metadata::has_usable_peer_user_hash)
            .filter(|_| tcp != 0)
            .map(|hash| CallbackOwner::Upload {
                hash,
                tcp,
                cancel: cancel.clone(),
            });
        Self { client_id, owner }
    }

    /// Reference the live ticket. A receipt for an earlier HELLO can remain
    /// in the server's refusal window after the transfer has already begun.
    pub fn download(
        client_id: u32,
        transfers: &Arc<crate::ed2k_transfer::Ed2kTransferRuntime>,
        ticket: crate::ed2k_transfer::Ed2kCallbackTicketId,
    ) -> Self {
        Self {
            client_id,
            owner: Some(CallbackOwner::Download {
                transfers: Arc::downgrade(transfers),
                ticket,
            }),
        }
    }

    fn needs_dispatch(&self, server: SocketAddr) -> bool {
        match &self.owner {
            Some(CallbackOwner::Download { transfers, ticket }) => {
                transfers.upgrade().is_some_and(|runtime| {
                    runtime.server_callback_needs_dispatch(
                        *ticket,
                        server,
                        self.client_id,
                        Instant::now(),
                    )
                })
            }
            _ => true,
        }
    }

    fn shares_live_peer(&self, other: &Self, server: SocketAddr, now: Instant) -> bool {
        if self.client_id != other.client_id {
            return false;
        }
        let (Some(left), Some(right)) = (&self.owner, &other.owner) else {
            return false;
        };
        match (left, right) {
            (
                CallbackOwner::Upload { hash, tcp, cancel },
                CallbackOwner::Download { transfers, ticket },
            )
            | (
                CallbackOwner::Download { transfers, ticket },
                CallbackOwner::Upload { hash, tcp, cancel },
            ) => {
                !cancel.is_cancelled()
                    && transfers.upgrade().is_some_and(|runtime| {
                        runtime.matches_pending_server_callback(
                            *ticket,
                            server,
                            self.client_id,
                            *tcp,
                            *hash,
                            now,
                        )
                    })
            }
            _ => false,
        }
    }
}

/// Whether a background-session callback command reached the server socket.
#[derive(Debug)]
pub enum Ed2kBackgroundCallbackDispatchOutcome {
    /// The client completed one frame write, possibly shared between a
    /// download and an upload. Only an attributable refusal resolves the receipt.
    Sent { refusal: oneshot::Receiver<()> },
    /// The command was proven not to have reached a server session.
    NotSent { reason: String },
}

/// Bound refusal correlation without limiting callback dispatch. At capacity
/// callers continue to use their ordinary peer connect-back deadlines.
const MAX_TRACKED_CALLBACKS: usize = 64;

/// Correlates `OP_CALLBACK_FAIL` on one physical session.
#[derive(Debug, Default)]
pub(super) struct BackgroundCallbackRequests {
    pending: Vec<PendingCallbackRefusal>,
    untagged_ambiguous_until: Option<TokioInstant>,
    saturated_until: Option<TokioInstant>,
}

#[derive(Debug)]
struct PendingCallbackRefusal {
    target: Ed2kBackgroundCallbackTarget,
    generation: u64,
    deadline: TokioInstant,
    refusal: Option<oneshot::Sender<()>>,
    joined: Option<oneshot::Sender<()>>,
}

impl PendingCallbackRefusal {
    fn notify(&mut self) -> bool {
        let first = self
            .refusal
            .take()
            .is_some_and(|sender| sender.send(()).is_ok());
        let second = self
            .joined
            .take()
            .is_some_and(|sender| sender.send(()).is_ok());
        first || second
    }
}

impl BackgroundCallbackRequests {
    pub(super) fn idle_for_relogin(&self, now: TokioInstant) -> bool {
        self.saturated_until.is_none_or(|until| until <= now)
            && self
                .untagged_ambiguous_until
                .is_none_or(|until| until <= now)
            && self.pending.iter().all(|request| request.deadline <= now)
    }

    fn expire(&mut self, now: TokioInstant) {
        self.pending.retain(|entry| entry.deadline > now);
        if self
            .untagged_ambiguous_until
            .is_some_and(|until| until <= now)
        {
            self.untagged_ambiguous_until = None;
        }
        if self.saturated_until.is_some_and(|until| until <= now) {
            self.saturated_until = None;
        }
    }

    /// Join only a confirmed send on this exact login. The two owners
    /// keep separate deadlines and each gets its own attributable refusal.
    fn join(
        &mut self,
        target: &Ed2kBackgroundCallbackTarget,
        endpoint: SocketAddr,
        generation: u64,
        deadline: TokioInstant,
        now: TokioInstant,
    ) -> Option<oneshot::Receiver<()>> {
        self.expire(now);
        let sent = self.pending.iter_mut().find(|entry| {
            entry.generation == generation
                && entry.joined.is_none()
                && entry.refusal.as_ref().is_some_and(|tx| !tx.is_closed())
                && entry
                    .target
                    .shares_live_peer(target, endpoint, now.into_std())
        })?;
        let (notify, refusal) = oneshot::channel();
        sent.joined = Some(notify);
        sent.deadline = sent.deadline.max(deadline);
        // Extending an existing physical request cannot resolve uncertainty
        // about another write, even after the first owner stops waiting.
        if let Some(until) = &mut self.untagged_ambiguous_until {
            *until = (*until).max(sent.deadline);
        }
        Some(refusal)
    }

    fn record(
        &mut self,
        target: Ed2kBackgroundCallbackTarget,
        generation: u64,
        deadline: TokioInstant,
        refusal: oneshot::Sender<()>,
        now: TokioInstant,
    ) {
        self.expire(now);
        if let Some(until) = &mut self.saturated_until {
            *until = (*until).max(deadline);
            return;
        }

        // WHY: an empty reply can belong to either overlapping request, even
        // after one deadline passes or a caller stops waiting.
        let pending_until = self.pending.iter().map(|entry| entry.deadline).max();
        if let Some(until) = pending_until.max(self.untagged_ambiguous_until) {
            self.untagged_ambiguous_until = Some(until.max(deadline));
        }
        if let Some(existing) = self
            .pending
            .iter_mut()
            .find(|entry| entry.target.client_id == target.client_id)
        {
            // A target ID alone cannot separate two attempts to the same peer.
            existing.deadline = existing.deadline.max(deadline);
            existing.refusal = None;
            existing.joined = None;
            return;
        }
        if self.pending.len() == MAX_TRACKED_CALLBACKS {
            // WHY: a refusal for an untracked request could collide with a
            // later request. Resume attribution after this whole window.
            self.saturated_until = self.untagged_ambiguous_until;
            self.pending.clear();
            return;
        }
        self.pending.push(PendingCallbackRefusal {
            target,
            generation,
            joined: None,
            deadline,
            refusal: Some(refusal),
        });
    }

    pub(super) fn refuse(&mut self, refusal: CallbackRefusal, now: TokioInstant) -> bool {
        self.expire(now);
        match refusal {
            CallbackRefusal::Untagged
                if self.untagged_ambiguous_until.is_none() && self.pending.len() == 1 =>
            {
                self.pending.pop().is_some_and(|mut entry| entry.notify())
            }
            CallbackRefusal::Untagged => false,
            CallbackRefusal::Target(client_id) => self
                .pending
                .iter_mut()
                .find(|entry| entry.target.client_id == client_id)
                // Keep the target through its deadline to guard an early retry.
                .is_some_and(PendingCallbackRefusal::notify),
        }
    }
}

/// One file included in a connected-server TCP source-search frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ed2kServerSourceBatchTarget {
    pub file_hash: Ed2kHash,
    pub file_size: u64,
}

/// One decoded connected-server source reply plus the immutable session
/// provenance needed to prove where the sources came from after core applies
/// them to its live source registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ed2kServerSourceSearchResult {
    pub server_endpoint: SocketAddr,
    pub trace_id: u64,
    pub transport_mode: &'static str,
    pub response_opcode: u8,
    pub sources: Vec<Ed2kFoundSource>,
}

/// Record each possible write and each validated reply as it happens. The
/// caller owns this evidence even if a subsequent session read fails.
#[derive(Debug)]
pub(super) enum SourceBatchProgress {
    Writing(Ed2kHash),
    Replied(Ed2kHash, Ed2kServerSourceSearchResult),
}

#[derive(Debug)]
pub(super) enum BackgroundServerSearchRequest {
    Keyword {
        query: String,
        criteria: Box<SearchCriteria>,
        timeout: Duration,
        cancel: CancellationToken,
        result_sink: Option<std::sync::Weak<KeywordObservationSink>>,
        response: oneshot::Sender<BackgroundKeywordSearchResponse>,
    },
    Source {
        file_hash: Ed2kHash,
        file_size: u64,
        timeout: Duration,
        response: oneshot::Sender<BackgroundSourceSearchResponse>,
    },
    SourceBatch {
        targets: Vec<Ed2kServerSourceBatchTarget>,
        admission: SourceBatchAdmission,
        cancel: CancellationToken,
        timeout: Duration,
        progress: mpsc::Sender<SourceBatchProgress>,
        response: oneshot::Sender<BackgroundSourceBatchSearchResponse>,
    },
    Callback {
        expected_server_endpoint: SocketAddr,
        expected_session_generation: u64,
        target: Ed2kBackgroundCallbackTarget,
        deadline: TokioInstant,
        cancel: CancellationToken,
        started: oneshot::Sender<()>,
        response: oneshot::Sender<BackgroundCallbackRequestResponse>,
    },
    Publish {
        response: oneshot::Sender<BackgroundPublishResponse>,
    },
}

impl BackgroundServerSearchRequest {
    pub(super) fn keyword_cancel(&self) -> Option<&CancellationToken> {
        match self {
            Self::Keyword { cancel, .. } => Some(cancel),
            _ => None,
        }
    }
}

pub(super) struct BackgroundServerSearchContext<'a> {
    pub(super) server: &'a ResolvedServerEntry,
    pub(super) pending_deadline: Option<TokioInstant>,
    pub(super) connect_options: u8,
    pub(super) shared_catalog: &'a Ed2kSharedCatalog,
    pub(super) bind_ip: Ipv4Addr,
    pub(super) tcp_port: u16,
}

#[derive(Debug)]
pub(super) enum PendingBackgroundServerSearch {
    Keyword {
        query: String,
        deadline: TokioInstant,
        results: Vec<Ed2kSearchFile>,
        page_count: u32,
        cancel: CancellationToken,
        result_sink: Option<Arc<KeywordObservationSink>>,
        response: oneshot::Sender<BackgroundKeywordSearchResponse>,
    },
    Source {
        file_hash: Ed2kHash,
        deadline: TokioInstant,
        response: oneshot::Sender<BackgroundSourceSearchResponse>,
    },
    SourceBatch {
        pending_hashes: HashSet<Ed2kHash>,
        deadline: TokioInstant,
        progress: mpsc::Sender<SourceBatchProgress>,
        response: oneshot::Sender<BackgroundSourceBatchSearchResponse>,
    },
}

impl PendingBackgroundServerSearch {
    pub(super) fn deadline(&self) -> TokioInstant {
        match self {
            Self::Keyword { deadline, .. }
            | Self::Source { deadline, .. }
            | Self::SourceBatch { deadline, .. } => *deadline,
        }
    }
}

use PendingBackgroundServerSearch::{Keyword, Source};

/// Creates a bounded request channel for background-session ED2K server searches.
#[must_use]
pub fn new_ed2k_server_search_channel(
    capacity: usize,
) -> (Ed2kServerSearchHandle, Ed2kServerSearchInbox) {
    let (searches, receiver) = mpsc::channel(capacity.max(1));
    let (callbacks, incoming) = mpsc::channel(capacity.max(1));
    let senders = Arc::new(parking_lot::Mutex::new(BackgroundCommandSenders {
        searches,
        callbacks,
    }));
    // One pair per P2P runtime. Reopening the session's command lanes
    // must keep the same listener, while a runtime replacement cannot.
    let probes = Arc::default();
    (
        Ed2kServerSearchHandle {
            senders: Arc::clone(&senders),
            observation_lane: Arc::default(),
            probes: Arc::clone(&probes),
        },
        Ed2kServerSearchInbox {
            receiver,
            callbacks: incoming,
            senders: Arc::downgrade(&senders),
            probes,
        },
    )
}

/// Requests a keyword search on the already-connected ED2K background session.
///
/// This keeps active jobs on the same server TCP session shape as the oracle
/// whenever that long-lived session is healthy.
pub async fn search_keyword_via_background_session(
    handle: &Ed2kServerSearchHandle,
    query: &str,
    criteria: SearchCriteria,
    timeout: Duration,
    cancel: &CancellationToken,
    result_sink: Option<mpsc::Sender<Ed2kServerSearchObservation>>,
) -> Result<Ed2kBackgroundKeywordSearchOutcome> {
    if cancel.is_cancelled() {
        return Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new()));
    }
    // Snapshot the command lane before awaiting local capacity. A queued
    // request must never cross a session replacement.
    let sender = handle.searches();
    let result_sink = if let Some(output) = result_sink {
        let lane = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new()));
            }
            () = sender.closed() => {
                return Err(interrupted_error("ED2K background search channel is closed"));
            }
            lane = Arc::clone(&handle.observation_lane).lock_owned() => lane,
        };
        Some(Arc::new(KeywordObservationSink {
            sender: output,
            _lane: lane,
        }))
    } else {
        None
    };
    let (response, receive_response) = oneshot::channel();
    let request = BackgroundServerSearchRequest::Keyword {
        query: query.to_string(),
        criteria: Box::new(criteria),
        timeout,
        cancel: cancel.clone(),
        result_sink: result_sink.as_ref().map(Arc::downgrade),
        response,
    };
    // WHY: queued cancelled requests must not keep a result stream open while
    // disconnected. Only an executing decoder upgrades the weak channel handle.
    let _result_sink = result_sink;
    tokio::select! {
        _ = cancel.cancelled() => {
            return Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new()));
        }
        sent = sender.send(request) => {
            // WHY: a failed send means the background runtime is gone (stale
            // handle) - the search never reached any session, so it must be
            // retryable-interrupted, not a terminal search failure.
            sent.map_err(|_| interrupted_error("ED2K background search channel is closed"))?;
        }
    }

    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())),
        response = receive_response => {
            // WHY: the connected session owns the on-wire deadline, starting
            // only after dispatch. A wrapper timeout here would consume queue
            // and offer-settlement time and race the authoritative deadline.
            let response = response
                .map_err(|_| interrupted_error("ED2K background search responder dropped"))?;
            response.map_err(BackgroundSearchFailure::into_anyhow)
        }
    }
}

/// Requests a source search on the already-connected ED2K background session.
///
/// This keeps active source lookups on the same server TCP session shape as the
/// oracle whenever that long-lived session is healthy.
pub async fn search_source_via_background_session(
    handle: &Ed2kServerSearchHandle,
    file_hash: Ed2kHash,
    file_size: u64,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<Ed2kFoundSource>> {
    let (response, receive_response) = oneshot::channel();
    handle
        .searches()
        .send(BackgroundServerSearchRequest::Source {
            file_hash,
            file_size,
            timeout,
            response,
        })
        .await
        .context("ED2K background search channel is closed")?;

    tokio::select! {
        _ = cancel.cancelled() => Ok(Vec::new()),
        response = receive_response => {
            let response = response.context("ED2K background source responder dropped")?;
            response.map_err(BackgroundSearchFailure::into_anyhow)
        }
    }
}

/// Requests an ED2K server callback for a LowID peer on the current
/// background server session.
pub async fn request_callback_via_background_session(
    handle: &Ed2kServerSearchHandle,
    expected_server_endpoint: SocketAddr,
    expected_session_generation: u64,
    target: impl Into<Ed2kBackgroundCallbackTarget>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Ed2kBackgroundCallbackDispatchOutcome> {
    let target = target.into();
    let client_id = target.client_id;
    if client_id == 0 || !is_low_id(client_id) {
        return Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent {
            reason: format!(
                "ED2K background callback target must be a non-zero LowID, got {client_id}"
            ),
        });
    }
    if cancel.is_cancelled() {
        return Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent {
            reason: "ED2K background callback cancelled before queueing".to_string(),
        });
    }
    let now = Instant::now();
    if deadline <= now {
        return Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent {
            reason: "ED2K background callback ticket expired before queueing".to_string(),
        });
    }
    let wait_budget = deadline.saturating_duration_since(now);
    let deadline = TokioInstant::from_std(deadline);
    let (response, receive_response) = oneshot::channel();
    let (started, mut dispatch) = oneshot::channel();
    let request = BackgroundServerSearchRequest::Callback {
        started,
        expected_server_endpoint,
        expected_session_generation,
        target,
        deadline,
        cancel: cancel.clone(),
        response,
    };
    let callbacks = handle.callbacks();
    let sent = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent {
                reason: "ED2K background callback cancelled before queueing".to_string(),
            });
        }
        _ = tokio::time::sleep_until(deadline) => {
            return Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent {
                reason: format!(
                    "ED2K background callback timed out before queueing after {wait_budget:?}"
                ),
            });
        }
        sent = callbacks.send(request) => sent,
    };
    if sent.is_err() {
        return Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent {
            reason: "ED2K background callback channel is closed".to_string(),
        });
    }

    let reason = tokio::select! {
        biased;
        response = receive_response => match response {
            Ok(Ok(refusal)) => return Ok(Ed2kBackgroundCallbackDispatchOutcome::Sent { refusal }),
            Ok(Err(failure)) if failure.interrupted => {
                return Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent { reason: failure.message });
            }
            Ok(Err(failure)) => return Err(failure.into_anyhow()),
            Err(_) => "ED2K background callback responder dropped".to_string(),
        },
        _ = cancel.cancelled() => "ED2K background callback cancelled after queueing".to_string(),
        _ = tokio::time::sleep_until(deadline) => {
            format!("timed out waiting for ED2K background callback response after {wait_budget:?}")
        }
    };
    // WHY: closing the one-shot prevents a later writer from starting. A send
    // that won the race remains observable, so only a possible write spends
    // the caller's cooldown when the final acknowledgement is unavailable.
    dispatch.close();
    if dispatch.try_recv().is_ok() {
        anyhow::bail!("{reason}; delivery status is unknown");
    }
    Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent { reason })
}

/// Requests an immediate offer-files refresh on the connected ED2K server session.
pub async fn publish_shared_catalog_via_background_session(
    handle: &Ed2kServerSearchHandle,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<OfferFilesPublishStats> {
    let (response, receive_response) = oneshot::channel();
    handle
        .searches()
        .send(BackgroundServerSearchRequest::Publish { response })
        .await
        .context("ED2K background publish channel is closed")?;

    tokio::select! {
        _ = cancel.cancelled() => Ok(OfferFilesPublishStats {
            wrapped: true,
            skipped_duplicate_batch: true,
            ..OfferFilesPublishStats::default()
        }),
        result = tokio::time::timeout(timeout, receive_response) => {
            let response = result
                .with_context(|| format!("timed out waiting for ED2K background publish response after {timeout:?}"))?
                .context("ED2K background publish responder dropped")?;
            response.map_err(BackgroundSearchFailure::into_anyhow)
        }
    }
}

// Only status probes use this socket. TCP search state belongs to the
// command stream and global UDP searches have separate sockets.
pub(super) fn handle_background_udp_packet(
    server: &mut ResolvedServerEntry,
    packet: &ServerUdpPacket,
    state: &mut Ed2kServerState,
    server_status_challenge: &mut Option<u32>,
    public_client_id: Option<u32>,
    status_ping_ms: u32,
    server_list_events: Option<&super::Ed2kServerListEventSender>,
) {
    if packet.opcode != OP_GLOBSERVSTATRES || packet.evidence.peer().ip() != IpAddr::V4(server.ip) {
        return;
    }
    // eMule discards a status reply whose echoed challenge does not match
    // the one we issued (replay/unsolicited guard, `UDPSocket.cpp`).
    let Some(expected) = *server_status_challenge else {
        return;
    };
    let Some(status) = super::server_status::decode_server_status_response(
        &packet.payload,
        expected,
        server.entry.port,
    ) else {
        return;
    };
    *server_status_challenge = None;
    let udp_key_ip = if status.udp_key == 0 {
        0
    } else {
        public_client_id.unwrap_or_default()
    };
    server.entry.soft_files = status.soft_files;
    server.entry.hard_files = status.hard_files;
    server.entry.udp_flags = status.udp_flags;
    server.entry.udp_key = status.udp_key;
    server.entry.udp_key_ip = udp_key_ip;
    if let Some(port) = status.obfuscation_port_tcp {
        server.entry.obfuscation_port_tcp = port;
    }
    server.entry.obfuscation_port_udp = status.obfuscation_port_udp;
    state.server_users = Some(status.users);
    state.server_files = Some(status.files);
    state.server_max_users = Some(status.max_users);
    state.server_low_id_users = Some(status.low_id_users);
    state.server_ping_ms = Some(status_ping_ms);
    state.server_soft_files = Some(status.soft_files);
    state.server_hard_files = Some(status.hard_files);
    state.server_udp_flags = Some(status.udp_flags);
    if let Some(port) = status.obfuscation_port_tcp {
        state.server_obfuscation_port_tcp = (port != 0).then_some(port);
    }
    state.server_obfuscation_port_udp =
        (status.obfuscation_port_udp != 0).then_some(status.obfuscation_port_udp);
    state.server_udp_key = (status.udp_key != 0).then_some(status.udp_key);
    state.server_udp_key_ip = (udp_key_ip != 0).then_some(udp_key_ip);
    if let Some(sender) = server_list_events {
        let _ = sender.send(super::Ed2kServerListEvent::StatusUpdated {
            endpoint: server.entry.base_endpoint_text(),
            udp_evidence: Some(Ed2kServerUdpStatusEvidence::new(
                packet.evidence,
                status.challenge,
            )),
            users: status.users,
            files: status.files,
            max_users: status.max_users,
            low_id_users: status.low_id_users,
            ping_ms: status_ping_ms,
            soft_files: status.soft_files,
            hard_files: status.hard_files,
            udp_flags: status.udp_flags,
            udp_key: status.udp_key,
            udp_key_ip,
            obfuscation_port_tcp: status.obfuscation_port_tcp,
            obfuscation_port_udp: status.obfuscation_port_udp,
        });
    }
    tracing::debug!(
        "ED2K server UDP status from {} users={} files={} udp_flags=0x{:08X} udp_key_present={} udp_key_ip=0x{:08X} obf_tcp={} obf_udp={}",
        packet.evidence.peer(),
        status.users,
        status.files,
        status.udp_flags,
        status.udp_key != 0,
        udp_key_ip,
        status.obfuscation_port_tcp.unwrap_or_default(),
        status.obfuscation_port_udp,
    );
}

pub(super) fn fail_background_search_request(
    request: &mut Option<BackgroundServerSearchRequest>,
    failure: &BackgroundSearchFailure,
) {
    if let Some(request) = request.take() {
        match request {
            BackgroundServerSearchRequest::Keyword { response, .. } => {
                let _ = response.send(Err(failure.clone()));
            }
            BackgroundServerSearchRequest::Source { response, .. } => {
                let _ = response.send(Err(failure.clone()));
            }
            BackgroundServerSearchRequest::SourceBatch { response, .. } => {
                let _ = response.send(Err(failure.clone()));
            }
            BackgroundServerSearchRequest::Callback { response, .. } => {
                let _ = response.send(Err(failure.clone()));
            }
            BackgroundServerSearchRequest::Publish { response } => {
                let _ = response.send(Err(failure.clone()));
            }
        }
    }
}

pub(super) fn fail_pending_background_search(
    request: &mut Option<PendingBackgroundServerSearch>,
    failure: &BackgroundSearchFailure,
) {
    if let Some(request) = request.take() {
        match request {
            Keyword {
                response,
                results,
                page_count,
                ..
            } => {
                if failure.interrupted {
                    let _ = response.send(Err(failure.clone()));
                } else if page_count > 0 {
                    let _ = response.send(Ok(
                        Ed2kBackgroundKeywordSearchOutcome::ContinuationTimedOut(results),
                    ));
                } else {
                    let _ = response.send(Ok(Ed2kBackgroundKeywordSearchOutcome::TimedOut));
                }
            }
            Source { response, .. } => {
                let _ = response.send(Err(failure.clone()));
            }
            PendingBackgroundServerSearch::SourceBatch { response, .. } => {
                let _ = response.send(if failure.interrupted {
                    Err(failure.clone())
                } else {
                    Ok(())
                });
            }
        }
    }
}

fn callback_dispatch_stopped(cancel: &CancellationToken, deadline: TokioInstant) -> bool {
    cancel.is_cancelled() || TokioInstant::now() >= deadline
}

fn stop_callback_before_dispatch(
    cancel: &CancellationToken,
    deadline: TokioInstant,
    response: oneshot::Sender<BackgroundCallbackRequestResponse>,
    stage: &str,
) -> Option<oneshot::Sender<BackgroundCallbackRequestResponse>> {
    if !callback_dispatch_stopped(cancel, deadline) {
        return Some(response);
    }
    let reason = if cancel.is_cancelled() {
        format!("ED2K background callback cancelled {stage}")
    } else {
        format!("ED2K background callback expired {stage}")
    };
    let _ = response.send(Err(BackgroundSearchFailure::interrupted(reason)));
    None
}

async fn start_background_keyword_search(
    session: &mut ServerSession,
    query: String,
    criteria: &SearchCriteria,
    timeout: Duration,
    cancel: CancellationToken,
    result_sink: Option<std::sync::Weak<KeywordObservationSink>>,
    response: oneshot::Sender<BackgroundKeywordSearchResponse>,
) -> Result<Option<PendingBackgroundServerSearch>> {
    if cancel.is_cancelled() {
        let _ = response.send(Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())));
        return Ok(None);
    }
    let result_sink = result_sink.and_then(|sink| sink.upgrade());
    let supports_64bit = session.server_flags.unwrap_or_default() & SERVER_TCP_FLAG_LARGEFILES != 0;
    // WHY: legacy servers do not understand the 64-bit numeric search
    // node. Stock eMule saturates oversized terms to UINT32_MAX for
    // those peers instead of emitting an unsupported wire type.
    let search_payload = match encode_search_request_with_criteria(&query, criteria, supports_64bit)
    {
        Ok(payload) => payload,
        Err(error) => {
            // A malformed query will fail on every server. Return
            // its actual error and leave the healthy stream alone.
            let _ = response.send(Err(BackgroundSearchFailure {
                message: error.to_string(),
                interrupted: false,
            }));
            return Ok(None);
        }
    };
    if search_payload.is_empty() {
        let _ = response.send(Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(Vec::new())));
        return Ok(None);
    }
    wait_for_offer_files_settle(session).await;
    if cancel.is_cancelled() || response.is_closed() {
        return Ok(None);
    }
    session.set_phase(
        ServerSessionPhase::SearchActive,
        format!("dispatching background keyword search query={query:?}"),
    );
    session
        .send_packet(OP_SEARCHREQUEST, &search_payload)
        .await?;
    debug!(
        endpoint = %session.endpoint,
        trace_id = %session.trace_id,
        role = %session.trace_role,
        "sent ED2K background keyword search"
    );
    Ok(Some(Keyword {
        query,
        deadline: TokioInstant::now() + timeout,
        results: Vec::new(),
        page_count: 0,
        cancel,
        result_sink,
        response,
    }))
}

pub(super) async fn start_background_server_search(
    session: &mut ServerSession,
    context: BackgroundServerSearchContext<'_>,
    request: BackgroundServerSearchRequest,
) -> Result<Option<PendingBackgroundServerSearch>> {
    match request {
        BackgroundServerSearchRequest::Keyword {
            query,
            criteria,
            timeout,
            cancel,
            result_sink,
            response,
        } => {
            start_background_keyword_search(
                session,
                query,
                &criteria,
                timeout,
                cancel,
                result_sink,
                response,
            )
            .await
        }
        BackgroundServerSearchRequest::Source {
            file_hash,
            file_size,
            timeout,
            response,
        } => {
            if !supports_tcp_source_size(session.server_flags, file_size) {
                let _ = response.send(Ok(Vec::new()));
                return Ok(None);
            }
            wait_for_offer_files_settle(session).await;
            session.set_phase(
                ServerSessionPhase::SearchActive,
                format!("dispatching background source search file_hash={file_hash}"),
            );
            let source_request = encode_source_request(file_hash, file_size);
            let opcode = source_request_opcode(context.connect_options, session.server_flags);
            session.send_packet(opcode, &source_request).await?;
            debug!(
                "sent ED2K background source search file_hash={} endpoint={} trace_id={} role={} opcode=0x{:02X}",
                file_hash, session.endpoint, session.trace_id, session.trace_role, opcode
            );
            Ok(Some(Source {
                file_hash,
                deadline: TokioInstant::now() + timeout,
                response,
            }))
        }
        BackgroundServerSearchRequest::SourceBatch {
            targets,
            admission,
            cancel,
            timeout,
            progress,
            response,
        } => {
            if progress.is_closed()
                || cancel.is_cancelled()
                || !targets.iter().any(|target| {
                    supports_tcp_source_size(session.server_flags, target.file_size)
                        && admission.permits(session.trace_id, target)
                })
            {
                let _ = response.send(Ok(()));
                return Ok(None);
            }
            wait_for_offer_files_settle(session).await;
            session.set_phase(
                ServerSessionPhase::SearchActive,
                format!(
                    "dispatching background source batch target_count={}",
                    targets.len()
                ),
            );
            let (opcode, pending_hashes) = send_source_request_batch(
                session,
                &targets,
                context.connect_options,
                &progress,
                &admission,
                &cancel,
            )
            .await?;
            if pending_hashes.is_empty() || progress.is_closed() {
                let _ = response.send(Ok(()));
                return Ok(None);
            }
            debug!(
                "sent ED2K background source batch endpoint={} trace_id={} role={} opcode=0x{:02X} target_count={}",
                session.endpoint,
                session.trace_id,
                session.trace_role,
                opcode,
                pending_hashes.len()
            );
            Ok(Some(PendingBackgroundServerSearch::SourceBatch {
                pending_hashes,
                deadline: TokioInstant::now() + timeout,
                progress,
                response,
            }))
        }
        BackgroundServerSearchRequest::Callback {
            expected_server_endpoint,
            expected_session_generation,
            target,
            deadline,
            cancel,
            started,
            response,
        } => {
            let client_id = target.client_id;
            let Some(response) = stop_callback_before_dispatch(
                &cancel,
                deadline,
                response,
                "before offer-files settlement",
            ) else {
                return Ok(None);
            };
            wait_for_offer_files_settle(session).await;
            let Some(response) = stop_callback_before_dispatch(
                &cancel,
                deadline,
                response,
                "while waiting for offer-files settlement",
            ) else {
                return Ok(None);
            };
            let live_route = {
                let state = session.state.read().await;
                (state.connected && state.tcp_firewalled() == Some(false)).then_some((
                    state.endpoint,
                    state.session_generation,
                    state.client_id,
                ))
            };
            let route_matches = context.server.base_endpoint() == expected_server_endpoint
                && matches!(
                    live_route,
                    Some((Some(endpoint), generation, Some(our_client_id)))
                        if endpoint == expected_server_endpoint
                            && generation == expected_session_generation
                            && !is_low_id(our_client_id)
                );
            if !route_matches {
                let _ = response.send(Err(BackgroundSearchFailure::interrupted(format!(
                    "ED2K background callback expected server {expected_server_endpoint} generation {expected_session_generation}, but live route is {live_route:?}"
                ))));
                return Ok(None);
            }
            let Some(response) = stop_callback_before_dispatch(
                &cancel,
                deadline,
                response,
                "during session validation",
            ) else {
                return Ok(None);
            };
            let write_deadline = context
                .pending_deadline
                .map_or(deadline, |pending| pending.min(deadline));
            if TokioInstant::now() >= write_deadline
                || session
                    .write_budget
                    .as_ref()
                    .is_some_and(|(retired, _)| retired.is_cancelled())
                || !target.needs_dispatch(expected_server_endpoint)
                || started.send(()).is_err()
            {
                return Ok(None);
            }
            if let Some(refusal) = session.callback_requests.join(
                &target,
                expected_server_endpoint,
                expected_session_generation,
                deadline,
                TokioInstant::now(),
            ) {
                debug!(
                    "shared confirmed ED2K callback client_id={client_id} endpoint={} generation={expected_session_generation}",
                    session.endpoint
                );
                let _ = response.send(Ok(refusal));
                return Ok(None);
            }
            session.set_phase(
                ServerSessionPhase::SearchActive,
                format!("dispatching background callback request client_id={client_id}"),
            );
            session
                .send_packet_with_ticket(
                    OP_CALLBACKREQUEST,
                    &client_id.to_le_bytes(),
                    Some((write_deadline, &cancel)),
                )
                .await?;
            debug!(
                "sent ED2K background callback request client_id={} endpoint={} trace_id={} role={}",
                client_id, session.endpoint, session.trace_id, session.trace_role
            );
            let (refuse, refusal) = oneshot::channel();
            session.callback_requests.record(
                target,
                expected_session_generation,
                deadline,
                refuse,
                TokioInstant::now(),
            );
            let _ = response.send(Ok(refusal));
            Ok(None)
        }
        BackgroundServerSearchRequest::Publish { response } => {
            session.request_offer_files_publish();
            let stats = send_due_offer_files_advertisement(
                session,
                context.shared_catalog,
                context.bind_ip,
                context.tcp_port,
            )
            .await?
            .unwrap_or_else(|| {
                super::startup::deferred_offer_files_stats(
                    session,
                    session.offer_files_catalog_cursor,
                )
            });
            let _ = response.send(Ok(stats));
            Ok(None)
        }
    }
}

pub(super) async fn send_source_request_batch(
    session: &mut ServerSession,
    targets: &[Ed2kServerSourceBatchTarget],
    connect_options: u8,
    progress: &mpsc::Sender<SourceBatchProgress>,
    admission: &SourceBatchAdmission,
    cancel: &CancellationToken,
) -> Result<(u8, HashSet<Ed2kHash>)> {
    let opcode = source_request_opcode(connect_options, session.server_flags);
    let server_flags = session.server_flags;
    let mut pending_hashes = HashSet::with_capacity(targets.len());
    for target in targets
        .iter()
        .filter(|target| supports_tcp_source_size(server_flags, target.file_size))
    {
        // WHY: OP_GETSOURCES and OP_GETSOURCES_OBFU define exactly one file
        // record per ED2K frame. Concatenating several records into one payload
        // makes only the first request independently decodable by stock servers.
        let payload = encode_source_request(target.file_hash, target.file_size);
        // The caller can revoke the unsent suffix by closing this channel.
        // Once marked, even a partial write retains the target's cooldown.
        if !admission.permits(session.trace_id, target) {
            continue;
        }
        if cancel.is_cancelled()
            || session
                .write_budget
                .as_ref()
                .is_some_and(|(retired, _)| retired.is_cancelled())
            || progress
                .try_send(SourceBatchProgress::Writing(target.file_hash))
                .is_err()
        {
            break;
        }
        session.send_packet(opcode, &payload).await?;
        pending_hashes.insert(target.file_hash);
    }
    Ok((opcode, pending_hashes))
}

pub(super) fn log_search_result_page(endpoint: SocketAddr, results: &[Ed2kSearchFile]) {
    debug!(
        %endpoint,
        result_count = results.len(),
        "received ED2K search result page"
    );
}

/// Send ready rows inline. When the bounded consumer fills, only the unsent
/// suffix moves to a single drain. The sink owns the observation lane until
/// the last row has been forwarded, including after caller cancellation.
pub(super) fn emit_keyword_observations(
    sink: Option<&Arc<KeywordObservationSink>>,
    server_endpoint: SocketAddr,
    files: &[Ed2kSearchFile],
) -> Option<tokio::task::JoinHandle<()>> {
    let sink = sink?;
    for (index, file) in files.iter().enumerate() {
        match sink.sender.try_reserve() {
            Ok(permit) => permit.send(Ed2kServerSearchObservation {
                server_endpoint,
                file: file.clone(),
            }),
            Err(mpsc::error::TrySendError::Closed(())) => {
                tracing::warn!(%server_endpoint, remaining = files.len() - index, "ED2K search observation consumer closed");
                break;
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                let output = Arc::clone(sink);
                let suffix = files[index..].to_vec();
                return Some(tokio::spawn(async move {
                    let mut rows = suffix.into_iter();
                    while let Some(file) = rows.next() {
                        if output
                            .sender
                            .send(Ed2kServerSearchObservation {
                                server_endpoint,
                                file,
                            })
                            .await
                            .is_err()
                        {
                            tracing::warn!(%server_endpoint, remaining = rows.len() + 1, "ED2K search observation consumer closed");
                            break;
                        }
                    }
                }));
            }
        }
    }
    None
}

#[cfg(test)]
mod callback_dispatch_tests {
    use super::*;

    fn expected_server_endpoint() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661))
    }

    #[tokio::test]
    async fn invalid_callback_target_is_known_not_sent_before_queueing() {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        for client_id in [0, u32::from_le_bytes([198, 51, 100, 7])] {
            let outcome = request_callback_via_background_session(
                &handle,
                expected_server_endpoint(),
                1,
                client_id,
                Instant::now() + Duration::from_secs(1),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            assert!(matches!(
                outcome,
                Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
            ));
            assert!(inbox.callbacks.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn cancelled_before_queueing_is_known_not_sent() {
        let (handle, _inbox) = new_ed2k_server_search_channel(1);
        let cancel = CancellationToken::new();
        cancel.cancel();

        let outcome = request_callback_via_background_session(
            &handle,
            expected_server_endpoint(),
            1,
            0x1234,
            Instant::now() + Duration::from_secs(1),
            &cancel,
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
        ));
    }

    #[tokio::test]
    async fn closed_channel_is_known_not_sent() {
        let (handle, inbox) = new_ed2k_server_search_channel(1);
        drop(inbox);

        let outcome = request_callback_via_background_session(
            &handle,
            expected_server_endpoint(),
            1,
            0x1234,
            Instant::now() + Duration::from_secs(1),
            &CancellationToken::new(),
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
        ));
    }

    #[tokio::test]
    async fn timeout_before_queueing_is_known_not_sent() {
        let (handle, _inbox) = new_ed2k_server_search_channel(1);
        let (response, _receive_response) = oneshot::channel();
        handle
            .callbacks()
            .send(BackgroundServerSearchRequest::Callback {
                started: oneshot::channel().0,
                expected_server_endpoint: expected_server_endpoint(),
                expected_session_generation: 1,
                target: 0x1111u32.into(),
                deadline: TokioInstant::now() + Duration::from_secs(1),
                cancel: CancellationToken::new(),
                response,
            })
            .await
            .unwrap();

        let outcome = request_callback_via_background_session(
            &handle,
            expected_server_endpoint(),
            1,
            0x2222,
            Instant::now() + Duration::from_millis(10),
            &CancellationToken::new(),
        )
        .await
        .unwrap();

        assert!(matches!(
            outcome,
            Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
        ));
    }

    #[tokio::test]
    async fn connected_worker_confirms_sent_callback() {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        let task = tokio::spawn(async move {
            request_callback_via_background_session(
                &handle,
                expected_server_endpoint(),
                1,
                0x1234,
                Instant::now() + Duration::from_secs(1),
                &CancellationToken::new(),
            )
            .await
        });
        let request = inbox.callbacks.recv().await.unwrap();
        let BackgroundServerSearchRequest::Callback {
            response, started, ..
        } = request
        else {
            panic!("expected callback command")
        };
        started.send(()).unwrap();
        response.send(Ok(oneshot::channel().1)).unwrap();

        assert!(matches!(
            task.await.unwrap().unwrap(),
            Ed2kBackgroundCallbackDispatchOutcome::Sent { .. }
        ));
    }

    #[test]
    fn background_callback_refusal_preserves_ambiguous_deadlines() {
        let now = TokioInstant::now();
        let early = now + Duration::from_secs(1);
        let late = now + Duration::from_secs(2);
        let mut requests = BackgroundCallbackRequests::default();
        let (refuse_first, mut first) = oneshot::channel();
        let (refuse_second, mut second) = oneshot::channel();
        requests.record(7u32.into(), 7, early, refuse_first, now);
        requests.record(8u32.into(), 7, late, refuse_second, now);

        assert!(!requests.refuse(CallbackRefusal::Untagged, now));
        assert!(!requests.refuse(CallbackRefusal::Untagged, early));
        assert!(!requests.refuse(CallbackRefusal::Target(7), early));
        assert_eq!(first.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        assert_eq!(second.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        assert!(requests.refuse(CallbackRefusal::Target(8), early));
        assert_eq!(second.try_recv(), Ok(()));

        let (refuse_third, mut third) = oneshot::channel();
        requests.record(
            9u32.into(),
            7,
            late + Duration::from_secs(1),
            refuse_third,
            late,
        );
        assert!(requests.refuse(CallbackRefusal::Untagged, late));
        assert_eq!(third.try_recv(), Ok(()));
    }

    #[test]
    fn background_callback_named_refusal_does_not_end_another_live_request() {
        let now = TokioInstant::now();
        let deadline = now + Duration::from_secs(1);
        let mut requests = BackgroundCallbackRequests::default();
        let (refuse_first, mut first) = oneshot::channel();
        let (refuse_second, mut second) = oneshot::channel();
        requests.record(7u32.into(), 7, deadline, refuse_first, now);
        requests.record(8u32.into(), 7, deadline, refuse_second, now);

        assert!(requests.refuse(CallbackRefusal::Target(7), now));
        assert_eq!(first.try_recv(), Ok(()));
        assert!(!requests.refuse(CallbackRefusal::Target(7), now));
        assert_eq!(second.try_recv(), Err(oneshot::error::TryRecvError::Empty));

        let (refuse_retry, mut retry) = oneshot::channel();
        requests.record(7u32.into(), 7, deadline, refuse_retry, now);
        assert!(!requests.refuse(CallbackRefusal::Target(7), now));
        assert_eq!(retry.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        assert!(requests.refuse(CallbackRefusal::Target(8), now));
        assert_eq!(second.try_recv(), Ok(()));
    }

    #[test]
    fn background_callback_saturation_preserves_dispatch_and_expires() {
        let now = TokioInstant::now();
        let deadline = now + Duration::from_secs(1);
        let later = deadline + Duration::from_secs(1);
        let mut requests = BackgroundCallbackRequests::default();
        for client_id in 1..=MAX_TRACKED_CALLBACKS as u32 + 1 {
            requests.record(client_id.into(), 7, deadline, oneshot::channel().0, now);
        }
        requests.record(1u32.into(), 7, later, oneshot::channel().0, now);
        assert!(!requests.refuse(CallbackRefusal::Target(1), deadline));
        assert!(!requests.refuse(CallbackRefusal::Untagged, deadline));

        let (refuse, mut reply) = oneshot::channel();
        requests.record(
            1u32.into(),
            7,
            later + Duration::from_secs(1),
            refuse,
            later,
        );
        assert!(requests.refuse(CallbackRefusal::Target(1), later));
        assert_eq!(reply.try_recv(), Ok(()));
    }

    #[tokio::test]
    async fn queued_session_interruption_is_known_not_sent() {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        let task = tokio::spawn(async move {
            request_callback_via_background_session(
                &handle,
                expected_server_endpoint(),
                1,
                0x1234,
                Instant::now() + Duration::from_secs(1),
                &CancellationToken::new(),
            )
            .await
        });
        let request = inbox.callbacks.recv().await.unwrap();
        let BackgroundServerSearchRequest::Callback { response, .. } = request else {
            panic!("expected callback command")
        };
        response
            .send(Err(BackgroundSearchFailure::interrupted(
                "connection closed before dispatch",
            )))
            .unwrap();

        assert!(matches!(
            task.await.unwrap().unwrap(),
            Ed2kBackgroundCallbackDispatchOutcome::NotSent { reason }
                if reason == "connection closed before dispatch"
        ));
    }

    #[tokio::test]
    async fn cancellation_after_write_started_preserves_unknown_delivery() {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            request_callback_via_background_session(
                &handle,
                expected_server_endpoint(),
                1,
                0x1234,
                Instant::now() + Duration::from_secs(1),
                &task_cancel,
            )
            .await
        });
        let BackgroundServerSearchRequest::Callback {
            started, response, ..
        } = inbox.callbacks.recv().await.unwrap()
        else {
            panic!("expected callback command")
        };
        started.send(()).unwrap();
        cancel.cancel();
        let error = task.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("delivery status is unknown"));
        assert!(response.is_closed());
    }

    #[tokio::test]
    async fn cancellation_before_dequeue_revokes_writer_permission() {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        let cancel = CancellationToken::new();
        let operation = request_callback_via_background_session(
            &handle,
            expected_server_endpoint(),
            1,
            0x1234,
            Instant::now() + Duration::from_secs(1),
            &cancel,
        );
        tokio::pin!(operation);
        tokio::select! {
            biased;
            _ = &mut operation => panic!("no writer has taken the command"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(inbox.callbacks.len(), 1);
        cancel.cancel();
        assert!(matches!(
            operation.await.unwrap(),
            Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
        ));
        let BackgroundServerSearchRequest::Callback { started, .. } =
            inbox.callbacks.try_recv().unwrap()
        else {
            panic!("expected callback command")
        };
        assert!(started.send(()).is_err());
    }

    #[tokio::test]
    async fn cancellation_before_write_is_known_not_sent() {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            request_callback_via_background_session(
                &handle,
                expected_server_endpoint(),
                1,
                0x1234,
                Instant::now() + Duration::from_secs(1),
                &task_cancel,
            )
            .await
        });
        let request = inbox.callbacks.recv().await.unwrap();
        let BackgroundServerSearchRequest::Callback {
            started,
            deadline,
            cancel: queued_cancel,
            response,
            ..
        } = request
        else {
            panic!("expected callback command")
        };
        cancel.cancel();

        assert!(matches!(
            task.await.unwrap().unwrap(),
            Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
        ));
        assert!(started.send(()).is_err());
        assert!(
            stop_callback_before_dispatch(
                &queued_cancel,
                deadline,
                response,
                "before delayed worker dispatch",
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn timeout_before_write_is_known_not_sent() {
        let (handle, mut inbox) = new_ed2k_server_search_channel(1);
        let task = tokio::spawn(async move {
            request_callback_via_background_session(
                &handle,
                expected_server_endpoint(),
                1,
                0x1234,
                Instant::now() + Duration::from_millis(10),
                &CancellationToken::new(),
            )
            .await
        });
        let request = inbox.callbacks.recv().await.unwrap();
        let BackgroundServerSearchRequest::Callback {
            started,
            deadline,
            cancel,
            response,
            ..
        } = request
        else {
            panic!("expected callback command")
        };

        assert!(matches!(
            task.await.unwrap().unwrap(),
            Ed2kBackgroundCallbackDispatchOutcome::NotSent { .. }
        ));
        assert!(started.send(()).is_err());
        assert!(
            stop_callback_before_dispatch(
                &cancel,
                deadline,
                response,
                "before delayed worker dispatch",
            )
            .is_none()
        );
    }
}
