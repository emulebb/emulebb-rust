//! Async glue for the connection-aware search queue (`search_queue.rs`).
//!
//! Owns the drain task (readiness probing + paced dispatch), the per-dispatch
//! execution, and the shared search-completion helpers. Locking rule: the
//! queue's `parking_lot::Mutex` guard is NEVER held across an `.await`. Paths
//! that must atomically coordinate session state and queued work use the sole
//! nested order `state` -> brief queue lock; the drain path takes those locks
//! only in disjoint scopes.

use std::{future::Future, time::Instant};

use emulebb_ed2k::ed2k_server::{Ed2kBackgroundSearchInterrupted, Ed2kUdpKeywordSearchReport};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::search_query::SearchNetworkMethod;
use crate::search_queue::{
    ConcreteSearchLane, QueuedSearch, SEARCH_QUEUE_RECHECK, SearchBackendReadiness, SearchDispatch,
};
use crate::{EmulebbCore, SearchCreate, SearchProgress, SearchResult, kad_public_search};

/// The standalone UDP sweep owns its socket. Dropping the future cancels
/// sleeps, lookups and pending I/O and drops that socket as one operation.
pub(crate) async fn until_vpn_guard_revokes<T>(
    revoke: &CancellationToken,
    operation: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = revoke.cancelled() => None,
        output = operation => Some(output),
    }
}

pub(crate) enum SearchLiveUpdate {
    Result {
        result: Box<SearchResult>,
        observations: Vec<emulebb_metadata::MetadataContentObservationEvent>,
    },
    /// Kad entries excluded before any result reaches the publication filter.
    LocallyFiltered(u64),
    Progress(SearchProgress),
}

/// Outcome of one eD2k server keyword-search execution
/// (`EmulebbCore::search_ed2k_servers`).
#[derive(Debug)]
pub(crate) enum Ed2kServerSearchOutcome {
    /// No eD2k network / no configured servers / non-server method: there is
    /// nothing to wait for on this backend.
    Unavailable,
    /// No connected background session at execution time (the readiness seen
    /// at dispatch evaporated): retry when a session is back.
    NotConnected,
    /// The global UDP phase lost its guard approval or its bound route.
    GlobalUdpBlocked(&'static str),
    /// A completed search can have incomplete TCP pages, UDP coverage or both.
    Completed { status_reason: Option<String> },
}

/// Preserve the existing TCP reason and append independent UDP evidence in a
/// stable order. Silence after a successful send is a normal empty result.
pub(crate) fn global_status_reason(
    tcp: Option<&str>,
    udp: &anyhow::Result<Ed2kUdpKeywordSearchReport>,
) -> Option<String> {
    let dispatch = match udp {
        Err(_) => Some("global-udp-dispatch-failed"),
        Ok(report) => match (report.sent, report.failed) {
            (0, 0) => Some("global-udp-no-destinations"),
            (0, _) => Some("global-udp-dispatch-failed"),
            (_, 0) => None,
            _ => Some("global-udp-partial-dispatch"),
        },
    };
    let receive = udp
        .as_ref()
        .is_ok_and(|report| report.receive_interrupted)
        .then_some("global-udp-receive-interrupted");
    let mut parts = [tcp, dispatch, receive].into_iter().flatten();
    let mut reason = parts.next()?.to_owned();
    for part in parts {
        reason.push('+');
        reason.push_str(part);
    }
    Some(reason)
}

impl EmulebbCore {
    /// Spawns the single queue drain task. Callers must have won
    /// `SearchQueue::claim_drain_task` under the queue lock first.
    pub(crate) fn spawn_search_queue_drain(&self) {
        let core = self.clone();
        tokio::spawn(async move {
            core.run_search_queue_drain().await;
        });
    }

    /// Drain loop: one readiness-checked tick per `SEARCH_QUEUE_RECHECK`
    /// (oracle: MFC re-arms the blocked search queue at SEC2MS(1)), exiting
    /// when the queue is idle (an enqueue then claims a fresh task).
    async fn run_search_queue_drain(self) {
        loop {
            let p2p_allowed = self.p2p_search_dispatch_ready();
            let readiness = SearchBackendReadiness {
                server: p2p_allowed && self.connected_ed2k_search_handle().await.is_some(),
                kad: p2p_allowed
                    && self
                        .ed2k_dht_node()
                        .await
                        .is_some_and(|dht| dht.is_bootstrapped()),
            };
            let tick = self.search_queue.lock().tick(Instant::now(), readiness);
            for entry in tick.expired {
                crate::diag_sched::keyword_search_queue(
                    &entry.search_id,
                    &entry.request.query,
                    "expired",
                    &entry.request.method,
                    Some(entry.lane.waiting_reason()),
                    entry.send_attempts,
                );
                self.fail_search(
                    &entry.search_id,
                    &entry.request,
                    request_method_token(&entry.request),
                    "search-queue-wait-timeout",
                )
                .await;
            }
            for dispatch in tick.dispatches {
                crate::diag_sched::keyword_search_queue(
                    &dispatch.entry.search_id,
                    &dispatch.entry.request.query,
                    "drained",
                    &dispatch.entry.request.method,
                    None,
                    dispatch.entry.send_attempts,
                );
                let resolved_method = match dispatch.lane {
                    ConcreteSearchLane::Server
                        if dispatch
                            .entry
                            .request
                            .method
                            .trim()
                            .eq_ignore_ascii_case("server") =>
                    {
                        "server"
                    }
                    ConcreteSearchLane::Server => "global",
                    ConcreteSearchLane::Kad => "kad",
                };
                self.update_search_status(
                    &dispatch.entry.search_id,
                    "running",
                    None,
                    Some(resolved_method),
                )
                .await;
                let core = self.clone();
                tokio::spawn(async move {
                    core.execute_queued_search(dispatch).await;
                });
            }
            if self.search_queue.lock().release_drain_task_if_idle() {
                return;
            }
            tokio::time::sleep(SEARCH_QUEUE_RECHECK).await;
        }
    }

    /// Runs one dispatched search on its concrete lane and settles the
    /// search: completed with results, re-queued for a bounded retry, or
    /// failed with an explicit error status — never silently completed-empty.
    async fn execute_queued_search(self, dispatch: SearchDispatch) {
        let SearchDispatch { entry, lane } = dispatch;
        // The search may have been deleted while queued. Claim its registered
        // cancellation handle under the same state lock used by delete/clear,
        // so deletion either prevents dispatch or cancels it after this point.
        let cancel = {
            let state = self.state.lock().await;
            state
                .searches
                .contains_key(&entry.search_id)
                .then(|| state.search_cancels.get(&entry.search_id).cloned())
                .flatten()
        };
        let Some(cancel) = cancel else {
            self.search_queue.lock().finish(lane);
            return;
        };
        match lane {
            ConcreteSearchLane::Server => {
                self.execute_queued_server_search(entry, lane, &cancel)
                    .await
            }
            ConcreteSearchLane::Kad => self.execute_queued_kad_search(entry, lane, &cancel).await,
        }
    }

    async fn execute_queued_server_search(
        &self,
        entry: QueuedSearch,
        lane: ConcreteSearchLane,
        cancel: &CancellationToken,
    ) {
        // Explicit `server` keeps the connected-server-only search; `global`
        // and `automatic` add the UDP pass.
        let network_method = if entry.request.method.trim().eq_ignore_ascii_case("server") {
            SearchNetworkMethod::Ed2kServer
        } else {
            SearchNetworkMethod::Ed2kGlobal
        };
        let method_token = match network_method {
            SearchNetworkMethod::Ed2kServer => "server",
            _ => "global",
        };
        self.update_search_progress(
            &entry.search_id,
            SearchProgress::new("connected-server", 0, Some(1), "servers"),
        )
        .await;
        self.bind_search_callback_login(&entry.search_id).await;
        let (incremental_tx, incremental_rx) = mpsc::channel(16);
        let outcome = self
            .await_with_incremental_results(
                &entry.search_id,
                &entry.request,
                incremental_rx,
                self.search_ed2k_servers(
                    &entry.search_id,
                    &entry.request,
                    Some(network_method),
                    cancel,
                    Some(&incremental_tx),
                ),
            )
            .await;
        match outcome {
            Ok(Ed2kServerSearchOutcome::Completed { status_reason }) => {
                self.search_queue.lock().finish(lane);
                self.complete_search_with_results(
                    &entry.search_id,
                    &entry.request,
                    method_token,
                    status_reason.as_deref(),
                    None,
                )
                .await;
            }
            Ok(Ed2kServerSearchOutcome::Unavailable) => {
                // The eD2k network was torn down while the search waited:
                // nothing will ever become ready, fail explicitly.
                self.search_queue.lock().finish(lane);
                self.fail_search(
                    &entry.search_id,
                    &entry.request,
                    method_token,
                    "server-network-unavailable",
                )
                .await;
            }
            Ok(Ed2kServerSearchOutcome::NotConnected) => {
                self.settle_retryable_dispatch(entry, lane, method_token, "reconnect-pending")
                    .await;
            }
            Ok(Ed2kServerSearchOutcome::GlobalUdpBlocked(reason)) => {
                self.settle_retryable_dispatch(entry, lane, method_token, reason)
                    .await;
            }
            Err(error)
                if error
                    .downcast_ref::<Ed2kBackgroundSearchInterrupted>()
                    .is_some() =>
            {
                // WHY: the send never completed on a live session (stale
                // handle / session dropped mid-flight). Reporting results now
                // would be the silent completed-empty bug; requeue for a
                // fresh session instead, bounded by the attempt budget.
                tracing::debug!(
                    "queued server search interrupted mid-flight; re-queueing search_id={} attempt={} error={error:#}",
                    entry.search_id,
                    entry.send_attempts
                );
                self.settle_retryable_dispatch(entry, lane, method_token, "session-interrupted")
                    .await;
            }
            Err(error) => {
                self.search_queue.lock().finish(lane);
                tracing::warn!(
                    "queued server search failed search_id={}: {error:#}",
                    entry.search_id
                );
                self.fail_search(
                    &entry.search_id,
                    &entry.request,
                    method_token,
                    "network-search-failed",
                )
                .await;
            }
        }
    }

    async fn execute_queued_kad_search(
        &self,
        entry: QueuedSearch,
        lane: ConcreteSearchLane,
        cancel: &CancellationToken,
    ) {
        let dht = self.ed2k_dht_node().await;
        self.update_search_progress(
            &entry.search_id,
            SearchProgress::new("kad-traversal", 0, None, ""),
        )
        .await;
        let (incremental_tx, incremental_rx) = mpsc::channel(16);
        let outcome = match dht {
            Some(dht) => {
                self.await_with_incremental_results(
                    &entry.search_id,
                    &entry.request,
                    incremental_rx,
                    kad_public_search::search_kad_keywords(
                        dht,
                        &entry.search_id,
                        &entry.request,
                        cancel,
                        Some(&incremental_tx),
                    ),
                )
                .await
            }
            // Runtime torn down between dispatch and execution.
            None => Ok(
                kad_public_search::KadKeywordSearchDispatchOutcome::NotDispatched {
                    reason: "kad-runtime-unavailable",
                    retryable: true,
                },
            ),
        };
        match outcome {
            Ok(kad_public_search::KadKeywordSearchDispatchOutcome::NotDispatched {
                reason,
                retryable,
            }) => {
                if retryable {
                    self.settle_retryable_dispatch(entry, lane, "kad", reason)
                        .await;
                } else {
                    self.search_queue.lock().finish(lane);
                    self.fail_search(&entry.search_id, &entry.request, "kad", reason)
                        .await;
                }
            }
            Ok(kad_public_search::KadKeywordSearchDispatchOutcome::Completed(outcome)) => {
                self.search_queue.lock().finish(lane);
                self.complete_search_with_results(
                    &entry.search_id,
                    &entry.request,
                    "kad",
                    None,
                    Some(outcome.aich_votes),
                )
                .await;
            }
            Err(error) => {
                self.search_queue.lock().finish(lane);
                tracing::warn!(
                    "queued kad search failed search_id={}: {error:#}",
                    entry.search_id
                );
                self.fail_search(
                    &entry.search_id,
                    &entry.request,
                    "kad",
                    "network-search-failed",
                )
                .await;
            }
        }
    }

    async fn await_with_incremental_results<T>(
        &self,
        search_id: &str,
        request: &SearchCreate,
        mut incremental_rx: mpsc::Receiver<SearchLiveUpdate>,
        operation: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        tokio::pin!(operation);
        loop {
            tokio::select! {
                output = &mut operation => {
                    while let Ok(update) = incremental_rx.try_recv() {
                        self.apply_search_live_update(search_id, request, update).await?;
                    }
                    return output;
                }
                update = incremental_rx.recv() => {
                    if let Some(update) = update {
                        self.apply_search_live_update(search_id, request, update).await?;
                    }
                }
            }
        }
    }

    pub(crate) async fn apply_search_live_update(
        &self,
        search_id: &str,
        request: &SearchCreate,
        update: SearchLiveUpdate,
    ) -> anyhow::Result<()> {
        match update {
            SearchLiveUpdate::Result {
                result,
                observations,
            } => {
                let owner = self
                    .persistence_owner
                    .owner(&self.metadata_store, &self.state)?;
                let publication =
                    crate::persistence_owner::content_observations::SearchPublication {
                        state: std::sync::Arc::clone(&self.state),
                        search_id: search_id.to_owned(),
                        request: request.clone(),
                        result: *result,
                    };
                owner
                    .observe_content(&observations, Some(&publication))
                    .await?;
            }
            SearchLiveUpdate::LocallyFiltered(count) => {
                let mut state = self.state.lock().await;
                if let Some(search) = state.searches.get_mut(search_id)
                    && matches!(search.status.as_str(), "queued" | "running")
                {
                    search.progress.observe(count, true);
                }
            }
            SearchLiveUpdate::Progress(progress) => {
                self.update_search_progress(search_id, progress).await;
            }
        }
        Ok(())
    }

    async fn update_search_progress(&self, search_id: &str, progress: SearchProgress) {
        let mut state = self.state.lock().await;
        let Some(search) = state.searches.get_mut(search_id) else {
            return;
        };
        if !matches!(search.status.as_str(), "queued" | "running") {
            return;
        }
        search.progress.change_phase(progress);
        search.updated_at = OffsetDateTime::now_utc();
    }

    /// Re-queues a dispatched-but-not-completed search (bounded retries) or
    /// fails it explicitly when the attempt budget is exhausted. The requeue
    /// and the lane release happen under ONE queue lock scope: releasing
    /// first would let the drain task observe an idle queue and exit between
    /// the two steps, stranding the re-queued entry with no drain task.
    async fn settle_retryable_dispatch(
        &self,
        entry: QueuedSearch,
        lane: ConcreteSearchLane,
        method_token: &'static str,
        retry_reason: &'static str,
    ) {
        let search_id = entry.search_id.clone();
        let request = entry.request.clone();
        let waiting_reason = entry.lane.waiting_reason();
        let attempts = entry.send_attempts;
        // Coordinate with delete/clear using the shared state -> queue lock
        // order. If deletion wins, this dispatch can release its lane but
        // must never resurrect itself as orphaned queued wire work. If retry
        // wins, deletion will subsequently find and remove the pending entry.
        let (search_exists, requeued) = {
            let state = self.state.lock().await;
            let search_exists = state.searches.contains_key(&search_id);
            let mut queue = self.search_queue.lock();
            let requeued = search_exists && queue.requeue_for_retry(entry);
            queue.finish(lane);
            (search_exists, requeued)
        };
        if !search_exists {
            return;
        }
        if requeued {
            crate::diag_sched::keyword_search_queue(
                &search_id,
                &request.query,
                "retry",
                &request.method,
                Some(retry_reason),
                attempts,
            );
            self.update_search_status(&search_id, "queued", Some(waiting_reason), None)
                .await;
        } else {
            crate::diag_sched::keyword_search_queue(
                &search_id,
                &request.query,
                "retry-exhausted",
                &request.method,
                Some(retry_reason),
                attempts,
            );
            self.fail_search(
                &search_id,
                &request,
                method_token,
                "search-send-retries-exhausted",
            )
            .await;
        }
    }

    /// Sets a search's non-terminal status (queued <-> running) with an
    /// honest `statusReason`, persisting the transition.
    pub(crate) async fn update_search_status(
        &self,
        search_id: &str,
        status: &str,
        status_reason: Option<&str>,
        resolved_method: Option<&str>,
    ) {
        use crate::persistence_owner::search_transition::{Phase, Transition};
        let phase = match status {
            "queued" => Phase::Queued,
            "running" => Phase::Running,
            _ => return,
        };
        self.persist_search_transition(Transition {
            id: search_id.into(),
            phase,
            reason: status_reason.map(str::to_owned),
            method: resolved_method.map(str::to_owned),
            method_token: "automatic",
            votes: None,
        })
        .await;
    }

    /// Settle terminal status and integrity votes without replaying results.
    pub(crate) async fn complete_search_with_results(
        &self,
        search_id: &str,
        _request: &SearchCreate,
        method_token: &'static str,
        status_reason: Option<&str>,
        kad_aich_votes: Option<std::collections::BTreeMap<String, crate::KadAichSearchVotes>>,
    ) {
        use crate::persistence_owner::search_transition::{Phase, Transition};
        self.persist_search_transition(Transition {
            id: search_id.into(),
            phase: Phase::Completed,
            reason: status_reason.map(str::to_owned),
            method: concrete_method(method_token).map(str::to_owned),
            method_token,
            votes: kad_aich_votes,
        })
        .await;
    }

    pub(crate) async fn fail_search(
        &self,
        search_id: &str,
        _request: &SearchCreate,
        method_token: &'static str,
        reason: &'static str,
    ) {
        use crate::persistence_owner::search_transition::{Phase, Transition};
        self.persist_search_transition(Transition {
            id: search_id.into(),
            phase: Phase::Error,
            reason: Some(reason.into()),
            method: concrete_method(method_token).map(str::to_owned),
            method_token,
            votes: None,
        })
        .await;
    }

    async fn persist_search_transition(
        &self,
        transition: crate::persistence_owner::search_transition::Transition,
    ) {
        let result = match self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)
        {
            Ok(owner) => owner.transition_search(transition).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::warn!(%error, "search transition could not be committed");
        }
    }
}

/// Diag token for the REQUESTED method (used before a lane resolves, e.g. on
/// queue expiry); resolved dispatches report their concrete lane instead.
fn request_method_token(request: &SearchCreate) -> &'static str {
    match request.method.trim().to_ascii_lowercase().as_str() {
        "server" => "server",
        "global" => "global",
        "kad" => "kad",
        _ => "automatic",
    }
}

fn concrete_method(method: &str) -> Option<&str> {
    matches!(method, "server" | "global" | "kad").then_some(method)
}
