//! Scalar callback authority shared by selected and waiting downloads.
use emulebb_ed2k::{
    ed2k_server::Ed2kFoundSource,
    ed2k_transfer::{
        Ed2kCallbackDownload, Ed2kCallbackPreparation, Ed2kCallbackPreparationId,
        Ed2kCallbackPreparationOutcome, Ed2kSourceHint,
    },
};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::JobToken;

/// Callback dispatch needs content and execution authority, not a hydrated transfer.
pub(crate) struct CallbackDownloadTarget {
    pub token: JobToken,
    pub hash: Ed2kHash,
    pub name: String,
    pub size_bytes: u64,
    pub preparation_id: Option<Ed2kCallbackPreparationId>,
}

impl CallbackDownloadTarget {
    pub(crate) fn download_for_source(&self, source: &Ed2kFoundSource) -> Ed2kCallbackDownload {
        Ed2kCallbackDownload {
            preparation_id: self.preparation_id,
            job_token: self.token,
            file_hash: self.hash,
            display_name: self.name.clone(),
            file_size: self.size_bytes,
            source: Ed2kSourceHint {
                ip: source.ip.to_string(),
                tcp_port: source.tcp_port,
                user_hash: source.user_hash.map(hex::encode),
                connect_options: source.obfuscation_options,
                file_comment: String::new(),
                file_rating: 0,
            },
        }
    }
}

use crate::{
    Ed2kBackgroundCallbackDispatchOutcome, Ed2kCallbackReservation, Ed2kCallbackTicketRequest,
    Ed2kNetworkConfig, Ed2kRuntimeConfig, Ed2kServerCallbackRoute, Ed2kUdpCallbackRequestOptions,
    EmulebbCore, cancel_ed2k_server_callback_request, claim_ed2k_server_callback_request,
    commit_ed2k_server_callback_request, ed2k_server_callback_permitted,
    ed2k_server_callback_route, request_callback_via_background_session,
    request_callback_via_udp_server,
};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// A LowID learned from search is owned by one TCP login. Discovery may
/// independently authorize the ordinary connected or global route.
#[derive(Clone, Copy)]
pub(crate) struct CallbackCandidate<'a> {
    pub(crate) source: &'a Ed2kFoundSource,
    pub(crate) required_login: Option<u64>,
}

impl<'a> From<&'a Ed2kFoundSource> for CallbackCandidate<'a> {
    fn from(source: &'a Ed2kFoundSource) -> Self {
        Self {
            source,
            required_login: None,
        }
    }
}

/// Only a route failure can justify contacting the same peer again.
pub(crate) enum CallbackPreparation {
    Ready(Box<PreparedCallbackSource>),
    SkipAlternate,
    TryNext,
}

/// Core owns admission; the listener owns the socket until its settlement receipt.
pub(crate) struct PreparedCallbackSource {
    preparation: Ed2kCallbackPreparation,
    pub admission_deadline: tokio::time::Instant,
    pub available_parts: std::sync::Arc<Vec<bool>>,
    pub user_hash: [u8; 16],
    pub peer: std::net::SocketAddr,
    pub observed_at: Instant,
    pub file_size: u64,
    pub rare_opportunity: Option<emulebb_ed2k::ed2k_transfer::Ed2kRarePartOpportunity>,
}
impl PreparedCallbackSource {
    pub(crate) async fn cancel_and_settle(mut self) {
        drop(self.available_parts);
        self.preparation.cancel();
        let _ = self.preparation.completed().await;
    }

    pub(crate) async fn execute(
        mut self,
        token: JobToken,
        cancel: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> anyhow::Result<Option<emulebb_ed2k::ed2k_tcp::Ed2kPeerDownloadOutcome>> {
        if cancel.is_cancelled() || shutdown.is_cancelled() {
            self.cancel_and_settle().await;
            return Ok(None);
        }
        if let Err(error) = self.preparation.start(token, self.rare_opportunity) {
            self.cancel_and_settle().await;
            return Err(error);
        }
        drop(self.available_parts);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {},
            () = shutdown.cancelled() => {},
            outcome = self.preparation.completed() => return outcome.map(Some),
        }
        self.preparation.cancel();
        let _ = self.preparation.completed().await;
        Ok(None)
    }
}

impl EmulebbCore {
    /// All three transports use the same per-file evidence before they can
    /// reserve a ticket or consume their own route cooldown.
    pub(super) async fn admit_callback_source(
        &self,
        target: &CallbackDownloadTarget,
        source: &Ed2kFoundSource,
    ) -> bool {
        let mut state = self.state.lock().await;
        let now = tokio::time::Instant::now().into_std();
        if state
            .ed2k_dead_sources
            .is_dead_source(now, target.hash, source)
            || state
                .download_source_registry
                .nnp_hold_remaining(now, source, target.token.job_id)
                .is_some()
        {
            return false;
        }
        state.download_source_registry.add_candidate(
            now,
            crate::download_source_registry::DownloadSourceCandidate {
                file_hash: target.hash,
                source: source.clone(),
                last_seen: now,
            },
        )
    }

    pub(super) async fn observe_callback_download(
        &self,
        download: Ed2kCallbackDownload,
        route: emulebb_metadata::DownloadRouteSource,
        outcome: emulebb_ed2k::ed2k_tcp::Ed2kPeerDownloadOutcome,
    ) {
        use emulebb_ed2k::ed2k_tcp::Ed2kPeerDownloadOutcome;
        let Some(source) = self
            .state
            .lock()
            .await
            .download_source_registry
            .callback_source(route, &download)
        else {
            return;
        };
        let sources = std::slice::from_ref(&source);
        match outcome {
            Ed2kPeerDownloadOutcome::FileNotFound => {
                self.dead_list_file_not_found_sources(
                    download.job_token,
                    download.file_hash,
                    sources,
                )
                .await;
            }
            Ed2kPeerDownloadOutcome::NoNeededParts => {
                self.hold_no_needed_parts_sources(download.job_token, download.file_hash, sources)
                    .await;
            }
            _ => {}
        }
    }

    /// A queued job can learn a Kad-only source without ever acquiring a
    /// payload slot. The process UDP owner already preserves the first clock
    /// on rediscovery, including a pending response on the same endpoint.
    pub(crate) fn register_waiting_buddy(
        &self,
        guard: &crate::download_attempts::DownloadAttemptGuard,
        source: &Ed2kFoundSource,
        network: &crate::Ed2kNetworkConfig,
    ) {
        let Some((ip, port)) = source.buddy_endpoint else {
            return;
        };
        let handle = self.ed2k_reask_handle.lock().unwrap().clone();
        if handle.is_none()
            || !source.has_kad_buddy_reask_target()
            || !emulebb_ed2k::ed2k_transfer::KadCallbackSender::relay_allowed(
                (ip, port).into(),
                source.ip,
                &network.ip_filter,
                &self.ed2k_transfers.ban_store(),
            )
            || source.user_hash.is_some_and(|peer| {
                self.ed2k_transfers
                    .pending_direct_callback_hashes(guard.token(), guard.hash())
                    .contains(&peer)
            })
        {
            return;
        }
        crate::ed2k_buddy_reask::detach_kad_buddy_sources_for_reask(
            handle.as_ref(),
            guard.token(),
            guard.hash(),
            std::iter::once(source),
            &mut Default::default(),
        );
    }

    /// Register before dispatch, then retain only metadata until selection admits payload.
    pub(crate) async fn prepare_callback_source<'a>(
        &self,
        guard: &crate::download_attempts::DownloadAttemptGuard,
        candidate: impl Into<CallbackCandidate<'a>>,
        verified_parts: &[bool],
        shutdown: &CancellationToken,
    ) -> anyhow::Result<CallbackPreparation> {
        let candidate = candidate.into();
        let source = candidate.source;
        let admitted = self.admitted_ed2k_network();
        let Some(network) = admitted.as_deref() else {
            return Ok(CallbackPreparation::TryNext);
        };
        let Some(job) = self
            .ed2k_transfers
            .download_job(guard.token().job_id)
            .await?
        else {
            return Ok(CallbackPreparation::TryNext);
        };
        if job.token != guard.token()
            || guard.cancellation().is_cancelled()
            || shutdown.is_cancelled()
        {
            return Ok(CallbackPreparation::TryNext);
        }
        let Some(size_bytes) = job.expected_size_bytes else {
            return Ok(CallbackPreparation::TryNext);
        };
        let mut target = CallbackDownloadTarget {
            token: guard.token(),
            hash: guard.hash(),
            name: job.display_name.clone(),
            size_bytes,
            preparation_id: None,
        };
        drop(job);
        let window = Duration::from_secs(
            network
                .ed2k
                .callback_timeout_secs
                .max(network.ed2k.connect_timeout_secs.max(10)),
        )
        .min(emulebb_ed2k::ed2k_transfer::ED2K_CALLBACK_TICKET_MAX_LIFETIME);
        let admission_deadline = tokio::time::Instant::now() + window;
        let mut preparation = self
            .ed2k_transfers
            .prepare_callback_download(target.download_for_source(source), window)?;
        target.preparation_id = preparation.download().preparation_id;
        let dispatch_cancel = guard.cancellation().child_token();
        let mut findsource_tasks = tokio::task::JoinSet::new();
        let mut skip_alternate = false;
        let result: anyhow::Result<Option<_>> = async {
            let dispatch = async {
                let pending = if crate::kad_callback_initiator::is_kad_callback_candidate(source) {
                    self.register_waiting_buddy(guard, source, network);
                    self.send_kad_buddy_callbacks(
                        network,
                        &target,
                        std::slice::from_ref(source),
                        window,
                        &dispatch_cancel,
                        &mut findsource_tasks,
                    )
                    .await
                } else if source.is_direct_callback_source() {
                    self.send_ed2k_direct_callbacks(
                        network,
                        &target,
                        std::slice::from_ref(source),
                        None,
                        window,
                        &dispatch_cancel,
                    )
                    .await
                } else {
                    let config = self.effective_ed2k_config(&network.ed2k).await;
                    self.send_ed2k_server_callback(
                        network,
                        &target,
                        candidate,
                        window,
                        &dispatch_cancel,
                        &config,
                    )
                    .await
                };
                Ok::<_, anyhow::Error>(pending)
            };
            tokio::pin!(dispatch);
            let pending = tokio::select! {
                result = &mut dispatch => result?,
                () = shutdown.cancelled() => { dispatch_cancel.cancel(); dispatch.await? },
            };
            if !pending {
                return Ok(None);
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => Ok(None),
                () = dispatch_cancel.cancelled() => Ok(None),
                outcome = preparation.availability() => match outcome? {
                    Ed2kCallbackPreparationOutcome::Available(availability) => {
                        let useful = availability.available_parts.len() == verified_parts.len()
                            && availability.available_parts.iter().zip(verified_parts)
                                .any(|(available, verified)| *available && !*verified);
                        let proof = useful.then(|| (
                            availability.user_hash,
                            availability.peer,
                            std::sync::Arc::clone(&availability.available_parts),
                            availability.observed_at,
                        ));
                        if !useful {
                            skip_alternate = true;
                            preparation.skip()?;
                        }
                        Ok(proof)
                    }
                    Ed2kCallbackPreparationOutcome::FileNotFound
                    | Ed2kCallbackPreparationOutcome::Incomplete
                    | Ed2kCallbackPreparationOutcome::Deferred => {
                        // A local deferral (including route retirement) and a
                        // file probe on the returning TCP session both end this
                        // pass. Neither indicates an unreachable UDP route.
                        skip_alternate = true;
                        Ok(None)
                    }
                }
            }
        }
        .await;
        // WHY: a FINDSOURCE traversal owns dispatch settlement even after its
        // caller is cancelled. Drain that producer before releasing preparation.
        dispatch_cancel.cancel();
        while findsource_tasks.join_next().await.is_some() {}
        if let Ok(Some((user_hash, peer, available_parts, observed_at))) = result {
            return Ok(CallbackPreparation::Ready(Box::new(
                PreparedCallbackSource {
                    preparation,
                    admission_deadline,
                    user_hash,
                    peer,
                    available_parts,
                    observed_at,
                    file_size: size_bytes,
                    rare_opportunity: None,
                },
            )));
        }
        if !skip_alternate {
            preparation.cancel();
        }
        let _ = preparation.completed().await;
        if let Err(error) = result {
            tracing::debug!(job_id = %guard.token().job_id, %error, "callback source preparation deferred");
        }
        Ok(if skip_alternate {
            CallbackPreparation::SkipAlternate
        } else {
            CallbackPreparation::TryNext
        })
    }
}

enum Ed2kServerCallbackDispatch {
    Sent {
        refusal: Option<tokio::sync::oneshot::Receiver<()>>,
    },
    KnownNotSent(String),
    DeliveryUnknown(anyhow::Error),
}

impl EmulebbCore {
    /// Share route authority, cooldown and dispatch settlement before or after hydration.
    pub(crate) async fn send_ed2k_server_callback<'a>(
        &self,
        network: &Ed2kNetworkConfig,
        target: &CallbackDownloadTarget,
        candidate: impl Into<CallbackCandidate<'a>>,
        callback_window: Duration,
        cancel: &CancellationToken,
        config: &Ed2kRuntimeConfig,
    ) -> bool {
        let candidate = candidate.into();
        let source = candidate.source;
        if cancel.is_cancelled()
            || !source.low_id
            || source.has_kad_buddy_reask_target()
            || source.is_direct_callback_source()
        {
            return false;
        }
        // Keep the endpoint that owned the attempt through route and ticket
        // admission. A global callback must not borrow a replacement route.
        let callback = self
            .ed2k_reachability
            .callback_endpoint(network.listen_port);
        // Oracle CanDoCallback forbids a firewalled requester asking its server
        // to relay to another LowID peer. Apply the same gate to both routes.
        let self_tcp_firewalled = self.ed2k_self_tcp_firewalled().await;
        let connected_server_route = self.connected_ed2k_server_route().await;
        let connected_server_endpoint = connected_server_route.map(|(endpoint, _)| endpoint);
        let connected_search_handle = self.connected_ed2k_search_handle().await;
        let Some(source_server) = source.source_server else {
            tracing::debug!(
                "ED2K server callback unavailable file_hash={} client_id={} source_server=-",
                target.hash,
                source.client_id,
            );
            return false;
        };
        // WHY: a server can reassign the number even when we reconnect to
        // the same address. Do not turn a search hint into a global request.
        // The background writer rechecks this exact login before sending.
        if let Some(generation) = candidate.required_login
            && (connected_server_route != Some((source_server, generation))
                || !self
                    .search_login_is_current(source_server, generation)
                    .await)
        {
            return false;
        }
        let callback_route =
            ed2k_server_callback_route(Some(source_server), connected_server_endpoint);
        // Both TCP server callback and cross-server global UDP
        // callback require us to be HighID/reachable.
        if !ed2k_server_callback_permitted(
            self_tcp_firewalled,
            Some(source_server),
            connected_server_endpoint,
        ) {
            tracing::debug!(
                "ED2K server callback unavailable file_hash={} client_id={} self_firewalled={} source_server={} connected_server={}",
                target.hash,
                source.client_id,
                self_tcp_firewalled,
                source_server,
                connected_server_endpoint
                    .map_or_else(|| "-".to_string(), |endpoint| endpoint.to_string())
            );
            return false;
        }
        if !self.admit_callback_source(target, source).await {
            return false;
        }
        let callback_download = target.download_for_source(source);
        let callback_ticket = match Ed2kCallbackTicketRequest::server(
            source_server,
            source.client_id,
            source.user_hash,
            source.tcp_port,
            callback_download,
            callback_window,
        ) {
            Ok(ticket) => ticket,
            Err(error) => {
                tracing::warn!(
                    "ED2K server callback ticket rejected file_hash={} client_id={} source_server={}: {error}",
                    target.hash,
                    source.client_id,
                    source_server,
                );
                return false;
            }
        };
        let callback_dispatch_permit = match self
            .ed2k_transfers
            .reserve_callback_ticket(callback_ticket)
            .await
        {
            Ok(Ed2kCallbackReservation::Dispatch(permit)) => permit,
            Ok(Ed2kCallbackReservation::Joined { .. }) => {
                tracing::debug!(
                    "ED2K server callback joined pending peer session file_hash={} client_id={} source_server={}",
                    target.hash,
                    source.client_id,
                    source_server,
                );
                return true;
            }
            Err(error) => {
                tracing::warn!(
                    "ED2K server callback reservation failed file_hash={} client_id={} source_server={}: {error}",
                    target.hash,
                    source.client_id,
                    source_server,
                );
                return false;
            }
        };
        let receipt = callback_dispatch_permit
            .server_receipt()
            .expect("a server reservation always carries its own receipt");
        let callback_cooldown_permit = {
            let mut state = self.state.lock().await;
            claim_ed2k_server_callback_request(
                &mut state.ed2k_server_callback_last_sent,
                source_server,
                source.client_id,
                (callback_route == Ed2kServerCallbackRoute::BackgroundSession).then_some(source),
                Instant::now(),
            )
        };
        let Some(callback_cooldown_permit) = callback_cooldown_permit else {
            let _ = self
                .ed2k_transfers
                .cancel_callback_ticket(callback_dispatch_permit)
                .await;
            tracing::debug!(
                "ED2K server callback suppressed by cooldown file_hash={} client_id={} source_server={}",
                target.hash,
                source.client_id,
                source_server,
            );
            return false;
        };
        let Some(callback_dispatch_guard) = self
            .ed2k_transfers
            .begin_callback_ticket_dispatch(callback_dispatch_permit)
        else {
            let cooldown_cancelled = {
                let mut state = self.state.lock().await;
                if receipt.peer_returned() {
                    commit_ed2k_server_callback_request(
                        &mut state.ed2k_server_callback_last_sent,
                        callback_cooldown_permit,
                        None,
                        Instant::now(),
                    );
                    false
                } else {
                    cancel_ed2k_server_callback_request(
                        &mut state.ed2k_server_callback_last_sent,
                        callback_cooldown_permit,
                    )
                }
            };
            tracing::debug!(
                "ED2K server callback settled before dispatch file_hash={} client_id={} source_server={} cooldown_cancelled={}",
                target.hash,
                source.client_id,
                source_server,
                cooldown_cancelled,
            );
            // A fast inbound claim can consume dispatch ownership first.
            // Keep waiting on its preparation receipt rather than cancelling it.
            return true;
        };
        let callback_deadline = callback_dispatch_guard.expires_at();
        let callback_dispatch = if receipt.peer_returned() {
            Ed2kServerCallbackDispatch::KnownNotSent("matching peer already returned".to_owned())
        } else if Instant::now() >= callback_deadline {
            Ed2kServerCallbackDispatch::KnownNotSent(
                "ED2K callback ticket expired before route dispatch".to_string(),
            )
        } else {
            match callback_route {
                Ed2kServerCallbackRoute::BackgroundSession => {
                    if let (
                        Some(handle),
                        Some((expected_server_endpoint, expected_session_generation)),
                    ) = (connected_search_handle.as_ref(), connected_server_route)
                    {
                        match request_callback_via_background_session(
                            handle,
                            expected_server_endpoint,
                            expected_session_generation,
                            emulebb_ed2k::ed2k_server::Ed2kBackgroundCallbackTarget::download(
                                source.client_id,
                                &self.ed2k_transfers,
                                callback_dispatch_guard.ticket_id(),
                            ),
                            callback_deadline,
                            cancel,
                        )
                        .await
                        {
                            Ok(Ed2kBackgroundCallbackDispatchOutcome::Sent { refusal }) => {
                                Ed2kServerCallbackDispatch::Sent {
                                    refusal: Some(refusal),
                                }
                            }
                            Ok(Ed2kBackgroundCallbackDispatchOutcome::NotSent { reason }) => {
                                Ed2kServerCallbackDispatch::KnownNotSent(reason)
                            }
                            Err(error) => Ed2kServerCallbackDispatch::DeliveryUnknown(error),
                        }
                    } else {
                        Ed2kServerCallbackDispatch::KnownNotSent(
                            "ED2K callback needs a connected background server session".to_string(),
                        )
                    }
                }
                Ed2kServerCallbackRoute::GlobalUdp => {
                    let unsent =
                        |reason: &str| Ed2kServerCallbackDispatch::KnownNotSent(reason.to_owned());
                    if let Some(requester_public_ip) = callback.public_ip() {
                        let request =
                            request_callback_via_udp_server(Ed2kUdpCallbackRequestOptions {
                                bind_ip: network.bind_ip,
                                config,
                                requester_public_ip,
                                requester_tcp_port: callback.tcp_port(),
                                server_endpoint: source_server,
                                target_client_id: source.client_id,
                            });
                        // Lookup and binding can wait. The only write is a
                        // cancel-safe UDP send_to with no await after it.
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => unsent("ED2K global callback cancelled"),
                            () = tokio::time::sleep_until(callback_deadline.into()) => {
                                unsent("ED2K global callback ticket expired")
                            }
                            () = callback.changed() => unsent("ED2K global callback endpoint changed"),
                            result = request => match result {
                                Ok(()) => Ed2kServerCallbackDispatch::Sent { refusal: None },
                                Err(error) => Ed2kServerCallbackDispatch::KnownNotSent(error.to_string()),
                            },
                        }
                    } else {
                        unsent("ED2K global callback requires a known public IPv4")
                    }
                }
                Ed2kServerCallbackRoute::Unavailable => Ed2kServerCallbackDispatch::KnownNotSent(
                    "ED2K server callback route became unavailable".to_string(),
                ),
            }
        };
        match callback_dispatch {
            Ed2kServerCallbackDispatch::Sent { refusal } => {
                let ticket_id = callback_dispatch_guard.ticket_id();
                let ticket_outcome = callback_dispatch_guard.mark_dispatched();
                let cooldown_committed = {
                    let mut state = self.state.lock().await;
                    commit_ed2k_server_callback_request(
                        &mut state.ed2k_server_callback_last_sent,
                        callback_cooldown_permit,
                        (callback_route == Ed2kServerCallbackRoute::GlobalUdp).then_some(receipt),
                        Instant::now(),
                    )
                };
                tracing::debug!(
                    "ED2K callback requested file_hash={} client_id={} tcp_port={} source_server={} ticket_outcome={ticket_outcome:?} cooldown_committed={cooldown_committed}",
                    target.hash,
                    source.client_id,
                    source.tcp_port,
                    source_server,
                );
                if let Some(refusal) = refusal {
                    let transfers = self.ed2k_transfers.clone();
                    tokio::spawn(async move {
                        if matches!(
                            tokio::time::timeout_at(callback_deadline.into(), refusal).await,
                            Ok(Ok(()))
                        ) {
                            transfers.refuse_server_callback(ticket_id);
                        }
                    });
                }
                true
            }
            Ed2kServerCallbackDispatch::KnownNotSent(reason) => {
                let ticket_cancelled = callback_dispatch_guard.cancel();
                let cooldown_cancelled = {
                    let mut state = self.state.lock().await;
                    if receipt.peer_returned() {
                        // A late global HELLO won the queued TCP dispatch. Keep
                        // its preparation and spend the opportunity exactly once.
                        commit_ed2k_server_callback_request(
                            &mut state.ed2k_server_callback_last_sent,
                            callback_cooldown_permit,
                            None,
                            Instant::now(),
                        );
                        return true;
                    }
                    cancel_ed2k_server_callback_request(
                        &mut state.ed2k_server_callback_last_sent,
                        callback_cooldown_permit,
                    )
                };
                tracing::warn!(
                    "ED2K callback request not sent file_hash={} client_id={} source_server={} ticket_cancelled={} cooldown_cancelled={}: {reason}",
                    target.hash,
                    source.client_id,
                    source_server,
                    ticket_cancelled,
                    cooldown_cancelled,
                );
                false
            }
            Ed2kServerCallbackDispatch::DeliveryUnknown(error) => {
                // The command may have reached the server. Conservatively
                // arm admission and retain the cooldown instead of sending
                // a duplicate callback or deleting a fast inbound claim.
                let ticket_outcome = callback_dispatch_guard.mark_dispatched();
                let cooldown_committed = {
                    let mut state = self.state.lock().await;
                    commit_ed2k_server_callback_request(
                        &mut state.ed2k_server_callback_last_sent,
                        callback_cooldown_permit,
                        None,
                        Instant::now(),
                    )
                };
                tracing::warn!(
                    "ED2K callback delivery unknown file_hash={} client_id={} source_server={} ticket_outcome={ticket_outcome:?} cooldown_committed={cooldown_committed}: {error}",
                    target.hash,
                    source.client_id,
                    source_server,
                );
                true
            }
        }
    }
}
