//! Bounded waiting-job discovery and availability before hydration.
use crate::{
    EmulebbCore, download_attempts::DownloadAttemptGuard, download_callback::CallbackPreparation,
    drop_self_sources, ed2k_source_batch::DownloadSourceTarget, found_source_from_endpoint,
};
use anyhow::{Context, Result};
use emulebb_ed2k::{
    ed2k_server::Ed2kFoundSource,
    ed2k_tcp::{
        Ed2kPeerDownloadReport, Ed2kPeerProbeOptions, Ed2kPeerProbeOutcome, Ed2kPreparedPeer,
        probe_file_from_peer,
    },
};
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;

pub(crate) fn source_local_capacity_refused(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<emulebb_ed2k::ed2k_transfer::LocalMutationError>(),
        Some(
            emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy
                | emulebb_ed2k::ed2k_transfer::LocalMutationError::Closing
        )
    )
}

#[derive(Clone)]
pub(crate) struct PreparedSourceReservation {
    pub source: Ed2kFoundSource,
    pub token: emulebb_metadata::JobToken,
    pub hash: emulebb_kad_proto::Ed2kHash,
    pub lease: crate::download_source_registry::DownloadSourceLeaseId,
}

pub(crate) struct PreparedDownloadSource {
    pub reservation: PreparedSourceReservation,
    pub peer: Box<Ed2kPreparedPeer>,
    pub admission_deadline: tokio::time::Instant,
}

pub(crate) enum DownloadPreparation {
    Waiting,
    Direct(PreparedDownloadSource),
    Handoff(Box<crate::download_attempts::HandoffRequest>),
    Callback(Box<crate::download_callback::PreparedCallbackSource>),
    Finalization,
}

enum DirectProbe {
    FirstHint,
    All,
}

/// Pair only the two independent hashed Kad offers. Keep discovery order
/// between peers so a silent direct endpoint cannot push its Buddy behind
/// every other peer's callback deadline.
pub(crate) fn kad_callback_routes(
    sources: &[Ed2kFoundSource],
) -> Vec<(&Ed2kFoundSource, Option<&Ed2kFoundSource>)> {
    let mut routes = Vec::new();
    let mut index = std::collections::HashMap::new();
    for source in sources {
        // Anonymous Buddy offers are usable for reasks only.
        let Some(hash) = source.user_hash else {
            continue;
        };
        if !source.low_id || source.source_server.is_some() {
            continue;
        }
        let direct = source.is_direct_callback_source();
        if !direct && source.buddy_id.is_none() {
            continue;
        }
        let slot = *index.entry(hash).or_insert(routes.len());
        if slot == routes.len() {
            routes.push((source, None));
        } else {
            let (primary, alternate) = &mut routes[slot];
            if direct != primary.is_direct_callback_source() && alternate.is_none() {
                *alternate = Some(if direct {
                    std::mem::replace(primary, source)
                } else {
                    source
                });
            }
        }
    }
    routes
}

impl EmulebbCore {
    /// Settle only this probe's reservation. Local admission refusal does not
    /// consume the peer's reask interval, even after a successful wire probe.
    pub(crate) async fn settle_source_reservation(
        &self,
        reservation: &PreparedSourceReservation,
        deferred: bool,
        error: Option<&anyhow::Error>,
    ) {
        let local_capacity = error.is_some_and(source_local_capacity_refused);
        // WHY: refused availability persistence is our capacity problem, not a
        // failed source. Keep the exact lease fence and ordinary network cooldown.
        self.finish_download_probe_lease(
            reservation.token,
            &reservation.source,
            reservation.hash,
            reservation.lease,
            deferred || local_capacity,
        )
        .await;
    }

    /// Transfer the exact source reservation only after Begin has selected its
    /// generation. A cancelled Begin may have advanced the guard without this handoff.
    pub(crate) async fn rebind_prepared_source(
        &self,
        reservation: &mut PreparedSourceReservation,
        token: emulebb_metadata::JobToken,
    ) -> bool {
        let mut state = self.state.lock().await;
        let endpoint = crate::source_endpoint_key(&reservation.source);
        if token.job_id != reservation.token.job_id
            || state.active_download_peer_endpoints.get(&endpoint) != Some(&reservation.token)
            || state
                .download_source_registry
                .source_lease_id(&reservation.source, reservation.hash)
                != Some(reservation.lease)
        {
            return false;
        }
        state.active_download_peer_endpoints.insert(endpoint, token);
        reservation.token = token;
        true
    }

    /// Dispose of an unused socket before making its reservation available again.
    pub(crate) async fn discard_prepared_source(&self, ready: PreparedDownloadSource) {
        let PreparedDownloadSource {
            reservation, peer, ..
        } = ready;
        drop(peer);
        self.settle_source_reservation(&reservation, true, None)
            .await;
    }

    /// Settle raw local refusals before the direct runner aggregates peer errors.
    /// The awaited producer (and its socket/permit) is dropped before settlement.
    pub(crate) async fn run_prepared_source<F>(
        &self,
        reservation: &PreparedSourceReservation,
        operation: F,
    ) -> Result<Ed2kPeerDownloadReport>
    where
        F: std::future::Future<Output = Result<Ed2kPeerDownloadReport>>,
    {
        let result = operation.await;
        if let Err(error) = &result {
            self.settle_source_reservation(reservation, false, Some(error))
                .await;
        }
        result
    }

    /// Round bookkeeping must not reinterpret a later metadata refusal as a
    /// producer refusal, or release a connection already owned by UDP reask.
    pub(crate) async fn settle_prepared_round(
        &self,
        reservation: &PreparedSourceReservation,
        outcome: &Result<crate::ed2k_direct_download_types::DirectDownloadOutcome>,
    ) {
        let detached = outcome.as_ref().is_ok_and(|outcome| {
            outcome
                .detached_reask_endpoints
                .contains(&crate::source_endpoint_key(&reservation.source))
        });
        if !detached {
            self.settle_source_reservation(reservation, false, None)
                .await;
        }
    }

    pub(crate) async fn prepare_download_sources(
        &self,
        guard: &DownloadAttemptGuard,
        shutdown: &CancellationToken,
        prioritise_remembered: bool,
    ) -> Result<DownloadPreparation> {
        let cancel = guard.cancellation();
        let admitted = self.admitted_ed2k_network();
        let Some(network) = admitted.as_deref() else {
            return Ok(DownloadPreparation::Waiting);
        };
        let Some(parts) = self
            .ed2k_transfers
            .download_verified_parts(guard.token())
            .await
            .context("read verified parts before discovering sources")?
        else {
            return Ok(DownloadPreparation::Waiting);
        };
        if parts.verified_parts.iter().all(|verified| *verified) {
            return Ok(DownloadPreparation::Finalization);
        }
        if guard.was_waiting_for_storage() {
            use crate::disk_guard::DownloadStorageCapacity;
            match self.check_download_storage_space(guard, shutdown).await? {
                DownloadStorageCapacity::Ready(_) => {}
                DownloadStorageCapacity::Waiting => {
                    self.defer_download_for_storage(guard.token(), guard.hash(), || {
                        guard.defer_for_storage(None)
                    })
                    .await;
                    return Ok(DownloadPreparation::Waiting);
                }
                DownloadStorageCapacity::Ineligible => return Ok(DownloadPreparation::Waiting),
            }
        }
        let can_prepare = || {
            guard.preparation_has_headroom(crate::download_admission::construction_starts(
                self.ed2k_transfers.download_resource_snapshot(),
            ))
        };
        let mut after = 0;
        // A new link can arrive after the remembered page was exhausted.
        // Give the ordinary lane one hint before network discovery, without
        // putting that search behind a long series of stale endpoints.
        let scope = if prioritise_remembered {
            DirectProbe::All
        } else {
            DirectProbe::FirstHint
        };
        if parts.has_direct_hint
            && can_prepare()
            && let direct @ DownloadPreparation::Direct(_) = self
                .probe_remembered_direct_sources(
                    guard, shutdown, network, &parts, &mut after, scope,
                )
                .await?
        {
            return Ok(direct);
        }
        // A fresh search publisher can be the only source. Give it one
        // ordinary, bounded callback opportunity before waiting for GETSOURCES.
        if can_prepare()
            && !cancel.is_cancelled()
            && !shutdown.is_cancelled()
            && let Some(hint) = self.download_attempts.search_callbacks.take(guard.token())
        {
            let (source, generation) = hint.source(guard.hash());
            if !self.own_ed2k_source_identity(network).matches(&source)
                && crate::source_allowed_by_policy(
                    &source,
                    &network.ip_filter,
                    &self.ed2k_transfers.ban_store(),
                )
                && let CallbackPreparation::Ready(prepared) = self
                    .prepare_callback_source(
                        guard,
                        crate::download_callback::CallbackCandidate {
                            source: &source,
                            required_login: Some(generation),
                        },
                        &parts.verified_parts,
                        shutdown,
                    )
                    .await?
            {
                return Ok(DownloadPreparation::Callback(prepared));
            }
        }
        let target = DownloadSourceTarget {
            token: guard.token(),
            hash: guard.hash().to_string(),
            size_bytes: parts.file_size_bytes,
        };
        // A direct probe may start once a server endpoint is durable, even
        // while the global walk is still listening. Keep just one extra wake
        // per preparation and use the normal paged cursor for both passes.
        let discovery_cancel = cancel.child_token();
        let (ready, first) = tokio::sync::oneshot::channel();
        let acquire = async {
            let discovery = self.acquire_ed2k_sources(
                network,
                &target,
                guard.hash(),
                &discovery_cancel,
                true,
                crate::ed2k_source_batch::SourceDelivery::Prepare(Some(ready)),
            );
            tokio::pin!(discovery);
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    // Let discovery settle any unsent reservations before returning.
                    discovery_cancel.cancel();
                    discovery.await
                }
                result = &mut discovery => result,
            }
        };
        let probe = async {
            tokio::select! {
                biased;
                () = discovery_cancel.cancelled() => return Ok(DownloadPreparation::Waiting),
                result = first => if result.is_err() || !can_prepare() {
                    return Ok(DownloadPreparation::Waiting);
                },
            }
            let result = self
                .probe_remembered_direct_sources(
                    guard,
                    shutdown,
                    network,
                    &parts,
                    &mut after,
                    DirectProbe::All,
                )
                .await;
            if !matches!(result, Ok(DownloadPreparation::Waiting)) {
                // A prepared socket has an admission deadline. Stop outstanding
                // work for this job. The supervisor still drains sent siblings.
                discovery_cancel.cancel();
            }
            result
        };
        let (discovered, early) = tokio::join!(acquire, probe);
        if cancel.is_cancelled() || shutdown.is_cancelled() {
            return Ok(DownloadPreparation::Waiting);
        }
        let mut discovered = discovered.context("discover and retain download sources")?;
        if let direct @ DownloadPreparation::Direct(_) = early? {
            return Ok(direct);
        }
        discovered.retain(|source| source.low_id && source.source_server.is_none());
        if !can_prepare() {
            tracing::trace!(job_id = %guard.token().job_id, "source preparation has no construction capacity");
            return Ok(DownloadPreparation::Waiting);
        }
        if let direct @ DownloadPreparation::Direct(_) = self
            .probe_remembered_direct_sources(
                guard,
                shutdown,
                network,
                &parts,
                &mut after,
                DirectProbe::All,
            )
            .await?
        {
            return Ok(direct);
        }
        let own = self.own_ed2k_source_identity(network);
        let bans = self.ed2k_transfers.ban_store();
        drop_self_sources(&mut discovered, &own);
        discovered
            .retain(|source| crate::source_allowed_by_policy(source, &network.ip_filter, &bans));
        // Anonymous LowID sources cannot authenticate a TCP callback. They
        // remain eligible for the same bounded UDP reask route.
        for source in discovered
            .iter()
            .filter(|s| s.user_hash.is_none() && s.has_kad_buddy_reask_target())
        {
            if cancel.is_cancelled() || shutdown.is_cancelled() {
                return Ok(DownloadPreparation::Waiting);
            }
            self.register_waiting_buddy(guard, source, network);
        }
        for (primary, alternate) in kad_callback_routes(&discovered) {
            for source in std::iter::once(primary).chain(alternate) {
                if cancel.is_cancelled() || shutdown.is_cancelled() {
                    return Ok(DownloadPreparation::Waiting);
                }
                match self
                    .prepare_callback_source(guard, source, &parts.verified_parts, shutdown)
                    .await
                    .context("prepare a discovered callback source")?
                {
                    CallbackPreparation::Ready(prepared) => {
                        return Ok(DownloadPreparation::Callback(prepared));
                    }
                    CallbackPreparation::SkipAlternate => break,
                    CallbackPreparation::TryNext => {}
                }
            }
        }
        let mut after = 0;
        loop {
            if cancel.is_cancelled() || shutdown.is_cancelled() {
                break;
            }
            let page = self
                .ed2k_transfers
                .download_server_callback_endpoints_after(guard.token(), after, 256)
                .await
                .context("read remembered callback sources")?;
            if page.is_empty() {
                break;
            }
            after = page.last().expect("nonempty callback endpoint page").id;
            for entry in page.iter() {
                if cancel.is_cancelled() || shutdown.is_cancelled() {
                    return Ok(DownloadPreparation::Waiting);
                }
                let source = found_source_from_endpoint(guard.hash(), entry);
                if own.matches(&source) || bans.is_banned(None, source.user_hash.as_ref()) {
                    continue;
                }
                self.register_download_source_candidates(
                    guard.hash(),
                    std::slice::from_ref(&source),
                )
                .await;
                if let CallbackPreparation::Ready(prepared) = self
                    .prepare_callback_source(guard, &source, &parts.verified_parts, shutdown)
                    .await?
                {
                    return Ok(DownloadPreparation::Callback(prepared));
                }
            }
        }
        Ok(DownloadPreparation::Waiting)
    }

    /// Keep the page's position across probes. One lock covers exactly one
    /// visited row and is always released before socket or persistence work.
    pub(crate) async fn reserve_next_remembered_direct(
        &self,
        token: emulebb_metadata::JobToken,
        hash: emulebb_kad_proto::Ed2kHash,
        pending: &mut std::iter::Enumerate<std::slice::Iter<'_, Ed2kFoundSource>>,
        cancel: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Option<PreparedSourceReservation> {
        for (index, source) in pending {
            let mut state = tokio::select! {
                biased;
                () = shutdown.cancelled() => return None,
                () = cancel.cancelled() => return None,
                state = self.state.lock() => state,
            };
            if let Some(reservation) =
                self.reserve_remembered_direct_locked(&mut state, token, hash, source, index == 0)
            {
                return Some(reservation);
            }
        }
        None
    }

    pub(crate) fn reserve_remembered_direct_locked(
        &self,
        state: &mut crate::CoreState,
        token: emulebb_metadata::JobToken,
        hash: emulebb_kad_proto::Ed2kHash,
        source: &Ed2kFoundSource,
        first_in_page: bool,
    ) -> Option<PreparedSourceReservation> {
        use crate::download_source_registry::DirectSourceAdmission;
        let now = tokio::time::Instant::now().into_std();
        // WHY: revisiting 256 cooling peers must not count every file twice
        // and prune the whole registry for each peer. Only the server feedback
        // path consumes before/after counts. Lease gates stay live per row.
        Self::observe_source_locked(state, now, hash, source);
        if first_in_page {
            state.download_source_registry.begin_lease_pass(
                now,
                crate::ed2k_download_retry::ED2K_DIRECT_SOURCE_RETRY_COOLDOWN,
            );
        }
        let admission = self.try_direct_source_locked(state, token, hash, source, now);
        if first_in_page {
            Self::emit_source_count_if_due(state, now);
        }
        match admission {
            DirectSourceAdmission::Granted(lease) => Some(PreparedSourceReservation {
                source: source.clone(),
                token,
                hash,
                lease,
            }),
            DirectSourceAdmission::Deferred(retry_delay) => {
                if retry_delay.is_none() {
                    state
                        .download_source_registry
                        .remember_waiting_job(source, token, hash);
                }
                tracing::trace!(job_id = %token.job_id, ?retry_delay, "remembered direct source lease unavailable");
                None
            }
            DirectSourceAdmission::Dead => None,
        }
    }

    async fn probe_remembered_direct_sources(
        &self,
        guard: &DownloadAttemptGuard,
        shutdown: &CancellationToken,
        network: &crate::Ed2kNetworkConfig,
        parts: &emulebb_metadata::MetadataDownloadVerifiedParts,
        after: &mut i64,
        scope: DirectProbe,
    ) -> Result<DownloadPreparation> {
        let cancel = guard.cancellation();
        let (server_state, hello_udp_reachability) = {
            let runtime = self.ed2k_runtime.lock().await;
            runtime.as_ref().map_or((None, None), |runtime| {
                (
                    Some(std::sync::Arc::clone(&runtime.server_state)),
                    Some(self.peer_hello_udp_reachability(runtime, network.kad_bind_addr.port())),
                )
            })
        };
        let own = self.own_ed2k_source_identity(network);
        let bans = self.ed2k_transfers.ban_store();
        // Probe fresh candidates across all pages first. Keep just a cursor
        // for the fallback pass, never a second endpoint list or a page loan.
        let preferences = self
            .ed2k_transfers
            .download_source_preferences(guard.token().job_id);
        let page_size = match scope {
            DirectProbe::FirstHint => 1,
            DirectProbe::All => 256,
        };
        let mut fallback_start = None;
        let mut fallback_end = None;
        loop {
            if shutdown.is_cancelled() || cancel.is_cancelled() {
                return Ok(DownloadPreparation::Waiting);
            }
            if let Some(end) = fallback_end
                && *after >= end
            {
                *after = end;
                break;
            }
            let page_start = *after;
            let page = self
                .ed2k_transfers
                .download_source_endpoints_after(guard.token(), *after, page_size)
                .await
                .context("read remembered direct sources")?;
            if page.is_empty() {
                if let Some(start) = fallback_start.take() {
                    fallback_end = Some(*after);
                    *after = start;
                    continue;
                }
                if let Some(end) = fallback_end {
                    *after = end;
                }
                break;
            }
            *after = page.last().expect("nonempty endpoint page").id;
            let hash = guard.hash();
            let sources = page
                .try_project(64 * 1024, |page| {
                    let sources = page
                        .iter()
                        .filter(|endpoint| fallback_end.is_none_or(|end| endpoint.id <= end))
                        .filter_map(|endpoint| {
                            let source = found_source_from_endpoint(hash, endpoint);
                            if !source.is_direct_dialable()
                                || own.matches(&source)
                                || !crate::source_allowed_by_policy(
                                    &source,
                                    &network.ip_filter,
                                    &bans,
                                )
                            {
                                return None;
                            }
                            // The preference is per identity, even when its other
                            // endpoint lies on a later page. Keep both as fallbacks.
                            let deferred = endpoint.has_verified_alternative
                                || preferences.repeatedly_empty(&source);
                            if deferred && fallback_end.is_none() {
                                fallback_start.get_or_insert(page_start);
                            }
                            (deferred == fallback_end.is_some()).then_some(source)
                        })
                        .collect::<Vec<_>>();
                    Ok(sources)
                })
                .context("select eligible remembered direct sources")?;
            let mut pending = sources.iter().enumerate();
            while let Some(reservation) = self
                .reserve_next_remembered_direct(
                    guard.token(),
                    hash,
                    &mut pending,
                    &cancel,
                    shutdown,
                )
                .await
            {
                let source = &reservation.source;
                let mut not_started = true;
                let result: Result<DownloadPreparation> = async {
                    tracing::debug!(
                        target: "emulebb_core::download_source_preparation",
                        job_id = guard.token().job_id.get(),
                        generation = guard.token().generation,
                        "remembered direct source probe started"
                    );
                    let probe = async {
                        not_started = false;
                        probe_file_from_peer(Ed2kPeerProbeOptions {
                            bind_ip: network.bind_ip, egress_route: network.egress_route.clone(),
                            peer: source, hello_identity: self.ed2k_hello_identity(network),
                            hello_udp_reachability: hello_udp_reachability.clone(),
                            server_state: server_state.clone(),
                            secure_ident: std::sync::Arc::clone(&network.secure_ident),
                            transfer_runtime: std::sync::Arc::clone(&self.ed2k_transfers),
                            job_token: Some(guard.token()),
                            file_size: parts.file_size_bytes, verified_parts: &parts.verified_parts,
                            timeout: Duration::from_secs(network.ed2k.connect_timeout_secs.max(10)),
                        }).await
                    };
                    let outcome = tokio::select! {
                        biased;
                        () = shutdown.cancelled() => return Ok(DownloadPreparation::Waiting),
                        () = cancel.cancelled() => return Ok(DownloadPreparation::Waiting),
                        result = probe => result.context("probe direct source availability")?,
                    };
                    match outcome {
                        Ed2kPeerProbeOutcome::Available(peer) => {
                            peer.remember_availability(guard.token())
                                .await
                                .context("retain probed source availability")?;
                            if cancel.is_cancelled() || shutdown.is_cancelled() {
                                return Ok(DownloadPreparation::Waiting);
                            }
                            if peer
                                .availability()
                                .available_parts
                                .iter()
                                .zip(&parts.verified_parts)
                                .any(|(available, verified)| *available && !*verified)
                            {
                                return Ok(DownloadPreparation::Direct(PreparedDownloadSource {
                                    reservation: reservation.clone(),
                                    peer,
                                    admission_deadline: tokio::time::Instant::now()
                                        + Duration::from_secs(
                                            network.ed2k.connect_timeout_secs.max(10),
                                        ),
                                }));
                            }
                            self.hold_no_needed_parts_sources(
                                guard.token(),
                                hash,
                                std::slice::from_ref(source),
                            )
                            .await;
                        }
                        Ed2kPeerProbeOutcome::FileNotFound => {
                            self.dead_list_file_not_found_sources(
                                guard.token(),
                                hash,
                                std::slice::from_ref(source),
                            )
                            .await;
                        }
                        Ed2kPeerProbeOutcome::Deferred => {
                            tracing::trace!(job_id = %guard.token().job_id, "direct source probe admission refused");
                            not_started = true;
                        }
                    }
                    Ok(DownloadPreparation::Waiting)
                }
                .await;
                if let Ok(DownloadPreparation::Direct(_)) = &result {
                    return result;
                }
                self.settle_source_reservation(&reservation, not_started, result.as_ref().err())
                    .await;
                if let Err(error) = result {
                    tracing::debug!(job_id = %guard.token().job_id, error = %format_args!("{error:#}"), "direct source preparation deferred");
                }
            }
            if matches!(scope, DirectProbe::FirstHint) {
                // An empty-slot penalty defers this row until after discovery.
                // Otherwise continue after it to avoid a second probe.
                if let Some(start) = fallback_start {
                    *after = start;
                }
                break;
            }
        }
        Ok(DownloadPreparation::Waiting)
    }
}
