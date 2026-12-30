use super::*;

fn is_retryable_direct_download_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|inner| inner.kind() == std::io::ErrorKind::ConnectionRefused)
    })
}

#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
pub(crate) async fn run_ed2k_direct_downloads<DownloadFn, DownloadFuture>(
    options: DirectDownloadOptions,
    download_peer: DownloadFn,
) -> Result<DirectDownloadOutcome>
where
    DownloadFn: Fn(
            Ipv4Addr,
            Ed2kFoundSource,
            Ed2kHelloIdentity,
            Arc<Ed2kSecureIdent>,
            Arc<Ed2kTransferRuntime>,
            emulebb_metadata::JobToken,
            String,
            u64,
            Duration,
        ) -> DownloadFuture
        + Clone
        + Send
        + Sync
        + 'static,
    DownloadFuture: Future<Output = Result<Ed2kPeerDownloadReport>> + Send + 'static,
{
    let DirectDownloadOptions {
        #[cfg(test)]
        completion_read_busy,
        mut prepared,
        job_token,
        bind_ip,
        hello_identity,
        secure_ident,
        transfer_runtime,
        file_hash_hex,
        file_name,
        file_size,
        mut sources,
        connect_timeout,
        max_parallel_download_peers,
    } = options;
    let read_manifest = || {
        let runtime = Arc::clone(&transfer_runtime);
        async move {
            #[cfg(test)]
            if completion_read_busy {
                return Err(emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy.into());
            }
            runtime.manifest(job_token).await
        }
    };
    let prepared_endpoint = prepared
        .as_ref()
        .map(|ready| source_endpoint_key(&ready.source));
    if let Some(ready) = prepared.as_ref() {
        ensure!(
            ready.source.file_hash.to_string() == file_hash_hex,
            "prepared source differs from download content"
        );
        sources.retain(|source| Some(source_endpoint_key(source)) != prepared_endpoint);
    }
    let max_parallel_download_peers = max_parallel_download_peers.max(1);
    let retry_deadline =
        if !sources.is_empty() && sources.iter().all(|source| source.ip.is_loopback()) {
            Some(tokio::time::Instant::now() + Duration::from_secs(360))
        } else {
            None
        };
    let retry_sources = sources;
    let mut local_retry_endpoints: HashSet<_> =
        retry_sources.iter().map(source_endpoint_key).collect();
    let mut retry_round = 0u32;
    let mut last_error: Option<anyhow::Error> = None;
    // Endpoints that detached onto UDP reask across all retry rounds; their leases
    // are kept (not released) so the next cycle does not re-TCP them.
    let mut detached_reask_endpoints: Vec<(Ipv4Addr, u16)> = Vec::new();
    // Sources that reported No Needed Parts; the driver runs the A4AF swap
    // on each after the round (move to another wanted file the peer serves) and
    // then NNP-holds each on this file for the doubled 58-minute reask cycle
    // (oracle DS_NONEEDEDPARTS). Kept across retry rounds.
    let mut no_needed_parts_sources: Vec<Ed2kFoundSource> = Vec::new();
    // Sources that answered OP_FILEREQANSNOFIL (or AICH-mismatch-as-FNF); the
    // driver dead-lists + drops each after the round (oracle
    // ListenSocket.cpp:645-661). Kept across retry rounds.
    let mut file_not_found_sources: Vec<Ed2kFoundSource> = Vec::new();
    let mut alternate_file_outcomes: Vec<DirectDownloadAlternateOutcome> = Vec::new();

    loop {
        let mut accepted_incomplete_peers = 0u32;
        let mut retryable_error_seen = false;
        let mut pending_sources = retry_sources
            .iter()
            .filter(|source| !detached_reask_endpoints.contains(&source_endpoint_key(source)))
            .cloned()
            .collect::<VecDeque<_>>();
        if let Some(ready) = prepared.as_ref() {
            pending_sources.push_front(ready.source.clone());
        }
        let mut active_downloads = JoinSet::new();
        let spawn_context = DirectDownloadSpawnContext {
            job_token,
            bind_ip,
            hello_identity: &hello_identity,
            secure_ident: &secure_ident,
            transfer_runtime: &transfer_runtime,
            file_hash_hex: &file_hash_hex,
            file_name: &file_name,
            file_size,
            connect_timeout,
            retry_round,
            download_peer: &download_peer,
        };

        spawn_pending_ed2k_direct_downloads(
            &mut active_downloads,
            &mut pending_sources,
            &spawn_context,
            max_parallel_download_peers,
            &mut prepared,
            &mut local_retry_endpoints,
        );

        while let Some(joined) = active_downloads.join_next().await {
            let (peer_addr, source, result) = match joined {
                Ok(joined) => joined,
                Err(join_error) => {
                    // Drain aborted workers before returning so their RAII budget
                    // permits and connection futures are released promptly.
                    abort_and_drain_direct_downloads(
                        &mut active_downloads,
                        &mut detached_reask_endpoints,
                    )
                    .await;
                    tracing::warn!(%join_error, "ED2K direct download worker panicked");
                    last_error = Some(
                        anyhow::Error::new(join_error)
                            .context("ED2K direct download worker panicked"),
                    );
                    retryable_error_seen = false;
                    break;
                }
            };
            let mut completed_primary_manifest = false;
            let mut invalid_report = false;
            match result {
                Ok(report) => {
                    if let Some(error) = report.terminal_error {
                        last_error = Some(anyhow::anyhow!(error));
                    }
                    for file_result in report.file_outcomes {
                        if let Some((peer, peer_hash)) = file_result.observed_peer {
                            crate::diag_sched::source_identity(
                                file_result.job_token,
                                &file_result.file_hash.to_string(),
                                peer,
                                peer_hash,
                            );
                        }
                        let result_file_hash = file_result.file_hash.to_string();
                        let is_primary = file_result.job_token == job_token;
                        if is_primary && result_file_hash != file_hash_hex {
                            last_error = Some(anyhow::anyhow!(
                                "peer outcome differs from admitted job identity"
                            ));
                            tracing::warn!(peer=%peer_addr, "peer outcome differs from admitted job identity");
                            invalid_report = true;
                            continue;
                        }
                        let mut result_source = source.clone();
                        result_source.file_hash = file_result.file_hash;
                        if !is_primary {
                            alternate_file_outcomes.push(DirectDownloadAlternateOutcome {
                                job_token: file_result.job_token,
                                file_hash: file_result.file_hash,
                                source: result_source.clone(),
                                outcome: file_result.outcome,
                            });
                        }
                        match file_result.outcome {
                            Ed2kPeerDownloadOutcome::Completed if is_primary => {
                                match read_manifest().await {
                                    Ok(manifest) => {
                                        tracing::debug!(
                                            "ED2K direct download peer completed file_hash={} peer={} manifest_completed={} verified_ranges={} file_size={}",
                                            file_hash_hex,
                                            peer_addr,
                                            manifest.completed,
                                            manifest.verified_ranges.len(),
                                            manifest.file_size
                                        );
                                        if manifest.completed {
                                            // Keep consuming this report so every result from the
                                            // already-used A4AF connection is attributed before the
                                            // remaining peer workers are cancelled.
                                            completed_primary_manifest = true;
                                        }
                                    }
                                    Err(error) => {
                                        if last_error.is_none() {
                                            last_error = Some(error);
                                        }
                                    }
                                }
                            }
                            Ed2kPeerDownloadOutcome::Completed => {
                                tracing::debug!(
                                    "ED2K A4AF-switched peer completed file_hash={} peer={}",
                                    result_file_hash,
                                    peer_addr
                                );
                            }
                            Ed2kPeerDownloadOutcome::AcceptedButIncomplete => {
                                if is_primary {
                                    accepted_incomplete_peers =
                                        accepted_incomplete_peers.saturating_add(1);
                                }
                                tracing::debug!(
                                    "ED2K direct download peer accepted incomplete file_hash={} peer={}",
                                    result_file_hash,
                                    peer_addr
                                );
                            }
                            Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask => {
                                // The source detached its TCP socket onto the UDP reask loop,
                                // which now keeps its queue slot warm and re-engages over TCP
                                // on UDP failure. Count it like an accepted-incomplete peer.
                                if is_primary {
                                    accepted_incomplete_peers =
                                        accepted_incomplete_peers.saturating_add(1);
                                }
                                detached_reask_endpoints.push(source_endpoint_key(&source));
                                tracing::debug!(
                                    "ED2K direct download peer detached to UDP reask file_hash={} peer={}",
                                    result_file_hash,
                                    peer_addr
                                );
                            }
                            Ed2kPeerDownloadOutcome::NoNeededParts => {
                                // No Needed Parts for this file (eMuleBB DS_NONEEDEDPARTS). The
                                // driver runs SwapToAnotherFile afterwards (this
                                // source is moved to another wanted file it serves, if any) and
                                // then NNP-holds the source on this file for the doubled
                                // 58-minute reask cycle instead of dropping it.
                                if is_primary {
                                    no_needed_parts_sources.push(result_source);
                                }
                                tracing::debug!(
                                    "ED2K direct download peer reported no needed parts file_hash={} peer={}",
                                    result_file_hash,
                                    peer_addr
                                );
                            }
                            Ed2kPeerDownloadOutcome::FileNotFound => {
                                // OP_FILEREQANSNOFIL (or AICH-mismatch-as-FNF): the driver
                                // dead-lists the (source, file) pair for 45 minutes and drops
                                // the source afterwards (oracle ListenSocket.cpp:645-661).
                                if is_primary {
                                    file_not_found_sources.push(result_source);
                                }
                                tracing::debug!(
                                    "ED2K direct download peer answered file-not-found file_hash={} peer={}",
                                    result_file_hash,
                                    peer_addr
                                );
                            }
                        }
                    }
                }
                Err(error) => {
                    let endpoint = source_endpoint_key(&source);
                    if Some(endpoint) != prepared_endpoint {
                        retryable_error_seen |= is_retryable_direct_download_error(&error);
                        // A peer worker can fail local metadata admission after
                        // receiving a connection permit but before sending anything.
                        if crate::download_preparation::source_local_capacity_refused(&error) {
                            local_retry_endpoints.insert(endpoint);
                        }
                    }
                    tracing::warn!(
                        "ED2K direct download peer failed file_hash={} peer={}: {error}",
                        file_hash_hex,
                        peer_addr
                    );
                    last_error = Some(error);
                }
            }

            if invalid_report {
                abort_and_drain_direct_downloads(
                    &mut active_downloads,
                    &mut detached_reask_endpoints,
                )
                .await;
                retryable_error_seen = false;
                break;
            }
            if completed_primary_manifest {
                if !active_downloads.is_empty() {
                    // A queued source can own a reverse upload without holding a block lease.
                    transfer_runtime
                        .settle_completed_direct_peers(job_token)
                        .await;
                }
                abort_and_drain_direct_downloads(
                    &mut active_downloads,
                    &mut detached_reask_endpoints,
                )
                .await;
                return Ok(DirectDownloadOutcome {
                    completed: true,
                    accepted_incomplete_peers,
                    last_error: last_error.take(),
                    detached_reask_endpoints: detached_reask_endpoints.clone(),
                    local_retry_endpoints,
                    no_needed_parts_sources: no_needed_parts_sources.clone(),
                    file_not_found_sources: file_not_found_sources.clone(),
                    alternate_file_outcomes: alternate_file_outcomes.clone(),
                });
            }

            spawn_pending_ed2k_direct_downloads(
                &mut active_downloads,
                &mut pending_sources,
                &spawn_context,
                max_parallel_download_peers,
                &mut prepared,
                &mut local_retry_endpoints,
            );
        }

        // A later read failure cannot erase handoffs already accepted by UDP.
        let completed = match read_manifest().await {
            Ok(manifest) => manifest.completed,
            Err(error) => {
                if last_error.is_none() {
                    last_error = Some(error);
                }
                false
            }
        };
        let outcome = DirectDownloadOutcome {
            completed,
            accepted_incomplete_peers,
            last_error: last_error.take(),
            detached_reask_endpoints: detached_reask_endpoints.clone(),
            local_retry_endpoints: local_retry_endpoints.clone(),
            no_needed_parts_sources: no_needed_parts_sources.clone(),
            file_not_found_sources: file_not_found_sources.clone(),
            alternate_file_outcomes: alternate_file_outcomes.clone(),
        };
        if outcome.completed
            || outcome.accepted_incomplete_peers != 0
            || !outcome.no_needed_parts_sources.is_empty()
            || !outcome.file_not_found_sources.is_empty()
        {
            return Ok(outcome);
        }

        let Some(deadline) = retry_deadline else {
            return Ok(outcome);
        };
        if !retryable_error_seen || tokio::time::Instant::now() >= deadline {
            return Ok(outcome);
        }

        last_error = outcome.last_error;
        retry_round = retry_round.saturating_add(1);
        tracing::debug!(
            "ED2K direct download retrying loopback sources file_hash={} retry_round={}",
            file_hash_hex,
            retry_round
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn abort_and_drain_direct_downloads(
    active: &mut JoinSet<crate::ed2k_direct_download_types::DirectDownloadJoin>,
    detached: &mut Vec<(Ipv4Addr, u16)>,
) {
    active.abort_all();
    while let Some(joined) = active.join_next().await {
        // A producer can finish its UDP handoff before the abort is observed.
        // Its accepted owner must survive even if this round cannot continue.
        if let Ok((_, source, Ok(report))) = joined
            && report.file_outcomes.iter().any(|result| {
                matches!(
                    result.outcome,
                    Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask
                )
            })
        {
            detached.push(source_endpoint_key(&source));
        }
    }
}

fn spawn_pending_ed2k_direct_downloads<DownloadFn, DownloadFuture>(
    active_downloads: &mut JoinSet<DirectDownloadJoin>,
    pending_sources: &mut VecDeque<Ed2kFoundSource>,
    context: &DirectDownloadSpawnContext<'_, DownloadFn>,
    max_parallel_download_peers: usize,
    prepared: &mut Option<crate::ed2k_direct_download_types::PreparedDirectDownload>,
    local_retry_endpoints: &mut HashSet<(Ipv4Addr, u16)>,
) where
    DownloadFn: Fn(
            Ipv4Addr,
            Ed2kFoundSource,
            Ed2kHelloIdentity,
            Arc<Ed2kSecureIdent>,
            Arc<Ed2kTransferRuntime>,
            emulebb_metadata::JobToken,
            String,
            u64,
            Duration,
        ) -> DownloadFuture
        + Clone
        + Send
        + Sync
        + 'static,
    DownloadFuture: Future<Output = Result<Ed2kPeerDownloadReport>> + Send + 'static,
{
    while active_downloads.len() < max_parallel_download_peers {
        let Some(source) = pending_sources.pop_front() else {
            break;
        };
        if prepared
            .as_ref()
            .is_some_and(|ready| source_endpoint_key(&ready.source) == source_endpoint_key(&source))
        {
            let ready = prepared.take().expect("matched prepared connection");
            let peer_addr = SocketAddr::new(IpAddr::V4(source.ip), source.tcp_port);
            // WHY: this future already owns a Native connection permit. A second
            // admission would deadlock at a full cap and discard a usable socket.
            active_downloads.spawn(async move { (peer_addr, source, ready.download.await) });
            continue;
        }
        // Global connection budget (eMule CListenSocket::TooManySockets): the
        // shared coordinator caps concurrent outgoing source connections and
        // the new-connection per-5s rate across ALL transfers. When no slot is
        // available, leave the source pending (push it back) for the next cycle
        // rather than dropping it, and stop spawning this round.
        let admission = context.transfer_runtime.try_admit_source_connection();
        let budget = admission.decision();
        crate::diag_sched::source_conn_budget(budget, context.file_hash_hex, &source);
        let budget_permit = match admission {
            Ed2kSourceConnectionAdmission::Admitted { permit, .. } => permit,
            Ed2kSourceConnectionAdmission::Denied { .. } => {
                pending_sources.push_front(source);
                tracing::debug!(
                    "ED2K direct download deferred by connection budget file_hash={} active={}",
                    context.file_hash_hex,
                    active_downloads.len()
                );
                break;
            }
        };
        local_retry_endpoints.remove(&source_endpoint_key(&source));
        let transfer_runtime = Arc::clone(context.transfer_runtime);
        let secure_ident = Arc::clone(context.secure_ident);
        let download_peer = context.download_peer.clone();
        let file_name = context.file_name.to_string();
        let file_hash_hex = context.file_hash_hex.to_string();
        let peer_addr = SocketAddr::new(IpAddr::V4(source.ip), source.tcp_port);
        tracing::debug!(
            "ED2K direct download attempt file_hash={} peer={} client_id={} obfuscated={} has_user_hash={} retry_round={}",
            file_hash_hex,
            peer_addr,
            source.client_id,
            source.obfuscated,
            source.user_hash.is_some(),
            context.retry_round
        );
        let job_token = context.job_token;
        let bind_ip = context.bind_ip;
        let hello_identity = context.hello_identity.clone();
        let file_size = context.file_size;
        let connect_timeout = context.connect_timeout;
        active_downloads.spawn(async move {
            let _budget_permit = budget_permit;
            let result = download_peer(
                bind_ip,
                source.clone(),
                hello_identity,
                secure_ident,
                transfer_runtime,
                job_token,
                file_name,
                file_size,
                connect_timeout,
            )
            .await;
            (peer_addr, source, result)
        });
    }
}
