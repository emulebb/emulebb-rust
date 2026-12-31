//! One file-switch loop for ordinary and prepared physical connections.
use super::super::session::PreparedDownloadSession;
use super::*;

pub(in crate::ed2k_tcp) struct ConnectedDownloadOptions<'a> {
    pub peer: Box<ConnectedPeer>,
    pub hello_identity: Ed2kHelloIdentity,
    pub secure_ident: &'a Ed2kSecureIdent,
    pub transfer_runtime: &'a Ed2kTransferRuntime,
    pub timeout: Duration,
    pub peer_user_hash: Option<[u8; 16]>,
    pub peer_connect_options: Option<u8>,
    pub prepared: Option<PreparedDownloadSession>,
    pub selector: Option<&'a dyn Ed2kPeerFileSelector>,
    pub upload_context: Option<&'a Ed2kPeerUploadContext>,
    pub established_context: Option<&'a Ed2kEstablishedPeerContext>,
    pub reask_register: Option<crate::ed2k_client_udp::ReaskSourceHandle>,
}

pub(in crate::ed2k_tcp) async fn prepare_peer_download_files(
    runtime: &Ed2kTransferRuntime,
    files: &[Ed2kPeerDownloadFile],
    source: Ed2kSourceHint,
) -> Result<()> {
    for file in files {
        let job = new_transfer_job(
            file.job_token,
            file.file_hash,
            file.display_name.clone(),
            file.file_size,
        );
        runtime.ensure_job(&job).await?;
        runtime
            .remember_source(file.job_token, source.clone())
            .await?;
    }
    Ok(())
}

pub(in crate::ed2k_tcp) async fn drive_connected_download_files(
    options: ConnectedDownloadOptions<'_>,
    files: Vec<Ed2kPeerDownloadFile>,
) -> Result<Ed2kPeerDownloadReport> {
    let ConnectedDownloadOptions {
        mut peer,
        hello_identity,
        secure_ident,
        transfer_runtime,
        timeout,
        peer_user_hash,
        peer_connect_options,
        mut prepared,
        selector,
        upload_context,
        established_context,
        reask_register,
    } = options;
    let peer_addr = peer.dispatcher.peer_addr();
    let ConnectedPeer {
        dispatcher: transport,
        upload: upload_facet,
        connection: connection_state,
        ..
    } = peer.as_mut();
    let initially_prepared = prepared.is_some();
    let mut report = Ed2kPeerDownloadReport {
        file_outcomes: Vec::with_capacity(files.len()),
        terminal_error: None,
    };
    // The watch subscription lives until the socket has been handed over or
    // released. A4AF must not detach a connection from its owning round.
    let mut stop = files.first().and_then(|file| {
        transfer_runtime
            .direct_completion(file.job_token)
            .map(|completed| DirectPeerStop {
                primary: file.job_token,
                completed,
                clean: false,
                boundary: None,
                alternate: None,
            })
    });
    let mut stalled = false;
    let alternate = files
        .get(1)
        .map(|file| (file.job_token, file.file_hash, file.current_source_count));
    let mut files = std::collections::VecDeque::from(files);
    let mut loan = None;
    while let Some(file) = files.pop_front() {
        let file_index = report.file_outcomes.len();
        let file_hash_hex = file.file_hash.to_string();
        if file_index != 0 {
            dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "a4af_connection_swap",
                || format!("file_hash={file_hash_hex}"),
            );
        }
        let options = DownloadSessionOptions {
            job_token: file.job_token,
            dispatcher: &mut *transport,
            peer_addr,
            connection_route: crate::ed2k_transfer::DownloadConnectionRoute::DirectTcp,
            route_source: peer_addr.into(),
            hello_identity: hello_identity.clone(),
            secure_ident,
            transfer_runtime,
            file_hash: file.file_hash,
            file_hash_hex: &file_hash_hex,
            timeout,
            send_initial_requests: true,
            source_exchange_plan: crate::ed2k_transfer::SourceExchangePlan {
                total: file.current_source_count,
                alternate: alternate.filter(|_| file_index == 0),
            },
            initial_hello_complete: initially_prepared || file_index != 0,
            initial_secure_ident_started: initially_prepared || file_index != 0,
            peer_user_hash,
            peer_connect_options,
            connection_state: Some(&mut *connection_state),
            prepared_state: prepared.take(),
            established_context,
            upload_facet: &mut *upload_facet,
            upload_context,
            // A UDP waiter belongs to its original job and endpoint lease.
            reask_register: if loan.is_none() {
                reask_register.clone()
            } else {
                None
            },
        };
        let session_result = drive_until_boundary(options, stop.as_mut())
            .await
            .unwrap_or_else(|| {
                stalled = true;
                Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete)
            });
        match &session_result {
            Ok(Ed2kPeerDownloadOutcome::Completed) => {
                dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "complete", || {
                    format!("file_hash={file_hash_hex}")
                })
            }
            Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete) => dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "accepted_incomplete",
                || format!("file_hash={file_hash_hex}"),
            ),
            Ok(Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask) => dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "queued_detached_udp_reask",
                || format!("file_hash={file_hash_hex}"),
            ),
            Ok(Ed2kPeerDownloadOutcome::NoNeededParts) => dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "no_needed_parts",
                || format!("file_hash={file_hash_hex}"),
            ),
            Ok(Ed2kPeerDownloadOutcome::FileNotFound) => dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "file_not_found",
                || format!("file_hash={file_hash_hex}"),
            ),
            Err(error) => {
                dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "error", || {
                    format!("file_hash={file_hash_hex} error={error}")
                })
            }
        }
        match session_result {
            Ok(outcome) => {
                report.file_outcomes.push(Ed2kPeerFileDownloadOutcome {
                    observed_peer: connection_state
                        .observed_peer_hash()
                        .map(|hash| (peer_addr, hash)),
                    job_token: file.job_token,
                    file_hash: file.file_hash,
                    outcome,
                });
                if file_index == 0 && selector.is_some() {
                    tracing::trace!(
                        job_id = %file.job_token.job_id,
                        boundary = ?stop.as_ref().and_then(|owner| owner.boundary),
                        stalled,
                        upload_active = upload_facet.upload_queue.has_active_grant(),
                        identified = connection_state.observed_peer_hash().is_some(),
                        "checking peer file boundary"
                    );
                }
                if file_index == 0
                    && !stalled
                    && !upload_facet.upload_queue.has_active_grant()
                    && let (Some(selector), Some(owner), Some(hash)) = (
                        selector,
                        stop.as_mut(),
                        connection_state.observed_peer_hash(),
                    )
                    && let Some(boundary) = owner.boundary.take()
                    && (files.is_empty() || boundary == Ed2kPeerFileBoundary::Contended)
                    && !owner.requested()
                    && !transfer_runtime.download_yield_requested(file.job_token)
                    && let Ok(Some(choice)) = tokio::time::timeout(
                        Duration::from_millis(250),
                        selector.select(peer_addr, hash, boundary),
                    )
                    .await
                    .inspect_err(|_| {
                        tracing::debug!(
                            job_id = %file.job_token.job_id,
                            ?boundary,
                            "peer file selection exceeded its deadline"
                        );
                    })
                    && choice.file.file_hash != file.file_hash
                    && choice.file.job_token.job_id != file.job_token.job_id
                    && !owner.requested()
                    && !choice.cancel.iter().any(|cancel| cancel.is_cancelled())
                {
                    // Contention already sent CANCELTRANSFER. End a completed
                    // slot explicitly before requesting the next file. Never
                    // carry acceptance or a partial frame across the boundary.
                    if boundary == Ed2kPeerFileBoundary::Completed {
                        use crate::ed2k_tcp::{OP_CANCELTRANSFER, OP_EDONKEYPROT, encode_packet};
                        let packet = encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]);
                        let release = tokio::time::timeout(
                            Duration::from_millis(250),
                            transport.write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                "cancel_completed_handoff",
                                &packet,
                            ),
                        )
                        .await;
                        if !matches!(release, Ok(Ok(_))) {
                            tracing::debug!(
                                job_id = %file.job_token.job_id,
                                timed_out = release.is_err(),
                                "could not release completed peer grant"
                            );
                            stalled = true;
                            break;
                        }
                    }
                    if !selector.route_current(peer_addr, hash)
                        || !choice
                            .permit
                            .admits(choice.file.file_hash, choice.file.file_size)
                        || transfer_runtime.download_yield_requested(file.job_token)
                        || !transfer_runtime
                            .can_borrow_download_peer(choice.file.job_token, choice.file.file_hash)
                    {
                        break;
                    }
                    // A stalled target must not hold primary settlement.
                    owner.clean = false;
                    owner.alternate = Some((
                        choice.cancel,
                        tokio::time::Instant::now() + timeout.min(Duration::from_secs(30)),
                    ));
                    if owner.requested() || !choice.reservation.commit(&choice.loan) {
                        break;
                    }
                    loan = Some(choice.loan);
                    files.clear();
                    files.push_back(choice.file);
                    continue;
                }
                if !outcome.can_reuse_connection()
                    || stop.as_ref().is_some_and(DirectPeerStop::requested)
                {
                    break;
                }
            }
            Err(error) if report.file_outcomes.is_empty() => {
                upload_facet.release(transfer_runtime).await;
                return Err(error);
            }
            Err(error) => {
                report.terminal_error = Some(error.to_string());
                break;
            }
        }
    }
    drop(loan);
    let reusable = report.terminal_error.is_none()
        && report
            .file_outcomes
            .last()
            .is_some_and(|file| file.outcome.can_reuse_connection());
    if stalled {
        // Close a partial stream locally without blaming the peer.
        peer.upload.retire_locally(transfer_runtime).await;
    } else if reusable
        || (report.terminal_error.is_none() && stop.as_ref().is_some_and(|stop| stop.clean))
    {
        peer.finish_download(
            transfer_runtime,
            established_context.map(|context| &context.callback_sessions),
        )
        .await;
    } else {
        peer.upload.release(transfer_runtime).await;
    }
    drop(stop);
    Ok(report)
}

async fn drive_until_boundary(
    options: DownloadSessionOptions<'_>,
    stop: Option<&mut DirectPeerStop>,
) -> Option<Result<Ed2kPeerDownloadOutcome>> {
    let mut signal = stop.as_deref().cloned();
    let session = drive_download_session_with_stop(options, stop);
    tokio::pin!(session);
    tokio::select! {
        biased;
        result = &mut session => Some(result),
        () = DirectPeerStop::wait(signal.as_mut()) => {
            tokio::time::timeout(DirectPeerStop::GRACE, session).await.ok()
        }
    }
}
