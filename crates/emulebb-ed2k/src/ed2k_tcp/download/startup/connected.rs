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
            })
    });
    let mut stalled = false;
    let alternate = files
        .get(1)
        .map(|file| (file.job_token, file.file_hash, file.current_source_count));
    for (file_index, file) in files.into_iter().enumerate() {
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
            reask_register: reask_register.clone(),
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
    let mut signal = stop.as_ref().map(|stop| stop.completed.clone());
    let session = drive_download_session_with_stop(options, stop);
    tokio::pin!(session);
    tokio::select! {
        biased;
        result = &mut session => Some(result),
        () = DirectPeerStop::wait(signal.as_mut()) => {
            tokio::time::timeout(Duration::from_millis(500), session).await.ok()
        }
    }
}
