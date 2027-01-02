use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;

use crate::{
    ed2k_server::Ed2kFoundSource,
    ed2k_string::Ed2kStringEncoding,
    ed2k_transfer::{
        AichSourceEvidence, DownloadActivityPeer, DownloadRouteSource, Ed2kResumeManifest,
        Ed2kSourceHint, Ed2kTransferRuntime, Ed2kTransferState, diag_bad_peer,
        download_abuse::{OutOfPartAcceptGuard, OutOfPartDisposition, QueueRankDecision},
    },
};

use super::super::browse::{BrowseIdentity, PeerOrBrowse, read_peer_or_browse};
use super::super::codec::SourceExchangeAnswerError;
use super::super::established_peer::{
    handle_established_kad_callback, record_established_kad_firewall_ack, reply_with_firewall_udp,
    tolerates_unknown_established_opcode,
};
use super::super::{
    DecodedEmuleInfoProfile, Ed2kEstablishedPeerContext, Ed2kFileIdentifier, Ed2kHelloIdentity,
    Ed2kPeerDispatcher, Ed2kPeerUploadContext, Ed2kSecureIdent, FirewallCheckUdpRequest,
    OP_ACCEPTUPLOADREQ, OP_AICHANSWER, OP_AICHFILEHASHANS, OP_AICHREQUEST, OP_ANSWERSOURCES,
    OP_ANSWERSOURCES2, OP_ASKSHAREDDENIEDANS, OP_ASKSHAREDDIRS, OP_ASKSHAREDDIRSANS,
    OP_ASKSHAREDFILES, OP_ASKSHAREDFILESANSWER, OP_ASKSHAREDFILESDIR, OP_ASKSHAREDFILESDIRANS,
    OP_BUDDYPING, OP_BUDDYPONG, OP_CALLBACK, OP_CANCELTRANSFER, OP_CHANGE_CLIENT_ID,
    OP_CHANGE_SLOT, OP_CHATCAPTCHAREQ, OP_CHATCAPTCHARES, OP_COMPRESSEDPART, OP_COMPRESSEDPART_I64,
    OP_EDONKEYPROT, OP_EMULEINFO, OP_EMULEINFOANSWER, OP_EMULEPROT, OP_END_OF_DOWNLOAD,
    OP_FILEDESC, OP_FILEREQANSNOFIL, OP_FILESTATUS, OP_FWCHECKUDPREQ, OP_HASHSETANSWER,
    OP_HASHSETANSWER2, OP_HELLO, OP_HELLOANSWER, OP_KAD_FWTCPCHECK_ACK, OP_MESSAGE,
    OP_MULTIPACKETANSWER, OP_MULTIPACKETANSWER_EXT2, OP_OUTOFPARTREQS, OP_PORTTEST,
    OP_PREVIEWANSWER, OP_PUBLICIP_ANSWER, OP_PUBLICIP_REQ, OP_PUBLICKEY, OP_QUEUERANK,
    OP_QUEUERANKING, OP_REASKCALLBACKTCP, OP_REQFILENAMEANSWER, OP_REQUESTPREVIEW,
    OP_SECIDENTSTATE, OP_SENDINGPART, OP_SENDINGPART_I64, OP_SETREQFILEID, OP_SIGNATURE,
    PeerUploadDispatch, PeerUploadFacet, SourceExchangePeer, begin_persisted_secure_ident_probe,
    build_hello_responses_with_share_policy, decode_aich_file_hash_answer,
    decode_aich_recovery_answer_payload, decode_aich_recovery_request_payload,
    decode_answer_sources_payload, decode_answer_sources2_payload, decode_client_message_payload,
    decode_edonkey_queue_rank_payload, decode_emule_info_profile,
    decode_emule_queue_ranking_payload, decode_exact_file_hash_payload,
    decode_file_status_availability, decode_file_status_body_availability, decode_hashset_answer,
    decode_hashset_answer2, decode_hello_answer_profile, decode_hello_profile,
    decode_optional_file_hash_payload, decode_request_filename_answer,
    decode_request_filename_answer_body, dump_ed2k_tcp_download_meta, encode_aich_recovery_answer,
    encode_aich_recovery_failure_answer, encode_emule_info_answer, encode_packet,
    encode_port_test_answer, encode_public_ip_answer, handle_aich_recovery_answer,
    is_connection_shutdown_error, validate_file_status_part_count,
};
use super::{
    AichRecoveryRequestState, DownloadRequestWindowOutcome, DownloadRequestWindowState,
    PendingCompressedPart, PendingPartRequest, flush_buffered_download_prefixes,
    next_download_read_timeout, pump_aich_recovery_requests, pump_download_request_window,
    reconcile_download_manifest_metadata,
};
mod browse_dial;
mod notify;
mod parts;
mod probe;
mod reask_detach;
mod secure_ident;
mod startup;
mod state;

const PART_RESPONSE_GRACE: Duration = Duration::from_secs(75);

pub use browse_dial::{PeerBrowseDialOptions, browse_disconnected_peer};
use parts::{DownloadPartPacket, handle_download_part_packet};
pub(in crate::ed2k_tcp) use probe::{
    AcceptedFileProbeOptions, AcceptedFileProbeOutcome, probe_accepted_file,
};
pub use probe::{
    Ed2kPeerAvailability, Ed2kPeerProbeOptions, Ed2kPeerProbeOutcome, Ed2kPreparedDownloadOptions,
    Ed2kPreparedPeer, probe_file_from_peer,
};
use reask_detach::incomplete_or_detached_queued_source;
use startup::{DownloadStartupStep, advance_download_startup, upload_request_delay};
pub(in crate::ed2k_tcp) use state::DownloadConnectionState;
use state::DownloadSessionState;

// WHY: a third-party route may reach another listener. Reject only this
// attempt, before binding either direction of the socket to the wrong peer.
fn check_expected_user_hash(expected: Option<[u8; 16]>, observed: [u8; 16]) -> Result<()> {
    anyhow::ensure!(
        expected
            .filter(emulebb_metadata::has_usable_peer_user_hash)
            .is_none_or(|hash| hash == observed),
        "direct source HELLO did not match the expected user hash"
    );
    Ok(())
}

fn apply_emule_info_profile(
    session_state: &mut DownloadSessionState,
    profile: DecodedEmuleInfoProfile,
) {
    if !profile.supported_protocol {
        return;
    }
    session_state.extended_requests.apply_info(&profile);
    // Legacy INFO only describes SX1. SX2 remains owned by HELLO.
    if let Some(version) = profile.source_exchange_version_update(session_state.extended_requests) {
        session_state.remote_source_exchange_version = version;
        session_state.remote_supports_source_exchange = version != 0;
    }
    if let Some(secure_ident) = profile.secure_ident {
        session_state.peer_secure_ident.peer_sec_ident = secure_ident;
        session_state.remote_supports_secure_ident = secure_ident != 0;
    }
    if let Some(port) = profile.udp_port_update(session_state.extended_requests) {
        session_state.peer_udp_port = port;
    }
    if let Some(version) = profile.udp_version {
        session_state.peer_udp_version = version;
    }
    tracing::debug!(
        udp_port = session_state.peer_udp_port,
        udp_version = session_state.peer_udp_version,
        "applied eMule INFO capabilities"
    );
}

fn is_part_response(header: (u8, u8)) -> bool {
    matches!(
        header,
        (OP_EDONKEYPROT, OP_SENDINGPART)
            | (
                OP_EMULEPROT,
                OP_SENDINGPART_I64 | OP_COMPRESSEDPART | OP_COMPRESSEDPART_I64
            )
    )
}

fn check_queue_rank_flood(
    transfer_runtime: &Ed2kTransferRuntime,
    peer_addr: SocketAddr,
    file_hash_hex: &str,
    session_state: &mut DownloadSessionState,
) -> Result<()> {
    let expected = std::mem::take(&mut session_state.queue_rank_pending);
    match transfer_runtime.note_download_queue_rank(
        peer_addr,
        session_state.peer_user_hash,
        expected,
        session_state.upload_accepted,
    ) {
        QueueRankDecision::Accept => Ok(()),
        QueueRankDecision::Disconnect {
            unsolicited_count,
            tracked_bad_requests,
        } => anyhow::bail!(
            "QR flood from {peer_addr}: unsolicited={unsolicited_count} tracked_bad_requests={tracked_bad_requests}"
        ),
        QueueRankDecision::Ban {
            unsolicited_count,
            tracked_bad_requests,
        } => {
            diag_bad_peer::download_queue_rank_flood(
                &peer_addr.to_string(),
                session_state.peer_user_hash,
                file_hash_hex,
                unsolicited_count,
                tracked_bad_requests,
            );
            transfer_runtime.ban_client(
                match peer_addr.ip() {
                    std::net::IpAddr::V4(ip) => Some(ip),
                    std::net::IpAddr::V6(_) => None,
                },
                session_state.peer_user_hash,
            );
            anyhow::bail!("QR flood from {peer_addr}")
        }
    }
}

async fn remember_connected_peer_source(
    transfer_runtime: &Ed2kTransferRuntime,
    job_token: emulebb_metadata::JobToken,
    peer_addr: SocketAddr,
    user_hash: [u8; 16],
    connect_options: u8,
) -> Result<()> {
    transfer_runtime
        .remember_source(
            job_token,
            Ed2kSourceHint {
                ip: peer_addr.ip().to_string(),
                tcp_port: peer_addr.port(),
                user_hash: Some(hex::encode(user_hash)),
                connect_options: Some(connect_options),
                file_comment: String::new(),
                file_rating: 0,
            },
        )
        .await
}

fn connected_peer_source(
    peer_addr: SocketAddr,
    user_hash: Option<[u8; 16]>,
    connect_options: Option<u8>,
) -> Ed2kSourceHint {
    Ed2kSourceHint {
        ip: peer_addr.ip().to_string(),
        tcp_port: peer_addr.port(),
        user_hash: user_hash.map(hex::encode),
        connect_options,
        file_comment: String::new(),
        file_rating: 0,
    }
}

async fn remember_peer_file_name(
    transfer_runtime: &Ed2kTransferRuntime,
    job_token: emulebb_metadata::JobToken,
    owner: DownloadRouteSource,
    session_state: &DownloadSessionState,
    raw_name: &str,
) -> Result<()> {
    let software = (!session_state.peer_client_software.is_empty())
        .then_some(session_state.peer_client_software.as_str());
    if let DownloadRouteSource::Endpoint(endpoint) = owner {
        let hint = connected_peer_source(
            endpoint,
            session_state.peer_user_hash,
            session_state.peer_connect_options,
        );
        transfer_runtime
            .remember_source_file_name(job_token, Some(hint), raw_name, software, "peer", None)
            .await
    } else {
        transfer_runtime
            .remember_callback_file_name(
                job_token,
                session_state.peer_user_hash,
                raw_name,
                software,
            )
            .await
    }
}

/// Outcome of one outbound ED2K peer download attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kPeerDownloadOutcome {
    /// The peer contributed enough data for the manifest to complete.
    Completed,
    /// The peer accepted the session but the transfer did not complete before the
    /// peer closed or the attempt timed out.
    AcceptedButIncomplete,
    /// The peer queued us and is UDP-reask eligible, so the session detached its TCP
    /// socket onto the UDP reask loop (eMuleBB `QueuedDetached`); the driver must not
    /// reconnect (the reask loop keeps the slot warm + re-engages on UDP failure).
    QueuedDetachedForUdpReask,
    /// This source has No Needed Parts for this file (`DS_NONEEDEDPARTS`):
    /// we already hold every part it offers, or it lacks the
    /// parts we still need. Full A4AF immediately switches this live connection
    /// to the next wanted file, then the driver records the NNP hold on this
    /// relation (`CUpDownClient::SwapToAnotherFile`).
    NoNeededParts,
    /// The peer answered our file request with `OP_FILEREQANSNOFIL` (it no longer
    /// has the file), or advertised an AICH root that conflicts with our trusted
    /// one — which the oracle treats exactly like an FNF answer
    /// (`DownloadClient.cpp:2971-3004`). The driver dead-lists the (source, file)
    /// pair for 45 minutes and drops the source (oracle `ListenSocket.cpp:645-661`:
    /// `m_DeadSourceList.AddDeadSource` + swap-or-`RemoveSource`). Full A4AF
    /// continues on the best other wanted file over this connection when present.
    FileNotFound,
}
impl Ed2kPeerDownloadOutcome {
    /// WHY: an interrupted read can leave the dispatcher partway through a
    /// frame. Only clean file transitions can transfer ownership or switch files.
    pub(in crate::ed2k_tcp) const fn can_reuse_connection(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::NoNeededParts | Self::FileNotFound
        )
    }
}

pub(in crate::ed2k_tcp) struct DownloadSessionOptions<'a> {
    pub(in crate::ed2k_tcp) job_token: emulebb_metadata::JobToken,
    pub(in crate::ed2k_tcp) dispatcher: &'a mut Ed2kPeerDispatcher,
    pub(in crate::ed2k_tcp) peer_addr: SocketAddr,
    pub(in crate::ed2k_tcp) connection_route: crate::ed2k_transfer::DownloadConnectionRoute,
    pub(in crate::ed2k_tcp) route_source: DownloadRouteSource,
    pub(in crate::ed2k_tcp) hello_identity: Ed2kHelloIdentity,
    pub(in crate::ed2k_tcp) secure_ident: &'a Ed2kSecureIdent,
    pub(in crate::ed2k_tcp) transfer_runtime: &'a Ed2kTransferRuntime,
    pub(in crate::ed2k_tcp) file_hash: Ed2kHash,
    pub(in crate::ed2k_tcp) file_hash_hex: &'a str,
    pub(in crate::ed2k_tcp) timeout: Duration,
    pub(in crate::ed2k_tcp) send_initial_requests: bool,
    pub(in crate::ed2k_tcp) source_exchange_plan: crate::ed2k_transfer::SourceExchangePlan,
    pub(in crate::ed2k_tcp) initial_hello_complete: bool,
    pub(in crate::ed2k_tcp) initial_secure_ident_started: bool,
    pub(in crate::ed2k_tcp) peer_user_hash: Option<[u8; 16]>,
    pub(in crate::ed2k_tcp) peer_connect_options: Option<u8>,
    /// Mutable connection-scoped profile reused across A4AF file sessions.
    /// Otherwise initialize from the explicit HELLO/security fields above.
    pub(in crate::ed2k_tcp) connection_state: Option<&'a mut DownloadConnectionState>,
    /// An owned probe's file/hello state, retained on the same physical socket.
    pub(in crate::ed2k_tcp) prepared_state: Option<PreparedDownloadSession>,
    pub(in crate::ed2k_tcp) established_context: Option<&'a Ed2kEstablishedPeerContext>,
    pub(in crate::ed2k_tcp) upload_facet: &'a mut PeerUploadFacet,
    pub(in crate::ed2k_tcp) upload_context: Option<&'a Ed2kPeerUploadContext>,
    /// When set (UDP reask enabled), a queued + UDP-eligible source detaches its TCP
    /// socket onto UDP reask via this handle. `None` keeps the legacy TCP-only path.
    pub(in crate::ed2k_tcp) reask_register: Option<crate::ed2k_client_udp::ReaskSourceHandle>,
}

struct ReceivedDownloadPacket {
    packet: crate::ed2k_tcp::EmuleTcpPacket,
    received_at: std::time::Instant,
}

pub(in crate::ed2k_tcp) struct PreparedDownloadSession {
    state: DownloadSessionState,
    metadata: std::collections::VecDeque<ReceivedDownloadPacket>,
}

impl PreparedDownloadSession {
    /// The peer promoted a request it had already queued. Feed the actual
    /// acceptance through the normal guard and scheduling path exactly once.
    pub(in crate::ed2k_tcp) fn returning_grant(
        packet: crate::ed2k_tcp::EmuleTcpPacket,
        connection: &DownloadConnectionState,
        peer_hash: [u8; 16],
        connect_options: u8,
        stop: tokio_util::sync::CancellationToken,
        bitmap: Option<std::sync::Arc<[bool]>>,
    ) -> Self {
        let mut state = DownloadSessionState::new(
            true,
            true,
            false,
            Some(peer_hash),
            Some(connect_options),
            Some(connection),
        );
        state.returning_grant_stop = Some(stop);
        state.upload_requested = true;
        state.startup_file_requests_sent = bitmap.is_some();
        state.startup_file_response_received = bitmap.is_some();
        state.peer_part_bitmap = bitmap;
        Self {
            state,
            metadata: [ReceivedDownloadPacket {
                packet,
                received_at: std::time::Instant::now(),
            }]
            .into(),
        }
    }
}

/// The primary file can settle on another socket before this peer grants
/// any blocks. Only a clean packet boundary may transfer the reverse upload.
#[derive(Clone)]
pub(super) struct DirectPeerStop {
    pub(super) primary: emulebb_metadata::JobToken,
    pub(super) completed: tokio::sync::watch::Receiver<bool>,
    pub(super) clean: bool,
    pub(super) boundary: Option<super::startup::Ed2kPeerFileBoundary>,
    pub(super) alternate: Option<(
        [tokio_util::sync::CancellationToken; 2],
        tokio::time::Instant,
    )>,
}

impl DirectPeerStop {
    // Limit how long a local stop may wait to reach a reusable frame boundary.
    pub(super) const GRACE: Duration = Duration::from_millis(500);

    /// Stop at a frame boundary when another owner can continue the upload.
    /// None means the stream must be retired. Never time out storage here.
    async fn finish_frame<T>(
        protect_upload: bool,
        stopped: impl Future<Output = ()>,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        tokio::pin!(work);
        tokio::select! {
            biased;
            () = stopped => {
                if protect_upload {
                    tokio::time::timeout(Self::GRACE, work).await.ok()
                } else {
                    None
                }
            }
            result = &mut work => Some(result),
        }
    }

    pub(super) fn requested(&self) -> bool {
        *self.completed.borrow()
            || self.alternate.as_ref().is_some_and(|(cancel, deadline)| {
                tokio::time::Instant::now() >= *deadline
                    || cancel.iter().any(|token| token.is_cancelled())
            })
    }

    pub(super) async fn wait(signal: Option<&mut Self>) {
        let Some(signal) = signal else {
            return std::future::pending().await;
        };
        tokio::select! {
            // Dropping a storage generation is not a completion notification.
            Ok(_) = signal.completed.wait_for(|done| *done) => {}
            () = async {
                if let Some(([primary,target], deadline)) = &signal.alternate {
                    tokio::select! {
                        () = primary.cancelled() => {}
                        () = target.cancelled() => {}
                        () = tokio::time::sleep_until(*deadline) => {}
                    }
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
}

pub(in crate::ed2k_tcp) async fn drive_download_session(
    options: DownloadSessionOptions<'_>,
) -> Result<Ed2kPeerDownloadOutcome> {
    drive_download_session_with_stop(options, None).await
}

pub(super) async fn drive_download_session_with_stop(
    options: DownloadSessionOptions<'_>,
    stop: Option<&mut DirectPeerStop>,
) -> Result<Ed2kPeerDownloadOutcome> {
    // WHY: joining two peers can overflow the thread stack when each caller
    // embeds the entire duplex packet loop. Pin it once per file session so
    // direct and callback owners still poll and cancel it in place.
    Box::pin(run_download_session(options, stop)).await
}

async fn run_download_session(
    options: DownloadSessionOptions<'_>,
    mut stop: Option<&mut DirectPeerStop>,
) -> Result<Ed2kPeerDownloadOutcome> {
    let DownloadSessionOptions {
        job_token,
        dispatcher: transport,
        peer_addr,
        connection_route,
        route_source,
        hello_identity,
        secure_ident,
        transfer_runtime,
        file_hash,
        file_hash_hex,
        timeout,
        send_initial_requests,
        source_exchange_plan,
        initial_hello_complete,
        initial_secure_ident_started,
        peer_user_hash,
        peer_connect_options,
        reask_register,
        connection_state,
        prepared_state,
        established_context,
        upload_facet,
        upload_context,
    } = options;
    const QUEUE_RANK_GRACE: Duration = Duration::from_secs(75);
    // eMule keeps a pending block scheduler that is broader than one live wire
    // request. We mirror that with one claimed piece, a queued-vs-unqueued
    // block list, and wire packets that carry up to three queued ranges.
    let mut pending_part_requests: Vec<PendingPartRequest> = Vec::new();
    let mut pending_compressed_parts: Vec<PendingCompressedPart> = Vec::new();
    let mut manifest = transfer_runtime.manifest(job_token).await?;
    let Some(scheduling_yield) = transfer_runtime.download_yield_signal(job_token) else {
        return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
    };
    anyhow::ensure!(
        manifest.file_hash == file_hash_hex,
        "download session hash differs from its captured job"
    );
    let mut request_file_identifier = Ed2kFileIdentifier::from_manifest(&manifest)?;
    let (mut session_state, mut prepared_metadata) = if let Some(prepared) = prepared_state {
        (prepared.state, prepared.metadata)
    } else {
        (
            DownloadSessionState::new(
                initial_hello_complete,
                initial_secure_ident_started,
                true,
                peer_user_hash.filter(|_| initial_hello_complete),
                peer_connect_options,
                connection_state.as_deref(),
            ),
            std::collections::VecDeque::new(),
        )
    };
    // Preserve the queued HighID endpoint for a returning grant. A
    // firewalled peer has no direct endpoint. Its observed socket belongs
    // only to transport diagnostics and abuse checks.
    let source_addr = match route_source {
        DownloadRouteSource::Endpoint(endpoint) => endpoint,
        _ => peer_addr,
    };
    let source = if connection_route == crate::ed2k_transfer::DownloadConnectionRoute::DirectTcp
        && session_state.returning_grant_stop.is_none()
        && route_source == DownloadRouteSource::Endpoint(peer_addr)
    {
        DownloadActivityPeer::outbound(peer_addr)
    } else {
        DownloadActivityPeer::new(route_source, source_addr)
    };
    // A returning grant can be retired by the queue owner. Reuse the
    // session's cooperative cancellation path so buffered prefixes flush.
    let redundant_peer = session_state
        .returning_grant_stop
        .take()
        .unwrap_or_default();
    session_state.source_exchange_plan = source_exchange_plan;
    if let Some(context) = established_context {
        session_state.peer_secure_ident.server_state =
            Some(std::sync::Arc::clone(&context.server_state));
    }
    let mut aich_source = transfer_runtime.open_aich_recovery_source(&manifest);
    if session_state.hello_complete
        && let (Some(peer), Some(hash)) = (session_state.browse_peer, session_state.peer_user_hash)
    {
        let peer = transport.browse.apply_legacy_info(peer);
        session_state.browse_peer = Some(peer);
        peer.bind(
            transfer_runtime,
            hash,
            peer_addr,
            &mut transport.browse.session,
        );
    }

    let local_download_stop = || scheduling_yield.is_cancelled() || redundant_peer.is_cancelled();
    let wait_for_local_stop = || async {
        tokio::select! {
            () = scheduling_yield.cancelled() => {},
            () = redundant_peer.cancelled() => {},
        }
    };
    let session_result = async {
        let mut first_read_poll = None;
        let mut active_route = None;
        loop {
            if manifest.completed || manifest.final_rehash_pending {
                return Ok(Ed2kPeerDownloadOutcome::Completed);
            }
            let protect_upload = stop.is_some() && upload_facet.upload_queue.has_active_grant();
            if let Some(direct) = stop.as_deref_mut()
                && (direct.requested() || (protect_upload && local_download_stop()))
            {
                // Release only the peer's grant for our download. The independent
                // reverse slot and the sole dispatcher move to the listener.
                if protect_upload && session_state.upload_requested {
                    let cancel = encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]);
                    let write = transport.write_all_diagnostic(
                        "native_download", peer_addr, "cancel_local_download", &cancel,
                    );
                    match tokio::time::timeout(DirectPeerStop::GRACE, write).await {
                        Ok(result) => result?,
                        Err(_) => {
                            upload_facet.retire_locally(transfer_runtime).await;
                            return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
                        }
                    }
                }
                direct.clean = true;
                return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
            }
            if !protect_upload && local_download_stop() {
                tracing::debug!(%peer_addr, job_id = %job_token.job_id,
                    session_payload_down = session_state.session_payload_down,
                    scheduling_yield = scheduling_yield.is_cancelled(),
                    redundant_peer = redundant_peer.is_cancelled(),
                    "download peer cancelled before request scheduling");
                return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
            }
            if session_state.hello_complete && active_route.is_none() {
                if !matches!(route_source, DownloadRouteSource::Endpoint(_)) {
                    transfer_runtime.remember_callback_reply(
                        job_token,
                        route_source,
                        session_state.peer_user_hash,
                        session_state.peer_connect_options,
                        None,
                    ).await?;
                    if !session_state.peer_client_software.is_empty() {
                        transfer_runtime.note_download_source_software(
                            job_token,
                            source,
                            session_state.peer_client_software.clone(),
                        );
                    }
                }
                active_route = Some(transfer_runtime.register_download_connection_route(
                    job_token,
                    route_source,
                    connection_route,
                ));
            }

            if prepared_metadata.is_empty() {
                advance_download_startup(DownloadStartupStep {
                transport,
                peer_addr,
                secure_ident,
                transfer_runtime,
                file_hash: &file_hash,
                file_hash_hex,
                send_initial_requests,
                manifest: &mut manifest,
                request_file_identifier: &request_file_identifier,
                session_state: &mut session_state,
            })
                .await?;
            }

            if let Some(source) = &mut aich_source {
                let evidence = match (
                    session_state.hello_complete && session_state.remote_supports_aich,
                    session_state.peer_advertised_aich_root,
                    &session_state.peer_part_bitmap,
                ) {
                    (true, Some(master), Some(availability)) => Some(AichSourceEvidence {
                        endpoint: peer_addr,
                        user_hash: session_state.peer_user_hash,
                        high_id: !session_state.peer_identity.is_low_id(),
                        busy: false,
                        master,
                        availability: availability.clone(),
                        used_parts: Vec::new(),
                    }),
                    _ => None,
                };
                if let Some(refreshed) = pump_aich_recovery_requests(
                    transport,
                    source,
                    evidence,
                    &file_hash,
                    &manifest,
                    AichRecoveryRequestState {
                        inflight: &mut session_state.aich_request,
                        runtime: transfer_runtime,
                    },
                )
                .await?
                {
                    manifest = refreshed;
                }
            }

            // WHY: a returning grant can outlive its cached bitmap. ACCEPT
            // preserves the slot, but does not prove multipart availability.
            if manifest.md4_hashset_acquired
                && session_state.upload_accepted
                && (manifest.pieces.len() == 1 || session_state.peer_part_bitmap.is_some())
                && !session_state.part_response_timed_out(tokio::time::Instant::now())
            {
                match pump_download_request_window(
                    transport,
                    peer_addr,
                    DownloadRequestWindowState {
                        transfer_runtime,
                        redundant_peer: &redundant_peer,
                        file_hash: &file_hash,
                        file_hash_hex,
                        manifest: &manifest,
                        active_piece_request: &mut session_state.active_piece_request,
                        pending_part_requests: &mut pending_part_requests,
                        peer_part_bitmap: session_state.peer_part_bitmap.as_deref(),
                        peer_user_hash: session_state.peer_user_hash,
                        peer_supports_large_files: session_state.remote_supports_large_files,
                        rare_opportunity: &mut session_state.rare_opportunity,
                        upload_accepted_at: session_state.last_upload_grant_at
                            .unwrap_or_else(tokio::time::Instant::now),
                        completed_block_count: session_state.completed_block_count,
                        session_payload_down: session_state.session_payload_down
                            .saturating_sub(session_state.grant_payload_baseline),
                        part_response_grace: PART_RESPONSE_GRACE,
                    },
                )
                .await?
                {
                    DownloadRequestWindowOutcome::Yielded if protect_upload && local_download_stop() => continue,
                    DownloadRequestWindowOutcome::Yielded => return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete),
                    DownloadRequestWindowOutcome::RequestSent(next_deadline) => {
                        session_state.part_response_deadline = Some(next_deadline);
                    }
                    DownloadRequestWindowOutcome::Contended | DownloadRequestWindowOutcome::NoClaimablePart
                        if session_state.aich_request.is_some()
                            || aich_source.as_ref().is_some_and(|source| source.has_pending()) => {}
                    empty @ (DownloadRequestWindowOutcome::Contended | DownloadRequestWindowOutcome::NoClaimablePart) => {
                        // A useful peer blocked by local reservations keeps the
                        // ordinary reask deadline, as in aMule's endgame requeue.
                        let (operation, event, outcome) = if empty == DownloadRequestWindowOutcome::Contended {
                            ("cancel_contended", "contended_request_window", Ed2kPeerDownloadOutcome::AcceptedButIncomplete)
                        } else {
                            ("cancel_no_needed_parts", "no_needed_parts_request_window", Ed2kPeerDownloadOutcome::NoNeededParts)
                        };
                        // WHY: an accepted upload slot with no locally claimable block is
                        // useful to neither peer. Mirror MFC SendBlockRequests by freeing
                        // the remote slot immediately instead of idling until timeout.
                        let cancel = encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]);
                        transport
                            .write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                operation,
                                &cancel,
                            )
                            .await
                            .with_context(|| {
                                format!("failed to send OP_CANCELTRANSFER to {peer_addr}")
                            })?;
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            event,
                            || format!("file_hash={file_hash_hex}"),
                        );
                        // A successfully written cancellation is distinct from
                        // a timed-out or interrupted frame. Preserve the ordinary
                        // incomplete outcome and its reask deadline.
                        if empty == DownloadRequestWindowOutcome::Contended
                            && pending_compressed_parts.is_empty()
                            && !session_state.aich_hashset_answer_pending
                            && session_state.session_payload_down == 0
                            && let Some(owner) = stop.as_deref_mut()
                            && owner.primary == job_token
                        {
                            owner.clean = true;
                            owner.boundary = Some(super::startup::Ed2kPeerFileBoundary::Contended);
                        }
                        return Ok(outcome);
                    }
                    DownloadRequestWindowOutcome::Idle => {}
                }
            }

            let fallback_poll_delay =
                upload_request_delay(send_initial_requests, &manifest, &session_state);
            let now = tokio::time::Instant::now();
            let first_poll = *first_read_poll.get_or_insert(now);
            let download_read_timeout = next_download_read_timeout(
                now,
                timeout.saturating_sub(now.saturating_duration_since(first_poll)),
                fallback_poll_delay,
                session_state.queued_until,
                session_state.part_response_deadline,
            );
            let read_timeout = upload_facet
                .read_timeout()
                .map_or(download_read_timeout, |upload_timeout| {
                    download_read_timeout.min(upload_timeout)
                });
            // WHY: without a reverse grant, a local stop can close a partial
            // frame. With a grant, stop only at the prefetch boundary so the
            // listener can continue using this dispatcher.
            let Some((read_result, prepared_received_at)) = DirectPeerStop::finish_frame(
                protect_upload, wait_for_local_stop(), async {
                    // WHY: apply already-received metadata through the normal
                    // AICH/name/availability handlers, without another wire ask.
                    if let Some(ReceivedDownloadPacket { packet, received_at }) = prepared_metadata.pop_front() {
                        (PeerOrBrowse::Packet(Ok(Ok(Some(packet)))), Some(received_at))
                    } else {
                        (read_peer_or_browse(transport, read_timeout, "native_download", peer_addr, Some(&mut *upload_facet), async {
                            // Only interrupt the prefetch. Assembly and active writes
                            // advance the stream and must settle before a handoff.
                            tokio::select! {
                                () = DirectPeerStop::wait(stop.as_deref_mut()) => {},
                                () = wait_for_local_stop(), if protect_upload => {},
                                () = async {
                                    if let Some(source) = &mut aich_source {
                                        source.wait(session_state.aich_request.as_ref().map(|permit| permit.deadline())).await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => {},
                            }
                        }).await, None)
                    }
                },
            ).await else {
                tracing::debug!(%peer_addr, job_id = %job_token.job_id,
                    session_payload_down = session_state.session_payload_down,
                    scheduling_yield = scheduling_yield.is_cancelled(),
                    redundant_peer = redundant_peer.is_cancelled(),
                    protect_upload, "closing download peer at local stop");
                if protect_upload {
                    upload_facet.retire_locally(transfer_runtime).await;
                }
                return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
            };
            let read_result = match read_result {
                PeerOrBrowse::LocalWork if local_download_stop() || stop.as_deref().is_some_and(DirectPeerStop::requested) => continue,
                PeerOrBrowse::Upload if protect_upload && local_download_stop() => continue,
                // WHY: an already readable socket can win timeout_at after expiry.
                // Control traffic must not keep a silent block request alive.
                _ if session_state.part_response_timed_out(tokio::time::Instant::now()) => None,
                PeerOrBrowse::Upload if download_read_timeout.is_zero() => {
                    // WHY: a ready upload can win timeout_at on expiry. Start a
                    // new idle interval just as for a timed-out socket read, or
                    // the remaining queue grace repeatedly discards ready work.
                    // Absolute queue and part deadlines still cap the next read.
                    first_read_poll = None;
                    None
                },
                PeerOrBrowse::Upload => {
                    // A paced write may be mid-frame. Allow a short drain on
                    // local stop, then retire a partial stream without blaming
                    // the peer. Keep accepted download storage outside the timer.
                    let Some(active) = DirectPeerStop::finish_frame(
                        protect_upload,
                        wait_for_local_stop(),
                        upload_facet.advance_upload(transfer_runtime, transport),
                    ).await else {
                        if protect_upload {
                            upload_facet.retire_locally(transfer_runtime).await;
                        }
                        return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
                    };
                    if !active? {
                        return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
                    }
                    if (protect_upload && local_download_stop())
                        || !session_state.part_response_timed_out(tokio::time::Instant::now())
                    {
                        continue;
                    }
                    // WHY: while committing one paced upload frame this owner
                    // could not read a timely reverse block. Poll the socket once
                    // without waiting, ahead of any further upload. Only normal
                    // part validation can refresh the expired deadline. A partial
                    // frame must take the terminal timeout path, never resume.
                    first_read_poll = None;
                    tokio::select! {
                        biased;
                        input = transport.read_packet_diagnostic("native_download", peer_addr, "session") => match input {
                            Ok(Some(packet)) if is_part_response((packet.protocol, packet.opcode)) => Some(Ok(Some(packet))),
                            _ => None,
                        },
                        () = std::future::ready(()) => None,
                    }
                }
                PeerOrBrowse::LocalWork => {
                    if aich_source.as_ref().is_some_and(|source| {
                        source.needs_manifest_refresh(manifest.aich_trust_generation)
                    }) {
                        manifest = transfer_runtime.manifest(job_token).await?;
                        request_file_identifier = Ed2kFileIdentifier::from_manifest(&manifest)?;
                    }
                    continue;
                },
                PeerOrBrowse::Command(command) => {
                    if matches!(command, crate::ed2k_tcp::peer_dispatcher::PeerCommand::Browse(_)) {
                        first_read_poll = None;
                    }
                    transport.send_command("native_download", command).await?;
                    continue;
                }
                PeerOrBrowse::Packet(read) => {
                    first_read_poll = None;
                    read.ok()
                },
            };
            let received_at = prepared_received_at.unwrap_or_else(std::time::Instant::now);
            let packet = match read_result {
                Some(Ok(Some(packet))) => packet,
                Some(Ok(None)) => {
                    tracing::debug!(%peer_addr, job_id = %job_token.job_id,
                        session_payload_down = session_state.session_payload_down,
                        "download peer reached EOF");
                    if session_state.hello_complete {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "peer_closed_incomplete",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        return Ok(incomplete_or_detached_queued_source(
                            &reask_register,
                            peer_addr,
                            job_token,
                            file_hash,
                            &session_state,
                            hello_identity.connect_options,
                        ));
                    }
                    anyhow::bail!("peer {peer_addr} closed ED2K download session");
                }
                Some(Err(error)) => {
                    tracing::debug!(%peer_addr, job_id = %job_token.job_id,
                        session_payload_down = session_state.session_payload_down,
                        error = %format_args!("{error:#}"), "download peer read failed");
                    if session_state.hello_complete && is_connection_shutdown_error(&error) {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "peer_shutdown_incomplete",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        return Ok(incomplete_or_detached_queued_source(
                            &reask_register,
                            peer_addr,
                            job_token,
                            file_hash,
                            &session_state,
                            hello_identity.connect_options,
                        ));
                    }
                    return Err(error)
                        .with_context(|| format!("failed to read eD2k packet from {peer_addr}"));
                }
                None => {
                    upload_facet.poll_on_timeout(transfer_runtime, transport, peer_addr).await?;
                    if read_timeout < download_read_timeout
                        && !session_state.part_response_timed_out(tokio::time::Instant::now())
                    {
                        continue;
                    }
                    if fallback_poll_delay.is_some() {
                        continue;
                    }
                    let now = tokio::time::Instant::now();
                    if session_state.queued_until.is_some_and(|deadline| now < deadline) {
                        continue;
                    }
                    if !pending_part_requests.iter().any(|request| request.queued) {
                        session_state.part_response_deadline = None;
                    }
                    if session_state.part_response_deadline.is_some_and(|deadline| now < deadline) {
                        continue;
                    }
                    // A payload timeout requires a part request already written to the wire.
                    // Neither a queue wait nor local cancellation implicates the peer.
                    let payload_timeout = session_state.part_response_timed_out(now)
                        && !scheduling_yield.is_cancelled()
                        && !redundant_peer.is_cancelled();
                    // Partial packet credit can precede a decompressed or flushed block.
                    if session_state.hello_complete
                        && payload_timeout
                        && connection_route == crate::ed2k_transfer::DownloadConnectionRoute::DirectTcp
                        && session_state.session_payload_down == session_state.grant_payload_baseline
                        && pending_compressed_parts.is_empty()
                        && pending_part_requests.iter().all(|request| request.received_end == request.start && request.buffered_credit_bytes == 0)
                        && matches!(route_source, DownloadRouteSource::Endpoint(_))
                    {
                        transfer_runtime.note_empty_granted_slot(job_token,source_addr,session_state.peer_user_hash);
                    }
                    if session_state.hello_complete {
                        tracing::debug!(%peer_addr, job_id = %job_token.job_id,
                            session_payload_down = session_state.session_payload_down,
                            pending_requests = pending_part_requests.len(),
                            "download peer response deadline expired");
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "peer_timeout_incomplete",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        if payload_timeout {
                            if session_state.session_payload_down == session_state.grant_payload_baseline {
                                diag_bad_peer::download_first_payload_timeout(
                                    &peer_addr.to_string(),
                                    session_state.peer_user_hash,
                                    file_hash_hex,
                                );
                            } else {
                                diag_bad_peer::download_idle_timeout(
                                    &peer_addr.to_string(),
                                    session_state.peer_user_hash,
                                    file_hash_hex,
                                );
                            }
                        }
                        return Ok(incomplete_or_detached_queued_source(
                            &reask_register,
                            peer_addr,
                            job_token,
                            file_hash,
                            &session_state,
                            hello_identity.connect_options,
                        ));
                    }
                    anyhow::bail!("timed out waiting for ED2K peer packet from {peer_addr}");
                }
            };
            let hello = match (packet.protocol, packet.opcode) {
                (OP_EDONKEYPROT, OP_HELLO) => Some(decode_hello_profile(&packet.payload)?),
                (OP_EDONKEYPROT, OP_HELLOANSWER) => Some(decode_hello_answer_profile(&packet.payload)?),
                _ => None,
            };
            if let Some(profile) = &hello {
                if session_state.hello_complete {
                    anyhow::ensure!(
                        session_state.peer_user_hash.is_none_or(|hash| hash == profile.identity.user_hash),
                        "eD2k peer {peer_addr} changed its established user hash",
                    );
                } else {
                    // A fresh connection has no observed identity. Only the
                    // original dial request carries the expected hash.
                    check_expected_user_hash(peer_user_hash, profile.identity.user_hash)?;
                }
            }
            upload_facet.extended_requests = session_state.extended_requests;
            upload_facet.note_packet();
            let upload_dispatch = upload_facet
                .handle_packet(
                    transfer_runtime,
                    upload_context,
                    &session_state.peer_secure_ident,
                    transport,
                    "native_download",
                    &packet,
                )
                .await?;
            match upload_dispatch {
                PeerUploadDispatch::Unhandled | PeerUploadDispatch::ContinueDispatch => {}
                PeerUploadDispatch::Handled => continue,
                PeerUploadDispatch::ClosePeer => {
                    if session_state.hello_complete {
                        return Ok(incomplete_or_detached_queued_source(
                            &reask_register,
                            peer_addr,
                            job_token,
                            file_hash,
                            &session_state,
                            hello_identity.connect_options,
                        ));
                    }
                    anyhow::bail!("upload abuse closed eD2k peer {peer_addr}");
                }
            }
            match (packet.protocol, packet.opcode) {
                (OP_EDONKEYPROT, OP_HELLO) => {
                    let hello_profile = hello.expect("HELLO checked before upload dispatch");
                    if !upload_facet
                            .bind_hello(
                                transfer_runtime,
                                peer_addr,
                                hello_identity.connect_options,
                                &hello_profile,
                            )
                            .await
                    {
                        anyhow::bail!("rejected eD2k HELLO identity from {peer_addr}");
                    }
                    if let Some(software) = &hello_profile.client_software {
                        transfer_runtime.note_download_source_software(
                            job_token,
                            source,
                            software.clone(),
                        );
                        session_state.peer_client_software = software.clone();
                    }
                    let wire_identity = transport.current_hello_identity(&hello_identity).await;
                    for reply in build_hello_responses_with_share_policy(
                        &packet.payload, &wire_identity, !transfer_runtime.advertises_shared_files(),
                    )? {
                        transport
                            .write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                "hello_reply",
                                &reply,
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "failed to reply to OP_HELLO during download with {peer_addr}"
                                )
                            })?;
                    }
                    transport.learned_hello(&wire_identity, &hello_profile, established_context.map(|ctx| &ctx.server_state)).await;
                    session_state.hello_complete = true;
                    session_state.peer_user_hash = Some(hello_profile.identity.user_hash);
                    let peer = transport.browse.negotiate_hello(&hello_profile);
                    peer.bind(transfer_runtime, hello_profile.identity.user_hash, peer_addr, &mut transport.browse.session);
                    session_state.browse_peer = Some(peer);
                    // WHY: server search/source rows may not carry a user hash.
                    // The TCP hello is the first durable identity proof for that
                    // endpoint, so upgrade the remembered source before REST
                    // reads expose a hashless peer.
                    if let DownloadRouteSource::Endpoint(endpoint) = route_source {
                        remember_connected_peer_source(
                            transfer_runtime,
                            job_token,
                            endpoint,
                            hello_profile.identity.user_hash,
                            hello_profile.connect_options,
                        )
                        .await?;
                    }
                    session_state.peer_connect_options = Some(hello_profile.connect_options);
                    session_state.capture_peer_udp_capability(&hello_profile);
                    session_state.capture_peer_buddy(&hello_profile);
                    session_state.remote_supports_aich = hello_profile.supports_aich;
                    session_state.remote_supports_secure_ident = hello_profile.supports_secure_ident;
                    session_state.peer_secure_ident.peer_sec_ident = hello_profile.misc_options1.secure_ident;
                    session_state.remote_supports_file_identifiers = hello_profile.supports_file_identifiers;
                    session_state.remote_supports_multipacket = hello_profile.supports_multipacket;
                    session_state.remote_supports_ext_multipacket =
                        hello_profile.supports_ext_multipacket;
                    session_state.remote_supports_unicode =
                        hello_profile.misc_options1.unicode_support;
                    session_state.remote_supports_large_files = hello_profile.supports_large_files;
                    session_state.extended_requests =
                        super::super::hello::ExtendedRequestNegotiation::from_hello(&hello_profile);
                    session_state.remote_source_exchange_version =
                        hello_profile.source_exchange_version;
                    session_state.remote_supports_source_exchange = hello_profile.supports_source_exchange;
                    session_state.remote_supports_source_exchange2 = hello_profile.supports_source_exchange2;
                    if hello_profile.supports_secure_ident
                        && session_state.peer_secure_ident.challenge_for.is_none()
                    {
                        let secure_ident_probe = begin_persisted_secure_ident_probe(
                            &mut session_state.peer_secure_ident, transfer_runtime, session_state.peer_user_hash,
                        );
                        transport
                            .write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                "secure_ident_probe",
                                &secure_ident_probe,
                            )
                            .await
                            .with_context(|| {
                                format!("failed to send OP_SECIDENTSTATE to {peer_addr}")
                            })?;
                        session_state.secure_ident_started = true;
                    }
                }
                (OP_EDONKEYPROT, OP_HELLOANSWER) => {
                    let hello_profile = hello.expect("HELLOANSWER checked before upload dispatch");
                    if !upload_facet
                            .bind_hello(
                                transfer_runtime,
                                peer_addr,
                                hello_identity.connect_options,
                                &hello_profile,
                            )
                            .await
                    {
                        anyhow::bail!("rejected eD2k HELLOANSWER identity from {peer_addr}");
                    }
                    if let Some(software) = &hello_profile.client_software {
                        transfer_runtime.note_download_source_software(
                            job_token,
                            source,
                            software.clone(),
                        );
                    }
                    transport.learned_hello(&hello_identity, &hello_profile, established_context.map(|ctx| &ctx.server_state)).await;
                    session_state.hello_complete = true;
                    session_state.peer_user_hash = Some(hello_profile.identity.user_hash);
                    let peer = transport.browse.negotiate_hello(&hello_profile);
                    peer.bind(transfer_runtime, hello_profile.identity.user_hash, peer_addr, &mut transport.browse.session);
                    session_state.browse_peer = Some(peer);
                    // WHY: server search/source rows may not carry a user hash.
                    // The TCP hello answer is the first durable identity proof
                    // for that endpoint, so upgrade the remembered source before
                    // REST reads expose a hashless peer.
                    if let DownloadRouteSource::Endpoint(endpoint) = route_source {
                        remember_connected_peer_source(
                            transfer_runtime,
                            job_token,
                            endpoint,
                            hello_profile.identity.user_hash,
                            hello_profile.connect_options,
                        )
                        .await?;
                    }
                    session_state.peer_connect_options = Some(hello_profile.connect_options);
                    session_state.capture_peer_udp_capability(&hello_profile);
                    session_state.capture_peer_buddy(&hello_profile);
                    session_state.remote_supports_aich = hello_profile.supports_aich;
                    session_state.remote_supports_secure_ident = hello_profile.supports_secure_ident;
                    session_state.peer_secure_ident.peer_sec_ident = hello_profile.misc_options1.secure_ident;
                    session_state.remote_supports_file_identifiers = hello_profile.supports_file_identifiers;
                    session_state.remote_supports_multipacket = hello_profile.supports_multipacket;
                    session_state.remote_supports_ext_multipacket =
                        hello_profile.supports_ext_multipacket;
                    session_state.remote_supports_unicode =
                        hello_profile.misc_options1.unicode_support;
                    session_state.remote_supports_large_files = hello_profile.supports_large_files;
                    session_state.extended_requests.apply_hello_answer(&hello_profile);
                    session_state.remote_source_exchange_version =
                        hello_profile.source_exchange_version;
                    session_state.remote_supports_source_exchange = hello_profile.supports_source_exchange;
                    session_state.remote_supports_source_exchange2 = hello_profile.supports_source_exchange2;
                    if send_initial_requests
                        && hello_profile.supports_secure_ident
                        && session_state.peer_secure_ident.challenge_for.is_none()
                    {
                        let secure_ident_probe = begin_persisted_secure_ident_probe(
                            &mut session_state.peer_secure_ident, transfer_runtime, session_state.peer_user_hash,
                        );
                        transport
                            .write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                "secure_ident_probe",
                                &secure_ident_probe,
                            )
                            .await
                            .with_context(|| {
                                format!("failed to send OP_SECIDENTSTATE to {peer_addr}")
                            })?;
                        session_state.secure_ident_started = true;
                    }
                }
                (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ) => {
                    // WHY: a grant has no file hash. After an A4AF switch only a
                    // request for this file (including a returning grant) can own it.
                    if !session_state.upload_requested {
                        continue;
                    }
                    // MFC marks the next queue rank as solicited even when this
                    // accept is ultimately suppressed.
                    session_state.queue_rank_pending = true;
                    if !session_state.upload_accepted
                        && let OutOfPartAcceptGuard::Suppressed {
                            quarantined,
                            cooldown_remaining,
                            ..
                        } = transfer_runtime.download_out_of_part_accept_guard(
                            source_addr,
                            session_state.peer_user_hash,
                        )
                    {
                        diag_bad_peer::download_accept_suppressed_out_of_part_cooldown(
                            &peer_addr.to_string(),
                            session_state.peer_user_hash,
                            file_hash_hex,
                            quarantined,
                            cooldown_remaining.map(|duration| {
                                u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
                            }),
                        );
                        let suppression = transfer_runtime
                            .note_download_out_of_part_suppression(
                                source_addr,
                                session_state.peer_user_hash,
                            );
                        if suppression.newly_quarantined {
                            diag_bad_peer::download_out_of_part_reqs_suppression_quarantine(
                                &peer_addr.to_string(),
                                session_state.peer_user_hash,
                                file_hash_hex,
                                suppression.long_window_count,
                            );
                        }
                        let cancel = encode_packet(OP_EDONKEYPROT, OP_CANCELTRANSFER, &[]);
                        transport
                            .write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                "cancel_accept_out_of_part_guard",
                                &cancel,
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "failed to send guarded OP_CANCELTRANSFER to {peer_addr}"
                                )
                            })?;
                        session_state.queued_until =
                            Some(tokio::time::Instant::now() + QUEUE_RANK_GRACE);
                        continue;
                    }
                    if !session_state.upload_accepted {
                        session_state.upload_accepted = true;
                        session_state.last_upload_grant_at = Some(tokio::time::Instant::now());
                        session_state.grant_payload_baseline = session_state.session_payload_down;
                        session_state.completed_block_count = 0;
                    }
                    session_state.queued_until = None;
                }
                (OP_EMULEPROT, OP_EMULEINFO | OP_EMULEINFOANSWER) => {
                    let profile = decode_emule_info_profile(&packet.payload)?;
                    transport.browse.observe_emule_info(&profile, session_state.browse_peer.as_mut());
                    apply_emule_info_profile(&mut session_state, profile);
                    upload_facet
                        .apply_emule_info(transfer_runtime, &profile, session_state.extended_requests)
                        .await;
                    if packet.opcode == OP_EMULEINFO {
                        let udp_port = transport.current_hello_udp_port(hello_identity.udp_port).await;
                        transport
                            .write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                "emule_info_answer",
                                &encode_emule_info_answer(udp_port),
                            )
                            .await
                            .with_context(|| {
                                format!("failed to send OP_EMULEINFOANSWER to {peer_addr}")
                            })?;
                    }
                }
                (OP_EMULEPROT, OP_SECIDENTSTATE) => {
                    secure_ident::handle_secident_state(
                        transport,
                        peer_addr,
                        secure_ident,
                        &mut session_state,
                        transfer_runtime,
                        &packet.payload,
                    )
                    .await?;
                }
                (OP_EMULEPROT, OP_PUBLICKEY) => {
                    secure_ident::handle_public_key(
                        transport,
                        peer_addr,
                        secure_ident,
                        &mut session_state,
                        &packet.payload,
                    )
                    .await?;
                }
                (OP_EMULEPROT, OP_SIGNATURE) => {
                    let verdict = secure_ident::handle_signature(
                        transport,
                        peer_addr,
                        secure_ident,
                        &mut session_state,
                        transfer_runtime,
                        &packet.payload,
                    ).await;
                    if let Some(reply) = upload_facet
                        .apply_secure_ident_verdict(
                            transfer_runtime,
                            upload_context,
                            &session_state.peer_secure_ident,
                            verdict,
                        )
                        .await
                    {
                        transport.write_all_diagnostic("native_download", peer_addr, "queue_ranking", &reply).await?;
                    }
                }
                (OP_EMULEPROT, OP_PUBLICIP_REQ) => {
                    if let std::net::IpAddr::V4(peer_ip) = peer_addr.ip() {
                        let reply = encode_public_ip_answer(peer_ip);
                        transport
                            .write_all_diagnostic(
                                "native_download",
                                peer_addr,
                                "public_ip_answer",
                                &reply,
                            )
                            .await
                            .with_context(|| {
                                format!("failed to send OP_PUBLICIP_ANSWER to {peer_addr}")
                            })?;
                    }
                }
                (OP_EMULEPROT, OP_PUBLICIP_ANSWER) => {
                    let seen = notify::handle_public_ip_answer(transport, peer_addr, &packet.payload)?;
                    transport.complete_address_check("native_download", seen).await?;
                }
                (OP_EMULEPROT, OP_CALLBACK) => {
                    if let Some(context) = established_context {
                        if let Some(callback) = handle_established_kad_callback(
                            context,
                            transfer_runtime,
                            &packet.payload,
                            &format!("active {peer_addr}"),
                        )
                        .await?
                        {
                            dump_ed2k_tcp_download_meta(
                                peer_addr,
                                Some(transport.mode),
                                "kad_callback",
                                || format!(
                                    "file_hash={} callback_peer={}:{} buddy_check={} trailing_len={}",
                                    callback.file_hash,
                                    callback.peer_ip,
                                    callback.peer_tcp_port,
                                    hex::encode(callback.buddy_check),
                                    callback.trailing_len
                                ),
                            );
                        }
                    } else {
                        notify::handle_kad_callback(transport, peer_addr, &packet.payload)?;
                    }
                }
                (OP_EMULEPROT, OP_REASKCALLBACKTCP) => {
                    notify::handle_reask_callback_tcp(transport, peer_addr, &packet.payload)?;
                }
                (OP_EMULEPROT, OP_CHATCAPTCHAREQ) => {
                    notify::handle_chat_captcha_request(transport, peer_addr, &packet.payload)?;
                }
                (OP_EMULEPROT, OP_CHATCAPTCHARES) => {
                    notify::handle_chat_captcha_result(transport, peer_addr, &packet.payload)?;
                }
                (OP_EMULEPROT, OP_PORTTEST) => {
                    let reply = encode_port_test_answer();
                    transport
                        .write_all_diagnostic("native_download", peer_addr, "port_test", &reply)
                        .await
                        .with_context(|| format!("failed to send OP_PORTTEST to {peer_addr}"))?;
                }
                (OP_EMULEPROT, OP_KAD_FWTCPCHECK_ACK) => {
                    let accepted = if let Some(context) = established_context {
                        record_established_kad_firewall_ack(context, peer_addr.ip(), transport.origin(), &packet.payload)
                            .await
                    } else {
                        false
                    };
                    notify::handle_kad_firewall_tcp_ack(transport, peer_addr, accepted);
                }
                (OP_EMULEPROT, OP_FWCHECKUDPREQ) => {
                    if let Some(context) = established_context {
                        let request = FirewallCheckUdpRequest::decode(&packet.payload)?;
                        // This peer owns the established download connection for the job.
                        reply_with_firewall_udp(&context.dht, peer_addr.ip(), request, true).await;
                    }
                }
                (OP_EMULEPROT, OP_BUDDYPING) | (OP_EMULEPROT, OP_BUDDYPONG) => {
                    notify::handle_buddy_ping_pong(transport, peer_addr, packet.opcode);
                }
                (OP_EDONKEYPROT, OP_HASHSETANSWER) => {
                    let (returned_hash, hashset) = decode_hashset_answer(&packet.payload)?;
                    if returned_hash != file_hash {
                        anyhow::bail!(
                            "peer {peer_addr} returned hashset for unexpected file {}",
                            returned_hash
                        );
                    }
                    manifest = transfer_runtime
                        .store_md4_hashset(job_token, hashset)
                        .await?;
                }
                (OP_EMULEPROT, OP_HASHSETANSWER2) => {
                    let aich_generation = if session_state.aich_hashset_answer_pending {
                        session_state.aich_hashset_answer_pending = false;
                        session_state.aich_hashset_requested_generation
                    } else {
                        None
                    };
                    let hashset_answer = decode_hashset_answer2(&packet.payload, aich_generation.is_some())?;
                    if !request_file_identifier
                        .matches_relaxed(&hashset_answer.file_identifier)
                    {
                        anyhow::bail!(
                            "peer {peer_addr} returned OP_HASHSETANSWER2 for unexpected file {}",
                            hashset_answer.file_identifier.file_hash
                        );
                    }
                    if hashset_answer.file_identifier.aich_root.is_some() {
                        session_state.peer_advertised_aich_root = hashset_answer.file_identifier.aich_root;
                    }
                    reconcile_download_manifest_metadata(
                        transfer_runtime,
                        file_hash_hex,
                        peer_addr,
                        &mut manifest,
                        &mut request_file_identifier,
                        &hashset_answer.file_identifier,
                    )
                    .await?;
                    if let Some(hashset) = hashset_answer.md4_hashset {
                        manifest = transfer_runtime
                            .store_md4_hashset(job_token, hashset)
                            .await?;
                    }
                    // Unrequested AICH sections cannot establish identity.
                    // Preserve usable MD4 data while ignoring an untrusted tree.
                    if let Some(hashset) = hashset_answer.aich_hashset
                        && let Some(generation) = aich_generation
                    {
                        manifest = transfer_runtime
                            .store_aich_hashset_for_generation(job_token, hashset, generation)
                            .await?;
                        request_file_identifier = Ed2kFileIdentifier::from_manifest(&manifest)?;
                    }
                }
                (OP_EDONKEYPROT, OP_REQFILENAMEANSWER) => {
                    let (returned_hash, returned_file_name) = decode_request_filename_answer(
                        &packet.payload,
                        Ed2kStringEncoding::from_unicode_support(
                            session_state.remote_supports_unicode,
                        ),
                    )?;
                    if returned_hash != file_hash {
                        anyhow::bail!(
                            "OP_REQFILENAMEANSWER hash mismatch {} expected {}",
                            returned_hash,
                            file_hash
                        );
                    }
                    remember_peer_file_name(
                        transfer_runtime,
                        job_token,
                        route_source,
                        &session_state,
                        &returned_file_name,
                    )
                    .await?;
                    record_filename_answer_availability(
                        transfer_runtime,
                        job_token,
                        route_source,
                        &mut session_state,
                        manifest.pieces.len(),
                        received_at,
                    );
                    request_file_identifier = Ed2kFileIdentifier::from_manifest(&manifest)?;
                    session_state.startup_file_response_received = true;
                }
                (OP_EDONKEYPROT, OP_FILESTATUS) => {
                    let (returned_hash, availability) =
                        decode_file_status_availability(&packet.payload)?;
                    if returned_hash != file_hash {
                        anyhow::bail!(
                            "peer {peer_addr} returned file status for unexpected file {}",
                            returned_hash
                        );
                    }
                    validate_file_status_part_count(
                        u16::try_from(availability.len()).unwrap_or(u16::MAX),
                        manifest.file_size,
                    )?;
                    let bitmap = record_source_part_availability(
                        transfer_runtime,
                        job_token,
                        route_source,
                        &session_state,
                        availability,
                        manifest.pieces.len(),
                        received_at,
                    );
                    if !peer_holds_needed_part(&manifest, &bitmap) {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "no_needed_parts_filestatus",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        return Ok(Ed2kPeerDownloadOutcome::NoNeededParts);
                    }
                    session_state.peer_part_bitmap = Some(bitmap.into());
                    session_state.startup_file_response_received = true;
                }
                (OP_EMULEPROT, OP_MULTIPACKETANSWER) => {
                    let returned_hash = Ed2kHash::from_bytes(
                        packet
                            .payload
                            .get(..16)
                            .context("short OP_MULTIPACKETANSWER file hash")?
                            .try_into()?,
                    );
                    if returned_hash != file_hash {
                        anyhow::bail!(
                            "peer {peer_addr} returned OP_MULTIPACKETANSWER for unexpected file {}",
                            returned_hash
                        );
                    }
                    let mut remaining = &packet.payload[16..];
                    let mut returned_file_name = None;
                    let mut returned_aich_root = None;
                    while let Some((&sub_opcode, rest)) = remaining.split_first() {
                        remaining = rest;
                        match sub_opcode {
                            OP_REQFILENAMEANSWER => {
                                let (file_name, rest) = decode_request_filename_answer_body(
                                    remaining,
                                    Ed2kStringEncoding::from_unicode_support(
                                        session_state.remote_supports_unicode,
                                    ),
                                )?;
                                remaining = rest;
                                returned_file_name = Some(file_name);
                            }
                            OP_FILESTATUS => {
                                let (availability, rest) =
                                    decode_file_status_body_availability(remaining)?;
                                validate_file_status_part_count(
                                    u16::try_from(availability.len()).unwrap_or(u16::MAX),
                                    manifest.file_size,
                                )?;
                                session_state.peer_part_bitmap =
                                    Some(record_source_part_availability(
                                        transfer_runtime,
                                        job_token,
                                        route_source,
                                        &session_state,
                                        availability,
                                        manifest.pieces.len(),
                                        received_at,
                                    ).into());
                                remaining = rest;
                            }
                            OP_AICHFILEHASHANS => {
                                if remaining.len() < 20 {
                                    anyhow::bail!(
                                        "short OP_MULTIPACKETANSWER AICH root {}",
                                        remaining.len()
                                    );
                                }
                                returned_aich_root = Some(remaining[..20].try_into()?);
                                remaining = &remaining[20..];
                            }
                            _ => {
                                diag_bad_peer::packet_invalid_multipacket_subopcode(
                                    &peer_addr.to_string(),
                                    session_state.peer_user_hash,
                                    sub_opcode,
                                );
                                anyhow::bail!(
                                    "unsupported OP_MULTIPACKETANSWER sub-op 0x{sub_opcode:02X}"
                                );
                            }
                        }
                    }
                    if returned_aich_root.is_some() {
                        session_state.peer_advertised_aich_root = returned_aich_root;
                    }
                    manifest = transfer_runtime
                        .record_network_aich_root(
                            job_token,
                            returned_aich_root,
                            peer_addr.ip(),
                        )
                        .await?;
                    // AICH root mismatch against our TRUSTED root is treated like
                    // an FNF answer (oracle DownloadClient.cpp:2971-3004): the
                    // driver dead-lists + drops the source.
                    if advertised_aich_root_conflicts(&manifest, returned_aich_root) {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "aich_root_mismatch_fnf",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        return Ok(Ed2kPeerDownloadOutcome::FileNotFound);
                    }
                    if let Some(returned_file_name) = returned_file_name.as_deref() {
                        remember_peer_file_name(
                            transfer_runtime,
                            job_token,
                            route_source,
                            &session_state,
                            returned_file_name,
                        )
                        .await?;
                        record_filename_answer_availability(
                            transfer_runtime,
                            job_token,
                            route_source,
                            &mut session_state,
                            manifest.pieces.len(),
                            received_at,
                        );
                    }
                    request_file_identifier = Ed2kFileIdentifier::from_manifest(&manifest)?;
                    if let Some(bitmap) = session_state.peer_part_bitmap.as_deref()
                        && !peer_holds_needed_part(&manifest, bitmap)
                    {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "no_needed_parts_multipacket",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        return Ok(Ed2kPeerDownloadOutcome::NoNeededParts);
                    }
                    session_state.startup_file_response_received = true;
                }
                (OP_EMULEPROT, OP_MULTIPACKETANSWER_EXT2) => {
                    let (returned_identifier, mut remaining) =
                        Ed2kFileIdentifier::decode(&packet.payload)?;
                    if !request_file_identifier.matches_relaxed(&returned_identifier) {
                        anyhow::bail!(
                            "peer {peer_addr} returned OP_MULTIPACKETANSWER_EXT2 for unexpected file {}",
                            returned_identifier.file_hash
                        );
                    }
                    let mut returned_file_name = None;
                    while let Some((&sub_opcode, rest)) = remaining.split_first() {
                        remaining = rest;
                        match sub_opcode {
                            OP_REQFILENAMEANSWER => {
                                let (file_name, rest) = decode_request_filename_answer_body(
                                    remaining,
                                    Ed2kStringEncoding::from_unicode_support(
                                        session_state.remote_supports_unicode,
                                    ),
                                )?;
                                remaining = rest;
                                returned_file_name = Some(file_name);
                            }
                            OP_FILESTATUS => {
                                let (availability, rest) =
                                    decode_file_status_body_availability(remaining)?;
                                validate_file_status_part_count(
                                    u16::try_from(availability.len()).unwrap_or(u16::MAX),
                                    manifest.file_size,
                                )?;
                                session_state.peer_part_bitmap =
                                    Some(record_source_part_availability(
                                        transfer_runtime,
                                        job_token,
                                        route_source,
                                        &session_state,
                                        availability,
                                        manifest.pieces.len(),
                                        received_at,
                                    ).into());
                                remaining = rest;
                            }
                            _ => {
                                diag_bad_peer::packet_invalid_multipacket_subopcode(
                                    &peer_addr.to_string(),
                                    session_state.peer_user_hash,
                                    sub_opcode,
                                );
                                anyhow::bail!(
                                    "unsupported OP_MULTIPACKETANSWER_EXT2 sub-op 0x{sub_opcode:02X}"
                                );
                            }
                        }
                    }
                    if returned_identifier.aich_root.is_some() {
                        session_state.peer_advertised_aich_root = returned_identifier.aich_root;
                    }
                    if let Some(returned_file_name) = returned_file_name.as_deref() {
                        remember_peer_file_name(
                            transfer_runtime,
                            job_token,
                            route_source,
                            &session_state,
                            returned_file_name,
                        )
                        .await?;
                        record_filename_answer_availability(
                            transfer_runtime,
                            job_token,
                            route_source,
                            &mut session_state,
                            manifest.pieces.len(),
                            received_at,
                        );
                    }
                    reconcile_download_manifest_metadata(
                        transfer_runtime,
                        file_hash_hex,
                        peer_addr,
                        &mut manifest,
                        &mut request_file_identifier,
                        &returned_identifier,
                    )
                    .await?;
                    if let Some(bitmap) = session_state.peer_part_bitmap.as_deref()
                        && !peer_holds_needed_part(&manifest, bitmap)
                    {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "no_needed_parts_multipacket_ext2",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        return Ok(Ed2kPeerDownloadOutcome::NoNeededParts);
                    }
                    session_state.startup_file_response_received = true;
                }
                (OP_EMULEPROT, OP_AICHFILEHASHANS) => {
                    let (returned_hash, aich_root) = decode_aich_file_hash_answer(&packet.payload)?;
                    if returned_hash != file_hash {
                        anyhow::bail!(
                            "peer {peer_addr} returned AICH file hash for unexpected file {}",
                            returned_hash
                        );
                    }
                    session_state.peer_advertised_aich_root = Some(aich_root);
                    manifest = transfer_runtime
                        .record_network_aich_root(
                            job_token,
                            Some(aich_root),
                            peer_addr.ip(),
                        )
                        .await?;
                    // AICH root mismatch against our TRUSTED root is treated like
                    // an FNF answer (oracle DownloadClient.cpp:2971-3004): the
                    // driver dead-lists + drops the source.
                    if advertised_aich_root_conflicts(&manifest, Some(aich_root)) {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "aich_root_mismatch_fnf",
                            || format!("file_hash={file_hash_hex}"),
                        );
                        return Ok(Ed2kPeerDownloadOutcome::FileNotFound);
                    }
                    request_file_identifier = Ed2kFileIdentifier::from_manifest(&manifest)?;
                }
                (OP_EDONKEYPROT, OP_SETREQFILEID) => {
                    // Non-oracle peers sometimes echo the file id again instead of
                    // the expected file-status payload. Stay tolerant, but do not
                    // treat it as the startup gate that oracle-like peers rely on.
                }
                (OP_EMULEPROT, OP_ANSWERSOURCES2) => {
                    let (answer_hash, sources) = match decode_answer_sources2_payload(&packet.payload) {
                        Ok(answer) => answer,
                        Err(SourceExchangeAnswerError::Rejected(error)) => {
                            tracing::debug!(%peer_addr, %error, "ignoring rejected eD2k source exchange answer");
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    };
                    remember_source_exchange_sources(
                        transfer_runtime,
                        file_hash,
                        job_token,
                        answer_hash,
                        sources,
                    )
                    .await?;
                }
                (OP_EMULEPROT, OP_ANSWERSOURCES) => {
                    // SX2-only (REF-002 / sx1-live-source-exchange omission): we
                    // never solicit OP_REQUESTSOURCES, so an unsolicited legacy SX1
                    // OP_ANSWERSOURCES is decoded for the diagnostic dump only and
                    // its sources are NOT ingested. SX2 (OP_ANSWERSOURCES2 above)
                    // stays fully active.
                    let decoded = decode_answer_sources_payload(
                        &packet.payload,
                        session_state.remote_source_exchange_version,
                    );
                    let source_count = decoded.map(|(_, sources)| sources.len()).unwrap_or(0);
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "answer_sources_sx1_ignored",
                        || format!("file_hash={file_hash_hex} sources={source_count} (SX1 ignored)"),
                    );
                }
                (OP_EDONKEYPROT, OP_QUEUERANK) | (OP_EMULEPROT, OP_QUEUERANKING) => {
                    let (rank, protocol) = if packet.protocol == OP_EDONKEYPROT {
                        (decode_edonkey_queue_rank_payload(&packet.payload)?, "edonkey")
                    } else {
                        (u32::from(decode_emule_queue_ranking_payload(&packet.payload)?), "emule")
                    };
                    // Count even an unsolicited rank, but never attach it to a
                    // new file or extend that file's wait before its queue request.
                    check_queue_rank_flood(
                        transfer_runtime,
                        peer_addr,
                        file_hash_hex,
                        &mut session_state,
                    )?;
                    if !session_state.upload_requested {
                        continue;
                    }
                    if !session_state.upload_accepted {
                        session_state.queued_until = Some(tokio::time::Instant::now() + QUEUE_RANK_GRACE);
                    }
                    transfer_runtime.note_download_source_queue_rank(job_token, route_source, rank);
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "queue_ranking",
                        || format!("file_hash={file_hash_hex} rank={rank} protocol={protocol}"),
                    );
                }
                (OP_EDONKEYPROT, OP_END_OF_DOWNLOAD) => {
                    let ended_hash = decode_optional_file_hash_payload(&packet.payload);
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "end_of_download",
                        || format!(
                            "file_hash={} payload_len={}",
                            ended_hash.map_or_else(|| "none".to_string(), |hash| hash.to_string()),
                            packet.payload.len()
                        ),
                    );
                    if ended_hash == Some(file_hash) {
                        return Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete);
                    }
                }
                (OP_EDONKEYPROT, OP_OUTOFPARTREQS) => {
                    // The maintained MFC detector only treats this packet as a
                    // state transition while DS_DOWNLOADING. Ignore stray copies
                    // received while queued.
                    if !session_state.upload_accepted {
                        dump_ed2k_tcp_download_meta(
                            peer_addr,
                            Some(transport.mode),
                            "out_of_part_requests_ignored",
                            || format!("file_hash={file_hash_hex} state=on_queue"),
                        );
                        continue;
                    }
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "out_of_part_requests",
                        || format!("file_hash={file_hash_hex}"),
                    );
                    diag_bad_peer::download_out_of_part_reqs(
                        &peer_addr.to_string(),
                        session_state.peer_user_hash,
                        file_hash_hex,
                    );
                    let escalation = transfer_runtime.note_download_out_of_part(
                        source_addr,
                        session_state.peer_user_hash,
                    );
                    match escalation.disposition {
                        OutOfPartDisposition::Observed => {}
                        OutOfPartDisposition::Cooldown => {
                            diag_bad_peer::download_out_of_part_reqs_cooldown(
                                &peer_addr.to_string(),
                                session_state.peer_user_hash,
                                file_hash_hex,
                                escalation.short_window_count,
                                escalation.cooldown_bursts,
                            );
                        }
                        OutOfPartDisposition::QuarantinedLongWindow => {
                            diag_bad_peer::download_out_of_part_reqs_quarantine(
                                &peer_addr.to_string(),
                                session_state.peer_user_hash,
                                file_hash_hex,
                                escalation.long_window_count,
                                escalation.short_window_count,
                                escalation.cooldown_bursts,
                            );
                        }
                        OutOfPartDisposition::QuarantinedCooldownBursts => {
                            diag_bad_peer::download_out_of_part_reqs_burst_quarantine(
                                &peer_addr.to_string(),
                                session_state.peer_user_hash,
                                file_hash_hex,
                                escalation.short_window_count,
                                escalation.cooldown_bursts,
                            );
                        }
                    }
                    // WHY: stock recycles the upload grant while the peer can
                    // still serve useful parts after a new grant on this socket.
                    // Save eligible received bytes before releasing the old leases.
                    let credit_identity = session_state.credit_identity();
                    flush_buffered_download_prefixes(
                        transfer_runtime,
                        file_hash_hex,
                        &mut pending_part_requests,
                        &mut session_state.active_piece_request,
                        &mut manifest,
                        peer_addr,
                        source,
                        transport.mode,
                        session_state.peer_user_hash,
                        session_state.peer_connect_options,
                        credit_identity,
                    )
                    .await?;
                    pending_part_requests.clear();
                    pending_compressed_parts.clear();
                    session_state.active_piece_request = None;
                    session_state.part_response_deadline = None;
                    session_state.upload_accepted = false;
                    session_state.stale_block_guard.reset();
                    session_state.queued_until = Some(tokio::time::Instant::now() + QUEUE_RANK_GRACE);
                }
                (OP_EDONKEYPROT, OP_CHANGE_CLIENT_ID) => {
                    let applied = session_state.peer_identity.apply_live_client_id_change(
                        peer_addr.ip(),
                        established_context.map(|context| context.server_state.as_ref()),
                        transfer_runtime,
                        &packet.payload,
                    ).await?;
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "change_client_id",
                        || format!(
                            "new_user_id={} new_server_ip={} trailing_len={} accepted={}",
                            applied.change.new_user_id,
                            applied.change.new_server_ip,
                            applied.change.trailing_len,
                            applied.accepted,
                        ),
                    );
                    if applied.accepted {
                        upload_facet
                            .apply_established_identity(
                                transfer_runtime,
                                session_state.peer_identity,
                            )
                            .await;
                    }
                }
                (OP_EDONKEYPROT, OP_CHANGE_SLOT) => {
                    let changed_file = decode_optional_file_hash_payload(&packet.payload);
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "change_slot",
                        || format!(
                            "file_hash={} payload_len={}",
                            changed_file
                                .map_or_else(|| "none".to_string(), |hash| hash.to_string()),
                            packet.payload.len()
                        ),
                    );
                }
                (OP_EDONKEYPROT, OP_MESSAGE) => {
                    let message = decode_client_message_payload(&packet.payload)?;
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "client_message",
                        || format!(
                            "message_len={} accepted_len={}",
                            message.message_len, message.accepted_len
                        ),
                    );
                }
                (OP_EDONKEYPROT, OP_ASKSHAREDFILES | OP_ASKSHAREDDIRS | OP_ASKSHAREDFILESDIR) => {
                    if let Some(peer) = session_state.browse_peer {
                        let frame = transport.browse.serving.reply(
                            transfer_runtime, packet.opcode, &packet.payload, peer, &hello_identity,
                            BrowseIdentity {
                                user_hash: session_state.peer_user_hash,
                                secure_ident: &session_state.peer_secure_ident,
                            },
                        ).await?;
                        transport.write_all_diagnostic("native_download", peer_addr, "peer_browse_reply", &frame).await?;
                    }
                }
                (OP_EDONKEYPROT, OP_ASKSHAREDFILESANSWER | OP_ASKSHAREDDIRSANS
                    | OP_ASKSHAREDFILESDIRANS | OP_ASKSHAREDDENIEDANS) => {
                    if let Some(session) = &transport.browse.session
                        && let Some(frame) = session.handle_reply_async(packet.opcode, packet.payload).await
                    {
                        transport.write_all_diagnostic("native_download", peer_addr, "peer_browse_request", &frame).await?;
                    }
                }
                (OP_EMULEPROT, OP_FILEDESC) => {
                    notify::handle_file_desc(
                        transport,
                        peer_addr,
                        transfer_runtime,
                        notify::FileDescriptionTarget {
                            hash: file_hash_hex,
                            job: job_token,
                            owner: route_source,
                            user_hash: session_state.peer_user_hash,
                            connect_options: session_state.peer_connect_options,
                        },
                        &packet.payload,
                        Ed2kStringEncoding::from_unicode_support(
                            session_state.remote_supports_unicode,
                        ),
                    )
                    .await?;
                }
                (OP_EMULEPROT, OP_REQUESTPREVIEW) => {
                    notify::handle_preview_request(transport, peer_addr, &packet.payload)?;
                }
                (OP_EMULEPROT, OP_PREVIEWANSWER) => {
                    notify::handle_preview_answer(transport, peer_addr, &packet.payload)?;
                }
                (OP_EMULEPROT, OP_AICHREQUEST) => {
                    let request = decode_aich_recovery_request_payload(&packet.payload)?;
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "aich_recovery_request",
                        || format!(
                            "file_hash={} part={} master_hash={}",
                            request.file_hash,
                            request.part,
                            hex::encode(request.master_hash)
                        ),
                    );
                    let recovery = transfer_runtime
                        .create_aich_recovery_data(
                            &request.file_hash,
                            request.part,
                            request.master_hash,
                        )
                        .await
                        .unwrap_or(None);
                    let (reply, dump_tag) = match recovery {
                        Some(body) => (
                            encode_aich_recovery_answer(
                                &request.file_hash,
                                request.part,
                                request.master_hash,
                                &body,
                            ),
                            "aich_recovery_answer",
                        ),
                        None => (
                            encode_aich_recovery_failure_answer(&request.file_hash),
                            "aich_recovery_failure",
                        ),
                    };
                    transport
                        .write_all_diagnostic("native_download", peer_addr, dump_tag, &reply)
                        .await
                        .with_context(|| format!("failed to send OP_AICHANSWER to {peer_addr}"))?;
                }
                (OP_EMULEPROT, OP_AICHANSWER) => {
                    let answer = decode_aich_recovery_answer_payload(&packet.payload)?;
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "aich_recovery_answer",
                        || format!(
                            "file_hash={} part={:?} master_hash={} recovery_payload_len={}",
                            answer.file_hash,
                            answer.part,
                            answer
                                .master_hash
                                .map(hex::encode)
                                .unwrap_or_else(|| "none".to_string()),
                            answer.recovery_payload_len
                        ),
                    );
                    let transport_mode = transport.mode;
                    if handle_aich_recovery_answer(
                        transfer_runtime,
                        &mut session_state.aich_request,
                        &mut transport.aich_request_history,
                        &answer,
                        &packet.payload,
                        peer_addr,
                        transport_mode,
                    )
                    .await?
                    {
                        manifest = transfer_runtime.manifest(job_token).await?;
                    }
                }
                (OP_EDONKEYPROT, OP_FILEREQANSNOFIL) => {
                    let missing_hash =
                        decode_exact_file_hash_payload(&packet.payload, "OP_FILEREQANSNOFIL")?;
                    if missing_hash != file_hash {
                        anyhow::bail!(
                            "peer {peer_addr} returned OP_FILEREQANSNOFIL for unexpected file {}",
                            missing_hash
                        );
                    }
                    dump_ed2k_tcp_download_meta(
                        peer_addr,
                        Some(transport.mode),
                        "file_req_ans_nofil",
                        || format!("file_hash={file_hash_hex}"),
                    );
                    // Oracle OP_FILEREQANSNOFIL handling (ListenSocket.cpp:645-661):
                    // the source is dead-listed on the part file and removed. The
                    // distinct outcome lets the driver do both.
                    return Ok(Ed2kPeerDownloadOutcome::FileNotFound);
                }
                header if is_part_response(header) => {
                    if !session_state.upload_accepted && session_state.last_upload_grant_at.is_some() {
                        continue;
                    }
                    if let Some(outcome) = handle_download_part_packet(DownloadPartPacket {
                            transport: &mut *transport,
                            transfer_runtime,
                            file_hash: &file_hash,
                            file_hash_hex,
                            pending_part_requests: &mut pending_part_requests,
                            pending_compressed_parts: &mut pending_compressed_parts,
                            manifest: &mut manifest,
                            session_state: &mut session_state,
                            peer_addr,
                            source,
                            packet: &packet,
                        })
                        .await?
                    {
                        return Ok(outcome);
                    }
                }
                _ if tolerates_unknown_established_opcode(packet.protocol) => {
                    tracing::debug!(
                        "ignoring unsupported established eD2k opcode from {peer_addr}: protocol=0x{:02X} opcode=0x{:02X} payload_len={}",
                        packet.protocol,
                        packet.opcode,
                        packet.payload.len(),
                    );
                }
                _ => anyhow::bail!(
                    "unsupported eD2k peer protocol=0x{:02X} opcode=0x{:02X} from {peer_addr}",
                    packet.protocol,
                    packet.opcode,
                ),
            }

        }
    }
    .await;

    if matches!(&session_result, Ok(Ed2kPeerDownloadOutcome::Completed))
        && session_state.upload_accepted
        && session_state.session_payload_down != 0
        && pending_part_requests.is_empty()
        && pending_compressed_parts.is_empty()
        && session_state.aich_request.is_none()
        && !session_state.aich_hashset_answer_pending
        && !redundant_peer.is_cancelled()
        && let Some(owner) = stop.as_deref_mut()
        && owner.primary == job_token
    {
        owner.boundary = Some(super::startup::Ed2kPeerFileBoundary::Completed);
    }
    session_state.aich_request.take();
    drop(aich_source);
    if let Some(connection_state) = connection_state {
        *connection_state = session_state.connection_state();
    }

    if stop.is_some_and(|owner| owner.clean && owner.primary == job_token && owner.requested()) {
        // The whole primary has already been verified. A late duplicate prefix
        // cannot amend it. An alternate file still needs its ordinary flush.
        return session_result;
    }
    // A stopped write ends the stream with an error. Drain the accepted
    // prefix as on a stopped read, then propagate the original outcome.
    if matches!(
        &session_result,
        Ok(Ed2kPeerDownloadOutcome::AcceptedButIncomplete)
    ) || (session_result.is_err() && redundant_peer.is_cancelled())
    {
        let teardown_peer_user_hash = session_state.peer_user_hash;
        let teardown_peer_connect_options = session_state.peer_connect_options;
        let teardown_credit_identity = session_state.credit_identity();
        flush_buffered_download_prefixes(
            transfer_runtime,
            file_hash_hex,
            &mut pending_part_requests,
            &mut session_state.active_piece_request,
            &mut manifest,
            peer_addr,
            source,
            transport.mode,
            teardown_peer_user_hash,
            teardown_peer_connect_options,
            teardown_credit_identity,
        )
        .await?;
    }

    session_result
}

async fn remember_source_exchange_sources(
    transfer_runtime: &Ed2kTransferRuntime,
    expected_hash: Ed2kHash,
    job_token: emulebb_metadata::JobToken,
    answer_hash: Ed2kHash,
    sources: Vec<SourceExchangePeer>,
) -> Result<()> {
    if answer_hash != expected_hash {
        return Ok(());
    }

    let mut accepted = false;
    for source in sources {
        let server = (source.server_ip != 0 && source.server_port != 0).then(|| {
            SocketAddr::from((
                Ipv4Addr::from(source.server_ip.to_le_bytes()),
                source.server_port,
            ))
        });
        let ip = Ipv4Addr::from(source.ip);
        let user_hash = source.user_hash.filter(|hash| *hash != [0; 16]);
        let filter_ip = source.low_client_id.is_none().then_some(ip);
        if source.tcp_port == 0
            || ip.is_unspecified()
            || source.low_client_id.is_some() && server.is_none()
            || transfer_runtime
                .ban_store()
                .is_banned(filter_ip, user_hash.as_ref())
        {
            continue;
        }
        transfer_runtime
            .remember_discovered_source(
                job_token,
                &Ed2kFoundSource {
                    file_hash: expected_hash,
                    ip,
                    tcp_port: source.tcp_port,
                    client_id: source.low_client_id.unwrap_or_else(|| u32::from(ip)),
                    low_id: source.low_client_id.is_some(),
                    obfuscated: false,
                    obfuscation_options: source.connect_options,
                    user_hash,
                    source_server: server,
                    buddy_id: None,
                    buddy_endpoint: None,
                    source_udp_port: None,
                },
                Some(emulebb_metadata::DownloadDiscoverySource::SourceExchange),
            )
            .await?;
        accepted = true;
    }
    if accepted {
        transfer_runtime
            .note_source_exchange_answer(job_token, tokio::time::Instant::now().into_std())
            .await;
    }

    Ok(())
}

/// Records a peer's advertised per-part availability into the live download
/// source registry. An empty `availability` (OP_FILESTATUS part_count 0) means
/// the peer holds the complete file, mapped to an all-available bitmap.
/// Returns the resolved bitmap so the caller can also gate part picking on the
/// connected peer's availability for this session.
fn record_source_part_availability(
    transfer_runtime: &Ed2kTransferRuntime,
    job_token: emulebb_metadata::JobToken,
    owner: DownloadRouteSource,
    session_state: &DownloadSessionState,
    availability: Vec<bool>,
    manifest_part_count: usize,
    received_at: std::time::Instant,
) -> Vec<bool> {
    let bitmap = if availability.is_empty() {
        vec![true; manifest_part_count]
    } else {
        availability
    };
    transfer_runtime.note_download_source_part_bitmap_at(
        job_token,
        owner,
        session_state.peer_user_hash,
        session_state.peer_connect_options,
        bitmap.clone(),
        received_at,
    );
    bitmap
}

/// Stock does not request OP_FILESTATUS for files which fit in one ED2K part.
/// In that case OP_REQFILENAMEANSWER itself proves the remote source shares the
/// complete file (MFC `ProcessFileInfo`), so retain an all-available bitmap for
/// part selection and the later client-UDP complete-source count.
fn record_filename_answer_availability(
    transfer_runtime: &Ed2kTransferRuntime,
    job_token: emulebb_metadata::JobToken,
    owner: DownloadRouteSource,
    session_state: &mut DownloadSessionState,
    manifest_part_count: usize,
    received_at: std::time::Instant,
) {
    let Some(bitmap) = inferred_filename_answer_availability(
        manifest_part_count,
        session_state.peer_part_bitmap.as_deref(),
    ) else {
        return;
    };
    transfer_runtime.note_download_source_part_bitmap_at(
        job_token,
        owner,
        session_state.peer_user_hash,
        session_state.peer_connect_options,
        bitmap.clone(),
        received_at,
    );
    session_state.peer_part_bitmap = Some(bitmap.into());
}

fn inferred_filename_answer_availability(
    manifest_part_count: usize,
    explicit_part_status: Option<&[bool]>,
) -> Option<Vec<bool>> {
    (manifest_part_count == 1 && explicit_part_status.is_none()).then(|| vec![true])
}

/// Whether the connected peer advertises at least one part we still need.
///
/// A part is "needed" while it is not yet `Verified` (Missing/Requested/Written).
/// The peer holds nothing needed when, for every part it advertises, our copy is
/// already complete-and-verified. This mirrors the master `ProcessFileStatus`
/// `IsPartAvailable` scan (`DownloadClient.cpp` `ProcessFileStatus`): if the peer
/// offers no part we still want, the source is `DS_NONEEDEDPARTS`.
///
/// Note: this must only be consulted when the manifest is *not* complete (the
/// downloader loop returns `Completed` before reaching the session body when the
/// whole file is verified), so a `false` here is a genuine No-Needed-Parts
/// source, never a finished download.
#[must_use]
fn peer_holds_needed_part(manifest: &Ed2kResumeManifest, peer_bitmap: &[bool]) -> bool {
    manifest.pieces.iter().enumerate().any(|(position, piece)| {
        piece.state != Ed2kTransferState::Verified
            && peer_bitmap.get(position).copied().unwrap_or(false)
    })
}

/// Whether the peer's advertised AICH root conflicts with our TRUSTED one.
///
/// Oracle `CUpDownClient::ProcessAICHFileHash` (`DownloadClient.cpp:2971-3004`):
/// when the part file's file identifier already carries a verified AICH hash and
/// the peer sent a different one, the file identifiers differ — the peer is
/// serving a different file, so it is handled exactly like an FNF answer
/// (dead-list + remove source). `manifest.aich_root` is rust's trusted root: it
/// is only populated authoritatively (local hash / persisted metadata) or after
/// multi-peer corroboration, mirroring the oracle's verified-hash gate. No
/// trusted root or no advertised root means nothing to compare (the untrusted
/// proposal is still tracked for corroboration by `record_network_aich_root`).
#[must_use]
fn advertised_aich_root_conflicts(
    manifest: &Ed2kResumeManifest,
    advertised: Option<[u8; 20]>,
) -> bool {
    match (manifest.aich_root.as_deref(), advertised) {
        (Some(trusted), Some(advertised)) => trusted != hex::encode(advertised),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Ed2kResumeManifest, Ed2kTransferState, inferred_filename_answer_availability,
        peer_holds_needed_part,
    };
    use crate::ed2k_transfer::Ed2kPieceState;

    #[test]
    fn download_session_keeps_the_packet_loop_out_of_caller_futures() {
        fn future_size<A, B, F: Future>(_: impl FnOnce(A, B) -> F) -> usize {
            std::mem::size_of::<F>()
        }

        // Allow the unpolled options and stop handle, including a prepared
        // grant, without relying on an exact compiler-specific layout.
        let bytes = future_size(super::drive_download_session_with_stop);
        eprintln!("inline download session is {bytes} bytes");
        assert!(
            bytes <= 4 * 1024,
            "inline download session is {bytes} bytes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn protected_yield_keeps_idle_prefetch_but_retires_partial_packet_assembly() {
        use super::{DirectPeerStop, PeerOrBrowse, read_peer_or_browse};
        use crate::ed2k_tcp::{
            Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher, Ed2kTransport, Ed2kTransportMode,
            OP_EDONKEYPROT, OP_SENDINGPART, encode_packet,
        };
        use std::time::Duration;
        use tokio::{
            net::{TcpListener, TcpStream},
            time::Instant,
        };
        use tokio_util::sync::CancellationToken;

        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let packet = encode_packet(OP_EDONKEYPROT, OP_SENDINGPART, &[0; 40]);
        for len in [0, 2, packet.len() - 1] {
            let _silent = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, addr) = listener.accept().await.unwrap();
            let mut dispatcher = Ed2kPeerDispatcher::new(
                Ed2kTransport::from_parts(
                    stream,
                    packet[..len].to_vec().into(),
                    None,
                    None,
                    Ed2kTransportMode::Plaintext,
                ),
                addr,
                Ed2kPeerConnectionOrigin::OutboundEstablished,
            );
            let stop = CancellationToken::new();
            let input = read_peer_or_browse(
                &mut dispatcher,
                Duration::from_secs(30),
                "native_download",
                addr,
                None,
                stop.cancelled(),
            );
            let read = DirectPeerStop::finish_frame(true, stop.cancelled(), input);
            tokio::pin!(read);
            // Consume the supplied prefix. The peer never sends another byte.
            tokio::select! {
                biased;
                _ = &mut read => panic!("incomplete packet settled before local stop"),
                () = std::future::ready(()) => {}
            }
            let start = Instant::now();
            stop.cancel();
            let result = read.await;
            if len == 0 {
                assert!(matches!(result, Some(PeerOrBrowse::LocalWork)));
                assert_eq!(start.elapsed(), Duration::ZERO);
            } else {
                assert!(result.is_none());
                assert!((DirectPeerStop::GRACE..Duration::from_secs(1)).contains(&start.elapsed()));
            }
        }
    }

    fn manifest_with_states(states: &[Ed2kTransferState]) -> Ed2kResumeManifest {
        let (_profile, job) = crate::ed2k_transfer::test_support::admit_unallocated_job(
            emulebb_kad_proto::Ed2kHash::from_bytes([0; 16]),
            "sample.bin".into(),
            u64::try_from(states.len()).unwrap() * 9_728_000,
        );
        let mut manifest = Ed2kResumeManifest::new(&job);
        manifest.pieces = states
            .iter()
            .enumerate()
            .map(|(index, state)| Ed2kPieceState {
                piece_index: u32::try_from(index).unwrap_or(0),
                state: *state,
                bytes_written: 0,
                block_bitmap: None,
                ich_corrupted: false,
            })
            .collect();
        manifest
    }

    #[test]
    fn peer_offering_only_already_verified_parts_is_no_needed_parts() {
        let manifest =
            manifest_with_states(&[Ed2kTransferState::Verified, Ed2kTransferState::Missing]);
        let peer_bitmap = [true, false];
        assert!(!peer_holds_needed_part(&manifest, &peer_bitmap));
    }

    #[test]
    fn peer_offering_a_part_we_still_need_is_not_no_needed_parts() {
        let manifest =
            manifest_with_states(&[Ed2kTransferState::Verified, Ed2kTransferState::Missing]);
        let peer_bitmap = [true, true];
        assert!(peer_holds_needed_part(&manifest, &peer_bitmap));
    }

    #[test]
    fn shorter_peer_bitmap_treats_absent_slots_as_unavailable() {
        let manifest =
            manifest_with_states(&[Ed2kTransferState::Verified, Ed2kTransferState::Missing]);
        let peer_bitmap = [true];
        assert!(!peer_holds_needed_part(&manifest, &peer_bitmap));
    }

    #[test]
    fn filename_answer_proves_a_single_part_source_is_complete() {
        assert_eq!(
            inferred_filename_answer_availability(1, None),
            Some(vec![true])
        );
    }

    #[test]
    fn filename_answer_does_not_replace_explicit_or_multipart_status() {
        assert_eq!(inferred_filename_answer_availability(2, None), None);
        assert_eq!(
            inferred_filename_answer_availability(1, Some(&[false])),
            None
        );
    }
}
