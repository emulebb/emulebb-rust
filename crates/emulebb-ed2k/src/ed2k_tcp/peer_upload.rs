use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;
use tokio::sync::{Mutex, RwLock};

use crate::{
    ed2k_server::Ed2kServerState,
    ed2k_string::Ed2kStringEncoding,
    ed2k_transfer::{Ed2kTransferRuntime, Ed2kUploadPeerIdentity},
    kad_firewall::KadFirewallState,
};

pub(super) use super::listener::session::upload_payload::PeerInput;
use super::{
    Ed2kPeerDispatcher, EmuleTcpPacket, OP_AICHFILEHASHREQ, OP_CANCELTRANSFER, OP_EDONKEYPROT,
    OP_EMULEPROT, OP_END_OF_DOWNLOAD, OP_HASHSETREQUEST, OP_HASHSETREQUEST2, OP_MULTIPACKET,
    OP_MULTIPACKET_EXT, OP_MULTIPACKET_EXT2, OP_REQUESTFILENAME, OP_REQUESTPARTS,
    OP_REQUESTPARTS_I64, OP_REQUESTSOURCES, OP_REQUESTSOURCES2, OP_SETREQFILEID, OP_STARTUPLOADREQ,
    decode_exact_file_hash_payload, decode_optional_file_hash_payload,
    dump::dump_ed2k_tcp_listener_meta,
    established_peer::EstablishedPeerIdentity,
    hello::{DecodedEmuleInfoProfile, DecodedHelloProfile, ExtendedRequestNegotiation},
    identity::{Ed2kPeerSecureIdentState, PeerSecureIdentVerificationOutcome},
    listener::session::{
        PeerHelloStateRefs, apply_peer_hello_profile,
        shared_file::{
            PeerFileRequestCapabilities, SourceExchangeRequester, SourceExchangeResponseThrottle,
            UploadFileDescription, handle_aich_file_hash_request, handle_hashset_request,
            handle_hashset_request2, handle_multipacket_ext2_request, handle_multipacket_request,
            handle_request_filename, handle_set_req_file_id, handle_source_request,
        },
        upload_firewall_context,
        upload_payload::{
            UploadPayloadOutcome, UploadPayloadQueue, UploadPayloadRequest, queue_upload_payload,
        },
        upload_peer_identity_from_socket,
        upload_queue::{ListenerQueuePoll, ListenerUploadQueue},
    },
};

/// The only interruptible read is the initial buffer fill. The caller
/// assembles a packet or advances an upload after the select has returned.
pub(super) async fn wait_for_peer_input(
    transport: &mut Ed2kPeerDispatcher,
    upload: Option<&mut PeerUploadFacet>,
) -> std::io::Result<PeerInput> {
    match upload {
        Some(upload) => upload.pending.wait_for_input(transport).await,
        None => transport.wait_for_input().await.map(PeerInput::Socket),
    }
}

/// Live server/Kad posture needed for stock LowID upload admission.
#[derive(Clone)]
pub struct Ed2kPeerUploadContext {
    pub server_state: Arc<RwLock<Ed2kServerState>>,
    pub kad_firewall: Arc<Mutex<KadFirewallState>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::ed2k_tcp) enum PeerUploadDispatch {
    Unhandled,
    Handled,
    /// The upload facet consumed the frame, but the download facet must also
    /// observe it because `OP_END_OF_DOWNLOAD` is role-ambiguous on a duplex
    /// connection.
    ContinueDispatch,
    ClosePeer,
}
/// Registration guards move with the physical connection. A prepared source
/// owns its own admission permit. Ordinary source admission is owned by Core.
pub(in crate::ed2k_tcp) struct PeerConnectionGuards {
    pub _peer: crate::ed2k_transfer::Ed2kPeerConnectionGuard,
    pub endpoint: Option<crate::ed2k_transfer::Ed2kPeerEndpointGuard>,
    pub _source: Option<crate::ed2k_transfer::Ed2kSourceConnectionPermit>,
}

/// The only state that survives a clean download handoff. No manifest,
/// download activity, file lease or pending download request is retained.
pub(in crate::ed2k_tcp) struct ConnectedPeer {
    pub dispatcher: Ed2kPeerDispatcher,
    pub connection: super::download::DownloadConnectionState,
    pub upload: PeerUploadFacet,
    pub guards: PeerConnectionGuards,
}

impl ConnectedPeer {
    /// WHY: a settled download must not wait for the next upload block.
    /// Transfer the sole socket owner and its registration guards together.
    /// If the listener is unavailable, retire locally without blaming the peer.
    pub(in crate::ed2k_tcp) async fn finish_download(
        mut self: Box<Self>,
        runtime: &Ed2kTransferRuntime,
        sessions: Option<&super::Ed2kCallbackSessionHandle>,
    ) {
        if self.upload.upload_queue.has_active_grant()
            && let Some(sessions) = sessions
        {
            self = match sessions.try_continue_upload(self, runtime) {
                Ok(()) => return,
                Err(peer) => peer,
            };
        }
        self.upload.retire_locally(runtime).await;
    }
}

/// Upload-side state attached to one physical peer connection.
///
/// This state is intentionally independent from connection direction. The
/// dispatcher remains the sole socket owner, while this facet borrows it to
/// answer upload requests in the listener, probe and download dispatcher.
pub(in crate::ed2k_tcp) struct PeerUploadFacet {
    pub(in crate::ed2k_tcp) requested_file_hash: Option<Ed2kHash>,
    file_description: UploadFileDescription,
    source_exchange_throttle: SourceExchangeResponseThrottle,
    peer_supports_aich: bool,
    peer_supports_secure_ident: bool,
    peer_supports_file_identifiers: bool,
    peer_supports_large_files: bool,
    pub(in crate::ed2k_tcp) extended_requests: ExtendedRequestNegotiation,
    pub(in crate::ed2k_tcp) peer_supports_unicode: bool,
    peer_accept_comment_version: u8,
    pub(in crate::ed2k_tcp) peer_upload_identity: Ed2kUploadPeerIdentity,
    pub(in crate::ed2k_tcp) upload_queue: ListenerUploadQueue,
    pending: UploadPayloadQueue,
    failed_file_req_count: u32,
    pub(in crate::ed2k_tcp) bound_user_hash: Option<[u8; 16]>,
    pub(in crate::ed2k_tcp) last_packet_at: tokio::time::Instant,
}

impl PeerUploadFacet {
    pub(in crate::ed2k_tcp) fn new(peer_addr: SocketAddr) -> Self {
        Self {
            requested_file_hash: None,
            file_description: UploadFileDescription::default(),
            source_exchange_throttle: SourceExchangeResponseThrottle::default(),
            peer_supports_aich: false,
            peer_supports_secure_ident: false,
            peer_supports_file_identifiers: false,
            peer_supports_large_files: false,
            extended_requests: ExtendedRequestNegotiation::default(),
            peer_supports_unicode: false,
            peer_accept_comment_version: 0,
            peer_upload_identity: upload_peer_identity_from_socket(peer_addr),
            upload_queue: ListenerUploadQueue::new(),
            pending: UploadPayloadQueue::default(),
            failed_file_req_count: 0,
            bound_user_hash: None,
            last_packet_at: tokio::time::Instant::now(),
        }
    }

    pub(in crate::ed2k_tcp) async fn bind_hello(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        peer_addr: SocketAddr,
        local_connect_options: u8,
        profile: &DecodedHelloProfile,
    ) -> bool {
        let accepted = apply_peer_hello_profile(
            PeerHelloStateRefs {
                bound_user_hash: &mut self.bound_user_hash,
                supports_aich: &mut self.peer_supports_aich,
                supports_secure_ident: &mut self.peer_supports_secure_ident,
                supports_file_identifiers: &mut self.peer_supports_file_identifiers,
                supports_large_files: &mut self.peer_supports_large_files,
                supports_unicode: &mut self.peer_supports_unicode,
                accept_comment_version: &mut self.peer_accept_comment_version,
                upload_identity: &mut self.peer_upload_identity,
            },
            transfer_runtime,
            peer_addr,
            local_connect_options,
            profile,
        );
        if accepted {
            let _ = self
                .upload_queue
                .refresh_peer_state(transfer_runtime, &self.peer_upload_identity)
                .await;
        }
        accepted
    }

    pub(in crate::ed2k_tcp) async fn apply_emule_info(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        profile: &DecodedEmuleInfoProfile,
        requests: ExtendedRequestNegotiation,
    ) {
        profile.apply_upload_info(
            &mut self.peer_upload_identity,
            requests,
            &mut self.peer_accept_comment_version,
        );
        if let Some(secure_ident) = profile.secure_ident {
            self.peer_supports_secure_ident = secure_ident != 0;
        }
        let _ = self
            .upload_queue
            .refresh_peer_state(transfer_runtime, &self.peer_upload_identity)
            .await;
    }

    pub(in crate::ed2k_tcp) async fn apply_established_identity(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        identity: EstablishedPeerIdentity,
    ) {
        identity.apply_to_upload_identity(&mut self.peer_upload_identity);
        let _ = self
            .upload_queue
            .refresh_peer_state(transfer_runtime, &self.peer_upload_identity)
            .await;
    }

    pub(in crate::ed2k_tcp) fn read_timeout(&self) -> Option<Duration> {
        self.upload_queue
            .is_attached()
            .then(|| self.upload_queue.read_timeout())
    }

    pub(in crate::ed2k_tcp) fn note_packet(&mut self) {
        self.last_packet_at = tokio::time::Instant::now();
    }

    pub(in crate::ed2k_tcp) async fn poll_on_timeout(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        transport: &mut Ed2kPeerDispatcher,
        peer_addr: SocketAddr,
    ) -> Result<()> {
        if !self.upload_queue.is_attached() {
            return Ok(());
        }
        if matches!(
            self.upload_queue
                .poll_on_timeout(
                    transfer_runtime,
                    transport,
                    peer_addr,
                    self.last_packet_at.elapsed(),
                )
                .await?,
            ListenerQueuePoll::Close
        ) {
            self.release(transfer_runtime).await;
        }
        Ok(())
    }

    pub(in crate::ed2k_tcp) async fn release(&mut self, transfer_runtime: &Ed2kTransferRuntime) {
        self.pending.clear();
        self.upload_queue.release(transfer_runtime).await;
        self.requested_file_hash = None;
    }

    pub(in crate::ed2k_tcp) async fn retire_locally(&mut self, runtime: &Ed2kTransferRuntime) {
        self.pending.clear();
        self.upload_queue.retire_locally(runtime).await;
        self.requested_file_hash = None;
    }

    pub(in crate::ed2k_tcp) async fn advance_upload(
        &mut self,
        runtime: &Ed2kTransferRuntime,
        transport: &mut Ed2kPeerDispatcher,
    ) -> Result<bool> {
        self.pending
            .advance(runtime, &mut self.upload_queue, transport)
            .await
    }

    pub(in crate::ed2k_tcp) async fn apply_secure_ident_verdict(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        upload_context: Option<&Ed2kPeerUploadContext>,
        peer_secure_ident: &Ed2kPeerSecureIdentState,
        verdict: PeerSecureIdentVerificationOutcome,
    ) {
        // A duplicate or incomplete exchange cannot replace the first queue verdict.
        if !verdict.admitted() {
            return;
        }
        let verified_peer = peer_secure_ident.verified_browse_key();
        let verified = verified_peer
            .is_some_and(|(hash, _)| self.peer_upload_identity.user_hash == Some(hash));
        let conflict = verdict == PeerSecureIdentVerificationOutcome::KeyConflict;
        let changed = self.peer_upload_identity.ident_verified != verified
            || self.peer_upload_identity.ident_bad_guy != conflict;
        if !changed && verified_peer.is_none() {
            return;
        }
        self.peer_upload_identity.ident_verified = verified;
        self.peer_upload_identity.ident_bad_guy = conflict;
        let peer_identity = self.peer_identity_for_admission(upload_context).await;
        let completed = self
            .upload_queue
            .complete_pending_tcp_ask(transfer_runtime, peer_identity.clone(), verified_peer)
            .await;
        if changed && !completed {
            self.upload_queue
                .refresh_peer_state(transfer_runtime, &peer_identity)
                .await;
        }
    }

    pub(in crate::ed2k_tcp) async fn handle_packet(
        &mut self,
        transfer_runtime: &Ed2kTransferRuntime,
        upload_context: Option<&Ed2kPeerUploadContext>,
        peer_secure_ident: &Ed2kPeerSecureIdentState,
        transport: &mut Ed2kPeerDispatcher,
        flow: &'static str,
        packet: &EmuleTcpPacket,
    ) -> Result<PeerUploadDispatch> {
        let peer_addr = transport.peer_addr();
        // Outbound connections also receive requests while waiting for
        // HELLOANSWER. An unbound upload must never bypass an identity ban.
        if self.bound_user_hash.is_none()
            && matches!(
                (packet.protocol, packet.opcode),
                (OP_EDONKEYPROT, OP_STARTUPLOADREQ | OP_REQUESTPARTS)
                    | (OP_EMULEPROT, OP_REQUESTPARTS_I64)
            )
        {
            return Ok(PeerUploadDispatch::ClosePeer);
        }
        let string_encoding = Ed2kStringEncoding::from_unicode_support(self.peer_supports_unicode);
        let file_request_capabilities = PeerFileRequestCapabilities {
            string_encoding,
            supports_large_files: self.peer_supports_large_files,
            extended_requests_version: self.extended_requests.version,
            accepts_file_descriptions: self.peer_upload_identity.is_emule_client
                && self.peer_accept_comment_version != 0,
        };
        match (packet.protocol, packet.opcode) {
            (OP_EMULEPROT, OP_MULTIPACKET | OP_MULTIPACKET_EXT) => {
                if let Some(requested) = handle_multipacket_request(
                    transfer_runtime,
                    transport,
                    SourceExchangeRequester::new(peer_addr, &self.peer_upload_identity),
                    packet.opcode,
                    &packet.payload,
                    self.peer_supports_aich,
                    self.peer_supports_file_identifiers,
                    file_request_capabilities,
                    &mut self.upload_queue.requester_file_state,
                    &mut self.source_exchange_throttle,
                )
                .await?
                {
                    self.requested_file_hash = Some(requested);
                    self.file_description.select_file(requested);
                    self.upload_queue
                        .sync_requester_file_state(transfer_runtime, false)
                        .await;
                }
            }
            (OP_EMULEPROT, OP_MULTIPACKET_EXT2) => {
                if let Some(requested) = handle_multipacket_ext2_request(
                    transfer_runtime,
                    transport,
                    SourceExchangeRequester::new(peer_addr, &self.peer_upload_identity),
                    &packet.payload,
                    file_request_capabilities,
                    &mut self.upload_queue.requester_file_state,
                    &mut self.source_exchange_throttle,
                )
                .await?
                {
                    self.requested_file_hash = Some(requested);
                    self.file_description.select_file(requested);
                    self.upload_queue
                        .sync_requester_file_state(transfer_runtime, false)
                        .await;
                }
            }
            (OP_EDONKEYPROT, OP_REQUESTFILENAME) => {
                if let Some(requested) = handle_request_filename(
                    transfer_runtime,
                    transport,
                    peer_addr,
                    &packet.payload,
                    file_request_capabilities,
                    &mut self.upload_queue.requester_file_state,
                    &mut self.file_description,
                )
                .await?
                {
                    self.requested_file_hash = Some(requested);
                    self.upload_queue
                        .sync_requester_file_state(transfer_runtime, false)
                        .await;
                }
            }
            (OP_EDONKEYPROT, OP_SETREQFILEID) => {
                if let Some(requested) = handle_set_req_file_id(
                    transfer_runtime,
                    transport,
                    peer_addr,
                    &packet.payload,
                    file_request_capabilities,
                )
                .await?
                {
                    self.requested_file_hash = Some(requested);
                    self.file_description.select_file(requested);
                }
            }
            (OP_EDONKEYPROT, OP_STARTUPLOADREQ) => {
                let requested =
                    decode_exact_file_hash_payload(&packet.payload, "OP_STARTUPLOADREQ")?;
                self.upload_queue.clear_pending_tcp_ask();
                self.requested_file_hash = Some(requested);
                if let Some(shared) = transfer_runtime.local_servable_entry(&requested).await? {
                    self.file_description
                        .send_if_dirty(
                            transport,
                            peer_addr,
                            requested,
                            &shared,
                            file_request_capabilities,
                        )
                        .await?;
                    let peer_identity = self.peer_identity_for_admission(upload_context).await;
                    if let Some(reply) = self
                        .upload_queue
                        .start_upload_reply(
                            transfer_runtime,
                            peer_identity,
                            &requested,
                            peer_secure_ident.verified_browse_key(),
                        )
                        .await
                    {
                        transport
                            .write_all_diagnostic(flow, peer_addr, "start_upload", &reply)
                            .await
                            .with_context(|| {
                                format!("failed to send OP_STARTUPLOADREQ response to {peer_addr}")
                            })?;
                    }
                    self.pending.reconcile(&self.upload_queue);
                } else {
                    self.failed_file_req_count = self.failed_file_req_count.saturating_add(1);
                    dump_ed2k_tcp_listener_meta(
                        peer_addr,
                        Some(transport.mode),
                        "start_upload_unknown_file",
                        || {
                            format!(
                                "file_hash={requested} failed_file_req_count={}",
                                self.failed_file_req_count
                            )
                        },
                    );
                }
                if self.failed_file_req_count
                    >= crate::ed2k_transfer::diag_bad_peer::FAILED_FILE_REQ_FLOOD_THRESHOLD
                {
                    let ban_ip = match peer_addr {
                        SocketAddr::V4(v4) => Some(*v4.ip()),
                        SocketAddr::V6(_) => None,
                    };
                    transfer_runtime.ban_client(ban_ip, self.peer_upload_identity.user_hash);
                    crate::ed2k_transfer::diag_bad_peer::file_request_flood(
                        &peer_addr.to_string(),
                        self.peer_upload_identity.user_hash,
                        self.failed_file_req_count,
                    );
                    return Ok(PeerUploadDispatch::ClosePeer);
                }
            }
            (OP_EDONKEYPROT, OP_CANCELTRANSFER) => {
                self.upload_queue.note_close_reason("peer_cancelled");
                self.release(transfer_runtime).await;
            }
            (OP_EDONKEYPROT, OP_END_OF_DOWNLOAD) => {
                let ended_hash = decode_optional_file_hash_payload(&packet.payload);
                dump_ed2k_tcp_listener_meta(
                    peer_addr,
                    Some(transport.mode),
                    "end_of_download",
                    || {
                        format!(
                            "file_hash={} payload_len={}",
                            ended_hash.map_or_else(|| "none".to_string(), |hash| hash.to_string()),
                            packet.payload.len()
                        )
                    },
                );
                if self.upload_queue.slot_file_hash() == ended_hash {
                    self.upload_queue.note_close_reason("end_of_download");
                    self.release(transfer_runtime).await;
                }
                return Ok(PeerUploadDispatch::ContinueDispatch);
            }
            (OP_EDONKEYPROT, OP_HASHSETREQUEST) => {
                self.requested_file_hash =
                    handle_hashset_request(transfer_runtime, transport, peer_addr, &packet.payload)
                        .await?;
            }
            (OP_EMULEPROT, OP_HASHSETREQUEST2) => {
                self.requested_file_hash = handle_hashset_request2(
                    transfer_runtime,
                    transport,
                    peer_addr,
                    &packet.payload,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_REQUESTSOURCES | OP_REQUESTSOURCES2) => {
                self.requested_file_hash = handle_source_request(
                    transfer_runtime,
                    transport,
                    SourceExchangeRequester::new(peer_addr, &self.peer_upload_identity),
                    packet.opcode,
                    &packet.payload,
                    self.upload_queue.requester_file_state.as_ref(),
                    &mut self.source_exchange_throttle,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_AICHFILEHASHREQ) => {
                handle_aich_file_hash_request(
                    transfer_runtime,
                    transport,
                    peer_addr,
                    &packet.payload,
                    self.peer_supports_aich,
                )
                .await?;
            }
            (OP_EDONKEYPROT, OP_REQUESTPARTS) | (OP_EMULEPROT, OP_REQUESTPARTS_I64) => {
                let peer_identity = self.peer_identity_for_admission(upload_context).await;
                match queue_upload_payload(
                    &mut self.pending,
                    UploadPayloadRequest {
                        transfer_runtime,
                        upload_queue: &mut self.upload_queue,
                        peer_upload_identity: peer_identity,
                        peer_ident_verified: peer_secure_ident.peer_ident_verified,
                        peer_supports_secure_ident: self.peer_supports_secure_ident,
                        allow_compression: self.extended_requests.supports_upload_compression(),
                        transport,
                        peer_addr,
                        opcode: packet.opcode,
                        payload: &packet.payload,
                    },
                )
                .await?
                {
                    UploadPayloadOutcome::Continue { requested } => {
                        self.requested_file_hash = Some(requested);
                    }
                    UploadPayloadOutcome::Close => {
                        self.release(transfer_runtime).await;
                        return Ok(PeerUploadDispatch::ClosePeer);
                    }
                }
            }
            _ => return Ok(PeerUploadDispatch::Unhandled),
        }
        Ok(PeerUploadDispatch::Handled)
    }

    async fn peer_identity_for_admission(
        &self,
        upload_context: Option<&Ed2kPeerUploadContext>,
    ) -> Ed2kUploadPeerIdentity {
        let mut peer_identity = self.peer_upload_identity.clone();
        if let Some(context) = upload_context {
            peer_identity.firewall_context = upload_firewall_context(
                &context.server_state,
                &context.kad_firewall,
                peer_identity.server_endpoint,
            )
            .await;
        }
        peer_identity
    }
}
