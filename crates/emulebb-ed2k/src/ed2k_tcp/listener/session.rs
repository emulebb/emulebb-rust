use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use anyhow::{Context, Result};
use tokio::{
    net::TcpStream,
    sync::{Mutex, RwLock},
};
use tracing::{debug, info};

use emulebb_kad_dht::DhtNode;
use emulebb_kad_proto::Ed2kHash;

use crate::{
    buddy_socket::BuddySocketRegistry,
    ed2k_server::Ed2kServerState,
    ed2k_string::Ed2kStringEncoding,
    ed2k_transfer::{
        Ed2kCallbackHelloIdentity, Ed2kTransferRuntime, Ed2kUploadCallbackClaim,
        Ed2kUploadGrantedPromotion, Ed2kUploadPeerIdentity,
    },
    kad_firewall::KadFirewallState,
    port_test::{PortTestRegistration, PortTestRegistry},
};

use super::super::browse::{BrowseIdentity, read_ready_packet};
use super::super::codec::{
    decode_aich_recovery_answer_payload, decode_aich_recovery_request_payload,
    decode_exact_file_hash_payload, decode_optional_file_hash_payload, encode_aich_recovery_answer,
    encode_aich_recovery_failure_answer, encode_buddy_pong, encode_port_test_answer,
    encode_port_test_result, encode_public_ip_answer,
};
use super::super::download::{
    AcceptedFileProbeOptions, AcceptedFileProbeOutcome, DownloadConnectionState,
    DownloadSessionOptions, Ed2kPeerDownloadOutcome, drive_download_session, probe_accepted_file,
};
use super::super::dump::dump_ed2k_tcp_listener_meta;
use super::super::established_peer::{
    Ed2kEstablishedPeerContext, EstablishedPeerIdentity, handle_established_kad_callback,
    record_established_kad_firewall_ack, tolerates_unknown_established_opcode,
};
#[cfg(test)]
use super::super::hello::encode_hello_request;
use super::super::hello::{
    DecodedHelloProfile, ExtendedRequestNegotiation, build_hello_responses_with_share_policy,
    decode_emule_info_profile, decode_hello_answer_profile, decode_hello_profile,
    encode_emule_info_answer, encode_hello_request_with_share_policy,
};
use super::super::identity::{Ed2kPeerSecureIdentState, begin_persisted_secure_ident_probe};
use super::super::obfuscation::should_obfuscate_client_udp;
use super::super::{
    ED2K_CONNECTION_IDLE_TIMEOUT, EMULE_CRYPT_SUPPORTS, Ed2kHelloIdentity,
    Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher, Ed2kSecureIdent, Ed2kTransport,
    FirewallCheckUdpRequest, OP_ACCEPTUPLOADREQ, OP_AICHANSWER, OP_AICHFILEHASHREQ, OP_AICHREQUEST,
    OP_ASKSHAREDDENIEDANS, OP_ASKSHAREDDIRS, OP_ASKSHAREDDIRSANS, OP_ASKSHAREDFILES,
    OP_ASKSHAREDFILESANSWER, OP_ASKSHAREDFILESDIR, OP_ASKSHAREDFILESDIRANS, OP_BUDDYPING,
    OP_BUDDYPONG, OP_CALLBACK, OP_CANCELTRANSFER, OP_CHANGE_CLIENT_ID, OP_CHANGE_SLOT,
    OP_CHATCAPTCHAREQ, OP_CHATCAPTCHARES, OP_EDONKEYPROT, OP_EMULEINFO, OP_EMULEINFOANSWER,
    OP_EMULEPROT, OP_END_OF_DOWNLOAD, OP_FILEDESC, OP_FWCHECKUDPREQ, OP_HASHSETREQUEST,
    OP_HASHSETREQUEST2, OP_HELLO, OP_HELLOANSWER, OP_KAD_FWTCPCHECK_ACK, OP_MESSAGE,
    OP_MULTIPACKET, OP_MULTIPACKET_EXT, OP_MULTIPACKET_EXT2, OP_OUTOFPARTREQS, OP_PEERCACHE_ACK,
    OP_PEERCACHE_ANSWER, OP_PEERCACHE_QUERY, OP_PORTTEST, OP_PREVIEWANSWER, OP_PUBLICIP_ANSWER,
    OP_PUBLICIP_REQ, OP_PUBLICKEY, OP_QUEUERANK, OP_QUEUERANKING, OP_REASKCALLBACKTCP,
    OP_REQUESTFILENAME, OP_REQUESTPARTS, OP_REQUESTPARTS_I64, OP_REQUESTPREVIEW, OP_REQUESTSOURCES,
    OP_REQUESTSOURCES2, OP_SECIDENTSTATE, OP_SETREQFILEID, OP_SIGNATURE, OP_STARTUPLOADREQ,
    PeerHelloReachability, PeerHelloUdpReachability,
};

mod notify;
mod secure_ident;
pub(in crate::ed2k_tcp) mod shared_file;
pub(in crate::ed2k_tcp) mod upload_payload;
pub(in crate::ed2k_tcp) mod upload_queue;

use shared_file::{
    PeerFileRequestCapabilities, SourceExchangeRequester, SourceExchangeResponseThrottle,
    UploadFileDescription, handle_aich_file_hash_request, handle_hashset_request,
    handle_hashset_request2, handle_multipacket_ext2_request, handle_multipacket_request,
    handle_request_filename, handle_set_req_file_id, handle_source_request,
};
use upload_payload::{UploadPayloadOutcome, UploadPayloadRequest, serve_upload_payload};
use upload_queue::{ListenerQueuePoll, ListenerUploadQueue};

/// Transport source for one eD2k peer session: an accepted inbound socket or an
/// already-established outbound transport whose ownership moves into the
/// ordinary long-lived peer dispatcher.
pub(in crate::ed2k_tcp) enum Ed2kSessionSource {
    Inbound(TcpStream, tokio::time::Instant),
    /// A callback connect-out requested by an ED2K server, Kad buddy, or direct
    /// UDP callback. The callback only establishes transport direction; after
    /// our outbound HELLO this is an ordinary upload-capable peer session.
    CallbackUpload {
        // Boxed: the established transport dwarfs the plain inbound socket
        // (clippy::large_enum_variant).
        transport: Box<Ed2kTransport>,
        /// Route-supplied peer hash used for obfuscated transport setup. It is
        /// not an authenticated session identity; HELLOANSWER remains the
        /// authoritative live identity.
        expected_user_hash: Option<[u8; 16]>,
        attempt: Option<super::super::callback_crypt::Attempt>,
    },
    PromotedUpload {
        // Boxed: the established transport dwarfs the plain inbound socket
        // (clippy::large_enum_variant).
        transport: Box<Ed2kTransport>,
        grant: Box<Ed2kUploadGrantedPromotion>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerSessionPhase {
    AwaitingInboundHello,
    AwaitingOutboundHello,
    Established,
}

const MAX_PRE_ESTABLISHMENT_FRAMES: usize = 8;
const MAX_PRE_ESTABLISHMENT_BYTES: usize = 64 * 1024;

impl PeerSessionPhase {
    const fn allows(self, protocol: u8, opcode: u8) -> bool {
        match self {
            Self::AwaitingInboundHello => matches!(
                (protocol, opcode),
                (OP_EDONKEYPROT, OP_HELLO) | (OP_EMULEPROT, OP_PORTTEST)
            ),
            Self::AwaitingOutboundHello => matches!(
                (protocol, opcode),
                (OP_EDONKEYPROT, OP_HELLO | OP_HELLOANSWER)
                    | (OP_EMULEPROT, OP_EMULEINFO | OP_EMULEINFOANSWER)
            ),
            Self::Established => true,
        }
    }

    const fn sends_outbound_hello(self) -> bool {
        matches!(self, Self::AwaitingOutboundHello)
    }
}

pub(in crate::ed2k_tcp) struct Ed2kConnectionContext<'a> {
    pub(in crate::ed2k_tcp) dht: &'a DhtNode,
    pub(in crate::ed2k_tcp) server_state: &'a Arc<RwLock<Ed2kServerState>>,
    pub(in crate::ed2k_tcp) kad_firewall: &'a Arc<Mutex<KadFirewallState>>,
    pub(in crate::ed2k_tcp) secure_ident: &'a Arc<Ed2kSecureIdent>,
    pub(in crate::ed2k_tcp) transfer_runtime: &'a Arc<Ed2kTransferRuntime>,
    pub(in crate::ed2k_tcp) hello_identity: Ed2kHelloIdentity,
    /// External reachability (advertised external TCP/UDP ports), read at send time.
    pub(in crate::ed2k_tcp) reachability: &'a crate::reachability::ExternalReachability,
    /// Persistent Kad buddy-socket registry: an inbound buddy holds this session
    /// open so `handle_kad_callback_req` can relay `OP_CALLBACK` down it.
    pub(in crate::ed2k_tcp) buddy_registry: &'a BuddySocketRegistry,
    /// Cross-transport TCP/UDP listener-test association.
    pub(in crate::ed2k_tcp) port_test_registry: &'a PortTestRegistry,
    /// Dispatcher used when this peer relays an authorized Kad callback.
    pub(in crate::ed2k_tcp) callback_sessions: super::Ed2kCallbackSessionHandle,
    pub(in crate::ed2k_tcp) cancel: &'a tokio_util::sync::CancellationToken,
}

pub(in crate::ed2k_tcp) async fn handle_connection(
    source: Ed2kSessionSource,
    peer_addr: SocketAddr,
    context: Ed2kConnectionContext<'_>,
) -> Result<()> {
    let Ed2kConnectionContext {
        dht,
        server_state,
        kad_firewall,
        secure_ident,
        transfer_runtime,
        hello_identity,
        reachability,
        buddy_registry,
        port_test_registry,
        callback_sessions,
        cancel,
    } = context;
    let kad_udp_port = dht
        .bind_addr()
        .context("failed to resolve Kad bind address for eD2k hello response")?
        .port();
    let hello_reachability = PeerHelloReachability {
        dht,
        reachability,
        server_state,
        kad_firewall,
    };
    let current_hello_identity = || {
        hello_reachability.enrich(Ed2kHelloIdentity {
            tcp_port: reachability
                .snapshot()
                .advertised_tcp_port(hello_identity.tcp_port),
            udp_port: kad_udp_port,
            ..hello_identity.clone()
        })
    };
    let mut response_identity = hello_identity.clone();
    let established_context = Ed2kEstablishedPeerContext {
        dht: dht.clone(),
        kad_firewall: Arc::clone(kad_firewall),
        callback_sessions: callback_sessions.clone(),
        server_state: Arc::clone(server_state),
    };
    let mut outbound_expected_user_hash = None;
    let mut pending_callback = None;
    let (transport, mut pending_promoted_grant, mut session_phase, connection_origin) = match source
    {
        Ed2kSessionSource::Inbound(stream, accepted_at) => {
            let local_addr = stream.local_addr().with_context(|| {
                format!("failed to resolve local eD2k listener address for {peer_addr}")
            })?;
            dump_ed2k_tcp_listener_meta(peer_addr, None, "tcp_accept", || {
                format!("local_addr={local_addr}")
            });
            let obfuscation_user_hash = (hello_identity.connect_options & EMULE_CRYPT_SUPPORTS
                != 0)
                .then_some(hello_identity.user_hash);
            let handshake = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(()),
                result = tokio::time::timeout(
                    ED2K_CONNECTION_IDLE_TIMEOUT,
                    Ed2kTransport::accept(stream, obfuscation_user_hash),
                ) => result,
            };
            let transport = match handshake {
                Ok(Ok(transport)) => transport,
                Ok(Err(error)) => {
                    dump_ed2k_tcp_listener_meta(peer_addr, None, "accept_failed", || {
                        format!("local_addr={local_addr} error={error:#}")
                    });
                    return Err(error).with_context(|| {
                        format!("failed to accept inbound eD2k peer transport from {peer_addr}")
                    });
                }
                Err(_) => {
                    dump_ed2k_tcp_listener_meta(peer_addr, None, "accept_timeout", || {
                        format!(
                            "local_addr={local_addr} idle_timeout_secs={}",
                            ED2K_CONNECTION_IDLE_TIMEOUT.as_secs()
                        )
                    });
                    anyhow::bail!("timed out waiting for initial eD2k peer bytes");
                }
            };
            (
                transport,
                None,
                PeerSessionPhase::AwaitingInboundHello,
                Ed2kPeerConnectionOrigin::InboundAccepted(accepted_at),
            )
        }
        Ed2kSessionSource::CallbackUpload {
            transport,
            expected_user_hash,
            attempt,
        } => {
            dump_ed2k_tcp_listener_meta(
                peer_addr,
                Some(transport.mode),
                "callback_connect",
                || "adopting outbound callback transport".to_string(),
            );
            outbound_expected_user_hash = expected_user_hash;
            pending_callback = attempt;
            (
                *transport,
                None,
                PeerSessionPhase::AwaitingOutboundHello,
                Ed2kPeerConnectionOrigin::OutboundEstablished,
            )
        }
        // A slot grant for a disconnected waiter arrives on a connection WE
        // dialed (master AddUpNextClient US_CONNECTING connect-out); the
        // transport handshake already happened in the promote driver.
        Ed2kSessionSource::PromotedUpload { transport, grant } => {
            dump_ed2k_tcp_listener_meta(peer_addr, Some(transport.mode), "promote_connect", || {
                format!("file_hash={}", grant.file_hash)
            });
            outbound_expected_user_hash = grant.peer.user_hash;
            (
                *transport,
                Some(*grant),
                PeerSessionPhase::AwaitingOutboundHello,
                Ed2kPeerConnectionOrigin::OutboundEstablished,
            )
        }
    };
    let mut transport = Ed2kPeerDispatcher::new(transport, peer_addr, connection_origin)
        .with_hello_udp_reachability(Some(PeerHelloUdpReachability::new(
            dht.clone(),
            reachability.clone(),
            Arc::clone(kad_firewall),
            kad_udp_port,
        )));
    let _peer_connection_guard = transfer_runtime.register_peer_connection(peer_addr.ip());
    // Track a validated advertised port across re-HELLO and role handoffs.
    // Only the initial inbound HELLO can attach an expected Buddy.
    let mut inbound_endpoint = None;
    if let Err(error) = transport.stream.set_nodelay(true) {
        if let Some(grant) = pending_promoted_grant.take() {
            transfer_runtime.release_upload_session(&grant.handle).await;
        }
        return Err(error)
            .with_context(|| format!("failed to enable TCP_NODELAY for peer {peer_addr}"));
    }
    debug!(
        "eD2k TCP peer session with {peer_addr} transport={}",
        transport.mode.as_str()
    );
    if pending_promoted_grant.is_none() {
        dump_ed2k_tcp_listener_meta(peer_addr, Some(transport.mode), "accept", || {
            format!("udp_port={kad_udp_port}")
        });
    }
    let mut peer_secure_ident = Ed2kPeerSecureIdentState::default();
    peer_secure_ident.server_state = Some(Arc::clone(server_state));
    let mut grant_hello = None;
    let mut browse_peer = None;
    let mut requested_file_hash: Option<Ed2kHash> = None;
    let mut file_description = UploadFileDescription::default();
    let mut source_exchange_throttle = SourceExchangeResponseThrottle::default();
    let mut peer_supports_aich = false;
    // Whether the peer advertised secure-ident support in its hello. Gates the
    // credit-accrual identity check for served upload bytes (eMule
    // IS_NOTAVAILABLE legacy peers are still credited); see credit_accrual_allowed.
    let mut peer_supports_secure_ident = false;
    let mut peer_supports_file_identifiers = false;
    let mut peer_supports_large_files = false;
    let mut peer_extended_requests = ExtendedRequestNegotiation::default();
    let mut peer_supports_unicode = false;
    // Peer's advertised comment-acceptance version (oracle m_byAcceptCommentVer);
    // gates whether we propagate our user-set comment/rating via OP_FILEDESC.
    let mut peer_accept_comment_version: u8 = 0;
    let mut peer_upload_identity = upload_peer_identity_from_socket(peer_addr);
    let mut peer_identity = EstablishedPeerIdentity::default();
    let mut upload_queue = ListenerUploadQueue::new();
    // Inbound Kad buddy hold: set once this connecting peer is recognized as the
    // firewalled client we agreed to serve as a buddy (oracle KS_INCOMING_BUDDY
    // -> KS_CONNECTED_BUDDY). While held, we answer OP_BUDDYPING with OP_BUDDYPONG
    // and forward relayed OP_CALLBACK frames pushed by handle_kad_callback_req.
    let mut buddy_hold: Option<InboundBuddyHold> = None;
    // Every session subscribes cheaply; only a session armed by TCP OP_PORTTEST
    // recognizes the generation broadcast by the subsequent UDP probe.
    let mut port_test_events = port_test_registry.subscribe();
    let mut port_test_registration: Option<PortTestRegistration> = None;
    // Phase B identity-spoofing guard: the first advertised user hash this
    // connection binds; a later hello presenting a DIFFERENT hash is credit-farming
    // impersonation (rust attributes credit by user hash) and is banned + dropped.
    let mut bound_user_hash: Option<[u8; 16]> = None;
    // Phase C file-request-flood guard: count requests for files we do not serve;
    // a flood of these is a share-probe and the peer is banned (MFC file_request_flood).
    let mut failed_file_req_count: u32 = 0;

    // Seed locally-known scheduling facts before HELLO binding. The queued hash
    // is only an expected initial identity, not a bound live identity: a stale
    // endpoint mismatch closes without the impersonation ban reserved for a
    // later changed HELLO on an already-bound session.
    if let Some(grant) = pending_promoted_grant.as_ref() {
        peer_upload_identity = grant.peer.clone();
    }

    // Every outbound peer session announces itself before entering the shared
    // dispatcher. Promoted uploads keep their grant pending until a valid live
    // HELLO identity is bound; only then may OP_ACCEPTUPLOADREQ be sent.
    if session_phase.sends_outbound_hello() {
        let hello = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            result = async {
                response_identity = current_hello_identity().await;
                let hello_packet = encode_hello_request_with_share_policy(
                    &response_identity,
                    !transfer_runtime.advertises_shared_files(),
                );
                transport.write_all_diagnostic(
                    "listener", peer_addr, "hello_request", &hello_packet,
                ).await
            } => Some(result),
        };
        if !matches!(hello, Some(Ok(()))) {
            drop(transport);
            if let Some(grant) = pending_promoted_grant.take() {
                transfer_runtime.release_upload_session(&grant.handle).await;
            }
            return hello
                .unwrap_or(Ok(()))
                .with_context(|| format!("failed to send OP_HELLO to outbound peer {peer_addr}"));
        }
    }

    // Run the session loop inside a fallible async scope so that EVERY exit
    // path -- a clean `break`, a propagated `?` I/O error, or any other early
    // return from the loop body -- lands in `result` and falls through to the
    // unconditional `upload_queue.release(...)` below. The master frees an
    // ACTIVE slot on teardown (`CUpDownClient::Disconnected` removes
    // US_UPLOADING/US_CONNECTING, BaseClient.cpp:1172-1175) while a waiting
    // queue entry survives the disconnect (BaseClient.cpp:1229); the runtime
    // release applies exactly that split. Without this wrapper an in-loop `?`
    // would skip the release and leave the slot pinned until the idle reaper
    // reclaimed it.
    // Last time the peer actually sent us a packet: feeds the waiting-connection
    // idle close (oracle socket timeout) inside poll_on_timeout.
    let mut last_packet_at = tokio::time::Instant::now();
    let handshake_deadline = last_packet_at + ED2K_CONNECTION_IDLE_TIMEOUT;
    let mut pre_establishment_frames = 0_usize;
    let mut pre_establishment_bytes = 0_usize;
    let mut returning = None;
    let mut local_retirement = false;
    let result: Result<()> = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            local_retirement = true;
            Ok(())
        },
        result = async {
        loop {
        let now = tokio::time::Instant::now();
        if buddy_hold.as_ref().is_some_and(|hold| hold.liveness.receive_deadline() <= now) {
            break Ok(());
        }
        let mut read_timeout = listener_session_read_timeout(
            upload_queue.read_timeout(),
            buddy_hold.as_ref(),
            now,
        );
        if session_phase != PeerSessionPhase::Established {
            read_timeout = read_timeout.min(
                handshake_deadline.saturating_duration_since(now),
            );
        }
        // While serving as an inbound buddy, also drain relay frames (OP_CALLBACK)
        // that handle_kad_callback_req pushes down this held socket.
        let deadline = now + read_timeout;
        let input = if let Some(hold) = buddy_hold.as_mut() {
            tokio::select! {
                event = port_test_events.recv() => {
                    handle_udp_port_test_event(
                        event,
                        &mut port_test_registration,
                        &mut transport,
                        peer_addr,
                    )
                    .await?;
                    continue;
                }
                relay = hold.attachment.next_delivery() => {
                    match relay {
                        Some(frame) => {
                            let written = hold.attachment.write_until(&frame,
                                deadline,
                                transport.write_all_diagnostic(
                                    "listener",
                                    peer_addr,
                                    "buddy_callback_relay",
                                    &frame.bytes,
                                ),
                            ).await;
                            // A cancelled partial frame cannot be followed by another packet.
                            let Some(written) = written else {
                                break Ok(());
                            };
                            written.with_context(|| {
                                format!("failed to relay OP_CALLBACK to buddy {peer_addr}")
                            })?;
                            hold.attachment.completed(dht, &frame).await;
                            continue;
                        }
                        // Registry dropped the sender (buddy relation cleared).
                        None => {
                            buddy_hold = None;
                            continue;
                        }
                    }
                }
                event = tokio::time::timeout_at(deadline, transport.wait_for_input()) => event,
            }
        } else {
            tokio::select! {
                biased;
                event = port_test_events.recv() => {
                    handle_udp_port_test_event(
                        event,
                        &mut port_test_registration,
                        &mut transport,
                        peer_addr,
                    )
                    .await?;
                    continue;
                }
                event = tokio::time::timeout_at(deadline, transport.wait_for_input()) => event,
            }
        };
        let packet = match input {
            Ok(Ok(Some(frame))) => {
                transport.write_all_diagnostic("listener", peer_addr, "peer_browse_request", &frame).await?;
                continue;
            }
            Ok(Ok(None)) => match read_ready_packet(&mut transport, deadline, "listener", peer_addr).await {
                Ok(packet) => packet,
                // A normal buddy expiry must not contribute to TCP error bans.
                Err(error) if buddy_hold.is_some() && error.is::<tokio::time::error::Elapsed>() => break Ok(()),
                Err(error) => return Err(error).with_context(|| format!("failed to read eD2k packet from {peer_addr}")),
            },
            Ok(Err(error)) => return Err(error).with_context(|| format!("failed to read eD2k packet from {peer_addr}")),
            Err(_) if buddy_hold.is_some() => break Ok(()),
            Err(_) => match upload_queue.poll_on_timeout(transfer_runtime, &mut transport, peer_addr, last_packet_at.elapsed()).await? {
                ListenerQueuePoll::Continue => continue,
                ListenerQueuePoll::Close => {
                    debug!(%peer_addr, "closing eD2k peer after upload queue timeout poll");
                    break Ok(());
                }
            },
        };
        let Some(packet) = packet else {
            debug!(%peer_addr, "eD2k listener peer reached EOF");
            break Ok(());
        };
        last_packet_at = tokio::time::Instant::now();
        if session_phase != PeerSessionPhase::Established {
            pre_establishment_frames = pre_establishment_frames.saturating_add(1);
            pre_establishment_bytes = pre_establishment_bytes
                .saturating_add(super::super::TCP_PACKET_HEADER_LEN)
                .saturating_add(packet.payload.len());
            if pre_establishment_frames > MAX_PRE_ESTABLISHMENT_FRAMES
                || pre_establishment_bytes > MAX_PRE_ESTABLISHMENT_BYTES
            {
                debug!(
                    "closing eD2k peer {peer_addr}: pre-establishment budget exceeded frames={pre_establishment_frames} bytes={pre_establishment_bytes}"
                );
                break Ok(());
            }
        }

        if !session_phase.allows(packet.protocol, packet.opcode) {
            debug!(
                "closing eD2k peer {peer_addr}: packet protocol=0x{:02X} opcode=0x{:02X} is invalid during {session_phase:?}",
                packet.protocol,
                packet.opcode,
            );
            break Ok(());
        }

        let file_request_capabilities = PeerFileRequestCapabilities {
            string_encoding: Ed2kStringEncoding::from_unicode_support(peer_supports_unicode),
            supports_large_files: peer_supports_large_files,
            extended_requests_version: peer_extended_requests.version,
            accepts_file_descriptions: peer_upload_identity.is_emule_client
                && peer_accept_comment_version != 0,
        };
        // WHY: upload idle time tracks framing, but a buddy lease is renewed
        // only by recognized input that made it through its packet handler.
        let mut valid_buddy_activity = true;
        match (packet.protocol, packet.opcode) {
            (OP_EDONKEYPROT, OP_HELLO) => {
                let hello_profile = decode_hello_profile(&packet.payload)?;
                peer_extended_requests = ExtendedRequestNegotiation::from_hello(&hello_profile);
                if !outbound_hello_identity_matches(
                    session_phase,
                    outbound_expected_user_hash,
                    hello_profile.identity.user_hash,
                    peer_addr,
                ) {
                    break Ok(());
                }
                if pending_callback.take().is_some_and(|attempt| !attempt.establish()) {
                    break Ok(());
                }
                if !apply_peer_hello_profile(
                    PeerHelloStateRefs {
                        bound_user_hash: &mut bound_user_hash,
                        supports_aich: &mut peer_supports_aich,
                        supports_secure_ident: &mut peer_supports_secure_ident,
                        supports_file_identifiers: &mut peer_supports_file_identifiers,
                        supports_large_files: &mut peer_supports_large_files,
                        supports_unicode: &mut peer_supports_unicode,
                        accept_comment_version: &mut peer_accept_comment_version,
                        upload_identity: &mut peer_upload_identity,
                    },
                    transfer_runtime,
                    peer_addr,
                    response_identity.connect_options,
                    &hello_profile,
                ) {
                    break Ok(());
                }
                let advertised = SocketAddr::new(peer_addr.ip(), hello_profile.identity.tcp_port);
                let fresh_hello = session_phase == PeerSessionPhase::AwaitingInboundHello;
                let callback_peer = callback_hello_identity(peer_addr, &hello_profile);
                if fresh_hello {
                    transfer_runtime.observe_server_callback_hello(callback_peer);
                }
                if matches!(connection_origin, Ed2kPeerConnectionOrigin::InboundAccepted(_)) {
                    rebind_inbound_endpoint(
                        transfer_runtime, advertised, &mut inbound_endpoint, &mut buddy_hold,
                    );
                }
                peer_identity = EstablishedPeerIdentity::from_hello(&hello_profile);
                if buddy_hold.as_ref().is_some_and(|hold|
                    !peer_identity.is_low_id() ||
                    !hold.attachment.still_matches(hello_profile.identity.user_hash)) {
                    buddy_hold = None;
                }
                let peer = transport.browse.negotiate_hello(&hello_profile);
                peer.bind(transfer_runtime, hello_profile.identity.user_hash, peer_addr, &mut transport.browse.session);
                browse_peer = Some(peer);
                session_phase = PeerSessionPhase::Established;
                debug!(
                    "received eD2k OP_HELLO from {peer_addr} transport={} mule_hello={}",
                    transport.mode.as_str(),
                    hello_profile.is_mule_hello,
                );
                // If this connecting peer is the firewalled client we agreed to be
                // a buddy for, hold the session open and register a relay writer so
                // handle_kad_callback_req can push OP_CALLBACK down it (oracle
                // KS_INCOMING_BUDDY connecting -> KS_CONNECTED_BUDDY).
                if fresh_hello && peer_identity.is_low_id() && buddy_hold.is_none()
                    && let Ed2kPeerConnectionOrigin::InboundAccepted(accepted_at) = connection_origin
                    && let Some(peer) = inbound_endpoint.as_ref()
                    && let Some(attachment) = buddy_registry.attach_expected(
                        peer, hello_profile.identity.user_hash, accepted_at)
                {
                    attachment.observe_peer_crypt(hello_profile.connect_options);
                    let buddy_id = attachment.buddy_id;
                    crate::diag_event::kad_buddy_socket_attached(
                        peer_addr,
                        hello_profile.identity.user_hash,
                        buddy_id,
                        hello_profile.identity.tcp_port,
                    );
                    info!(
                        "holding inbound Kad buddy session for {peer_addr} \
                                 (buddy_id={buddy_id})"
                    );
                    buddy_hold = Some(InboundBuddyHold {
                        attachment,
                        liveness: super::super::buddy_liveness::BuddyLiveness::new(
                            tokio::time::Instant::now(),
                        ),
                        // LOWID-G9b: the oracle arms the ping/pong marker when
                        // the buddy client object is created (ctor), so the
                        // first pong is gated ~13 min out, not answered
                        // immediately. Seed the watermark at hold creation.
                        last_buddy_pingpong_at: Some(std::time::Instant::now()),
                    });
                }
                response_identity = current_hello_identity().await;
                for reply in build_hello_responses_with_share_policy(
                    &packet.payload, &response_identity, !transfer_runtime.advertises_shared_files(),
                )? {
                    transport
                        .write_all_diagnostic("listener", peer_addr, "hello_reply", &reply)
                        .await
                        .with_context(|| format!("failed to reply to OP_HELLO from {peer_addr}"))?;
                }
                if !attach_pending_promoted_grant(
                    &mut pending_promoted_grant,
                    &mut upload_queue,
                    transfer_runtime,
                    &peer_upload_identity,
                    &mut requested_file_hash,
                    &mut transport,
                    peer_addr,
                )
                .await?
                {
                    break Ok(());
                }
                // A callback we originated for a detached LowID upload waiter
                // owns a missed-turn entitlement, not a speculative active slot.
                // Claim it only after the peer's HELLO has bound its identity,
                // then immediately push OP_ACCEPTUPLOADREQ like stock
                // ConnectionEstablished. Upload takes priority over a coincident
                // download callback ticket because the latter remains queued for
                // a later callback, while monopolising this socket in the current
                // download-only driver would strand the upload entitlement.
                let upload_callback_claimed = match transfer_runtime
                    .claim_upload_callback_promotion(peer_upload_identity.clone())
                    .await
                {
                    Ed2kUploadCallbackClaim::Granted(grant) => {
                        let file_hash = Ed2kHash::from_str(&grant.file_hash).with_context(|| {
                            format!(
                                "invalid callback upload file hash {}",
                                grant.file_hash
                            )
                        })?;
                        peer_upload_identity = grant.peer.clone();
                        requested_file_hash = Some(file_hash);
                        if !upload_queue
                            .attach_granted_session(
                                transfer_runtime,
                                &grant.peer,
                                grant.handle,
                                file_hash,
                                &mut transport,
                                peer_addr,
                            )
                            .await?
                        {
                            break Ok(());
                        }
                        true
                    }
                    Ed2kUploadCallbackClaim::MatchedButFull => {
                        debug!(
                            "retaining matched LowID upload callback from {peer_addr}: slot or per-IP limit reached"
                        );
                        false
                    }
                    Ed2kUploadCallbackClaim::NotMatched => false,
                };
                peer_secure_ident.peer_sec_ident = hello_profile.misc_options1.secure_ident;
                if hello_profile.supports_secure_ident && peer_secure_ident.challenge_for.is_none() {
                    let request = begin_persisted_secure_ident_probe(
                        &mut peer_secure_ident, transfer_runtime, peer_upload_identity.user_hash,
                    );
                    transport
                        .write_all_diagnostic(
                            "listener",
                            peer_addr,
                            "secure_ident_probe",
                            &request,
                        )
                        .await
                        .with_context(|| {
                            format!("failed to send OP_SECIDENTSTATE to {peer_addr}")
                        })?;
                }
                let callback_session = if upload_callback_claimed {
                    None
                } else {
                    match transfer_runtime.claim_callback_session(callback_peer) {
                        Ok(callback_session) => callback_session,
                        Err(error) => {
                            break Err(anyhow::anyhow!(
                                "failed to admit callback session for {peer_addr}: {error:?}"
                            ));
                        }
                    }
                };
                if let Some(mut callback_session) = callback_session {
                    let connection_route = callback_session.connection_route();
                    let mut connection_state = DownloadConnectionState::from_inbound_hello(
                        &hello_profile,
                        &peer_secure_ident,
                        peer_secure_ident.challenge_for.is_some(),
                    );
                    let mut file_index = 0_usize;
                    while let Some((download, callback_source)) = callback_session.current().map_err(|error| {
                        anyhow::anyhow!(
                            "failed to read callback session work for {peer_addr}: {error:?}"
                        )
                    })? {
                        let mut pending = transfer_runtime.claim_callback_preparation(&download)?;
                        if download.preparation_id.is_some() && pending.is_none() {
                            callback_session.acknowledge_download(&download).map_err(|error|
                                anyhow::anyhow!("failed to retire cancelled callback work: {error:?}"))?;
                            continue;
                        }
                        let cancellation = pending.as_ref().map(|owner| owner.cancellation())
                            .unwrap_or_else(tokio_util::sync::CancellationToken::new);
                        let probe_timeout = pending.as_ref().map_or(ED2K_CONNECTION_IDLE_TIMEOUT,
                            |owner| owner.deadline().saturating_duration_since(tokio::time::Instant::now())
                                .min(ED2K_CONNECTION_IDLE_TIMEOUT));
                        let file_hash_hex = download.file_hash.to_string();
                        debug!(
                            "claimed ticketed inbound ED2K callback download file_hash={} client_id={} peer={peer_addr} a4af_file_index={file_index}",
                            download.file_hash, hello_profile.identity.client_id
                        );
                        let mut observation_token = download.job_token;
                        let mut peer_evidence = true;
                        let attempt = async {
                        let preparation = probe_accepted_file(AcceptedFileProbeOptions {
                            dispatcher: &mut transport, peer_addr, hello_identity: response_identity.clone(),
                            secure_ident: secure_ident.as_ref(), runtime: transfer_runtime, dht,
                            job_token: download.job_token, file_hash: download.file_hash,
                            file_size: download.file_size, profile: hello_profile.clone(),
                            connection_state: connection_state.clone(), timeout: probe_timeout,
                        }).await?;
                        let outcome = match preparation {
                            AcceptedFileProbeOutcome::Deferred => {
                                if let Some(owner) = pending.as_mut() { owner.publish(crate::ed2k_transfer::Ed2kCallbackPreparationOutcome::Deferred)?; }
                                return Ok::<_, anyhow::Error>(None);
                            }
                            AcceptedFileProbeOutcome::Incomplete => {
                                if let Some(owner) = pending.as_mut() { owner.publish(crate::ed2k_transfer::Ed2kCallbackPreparationOutcome::Incomplete)?; }
                                Ed2kPeerDownloadOutcome::AcceptedButIncomplete
                            }
                            AcceptedFileProbeOutcome::FileNotFound(connection) => {
                                if let Some(owner) = pending.as_mut() { owner.publish(crate::ed2k_transfer::Ed2kCallbackPreparationOutcome::FileNotFound)?; }
                                connection_state = *connection;
                                Ed2kPeerDownloadOutcome::FileNotFound
                            }
                            AcceptedFileProbeOutcome::Available(prepared) => {
                                let (execution_token, opportunity) = if let Some(owner) = pending.as_mut() {
                                    owner.publish(crate::ed2k_transfer::Ed2kCallbackPreparationOutcome::Available(prepared.availability().clone()))?;
                                    match owner.admit(transfer_runtime).await? {
                                        Some(admission) => admission,
                                        None => {
                                            // A local skip alone says nothing about this peer.
                                            peer_evidence = !prepared.useful;
                                            let (_, connection) = prepared.into_session(false, None);
                                            connection_state = connection;
                                            return Ok(Some(Ed2kPeerDownloadOutcome::NoNeededParts));
                                        }
                                    }
                                } else if !prepared.useful {
                                    let (_, connection) = prepared.into_session(false, None);
                                    connection_state = connection;
                                    return Ok(Some(Ed2kPeerDownloadOutcome::NoNeededParts));
                                } else { (download.job_token, None) };
                                observation_token = execution_token;
                                debug!(peer = %peer_addr, parts = prepared.availability().available_parts.len(),
                                    "prepared ticketed callback availability");
                                let (prepared_state, connection) = prepared.into_session(true, opportunity);
                                connection_state = connection;
                            drive_download_session(DownloadSessionOptions {
                            dispatcher: &mut transport,
                            peer_addr,
                            connection_route,
                            route_source: callback_source,
                            hello_identity: response_identity.clone(),
                            secure_ident: secure_ident.as_ref(),
                            transfer_runtime,
                            file_hash: download.file_hash,
                            job_token: execution_token,
                            file_hash_hex: &file_hash_hex,
                            timeout: ED2K_CONNECTION_IDLE_TIMEOUT,
                            send_initial_requests: true,
                            source_exchange_plan: Default::default(),
                            initial_hello_complete: true,
                            initial_secure_ident_started: peer_secure_ident.challenge_for.is_some(),
                            peer_user_hash: Some(hello_profile.identity.user_hash),
                            peer_connect_options: Some(hello_profile.connect_options),
                            connection_state: Some(&mut connection_state),
                            prepared_state: Some(prepared_state),
                            established_context: Some(&established_context),
                            upload_facet: None,
                            upload_context: None,
                            // Inbound callback downloads stay on TCP; UDP-reask detach
                            // is driven only from the outbound download driver.
                            reask_register: None,
                        })
                        .await?
                            }
                        };
                        Ok(Some(outcome))
                        };
                        let outcome = tokio::select! {
                            biased;
                            () = cancellation.cancelled() => anyhow::bail!("callback preparation cancelled"),
                            result = attempt => result?,
                        };
                        let Some(outcome) = outcome else { break; };
                        callback_session.acknowledge_download(&download).map_err(|error| {
                            anyhow::anyhow!(
                                "failed to acknowledge callback session work for {peer_addr}: {error:?}"
                            )
                        })?;
                        if peer_evidence && !cancel.is_cancelled() && !cancellation.is_cancelled() {
                            // Admission can advance the generation after the probe. The
                            // acknowledgement above must still use the original ticket.
                            let mut observed = download;
                            observed.job_token = observation_token;
                            if observed.source.user_hash.is_none() && hello_profile.identity.user_hash != [0; 16] {
                                observed.source.user_hash = Some(hex::encode(hello_profile.identity.user_hash));
                            }
                            callback_sessions.observe_download(observed, callback_source, outcome).await;
                        }
                        if let Some(owner) = pending.take() { owner.complete(outcome); }
                        file_index += 1;
                        if matches!(
                            outcome,
                            Ed2kPeerDownloadOutcome::AcceptedButIncomplete
                                | Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask
                        ) {
                            break;
                        }
                    }
                    callback_session.finish().map_err(|error| {
                        anyhow::anyhow!(
                            "failed to finish callback session work for {peer_addr}: {error:?}"
                        )
                    })?;
                    break Ok(());
                }
                // Keep only the last successfully negotiated inbound HELLO.
                // The grant itself carries neither a file nor a user hash.
                if matches!(transport.origin(), Ed2kPeerConnectionOrigin::InboundAccepted(_)) {
                    grant_hello = Some(hello_profile);
                }
            }
            (OP_EDONKEYPROT, OP_ACCEPTUPLOADREQ) if packet.payload.is_empty()
                && !upload_queue.is_attached() && buddy_hold.is_none()
                && requested_file_hash.is_none() =>
            {
                let (Some(hello), SocketAddr::V4(peer)) = (grant_hello.as_ref(), peer_addr) else {
                    continue;
                };
                let tcp = (*peer.ip(), hello.identity.tcp_port);
                let hash = hello.identity.user_hash;
                if bound_user_hash != Some(hash)
                    || transfer_runtime.is_client_banned(Some(*peer.ip()), Some(&hash))
                {
                    continue;
                }
                let Some(grant) = transfer_runtime.queued_grants.claim(tcp, hash).await else {
                    continue;
                };
                // Leave this select before starting payload work. Abruptly
                // dropping that future on disconnect would skip prefix flush.
                returning = Some((grant, hello.clone(), packet, SocketAddr::from(tcp)));
                break Ok(());
            }
            (OP_EDONKEYPROT, OP_HELLOANSWER) => {
                grant_hello = None;
                let hello_profile = decode_hello_answer_profile(&packet.payload)?;
                peer_extended_requests.apply_hello_answer(&hello_profile);
                if !outbound_hello_identity_matches(
                    session_phase,
                    outbound_expected_user_hash,
                    hello_profile.identity.user_hash,
                    peer_addr,
                ) {
                    break Ok(());
                }
                if pending_callback.take().is_some_and(|attempt| !attempt.establish()) {
                    break Ok(());
                }
                if !apply_peer_hello_profile(
                    PeerHelloStateRefs {
                        bound_user_hash: &mut bound_user_hash,
                        supports_aich: &mut peer_supports_aich,
                        supports_secure_ident: &mut peer_supports_secure_ident,
                        supports_file_identifiers: &mut peer_supports_file_identifiers,
                        supports_large_files: &mut peer_supports_large_files,
                        supports_unicode: &mut peer_supports_unicode,
                        accept_comment_version: &mut peer_accept_comment_version,
                        upload_identity: &mut peer_upload_identity,
                    },
                    transfer_runtime,
                    peer_addr,
                    response_identity.connect_options,
                    &hello_profile,
                ) {
                    break Ok(());
                }
                if matches!(connection_origin, Ed2kPeerConnectionOrigin::InboundAccepted(_)) {
                    rebind_inbound_endpoint(
                        transfer_runtime,
                        SocketAddr::new(peer_addr.ip(), hello_profile.identity.tcp_port),
                        &mut inbound_endpoint,
                        &mut buddy_hold,
                    );
                }
                peer_identity = EstablishedPeerIdentity::from_hello(&hello_profile);
                if buddy_hold.as_ref().is_some_and(|hold|
                    !peer_identity.is_low_id() ||
                    !hold.attachment.still_matches(hello_profile.identity.user_hash)) {
                    buddy_hold = None;
                }
                let peer = transport.browse.negotiate_hello(&hello_profile);
                peer.bind(transfer_runtime, hello_profile.identity.user_hash, peer_addr, &mut transport.browse.session);
                browse_peer = Some(peer);
                session_phase = PeerSessionPhase::Established;
                debug!(
                    "received eD2k OP_HELLOANSWER from {peer_addr} transport={}",
                    transport.mode.as_str()
                );
                if !attach_pending_promoted_grant(
                    &mut pending_promoted_grant,
                    &mut upload_queue,
                    transfer_runtime,
                    &peer_upload_identity,
                    &mut requested_file_hash,
                    &mut transport,
                    peer_addr,
                )
                .await?
                {
                    break Ok(());
                }
                peer_secure_ident.peer_sec_ident = hello_profile.misc_options1.secure_ident;
                if hello_profile.supports_secure_ident && peer_secure_ident.challenge_for.is_none() {
                    let request = begin_persisted_secure_ident_probe(
                        &mut peer_secure_ident, transfer_runtime, peer_upload_identity.user_hash,
                    );
                    transport
                        .write_all_diagnostic(
                            "listener",
                            peer_addr,
                            "secure_ident_probe",
                            &request,
                        )
                        .await
                        .with_context(|| {
                            format!("failed to send OP_SECIDENTSTATE to {peer_addr}")
                        })?;
                }
            }
            (OP_EMULEPROT, OP_MULTIPACKET) | (OP_EMULEPROT, OP_MULTIPACKET_EXT) => {
                if let Some(requested) = handle_multipacket_request(
                    transfer_runtime,
                    &mut transport,
                    SourceExchangeRequester::new(peer_addr, &peer_upload_identity),
                    packet.opcode,
                    &packet.payload,
                    peer_supports_aich,
                    peer_supports_file_identifiers,
                    file_request_capabilities,
                    &mut upload_queue.requester_file_state,
                    &mut source_exchange_throttle,
                )
                .await?
                {
                    requested_file_hash = Some(requested);
                    file_description.select_file(requested);
                    upload_queue.sync_requester_file_state(transfer_runtime, false).await;
                }
            }
            (OP_EMULEPROT, OP_MULTIPACKET_EXT2) => {
                if let Some(requested) = handle_multipacket_ext2_request(
                    transfer_runtime,
                    &mut transport,
                    SourceExchangeRequester::new(peer_addr, &peer_upload_identity),
                    &packet.payload,
                    file_request_capabilities,
                    &mut upload_queue.requester_file_state,
                    &mut source_exchange_throttle,
                )
                .await?
                {
                    requested_file_hash = Some(requested);
                    file_description.select_file(requested);
                    upload_queue.sync_requester_file_state(transfer_runtime, false).await;
                }
            }
            (OP_EDONKEYPROT, OP_REQUESTFILENAME) => {
                if let Some(requested) = handle_request_filename(
                    transfer_runtime,
                    &mut transport,
                    peer_addr,
                    &packet.payload,
                    file_request_capabilities,
                    &mut upload_queue.requester_file_state,
                    &mut file_description,
                )
                .await?
                {
                    requested_file_hash = Some(requested);
                    upload_queue.sync_requester_file_state(transfer_runtime, false).await;
                }
            }
            (OP_EDONKEYPROT, OP_SETREQFILEID) => {
                if let Some(requested) = handle_set_req_file_id(
                    transfer_runtime,
                    &mut transport,
                    peer_addr,
                    &packet.payload,
                    file_request_capabilities,
                )
                .await?
                {
                    requested_file_hash = Some(requested);
                    file_description.select_file(requested);
                }
            }
            (OP_EDONKEYPROT, OP_STARTUPLOADREQ) => {
                let requested =
                    decode_exact_file_hash_payload(&packet.payload, "OP_STARTUPLOADREQ")?;
                upload_queue.clear_pending_tcp_ask();
                requested_file_hash = Some(requested);
                if let Some(shared) = transfer_runtime.local_servable_entry(&requested).await? {
                    file_description
                        .send_if_dirty(
                            &mut transport,
                            peer_addr,
                            requested,
                            &shared,
                            file_request_capabilities,
                        )
                        .await?;
                    let mut peer_identity = peer_upload_identity.clone();
                    peer_identity.firewall_context = upload_firewall_context(
                        server_state,
                        kad_firewall,
                        peer_identity.server_endpoint,
                    )
                    .await;
                    // `None` where the oracle is silent (rejected admission /
                    // waiting rank toward a plain-eDonkey peer).
                    if let Some(reply) = upload_queue
                        .start_upload_reply(
                            transfer_runtime,
                            peer_identity,
                            &requested,
                            peer_secure_ident.verified_browse_key(),
                        )
                        .await
                    {
                        transport
                            .write_all_diagnostic(
                                "listener",
                                peer_addr,
                                "start_upload",
                                &reply,
                            )
                            .await
                            .with_context(|| {
                                format!("failed to send OP_STARTUPLOADREQ response to {peer_addr}")
                            })?;
                    }
                } else {
                    // An OP_STARTUPLOADREQ for a file we do not serve gets NO
                    // reply: the oracle only does CheckFailedFileIdReqs
                    // bookkeeping (ListenSocket.cpp:706-707). Unlike the
                    // file-request opcodes, no OP_FILEREQANSNOFIL is sent. The
                    // failed request still counts toward the share-probe flood
                    // ban, and the dump keeps the event visible locally.
                    failed_file_req_count += 1;
                    dump_ed2k_tcp_listener_meta(
                        peer_addr,
                        Some(transport.mode),
                        "start_upload_unknown_file",
                        || format!("file_hash={requested} failed_file_req_count={failed_file_req_count}"),
                    );
                }
                if failed_file_req_count >= crate::ed2k_transfer::diag_bad_peer::FAILED_FILE_REQ_FLOOD_THRESHOLD
                {
                    let ban_ip = match peer_addr {
                        SocketAddr::V4(v4) => Some(*v4.ip()),
                        SocketAddr::V6(_) => None,
                    };
                    transfer_runtime.ban_client(ban_ip, peer_upload_identity.user_hash);
                    crate::ed2k_transfer::diag_bad_peer::file_request_flood(
                        &peer_addr.to_string(),
                        peer_upload_identity.user_hash,
                        failed_file_req_count,
                    );
                    debug!("banning {peer_addr}: failed file-id request flood");
                    break Ok(());
                }
            }
            (OP_EDONKEYPROT, OP_CANCELTRANSFER) => {
                upload_queue.note_close_reason("peer_cancelled");
                upload_queue.release(transfer_runtime).await;
                break Ok(());
            }
            (OP_EDONKEYPROT, OP_END_OF_DOWNLOAD) => {
                let ended_hash = decode_optional_file_hash_payload(&packet.payload);
                dump_ed2k_tcp_listener_meta(
                    peer_addr,
                    Some(transport.mode),
                    "end_of_download",
                    || format!(
                        "file_hash={} payload_len={}",
                        ended_hash.map_or_else(|| "none".to_string(), |hash| hash.to_string()),
                        packet.payload.len()
                    ),
                );
                // Release the granted slot ONLY when the END is for the file the
                // slot is keyed on, so END_OF_DOWNLOAD(B) can't release a slot
                // held for A (requested_file_hash is mutable and overwritten by
                // every file-touching handler). Still close the connection when
                // the peer signals end for the file it is currently working on.
                let ends_slot = upload_queue.slot_file_hash() == ended_hash;
                if ends_slot {
                    upload_queue.note_close_reason("end_of_download");
                    upload_queue.release(transfer_runtime).await;
                }
                if ends_slot || requested_file_hash == ended_hash {
                    break Ok(());
                }
            }
            (OP_EDONKEYPROT, OP_OUTOFPARTREQS) => {
                notify::handle_out_of_part_requests(&transport, peer_addr);
            }
            (OP_EDONKEYPROT, OP_CHANGE_CLIENT_ID) => {
                let applied = peer_identity.apply_live_client_id_change(
                    peer_addr.ip(),
                    Some(server_state.as_ref()),
                    transfer_runtime,
                    &packet.payload,
                ).await?;
                dump_ed2k_tcp_listener_meta(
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
                    if !peer_identity.is_low_id() {
                        buddy_hold = None;
                    }
                    peer_identity.apply_to_upload_identity(&mut peer_upload_identity);
                    let _ = upload_queue
                        .refresh_peer_state(transfer_runtime, &peer_upload_identity)
                        .await;
                }
            }
            (OP_EDONKEYPROT, OP_CHANGE_SLOT) => {
                notify::handle_change_slot(&transport, peer_addr, &packet.payload);
            }
            (OP_EDONKEYPROT, OP_MESSAGE) => {
                notify::handle_client_message(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EDONKEYPROT, OP_ASKSHAREDFILES | OP_ASKSHAREDDIRS | OP_ASKSHAREDFILESDIR) => {
                if let Some(peer) = browse_peer {
                    let frame = transport.browse.serving.reply(
                        transfer_runtime, packet.opcode, &packet.payload, peer, &response_identity,
                        BrowseIdentity { user_hash: bound_user_hash, secure_ident: &peer_secure_ident },
                    ).await?;
                    transport.write_all_diagnostic("listener", peer_addr, "peer_browse_reply", &frame).await?;
                }
            }
            (OP_EDONKEYPROT, OP_ASKSHAREDFILESANSWER | OP_ASKSHAREDDIRSANS
                | OP_ASKSHAREDFILESDIRANS | OP_ASKSHAREDDENIEDANS) => {
                if let Some(session) = &transport.browse.session
                    && let Some(frame) = session.handle_reply_async(packet.opcode, packet.payload).await
                {
                    transport.write_all_diagnostic("listener", peer_addr, "peer_browse_request", &frame).await?;
                }
            }
            (OP_EDONKEYPROT, OP_QUEUERANK) => {
                notify::handle_edonkey_queue_rank(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EMULEPROT, OP_QUEUERANKING) => {
                notify::handle_emule_queue_ranking(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EDONKEYPROT, OP_HASHSETREQUEST) => {
                requested_file_hash = handle_hashset_request(
                    transfer_runtime,
                    &mut transport,
                    peer_addr,
                    &packet.payload,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_HASHSETREQUEST2) => {
                requested_file_hash = handle_hashset_request2(
                    transfer_runtime,
                    &mut transport,
                    peer_addr,
                    &packet.payload,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_REQUESTSOURCES) | (OP_EMULEPROT, OP_REQUESTSOURCES2) => {
                requested_file_hash = handle_source_request(
                    transfer_runtime,
                    &mut transport,
                    SourceExchangeRequester::new(peer_addr, &peer_upload_identity),
                    packet.opcode,
                    &packet.payload,
                    upload_queue.requester_file_state.as_ref(),
                    &mut source_exchange_throttle,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_AICHFILEHASHREQ) => {
                handle_aich_file_hash_request(
                    transfer_runtime,
                    &mut transport,
                    peer_addr,
                    &packet.payload,
                    peer_supports_aich,
                )
                .await?;
            }
            (OP_EDONKEYPROT, OP_REQUESTPARTS) | (OP_EMULEPROT, OP_REQUESTPARTS_I64) => {
                let mut peer_identity = peer_upload_identity.clone();
                peer_identity.firewall_context = upload_firewall_context(
                    server_state,
                    kad_firewall,
                    peer_identity.server_endpoint,
                )
                .await;
                match serve_upload_payload(UploadPayloadRequest {
                    transfer_runtime,
                    upload_queue: &mut upload_queue,
                    peer_upload_identity: peer_identity,
                    peer_ident_verified: peer_secure_ident.peer_ident_verified,
                    peer_supports_secure_ident,
                    allow_compression: peer_extended_requests.supports_upload_compression(),
                    transport: &mut transport,
                    peer_addr,
                    opcode: packet.opcode,
                    payload: &packet.payload,
                })
                .await?
                {
                    UploadPayloadOutcome::Continue { requested } => {
                        requested_file_hash = Some(requested);
                    }
                    UploadPayloadOutcome::Close => {
                        break Ok(());
                    }
                }
            }
            (OP_EMULEPROT, OP_EMULEINFO | OP_EMULEINFOANSWER) => {
                if let Ok(profile) = decode_emule_info_profile(&packet.payload) {
                    transport.browse.observe_emule_info(&profile, browse_peer.as_mut());
                    peer_extended_requests.apply_info(&profile);
                    profile.apply_upload_info(
                        &mut peer_upload_identity,
                        peer_extended_requests,
                        &mut peer_accept_comment_version,
                    );
                    if let Some(secure_ident) = profile.secure_ident {
                        peer_secure_ident.peer_sec_ident = secure_ident;
                        peer_supports_secure_ident = secure_ident != 0;
                    }
                } else {
                    valid_buddy_activity = false;
                }
                let _ = upload_queue
                    .refresh_peer_state(transfer_runtime, &peer_upload_identity)
                    .await;
                if packet.opcode == OP_EMULEINFO {
                    let udp_port = transport.current_hello_udp_port(kad_udp_port).await;
                    let reply = encode_emule_info_answer(udp_port);
                    transport
                        .write_all_diagnostic("listener", peer_addr, "emule_info_answer", &reply)
                        .await
                        .with_context(|| format!("failed to send OP_EMULEINFOANSWER to {peer_addr}"))?;
                }
            }
            (OP_EMULEPROT, OP_SECIDENTSTATE) => {
                secure_ident::handle_secident_state(
                    &mut transport,
                    peer_addr,
                    secure_ident,
                    &mut peer_secure_ident,
                    transfer_runtime,
                    peer_upload_identity.user_hash,
                    &packet.payload,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_PUBLICKEY) => {
                secure_ident::handle_public_key(
                    &mut transport,
                    peer_addr,
                    secure_ident,
                    &mut peer_secure_ident,
                    &packet.payload,
                )
                .await?;
            }
            (OP_EMULEPROT, OP_SIGNATURE) => {
                let disposition = secure_ident::handle_signature(
                    &transport,
                    peer_addr,
                    secure_ident,
                    &mut peer_secure_ident,
                    &mut peer_upload_identity,
                    transfer_runtime,
                    &packet.payload,
                ).await;
                valid_buddy_activity = disposition != secure_ident::SignatureDisposition::Malformed;
                if disposition == secure_ident::SignatureDisposition::VerdictChanged
                    && !upload_queue
                    .complete_pending_tcp_ask(
                        transfer_runtime,
                        peer_upload_identity.clone(),
                        peer_secure_ident.verified_browse_key(),
                    )
                    .await
                {
                    let _ = upload_queue
                        .refresh_peer_state(transfer_runtime, &peer_upload_identity)
                        .await;
                }
            }
            (OP_EMULEPROT, OP_PUBLICIP_REQ) => {
                debug!(
                    "received eMule OP_PUBLICIP_REQ from {peer_addr} transport={}",
                    transport.mode.as_str()
                );
                if let IpAddr::V4(peer_ip) = peer_addr.ip() {
                    let reply = encode_public_ip_answer(peer_ip);
                    transport
                        .write_all_diagnostic(
                            "listener",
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
                notify::handle_public_ip_answer(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EMULEPROT, OP_CALLBACK) => {
                let Some(callback) = handle_established_kad_callback(
                    &established_context,
                    transfer_runtime,
                    &packet.payload,
                    &format!("inbound {peer_addr}"),
                )
                .await?
                else {
                    continue;
                };
                dump_ed2k_tcp_listener_meta(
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
            (OP_EMULEPROT, OP_REASKCALLBACKTCP) => {
                notify::handle_reask_callback_tcp(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EMULEPROT, OP_CHATCAPTCHAREQ) => {
                notify::handle_chat_captcha_request(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EMULEPROT, OP_CHATCAPTCHARES) => {
                notify::handle_chat_captcha_result(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EMULEPROT, OP_PORTTEST) => {
                valid_buddy_activity = packet.payload.is_empty();
                debug!(
                    "received eMule OP_PORTTEST from {peer_addr} transport={}",
                    transport.mode.as_str()
                );
                let reply = encode_port_test_answer();
                port_test_registration = Some(port_test_registry.arm());
                transport
                    .write_all_diagnostic("listener", peer_addr, "port_test", &reply)
                    .await
                    .with_context(|| format!("failed to send OP_PORTTEST to {peer_addr}"))?;
            }
            (OP_EMULEPROT, OP_FWCHECKUDPREQ) => {
                debug!(
                    "received eMule OP_FWCHECKUDPREQ from {peer_addr} transport={}",
                    transport.mode.as_str()
                );
                let request = FirewallCheckUdpRequest::decode(&packet.payload)?;
                dump_ed2k_tcp_listener_meta(
                    peer_addr,
                    Some(transport.mode),
                    "fwcheck_request",
                    || format!(
                        "internal_udp_port={} external_udp_port={} sender_udp_key={}",
                        request.internal_udp_port,
                        request.external_udp_port,
                        request.sender_udp_key
                    ),
                );
                super::super::reply_with_firewall_udp(
                    dht, peer_addr.ip(), request, upload_queue.is_attached(),
                ).await;
            }
            (OP_EMULEPROT, OP_KAD_FWTCPCHECK_ACK) => {
                // A helper we asked (via KADEMLIA2_FIREWALLED2_REQ) connected back
                // to our eD2k listener and confirmed our TCP port is open. Count
                // it as an open observation, but only from an IP we actually
                // probed (oracle ListenSocket.cpp: IsKadFirewallCheckIP ->
                // IncFirewalled).
                let accepted = record_established_kad_firewall_ack(
                    &established_context,
                    peer_addr.ip(),
                    transport.origin(),
                    &packet.payload,
                )
                .await;
                valid_buddy_activity = accepted;
                dump_ed2k_tcp_listener_meta(
                    peer_addr,
                    Some(transport.mode),
                    "kad_firewall_tcp_ack",
                    || format!("received=true accepted={accepted}"),
                );
            }
            (OP_EMULEPROT, OP_BUDDYPING) => {
                if !packet.payload.is_empty() {
                    continue;
                }
                dump_ed2k_tcp_listener_meta(
                    peer_addr,
                    Some(transport.mode),
                    "kad_buddy_ping",
                    || format!("held_buddy={}", buddy_hold.is_some()),
                );
                // Oracle ListenSocket.cpp: answer OP_BUDDYPING with OP_BUDDYPONG
                // only when the pinger is the buddy we serve (buddy == client) and
                // not too soon (AllowIncomingBuddyPingPong, MIN2MS(3)); after a
                // reply record the time (SetLastBuddyPingPongTime).
                if let Some(hold) = buddy_hold.as_mut() {
                    if hold.allow_incoming_buddy_pingpong() {
                        let pong = encode_buddy_pong();
                        transport
                            .write_all_diagnostic(
                                "listener",
                                peer_addr,
                                "kad_buddy_ping_pong",
                                &pong,
                            )
                            .await
                            .with_context(|| {
                                format!("failed to send OP_BUDDYPONG to buddy {peer_addr}")
                            })?;
                        hold.last_buddy_pingpong_at = Some(std::time::Instant::now());
                    } else {
                        debug!(
                            "ignoring OP_BUDDYPING from buddy {peer_addr}: within pingpong cooldown"
                        );
                    }
                }
            }
            (OP_EMULEPROT, OP_BUDDYPONG) => {
                if !packet.payload.is_empty() {
                    continue;
                }
                notify::handle_buddy_pong(&transport, peer_addr, buddy_hold.is_some());
            }
            (OP_EMULEPROT, OP_FILEDESC) => {
                notify::handle_file_desc(
                    &transport,
                    peer_addr,
                    &packet.payload,
                    Ed2kStringEncoding::from_unicode_support(peer_supports_unicode),
                )?;
            }
            (OP_EMULEPROT, OP_REQUESTPREVIEW) => {
                notify::handle_preview_request(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EMULEPROT, OP_PREVIEWANSWER) => {
                notify::handle_preview_answer(&transport, peer_addr, &packet.payload)?;
            }
            (OP_EMULEPROT, OP_AICHREQUEST) => {
                let request = decode_aich_recovery_request_payload(&packet.payload)?;
                dump_ed2k_tcp_listener_meta(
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
                    .create_aich_recovery_data(&request.file_hash, request.part, request.master_hash)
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
                    .write_all_diagnostic("listener", peer_addr, dump_tag, &reply)
                    .await
                    .with_context(|| format!("failed to send OP_AICHANSWER to {peer_addr}"))?;
            }
            (OP_EMULEPROT, OP_AICHANSWER) => {
                let answer = decode_aich_recovery_answer_payload(&packet.payload)?;
                dump_ed2k_tcp_listener_meta(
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
                // This listener branch has no admitted download request. A
                // response cannot resolve a newer same-hash job and authorize
                // salvage; ticketed downloads use their captured session token.
                continue;
            }
            (OP_EMULEPROT, OP_PEERCACHE_QUERY)
            | (OP_EMULEPROT, OP_PEERCACHE_ANSWER)
            | (OP_EMULEPROT, OP_PEERCACHE_ACK) => {
                // PeerCache was removed from stock years ago. Current stock
                // deliberately tolerates these retired extension packets as
                // no-ops, so do not classify them as an unknown-packet abuse
                // signal or tear down an otherwise valid upload connection.
                debug!(
                    "ignoring obsolete PeerCache packet from {peer_addr}: opcode=0x{:02X} payload_len={}",
                    packet.opcode,
                    packet.payload.len()
                );
                continue;
            }
            _ => {
                if tolerates_unknown_established_opcode(packet.protocol) {
                    debug!(
                        "ignoring unsupported established eD2k opcode from {peer_addr}: protocol=0x{:02X} opcode=0x{:02X} payload_len={}",
                        packet.protocol,
                        packet.opcode,
                        packet.payload.len(),
                    );
                    continue;
                }
                crate::ed2k_transfer::diag_bad_peer::packet_unknown_client_tcp_packet(
                    &peer_addr.to_string(),
                    None,
                    packet.protocol,
                    packet.opcode,
                    packet.payload.len(),
                );
                if let Some(requested_file_hash) = requested_file_hash {
                    debug!(
                        "closing eD2k connection from {peer_addr}: unsupported protocol=0x{:02X} opcode=0x{:02X} requested_file_hash={requested_file_hash}",
                        packet.protocol, packet.opcode
                    );
                    break Ok(());
                }
                debug!(
                    "closing eD2k connection from {peer_addr}: unsupported protocol=0x{:02X} opcode=0x{:02X}",
                    packet.protocol, packet.opcode
                );
                break Ok(());
            }
        }
        if valid_buddy_activity && let Some(hold) = buddy_hold.as_mut() {
            hold.liveness.record_received(last_packet_at);
        }
        }
    } => result,
    };

    let result = if let Some((mut grant, hello, packet, route)) = returning {
        let token = grant.source.job_token;
        let file = grant.source.file_hash;
        let file_hex = file.to_string();
        let hash = hello.identity.user_hash;
        let mut connection = DownloadConnectionState::from_inbound_hello(
            &hello,
            &peer_secure_ident,
            peer_secure_ident.challenge_for.is_some(),
        );
        let stop = grant.stop.clone();
        let prepared = super::super::download::session::PreparedDownloadSession::returning_grant(
            packet,
            &connection,
            hash,
            hello.connect_options,
            stop.clone(),
            transfer_runtime.queued_source_bitmap(token, route, hash),
        );
        transport.write_stop = Some(stop.clone());
        let download = drive_download_session(DownloadSessionOptions {
            dispatcher: &mut transport,
            peer_addr,
            connection_route: crate::ed2k_transfer::DownloadConnectionRoute::DirectTcp,
            route_source: route.into(),
            hello_identity: response_identity.clone(),
            secure_ident: secure_ident.as_ref(),
            transfer_runtime,
            file_hash: file,
            job_token: token,
            file_hash_hex: &file_hex,
            timeout: ED2K_CONNECTION_IDLE_TIMEOUT,
            send_initial_requests: true,
            source_exchange_plan: Default::default(),
            initial_hello_complete: true,
            initial_secure_ident_started: peer_secure_ident.challenge_for.is_some(),
            peer_user_hash: Some(hash),
            peer_connect_options: Some(hello.connect_options),
            connection_state: Some(&mut connection),
            prepared_state: Some(prepared),
            established_context: Some(&established_context),
            upload_facet: None,
            upload_context: None,
            reask_register: None,
        });
        tokio::pin!(download);
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                stop.cancel();
                download.await
            }
            outcome = &mut download => outcome,
        };
        if matches!(outcome, Ok(Ed2kPeerDownloadOutcome::FileNotFound)) {
            grant.file_missing();
        }
        outcome.map(|_| ())
    } else {
        result
    };

    // Close the P2P transport before awaiting local upload/buddy bookkeeping.
    drop(transport);
    if let Some(grant) = pending_promoted_grant.take() {
        transfer_runtime.release_upload_session(&grant.handle).await;
    }
    if local_retirement {
        upload_queue.note_close_reason("local_retirement");
    }
    upload_queue.release(transfer_runtime).await;
    // The attachment detaches only its own generation on every exit,
    // including task cancellation.
    drop(buddy_hold);
    result
}

fn rebind_inbound_endpoint(
    transfers: &Ed2kTransferRuntime,
    advertised: SocketAddr,
    held: &mut Option<crate::ed2k_transfer::Ed2kPeerEndpointGuard>,
    buddy: &mut Option<InboundBuddyHold>,
) {
    if held
        .as_ref()
        .is_some_and(|owner| owner.endpoint() == advertised)
    {
        return;
    }
    // A relay is valid only on its original identity. Publish the next
    // endpoint before dropping the previous guard to avoid an ownership gap.
    *buddy = None;
    if advertised.port() != 0 {
        *held = Some(transfers.track_peer_endpoint(advertised));
    }
}

fn outbound_hello_identity_matches(
    session_phase: PeerSessionPhase,
    expected_user_hash: Option<[u8; 16]>,
    observed_user_hash: [u8; 16],
    peer_addr: SocketAddr,
) -> bool {
    if session_phase != PeerSessionPhase::AwaitingOutboundHello
        || expected_user_hash.is_none_or(|expected| expected == observed_user_hash)
    {
        return true;
    }
    debug!("closing outbound eD2k peer {peer_addr}: HELLO identity differs from the routed peer");
    false
}

async fn attach_pending_promoted_grant(
    pending_grant: &mut Option<Ed2kUploadGrantedPromotion>,
    upload_queue: &mut ListenerUploadQueue,
    transfer_runtime: &Ed2kTransferRuntime,
    peer_identity: &Ed2kUploadPeerIdentity,
    requested_file_hash: &mut Option<Ed2kHash>,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
) -> Result<bool> {
    let Some(grant) = pending_grant.take() else {
        return Ok(true);
    };
    let file_hash = match Ed2kHash::from_str(&grant.file_hash) {
        Ok(file_hash) => file_hash,
        Err(error) => {
            transfer_runtime.release_upload_session(&grant.handle).await;
            return Err(error)
                .with_context(|| format!("invalid promoted upload file hash {}", grant.file_hash));
        }
    };
    *requested_file_hash = Some(file_hash);
    upload_queue
        .attach_granted_session(
            transfer_runtime,
            peer_identity,
            grant.handle,
            file_hash,
            transport,
            peer_addr,
        )
        .await
}

async fn handle_udp_port_test_event(
    event: Result<u64, tokio::sync::broadcast::error::RecvError>,
    registration: &mut Option<PortTestRegistration>,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
) -> Result<()> {
    let Ok(id) = event else {
        return Ok(());
    };
    if !registration
        .as_ref()
        .is_some_and(|registration| registration.matches(id))
    {
        return Ok(());
    }

    let reply = encode_port_test_result(b'1');
    transport
        .write_all_diagnostic("listener", peer_addr, "port_test_udp_result", &reply)
        .await
        .with_context(|| format!("failed to send UDP OP_PORTTEST result to {peer_addr}"))?;
    *registration = None;
    Ok(())
}

/// Oracle `AllowIncomingBuddyPingPong()` cadence (LOWID-G9b): after sending an
/// `OP_BUDDYPONG` the oracle arms `m_dwLastBuddyPingPongTime` to `now + MIN2MS(10)`
/// (`SetLastBuddyPingPongTime`, UpDownClient.h:189) and only allows the next pong
/// once `now >= m_dwLastBuddyPingPongTime + MIN2MS(3)`
/// (`AllowIncomingBuddyPingPong`, UpDownClient.h:188) — i.e. ~13 minutes after the
/// last reply. Since the firewalled buddy pings every 10 minutes, this makes us
/// pong every *other* ping (a flat 3-minute gate would pong every ping).
const BUDDY_PINGPONG_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(13 * 60);

/// Inbound Kad buddy hold state owned by a held listener session.
struct InboundBuddyHold {
    attachment: crate::buddy_socket::InboundBuddyAttachment,
    liveness: super::super::buddy_liveness::BuddyLiveness,
    /// When we last answered/observed a buddy ping/pong, gating the next allowed
    /// reply (oracle `SetLastBuddyPingPongTime` / `AllowIncomingBuddyPingPong`).
    /// Seeded at hold creation (LOWID-G9b), mirroring the oracle arming the marker
    /// in the buddy client ctor, so the first pong waits the full gate.
    last_buddy_pingpong_at: Option<std::time::Instant>,
}

fn listener_session_read_timeout(
    upload_queue_timeout: std::time::Duration,
    buddy_hold: Option<&InboundBuddyHold>,
    now: tokio::time::Instant,
) -> std::time::Duration {
    buddy_hold.map_or(upload_queue_timeout, |hold| {
        hold.liveness
            .receive_deadline()
            .saturating_duration_since(now)
    })
}

impl InboundBuddyHold {
    /// Whether an incoming `OP_BUDDYPING` may be answered now, mirroring the
    /// oracle `AllowIncomingBuddyPingPong()` 3-minute minimum interval.
    fn allow_incoming_buddy_pingpong(&self) -> bool {
        allow_buddy_pingpong_at(self.last_buddy_pingpong_at, std::time::Instant::now())
    }
}

/// Pure 3-minute buddy ping/pong gate (oracle `AllowIncomingBuddyPingPong`),
/// split out so the cadence is deterministically unit-testable.
fn allow_buddy_pingpong_at(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    match last {
        None => true,
        Some(last) => now.saturating_duration_since(last) >= BUDDY_PINGPONG_MIN_INTERVAL,
    }
}

fn callback_hello_identity(
    peer_addr: SocketAddr,
    profile: &DecodedHelloProfile,
) -> Ed2kCallbackHelloIdentity {
    Ed2kCallbackHelloIdentity {
        user_hash: profile.identity.user_hash,
        client_id: profile.identity.client_id,
        server_endpoint: profile.identity.server_endpoint,
        peer_ip: match peer_addr.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        },
        // The socket's remote port is ephemeral. Callback identity uses the
        // stable ED2K TCP port advertised by the peer's HELLO.
        tcp_port: profile.identity.tcp_port,
    }
}

pub(in crate::ed2k_tcp) fn upload_peer_identity_from_socket(
    peer_addr: SocketAddr,
) -> Ed2kUploadPeerIdentity {
    Ed2kUploadPeerIdentity {
        ip: peer_addr.ip(),
        tcp_port: peer_addr.port(),
        classic_sx2_options: None,
        udp_port: None,
        udp_version: 0,
        connect_options: 0,
        should_crypt: false,
        user_hash: None,
        client_id: None,
        server_endpoint: None,
        buddy_endpoint: None,
        friend_slot: false,
        ident_verified: false,
        ident_bad_guy: false,
        gpl_evildoer: false,
        banned: false,
        emule_version: 0,
        is_emule_client: false,
        kad_port: 0,
        supports_direct_udp_callback: false,
        firewall_context: crate::ed2k_transfer::Ed2kUploadFirewallContext::default(),
        client_software: None,
        stock_software: Default::default(),
    }
}

fn upload_peer_identity_from_hello(
    peer_addr: SocketAddr,
    profile: &DecodedHelloProfile,
) -> Ed2kUploadPeerIdentity {
    let remote_hello = &profile.identity;
    Ed2kUploadPeerIdentity {
        ip: peer_addr.ip(),
        tcp_port: if remote_hello.tcp_port == 0 {
            peer_addr.port()
        } else {
            remote_hello.tcp_port
        },
        classic_sx2_options: (remote_hello.tcp_port != 0).then_some(profile.connect_options & 0x07),
        udp_port: (remote_hello.udp_port != 0).then_some(remote_hello.udp_port),
        // Modern mule HELLO packets advertise the UDP protocol version in
        // CT_EMULE_MISCOPTIONS1. OP_EMULEINFO may repeat or supply it for older
        // peers, but it is not guaranteed to follow every HELLO exchange.
        udp_version: profile.misc_options1.udp_version,
        connect_options: profile.connect_options,
        should_crypt: false,
        user_hash: (remote_hello.user_hash != [0; 16]).then_some(remote_hello.user_hash),
        client_id: Some(remote_hello.client_id),
        server_endpoint: remote_hello.server_endpoint,
        buddy_endpoint: profile
            .buddy
            .map(|buddy| SocketAddr::from((buddy.ip, buddy.udp_port))),
        friend_slot: false,
        ident_verified: false,
        ident_bad_guy: false,
        // GPL-breaker mod-version verdict (eMule CheckForGPLEvilDoer), parsed from
        // the hello CT_MOD_VERSION string.
        gpl_evildoer: profile.gpl_evildoer,
        banned: false,
        // eMule sets m_byEmuleVersion = 0x99 for a CT_EMULE_VERSION mule hello; a
        // real (older) version byte arrives later via OP_EMULEINFO.
        emule_version: if profile.is_mule_hello { 0x99 } else { 0 },
        is_emule_client: profile.is_mule_hello,
        // Peer Kad port (high 16 of CT_EMULE_UDPPORTS): a Kad-reachable peer is
        // exempt from the firewalled-LowID callback admission guard.
        kad_port: remote_hello.kad_port,
        // MISCOPTIONS2 bit 12: lets the promote driver reach a firewalled LowID
        // waiter with OP_DIRECTCALLBACKREQ instead of dropping the grant.
        supports_direct_udp_callback: profile.supports_direct_udp_callback,
        // Set per-request by the OP_STARTUPLOADREQ / OP_REQUESTPARTS handlers from
        // the live server/Kad firewall state; defaults to non-firewalled here.
        firewall_context: crate::ed2k_transfer::Ed2kUploadFirewallContext::default(),
        client_software: profile.client_software.clone(),
        stock_software: profile.stock_software,
    }
}

pub(in crate::ed2k_tcp) struct PeerHelloStateRefs<'a> {
    pub(in crate::ed2k_tcp) bound_user_hash: &'a mut Option<[u8; 16]>,
    pub(in crate::ed2k_tcp) supports_aich: &'a mut bool,
    pub(in crate::ed2k_tcp) supports_secure_ident: &'a mut bool,
    pub(in crate::ed2k_tcp) supports_file_identifiers: &'a mut bool,
    pub(in crate::ed2k_tcp) supports_large_files: &'a mut bool,
    pub(in crate::ed2k_tcp) supports_unicode: &'a mut bool,
    pub(in crate::ed2k_tcp) accept_comment_version: &'a mut u8,
    pub(in crate::ed2k_tcp) upload_identity: &'a mut Ed2kUploadPeerIdentity,
}

/// Bind one decoded HELLO or HELLOANSWER to the live peer session.
///
/// Outbound callback sessions receive OP_HELLOANSWER rather than OP_HELLO, but
/// both packet forms carry the same identity and capability state. Keeping the
/// binding here prevents an outbound session from serving with socket-only
/// identity while the inbound path uses the decoded peer profile.
pub(in crate::ed2k_tcp) fn apply_peer_hello_profile(
    state: PeerHelloStateRefs<'_>,
    transfer_runtime: &Ed2kTransferRuntime,
    peer_addr: SocketAddr,
    local_connect_options: u8,
    profile: &DecodedHelloProfile,
) -> bool {
    let peer_ban_ip = match peer_addr {
        SocketAddr::V4(v4) => Some(*v4.ip()),
        SocketAddr::V6(_) => None,
    };

    // Phase B: a re-hello presenting a different user hash than the one already
    // bound is credit-farming impersonation -> ban + drop
    // (MFC identity_userhash_changed -> Ban()).
    if let Some(prior_hash) = *state.bound_user_hash
        && prior_hash != profile.identity.user_hash
    {
        transfer_runtime.ban_client(peer_ban_ip, Some(profile.identity.user_hash));
        crate::ed2k_transfer::diag_bad_peer::identity_userhash_changed(
            &peer_addr.to_string(),
            Some(profile.identity.user_hash),
        );
        debug!("banning {peer_addr}: user hash changed mid-connection (impersonation)");
        return false;
    }

    if transfer_runtime.is_client_banned(peer_ban_ip, Some(&profile.identity.user_hash)) {
        debug!("disconnecting banned eD2k peer {peer_addr} after HELLO identity binding");
        return false;
    }

    // WHY: Distinct peers behind NAT may share an observed IP and advertised port.
    *state.bound_user_hash = Some(profile.identity.user_hash);
    *state.supports_aich = profile.supports_aich;
    *state.supports_secure_ident = profile.supports_secure_ident;
    *state.supports_file_identifiers = profile.supports_file_identifiers;
    *state.supports_large_files = profile.supports_large_files;
    *state.supports_unicode = profile.misc_options1.unicode_support;
    // The modern hello MISCOPTIONS1 carries m_byAcceptCommentVer (bits 4-7).
    *state.accept_comment_version = profile.misc_options1.accept_comment_version;
    let previous_identity = state.upload_identity.clone();
    *state.upload_identity = upload_peer_identity_from_hello(peer_addr, profile);
    // HELLO has no representation for several locally-derived or later-learned
    // uploader properties. Keep those across a re-hello and, in particular,
    // across the HELLOANSWER received by a promoted outbound upload session.
    // A modern mule HELLO does carry UDP version; retain a later OP_EMULEINFO
    // value only when the new HELLO did not advertise one.
    if state.upload_identity.udp_version == 0 {
        state.upload_identity.udp_version = previous_identity.udp_version;
    }
    state.upload_identity.friend_slot = previous_identity.friend_slot;
    state.upload_identity.ident_verified = previous_identity.ident_verified;
    state.upload_identity.ident_bad_guy = previous_identity.ident_bad_guy;
    state.upload_identity.gpl_evildoer |= previous_identity.gpl_evildoer;
    state.upload_identity.emule_version = previous_identity
        .emule_version
        .max(state.upload_identity.emule_version);
    state.upload_identity.is_emule_client |= previous_identity.is_emule_client;
    state
        .upload_identity
        .stock_software
        .retain_negotiated_info(previous_identity.stock_software);
    state.upload_identity.firewall_context = previous_identity.firewall_context;
    state.upload_identity.should_crypt =
        should_obfuscate_client_udp(local_connect_options, profile.connect_options);
    state.upload_identity.banned = false;
    true
}

/// Build the firewalled-LowID callback admission context (master
/// `AddClientToQueue` opening guard) from our live server + Kad firewall state.
///
/// `we_are_connected` mirrors `theApp.IsConnected()` (an eD2k server session or a
/// firewall-verified open Kad UDP path), and `we_are_firewalled` mirrors
/// `theApp.IsFirewalled()` (server-assigned LowID or a Kad TCP-firewalled
/// verdict). `peer_on_same_server` compares the peer's HELLO server provenance
/// with the endpoint of our established server session (`IsLocalServer`).
pub(in crate::ed2k_tcp) async fn upload_firewall_context(
    server_state: &Arc<RwLock<Ed2kServerState>>,
    kad_firewall: &Arc<Mutex<KadFirewallState>>,
    peer_server_endpoint: Option<SocketAddr>,
) -> crate::ed2k_transfer::Ed2kUploadFirewallContext {
    let (server_connected, server_firewalled, peer_on_same_server) = {
        let state = server_state.read().await;
        (
            state.connected,
            state.tcp_firewalled(),
            state.connected
                && peer_server_endpoint.is_some()
                && state.endpoint == peer_server_endpoint,
        )
    };
    let (kad_connected, kad_firewalled) = {
        let firewall = kad_firewall.lock().await;
        (
            firewall.udp_verified && firewall.udp_open,
            firewall.tcp_firewalled(),
        )
    };
    crate::ed2k_transfer::Ed2kUploadFirewallContext {
        we_are_connected: server_connected || kad_connected,
        // A server-assigned ID is authoritative while present. Consult Kad only
        // when the server has not supplied a TCP reachability verdict.
        we_are_firewalled: server_firewalled.or(kad_firewalled).unwrap_or(false),
        peer_on_same_server,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BUDDY_PINGPONG_MIN_INTERVAL, Ed2kHelloIdentity, InboundBuddyHold, allow_buddy_pingpong_at,
        decode_hello_profile, encode_hello_request, listener_session_read_timeout,
        upload_firewall_context, upload_peer_identity_from_hello,
    };
    use crate::{
        ed2k_server::Ed2kServerState,
        ed2k_tcp::buddy_liveness::{BUDDY_RECEIVE_TIMEOUT, BuddyLiveness},
        kad_firewall::KadFirewallState,
    };
    use emulebb_kad_proto::NodeId;
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::sync::{Mutex, RwLock};

    #[test]
    fn upload_identity_uses_udp_version_advertised_by_mule_hello() {
        let peer_addr = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 21), 41001));
        let packet = encode_hello_request(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x21; 16],
            client_id: u32::from_le_bytes([198, 51, 100, 21]),
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: u32::from_le_bytes([203, 0, 113, 10]),
            server_port: 4661,
            connect_options: 0,
            direct_udp_callback: false,
        });
        let profile = decode_hello_profile(&packet[6..]).expect("decode generated mule hello");

        assert_eq!(profile.misc_options1.udp_version, 4);
        assert_eq!(
            upload_peer_identity_from_hello(peer_addr, &profile).udp_version,
            4
        );
    }

    #[test]
    fn upload_identity_applies_compatible_client_from_emule_info() {
        use crate::ed2k_tcp::{
            EMULE_PROTOCOL_VERSION, ET_COMPATIBLECLIENT, TAGTYPE_UINT8,
            hello::decode_emule_info_profile,
        };

        let peer_addr: SocketAddr = "198.51.100.21:41001".parse().unwrap();
        let packet = encode_hello_request(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x21; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 0,
            server_ip: 0,
            server_port: 0,
            connect_options: 0,
            direct_udp_callback: false,
        });
        let hello = decode_hello_profile(&packet[6..]).unwrap();
        let mut peer = upload_peer_identity_from_hello(peer_addr, &hello);
        assert_eq!(peer.emule_version, 0x99);

        for (compatible_client, below_ten) in [(40, true), (10, false), (20, false), (0x77, true)] {
            let info = [
                0,
                EMULE_PROTOCOL_VERSION,
                1,
                0,
                0,
                0,
                TAGTYPE_UINT8,
                1,
                0,
                ET_COMPATIBLECLIENT,
                compatible_client,
            ];
            decode_emule_info_profile(&info)
                .unwrap()
                .apply_upload_version(&mut peer);
            assert_eq!(peer.emule_version, 0);
            assert_eq!(peer.stock_software.is_stock_class_below_ten(), below_ten);
            assert!(peer.is_emule_client);
        }
    }

    #[test]
    fn buddy_pingpong_gate_is_thirteen_minutes_and_pongs_every_other_ping() {
        // LOWID-G9b: the pong gate is ~13 minutes (MIN2MS(10)+MIN2MS(3)), so with
        // the firewalled buddy pinging every 10 minutes we pong every other ping.
        assert_eq!(BUDDY_PINGPONG_MIN_INTERVAL, Duration::from_secs(13 * 60));

        // Seeded at hold creation: the first ping (well before the gate) is NOT
        // answered, mirroring the oracle arming the marker in the buddy ctor.
        let created = Instant::now();
        let ping_interval = Duration::from_secs(10 * 60);
        // First ping ~10 min after creation: within the 13-min gate -> suppressed.
        assert!(!allow_buddy_pingpong_at(
            Some(created),
            created + ping_interval
        ));

        // Simulate answering a pong at t (arms the marker to t), then the next
        // ping 10 min later is suppressed and the one after (20 min) is answered.
        let t = created + ping_interval + Duration::from_secs(30);
        assert!(!allow_buddy_pingpong_at(Some(t), t + ping_interval));
        assert!(allow_buddy_pingpong_at(Some(t), t + 2 * ping_interval));

        // Boundary: exactly at the gate is allowed, just before is not.
        assert!(!allow_buddy_pingpong_at(
            Some(t),
            t + BUDDY_PINGPONG_MIN_INTERVAL - Duration::from_secs(1)
        ));
        assert!(allow_buddy_pingpong_at(
            Some(t),
            t + BUDDY_PINGPONG_MIN_INTERVAL
        ));
    }

    #[test]
    fn held_buddy_uses_receive_lease_instead_of_upload_queue_timeout() {
        let now = tokio::time::Instant::now();
        let registry = crate::buddy_socket::BuddySocketRegistry::new();
        let transfers = crate::ed2k_transfer::Ed2kTransferRuntime::load_or_create(
            &crate::paths::unique_test_dir("held-buddy"),
        )
        .unwrap();
        let id = crate::buddy_socket::ExpectedInboundBuddy {
            ip: Ipv4Addr::LOCALHOST,
            user_hash: [0x15; 16],
            buddy_id: NodeId::from_bytes([0x51; 16]),
        };
        assert!(
            registry
                .reserve_inbound(id, 4662, &transfers)
                .unwrap()
                .commit()
        );
        let attachment = registry
            .attach_expected(
                &transfers.track_peer_endpoint(SocketAddr::from((id.ip, 4662))),
                id.user_hash,
                tokio::time::Instant::now(),
            )
            .unwrap();
        let mut hold = InboundBuddyHold {
            attachment,
            liveness: BuddyLiveness::new(now),
            last_buddy_pingpong_at: None,
        };

        assert_eq!(
            listener_session_read_timeout(Duration::from_secs(30), Some(&hold), now),
            BUDDY_RECEIVE_TIMEOUT,
        );

        let received_at = now + Duration::from_secs(4 * 60);
        hold.liveness.record_received(received_at);
        assert_eq!(
            listener_session_read_timeout(Duration::from_secs(30), Some(&hold), received_at,),
            BUDDY_RECEIVE_TIMEOUT,
        );
        assert_eq!(
            listener_session_read_timeout(Duration::from_secs(30), None, received_at),
            Duration::from_secs(30),
        );
    }

    #[tokio::test]
    async fn upload_firewall_context_recognizes_the_peers_shared_server() {
        let server_endpoint = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 4661));
        let server_state = Arc::new(RwLock::new(Ed2kServerState {
            endpoint: Some(server_endpoint),
            client_id: Some(u32::from_le_bytes([198, 51, 100, 2])),
            connected: true,
            ..Ed2kServerState::default()
        }));
        let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));

        let shared =
            upload_firewall_context(&server_state, &kad_firewall, Some(server_endpoint)).await;
        assert!(shared.we_are_connected);
        assert!(!shared.we_are_firewalled);
        assert!(shared.peer_on_same_server);

        let other_server = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 11), 4661));
        let different =
            upload_firewall_context(&server_state, &kad_firewall, Some(other_server)).await;
        assert!(!different.peer_on_same_server);
        let unknown = upload_firewall_context(&server_state, &kad_firewall, None).await;
        assert!(!unknown.peer_on_same_server);
    }

    #[tokio::test]
    async fn server_tcp_verdict_takes_priority_over_kad() {
        let server_state = Arc::new(RwLock::new(Ed2kServerState {
            client_id: Some(u32::from_le_bytes([198, 51, 100, 2])),
            connected: true,
            ..Ed2kServerState::default()
        }));
        let mut kad = KadFirewallState::default();
        kad.tcp_firewalled_verdict = Some(true);
        let kad_firewall = Arc::new(Mutex::new(kad));

        let context = upload_firewall_context(&server_state, &kad_firewall, None).await;
        assert!(!context.we_are_firewalled);

        server_state.write().await.client_id = None;
        let kad_fallback = upload_firewall_context(&server_state, &kad_firewall, None).await;
        assert!(kad_fallback.we_are_firewalled);
    }
}
