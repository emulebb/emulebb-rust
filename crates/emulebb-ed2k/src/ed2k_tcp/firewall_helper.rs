use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use tracing::debug;

use emulebb_kad_dht::DhtNode;

use crate::ed2k_server::Ed2kServerState;
use crate::ed2k_transfer::Ed2kTransferRuntime;

use super::callback_crypt::{Attempt, AuthorizedDial, BuddyCallbacks, Credentials, RequestKey};
use super::codec::{KadCallbackRequest, decode_kad_callback_payload};
use super::dump::dump_ed2k_tcp_helper_meta;
use super::hello::{
    decode_emule_info_profile, decode_hello_answer_profile, decode_hello_profile,
    encode_hello_answer,
};
use super::{
    ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED, ED2K_SECURE_IDENT_SIGNATURE_NEEDED,
    EMULE_CRYPT_REQUESTS, EMULE_CRYPT_SUPPORTS, Ed2kHelloIdentity, Ed2kPeerConnectMode,
    Ed2kPeerSecureIdentState, Ed2kSecureIdent, Ed2kTransport, Ed2kTransportMode, EmuleTcpPacket,
    FIREWALL_HELPER_POST_REQUEST_KEEPALIVE_SECS, FirewallCheckUdpRequest, OP_EDONKEYPROT,
    OP_EMULEINFO, OP_EMULEINFOANSWER, OP_EMULEPROT, OP_FWCHECKUDPREQ, OP_HELLO, OP_HELLOANSWER,
    OP_KAD_FWTCPCHECK_ACK, OP_PUBLICKEY, OP_SECIDENTSTATE, OP_SIGNATURE, PeerHelloReachability,
    begin_secure_ident_probe, decode_public_key_payload, decode_secident_state,
    encode_emule_info_answer, encode_hello_request, encode_packet, reply_with_firewall_udp,
    try_send_secure_ident_signature,
};

/// Immutable session metadata shared by one outgoing TCP helper exchange.
#[derive(Clone, Copy)]
struct FirewallHelperContext<'a> {
    helper_addr: SocketAddr,
    hello_identity: &'a Ed2kHelloIdentity,
    hello_reachability: Option<PeerHelloReachability<'a>>,
    secure_ident: &'a Ed2kSecureIdent,
    dht: Option<&'a DhtNode>,
}

impl FirewallHelperContext<'_> {
    async fn current_hello_identity(self) -> Ed2kHelloIdentity {
        let identity = self.hello_identity.clone();
        match self.hello_reachability {
            Some(reachability) => reachability.enrich(identity).await,
            None => identity,
        }
    }
}

async fn drive_firewall_helper_hello_exchange(
    transport: &mut Ed2kTransport,
    context: FirewallHelperContext<'_>,
    peer_secure_ident: &mut Ed2kPeerSecureIdentState,
    timeout: Duration,
) -> Result<Option<bool>> {
    let mut kad_capable = None;
    let hello_identity = context.current_hello_identity().await;
    dump_ed2k_tcp_helper_meta(
        context.helper_addr,
        Some(transport.mode),
        "connect_ok",
        || {
            format!(
                "client_id={} server_ip={} server_port={} direct_udp_callback={}",
                hello_identity.client_id,
                Ipv4Addr::from(hello_identity.server_ip.to_le_bytes()),
                hello_identity.server_port,
                hello_identity.direct_udp_callback
            )
        },
    );
    let hello_packet = encode_hello_request(&hello_identity);
    tokio::time::timeout(
        timeout,
        transport.write_all_diagnostic(
            "udp_firewall_check",
            context.helper_addr,
            "hello_request",
            &hello_packet,
        ),
    )
    .await
    .with_context(|| format!("timed out sending OP_HELLO to {}", context.helper_addr))??;

    // The oracle only advances the dedicated UDP firewall-check flow once the
    // HELLO side channel actually answered. Keep this bounded, but do not fall
    // through to OP_FWCHECKUDPREQ after a short silent timeout.
    let exchange_deadline = tokio::time::Instant::now() + timeout.min(Duration::from_secs(3));
    while tokio::time::Instant::now() < exchange_deadline {
        let remaining = exchange_deadline.saturating_duration_since(tokio::time::Instant::now());
        let packet = match tokio::time::timeout(
            remaining,
            transport.read_packet_diagnostic(
                "udp_firewall_check",
                context.helper_addr,
                "hello_exchange",
            ),
        )
        .await
        {
            Ok(Ok(Some(packet))) => packet,
            Ok(Ok(None)) => {
                dump_ed2k_tcp_helper_meta(
                    context.helper_addr,
                    Some(transport.mode),
                    "hello_exchange_closed",
                    || ("connection closed before helper hello exchange completed").into(),
                );
                break;
            }
            Ok(Err(error)) if is_connection_shutdown_error(&error) => break,
            Ok(Err(error)) => {
                dump_ed2k_tcp_helper_meta(
                    context.helper_addr,
                    Some(transport.mode),
                    "hello_exchange_error",
                    || error.to_string(),
                );
                return Err(error).with_context(|| {
                    format!("failed to read eD2k packet from {}", context.helper_addr)
                });
            }
            Err(_) => break,
        };
        if !handle_firewall_helper_packet(
            transport,
            context,
            peer_secure_ident,
            &mut kad_capable,
            packet,
        )
        .await?
        {
            break;
        }
        if kad_capable.is_some() {
            break;
        }
    }

    Ok(kad_capable)
}

async fn handle_firewall_helper_packet(
    transport: &mut Ed2kTransport,
    context: FirewallHelperContext<'_>,
    peer_secure_ident: &mut Ed2kPeerSecureIdentState,
    kad_capable: &mut Option<bool>,
    packet: EmuleTcpPacket,
) -> Result<bool> {
    match (packet.protocol, packet.opcode) {
        (OP_EDONKEYPROT, OP_HELLO) => {
            let hello_profile = decode_hello_profile(&packet.payload)?;
            peer_secure_ident.peer_sec_ident = hello_profile.misc_options1.secure_ident;
            *kad_capable =
                Some(hello_profile.kad_version >= 6 && hello_profile.identity.kad_port != 0);
            let reply = encode_hello_answer(&context.current_hello_identity().await);
            transport
                .write_all_diagnostic(
                    "udp_firewall_check",
                    context.helper_addr,
                    "hello_answer",
                    &reply,
                )
                .await
                .with_context(|| {
                    format!("failed to send OP_HELLOANSWER to {}", context.helper_addr)
                })?;
            if hello_profile.supports_secure_ident && peer_secure_ident.challenge_for.is_none() {
                let request = begin_secure_ident_probe(peer_secure_ident);
                transport
                    .write_all_diagnostic(
                        "udp_firewall_check",
                        context.helper_addr,
                        "secure_ident_probe",
                        &request,
                    )
                    .await
                    .with_context(|| {
                        format!("failed to send OP_SECIDENTSTATE to {}", context.helper_addr)
                    })?;
            }
        }
        (OP_EDONKEYPROT, OP_HELLOANSWER) => {
            // Oracle behavior: a mule-style HELLOANSWER already satisfies the
            // "both info packets received" gate, so the helper immediately
            // starts secure-ident before it sends OP_FWCHECKUDPREQ.
            let hello_profile = decode_hello_answer_profile(&packet.payload)?;
            peer_secure_ident.peer_sec_ident = hello_profile.misc_options1.secure_ident;
            *kad_capable =
                Some(hello_profile.kad_version >= 6 && hello_profile.identity.kad_port != 0);
            if hello_profile.supports_secure_ident && peer_secure_ident.challenge_for.is_none() {
                let request = begin_secure_ident_probe(peer_secure_ident);
                transport
                    .write_all_diagnostic(
                        "udp_firewall_check",
                        context.helper_addr,
                        "secure_ident_probe",
                        &request,
                    )
                    .await
                    .with_context(|| {
                        format!("failed to send OP_SECIDENTSTATE to {}", context.helper_addr)
                    })?;
            }
        }
        (OP_EMULEPROT, OP_EMULEINFO | OP_EMULEINFOANSWER) => {
            if let Ok(profile) = decode_emule_info_profile(&packet.payload)
                && let Some(level) = profile.secure_ident
            {
                peer_secure_ident.peer_sec_ident = level;
            }
            if packet.opcode == OP_EMULEINFOANSWER {
                return Ok(true);
            }
            let mut udp_port = context.hello_identity.udp_port;
            if let Some(reachability) = context.hello_reachability {
                udp_port = reachability.udp_port(udp_port).await;
            }
            let reply = encode_emule_info_answer(udp_port);
            transport
                .write_all_diagnostic(
                    "udp_firewall_check",
                    context.helper_addr,
                    "emule_info_answer",
                    &reply,
                )
                .await
                .with_context(|| {
                    format!(
                        "failed to send OP_EMULEINFOANSWER to {}",
                        context.helper_addr
                    )
                })?;
        }
        (OP_EMULEPROT, OP_SECIDENTSTATE) => {
            let (state, challenge) = decode_secident_state(&packet.payload)?;
            peer_secure_ident.peer_challenge_from = Some(challenge);
            if state != 0 {
                peer_secure_ident.pending_signature = true;
            }
            if state == ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED {
                let public_key = encode_packet(
                    OP_EMULEPROT,
                    OP_PUBLICKEY,
                    &context.secure_ident.public_key_payload()?,
                );
                transport
                    .write_all_diagnostic(
                        "udp_firewall_check",
                        context.helper_addr,
                        "public_key",
                        &public_key,
                    )
                    .await
                    .with_context(|| {
                        format!("failed to send OP_PUBLICKEY to {}", context.helper_addr)
                    })?;
            }
            if !try_send_secure_ident_signature(
                transport,
                context.helper_addr,
                context.secure_ident,
                peer_secure_ident,
                "udp_firewall_check",
            )
            .await?
                && state == ED2K_SECURE_IDENT_SIGNATURE_NEEDED
                && peer_secure_ident.challenge_for.is_none()
            {
                let request = begin_secure_ident_probe(peer_secure_ident);
                transport
                    .write_all_diagnostic(
                        "udp_firewall_check",
                        context.helper_addr,
                        "secure_ident_probe",
                        &request,
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "failed to send fallback OP_SECIDENTSTATE to {}",
                            context.helper_addr
                        )
                    })?;
            }
        }
        (OP_EMULEPROT, OP_PUBLICKEY) => {
            peer_secure_ident.peer_public_key = Some(decode_public_key_payload(&packet.payload)?);
            let _ = try_send_secure_ident_signature(
                transport,
                context.helper_addr,
                context.secure_ident,
                peer_secure_ident,
                "udp_firewall_check",
            )
            .await?;
        }
        (OP_EMULEPROT, OP_SIGNATURE) => {}
        (OP_EMULEPROT, OP_FWCHECKUDPREQ) => {
            // Oracle peers can ask us for their UDP firewall check on any
            // established client TCP session, including the same helper session
            // we opened first. Mirror that bidirectional behavior here.
            if let Some(dht) = context.dht {
                let request = FirewallCheckUdpRequest::decode(&packet.payload)?;
                dump_ed2k_tcp_helper_meta(
                    context.helper_addr,
                    Some(transport.mode),
                    "peer_fwcheck_request",
                    || {
                        format!(
                            "internal_udp_port={} external_udp_port={} sender_udp_key={}",
                            request.internal_udp_port,
                            request.external_udp_port,
                            request.sender_udp_key
                        )
                    },
                );
                reply_with_firewall_udp(dht, context.helper_addr.ip(), request, false).await;
                return Ok(true);
            }
            return Ok(false);
        }
        _ => return Ok(false),
    }

    Ok(true)
}

/// TCP disposition after a successful `OP_FWCHECKUDPREQ` write.
#[derive(Debug, PartialEq, Eq)]
pub enum UdpFirewallHelperOutcome {
    AwaitingProbe,
    PeerDisconnected,
}

pub struct UdpFirewallCheckOptions<'a> {
    pub hello_reachability: Option<PeerHelloReachability<'a>>,
    pub dht: Option<DhtNode>,
    pub binding: crate::networking::EgressBinding,
    pub helper_addr: SocketAddr,
    pub hello_identity: Ed2kHelloIdentity,
    pub secure_ident: Arc<Ed2kSecureIdent>,
    pub server_state: Option<Arc<tokio::sync::RwLock<Ed2kServerState>>>,
    pub request: FirewallCheckUdpRequest,
    pub timeout: Duration,
}

/// Send one `OP_FWCHECKUDPREQ` to a helper peer over eD2k TCP.
pub async fn request_udp_firewall_check(
    options: UdpFirewallCheckOptions<'_>,
) -> Result<UdpFirewallHelperOutcome> {
    let UdpFirewallCheckOptions {
        hello_reachability,
        dht,
        binding,
        helper_addr,
        hello_identity,
        secure_ident,
        server_state,
        request,
        timeout,
    } = options;
    let mut transport = match Ed2kTransport::connect_outgoing(
        "udp_firewall_check",
        binding,
        helper_addr,
        hello_identity.connect_options,
        None,
        None,
        timeout,
    )
    .await
    {
        Ok(transport) => transport,
        Err(error) => {
            dump_ed2k_tcp_helper_meta(helper_addr, None, "connect_error", || error.to_string());
            return Err(error);
        }
    };
    let helper_context = FirewallHelperContext {
        helper_addr,
        hello_identity: &hello_identity,
        hello_reachability,
        secure_ident: &secure_ident,
        dht: dht.as_ref(),
    };
    let mut peer_secure_ident = Ed2kPeerSecureIdentState::default();
    peer_secure_ident.server_state = server_state;
    let kad_capable = drive_firewall_helper_hello_exchange(
        &mut transport,
        helper_context,
        &mut peer_secure_ident,
        timeout,
    )
    .await?;
    let Some(kad_capable) = kad_capable else {
        dump_ed2k_tcp_helper_meta(
            helper_addr,
            Some(transport.mode),
            "hello_exchange_incomplete",
            || ("helper never completed HELLO before firewall request").into(),
        );
        anyhow::bail!("helper {helper_addr} did not complete HELLO before OP_FWCHECKUDPREQ");
    };
    // WHY: a referral can outlive the peer it named. Stock checks the
    // connected peer can do UDP firewall tests before counting its failures.
    anyhow::ensure!(
        kad_capable,
        "helper {helper_addr} does not advertise Kad UDP firewall checks"
    );
    let payload = request.encode();
    let packet = encode_packet(OP_EMULEPROT, OP_FWCHECKUDPREQ, &payload);
    tokio::time::timeout(
        timeout,
        transport.write_all_diagnostic(
            "udp_firewall_check",
            helper_addr,
            "fwcheck_request",
            &packet,
        ),
    )
    .await
    .with_context(|| format!("timed out sending OP_FWCHECKUDPREQ to {helper_addr}"))??;

    // Keep the helper TCP session around briefly so peers that finish their
    // hello side channel after receiving the request do not see an immediate
    // disconnect before scheduling the UDP callback.
    let post_fwcheck_deadline = tokio::time::Instant::now()
        + timeout.min(Duration::from_secs(
            FIREWALL_HELPER_POST_REQUEST_KEEPALIVE_SECS,
        ));
    let mut subsequent_hello = None;
    while tokio::time::Instant::now() < post_fwcheck_deadline {
        let remaining =
            post_fwcheck_deadline.saturating_duration_since(tokio::time::Instant::now());
        let packet = match tokio::time::timeout(
            remaining,
            transport.read_packet_diagnostic("udp_firewall_check", helper_addr, "post_fwcheck"),
        )
        .await
        {
            Ok(Ok(Some(packet))) => packet,
            Ok(Ok(None)) => {
                dump_ed2k_tcp_helper_meta(
                    helper_addr,
                    Some(transport.mode),
                    "post_fwcheck_closed",
                    || ("connection closed after firewall request").into(),
                );
                return Ok(UdpFirewallHelperOutcome::PeerDisconnected);
            }
            Ok(Err(error)) if is_connection_shutdown_error(&error) => {
                return Ok(UdpFirewallHelperOutcome::PeerDisconnected);
            }
            Ok(Err(error)) => {
                dump_ed2k_tcp_helper_meta(
                    helper_addr,
                    Some(transport.mode),
                    "post_fwcheck_error",
                    || error.to_string(),
                );
                break;
            }
            Err(_) => break,
        };
        match handle_firewall_helper_packet(
            &mut transport,
            helper_context,
            &mut peer_secure_ident,
            &mut subsequent_hello,
            packet,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) if is_connection_shutdown_error(&error) => {
                return Ok(UdpFirewallHelperOutcome::PeerDisconnected);
            }
            Err(error) => {
                tracing::debug!(
                    "helper {helper_addr} closed after the UDP check request: {error:#}"
                );
                break;
            }
        }
    }
    Ok(UdpFirewallHelperOutcome::AwaitingProbe)
}

/// Validate a received Kad `OP_CALLBACK` `uCheck` against our own Kad id.
///
/// The oracle (`ListenSocket.cpp:1609-1612`) reads `uCheck`, XORs it with the
/// all-ones `CUInt128`, and only proceeds when the result equals its own Kad id.
/// XOR with all-ones is the bitwise complement, so this is equivalent to
/// `!uCheck[i] == own_kad_id[i]` for every byte.
#[must_use]
pub(crate) fn kad_callback_check_matches(buddy_check: [u8; 16], own_kad_id: [u8; 16]) -> bool {
    // aMule accepts both the raw Kad word order and the reask layout.
    // Neither form relaxes the exact complement check.
    let expected = emulebb_kad_proto::NodeId::from_bytes(own_kad_id.map(|byte| !byte));
    buddy_check == expected.0 || buddy_check == expected.to_be_bytes()
}

/// Apply stock's Kad-running gate before parsing a received `OP_CALLBACK`.
///
/// eMule and aMule ignore this opcode without examining its payload while Kad
/// is stopped. That ordering matters: malformed traffic must not tear down an
/// otherwise valid client or held-buddy TCP session during a Kad pause.
pub(crate) fn decode_kad_callback_if_running(
    dht: &DhtNode,
    payload: &[u8],
    source: &str,
) -> Result<Option<KadCallbackRequest>> {
    if !dht.is_running() {
        debug!("ignoring {source} OP_CALLBACK while Kad is not running");
        return Ok(None);
    }
    decode_kad_callback_payload(payload).map(Some)
}

/// Whether a received `OP_CALLBACK` is authorized to induce a connect-out,
/// mirroring the oracle `ListenSocket.cpp:1596-1633` guard: (1) `uCheck XOR
/// all-ones == our own Kad id`, and (2) the referenced file is one we share or
/// are downloading. The oracle applies this same guard on any inbound client
/// socket (the buddy relay leg is a normal `CClientReqSocket`), so both the
/// inbound listener session and the outbound buddy link route through here to
/// avoid drifting.
///
pub(crate) async fn kad_callback_is_authorized(
    own_kad_id: [u8; 16],
    transfer_runtime: &Ed2kTransferRuntime,
    callback: &KadCallbackRequest,
) -> bool {
    kad_callback_check_matches(callback.buddy_check, own_kad_id)
        && transfer_runtime.owns_file(&callback.file_hash).await
}

/// Validate a received Kad `OP_CALLBACK` and, when authorized, connect out to
/// the requester so the firewalled requester can reach us (oracle
/// `ListenSocket.cpp:1596-1633` -> `TryToConnectOrDelete`). Returns whether the
/// callback was accepted by the bounded session dispatcher; an unauthorized or
/// obviously invalid endpoint is dropped silently, exactly like the oracle.
///
/// Shared by the inbound listener session and the outbound buddy link so the two
/// acceptance surfaces cannot diverge.
pub(super) async fn complete_authorized_kad_callback(
    dht: &DhtNode,
    transfer_runtime: &Ed2kTransferRuntime,
    callback_sessions: &super::Ed2kCallbackSessionHandle,
    callback: &KadCallbackRequest,
    source: &str,
    held: Option<&mut BuddyCallbacks>,
) -> bool {
    // Recheck after decode. The ingress paths also gate before parsing to
    // preserve stock's request-local handling of malformed callbacks while Kad
    // is stopped.
    let Some(generation) = dht.running_lease() else {
        debug!(
            "dropping {source} OP_CALLBACK file_hash={} requester={}:{}: Kad is not running",
            callback.file_hash, callback.peer_ip, callback.peer_tcp_port
        );
        return false;
    };
    if !kad_callback_is_authorized(dht.own_id().0, transfer_runtime, callback).await {
        debug!(
            "dropping {source} OP_CALLBACK file_hash={} requester={}:{}: failed uCheck / \
             unshared-file guard",
            callback.file_hash, callback.peer_ip, callback.peer_tcp_port
        );
        return false;
    }
    let Some(key) = RequestKey::new(callback.peer_ip, callback.peer_tcp_port, callback.file_hash)
    else {
        return false;
    };
    let requester = SocketAddr::V4(key.endpoint);
    let known = match callback.credentials {
        Some(_) => None,
        None => transfer_runtime
            .known_callback_identity(requester)
            .await
            .map(|(hash, options)| Credentials { hash, options }),
    };
    let dial = match held {
        Some(link) => link.callback(key, callback.credentials, known, generation),
        None => Some(AuthorizedDial {
            key,
            identity: callback.credentials.or(known),
            attempt: Attempt::new(key.file, generation),
        }),
    };
    let Some(dial) = dial.filter(|dial| dial.attempt.pending()) else {
        return false;
    };
    match callback_sessions.try_start_kad(dial) {
        Ok(()) => true,
        Err(error) => {
            debug!("Kad firewalled-callback dispatch to {requester} failed: {error}");
            false
        }
    }
}

/// Mirror the modern Kad TCP firewall-check result path. Stock eMule opens an
/// eD2k client connection, sends its normal `OP_HELLO`, then reports TCP reachability
/// with `OP_KAD_FWTCPCHECK_ACK` on that same connection.
pub async fn send_kad_firewall_tcp_ack(
    binding: crate::networking::EgressBinding,
    peer_addr: SocketAddr,
    hello_identity: Ed2kHelloIdentity,
    peer_user_hash: [u8; 16],
    peer_connect_options: u8,
    timeout: Duration,
    hello_reachability: Option<PeerHelloReachability<'_>>,
) -> Result<Ed2kPeerConnectMode> {
    let mut transport = Ed2kTransport::connect_outgoing(
        "kad_tcp_firewall_ack",
        binding,
        peer_addr,
        hello_identity.connect_options,
        Some(peer_user_hash),
        Some(peer_connect_options),
        timeout,
    )
    .await?;
    let mode = match transport.mode {
        Ed2kTransportMode::Plaintext => Ed2kPeerConnectMode::Plaintext,
        Ed2kTransportMode::Obfuscated => Ed2kPeerConnectMode::Obfuscated,
    };

    let hello_identity = match hello_reachability {
        Some(reachability) => reachability.enrich(hello_identity).await,
        None => hello_identity,
    };
    let hello_packet = encode_hello_request(&hello_identity);
    tokio::time::timeout(
        timeout,
        transport.write_all_diagnostic(
            "kad_firewall_tcp_ack",
            peer_addr,
            "hello_request",
            &hello_packet,
        ),
    )
    .await
    .with_context(|| {
        format!("timed out sending OP_HELLO for Kad TCP firewall ACK to {peer_addr}")
    })??;

    // WHY: The receiver writes its HELLO response before dispatching the ACK.
    // Closing with that response unread can reset the socket and lose the ACK.
    tokio::time::timeout(timeout, async {
        loop {
            let packet = transport
                .read_packet_diagnostic("kad_tcp_firewall_ack", peer_addr, "hello_response")
                .await?
                .context("peer closed before answering the Kad firewall HELLO")?;
            if packet.protocol == OP_EDONKEYPROT && packet.opcode == OP_HELLOANSWER {
                decode_hello_answer_profile(&packet.payload)?;
                return Ok::<(), anyhow::Error>(());
            }
        }
    })
    .await
    .with_context(|| format!("timed out waiting for OP_HELLOANSWER from {peer_addr}"))??;

    let ack = encode_packet(OP_EMULEPROT, OP_KAD_FWTCPCHECK_ACK, &[]);
    tokio::time::timeout(
        timeout,
        transport.write_all_diagnostic(
            "kad_firewall_tcp_ack",
            peer_addr,
            "kad_firewall_tcp_ack",
            &ack,
        ),
    )
    .await
    .with_context(|| {
        format!("timed out sending OP_KAD_FWTCPCHECK_ACK to Kad firewall peer {peer_addr}")
    })??;

    Ok(mode)
}

/// Return the eMule TCP/Kad connect-option bits mirrored from the oracle
/// `GetMyConnectOptions(true, false)` path, minus the direct-callback flag.
#[must_use]
pub const fn emule_connect_options(obfuscation_enabled: bool) -> u8 {
    if obfuscation_enabled {
        EMULE_CRYPT_SUPPORTS | EMULE_CRYPT_REQUESTS
    } else {
        0
    }
}

pub(crate) fn is_connection_shutdown_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|io_error| {
            matches!(
                io_error.kind(),
                io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use emulebb_kad_dht::{DhtConfig, DhtNode};
    use emulebb_kad_proto::Ed2kHash;
    use emulebb_kad_proto::NodeId;

    use super::super::codec::KadCallbackRequest;
    use super::{
        complete_authorized_kad_callback, kad_callback_check_matches, kad_callback_is_authorized,
    };
    use crate::ed2k_transfer::Ed2kTransferRuntime;

    fn callback(buddy_check: [u8; 16], file_hash: Ed2kHash) -> KadCallbackRequest {
        KadCallbackRequest {
            buddy_check,
            file_hash,
            peer_ip: Ipv4Addr::new(203, 0, 113, 7),
            peer_tcp_port: 4662,
            credentials: None,
            trailing_len: 0,
        }
    }

    #[tokio::test]
    async fn oversized_public_key_preserves_helper_identity_and_pending_signature() {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stream, (peer, _)) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::try_join!(TcpStream::connect(address), listener.accept())
        })
        .await
        .unwrap()
        .unwrap();
        let mut transport = super::Ed2kTransport::from_parts(
            stream,
            Default::default(),
            None,
            None,
            super::Ed2kTransportMode::Plaintext,
        );
        let identity = super::Ed2kSecureIdent::generate().unwrap();
        let admitted_key = identity.public_key_der().to_vec();
        let mut state = super::Ed2kPeerSecureIdentState::default();
        state.peer_public_key = Some(admitted_key.clone());
        state.pending_signature = true;
        state.peer_challenge_from = Some(1);
        let context = super::FirewallHelperContext {
            helper_addr: address,
            hello_identity: &super::Ed2kHelloIdentity {
                advertisement: Default::default(),
                user_hash: [0; 16],
                client_id: 0,
                tcp_port: 0,
                udp_port: 0,
                server_ip: 0,
                server_port: 0,
                connect_options: 0,
                direct_udp_callback: false,
            },
            hello_reachability: None,
            secure_ident: &identity,
            dht: None,
        };
        let mut payload = vec![0x30; 82];
        payload[0] = 81;
        let error = super::handle_firewall_helper_packet(
            &mut transport,
            context,
            &mut state,
            &mut None,
            super::EmuleTcpPacket {
                protocol: super::OP_EMULEPROT,
                opcode: super::OP_PUBLICKEY,
                payload,
            },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("MAXPUBKEYSIZE 80"));
        assert_eq!(
            state.peer_public_key.as_deref(),
            Some(admitted_key.as_slice())
        );
        assert_eq!(state.peer_challenge_from, Some(1));
        assert!(state.pending_signature);
        assert_eq!(
            peer.try_read(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn check_matches_only_the_complement_of_our_kad_id() {
        let own = *b"ABCDEFGHIJKLMNOP";
        // The requester places `own XOR allones` (= complement) into uCheck.
        assert!(kad_callback_check_matches(own.map(|b| !b), own));
        assert!(kad_callback_check_matches(
            (*b"DCBAHGFELKJIPONM").map(|b| !b),
            own
        ));
        // Echoing our id verbatim (not the complement) must be rejected.
        assert!(!kad_callback_check_matches(own, own));
        assert!(!kad_callback_check_matches([0u8; 16], own));
        // A single flipped byte breaks the match.
        let mut almost = own.map(|b| !b);
        almost[7] ^= 0x01;
        assert!(!kad_callback_check_matches(almost, own));
    }

    /// LOWID-G3: an unguarded OP_CALLBACK (wrong uCheck, or a file we neither
    /// share nor download) must NOT be authorized, so the listener session and
    /// buddy link never connect out for it.
    #[tokio::test]
    async fn unauthorized_callback_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(tmp.path()).unwrap();
        let own = [0xABu8; 16];

        // Wrong uCheck (echoes our id verbatim) is rejected even for a file we own.
        let owned = Ed2kHash::from_bytes([0x11; 16]);
        runtime
            .ensure_job(&crate::ed2k_transfer::test_support::admit_download_job(
                &runtime,
                owned,
                "owned".into(),
                1,
            ))
            .await
            .unwrap();
        assert!(!kad_callback_is_authorized(own, &runtime, &callback(own, owned)).await);

        // Correct uCheck but an unshared/undownloaded file is rejected.
        let unknown = Ed2kHash::from_bytes([0x22; 16]);
        assert!(
            !kad_callback_is_authorized(own, &runtime, &callback(own.map(|b| !b), unknown)).await
        );
    }

    /// LOWID-G3: a valid OP_CALLBACK (uCheck == complement of our Kad id AND a
    /// file we own) is authorized, so the connect-out proceeds.
    #[tokio::test]
    async fn authorized_callback_is_accepted() {
        let tmp = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(tmp.path()).unwrap();
        let own = [0xABu8; 16];
        let owned = Ed2kHash::from_bytes([0x33; 16]);
        runtime
            .ensure_job(&crate::ed2k_transfer::test_support::admit_download_job(
                &runtime,
                owned,
                "owned".into(),
                1,
            ))
            .await
            .unwrap();
        assert!(kad_callback_is_authorized(own, &runtime, &callback(own.map(|b| !b), owned)).await);
    }

    /// Stock eMule/aMule require `CKademlia::IsRunning()` before an otherwise
    /// valid relayed callback may induce a TCP connect-out. Retaining the shared
    /// UDP socket while Kad is paused must not weaken that state-machine gate.
    #[tokio::test]
    async fn callback_acceptance_tracks_live_kad_state() {
        let own = [0xABu8; 16];
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            node_id: NodeId::from_bytes(own),
            udp_key: 0x1122_3344,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(tmp.path()).unwrap());
        let owned = Ed2kHash::from_bytes([0x44; 16]);
        runtime
            .ensure_job(&crate::ed2k_transfer::test_support::admit_download_job(
                &runtime,
                owned,
                "owned".into(),
                1,
            ))
            .await
            .unwrap();
        let (callback_sessions, _callback_session_inbox) =
            super::super::ed2k_callback_session_channel();
        let request = callback(own.map(|byte| !byte), owned);

        assert!(dht.is_running());
        assert!(
            complete_authorized_kad_callback(
                &dht,
                &runtime,
                &callback_sessions,
                &request,
                "test",
                None
            )
            .await
        );

        dht.set_running(false);
        assert!(
            !complete_authorized_kad_callback(
                &dht,
                &runtime,
                &callback_sessions,
                &request,
                "test",
                None,
            )
            .await
        );
    }
}
