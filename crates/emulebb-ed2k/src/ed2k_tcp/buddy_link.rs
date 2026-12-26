//! Outbound Kad buddy leg: the persistent TCP connection a firewalled (LowID)
//! client keeps to *its* buddy.
//!
//! When we are TCP-firewalled and have acquired a buddy (`FINDBUDDY_RES`
//! verified, oracle `RequestBuddy`), the oracle keeps a TCP socket open to that
//! buddy and pings it with `OP_BUDDYPING` once per upkeep window so the buddy
//! keeps relaying callbacks to us. When a third party wants us as a source, it
//! sends `KADEMLIA_CALLBACK_REQ` to our buddy, which relays an `OP_CALLBACK`
//! down this held socket; we then TCP-connect out to the requester (the standard
//! firewalled callback completion).
//!
//! This task owns the buddy [`Ed2kTransport`] for the lifetime of the buddy
//! relationship, registers itself in the [`BuddySocketRegistry`] outbound slot,
//! and on the socket dropping evicts itself and notifies the caller so the
//! buddy-management loop re-searches (oracle buddy-loss `SetFindBuddy`).
//!
//! Oracle references (do not modify):
//! - `srchybrid/ClientList.cpp` buddy upkeep: `KS_CONNECTED_BUDDY` sends
//!   `OP_BUDDYPING` while `IsFirewalled() && SendBuddyPingPong()`; buddy-loss
//!   triggers `SetFindBuddy()`.
//! - `srchybrid/UpDownClient.h` `SendBuddyPingPong` / `SetLastBuddyPingPongTime`
//!   (`MIN2MS(10)` cadence).
//! - `srchybrid/ListenSocket.cpp` `OP_CALLBACK` relayed to the firewalled client.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use emulebb_kad_dht::DhtNode;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::buddy_socket::{BuddySocketRegistry, OutboundBuddyToken};
use crate::ed2k_transfer::Ed2kTransferRuntime;

use super::buddy_liveness::BuddyLiveness;
use super::callback_crypt::{BuddyCallbacks, RequestKey};
use super::codec::decode_reask_callback_tcp_payload;
use super::firewall_helper::{
    complete_authorized_kad_callback, decode_kad_callback_if_running, is_connection_shutdown_error,
};
use super::hello::{
    build_hello_responses, decode_emule_info_profile, decode_hello_answer_profile,
    decode_hello_profile, encode_emule_info_answer, encode_hello_request,
};
use super::transport::{Ed2kTransport, EmuleTcpPacket, PeerTcpConnectRefused};
use super::{
    Ed2kCallbackSessionHandle, Ed2kHelloIdentity, OP_BUDDYPING, OP_BUDDYPONG, OP_CALLBACK,
    OP_EDONKEYPROT, OP_EMULEINFO, OP_EMULEINFOANSWER, OP_EMULEPROT, OP_HELLO, OP_HELLOANSWER,
    OP_REASKCALLBACKTCP, PeerHelloUdpReachability, current_peer_hello_identity,
    current_peer_hello_udp_port,
};
use crate::ed2k_client_udp::ReaskSourceHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuddyLinkEnd {
    /// The TCP dial was explicitly refused before HELLO or link authorization.
    CandidateRefused,
    Cancelled,
    PeerClosed,
    ReceiveTimedOut,
    Replaced,
}

/// Inputs for the outbound buddy link task.
pub struct OutboundBuddyLinkOptions {
    /// Selected source and routing intent for the buddy socket.
    pub binding: crate::networking::EgressBinding,
    /// The buddy's TCP endpoint (its source IP + the TCP port it returned).
    pub buddy_addr: SocketAddr,
    /// The buddy's eD2k user hash (used for registry identity + obfuscation).
    pub buddy_user_hash: [u8; 16],
    /// Connect-option byte the buddy advertised in `FINDBUDDY_RES`.
    pub buddy_connect_options: u8,
    /// Our hello identity, so the buddy recognizes us as its incoming buddy.
    pub hello_identity: Ed2kHelloIdentity,
    pub hello_udp_reachability: Option<PeerHelloUdpReachability>,
    /// Live Kad state and identity used to gate and validate relayed
    /// `OP_CALLBACK` frames (oracle requires `CKademlia::IsRunning()` and
    /// `check XOR allones == GetKadID()`).
    pub dht: DhtNode,
    /// Transfer runtime, used to confirm the relayed callback file is one we
    /// share or download before connecting out (oracle GetFileByID guard).
    pub transfer_runtime: Arc<Ed2kTransferRuntime>,
    /// Listener-owned dispatcher for callbacks relayed over this buddy link.
    pub callback_sessions: Ed2kCallbackSessionHandle,
    /// The shared buddy-socket registry (outbound slot).
    pub registry: BuddySocketRegistry,
    /// Handle to the UDP reask loop, so a buddy-relayed `OP_REASKCALLBACKTCP` can
    /// be answered over UDP (source side). `None` when the reask transport is
    /// disabled; the relay is then decoded-and-logged only (the downloader retries
    /// or falls back to TCP), exactly as when no buddy is available.
    pub reask_handle: Option<ReaskSourceHandle>,
    /// Connect/IO timeout.
    pub timeout: Duration,
    /// Cancellation handle held by the buddy-management loop: cancelled when the
    /// buddy relationship is no longer warranted (we stopped being firewalled, or
    /// Kad disconnected), which tears the link down and stops the keepalive pings
    /// so we release the remote helper's single buddy slot promptly instead of
    /// waiting for the socket to die (oracle drops the buddy socket on HighID /
    /// Kad-disconnect, `ClientList.cpp:770-780`).
    pub cancel: CancellationToken,
}

/// Hold a persistent TCP link after an identity-bearing HELLO. The caller's
/// authorization future registers the live relay and may reject a stale offer.
/// Once authorized, this task pings and handles callbacks while the slot is current.
pub async fn run_outbound_buddy_link(
    options: OutboundBuddyLinkOptions,
    authorize_ready: impl Future<Output = Option<OutboundBuddyToken>>,
) -> Result<BuddyLinkEnd> {
    let OutboundBuddyLinkOptions {
        binding,
        buddy_addr,
        buddy_user_hash,
        buddy_connect_options,
        hello_identity,
        hello_udp_reachability,
        dht,
        transfer_runtime,
        callback_sessions,
        registry,
        reask_handle,
        timeout,
        cancel,
    } = options;

    // If the relationship was already cancelled while the connect was queued,
    // don't even open the socket.
    if cancel.is_cancelled() {
        return Ok(BuddyLinkEnd::Cancelled);
    }

    let _endpoint = transfer_runtime.track_peer_endpoint(buddy_addr);
    let connect = connect_and_hello_buddy(
        binding,
        buddy_addr,
        buddy_user_hash,
        buddy_connect_options,
        hello_udp_reachability.as_ref(),
        &hello_identity,
        timeout,
    );
    let connected = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(BuddyLinkEnd::Cancelled),
        result = connect => result,
    };
    let (mut transport, relays_identity) = match connected {
        Err(error) if error.is::<PeerTcpConnectRefused>() => {
            debug!("outbound Kad buddy candidate {buddy_addr} refused TCP: {error:#}");
            return Ok(BuddyLinkEnd::CandidateRefused);
        }
        result => {
            result.with_context(|| format!("failed to establish buddy link to {buddy_addr}"))?
        }
    };
    let Some(registry_token) = authorize_ready.await else {
        return Ok(BuddyLinkEnd::Cancelled);
    };
    let _retire_relay = RetireOutboundRelay {
        registry: &registry,
        token: registry_token,
        cancel: &cancel,
    };
    info!(
        "established outbound Kad buddy link to {buddy_addr} transport={}",
        transport.mode.as_str()
    );

    let result = drive_buddy_link(
        &mut transport,
        buddy_addr,
        &hello_identity,
        hello_udp_reachability.as_ref(),
        &dht,
        &transfer_runtime,
        &callback_sessions,
        reask_handle.as_ref(),
        &registry,
        registry_token,
        relays_identity,
        &cancel,
    )
    .await;

    drop(_retire_relay);
    match &result {
        Ok(BuddyLinkEnd::CandidateRefused) => {}
        Ok(BuddyLinkEnd::Cancelled) => {
            info!("outbound Kad buddy link to {buddy_addr} cancelled")
        }
        Ok(BuddyLinkEnd::PeerClosed) => {
            info!("outbound Kad buddy link to {buddy_addr} closed; will re-search")
        }
        Ok(BuddyLinkEnd::ReceiveTimedOut) => {
            info!("outbound Kad buddy link to {buddy_addr} receive-timed out; will re-search")
        }
        Ok(BuddyLinkEnd::Replaced) => {
            info!("outbound Kad buddy link to {buddy_addr} replaced by a newer link")
        }
        Err(error) => debug!("outbound Kad buddy link to {buddy_addr} ended: {error:#}"),
    }
    result
}

struct RetireOutboundRelay<'a> {
    registry: &'a BuddySocketRegistry,
    token: OutboundBuddyToken,
    cancel: &'a CancellationToken,
}

impl Drop for RetireOutboundRelay<'_> {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.registry.evict_outbound_if(self.token);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
async fn drive_buddy_link(
    transport: &mut Ed2kTransport,
    buddy_addr: SocketAddr,
    hello_identity: &Ed2kHelloIdentity,
    hello_udp_reachability: Option<&PeerHelloUdpReachability>,
    dht: &DhtNode,
    transfer_runtime: &Arc<Ed2kTransferRuntime>,
    callback_sessions: &Ed2kCallbackSessionHandle,
    reask_handle: Option<&ReaskSourceHandle>,
    registry: &BuddySocketRegistry,
    registry_token: OutboundBuddyToken,
    relays_identity: bool,
    cancel: &CancellationToken,
) -> Result<BuddyLinkEnd> {
    let Some(lease) = registry.outbound_lease(registry_token) else {
        return Ok(BuddyLinkEnd::Replaced);
    };
    let mut callbacks = BuddyCallbacks::new(
        lease.clone(),
        relays_identity,
        hello_identity.connect_options,
    );
    let mut liveness = BuddyLiveness::new(tokio::time::Instant::now());
    loop {
        if !registry.is_current_outbound(registry_token) {
            return Ok(BuddyLinkEnd::Replaced);
        }
        tokio::select! {
            biased;
            // The buddy-management loop cancels this token when the relationship
            // is no longer warranted (HighID / Kad-disconnect); stop the keepalive
            // and drop the socket so the remote helper's buddy slot is freed.
            () = cancel.cancelled() => return Ok(BuddyLinkEnd::Cancelled),
            () = lease.cancelled() => return Ok(BuddyLinkEnd::Replaced),
            () = tokio::time::sleep_until(liveness.receive_deadline()) => {
                return Ok(BuddyLinkEnd::ReceiveTimedOut);
            }
            () = tokio::time::sleep_until(liveness.next_ping_at()) => {
                if !registry.is_current_outbound(registry_token) {
                    return Ok(BuddyLinkEnd::Replaced);
                }
                let ping = super::codec::encode_buddy_ping();
                transport
                    .write_all_diagnostic(
                        "kad_buddy",
                        buddy_addr,
                        "kad_buddy_ping_pong",
                        &ping,
                    )
                    .await
                    .with_context(|| format!("failed to send OP_BUDDYPING to buddy {buddy_addr}"))?;
                liveness.record_ping_sent(tokio::time::Instant::now());
                debug!("sent OP_BUDDYPING to buddy {buddy_addr}");
            }
            outcome = transport.read_packet_diagnostic("kad_buddy", buddy_addr, "session") => {
                match outcome {
                    Ok(None) => return Ok(BuddyLinkEnd::PeerClosed),
                    Ok(Some(packet)) => {
                        if !registry.is_current_outbound(registry_token) {
                            return Ok(BuddyLinkEnd::Replaced);
                        }
                        match handle_buddy_packet(
                            transport,
                            buddy_addr,
                            hello_identity,
                            hello_udp_reachability,
                            dht,
                            transfer_runtime,
                            callback_sessions,
                            reask_handle,
                            Some(registry_token),
                            &mut callbacks,
                            packet,
                        )
                        .await? {
                            BuddyPacketActivity::None => {}
                            BuddyPacketActivity::Received => {
                                liveness.record_received(tokio::time::Instant::now());
                            }
                            BuddyPacketActivity::Keepalive => {
                                liveness.record_keepalive_received(tokio::time::Instant::now());
                            }
                        }
                    }
                    Err(error) if is_connection_shutdown_error(&error) => {
                        return Ok(BuddyLinkEnd::PeerClosed);
                    }
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("buddy link read failed from {buddy_addr}"));
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuddyPacketActivity {
    None,
    Received,
    Keepalive,
}

/// Handle one inbound packet on the held buddy socket.
#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
async fn handle_buddy_packet(
    transport: &mut Ed2kTransport,
    buddy_addr: SocketAddr,
    hello_identity: &Ed2kHelloIdentity,
    hello_udp_reachability: Option<&PeerHelloUdpReachability>,
    dht: &DhtNode,
    transfer_runtime: &Arc<Ed2kTransferRuntime>,
    callback_sessions: &Ed2kCallbackSessionHandle,
    reask_handle: Option<&ReaskSourceHandle>,
    buddy_token: Option<OutboundBuddyToken>,
    callbacks: &mut BuddyCallbacks,
    packet: EmuleTcpPacket,
) -> Result<BuddyPacketActivity> {
    match (packet.protocol, packet.opcode) {
        (OP_EMULEPROT, OP_CALLBACK) => {
            let source = format!("buddy {buddy_addr}");
            let callback = match decode_kad_callback_if_running(dht, &packet.payload, &source) {
                Ok(Some(callback)) => callback,
                Ok(None) => return Ok(BuddyPacketActivity::None),
                Err(error) => {
                    debug!("ignoring malformed {source} OP_CALLBACK: {error:#}");
                    return Ok(BuddyPacketActivity::None);
                }
            };
            debug!(
                "buddy {buddy_addr} relayed OP_CALLBACK file_hash={} requester={}:{}",
                callback.file_hash, callback.peer_ip, callback.peer_tcp_port
            );
            // Validate the relayed callback and complete it through the shared
            // guard (oracle ListenSocket.cpp OP_CALLBACK: uCheck-complement ==
            // our Kad id AND the file is shared/downloaded), so a malicious buddy
            // cannot induce spurious connect-outs. The same guard runs on the
            // inbound listener session, so the two acceptance surfaces stay in
            // lock-step.
            complete_authorized_kad_callback(
                dht,
                transfer_runtime,
                callback_sessions,
                &callback,
                &source,
                Some(callbacks),
            )
            .await;
            Ok(BuddyPacketActivity::Received)
        }
        (OP_EMULEPROT, OP_REASKCALLBACKTCP) => {
            // Source side: our buddy relayed a reask from a downloader that could
            // not reach us over client UDP. The frame carries the downloader's UDP
            // endpoint + the requested file; answer it over UDP exactly as an
            // inbound OP_REASKFILEPING (oracle ListenSocket.cpp OP_REASKCALLBACKTCP).
            match decode_reask_callback_tcp_payload(&packet.payload) {
                // A zero hash starts a forwarded control. Never send a
                // file-missing reply or mistake the UDP port for a TCP one.
                Ok(reask) if reask.file_hash.0 == [0; 16] => {
                    let Some((key, identity)) =
                        RequestKey::companion(reask.dest_ip, &reask.forwarded_reask)
                    else {
                        return Ok(BuddyPacketActivity::None);
                    };
                    let Some(generation) = dht.running_lease() else {
                        return Ok(BuddyPacketActivity::None);
                    };
                    if buddy_token.is_none() || !transfer_runtime.owns_file(&key.file).await {
                        return Ok(BuddyPacketActivity::None);
                    }
                    if let Some(dial) = callbacks.companion(key, identity, generation)
                        && let Err(error) = callback_sessions.try_start_kad(dial)
                    {
                        debug!("Kad companion callback dispatch failed: {error}");
                    }
                }
                Ok(reask) => {
                    if let (Some(handle), Some(buddy_token)) = (reask_handle, buddy_token) {
                        let dest = SocketAddr::new(IpAddr::V4(reask.dest_ip), reask.dest_port);
                        handle.answer_callback_tcp(buddy_token, dest, reask.forwarded_reask);
                        debug!(
                            "buddy {buddy_addr} relayed OP_REASKCALLBACKTCP file_hash={} \
                             requester={dest}; answering over UDP",
                            reask.file_hash
                        );
                    } else {
                        debug!(
                            "buddy {buddy_addr} relayed OP_REASKCALLBACKTCP file_hash={} but UDP \
                             reask is disabled; ignoring (downloader will retry/TCP)",
                            reask.file_hash
                        );
                    }
                }
                Err(error) => {
                    debug!(
                        "ignoring malformed OP_REASKCALLBACKTCP from buddy {buddy_addr}: {error:#}"
                    );
                    return Ok(BuddyPacketActivity::None);
                }
            }
            Ok(BuddyPacketActivity::Received)
        }
        (OP_EMULEPROT, OP_BUDDYPONG) | (OP_EMULEPROT, OP_BUDDYPING) => {
            if !packet.payload.is_empty() {
                debug!(
                    "ignoring malformed buddy keepalive opcode=0x{:02X} payload_len={} from {buddy_addr}",
                    packet.opcode,
                    packet.payload.len()
                );
                return Ok(BuddyPacketActivity::None);
            }
            if packet.opcode == OP_BUDDYPING {
                let pong = super::codec::encode_buddy_pong();
                transport
                    .write_all_diagnostic("kad_buddy", buddy_addr, "kad_buddy_ping_pong", &pong)
                    .await
                    .with_context(|| {
                        format!("failed to send OP_BUDDYPONG to buddy {buddy_addr}")
                    })?;
            }
            debug!(
                "received buddy keepalive opcode=0x{:02X} from {buddy_addr}",
                packet.opcode
            );
            Ok(BuddyPacketActivity::Keepalive)
        }
        // Late hello/info chatter from the buddy: answer info, otherwise ignore.
        (OP_EDONKEYPROT, OP_HELLO) => {
            let wire_identity =
                current_peer_hello_identity(hello_udp_reachability, hello_identity).await;
            for reply in build_hello_responses(&packet.payload, &wire_identity)? {
                transport
                    .write_all_diagnostic("kad_buddy", buddy_addr, "hello_reply", &reply)
                    .await
                    .with_context(|| {
                        format!("failed to reply to OP_HELLO from buddy {buddy_addr}")
                    })?;
            }
            Ok(BuddyPacketActivity::Received)
        }
        (OP_EMULEPROT, OP_EMULEINFO | OP_EMULEINFOANSWER) => {
            if packet.opcode == OP_EMULEINFO {
                let udp_port =
                    current_peer_hello_udp_port(hello_udp_reachability, hello_identity.udp_port)
                        .await;
                let reply = encode_emule_info_answer(udp_port);
                transport
                    .write_all_diagnostic("kad_buddy", buddy_addr, "emule_info_answer", &reply)
                    .await
                    .with_context(|| {
                        format!("failed to send OP_EMULEINFOANSWER to buddy {buddy_addr}")
                    })?;
            }
            Ok(if decode_emule_info_profile(&packet.payload).is_ok() {
                BuddyPacketActivity::Received
            } else {
                BuddyPacketActivity::None
            })
        }
        (OP_EDONKEYPROT, OP_HELLOANSWER) => {
            Ok(if decode_hello_answer_profile(&packet.payload).is_ok() {
                BuddyPacketActivity::Received
            } else {
                BuddyPacketActivity::None
            })
        }
        // Any other opcode on the buddy link is unexpected; ignore but keep open.
        _ => {
            debug!(
                "ignoring unexpected buddy-link packet protocol=0x{:02X} opcode=0x{:02X} from {buddy_addr}",
                packet.protocol, packet.opcode
            );
            Ok(BuddyPacketActivity::None)
        }
    }
}

/// Connect out to the buddy and complete the hello side channel so the buddy
/// recognizes us as its incoming buddy, returning the held transport.
async fn connect_and_hello_buddy(
    binding: crate::networking::EgressBinding,
    buddy_addr: SocketAddr,
    buddy_user_hash: [u8; 16],
    buddy_connect_options: u8,
    hello_udp_reachability: Option<&PeerHelloUdpReachability>,
    hello_identity: &Ed2kHelloIdentity,
    timeout: Duration,
) -> Result<(Ed2kTransport, bool)> {
    let mut transport = Ed2kTransport::connect_outgoing(
        "kad_buddy",
        binding,
        buddy_addr,
        hello_identity.connect_options,
        Some(buddy_user_hash),
        Some(buddy_connect_options),
        timeout,
    )
    .await?;

    let wire_identity = current_peer_hello_identity(hello_udp_reachability, hello_identity).await;
    let hello_packet = encode_hello_request(&wire_identity);
    tokio::time::timeout(
        timeout,
        transport.write_all_diagnostic("kad_buddy", buddy_addr, "hello_request", &hello_packet),
    )
    .await
    .with_context(|| format!("timed out sending OP_HELLO to buddy {buddy_addr}"))??;

    // Drive the hello exchange to completion and verify the peer's advertised
    // identity before granting it the privileged outbound-buddy registry slot.
    let deadline = tokio::time::Instant::now() + timeout.min(Duration::from_secs(5));
    let mut verified_relay = None;
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let packet = match tokio::time::timeout(
            remaining,
            transport.read_packet_diagnostic("kad_buddy", buddy_addr, "hello_exchange"),
        )
        .await
        {
            Ok(Ok(Some(packet))) => packet,
            Ok(Ok(None)) => break,
            Ok(Err(error)) if is_connection_shutdown_error(&error) => break,
            Ok(Err(error)) => {
                return Err(error)
                    .with_context(|| format!("failed to read hello from buddy {buddy_addr}"));
            }
            Err(_) => break,
        };
        match (packet.protocol, packet.opcode) {
            (OP_EDONKEYPROT, OP_HELLO) => {
                let profile = decode_hello_profile(&packet.payload)
                    .context("failed to decode buddy OP_HELLO identity")?;
                anyhow::ensure!(
                    profile.identity.user_hash == buddy_user_hash,
                    "buddy OP_HELLO identity does not match FINDBUDDY_RES"
                );
                let wire_identity =
                    current_peer_hello_identity(hello_udp_reachability, hello_identity).await;
                for reply in build_hello_responses(&packet.payload, &wire_identity)? {
                    transport
                        .write_all_diagnostic("kad_buddy", buddy_addr, "hello_reply", &reply)
                        .await
                        .with_context(|| {
                            format!("failed to reply to OP_HELLO from buddy {buddy_addr}")
                        })?;
                }
                verified_relay = Some(profile.relays_callback_crypt);
                break;
            }
            (OP_EDONKEYPROT, OP_HELLOANSWER) => {
                let profile = decode_hello_answer_profile(&packet.payload)
                    .context("failed to decode buddy OP_HELLOANSWER identity")?;
                anyhow::ensure!(
                    profile.identity.user_hash == buddy_user_hash,
                    "buddy OP_HELLOANSWER identity does not match FINDBUDDY_RES"
                );
                verified_relay = Some(profile.relays_callback_crypt);
                break;
            }
            (OP_EMULEPROT, OP_EMULEINFOANSWER) => {}
            (OP_EMULEPROT, OP_EMULEINFO) => {
                let udp_port =
                    current_peer_hello_udp_port(hello_udp_reachability, hello_identity.udp_port)
                        .await;
                let reply = encode_emule_info_answer(udp_port);
                transport
                    .write_all_diagnostic("kad_buddy", buddy_addr, "emule_info_answer", &reply)
                    .await
                    .with_context(|| {
                        format!("failed to send OP_EMULEINFOANSWER to buddy {buddy_addr}")
                    })?;
            }
            _ => {}
        }
    }

    let relays_identity =
        verified_relay.context("buddy closed or timed out before verified HELLO identity")?;
    Ok((transport, relays_identity))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use emulebb_kad_dht::{DhtConfig, DhtNode};
    use emulebb_kad_proto::NodeId;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::sync::CancellationToken;

    use super::super::transport::{Ed2kTransport, Ed2kTransportMode, PeerTcpConnectRefused};
    use super::super::{
        Ed2kHelloIdentity, EmuleTcpPacket, OP_BUDDYPING, OP_BUDDYPONG, OP_CALLBACK, OP_EMULEPROT,
        OP_HELLO, OP_REASKCALLBACKTCP, encode_hello_answer, encode_packet,
    };
    use super::{
        BuddyCallbacks, BuddyLinkEnd, BuddyPacketActivity, connect_and_hello_buddy,
        drive_buddy_link, handle_buddy_packet,
    };
    use crate::buddy_socket::BuddySocketRegistry;
    use crate::ed2k_transfer::Ed2kTransferRuntime;

    fn dummy_hello_identity() -> Ed2kHelloIdentity {
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0xCD; 16],
            client_id: 0,
            tcp_port: 4662,
            udp_port: 4672,
            server_ip: 0,
            server_port: 0,
            connect_options: 0,
            direct_udp_callback: false,
        }
    }

    fn buddy_hello_identity(user_hash: [u8; 16]) -> Ed2kHelloIdentity {
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash,
            client_id: u32::from_le_bytes(crate::test_bind_ip().octets()),
            tcp_port: 4662,
            udp_port: 4672,
            server_ip: 0,
            server_port: 0,
            connect_options: 0,
            direct_udp_callback: false,
        }
    }

    #[tokio::test]
    async fn buddy_dial_marks_only_actual_tcp_refusal() {
        let bind_ip = std::net::Ipv4Addr::LOCALHOST;
        // Use a closed listener. A bound socket that never listened can
        // leave the connection pending on macOS.
        let listener = TcpListener::bind((bind_ip, 0)).await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);
        let binding = crate::networking::EgressBinding::new(
            bind_ip,
            crate::networking::EgressRoute::DirectSystemRoute,
        );
        let result = connect_and_hello_buddy(
            binding.clone(),
            closed_addr,
            [0xCD; 16],
            0,
            None,
            &dummy_hello_identity(),
            Duration::from_secs(6),
        )
        .await;
        let refused = result.expect_err("the listener has closed");
        assert!(refused.is::<PeerTcpConnectRefused>(), "{refused:#}");

        let result = connect_and_hello_buddy(
            binding,
            "[::1]:4662".parse().unwrap(),
            [0xCD; 16],
            0,
            None,
            &dummy_hello_identity(),
            Duration::from_secs(1),
        )
        .await;
        let unsupported = result.expect_err("the buddy dial is IPv4-only");
        assert!(!unsupported.is::<PeerTcpConnectRefused>());
    }

    async fn answer_buddy_hello(listener: TcpListener, identity: Ed2kHelloIdentity) {
        let (stream, _) = listener.accept().await.unwrap();
        let mut peer = Ed2kTransport::from_parts(
            stream,
            VecDeque::new(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        );
        let hello = peer.read_packet().await.unwrap().unwrap();
        assert_eq!(hello.opcode, OP_HELLO);
        peer.write_all(&encode_hello_answer(&identity))
            .await
            .unwrap();
    }

    async fn spawn_buddy_driver() -> (
        tokio::task::JoinHandle<anyhow::Result<BuddyLinkEnd>>,
        Ed2kTransport,
        CancellationToken,
        BuddySocketRegistry,
    ) {
        let (driver, peer, cancel, registry, _) = spawn_buddy_driver_for_file(None).await;
        (driver, peer, cancel, registry)
    }

    async fn spawn_buddy_driver_for_file(
        file: Option<emulebb_kad_proto::Ed2kHash>,
    ) -> (
        tokio::task::JoinHandle<anyhow::Result<BuddyLinkEnd>>,
        Ed2kTransport,
        CancellationToken,
        BuddySocketRegistry,
        super::super::Ed2kCallbackSessionInbox,
    ) {
        let bind_ip = crate::test_bind_ip();
        let listener = TcpListener::bind((bind_ip, 0)).await.unwrap();
        let buddy_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(buddy_addr).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let mut transport = Ed2kTransport::from_parts(
            client,
            VecDeque::new(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        );
        let peer = Ed2kTransport::from_parts(
            peer,
            VecDeque::new(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        );
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::from((bind_ip, 0))),
            node_id: NodeId::from_bytes([0xAB; 16]),
            udp_key: 0x1122_3344,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let temp_dir = tempfile::tempdir().unwrap();
        let transfer_runtime =
            Arc::new(Ed2kTransferRuntime::load_or_create(temp_dir.path()).unwrap());
        if let Some(file) = file {
            let job = crate::ed2k_transfer::test_support::admit_download_job(
                &transfer_runtime,
                file,
                "offered".into(),
                1,
            );
            drop(transfer_runtime.ensure_job(&job).await.unwrap());
        }
        let (callback_sessions, callback_session_inbox) =
            super::super::ed2k_callback_session_channel();
        let cancel = CancellationToken::new();
        let driver_cancel = cancel.clone();
        let registry = BuddySocketRegistry::new();
        let token = registry.register_outbound(bind_ip, [0x44; 16]);
        let driver_registry = registry.clone();
        let driver = tokio::spawn(async move {
            let _temp_dir = temp_dir;
            drive_buddy_link(
                &mut transport,
                buddy_addr,
                &dummy_hello_identity(),
                None,
                &dht,
                &transfer_runtime,
                &callback_sessions,
                None,
                &driver_registry,
                token,
                false,
                &driver_cancel,
            )
            .await
        });
        tokio::task::yield_now().await;
        (driver, peer, cancel, registry, callback_session_inbox)
    }

    #[tokio::test]
    async fn buddy_callback_companion_and_legacy_requests_converge_without_udp_reasks() {
        let file = emulebb_kad_proto::Ed2kHash::from_bytes(*b"ABCDEFGHIJKLMNOP");
        let (driver, mut peer, cancel, _registry, mut inbox) =
            spawn_buddy_driver_for_file(Some(file)).await;

        // Real C5 9A from a stock forwarder, with a different UDP port
        // and IP hint. Only the observed address and embedded TCP port count.
        let mut extra = vec![203, 0, 113, 7];
        extra.extend_from_slice(&26001u16.to_le_bytes());
        extra.extend_from_slice(&[0; 16]);
        extra.push(0xad);
        extra.extend_from_slice(b"0123456789ABCDEF");
        extra.push(7);
        extra.extend_from_slice(&file.0);
        extra.extend_from_slice(&[9, 8, 7, 6]);
        extra.extend_from_slice(&46001u16.to_le_bytes());
        extra.extend_from_slice(&[0xE8, 2, 8, 3]);

        let mut callback = vec![!0xabu8; 16];
        callback.extend_from_slice(&file.to_kad_uint128_wire_bytes());
        callback.extend_from_slice(&[7, 113, 0, 203]);
        callback.extend_from_slice(&46001u16.to_le_bytes());
        let mut invalid = callback.clone();
        invalid[8] ^= 1;

        // Synchronize through the normal ping reply, not a sleep. An
        // unknown control, short callback and invalid proof cannot dial.
        let mut unknown = extra.clone();
        unknown[22] = 0xef;
        let mut first = true;
        for (opcode, data) in [
            (OP_REASKCALLBACKTCP, unknown.as_slice()),
            (OP_CALLBACK, &callback[..37]),
            (OP_REASKCALLBACKTCP, &extra),
            (OP_CALLBACK, &invalid),
            (OP_BUDDYPING, &[]),
            (OP_CALLBACK, &callback),
            (OP_CALLBACK, &callback),
            (OP_REASKCALLBACKTCP, &extra),
            (OP_BUDDYPING, &[]),
        ] {
            peer.write_all(&encode_packet(OP_EMULEPROT, opcode, data))
                .await
                .unwrap();
            if opcode == OP_BUDDYPING {
                let packet = tokio::time::timeout(Duration::from_secs(3), peer.read_packet())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(packet.opcode, OP_BUDDYPONG);
                if first {
                    assert!(inbox.try_recv_for_test().is_err());
                    first = false;
                }
            }
        }
        let request = inbox.try_recv_for_test().unwrap();
        assert_eq!(
            request.peer_addr,
            SocketAddr::from(([203, 0, 113, 7], 46001))
        );
        assert_eq!(request.expected_user_hash, Some(*b"0123456789ABCDEF"));
        assert_eq!(request.peer_connect_options, Some(7));
        assert!(inbox.try_recv_for_test().is_err());
        cancel.cancel();
        assert_eq!(driver.await.unwrap().unwrap(), BuddyLinkEnd::Cancelled);
    }

    #[tokio::test]
    async fn outbound_buddy_registration_requires_matching_hello_identity() {
        let bind_ip = crate::test_bind_ip();
        let expected_hash = [0x44; 16];
        let listener = TcpListener::bind((bind_ip, 0)).await.unwrap();
        let buddy_addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(answer_buddy_hello(
            listener,
            buddy_hello_identity(expected_hash),
        ));

        let (_, relays_identity) = connect_and_hello_buddy(
            crate::networking::EgressBinding::new(
                bind_ip,
                crate::networking::EgressRoute::StrictInterface,
            ),
            buddy_addr,
            expected_hash,
            0,
            None,
            &dummy_hello_identity(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(relays_identity);
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn outbound_buddy_hello_rejects_mismatched_identity() {
        let bind_ip = crate::test_bind_ip();
        let listener = TcpListener::bind((bind_ip, 0)).await.unwrap();
        let buddy_addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(answer_buddy_hello(
            listener,
            buddy_hello_identity([0x99; 16]),
        ));

        let error = connect_and_hello_buddy(
            crate::networking::EgressBinding::new(
                bind_ip,
                crate::networking::EgressRoute::StrictInterface,
            ),
            buddy_addr,
            [0x44; 16],
            0,
            None,
            &dummy_hello_identity(),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("does not match FINDBUDDY_RES"));
        peer.await.unwrap();
    }

    /// The held buddy link follows the same stock pre-parse Kad-running gate as
    /// an ordinary inbound client session. Malformed stopped-Kad traffic is
    /// ignored and the persistent relay connection remains usable.
    #[tokio::test]
    async fn stopped_kad_ignores_malformed_callback_without_closing_buddy_link() {
        let bind_ip = crate::test_bind_ip();
        let listener = TcpListener::bind((bind_ip, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let mut transport = Ed2kTransport::from_parts(
            client,
            VecDeque::new(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        );
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::from((bind_ip, 0))),
            node_id: NodeId::from_bytes([0xAB; 16]),
            udp_key: 0x1122_3344,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        dht.set_running(false);
        let tmp = tempfile::tempdir().unwrap();
        let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(tmp.path()).unwrap());
        let (callback_sessions, _callback_session_inbox) =
            super::super::ed2k_callback_session_channel();

        assert_eq!(
            handle_buddy_packet(
                &mut transport,
                addr,
                &dummy_hello_identity(),
                None,
                &dht,
                &transfer_runtime,
                &callback_sessions,
                None,
                None,
                &mut BuddyCallbacks::new(CancellationToken::new(), false, 0),
                EmuleTcpPacket {
                    protocol: OP_EMULEPROT,
                    opcode: OP_CALLBACK,
                    payload: vec![0x01],
                },
            )
            .await
            .unwrap(),
            BuddyPacketActivity::None
        );
    }

    /// LOWID-G8: cancelling the buddy link's token must stop the keepalive loop
    /// (and thus the OP_BUDDYPINGs) instead of running until the socket dies, so
    /// the remote helper's single buddy slot is freed promptly when we stop being
    /// firewalled / Kad disconnects.
    #[tokio::test(start_paused = true)]
    async fn buddy_link_stops_and_stops_pinging_when_cancelled() {
        let (driver, _peer, cancel, _registry) = spawn_buddy_driver().await;
        cancel.cancel();
        assert_eq!(driver.await.unwrap().unwrap(), BuddyLinkEnd::Cancelled);
    }

    #[tokio::test]
    async fn replaced_buddy_link_rejects_further_packets() {
        let (driver, _peer, _cancel, registry) = spawn_buddy_driver().await;
        let replacement = registry.register_outbound(crate::test_bind_ip(), [0x44; 16]);
        assert_eq!(driver.await.unwrap().unwrap(), BuddyLinkEnd::Replaced);
        assert!(registry.is_current_outbound(replacement));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_buddy_expires_while_outbound_pings_succeed() {
        let (driver, mut peer, _cancel, _registry) = spawn_buddy_driver().await;

        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(10 * 60)).await;
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            assert!(!driver.is_finished());
        }
        tokio::time::advance(Duration::from_secs(5 * 60)).await;

        assert_eq!(
            driver.await.unwrap().unwrap(),
            BuddyLinkEnd::ReceiveTimedOut
        );

        let mut ping_count = 0;
        while let Some(packet) = peer.read_packet().await.unwrap() {
            assert_eq!(packet.protocol, OP_EMULEPROT);
            assert_eq!(packet.opcode, OP_BUDDYPING);
            assert!(packet.payload.is_empty());
            ping_count += 1;
        }
        assert_eq!(ping_count, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn valid_inbound_ping_is_answered_and_refreshes_receive_liveness() {
        let (driver, mut peer, _cancel, _registry) = spawn_buddy_driver().await;

        tokio::time::advance(Duration::from_secs(9 * 60)).await;
        peer.write_all(&encode_packet(OP_EMULEPROT, OP_BUDDYPING, &[]))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        let pong = peer.read_packet().await.unwrap().unwrap();
        assert_eq!(pong.protocol, OP_EMULEPROT);
        assert_eq!(pong.opcode, OP_BUDDYPONG);
        assert!(pong.payload.is_empty());

        tokio::time::advance(Duration::from_secs(16 * 60)).await;
        assert!(!driver.is_finished());

        tokio::time::advance(Duration::from_secs(9 * 60)).await;
        assert_eq!(
            driver.await.unwrap().unwrap(),
            BuddyLinkEnd::ReceiveTimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_and_partial_traffic_do_not_refresh_receive_liveness() {
        let (driver, mut peer, _cancel, _registry) = spawn_buddy_driver().await;

        tokio::time::advance(Duration::from_secs(24 * 60)).await;
        peer.write_all(&encode_packet(OP_EMULEPROT, OP_REASKCALLBACKTCP, &[1]))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        let partial = encode_packet(OP_EMULEPROT, OP_BUDDYPONG, &[]);
        peer.write_all(&partial[..3]).await.unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;

        assert_eq!(
            driver.await.unwrap().unwrap(),
            BuddyLinkEnd::ReceiveTimedOut
        );
    }
}
