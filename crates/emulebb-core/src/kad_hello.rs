//! Kad HELLO tag builders and the firewalled-response (UDP/TCP self-check
//! responder) helpers.
//!
//! Pure tag/predicate helpers plus the async HELLO request/response builders and
//! the inbound FIREWALLED(2)_REQ responders (the connect-back probe + ACK).
//! Moved verbatim out of `lib.rs` during the maintainability restructuring; the
//! inbound Kad packet dispatch (`handle_kad_local_store_packet`) stays in
//! `lib.rs` and calls these. Imported `pub(crate)` from the crate root so the
//! dispatch and the test module reach them by their bare names.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use emulebb_ed2k::{
    ed2k_server::Ed2kServerState,
    ed2k_tcp::{
        Ed2kHelloIdentity, PeerHelloReachability, emule_connect_options, send_kad_firewall_tcp_ack,
    },
    kad_firewall::KadFirewallState,
    reachability::ExternalReachability,
};
use emulebb_kad_dht::{DhtNode, KadReplyTarget};
use emulebb_kad_proto::{
    Firewalled2Req, FirewalledRes, HelloReq, HelloRes, KAD_VERSION, KadPacket, NodeId, Tag,
    TagValue, constants::KADEMLIA_VERSION8_49B, tag_name,
};
use time::OffsetDateTime;
use tokio::{
    net::{TcpListener, TcpSocket},
    sync::{Mutex, RwLock},
};

use crate::Ed2kNetworkConfig;

const KAD_FIREWALLED_TCP_PROBE_TIMEOUT_SECS: u64 = 20;

/// Decide whether an inbound Kad HELLO (req/res) should request a
/// `HELLO_RES_ACK` to complete the three-way IP-verification handshake.
///
/// Mirrors the oracle `bAddedOrUpdated && !bValidReceiverKey` predicate in
/// `Process_KADEMLIA2_HELLO_REQ`: only request the ACK when the contact was
/// added or updated and the peer has not already proven a valid receiver key.
pub(crate) fn should_request_hello_res_ack(added_or_updated: bool, contact_verified: bool) -> bool {
    added_or_updated && !contact_verified
}

/// Mask a KADEMLIA2_REQ type byte to its low 5 bits and reject the malformed
/// type 0, mirroring `Process_KADEMLIA2_REQ` (`byType &= 0x1F`, throw on 0).
///
/// Returns the masked type (which doubles as the max contact count to return)
/// or `None` when the request must be dropped.
pub(crate) fn kad_req_masked_count(type_byte: u8) -> Option<u8> {
    match type_byte & 0x1F {
        0 => None,
        masked => Some(masked),
    }
}

/// Whether an inbound publish for `target` is close enough to our own ID to be
/// accepted, mirroring the oracle publish responders
/// (`Process_KADEMLIA2_PUBLISH_*_REQ`): drop the publish when
/// `XOR(own_id, target).Get32BitChunk(0) > SEARCHTOLERANCE` unless the publisher
/// is on a LAN IP (which is exempt from the tolerance gate).
pub(crate) fn kad_publish_within_tolerance(
    own_id: NodeId,
    target: NodeId,
    publisher_ip: IpAddr,
) -> bool {
    if let IpAddr::V4(ip) = publisher_ip
        && (ip.is_private() || ip.is_loopback() || ip.is_link_local())
    {
        return true;
    }
    own_id.distance(&target).chunk_u32(0) <= emulebb_kad_proto::constants::SEARCHTOLERANCE
}

/// Append the shared `SendMyDetails` tag set (SOURCEUPORT + KADMISCOPTIONS) to
/// `tags`. `contact_version` is the version of the peer we are addressing:
/// `TAG_KADMISCOPTIONS` is written ONLY toward a v8+ contact (oracle
/// `SendMyDetails` gates both the tag and its tag-count on
/// `byKadVersion >= KADEMLIA_VERSION8_49b`); a pre-v8 contact is IP-verified via
/// a PING / legacy challenge instead and never receives the tag.
fn push_send_my_details_tags(
    tags: &mut Vec<Tag>,
    explicit_udp_port: Option<u16>,
    udp_firewalled: bool,
    tcp_firewalled: bool,
    request_ack: bool,
    contact_version: u8,
) {
    if let Some(port) = explicit_udp_port {
        tags.push(Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(port)));
    }
    if contact_version >= KADEMLIA_VERSION8_49B && (request_ack || udp_firewalled || tcp_firewalled)
    {
        let misc_options = u8::from(udp_firewalled)
            | (u8::from(tcp_firewalled) << 1)
            | (u8::from(request_ack) << 2);
        tags.push(Tag::new_short(
            tag_name::KADMISCOPTIONS,
            TagValue::U8(misc_options),
        ));
    }
}

pub(crate) fn build_kad_hello_response_tags(
    explicit_udp_port: Option<u16>,
    udp_firewalled: bool,
    tcp_firewalled: bool,
    request_ack: bool,
    contact_version: u8,
) -> Vec<Tag> {
    // HELLO_RES is emitted by the same oracle `SendMyDetails`
    // (KademliaUDPListener.cpp:146-168) as HELLO_REQ; both carry the identical
    // gates (see push_send_my_details_tags).
    let mut tags = Vec::new();
    push_send_my_details_tags(
        &mut tags,
        explicit_udp_port,
        udp_firewalled,
        tcp_firewalled,
        request_ack,
        contact_version,
    );
    tags
}

pub(crate) fn build_kad_hello_request_tags(
    explicit_udp_port: Option<u16>,
    udp_firewalled: bool,
    tcp_firewalled: bool,
    contact_version: u8,
) -> Vec<Tag> {
    let mut tags = Vec::new();
    push_send_my_details_tags(
        &mut tags,
        explicit_udp_port,
        udp_firewalled,
        tcp_firewalled,
        false,
        contact_version,
    );
    tags
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CurrentKadUdpVerdict {
    pub binding: (Option<Ipv4Addr>, u64),
    pub open: bool,
}

fn current_kad_udp_binding(
    dht: &DhtNode,
    reachability: &ExternalReachability,
) -> Option<(Option<Ipv4Addr>, u64)> {
    let binding = dht.udp_probe_binding();
    (dht.is_running() && binding.0 == reachability.get()).then_some(binding)
}

/// Evaluate the categorical UDP verdict only after Kad's binding has caught up
/// with the live public IP. The proof must belong to that socket epoch.
pub(crate) fn current_kad_udp_verdict(
    dht: &DhtNode,
    reachability: &ExternalReachability,
    firewall: &KadFirewallState,
) -> Option<CurrentKadUdpVerdict> {
    let binding = current_kad_udp_binding(dht, reachability)?;
    udp_verdict_for_binding(firewall, binding, OffsetDateTime::now_utc())
}

fn udp_verdict_for_binding(
    firewall: &KadFirewallState,
    binding: (Option<Ipv4Addr>, u64),
    now: OffsetDateTime,
) -> Option<CurrentKadUdpVerdict> {
    firewall
        .current_udp_verdict(binding, now)
        .map(|open| CurrentKadUdpVerdict { binding, open })
}

/// Omit the internal port when fresh proof establishes a translated UDP route.
/// Kad peers then use the datagram source port, as in stock eMule.
pub(crate) fn kad_explicit_udp_port(
    dht: &DhtNode,
    reachability: &ExternalReachability,
    firewall: &KadFirewallState,
    internal_port: u16,
) -> Option<u16> {
    explicit_udp_port_for_binding(
        firewall,
        current_kad_udp_binding(dht, reachability),
        OffsetDateTime::now_utc(),
        internal_port,
    )
}

fn explicit_udp_port_for_binding(
    firewall: &KadFirewallState,
    binding: Option<(Option<Ipv4Addr>, u64)>,
    now: OffsetDateTime,
    internal_port: u16,
) -> Option<u16> {
    let external_only = binding
        .and_then(|binding| firewall.current_udp_peer_verification(binding, now))
        .is_some_and(|proof| proof.external_address.port() != internal_port);
    (!external_only).then_some(internal_port)
}

/// Sample the source publication verdict and port for the same binding and time.
pub(crate) fn kad_source_udp_advertisement(
    dht: &DhtNode,
    reachability: &ExternalReachability,
    firewall: &KadFirewallState,
    internal_port: u16,
) -> (Option<CurrentKadUdpVerdict>, Option<u16>) {
    let binding = current_kad_udp_binding(dht, reachability);
    let now = OffsetDateTime::now_utc();
    (
        binding.and_then(|binding| udp_verdict_for_binding(firewall, binding, now)),
        explicit_udp_port_for_binding(firewall, binding, now, internal_port),
    )
}

pub(crate) async fn build_kad_hello_request(
    dht: &DhtNode,
    ed2k_listener: &TcpListener,
    server_state: &Arc<RwLock<Ed2kServerState>>,
    kad_firewall: &Arc<Mutex<KadFirewallState>>,
    reachability: &ExternalReachability,
    contact_version: u8,
) -> Result<HelloReq> {
    let bind_addr = dht.bind_addr()?;
    let tcp_port = ed2k_listener
        .local_addr()
        .context("failed to read eD2K listener address while building Kad HELLO request")?
        .port();
    let firewall = kad_firewall.lock().await;
    let tcp_firewalled = resolve_kad_tcp_firewalled_with_firewall(
        ed2k_listener,
        server_state,
        firewall.tcp_firewalled(),
    )
    .await;

    Ok(HelloReq {
        node_id: dht.own_id(),
        tcp_port: reachability.advertised_tcp_port(tcp_port),
        version: KAD_VERSION,
        tags: build_kad_hello_request_tags(
            kad_explicit_udp_port(dht, reachability, &firewall, bind_addr.port()),
            current_kad_udp_verdict(dht, reachability, &firewall)
                .is_some_and(|verdict| !verdict.open),
            tcp_firewalled,
            contact_version,
        ),
    })
}

/// Resolve Kad TCP reachability while its firewall guard is held. Kad's own
/// recheck is authoritative; an eD2K server assignment is only a fallback.
pub(crate) async fn resolve_kad_tcp_firewalled_with_firewall(
    ed2k_listener: &TcpListener,
    server_state: &Arc<RwLock<Ed2kServerState>>,
    kad_verdict: Option<bool>,
) -> bool {
    let server_verdict = server_state.read().await.tcp_firewalled();
    let listener_unusable = ed2k_listener
        .local_addr()
        .map(|addr| addr.port() == 0)
        .unwrap_or(true);
    crate::resolve_kad_tcp_firewalled(kad_verdict, server_verdict, listener_unusable)
}

pub(crate) async fn build_kad_hello_response(
    dht: &DhtNode,
    ed2k_listener: &TcpListener,
    server_state: &Arc<RwLock<Ed2kServerState>>,
    kad_firewall: &Arc<Mutex<KadFirewallState>>,
    reachability: &ExternalReachability,
    request_ack: bool,
    contact_version: u8,
) -> Result<HelloRes> {
    let bind_addr = dht.bind_addr()?;
    let tcp_port = ed2k_listener
        .local_addr()
        .context("failed to read eD2K listener address while building Kad HELLO response")?
        .port();
    let firewall = kad_firewall.lock().await;
    let tcp_firewalled = resolve_kad_tcp_firewalled_with_firewall(
        ed2k_listener,
        server_state,
        firewall.tcp_firewalled(),
    )
    .await;

    Ok(HelloRes {
        node_id: dht.own_id(),
        tcp_port: reachability.advertised_tcp_port(tcp_port),
        version: KAD_VERSION,
        tags: build_kad_hello_response_tags(
            kad_explicit_udp_port(dht, reachability, &firewall, bind_addr.port()),
            current_kad_udp_verdict(dht, reachability, &firewall)
                .is_some_and(|verdict| !verdict.open),
            tcp_firewalled,
            request_ack,
            contact_version,
        ),
    })
}

pub(crate) fn firewalled_response_ip_for_sender(from: SocketAddr) -> Option<u32> {
    match from.ip() {
        IpAddr::V4(ip) => Some(u32::from_be_bytes(ip.octets())),
        IpAddr::V6(_) => None,
    }
}

async fn send_kad_firewalled_response(dht: &DhtNode, reply: KadReplyTarget) -> Result<()> {
    let from = reply.addr();
    let Some(ip) = firewalled_response_ip_for_sender(from) else {
        tracing::debug!("ignoring Kad FIREWALLED request from non-IPv4 peer {from}");
        return Ok(());
    };

    dht.send_reply(reply, &KadPacket::FirewalledRes(FirewalledRes { ip }))
        .await
        .with_context(|| format!("failed to send Kad FIREWALLED_RES to {from}"))?;
    Ok(())
}

async fn probe_kad_firewalled_tcp(
    binding: emulebb_ed2k::networking::EgressBinding,
    peer_addr: SocketAddr,
    timeout: Duration,
) -> Result<()> {
    let bind_ip = binding.address;
    let bind_if_index = binding.interface_index("Kad TCP firewall probe")?;
    let socket = match peer_addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => {
            anyhow::bail!("cannot probe IPv6 Kad TCP peer from IPv4 bind address {bind_ip}");
        }
    }
    .context("failed to create Kad TCP firewall probe socket")?;
    socket
        .bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
        .with_context(|| format!("failed to bind Kad TCP firewall probe socket to {bind_ip}"))?;
    // WHY: this probe is a P2P TCP data-plane connection; binding the source IP
    // is not enough under split-tunnel routing, so pin the SYN to the same
    // interface used by the eD2K TCP paths before connect.
    emulebb_kad_dht::socket_opts::pin_egress_to_interface(
        socket2::SockRef::from(&socket),
        bind_if_index,
    )
    .with_context(|| format!("failed to pin Kad TCP firewall probe egress for {bind_ip}"))?;
    tokio::time::timeout(timeout, socket.connect(peer_addr))
        .await
        .with_context(|| format!("timed out probing Kad TCP firewall peer {peer_addr}"))?
        .with_context(|| format!("failed to connect Kad TCP firewall probe to {peer_addr}"))?;
    Ok(())
}

/// LOWID-G6 `RequestTCP` gate (oracle `CClientList::RequestTCP`,
/// `ClientList.cpp:836-866`), applied before answering a Kad firewalled-check
/// request (`KADEMLIA_FIREWALLED_RES` + the TCP connect-back probe). The oracle
/// gates the entire answer (both call sites, `KademliaUDPListener.cpp:1635` and
/// `:1668`) on `RequestTCP`; when it returns false, no response and no probe are
/// sent. Refuse when
///   (a) the requester `(IP, TCP port)` is our own endpoint (self-check,
///       `ClientList.cpp:840`), or
///   (b) we are already in a Kad relationship with this IP — a TCP
///       firewall-check we are running against it (`is_tcp_firewall_check_ip`,
///       the oracle `KS_QUEUED_FWCHECK` / buddy collision, `ClientList.cpp:848`).
///
/// Residual: the existing-outbound-socket refusal (`ClientList.cpp:850-851`,
/// "already existing socket can give false high ID") has no rust equivalent —
/// the responder opens a fresh probe socket per request and keeps no global
/// per-endpoint socket table to consult — so condition (c) is not wired.
async fn kad_firewalled_request_allowed(
    reachability: &ExternalReachability,
    kad_firewall: &Arc<Mutex<KadFirewallState>>,
    our_tcp_port: u16,
    from: SocketAddr,
    requester_tcp_port: u16,
) -> bool {
    let IpAddr::V4(from_ip) = from.ip() else {
        // Non-IPv4 requesters are already unanswered (send_kad_firewalled_response
        // only replies to IPv4); stay silent.
        return false;
    };
    // (a) self-endpoint.
    if reachability.get() == Some(from_ip) && requester_tcp_port == our_tcp_port {
        tracing::debug!("ignoring Kad firewalled-check from {from}: self endpoint");
        return false;
    }
    // (b) Kad TCP firewall-check collision (we are probing this IP for our own
    // firewall recheck / buddy stuff), so don't also connect back to it.
    if kad_firewall
        .lock()
        .await
        .is_tcp_firewall_check_ip(from.ip(), OffsetDateTime::now_utc())
    {
        tracing::debug!("ignoring Kad firewalled-check from {from}: TCP firewall-check collision");
        return false;
    }
    true
}

pub(crate) fn spawn_kad_firewalled_response(
    dht: DhtNode,
    binding: emulebb_ed2k::networking::EgressBinding,
    reachability: ExternalReachability,
    kad_firewall: Arc<Mutex<KadFirewallState>>,
    our_tcp_port: u16,
    reply: KadReplyTarget,
    tcp_port: u16,
) {
    tokio::spawn(async move {
        let from = reply.addr();
        // Oracle RequestTCP gate (ClientList.cpp:836-866): silent when refused.
        if !kad_firewalled_request_allowed(
            &reachability,
            &kad_firewall,
            our_tcp_port,
            from,
            tcp_port,
        )
        .await
        {
            return;
        }
        if let Err(error) = send_kad_firewalled_response(&dht, reply).await {
            tracing::debug!("Kad FIREWALLED_RES failed for {from}: {error:#}");
            return;
        }
        if tcp_port == 0 {
            return;
        }

        let peer_addr = SocketAddr::new(from.ip(), tcp_port);
        let timeout = Duration::from_secs(KAD_FIREWALLED_TCP_PROBE_TIMEOUT_SECS);
        match probe_kad_firewalled_tcp(binding, peer_addr, timeout).await {
            Ok(()) => {
                if let Err(error) = dht
                    .send_reply(
                        KadReplyTarget::plaintext(from),
                        &KadPacket::FirewalledAckRes,
                    )
                    .await
                {
                    tracing::debug!("Kad FIREWALLED_ACK_RES failed for {from}: {error:#}");
                }
            }
            Err(error) => {
                tracing::debug!("Kad TCP firewall probe failed for {peer_addr}: {error:#}");
            }
        }
    });
}

fn kad_firewall_ack_hello_identity(
    dht: &DhtNode,
    listener_addr: SocketAddr,
    network: &Ed2kNetworkConfig,
) -> Result<Ed2kHelloIdentity> {
    Ok(Ed2kHelloIdentity {
        advertisement: Arc::clone(&network.ed2k.advertisement),
        user_hash: network.user_hash,
        client_id: 0,
        tcp_port: listener_addr.port(),
        udp_port: dht
            .bind_addr()
            .context("failed to resolve Kad bind address for firewall ACK hello")?
            .port(),
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(network.ed2k.obfuscation_enabled),
        direct_udp_callback: false,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
pub(crate) fn spawn_modern_kad_firewalled_response(
    dht: DhtNode,
    listener_addr: SocketAddr,
    server_state: Arc<RwLock<Ed2kServerState>>,
    kad_firewall: Arc<Mutex<KadFirewallState>>,
    reachability: ExternalReachability,
    network: Ed2kNetworkConfig,
    reply: KadReplyTarget,
    req: Firewalled2Req,
) {
    tokio::spawn(async move {
        let from = reply.addr();
        // Oracle RequestTCP gate (ClientList.cpp:836-866): silent when refused.
        if !kad_firewalled_request_allowed(
            &reachability,
            &kad_firewall,
            listener_addr.port(),
            from,
            req.tcp_port,
        )
        .await
        {
            return;
        }
        if let Err(error) = send_kad_firewalled_response(&dht, reply).await {
            tracing::debug!("Kad FIREWALLED_RES failed for modern request from {from}: {error:#}");
            return;
        }
        if req.tcp_port == 0 {
            return;
        }

        let peer_addr = SocketAddr::new(from.ip(), req.tcp_port);
        let timeout = Duration::from_secs(KAD_FIREWALLED_TCP_PROBE_TIMEOUT_SECS);
        let hello_identity = match kad_firewall_ack_hello_identity(&dht, listener_addr, &network) {
            Ok(identity) => identity,
            Err(error) => {
                tracing::debug!(
                    "failed to build Kad firewall ACK hello for {peer_addr}: {error:#}"
                );
                return;
            }
        };

        match send_kad_firewall_tcp_ack(
            emulebb_ed2k::networking::EgressBinding::new(
                network.bind_ip,
                network.egress_route.clone(),
            ),
            peer_addr,
            hello_identity,
            req.user_hash.0,
            req.connect_options,
            timeout,
            Some(PeerHelloReachability {
                dht: &dht,
                reachability: &reachability,
                server_state: &server_state,
                kad_firewall: &kad_firewall,
            }),
        )
        .await
        {
            Ok(mode) => tracing::debug!(
                transport = mode.as_str(),
                "sent Kad TCP firewall ACK to {peer_addr}"
            ),
            Err(error) => {
                tracing::debug!("Kad modern TCP firewall ACK failed for {peer_addr}: {error:#}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn kad_hello_advertises_source_uport_even_when_firewalled() {
        // Stock advertises TAG_SOURCEUPORT whenever on the intern Kad port
        // (!GetUseExternKadPort), independent of the firewall verdict. A firewalled
        // node therefore still emits SOURCEUPORT (plus KADMISCOPTIONS).
        for tags in [
            build_kad_hello_request_tags(Some(4672), true, true, KAD_VERSION),
            build_kad_hello_response_tags(Some(4672), true, true, false, KAD_VERSION),
        ] {
            // A v8+ contact receives KADMISCOPTIONS; SOURCEUPORT is version-independent.
            use emulebb_kad_proto::TagName::Short;
            assert!(
                tags.iter()
                    .any(|tag| tag.name == Short(tag_name::SOURCEUPORT)),
                "firewalled hello must still advertise SOURCEUPORT"
            );
            assert!(
                tags.iter()
                    .any(|tag| tag.name == Short(tag_name::KADMISCOPTIONS)),
                "firewalled hello also carries KADMISCOPTIONS"
            );
        }
    }

    #[tokio::test]
    async fn kad_tcp_firewall_probe_requires_resolved_bind_interface_index() {
        let err = probe_kad_firewalled_tcp(
            emulebb_ed2k::networking::EgressBinding::new(
                Ipv4Addr::new(203, 0, 113, 234),
                emulebb_ed2k::networking::EgressRoute::StrictInterface,
            ),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)), 4662),
            Duration::from_millis(1),
        )
        .await
        .expect_err("unassigned bind IP must fail closed before probing");

        assert!(
            err.to_string()
                .contains("not assigned to a local interface")
        );
    }

    /// LOWID-G6: the RequestTCP gate refuses (silent: caller sends no RES/probe)
    /// when the firewalled-check requester is our own endpoint, or when we are
    /// already running a Kad TCP firewall check against that IP (collision).
    #[tokio::test]
    async fn firewalled_request_gate_refuses_self_and_collision() {
        let our_ip = Ipv4Addr::new(198, 51, 100, 7);
        let our_tcp_port = 4662u16;
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        reachability_lease.writer().set_fallback_public_ip(our_ip);
        let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));

        // (a) self-endpoint: same IP + our TCP port -> refused.
        let self_from = SocketAddr::new(IpAddr::V4(our_ip), 55000);
        assert!(
            !kad_firewalled_request_allowed(
                &reachability,
                &kad_firewall,
                our_tcp_port,
                self_from,
                our_tcp_port,
            )
            .await
        );

        // (b) collision: an IP we are mid TCP firewall-check with -> refused.
        let peer_ip = Ipv4Addr::new(203, 0, 113, 20);
        let peer_from = SocketAddr::new(IpAddr::V4(peer_ip), 55000);
        kad_firewall
            .lock()
            .await
            .add_tcp_firewall_check_ip(IpAddr::V4(peer_ip), OffsetDateTime::now_utc());
        assert!(
            !kad_firewalled_request_allowed(
                &reachability,
                &kad_firewall,
                our_tcp_port,
                peer_from,
                our_tcp_port,
            )
            .await
        );
    }

    /// LOWID-G6: a normal requester (not us, no in-flight firewall-check
    /// collision) is allowed, so the responder answers with RES + the probe.
    #[tokio::test]
    async fn firewalled_request_gate_allows_normal_requester() {
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        reachability_lease
            .writer()
            .set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 7));
        let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30)), 55000);
        assert!(
            kad_firewalled_request_allowed(&reachability, &kad_firewall, 4662, from, 4662).await
        );
        // A matching TCP port but a different IP than ours is not a self-endpoint.
        assert!(
            kad_firewalled_request_allowed(&reachability, &kad_firewall, 4662, from, 4662).await
        );
    }
}
