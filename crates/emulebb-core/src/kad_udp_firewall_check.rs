//! Requester-side Kad UDP firewall self-check driver (oracle `CUDPFirewallTester`).
//!
//! Lives in its own module to keep the orchestration in `lib.rs` lean. The driver
//! selects open Kad v6+ helper contacts, opens an eD2k TCP session to each and
//! sends `OP_FWCHECKUDPREQ`; each helper replies `KADEMLIA2_FIREWALLUDP` to our
//! intern (+extern) Kad UDP ports. The shared `KadFirewallState` correlates those
//! replies with the active round (recorded by the inbound Kad packet handler in
//! `lib.rs`); this loop waits for convergence, finalizes the verdict, and on an
//! open result pins the peer-observed external UDP port into `ExternalReachability`
//! (taking precedence over the UPnP mapping).

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use time::OffsetDateTime;
use tokio::{
    net::TcpListener,
    sync::{Mutex, RwLock, watch},
};

use emulebb_ed2k::ed2k_server::Ed2kServerState;
use emulebb_ed2k::{
    ed2k_tcp::{
        Ed2kHelloIdentity, FirewallCheckUdpRequest, PeerHelloReachability,
        UdpFirewallHelperOutcome, emule_connect_options, request_udp_firewall_check,
    },
    kad_firewall::{KadFirewallState, UdpFirewallCheckSummary},
    reachability::{ExternalReachability, ReachabilityUpdate, RuntimeReachabilityWriter},
};
use emulebb_kad_dht::DhtNode;
use emulebb_kad_proto::constants::K;

mod translated_port;
use translated_port::PortWatch;

use crate::{
    Ed2kNetworkConfig,
    kad_firewall_schedule::{FirewallSchedule, ProbeBinding, Round},
};

/// Per-helper eD2k TCP timeout for sending `OP_FWCHECKUDPREQ`.
const KAD_UDP_FIREWALL_CHECK_TCP_TIMEOUT_SECS: u64 = 20;
const EXTERNAL_PORT_REPORTER_LIMIT: usize = 3;
const EXTERNAL_PORT_REPORT_TIMEOUT: Duration = Duration::from_secs(3);
const USED_TESTER_RETENTION: Duration = Duration::from_secs(180);
const MAX_RECENT_TESTERS: usize = 1024;
/// How long one round waits for the helpers' `KADEMLIA2_FIREWALLUDP` replies to
/// converge before finalizing the verdict.
const KAD_UDP_FIREWALL_CHECK_RESULT_WAIT_SECS: u64 = 30;
/// Seconds before the requester driver runs its first round, giving the routing
/// table time to learn open v6+ helper contacts after bootstrap.
const KAD_UDP_FIREWALL_CHECK_WARMUP_SECS: u64 = 30;
/// Options for the requester-side Kad UDP firewall self-check driver.
pub(crate) struct KadUdpFirewallCheckOptions {
    pub(crate) dht: DhtNode,
    pub(crate) transfer_runtime: Arc<emulebb_ed2k::ed2k_transfer::Ed2kTransferRuntime>,
    pub(crate) ed2k_listener: Arc<TcpListener>,
    pub(crate) server_state: Arc<RwLock<Ed2kServerState>>,
    pub(crate) kad_firewall: Arc<Mutex<KadFirewallState>>,
    pub(crate) reachability: ExternalReachability,
    pub(crate) reachability_writer: RuntimeReachabilityWriter,
    pub(crate) network: Ed2kNetworkConfig,
    /// Shared manual, resume and address-change requests.
    pub(crate) recheck_signal: watch::Receiver<u64>,
    pub(crate) shutdown: Arc<AtomicBool>,
}

/// Drive the eMule requester UDP firewall self-check (`CUDPFirewallTester`).
///
/// Once Kad is bootstrapped, this periodically (and on demand via the recheck
/// signal) selects open v6+ helper contacts, opens an eD2k TCP session to each
/// and sends `OP_FWCHECKUDPREQ`; each helper then replies `KADEMLIA2_FIREWALLUDP`
/// to our intern (+extern) Kad UDP ports. The inbound handler records those
/// replies against the active round in the shared firewall state; this loop waits
/// for convergence, finalizes the verdict, and -- on an open result -- feeds the
/// observed external UDP port into `ExternalReachability` (peer-confirmed, taking
/// precedence over the UPnP mapping). Gentle by design: a small helper count and
/// a wide interval, matching the oracle cadence.
pub(crate) async fn run_kad_udp_firewall_check_loop(options: KadUdpFirewallCheckOptions) {
    let KadUdpFirewallCheckOptions {
        dht,
        kad_firewall,
        reachability_writer,
        network,
        recheck_signal,
        shutdown,
        ..
    } = &options;
    let mut schedule = FirewallSchedule::new(
        recheck_signal.clone(),
        KAD_UDP_FIREWALL_CHECK_WARMUP_SECS,
        network.kad_udp_firewall_check_interval_secs,
    );
    let mut used_testers = HashMap::new();
    let mut port_watch = PortWatch::new(
        dht,
        kad_firewall,
        &options.reachability,
        reachability_writer,
        shutdown,
    );

    while let Some(binding) = tokio::select! {
        biased;
        binding = schedule.next(dht, shutdown) => binding,
        binding = port_watch.wait_for_change() => Some(binding),
    } {
        let current = || {
            !shutdown.load(Ordering::SeqCst)
                && dht.is_running()
                && dht.udp_probe_binding() == binding
        };
        let mut outcome = match run_kad_udp_firewall_check_round(
            &options,
            &mut used_testers,
            binding,
            &mut port_watch,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::debug!("Kad UDP firewall check round failed: {error:#}");
                let mut firewall = kad_firewall.lock().await;
                if current() {
                    firewall.record_udp_check_inconclusive(format!(
                        "Kad UDP firewall-check driver failed: {error:#}"
                    ));
                }
                Round::DiscoveryFailed
            }
        };
        {
            let mut firewall = kad_firewall.lock().await;
            if current() {
                expire_stale_kad_udp_verification(
                    &mut firewall,
                    reachability_writer,
                    OffsetDateTime::now_utc(),
                );
                outcome = port_watch.finish(&mut firewall, binding, outcome);
            }
        }
        schedule.finish(outcome, current);
    }
}

/// Run one requester UDP firewall-check round end to end.
async fn run_kad_udp_firewall_check_round(
    options: &KadUdpFirewallCheckOptions,
    used_testers: &mut HashMap<Ipv4Addr, tokio::time::Instant>,
    binding: ProbeBinding,
    port_watch: &mut PortWatch<'_>,
) -> Result<Round> {
    let KadUdpFirewallCheckOptions {
        dht,
        ed2k_listener,
        server_state,
        kad_firewall,
        reachability,
        reachability_writer,
        network,
        shutdown,
        ..
    } = options;
    let bind_addr = dht
        .bind_addr()
        .context("failed to resolve Kad bind address for UDP firewall check")?;
    let internal_udp_port = bind_addr.port();
    if internal_udp_port == 0 {
        anyhow::bail!("Kad UDP bind port is unknown; cannot run firewall check");
    }
    let binding_is_current = || {
        !shutdown.load(Ordering::SeqCst) && dht.is_running() && dht.udp_probe_binding() == binding
    };
    // No traversal seed is a local readiness condition. A completed referral
    // lookup that found nobody costs wire traffic and backs off separately.
    if !dht.is_bootstrapped()
        || dht.closest_contacts(&dht.own_id(), 1).await.is_empty()
        || !binding_is_current()
    {
        return Ok(Round::AwaitingContact);
    }
    let mut helpers = tokio::select! {
        helpers = dht.discover_udp_firewall_helpers() => helpers.into_iter().peekable(),
        () = wait_for_udp_check_binding_change(&binding_is_current) => return Ok(Round::AwaitingContact),
    };
    if helpers.peek().is_none() || !binding_is_current() {
        return Ok(Round::DiscoveryFailed);
    }
    let external_udp_port =
        discover_external_udp_port(dht, kad_firewall, bind_addr.ip(), &binding_is_current).await;
    {
        let mut firewall = kad_firewall.lock().await;
        if !binding_is_current() {
            return Ok(Round::AwaitingContact);
        }
        port_watch.discovered(&mut firewall, binding, external_udp_port);
    }
    let external_udp_port = if external_udp_port == internal_udp_port {
        0
    } else {
        external_udp_port
    };
    let expected_ports = [internal_udp_port, external_udp_port];

    let listener_addr = ed2k_listener
        .local_addr()
        .context("failed to read eD2k listener address for UDP firewall check")?;
    let hello_identity =
        kad_udp_firewall_check_hello_identity(listener_addr, internal_udp_port, network);
    let tcp_timeout = Duration::from_secs(KAD_UDP_FIREWALL_CHECK_TCP_TIMEOUT_SECS);

    // Ask each helper over eD2k TCP. eMule keys the helper's UDP reply with the
    // per-helper Kad verify key we announce for that IP.
    used_testers.retain(|_, used_at| used_at.elapsed() < USED_TESTER_RETENTION);
    let mut round_started = false;
    let mut request_sent = false;
    let mut tester_reservations = Vec::new();
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(KAD_UDP_FIREWALL_CHECK_RESULT_WAIT_SECS);
    while binding_is_current() && tokio::time::Instant::now() < deadline {
        if round_started {
            let firewall = kad_firewall.lock().await;
            if !firewall.waiting_for_udp_probes(OffsetDateTime::now_utc()) {
                break;
            }
            if !firewall.udp_check_needs_helper() || helpers.peek().is_none() {
                drop(firewall);
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        }
        let Some(helper) = helpers.next() else { break };
        if used_testers.len() >= MAX_RECENT_TESTERS {
            break;
        }
        if used_testers.contains_key(&helper.ip) || dht.is_known_kad_ip(helper.ip).await {
            continue;
        }
        let helper_ip = IpAddr::V4(helper.ip);
        let helper_addr = SocketAddr::new(helper_ip, helper.tcp_port);
        let Some(endpoint) = options
            .transfer_runtime
            .try_reserve_kad_tcp_helper(helper_addr)
        else {
            continue;
        };
        let Some(reservation) = dht.reserve_fresh_udp_probe(helper_ip) else {
            continue;
        };
        {
            let mut firewall = kad_firewall.lock().await;
            if !binding_is_current() || tokio::time::Instant::now() >= deadline {
                break;
            }
            let armed = if round_started {
                firewall.add_udp_check_helper(helper_ip)
            } else {
                firewall.begin_udp_check_for_binding(
                    [helper_ip],
                    expected_ports,
                    OffsetDateTime::now_utc(),
                    binding,
                    deadline,
                )
            };
            if !armed {
                break;
            }
            round_started = true;
        }
        tester_reservations.push(reservation);
        used_testers.insert(helper.ip, tokio::time::Instant::now());
        let request = FirewallCheckUdpRequest {
            internal_udp_port,
            external_udp_port,
            sender_udp_key: dht.verify_key_for_ip(helper.ip),
        };
        let request_send =
            request_udp_firewall_check(emulebb_ed2k::ed2k_tcp::UdpFirewallCheckOptions {
                dht: Some(dht.clone()),
                binding: emulebb_ed2k::networking::EgressBinding::new(
                    network.bind_ip,
                    network.egress_route.clone(),
                ),
                helper_addr,
                hello_identity: hello_identity.clone(),
                hello_reachability: Some(PeerHelloReachability {
                    dht,
                    reachability,
                    server_state,
                    kad_firewall,
                }),
                secure_ident: Arc::clone(&network.secure_ident),
                server_state: Some(Arc::clone(server_state)),
                request,
                timeout: tcp_timeout,
            });
        let result = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => break,
            () = wait_for_udp_check_binding_change(&binding_is_current) => break,
            () = endpoint.cancelled() => Err(anyhow::anyhow!("helper acquired a peer connection")),
            result = request_send => result,
        };
        match result {
            Ok(outcome) => {
                let mut firewall = kad_firewall.lock().await;
                if !binding_is_current() {
                    break;
                }
                request_sent = true;
                firewall.record_udp_check_request_sent(helper_ip);
                if outcome == UdpFirewallHelperOutcome::PeerDisconnected {
                    firewall.record_helper_test_failed(
                        helper_ip,
                        "helper disconnected after UDP firewall-check request",
                    );
                }
                tracing::debug!(
                    "sent OP_FWCHECKUDPREQ to firewall-check helper {helper_addr} (kad v{})",
                    helper.kad_version
                );
            }
            Err(error) => {
                tracing::debug!(
                    "Kad UDP firewall-check request to {helper_addr} failed: {error:#}"
                );
                let mut firewall = kad_firewall.lock().await;
                if binding_is_current() {
                    firewall.record_helper_request_failed(helper_ip, &error.to_string());
                }
            }
        }
    }

    let (outcome, summary) = {
        let mut firewall = kad_firewall.lock().await;
        if !binding_is_current() {
            firewall.cancel_udp_check();
            return Ok(Round::AwaitingContact);
        }
        if !round_started {
            tracing::debug!("Kad UDP firewall check pending: no fresh helpers");
            return Ok(Round::DiscoveryFailed);
        }
        finish_udp_round(&mut firewall, request_sent, OffsetDateTime::now_utc())
    };
    // A success on the external port near the round deadline still gets the
    // full stock grace for a delayed internal-port reply.
    while binding_is_current()
        && kad_firewall
            .lock()
            .await
            .waiting_for_udp_probes(OffsetDateTime::now_utc())
    {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    drop(tester_reservations);
    let firewall = kad_firewall.lock().await;
    if !binding_is_current() {
        return Ok(Round::AwaitingContact);
    }
    apply_kad_udp_firewall_check_result(&firewall, reachability_writer, binding.0, summary);
    Ok(outcome)
}

fn finish_udp_round(
    firewall: &mut KadFirewallState,
    request_sent: bool,
    now: OffsetDateTime,
) -> (Round, Option<UdpFirewallCheckSummary>) {
    // WHY: arming a helper precedes the TCP dial. If no send succeeded,
    // retry on network backoff unless an inbound probe already settled the
    // round during the TCP exchange. Both cases can return no summary here.
    let pending = firewall.udp_check_in_progress();
    let summary = firewall.finish_udp_check(now);
    // The inbound UDP handler can publish the verdict while TCP is still open.
    // Only an unfinished round can become inconclusive here.
    let inconclusive = pending && summary.is_none();
    if inconclusive {
        tracing::debug!("Kad UDP firewall check round produced no verdict");
    }
    let outcome = if inconclusive && !request_sent {
        Round::DiscoveryFailed
    } else {
        Round::Completed
    };
    (outcome, summary)
}

async fn wait_for_udp_check_binding_change(is_current: &impl Fn() -> bool) {
    while is_current() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Use one vote per known Kad IPv4 address for discovery and maintenance.
async fn port_reporters(dht: &DhtNode, bind_ip: IpAddr) -> Vec<SocketAddr> {
    let public_ip = dht.udp_probe_binding().0;
    let contacts = dht.closest_contacts(&dht.own_id(), K).await;
    let mut reporter_ips = HashSet::new();
    contacts
        .into_iter()
        .filter_map(|contact| {
            let ip = IpAddr::V4(contact.ip);
            (contact.kad_version >= 6
                && !contact.udp_firewalled
                && contact.udp_port != 0
                && ip != bind_ip
                && public_ip != Some(contact.ip)
                && reporter_ips.insert(ip))
            .then(|| SocketAddr::new(ip, contact.udp_port))
        })
        .collect()
}

/// Sample only distinct known reporters. The later unsolicited probe tests
/// reachability, whereas a PONG reports the source port of our outbound PING.
async fn discover_external_udp_port(
    dht: &DhtNode,
    firewall: &Mutex<KadFirewallState>,
    bind_ip: IpAddr,
    current: &(dyn Fn() -> bool + Send + Sync),
) -> u16 {
    let reporters = port_reporters(dht, bind_ip).await;
    {
        let mut state = firewall.lock().await;
        if !current() {
            return 0;
        }
        state.begin_external_port_discovery(OffsetDateTime::now_utc());
    }
    for reporter in reporters.into_iter().take(EXTERNAL_PORT_REPORTER_LIMIT) {
        if !current() {
            return 0;
        }
        let response = dht
            .observe_udp_port(reporter, EXTERNAL_PORT_REPORT_TIMEOUT, current)
            .await;
        let mut state = firewall.lock().await;
        if !current() {
            return 0;
        }
        if let Some(port) = response {
            state.record_external_port_candidate(reporter.ip(), port, OffsetDateTime::now_utc());
        }
        if !state.needs_external_port_discovery() {
            return state.external_udp_port_for_request();
        }
    }
    let mut state = firewall.lock().await;
    if !current() {
        return 0;
    }
    state.finish_external_port_discovery(OffsetDateTime::now_utc());
    state.external_udp_port_for_request()
}

/// Build the bound-socket identity for the firewall helper transport to enrich at send time.
fn kad_udp_firewall_check_hello_identity(
    listener_addr: SocketAddr,
    internal_udp_port: u16,
    network: &Ed2kNetworkConfig,
) -> Ed2kHelloIdentity {
    Ed2kHelloIdentity {
        advertisement: Arc::clone(&network.ed2k.advertisement),
        user_hash: network.user_hash,
        client_id: 0,
        tcp_port: listener_addr.port(),
        udp_port: internal_udp_port,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(network.ed2k.obfuscation_enabled),
        direct_udp_callback: false,
    }
}

/// Apply a finalized UDP firewall-check verdict: log it and, on an open result
/// that discovered a distinct external UDP port, pin it as peer-confirmed.
fn apply_kad_udp_firewall_check_result(
    kad_firewall: &KadFirewallState,
    reachability_writer: &RuntimeReachabilityWriter,
    expected_ip: Option<Ipv4Addr>,
    summary: Option<UdpFirewallCheckSummary>,
) {
    match summary {
        Some(summary) if summary.open => {
            if let Some(verified_udp_port) = summary.verified_udp_port {
                if reachability_writer.set_peer_confirmed_udp_port_for_ip_at(
                    verified_udp_port,
                    expected_ip,
                    summary.completed_at,
                ) == ReachabilityUpdate::RejectedStale
                {
                    return;
                }
                tracing::info!(
                    helpers_succeeded = summary.helpers_succeeded,
                    verified_udp_port,
                    "Kad UDP firewall check: open (UDP port confirmed by a fresh tester)"
                );
            } else {
                reachability_writer.clear_peer_confirmed_udp_port();
                tracing::info!(
                    helpers_succeeded = summary.helpers_succeeded,
                    "Kad UDP firewall check: open (internal UDP port reachable)"
                );
            }
            crate::diag_kad_event::firewall(false);
        }
        Some(summary) => {
            // kad_event firewall milestone `firewalled` (uniform-diagnostics-v2 §3.3).
            crate::diag_kad_event::firewall(true);
            reachability_writer.clear_peer_confirmed_udp_port();
            let error = kad_firewall.last_error.as_deref();
            tracing::info!(
                helpers_requested = summary.helpers_requested,
                helpers_failed = summary.helpers_failed,
                error = error.unwrap_or(""),
                "Kad UDP firewall check: firewalled"
            );
        }
        None => {}
    }
}

/// Revoke a stale Kad UDP verdict and its peer-observed advertised port while
/// retaining any independently refreshed UPnP mapping as a fallback.
fn expire_stale_kad_udp_verification(
    kad_firewall: &mut KadFirewallState,
    reachability_writer: &RuntimeReachabilityWriter,
    now: OffsetDateTime,
) -> bool {
    let expired = kad_firewall.expire_udp_verification_if_stale(now);
    if expired {
        reachability_writer.clear_peer_confirmed_udp_port();
        tracing::info!("Kad UDP firewall verification expired; peer-confirmed port revoked");
    }
    expired
}

#[cfg(test)]
mod tests {
    use super::{
        Round, apply_kad_udp_firewall_check_result, expire_stale_kad_udp_verification,
        finish_udp_round,
    };
    use emulebb_ed2k::kad_firewall::{KadFirewallState, UdpFirewallCheckSummary};
    use time::OffsetDateTime;

    fn summary(open: bool, external_udp_port: Option<u16>) -> UdpFirewallCheckSummary {
        let now = OffsetDateTime::now_utc();
        UdpFirewallCheckSummary {
            open,
            helpers_selected: 2,
            helpers_requested: 2,
            helpers_succeeded: if open { 1 } else { 0 },
            helpers_failed: if open { 0 } else { 2 },
            started_at: now,
            completed_at: now,
            external_udp_port,
            verified_udp_port: open.then(|| external_udp_port.unwrap_or(4672)),
        }
    }

    async fn observed_port_from_reporter(same_endpoint: bool, reported_port: u16) -> Option<u16> {
        use emulebb_kad_dht::{DhtConfig, DhtNode};
        use emulebb_kad_proto::{KadPacket, NodeId, Pong};
        use emulebb_kad_routing::Contact;
        use std::net::{Ipv4Addr, SocketAddr};
        use tokio::{net::UdpSocket, sync::Mutex};

        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(bind),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let reporter = UdpSocket::bind(bind).await.unwrap();
        let other = UdpSocket::bind(bind).await.unwrap();
        let contact = Contact::new(
            NodeId::from_bytes([0x84; 16]),
            Ipv4Addr::LOCALHOST,
            reporter.local_addr().unwrap().port(),
            4662,
            8,
        );
        dht.add_contact(contact).await.unwrap();
        let driver = dht.start();
        let firewall = Mutex::new(KadFirewallState::default());
        let answer = async {
            let mut buffer = [0; 512];
            let (length, sender) = tokio::time::timeout(
                super::EXTERNAL_PORT_REPORT_TIMEOUT,
                reporter.recv_from(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(matches!(
                KadPacket::decode(&buffer[..length]).unwrap(),
                KadPacket::Ping
            ));
            let packet = KadPacket::Pong(Pong {
                udp_port: reported_port,
            });
            let from = if same_endpoint { &reporter } else { &other };
            from.send_to(&packet.encode().unwrap(), sender)
                .await
                .unwrap();
        };
        // As with a wildcard listener, the local fixture IP can be a reporter.
        let (result, ()) = tokio::join!(
            super::discover_external_udp_port(
                &dht,
                &firewall,
                Ipv4Addr::UNSPECIFIED.into(),
                &|| true
            ),
            answer,
        );
        assert_eq!(result, 0, "one report cannot settle port discovery");
        dht.close_transport();
        driver.await.unwrap();
        firewall.into_inner().last_reported_external_udp_port
    }

    #[tokio::test]
    async fn external_port_report_requires_the_queried_endpoint() {
        assert_eq!(observed_port_from_reporter(true, 51000).await, Some(51000));
        assert_eq!(observed_port_from_reporter(true, 0).await, None);
        assert_eq!(
            observed_port_from_reporter(false, 52000).await,
            None,
            "a response from a different UDP port is not the selected reporter"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn external_port_report_cannot_outlive_the_monotonic_inbound_proof() {
        let now = OffsetDateTime::now_utc();
        let binding = (Some("198.51.100.4".parse().unwrap()), 4);
        let helper = "203.0.113.40".parse().unwrap();
        let mut state = KadFirewallState::default();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        assert!(state.begin_udp_check_for_binding([helper], [4672, 51000], now, binding, deadline));
        let _ = state.record_firewall_udp_packet(helper, 0, 51000, now);
        // A slow wall clock cannot make HELLO and type-6 publication retain
        // proof longer than the monotonic limit enforced on peer connections.
        tokio::time::advance(std::time::Duration::from_secs(126 * 60 - 1)).await;
        assert_eq!(state.current_udp_verdict(binding, now), Some(true));
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert_eq!(state.current_udp_verdict(binding, now), None);
        assert!(state.current_udp_peer_verification(binding, now).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_udp_helper_dials_retry_but_early_inbound_proof_completes_the_round() {
        let now = OffsetDateTime::now_utc();
        let helper = "203.0.113.40".parse().unwrap();
        let binding = (None, 9);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut state = KadFirewallState::default();
        assert!(state.begin_udp_check_for_binding([helper], [4672], now, binding, deadline));
        state.record_helper_request_failed(helper, "connect failed");
        let (outcome, summary) = finish_udp_round(&mut state, false, now);
        assert_eq!(outcome, Round::DiscoveryFailed);
        assert!(summary.is_none());
        assert!(!state.udp_check_in_progress());
        assert_eq!(state.current_udp_verdict(binding, now), None);

        assert!(state.begin_udp_check_for_binding([helper], [4672], now, binding, deadline));
        let _ = state.record_firewall_udp_packet(helper, 0, 4672, now);
        let (outcome, summary) = finish_udp_round(&mut state, false, now);
        assert_eq!(outcome, Round::Completed);
        assert!(summary.is_none());
        assert_eq!(state.current_udp_verdict(binding, now), Some(true));

        assert!(state.begin_udp_check_for_binding([helper], [4672], now, binding, deadline));
        state.record_udp_check_request_sent(helper);
        assert_eq!(finish_udp_round(&mut state, true, now).0, Round::Completed);
        assert_eq!(state.current_udp_verdict(binding, now), Some(true));
    }

    #[tokio::test]
    async fn delayed_udp_result_cannot_pin_a_new_public_address() {
        let authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let writer = lease.writer();
        writer.set_fallback_public_ip("198.51.100.2".parse().unwrap());
        apply_kad_udp_firewall_check_result(
            &KadFirewallState::default(),
            &writer,
            Some("198.51.100.1".parse().unwrap()),
            Some(summary(true, Some(53000))),
        );
        assert!(!authority.reader().udp_port_is_peer_confirmed());
    }

    #[tokio::test]
    async fn open_with_discovered_port_pins_peer_confirmed_reachability() {
        let firewall = KadFirewallState::default();
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        let reachability_writer = reachability_lease.writer();
        // A prior UPnP guess that must be overridden by the peer-confirmed result.
        reachability_writer.set_nat_mapped_ports(
            None,
            emulebb_ed2k::reachability::NatPortGrant::new(45000, None),
        );

        apply_kad_udp_firewall_check_result(
            &firewall,
            &reachability_writer,
            None,
            Some(summary(true, Some(53000))),
        );

        assert!(reachability.udp_port_is_peer_confirmed());
        assert_eq!(reachability.advertised_udp_port(4672), 53000);
        // The UPnP sync can no longer clobber it.
        reachability_writer.set_nat_mapped_ports(
            None,
            emulebb_ed2k::reachability::NatPortGrant::new(46000, None),
        );
        assert_eq!(reachability.advertised_udp_port(4672), 53000);
    }

    #[tokio::test]
    async fn open_on_internal_port_takes_precedence_over_the_nat_mapping() {
        let firewall = KadFirewallState::default();
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        let reachability_writer = reachability_lease.writer();
        reachability_writer.set_nat_mapped_ports(
            None,
            emulebb_ed2k::reachability::NatPortGrant::new(45000, None),
        );
        reachability_writer.set_peer_confirmed_udp_port(53000);

        apply_kad_udp_firewall_check_result(
            &firewall,
            &reachability_writer,
            None,
            Some(summary(true, None)),
        );

        assert!(reachability.udp_port_is_peer_confirmed());
        assert_eq!(reachability.advertised_udp_port(4672), 4672);
    }

    #[tokio::test]
    async fn conclusive_firewalled_verdict_revokes_peer_confirmed_port() {
        let firewall = KadFirewallState::default();
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        let reachability_writer = reachability_lease.writer();
        reachability_writer.set_nat_mapped_ports(
            None,
            emulebb_ed2k::reachability::NatPortGrant::new(45000, None),
        );
        reachability_writer.set_peer_confirmed_udp_port(53000);

        apply_kad_udp_firewall_check_result(
            &firewall,
            &reachability_writer,
            None,
            Some(summary(false, None)),
        );

        assert!(!reachability.udp_port_is_peer_confirmed());
        assert_eq!(reachability.advertised_udp_port(4672), 45000);
    }

    #[tokio::test]
    async fn inconclusive_verdict_preserves_port_until_state_expires() {
        let now = OffsetDateTime::now_utc();
        let helper = "203.0.113.40".parse().unwrap();
        let mut state = KadFirewallState::default();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        assert!(state.begin_udp_check_for_binding([helper], [4672], now, (None, 0), deadline));
        let _ = state.record_firewall_udp_packet(helper, 0, 4672, now);
        state.record_udp_check_inconclusive("first inconclusive check");
        state.record_udp_check_inconclusive("second inconclusive check");
        let mut firewall = state;
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        let reachability_writer = reachability_lease.writer();
        reachability_writer.set_nat_mapped_ports(
            None,
            emulebb_ed2k::reachability::NatPortGrant::new(45000, None),
        );
        reachability_writer.set_peer_confirmed_udp_port(53000);

        apply_kad_udp_firewall_check_result(&firewall, &reachability_writer, None, None);
        assert_eq!(reachability.advertised_udp_port(4672), 53000);

        assert!(expire_stale_kad_udp_verification(
            &mut firewall,
            &reachability_writer,
            now
        ));
        assert!(!reachability.udp_port_is_peer_confirmed());
        assert_eq!(reachability.advertised_udp_port(4672), 45000);
    }
}
