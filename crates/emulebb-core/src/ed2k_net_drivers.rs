//! Background eD2k network reachability/sync drivers.
//!
//! The spawned loops that keep the eD2k network reachable: the STUN public-IP
//! fallback probe, the one-shot NAT mapping-behavior health probe, the
//! advertised TCP/UDP external-port sync (with rate-limited reactive re-login),
//! and the UDP-reask re-engage consumer; plus the URL fetch helper used for
//! server.met / nodes.dat import and the eD2k NAT mapping spec builder. Moved
//! verbatim out of `lib.rs` during the maintainability restructuring; they
//! carry no behavior beyond what they had inline. Re-exported `pub(crate)` from
//! the crate root so the network-startup spawn sites, the URL-import handlers,
//! and the test module reach them by their bare names.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use emulebb_ed2k::ed2k_server::{
    Ed2kServerControlHandle, Ed2kServerListEvent, Ed2kServerListEventReceiver,
};
use emulebb_ed2k::ed2k_tcp::{
    Ed2kCallbackSessionHandle, Ed2kCallbackSessionOrigin, Ed2kCallbackSessionRequest,
};
use emulebb_ed2k::kad_firewall::KadFirewallState;
use emulebb_ed2k::stun::{
    DEFAULT_STUN_TIMEOUT, StunEndpointComparison, StunPublicIpProbe,
    stun_compare_reflexive_endpoints,
};
use emulebb_ed2k::{
    MappingExposure, MappingSpec, TransportProtocol,
    reachability::{ExternalReachability, ReachabilityUpdate, RuntimeReachabilityWriter},
};
use emulebb_ed2k::{ReaskEvent, ReaskEventReceiver};
use emulebb_kad_dht::DhtNode;
use futures_util::FutureExt;
use tokio::sync::Mutex;

use crate::{Ed2kNetworkConfig, EmulebbCore};

/// Shared runtime state the reask re-engage consumer needs to act on an inbound
/// `OP_DIRECTCALLBACKREQ` (FIX 1): the firewalled-verdict inputs (oracle
/// `Kademlia::IsRunning() && IsFirewalled()` gate) plus the TCP-connect identity
/// to mirror `TryToConnectOrDelete`. Cloned cheaply (all `Arc`/`Copy`).
#[derive(Clone)]
pub(crate) struct ReaskReengageContext {
    /// Live Kad runtime; stock accepts direct callbacks only while Kad is running.
    pub dht: DhtNode,
    /// Listener-owned dispatcher for the callback's long-lived peer session.
    pub callback_sessions: Ed2kCallbackSessionHandle,
    /// The Kad TCP firewall verdict for direct callback eligibility.
    pub kad_firewall: Arc<Mutex<KadFirewallState>>,
    /// Per-IP direct-callback rate limiter (oracle `AllowCalbackRequest` /
    /// `AddTrackCallbackRequests`): at most one request per IP per 180s.
    pub direct_callback_limiter: Arc<crate::callback_tracker::DirectCallbackRateLimiter>,
}

#[cfg(test)]
mod http_client_tests {
    mod fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/tls_fixture.rs"
        ));
    }

    #[tokio::test]
    async fn url_import_builder_rejects_private_fixture_ca() {
        let (address, server) = fixture::serve(fixture::VALID).await;
        let client = crate::discovery_client_builder(crate::DiscoveryUrlPolicy::OperatorImport)
            .unwrap()
            .no_proxy()
            .timeout(fixture::TIMEOUT)
            .build()
            .unwrap();
        let error = client
            .get(format!("https://{address}/"))
            .send()
            .await
            .unwrap_err();
        assert!(!error.is_timeout());
        assert_eq!(server.await.unwrap(), fixture::Outcome::CertificateRejected);
    }
}

/// Retry public IP discovery on this cadence after an unsuccessful probe.
const ED2K_PUBLIC_IP_PROBE_UNKNOWN_SECS: u64 = 120;
/// Re-check cadence once a public IP is known (in case it clears / the tunnel
/// rotates), so the fallback can refill it.
const ED2K_PUBLIC_IP_PROBE_KNOWN_SECS: u64 = 20 * 60;

fn reuse_guard_stun(
    observation: Option<(std::net::Ipv4Addr, tokio::time::Instant)>,
    writer: &RuntimeReachabilityWriter,
) -> Option<tokio::time::Instant> {
    let (ip, observed_at) = observation?;
    // WHY: Reusing a recent reply must not postpone refresh or extend expiry.
    // A stale, absent or unusable round keeps the independent fallback probe.
    let refresh_at = observed_at + Duration::from_secs(ED2K_PUBLIC_IP_PROBE_KNOWN_SECS);
    if tokio::time::Instant::now() >= refresh_at
        || writer.set_fallback_public_ip_at(ip, observed_at) == ReachabilityUpdate::RejectedStale
    {
        return None;
    }
    Some(refresh_at)
}

fn next_stun_refresh(success: bool) -> tokio::time::Instant {
    let secs = if success {
        ED2K_PUBLIC_IP_PROBE_KNOWN_SECS
    } else {
        ED2K_PUBLIC_IP_PROBE_UNKNOWN_SECS
    };
    tokio::time::Instant::now() + Duration::from_secs(secs)
}
/// Minimum spacing between reactive server re-logins triggered by an advertised
/// external-port change, so a flapping UPnP mapping cannot spam server reconnects
/// (server-ban-safe, in the spirit of the live-wire ≤1-connect/5min guard).
const ED2K_RELOGIN_MIN_INTERVAL: Duration = Duration::from_secs(300);

/// STUN-probe the data-plane egress and refresh independent fallback public-IP
/// evidence. The reask obfuscation key is our public IP (eMule
/// `EncryptSendClient`), normally learned from the server `OP_IDCHANGE`; in
/// Kad-only / pre-connect / LowID it is unknown, which blocks obfuscated reasks.
/// The server slot remains authoritative while present; retaining a refreshed
/// fallback lets session invalidation reveal current probe evidence rather than
/// a stale server address. Retry sooner after a probe fails so transient
/// provider failures can recover before the last observation expires.
pub(crate) async fn run_ed2k_public_ip_probe(
    binding: emulebb_ed2k::networking::EgressBinding,
    mut bindings: tokio::sync::watch::Receiver<crate::vpn_guard::EgressProbeState>,
    public_ip: ExternalReachability,
    public_ip_writer: RuntimeReachabilityWriter,
    shutdown: Arc<AtomicBool>,
) {
    let mut stun = StunPublicIpProbe::default();
    while !shutdown.load(Ordering::Relaxed) {
        // Publishing an exit can synchronously revoke this registration.
        // Never retain the watch read lock across that callback.
        let observation = bindings.borrow_and_update().verified_stun_for(&binding);
        let refresh_at = if let Some(at) = reuse_guard_stun(observation, &public_ip_writer) {
            at
        } else {
            let dns = bindings.borrow().binding.dns_for(&binding);
            let probe = stun.probe(binding.clone(), dns.as_ref()).await;
            if let Ok(ip) = probe.as_ref()
                && public_ip_writer.set_fallback_public_ip(*ip) == ReachabilityUpdate::Changed
            {
                tracing::info!("ED2K fallback public IP refreshed via STUN: {ip}");
            }
            next_stun_refresh(probe.is_ok() && public_ip.is_known())
        };
        // WHY: The guard may verify a different allowed exit well before
        // fallback refresh. Consume that observation without another probe.
        tokio::select! {
            () = tokio::time::sleep_until(refresh_at) => {}
            next = bindings.wait_for(|state| {
                let next = state.verified_stun_for(&binding);
                next.is_some() && next != observation
            }) => {
                if next.is_err() {
                    return;
                }
            }
        }
    }
}

/// Log a one-shot comparison of this probe socket's outbound UDP mappings.
/// Listener reachability is established separately.
pub(crate) async fn run_ed2k_stun_mapping_sample(
    binding: emulebb_ed2k::networking::EgressBinding,
    dns: Option<emulebb_ed2k::bound_dns::BoundDnsHandle>,
    shutdown: Arc<AtomicBool>,
) {
    if shutdown.load(Ordering::Relaxed) {
        return;
    }
    match stun_compare_reflexive_endpoints(binding, dns.as_ref(), DEFAULT_STUN_TIMEOUT).await {
        StunEndpointComparison::SameEndpoint => tracing::info!(
            "STUN UDP probe: both sampled destinations observed the same reflexive endpoint"
        ),
        StunEndpointComparison::DifferentEndpoint => tracing::info!(
            "STUN UDP probe: sampled destinations observed different reflexive endpoints"
        ),
        StunEndpointComparison::Inconclusive => tracing::debug!(
            "STUN UDP probe: no comparison available from two distinct IPv4 destinations"
        ),
    }
}

/// Request a rate-limited server re-login when the advertised callback port changes.
pub(crate) async fn run_ed2k_nat_relogin(
    reachability: ExternalReachability,
    server_control: Ed2kServerControlHandle,
    internal_tcp_port: u16,
    shutdown: Arc<AtomicBool>,
) {
    // Baseline = the external port already mapped by the awaited initial reconcile
    // (the port the first login announced); only a *later* remap is a change worth
    // re-logging for, rate-limited so a flapping mapping cannot spam reconnects.
    let mut last_advertised_tcp = reachability.advertised_tcp_port(internal_tcp_port);
    let mut last_relogin: Option<std::time::Instant> = None;
    while !shutdown.load(Ordering::Relaxed) {
        // Reactive re-login: if the advertised TCP port (the HighID callback port)
        // changed and the rate limit allows, signal the server loop to reconnect.
        let advertised_tcp = reachability.advertised_tcp_port(internal_tcp_port);
        if advertised_tcp != last_advertised_tcp {
            let now = std::time::Instant::now();
            let allowed = last_relogin
                .is_none_or(|previous| now.duration_since(previous) >= ED2K_RELOGIN_MIN_INTERVAL);
            if allowed {
                tracing::info!(
                    "ED2K advertised TCP port changed {last_advertised_tcp} -> {advertised_tcp}; requesting server re-login"
                );
                server_control.request_reconnect();
                last_relogin = Some(now);
                last_advertised_tcp = advertised_tcp;
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Return released waiters to the normal job-attempt scheduler. Its job
/// guard debounces multiple peers becoming eligible in one tick.
pub(crate) async fn run_ed2k_reask_reengage(
    core: EmulebbCore,
    mut events: ReaskEventReceiver,
    direct_callback: ReaskReengageContext,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        let Some(event) = events.recv().await else {
            break;
        };
        // WHY: a detached handler could cross disconnect's lease reset. Poll it
        // within this consumer while retaining per-event panic isolation; abort
        // now drops the handler before the consumer's join receipt completes.
        let result = std::panic::AssertUnwindSafe(handle_reask_event(
            core.clone(),
            event,
            direct_callback.clone(),
        ))
        .catch_unwind()
        .await;
        if result.is_err() {
            tracing::warn!("ED2K reask re-engage event handler panicked; continuing");
        }
    }
}

/// Handle a single reask re-engage event. Isolated so a panic here cannot tear
/// down [`run_ed2k_reask_reengage`].
async fn handle_reask_event(
    core: EmulebbCore,
    event: ReaskEvent,
    direct_callback: ReaskReengageContext,
) {
    match event {
        ReaskEvent::DirectCallbackReq {
            requester_ip,
            tcp_port,
            user_hash,
            connect_options,
        } => {
            handle_direct_callback_req(
                &direct_callback,
                requester_ip,
                tcp_port,
                user_hash,
                connect_options,
            )
            .await;
        }
        ReaskEvent::SourceDead {
            job_token,
            file_hash,
            source_tcp_endpoint,
            source_user_hash,
            lease_id,
        } => {
            let Some(lease_id) = lease_id else {
                return;
            };
            // A detached source UDP-answered OP_FILENOTFOUND (oracle
            // UDPReaskFNF): dead-list the (source, file) pair for the 45-minute
            // block BEFORE the SourceReleased that follows frees its lease, so
            // the released endpoint is not immediately re-acquirable.
            core.dead_list_udp_fnf_source(
                job_token,
                file_hash,
                source_tcp_endpoint,
                source_user_hash,
                Some(lease_id),
            )
            .await;
        }
        ReaskEvent::SourceReleased {
            job_token,
            endpoint,
            lease_id,
            retry_tcp,
            preferred_swap,
        } => {
            // Buddy discovery never owned a direct lease. Its imminent-rank
            // signal can wake the job but must not release a TCP endpoint.
            if let Some(id) = lease_id
                && !core
                    .settle_reask_release(job_token, endpoint, id, retry_tcp)
                    .await
            {
                return;
            }
            let Some(file_hash) = retry_tcp else {
                if lease_id.is_some() {
                    core.download_attempts.wake(job_token);
                }
                return;
            };
            let Ok(Some(transfer)) = core.selected_transfer(job_token).await else {
                return;
            };
            if transfer.hash == file_hash.to_string()
                && super::should_retry_download_attempt_state(&transfer.state)
                && !core.has_download_route(job_token, endpoint)
            {
                if let Some(preferred) = preferred_swap
                    && let Some(target) = core
                        .queued_swap_target(job_token, endpoint, file_hash, preferred)
                        .await
                {
                    core.queue_ed2k_download_attempt(target);
                } else {
                    core.queue_ed2k_download_attempt(transfer);
                }
            }
        }
    }
}

/// Whether an inbound `OP_DIRECTCALLBACKREQ`'s connect-back endpoint is a usable
/// dialable IPv4:TCP target. Mirrors the oracle reject of an obviously invalid
/// requester (zero port / unspecified IP). Pure so the gate is unit-testable.
fn direct_callback_target_is_valid(requester_ip: Ipv4Addr, tcp_port: u16) -> bool {
    tcp_port != 0 && !requester_ip.is_unspecified() && !requester_ip.is_broadcast()
}

/// Handle an inbound `OP_DIRECTCALLBACKREQ` (FIX 1): a peer that cannot reach us
/// over TCP asks us — the firewalled LowID side that advertised direct UDP
/// callback (MISCOPTIONS2 bit 12) — to connect out to it. Mirrors the oracle
/// `ClientUDPSocket.cpp` `OP_DIRECTCALLBACKREQ` handler: gate on
/// `Kademlia::IsRunning() && Kademlia::IsFirewalled()`, then connect out to the
/// requester (`TryToConnectOrDelete`). Re-check both halves live because the
/// shared client-UDP ingress outlives Kad protocol activity and reachability can
/// change after the source advertisement.
async fn handle_direct_callback_req(
    ctx: &ReaskReengageContext,
    requester_ip: Ipv4Addr,
    tcp_port: u16,
    user_hash: [u8; 16],
    connect_options: u8,
) {
    if !direct_callback_target_is_valid(requester_ip, tcp_port) {
        tracing::debug!(
            "ignoring OP_DIRECTCALLBACKREQ: invalid connect-back endpoint {requester_ip}:{tcp_port}"
        );
        return;
    }
    // Per-IP rate limit (oracle AllowCalbackRequest, ClientUDPSocket.cpp:431):
    // suppress repeat/spam requests — at most one per source IP per 180s —
    // before doing any work, exactly like the oracle checks it ahead of the
    // firewalled gate.
    if !ctx.direct_callback_limiter.allow(requester_ip) {
        tracing::debug!(
            "ignoring OP_DIRECTCALLBACKREQ from {requester_ip}:{tcp_port}: too many requests from \
             this IP within 180s"
        );
        return;
    }
    // WHY: stock uses Kad's own reachability here. An eD2K ID describes a
    // separate server session, and a new Kad session starts firewalled.
    let firewalled = ctx
        .kad_firewall
        .lock()
        .await
        .tcp_firewalled()
        .unwrap_or(true);
    if !ctx.dht.is_running() || !firewalled {
        tracing::debug!(
            "ignoring OP_DIRECTCALLBACKREQ from {requester_ip}:{tcp_port}: Kad must be running \
             and TCP firewalled"
        );
        return;
    }
    // Accepted: track this IP so subsequent requests within 180s are suppressed
    // (oracle AddTrackCallbackRequests, only on an accepted request).
    ctx.direct_callback_limiter.track(requester_ip);
    let peer_addr = SocketAddr::new(IpAddr::V4(requester_ip), tcp_port);
    // Queue the complete peer session without waiting on the dial from this UDP
    // event consumer. The listener-owned supervisor sends HELLO and retains the
    // socket for the requester's subsequent upload protocol.
    if let Err(error) = ctx.callback_sessions.try_start(Ed2kCallbackSessionRequest {
        peer_addr,
        expected_user_hash: Some(user_hash),
        peer_connect_options: Some(connect_options),
        timeout: Duration::from_secs(20),
        origin: Ed2kCallbackSessionOrigin::DirectUdp,
    }) {
        tracing::debug!("direct-UDP-callback dispatch to {peer_addr} failed: {error}");
    }
}

/// Consumer for server-list feedback raised by the ED2K server session loop
/// (eMule `CServerSocket`/`CServerList`): merges discovered servers into the
/// store (OP_SERVERLIST auto-add) and maintains the per-server fail-count with a
/// dead-server drop at `dead_server_retries`. Isolated per-event so a panic
/// handling one event cannot tear down the whole consumer.
pub(crate) async fn run_ed2k_server_list_events(
    core: EmulebbCore,
    mut events: Ed2kServerListEventReceiver,
    dead_server_retries: u32,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        let Some(event) = events.recv().await else {
            break;
        };
        match event {
            Ed2kServerListEvent::DiscoveredServers(servers) => {
                core.merge_discovered_ed2k_servers(servers).await;
            }
            Ed2kServerListEvent::ConnectionFailed { endpoint, failure } => {
                core.note_ed2k_server_connection_failed(&endpoint, &failure, dead_server_retries)
                    .await;
            }
            Ed2kServerListEvent::ConnectSucceeded {
                endpoint,
                obfuscation_tcp_port,
            } => {
                core.note_ed2k_server_connect_succeeded(&endpoint, obfuscation_tcp_port)
                    .await;
            }
            Ed2kServerListEvent::MetadataUpdated {
                endpoint,
                udp_evidence,
                name,
                description,
                dynamic_host,
                version,
                auxiliary_ports,
            } => {
                let applied_endpoint = core
                    .note_ed2k_server_metadata(
                        &endpoint,
                        name.clone(),
                        description.clone(),
                        dynamic_host.clone(),
                        version.clone(),
                        auxiliary_ports.clone(),
                    )
                    .await;
                if let (Some(applied_endpoint), Some(evidence)) = (applied_endpoint, udp_evidence) {
                    crate::diag_ed2k_server_udp::server_description_applied(
                        evidence,
                        &applied_endpoint,
                        name.as_deref(),
                        description.as_deref(),
                        dynamic_host.as_deref(),
                        version.as_deref(),
                        &auxiliary_ports,
                    );
                }
            }
            Ed2kServerListEvent::StatusUpdated {
                endpoint,
                udp_evidence,
                users,
                files,
                max_users,
                low_id_users,
                ping_ms,
                soft_files,
                hard_files,
                udp_flags,
                udp_key,
                udp_key_ip,
                obfuscation_port_tcp,
                obfuscation_port_udp,
            } => {
                let applied_endpoint = core
                    .note_ed2k_server_status(
                        &endpoint,
                        users,
                        files,
                        max_users,
                        low_id_users,
                        ping_ms,
                        soft_files,
                        hard_files,
                        udp_flags,
                        udp_key,
                        udp_key_ip,
                        obfuscation_port_tcp,
                        obfuscation_port_udp,
                    )
                    .await;
                if let (Some(applied_endpoint), Some(evidence)) = (applied_endpoint, udp_evidence) {
                    crate::diag_ed2k_server_udp::server_status_applied(
                        evidence,
                        &applied_endpoint,
                        users,
                        files,
                        max_users,
                        low_id_users,
                        ping_ms,
                        soft_files,
                        hard_files,
                        udp_flags,
                        udp_key,
                        udp_key_ip,
                        obfuscation_port_tcp.unwrap_or_default(),
                        obfuscation_port_udp,
                    );
                }
            }
        }
    }
}

pub(crate) fn ed2k_nat_mappings(network: &Ed2kNetworkConfig) -> Vec<MappingSpec> {
    vec![
        MappingSpec {
            name: "ed2k_tcp".to_string(),
            local_addr: SocketAddr::new(IpAddr::V4(network.bind_ip), network.listen_port),
            protocol: TransportProtocol::Tcp,
            exposure: MappingExposure::Required,
            preferred_external_port: Some(network.listen_port),
        },
        MappingSpec {
            name: "kad_udp".to_string(),
            local_addr: network.kad_bind_addr,
            protocol: TransportProtocol::Udp,
            exposure: MappingExposure::Preferred,
            preferred_external_port: Some(network.kad_bind_addr.port()),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_ed2k::{
        MappedEndpoint,
        nat::{NatPortPublisher, ReachabilityStrategy},
        reachability::NatPortGrant,
    };

    #[tokio::test(start_paused = true)]
    async fn stun_reuse_requires_current_binding_both_legs_and_original_refresh_deadline() {
        use crate::{
            VpnGuardConfig, network_binding::CurrentP2pBinding, vpn_guard::EgressProbeState,
        };
        use emulebb_ed2k::{
            networking::{EgressBinding, EgressRoute},
            public_ip_probe::BoundProbeResult,
            reachability::ReachabilityRuntimeAuthority,
        };
        use emulebb_settings::product::VpnMode;
        use tokio::time::{Instant, advance};

        let root = crate::unique_runtime_dir("stun-reuse");
        let mut network = crate::tests::test_network_config_with_store(
            &root,
            Default::default(),
            Default::default(),
        );
        network.vpn_guard = VpnGuardConfig {
            mode: VpnMode::Block,
            allowed_public_ip_cidrs: vec!["8.8.8.0/24".parse().unwrap()],
        };
        network.vpn_interface_bound_runtime = Some(Arc::new(AtomicBool::new(true)));
        let binding = EgressBinding::new(network.bind_ip, network.egress_route.clone());
        let mut state = EgressProbeState::default();
        state.binding = CurrentP2pBinding::Admitted(Arc::new(network));
        let authority = ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let writer = lease.writer();
        let at = Instant::now();
        let leg = |ip| BoundProbeResult {
            attempted: true,
            succeeded: true,
            public_ip: Some(ip),
            observed_at: Some(at),
            ..Default::default()
        };
        let udp = Ipv4Addr::new(8, 8, 8, 8);
        let publish = |state: &mut EgressProbeState, tcp: Option<Ipv4Addr>| {
            let (ticket, _) = state.begin_or_join();
            assert!(state.finish(
                ticket,
                crate::vpn_guard::EgressProbeReport {
                    stun: leg(udp),
                    http: tcp.map(leg).unwrap_or_default(),
                }
            ));
        };
        publish(&mut state, None);
        assert_eq!(
            reuse_guard_stun(state.verified_stun_for(&binding), &writer),
            None
        );
        publish(&mut state, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            reuse_guard_stun(state.verified_stun_for(&binding), &writer),
            None
        );
        publish(&mut state, Some(Ipv4Addr::new(8, 8, 8, 9)));
        for other in [
            EgressBinding::new(binding.address, EgressRoute::DirectSystemRoute),
            EgressBinding::new(Ipv4Addr::LOCALHOST, binding.route.clone()),
        ] {
            assert_eq!(
                reuse_guard_stun(state.verified_stun_for(&other), &writer),
                None
            );
        }
        assert_eq!(authority.reader().get(), None);
        advance(Duration::from_secs(30)).await;
        let due = at + Duration::from_secs(20 * 60);
        assert_eq!(
            reuse_guard_stun(state.verified_stun_for(&binding), &writer),
            Some(due)
        );
        assert_eq!(authority.reader().get(), Some(udp));
        assert!(!authority.reader().udp_port_is_peer_confirmed());
        advance(due - Instant::now()).await;
        assert_eq!(
            reuse_guard_stun(state.verified_stun_for(&binding), &writer),
            None
        );
        assert_eq!(authority.reader().get(), Some(udp));
        state.invalidate();
        assert!(state.verified_stun_for(&binding).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn stun_refresh_waits_twenty_minutes_on_success_and_two_on_failure() {
        for (success, seconds) in [(true, 20 * 60), (false, 2 * 60)] {
            let start = tokio::time::Instant::now();
            tokio::time::sleep_until(next_stun_refresh(success)).await;
            assert_eq!(start.elapsed(), Duration::from_secs(seconds));
        }
    }

    fn mapped(
        name: &str,
        proto: TransportProtocol,
        internal: u16,
        external: u16,
    ) -> MappedEndpoint {
        MappedEndpoint {
            name: name.to_string(),
            protocol: proto,
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), internal),
            external_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), external),
            lease: emulebb_ed2k::MappingLease::Permanent,
            backend: emulebb_ed2k::NatBackend::PcpNatpmp,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sync_advertised_ports_copies_gateway_granted_ports_and_deadlines() {
        // Publish the translated ports for the lifetime of each grant.
        let mut tcp = mapped("ed2k_tcp", TransportProtocol::Tcp, 4662, 49662);
        tcp.lease = emulebb_ed2k::MappingLease::finite(Duration::from_secs(2));
        let status = emulebb_ed2k::NatStatus {
            mappings: vec![tcp, mapped("kad_udp", TransportProtocol::Udp, 4672, 49672)],
            ..Default::default()
        };
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        NatPortPublisher::new(reachability_lease.writer(), 4662, 4672)
            .on_nat_status_changed(status)
            .await;
        assert_eq!(reachability.advertised_tcp_port(4662), 49662);
        assert_eq!(reachability.advertised_udp_port(4672), 49672);

        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(reachability.advertised_tcp_port(4662), 4662);
        assert_eq!(reachability.advertised_udp_port(4672), 49672);
    }

    #[tokio::test]
    async fn sync_advertised_ports_clears_disappeared_or_invalid_mappings() {
        // A later snapshot without either exact mapping must revoke both stale
        // advertised ports while preserving independent peer-confirmed evidence.
        let status = emulebb_ed2k::NatStatus {
            mappings: vec![
                mapped("ed2k_tcp", TransportProtocol::Tcp, 9999, 49662),
                mapped("kad_udp", TransportProtocol::Udp, 4672, 0),
            ],
            ..Default::default()
        };
        let reachability_authority = emulebb_ed2k::ReachabilityRuntimeAuthority::new();
        let reachability = reachability_authority.reader();
        let reachability_lease = reachability_authority.begin_runtime();
        let reachability_writer = reachability_lease.writer();
        reachability_writer.set_nat_mapped_ports(
            NatPortGrant::new(41000, None),
            NatPortGrant::new(42000, None),
        );
        NatPortPublisher::new(reachability_writer, 4662, 4672)
            .on_nat_status_changed(status)
            .await;
        assert_eq!(reachability.advertised_tcp_port(4662), 4662);
        assert_eq!(reachability.advertised_udp_port(4672), 4672);
    }

    #[test]
    fn direct_callback_target_rejects_invalid_endpoints() {
        // Zero TCP port (oracle requires a dialable port) and the unspecified /
        // broadcast IPs are rejected; an ordinary HighID requester is accepted.
        assert!(!direct_callback_target_is_valid(
            Ipv4Addr::new(198, 51, 100, 7),
            0
        ));
        assert!(!direct_callback_target_is_valid(
            Ipv4Addr::UNSPECIFIED,
            4662
        ));
        assert!(!direct_callback_target_is_valid(Ipv4Addr::BROADCAST, 4662));
        assert!(direct_callback_target_is_valid(
            Ipv4Addr::new(198, 51, 100, 7),
            4662
        ));
    }

    #[tokio::test]
    async fn direct_callback_ingress_requires_running_and_tcp_firewalled_kad() {
        let dht = DhtNode::new(emulebb_kad_dht::DhtConfig {
            bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            ..emulebb_kad_dht::DhtConfig::default()
        })
        .await
        .unwrap();
        let (callback_sessions, _callback_inbox) =
            emulebb_ed2k::ed2k_tcp::ed2k_callback_session_channel();
        let limiter = Arc::new(crate::callback_tracker::DirectCallbackRateLimiter::new());
        let requester_ip = Ipv4Addr::new(198, 51, 100, 7);
        let context = ReaskReengageContext {
            dht,
            callback_sessions,
            kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
            direct_callback_limiter: Arc::clone(&limiter),
        };

        context.dht.set_running(false);
        context.kad_firewall.lock().await.tcp_firewalled_verdict = Some(true);
        handle_direct_callback_req(&context, requester_ip, 4662, [0x5A; 16], 0x01).await;

        assert!(
            limiter.allow(requester_ip),
            "a callback rejected because Kad stopped must not consume its rate-limit slot"
        );

        context.dht.set_running(true);
        context.kad_firewall.lock().await.tcp_firewalled_verdict = Some(false);
        handle_direct_callback_req(&context, requester_ip, 4662, [0x5A; 16], 0x01).await;
        assert!(
            limiter.allow(requester_ip),
            "open Kad must reject callbacks"
        );

        context.kad_firewall.lock().await.tcp_firewalled_verdict = None;
        handle_direct_callback_req(&context, requester_ip, 4662, [0x5A; 16], 0x01).await;
        assert!(
            !limiter.allow(requester_ip),
            "Kad accepts callbacks before its first TCP verdict"
        );
    }
}
