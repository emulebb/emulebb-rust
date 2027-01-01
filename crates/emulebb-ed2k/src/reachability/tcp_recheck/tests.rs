use super::*;
use crate::nat::{MappedEndpoint, MappingLease, NatBackend, TransportProtocol};
use crate::reachability::ReachabilityRuntimeAuthority;
use std::net::Ipv4Addr;

fn grant(ip: Ipv4Addr, generation: u64, seconds: u64) -> Option<NatPortGrant> {
    NatPortGrant::from_mapping(
        &MappedEndpoint {
            name: "tcp".into(),
            protocol: TransportProtocol::Tcp,
            local_addr: (Ipv4Addr::LOCALHOST, 4662).into(),
            external_addr: (ip, 45000).into(),
            lease: MappingLease::finite(Duration::from_secs(seconds)),
            backend: NatBackend::PcpNatpmp,
        },
        Some(Ipv4Addr::new(10, 0, 0, 1)),
        generation,
    )
}

#[tokio::test(start_paused = true)]
async fn tcp_check_follows_gateway_identity_and_expiry_even_on_the_same_port() {
    let authority = ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let writer = runtime.writer();
    let mut session = writer.begin_server_session().unwrap();
    session.activate();
    let route = session.writer();
    let ip = Ipv4Addr::new(198, 51, 100, 11);
    route.set_server_public_ip(ip);
    let observe = || route.tcp_recheck_observation(4662).unwrap();
    let report = |ip, epoch, lifetime| {
        writer.set_nat_mapped_ports(grant(ip, epoch, lifetime), None);
    };
    report(ip, 0, 5);
    let initial = observe();
    assert!(initial.mapped && !initial.confirmed);
    assert_eq!(
        writer.record_tcp_verification(&initial.endpoint, true),
        ReachabilityUpdate::Changed
    );
    let verified = route.wait_for_tcp_recheck_change(&initial).await.unwrap();
    assert!(verified.confirmed);
    report(ip, 0, 12);
    writer.set_peer_confirmed_udp_port(42001);
    assert_eq!(verified, observe());

    report(ip, 1, 12);
    let restart = route.wait_for_tcp_recheck_change(&verified).await.unwrap();
    assert!(restart.mapped && !restart.confirmed);
    assert_ne!(
        verified.endpoint.tcp_revision(),
        restart.endpoint.tcp_revision()
    );
    assert_eq!(verified.endpoint.tcp_port(), restart.endpoint.tcp_port());
    assert_eq!(
        writer.record_tcp_verification(&verified.endpoint, true),
        ReachabilityUpdate::RejectedStale
    );
    let upstream = Ipv4Addr::new(100, 64, 1, 2);
    report(upstream, 1, 12);
    let nested = route.wait_for_tcp_recheck_change(&restart).await.unwrap();
    assert!(!nested.mapped && !nested.confirmed);
    writer.record_tcp_verification(&nested.endpoint, true);
    let confirmed = observe();
    assert!(confirmed.confirmed);
    assert_eq!(
        writer.record_tcp_verification(&verified.endpoint, false),
        ReachabilityUpdate::RejectedStale
    );
    assert_eq!(observe(), confirmed);
    let fallback = route.wait_for_tcp_recheck_change(&confirmed).await.unwrap();
    assert!(!fallback.mapped && !fallback.confirmed);
    assert_eq!(fallback.endpoint.tcp_port(), 4662);
    report(upstream, 1, 12);
    assert_eq!(
        writer.record_tcp_verification(&confirmed.endpoint, true),
        ReachabilityUpdate::RejectedStale
    );
    assert!(!observe().confirmed);
}

#[tokio::test(start_paused = true)]
async fn gateway_restart_without_grants_fences_both_delayed_proofs() {
    let authority = ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let writer = runtime.writer();
    let ip = Ipv4Addr::new(198, 51, 100, 11);
    writer.set_fallback_public_ip(ip);
    let reader = authority.reader();
    let endpoint = reader.callback_endpoint(4662);
    writer.record_tcp_verification(&endpoint, true);
    let checked = time::OffsetDateTime::now_utc();
    writer.set_peer_confirmed_udp_port_for_ip_at(45001, Some(ip), checked);
    assert!(reader.udp_port_is_peer_confirmed());
    writer.publish_gateway_grants(None, None, 1);
    assert!(!reader.udp_port_is_peer_confirmed());
    assert_eq!(
        writer.set_peer_confirmed_udp_port_for_ip_at(45001, Some(ip), checked),
        ReachabilityUpdate::RejectedStale
    );
    assert_eq!(
        writer.record_tcp_verification(&endpoint, true),
        ReachabilityUpdate::RejectedStale
    );
    let current = reader.callback_endpoint(4662);
    writer.publish_gateway_grants(None, None, 1);
    assert!(current.is_current());
}

#[tokio::test(start_paused = true)]
async fn tcp_proof_expires_quietly_and_cannot_cross_runtime_or_address_replacement() {
    let authority = ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let writer = runtime.writer();
    let mut session = writer.begin_server_session().unwrap();
    session.activate();
    let route = session.writer();
    let ip = Ipv4Addr::new(198, 51, 100, 12);
    route.set_server_public_ip(ip);
    let first = route.tcp_recheck_observation(4662).unwrap();
    writer.record_tcp_verification(&first.endpoint, true);
    let confirmed = route.wait_for_tcp_recheck_change(&first).await.unwrap();
    assert!(confirmed.confirmed);
    assert!(!route.tcp_recheck_observation(4663).unwrap().confirmed);
    assert_eq!(
        route.wait_for_tcp_recheck_change(&confirmed).await,
        Some(first.clone())
    );
    writer.record_tcp_verification(&first.endpoint, true);
    route.clear_server_public_ip();
    route.set_server_public_ip(ip);
    let restored = route.tcp_recheck_observation(4662).unwrap();
    assert_ne!(first.endpoint, restored.endpoint);
    assert!(!restored.confirmed);
    assert_eq!(
        writer.record_tcp_verification(&first.endpoint, true),
        ReachabilityUpdate::RejectedStale
    );
    let replacement = authority.begin_runtime();
    assert!(route.wait_for_tcp_recheck_change(&restored).await.is_none());
    for old in [writer, replacement.writer()] {
        assert_eq!(
            old.record_tcp_verification(&restored.endpoint, true),
            ReachabilityUpdate::RejectedStale
        );
    }
}
