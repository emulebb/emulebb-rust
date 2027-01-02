use super::*;
use emulebb_pcpnatpmp::{MappingInfo, ProtocolVersion};

fn native(seconds: u64, protocol_version: ProtocolVersion) -> MappingDeadline {
    let start = Instant::now();
    let observed_wall = SystemTime::now();
    let lifetime = Duration::from_secs(seconds);
    MappingDeadline::native_grant(&MappingInfo {
        server_ip: std::net::Ipv4Addr::LOCALHOST,
        internal_addr: "127.0.0.1:41000".parse().unwrap(),
        external_addr: "203.0.113.9:45000".parse().unwrap(),
        protocol: emulebb_pcpnatpmp::TransportProtocol::Tcp,
        expires_at: (start + lifetime).into_std(),
        observed_wall,
        expires_wall: observed_wall + lifetime,
        protocol_version,
        result_code: 0,
    })
}

#[tokio::test(start_paused = true)]
async fn renewal_is_anchored_to_the_request_with_protocol_specific_spacing() {
    let now = Instant::now();
    let second = Duration::from_secs(1);
    for version in [
        ProtocolVersion::NatPmpV0,
        ProtocolVersion::PcpV1,
        ProtocolVersion::PcpV2,
    ] {
        let grant = native(3600, version);
        let (wall, _) = grant.wall_confirmation();
        let delay = |elapsed| grant.renewal_delay(now + elapsed, wall + elapsed).unwrap();
        let first = delay(Duration::ZERO);
        if version == ProtocolVersion::NatPmpV0 {
            assert_eq!(first, 1800 * second);
        } else {
            assert!((1800 * second..=2250 * second).contains(&first));
            let brief = native(3, version);
            assert_eq!(
                brief.renewal_delay(now, brief.wall_confirmation().0),
                Some(4 * second)
            );
        }
        assert_eq!(delay(second), first - second);
        assert_eq!(delay(first), Duration::ZERO);
        // Suspend can consume a lease without advancing the monotonic clock.
        assert_eq!(
            grant.renewal_delay(now + 30 * second, wall + 3600 * second),
            Some(Duration::ZERO)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn reset_during_a_partial_renewal_retires_the_unrequested_transport() {
    for lost in [TransportProtocol::Tcp, TransportProtocol::Udp] {
        let gateway = Gateway::new(NatBackend::PcpNatpmp);
        let nat = manager(NatRetryHistory::default(), &[&gateway]);
        let mut history = retry::History::default();
        automatic_attempt(&nat, &mut history).await.0.unwrap();
        for mapping in &mut nat.status.write().await.mappings {
            let seconds = if mapping.protocol == lost { 48 } else { 12 };
            mapping.lease = MappingLease::Finite(native(seconds, ProtocolVersion::NatPmpV0));
        }
        gateway.restarted.store(true, Ordering::SeqCst);
        advance(6).await;
        let (result, next) = automatic_attempt(&nat, &mut history).await;
        assert_eq!(result.is_err(), lost == TransportProtocol::Tcp);
        let current = nat.status().await;
        assert_eq!(current.gateway_generation, 1);
        assert_eq!(current.mappings.len(), 1);
        assert_ne!(current.mappings[0].protocol, lost);
        let now = Instant::now();
        let wake = next.next_check(now, SystemTime::now()).unwrap();
        assert!(wake > now && wake <= now + Duration::from_secs(5));
        // A previously working transport recovers without an hour of
        // discovery delay or any need to change the local address.
        advance(5).await;
        automatic_attempt(&nat, &mut history).await.0.unwrap();
        assert_eq!(nat.status().await.mappings.len(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn reset_in_a_denial_drops_old_tuples_without_rearming_the_denied_lease() {
    let gateway = Gateway::new(NatBackend::PcpNatpmp);
    let nat = manager(NatRetryHistory::default(), &[&gateway]);
    let mut history = retry::History::default();
    automatic_attempt(&nat, &mut history).await.0.unwrap();
    gateway.restarted.store(true, Ordering::SeqCst);
    gateway.denied.store(true, Ordering::SeqCst);
    let (result, next) = automatic_attempt(&nat, &mut history).await;
    assert!(result.is_err());
    assert!(nat.status().await.mappings.is_empty());
    let now = Instant::now();
    let due = next.next_check(now, SystemTime::now()).unwrap();
    assert!(due > now && due <= now + Duration::from_secs(5));
    advance(5).await;
    assert!(automatic_attempt(&nat, &mut history).await.0.is_err());
    assert_eq!(gateway.attempts(), 3);
    let current = nat.status().await;
    assert_eq!(current.mappings.len(), 1);
    assert_eq!(current.mappings[0].protocol, TransportProtocol::Udp);
    gateway.denied.store(false, Ordering::SeqCst);
    advance(60).await;
    assert!(automatic_attempt(&nat, &mut history).await.0.is_err());
    assert_eq!(nat.status().await.mappings.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn udp_only_renewals_never_extend_or_reprobe_a_healthy_tcp_grant() {
    let gateway = Gateway::new(NatBackend::PcpNatpmp);
    let nat = manager(NatRetryHistory::default(), &[&gateway]);
    let mut history = retry::History::default();
    automatic_attempt(&nat, &mut history).await.0.unwrap();
    let tcp = {
        let mut live = nat.status.write().await;
        live.mappings[0].lease = MappingLease::Finite(native(48, ProtocolVersion::NatPmpV0));
        live.mappings[1].lease = MappingLease::Finite(native(12, ProtocolVersion::NatPmpV0));
        live.mappings[0].clone()
    };
    advance(5).await;
    automatic_attempt(&nat, &mut history).await.0.unwrap();
    assert_eq!(gateway.attempts(), 1);
    advance(1).await;
    let (result, next) = automatic_attempt(&nat, &mut history).await;
    result.unwrap();
    assert_eq!(gateway.udp_attempts(), 2);
    assert_eq!(nat.status().await.mappings[0], tcp);
    let now = Instant::now();
    let wall = SystemTime::now();
    let later = Duration::from_secs(18);
    assert_eq!(
        next.next_check(now + later, wall + later),
        Some(now + later)
    );
    // A failed UDP-only retry must neither charge TCP nor replace its timer.
    gateway.fail(1);
    nat.status.write().await.mappings[1].lease =
        MappingLease::Finite(native(12, ProtocolVersion::NatPmpV0));
    advance(6).await;
    let (result, next) = automatic_attempt(&nat, &mut history).await;
    result.unwrap();
    assert_eq!(nat.status().await.mappings[0], tcp);
    assert!(nat.status().await.last_error.is_some());
    assert_eq!(
        next.next_check(now + later, wall + later),
        Some(now + later)
    );
    advance(12).await;
    automatic_attempt(&nat, &mut history).await.0.unwrap();
    assert_ne!(nat.status().await.mappings[0], tcp);
    assert_eq!(gateway.udp_attempts(), 2);
}
