use super::*;
use crate::ed2k_server::{OP_RECHECKFIREWALL, encode_packet, server_opcode_allows_compression};
use crate::reachability::{NatPortGrant, ReachabilityRuntimeAuthority};

const HIGH: u32 = u32::from_le_bytes([198, 51, 100, 19]);
const LOW: u32 = 37;

fn test_route() -> (
    crate::reachability::ReachabilityRuntimeLease,
    crate::reachability::ServerReachabilityLease,
) {
    let authority = ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let writer = runtime.writer();
    let mut lease = writer.begin_server_session().unwrap();
    lease.activate();
    let route = lease.writer();
    route.set_server_public_ip(ipv4_from_client_id(HIGH));
    (runtime, lease)
}

#[test]
fn firewall_recheck_wire_uses_only_the_tcp_capability_and_little_endian_port() {
    assert_eq!(SERVER_TCP_FLAG_FIREWALL_RECHECK, 0x0080_0000);
    assert!(!server_opcode_allows_compression(OP_RECHECKFIREWALL));
    assert_eq!(
        encode_packet(OP_RECHECKFIREWALL, &4662_u16.to_le_bytes(), false).unwrap(),
        [0xe3, 3, 0, 0, 0, 0x27, 0x36, 0x12]
    );
}

#[test]
fn firewall_recheck_only_current_ipv4_tcp_evidence_arms_a_session() {
    let now = Instant::now();
    let (runtime, lease) = test_route();
    let writer = runtime.writer();
    let route = lease.writer();
    let observe = || route.tcp_recheck_observation(4662).unwrap();
    let mut check = FirewallRecheck::selected(
        observe().endpoint,
        observe(),
        Some(SERVER_TCP_FLAG_FIREWALL_RECHECK),
        None,
        now,
    );
    assert_eq!(
        check.advance(observe(), true, true, true, now),
        RecheckAction::Wait
    );
    writer.set_nat_mapped_ports(None, NatPortGrant::new(41001, None));
    assert_eq!(
        check.advance(observe(), true, true, true, now),
        RecheckAction::Wait
    );
    writer.record_tcp_verification(&observe().endpoint, true);
    assert_eq!(
        check.advance(observe(), true, false, false, now),
        RecheckAction::Request(4662)
    );
    assert_eq!(
        check.advance(observe(), true, false, false, now),
        RecheckAction::Wait
    );
    assert_eq!(check.requests(), 1);

    for flags in [None, Some(0), Some(0x0040_0000)] {
        writer.set_nat_mapped_ports(NatPortGrant::new(41001, None), None);
        let mut legacy = FirewallRecheck::selected(
            observe().endpoint,
            observe(),
            flags,
            Some(now + RELOGIN_INTERVAL),
            now,
        );
        writer.set_nat_mapped_ports(NatPortGrant::new(41002, None), None);
        let next = observe();
        assert_eq!(
            legacy.advance(next.clone(), true, true, true, now),
            RecheckAction::Wait
        );
        let later = now + RELOGIN_INTERVAL;
        assert_eq!(
            legacy.advance(next.clone(), true, true, false, later),
            RecheckAction::Wait
        );
        assert_eq!(
            legacy.advance(
                next.clone(),
                true,
                true,
                true,
                later + Duration::from_secs(2)
            ),
            RecheckAction::Relogin
        );
        assert_eq!(
            legacy.advance(next, true, true, true, later + RELOGIN_INTERVAL),
            RecheckAction::Wait
        );
        assert_eq!(legacy.requests(), 0);
    }
}

#[test]
fn firewall_recheck_other_owner_on_the_same_exit_cannot_supply_the_verdict() {
    let now = Instant::now();
    let (runtime, lease) = test_route();
    let writer = runtime.writer();
    let route = lease.writer();
    let observe = || route.tcp_recheck_observation(4662).unwrap();
    let mut check = FirewallRecheck::selected(
        observe().endpoint,
        observe(),
        Some(SERVER_TCP_FLAG_FIREWALL_RECHECK),
        None,
        now,
    );
    let (_other_runtime, other_lease) = test_route();
    let other = other_lease.writer().tcp_recheck_observation(4662).unwrap();
    assert_eq!(other.endpoint.public_ip(), observe().endpoint.public_ip());
    assert_eq!(other.endpoint.tcp_port(), observe().endpoint.tcp_port());
    assert_ne!(other.endpoint, observe().endpoint);
    writer.record_tcp_verification(&other.endpoint, true);
    assert!(!observe().confirmed);
    assert_eq!(
        check.advance(observe(), true, true, true, now),
        RecheckAction::Wait
    );
}

#[test]
fn firewall_recheck_coalesces_changes_and_never_promotes_a_replaced_listener() {
    let now = Instant::now();
    let (runtime, lease) = test_route();
    let writer = runtime.writer();
    let route = lease.writer();
    let observe = || route.tcp_recheck_observation(4662).unwrap();
    let mut check = FirewallRecheck::selected(
        observe().endpoint,
        observe(),
        Some(SERVER_TCP_FLAG_FIREWALL_RECHECK),
        None,
        now,
    );
    writer.set_nat_mapped_ports(NatPortGrant::new(41001, None), None);
    let first = observe();
    assert_eq!(
        check.advance(first.clone(), true, true, true, now),
        RecheckAction::Request(41001)
    );
    for port in [41002, 41001, 41003] {
        writer.set_nat_mapped_ports(NatPortGrant::new(port, None), None);
        assert_eq!(
            check.advance(observe(), true, true, true, now),
            RecheckAction::Wait
        );
    }
    writer.record_tcp_verification(&first.endpoint, true);
    assert!(!observe().confirmed);
    assert!(!check.assignment(LOW, HIGH, &observe(), now));
    assert_eq!(check.assigned().tcp_port(), 4662);
    let due = now + OPCODE_INTERVAL;
    assert_eq!(
        check.advance(observe(), false, true, true, due - Duration::from_millis(1)),
        RecheckAction::Wait
    );
    assert_eq!(
        check.advance(observe(), false, true, true, due),
        RecheckAction::Request(41003)
    );
    // Keeping the HighID identifies neither the listener nor a successful move.
    assert!(!check.assignment(HIGH, HIGH, &observe(), due));
    assert_eq!(check.assigned().tcp_port(), 4662);
    writer.record_tcp_verification(&observe().endpoint, true);
    assert_eq!(
        check.advance(observe(), false, true, true, due),
        RecheckAction::Confirmed
    );
    check.confirm_observed();
    assert_eq!(check.assigned().tcp_port(), 41003);
    assert_eq!(check.requests(), 2);
    route.set_server_public_ip(Ipv4Addr::new(198, 51, 100, 20));
    assert_eq!(
        check.advance(observe(), false, true, true, due),
        RecheckAction::AddressChanged
    );
}

#[test]
fn firewall_recheck_silence_backs_off_and_late_ids_cannot_prove_the_next_port() {
    let now = Instant::now();
    let (runtime, lease) = test_route();
    let writer = runtime.writer();
    let route = lease.writer();
    let observe = || route.tcp_recheck_observation(4662).unwrap();
    let mut check = FirewallRecheck::selected(
        observe().endpoint,
        observe(),
        Some(SERVER_TCP_FLAG_FIREWALL_RECHECK),
        None,
        now,
    );
    writer.set_nat_mapped_ports(NatPortGrant::new(42001, None), None);
    assert_eq!(
        check.advance(observe(), true, true, true, now),
        RecheckAction::Request(42001)
    );
    assert_eq!(
        check.advance(observe(), true, true, true, now + ANSWER_WINDOW),
        RecheckAction::Wait
    );
    assert!(check.wakeup().1.is_none());
    assert_eq!(check.assigned().tcp_port(), 4662);
    writer.set_nat_mapped_ports(NatPortGrant::new(42002, None), None);
    assert_eq!(
        check.advance(observe(), true, true, true, now + OPCODE_INTERVAL),
        RecheckAction::Wait
    );
    let due = now + OPCODE_INTERVAL * 2;
    assert_eq!(
        check.advance(observe(), true, true, true, due),
        RecheckAction::Request(42002)
    );
    assert!(!check.assignment(LOW, HIGH, &observe(), due));
    assert_eq!(check.assigned().tcp_port(), 4662);
    assert_eq!(check.requests(), 2);
}

#[test]
fn firewall_recheck_failed_low_id_records_port_and_caps_the_backoff_without_retries() {
    let mut now = Instant::now();
    let (runtime, lease) = test_route();
    let writer = runtime.writer();
    let route = lease.writer();
    let observe = || route.tcp_recheck_observation(4662).unwrap();
    let mut check = FirewallRecheck::selected(
        observe().endpoint,
        observe(),
        Some(SERVER_TCP_FLAG_FIREWALL_RECHECK),
        None,
        now,
    );
    for (port, factor) in [(42001, 2), (42002, 4), (42003, 4)] {
        writer.set_nat_mapped_ports(NatPortGrant::new(port, None), None);
        assert_eq!(
            check.advance(observe(), true, true, true, now),
            RecheckAction::Request(port)
        );
        assert!(check.assignment(LOW, LOW, &observe(), now));
        assert_eq!(check.assigned().tcp_port(), port);
        now += OPCODE_INTERVAL * factor;
        assert_eq!(check.ready_at, now);
        assert_eq!(
            check.advance(observe(), true, true, true, now),
            RecheckAction::Wait
        );
        assert!(check.wakeup().1.is_none());
    }
    assert_eq!(check.requests(), 3);
}
