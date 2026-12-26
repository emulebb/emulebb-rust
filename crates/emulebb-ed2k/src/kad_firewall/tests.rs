use std::net::IpAddr;

use super::{
    ExternalPortDiscoveryOutcome, FirewallUdpPacketOutcome, FirewalledResponseOutcome,
    KadFirewallState, UDP_VERIFICATION_MAX_AGE_SECS,
};
use time::{SignedDuration, macros::datetime};

fn begin_test_round(
    state: &mut KadFirewallState,
    helpers: impl IntoIterator<Item = IpAddr>,
    ports: impl IntoIterator<Item = u16>,
    started_at: time::OffsetDateTime,
) -> bool {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    state.begin_udp_check_for_binding(helpers, ports, started_at, (None, 0), deadline)
}

fn verified_closed_state(started_at: time::OffsetDateTime) -> KadFirewallState {
    let mut state = KadFirewallState::default();
    let helpers = [
        "203.0.113.10".parse().unwrap(),
        "203.0.113.11".parse().unwrap(),
    ];
    assert!(begin_test_round(&mut state, helpers, [41000], started_at));
    for helper in helpers {
        state.record_udp_check_request_sent(helper);
        state.record_helper_test_failed(helper, "helper disconnected during UDP probe");
    }
    assert!(!state.finish_udp_check(started_at).unwrap().open);
    assert!(state.is_udp_firewalled());
    state
}

#[test]
fn udp_round_marks_open_on_matching_port() {
    let mut state = KadFirewallState::default();
    let helper = "203.0.113.10".parse().unwrap();
    let started_at = datetime!(2026-03-22 22:30:00 UTC);
    let observed_at = datetime!(2026-03-22 22:30:05 UTC);

    assert!(begin_test_round(
        &mut state,
        [helper],
        [41000, 51000],
        started_at
    ));
    let outcome = state.record_firewall_udp_packet(helper, 0, 41000, observed_at);

    match outcome {
        FirewallUdpPacketOutcome::Open(summary) => {
            assert!(summary.open);
            assert_eq!(summary.helpers_succeeded, 1);
        }
        other => panic!("expected open result, got {other:?}"),
    }

    assert!(state.udp_open);
    assert!(state.udp_verified);
    assert_eq!(state.last_reported_port, Some(41000));
}

#[test]
fn current_udp_verdict_requires_its_completed_address_and_epoch() {
    let started_at = datetime!(2026-03-22 22:30:00 UTC);
    let completed_at = started_at + SignedDuration::seconds(10);
    let recheck_at = completed_at + SignedDuration::minutes(1);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let helpers = [
        "203.0.113.10".parse().unwrap(),
        "203.0.113.11".parse().unwrap(),
    ];
    let address = Some("192.0.2.1".parse().unwrap());
    let binding = (address, 1);
    let next_binding = (Some("192.0.2.2".parse().unwrap()), 2);
    let next_epoch = (address, 3);

    for open in [true, false] {
        let mut state = KadFirewallState::default();
        assert!(state.begin_udp_check_for_binding(helpers, [41000], started_at, binding, deadline));
        assert_eq!(state.current_udp_verdict(binding, started_at), None);
        if open {
            assert!(matches!(
                state.record_firewall_udp_packet(helpers[0], 0, 41000, completed_at),
                FirewallUdpPacketOutcome::Open(_)
            ));
        } else {
            for helper in helpers {
                state.record_udp_check_request_sent(helper);
                state.record_helper_test_failed(helper, "helper reported a closed port");
            }
            assert!(!state.finish_udp_check(completed_at).unwrap().open);
        }

        assert_eq!(state.current_udp_verdict(binding, completed_at), Some(open));
        assert_eq!(state.current_udp_verdict(next_binding, completed_at), None);
        assert_eq!(state.current_udp_verdict(next_epoch, completed_at), None);
        assert!(state.begin_udp_check_for_binding(
            helpers,
            [41000],
            recheck_at,
            next_binding,
            deadline
        ));
        assert_eq!(state.current_udp_verdict(next_binding, recheck_at), None);
        assert_eq!(state.current_udp_verdict(binding, recheck_at), Some(open));
        state.cancel_udp_check();
        assert_eq!(state.current_udp_verdict(next_binding, recheck_at), None);
        assert_eq!(state.current_udp_verdict(binding, recheck_at), Some(open));
        assert!(state.udp_verified);
        assert_eq!(state.udp_open, open);

        assert!(state.begin_udp_check_for_binding(
            helpers,
            [41000],
            recheck_at,
            next_epoch,
            deadline
        ));
        for helper in helpers {
            state.record_udp_check_request_sent(helper);
            state.record_helper_test_failed(helper, "helper reported a closed port");
        }
        assert!(!state.finish_udp_check(recheck_at).unwrap().open);
        assert_eq!(
            state.current_udp_verdict(next_epoch, recheck_at),
            Some(false)
        );
        assert_eq!(state.current_udp_verdict(binding, recheck_at), None);
    }
}

#[test]
fn current_udp_verdict_rejects_stale_or_future_observations() {
    let mut state = KadFirewallState::default();
    let completed_at = datetime!(2026-03-22 22:30:00 UTC);
    let second = SignedDuration::seconds(1);
    let stale_at = completed_at + SignedDuration::seconds(UDP_VERIFICATION_MAX_AGE_SECS);
    let binding = (None, 0);
    let helper = "203.0.113.10".parse().unwrap();
    assert!(begin_test_round(
        &mut state,
        [helper],
        [41000],
        completed_at
    ));
    assert!(matches!(
        state.record_firewall_udp_packet(helper, 0, 41000, completed_at),
        FirewallUdpPacketOutcome::Open(_)
    ));

    assert_eq!(
        state.current_udp_verdict(binding, completed_at - second),
        None
    );
    assert_eq!(
        state.current_udp_verdict(binding, stale_at - second),
        Some(true)
    );
    assert_eq!(state.current_udp_verdict(binding, stale_at), None);

    state.record_udp_check_inconclusive("first inconclusive result");
    assert_eq!(
        state.current_udp_verdict(binding, completed_at + second),
        Some(true)
    );
    state.record_udp_check_inconclusive("second inconclusive result");
    assert_eq!(
        state.current_udp_verdict(binding, completed_at + second),
        None
    );
    assert!(state.udp_verified);
}

#[test]
fn udp_round_two_stays_open_for_a_consistently_open_node() {
    // Regression: `udp_verified` is a sticky cross-round flag. If `begin_udp_check`
    // does not reset it, the driver's result-wait loop (which breaks as soon as
    // `udp_verified` is true) short-circuits round 2 before any reply is recorded,
    // and `finish_udp_check` then finalizes the stale round as firewalled. This
    // asserts an open node stays open across two consecutive rounds.
    let mut state = KadFirewallState::default();
    let helper = "203.0.113.30".parse().unwrap();

    // Round 1: an open node gets a matching reply and verifies open.
    let r1_start = datetime!(2026-03-22 22:40:00 UTC);
    let r1_reply = datetime!(2026-03-22 22:40:05 UTC);
    assert!(begin_test_round(&mut state, [helper], [41000], r1_start));
    assert!(matches!(
        state.record_firewall_udp_packet(helper, 0, 41000, r1_reply),
        FirewallUdpPacketOutcome::Open(_)
    ));
    assert!(state.udp_open);
    assert!(state.udp_verified);
    assert!(!state.is_udp_firewalled());

    // Round 2 begins: the public verdict stays verified-open for MFC parity, but
    // the active-round flag lets the driver wait without short-circuiting.
    let r2_start = datetime!(2026-03-22 22:41:00 UTC);
    assert!(begin_test_round(&mut state, [helper], [41000], r2_start));
    assert!(state.udp_verified);
    assert!(state.udp_open);
    assert!(state.udp_check_in_progress());

    // The helper's reply arrives within the round and is recorded as open.
    let r2_reply = datetime!(2026-03-22 22:41:05 UTC);
    match state.record_firewall_udp_packet(helper, 0, 41000, r2_reply) {
        FirewallUdpPacketOutcome::Open(summary) => {
            assert!(summary.open);
            assert_eq!(summary.helpers_succeeded, 1);
        }
        other => panic!("expected round 2 open result, got {other:?}"),
    }
    assert!(state.udp_open);
    assert!(state.udp_verified);
    assert!(!state.udp_check_in_progress());
    assert!(!state.is_udp_firewalled());
}

#[test]
fn udp_round_remote_errors_preserve_previous_verified_open_verdict() {
    // MFC's Process_KADEMLIA2_FIREWALLUDP treats remote-error and wrong-port
    // replies as cancelled tests, not completed negative votes.
    let mut state = KadFirewallState::default();
    let helper_a = "203.0.113.31".parse().unwrap();
    let helper_b = "203.0.113.32".parse().unwrap();

    let r1_start = datetime!(2026-03-22 22:42:00 UTC);
    let r1_reply = datetime!(2026-03-22 22:42:05 UTC);
    assert!(begin_test_round(&mut state, [helper_a], [41000], r1_start));
    assert!(matches!(
        state.record_firewall_udp_packet(helper_a, 0, 41000, r1_reply),
        FirewallUdpPacketOutcome::Open(_)
    ));
    assert!(state.udp_open);

    // Round 2: one remote error and one wrong-port report, then timeout -> no
    // closed verdict because both helper outcomes are cancelled.
    let r2_start = datetime!(2026-03-22 22:43:00 UTC);
    let r2_done = datetime!(2026-03-22 22:43:30 UTC);
    assert!(begin_test_round(
        &mut state,
        [helper_a, helper_b],
        [41000],
        r2_start
    ));
    let _ = state.record_firewall_udp_packet(helper_a, 1, 41000, r2_done);
    let _ = state.record_firewall_udp_packet(helper_b, 0, 42000, r2_done);

    assert!(state.finish_udp_check(r2_done).is_none());
    assert!(state.udp_open);
    assert!(state.udp_verified);
    assert!(!state.udp_check_in_progress());
    assert!(!state.is_udp_firewalled());
}

#[test]
fn udp_round_timeout_preserves_previous_verified_open_verdict_without_replies() {
    // MFC does not let ordinary no-answer timeouts overturn a prior successful
    // UDP-open result; only explicit failed helper results should do that.
    let mut state = KadFirewallState::default();
    let helper = "203.0.113.33".parse().unwrap();

    let r1_start = datetime!(2026-03-22 22:44:00 UTC);
    let r1_reply = datetime!(2026-03-22 22:44:05 UTC);
    assert!(begin_test_round(&mut state, [helper], [41000], r1_start));
    assert!(matches!(
        state.record_firewall_udp_packet(helper, 0, 41000, r1_reply),
        FirewallUdpPacketOutcome::Open(_)
    ));
    assert!(state.udp_open);
    assert!(state.udp_verified);

    let r2_start = datetime!(2026-03-22 22:45:00 UTC);
    let r2_done = datetime!(2026-03-22 22:45:30 UTC);
    assert!(begin_test_round(&mut state, [helper], [41000], r2_start));

    assert!(state.finish_udp_check(r2_done).is_none());
    assert!(state.udp_open);
    assert!(state.udp_verified);
    assert!(!state.udp_check_in_progress());
    assert!(!state.is_udp_firewalled());
    assert_eq!(
        state.last_error.as_deref(),
        Some("UDP firewall-check timed out without enough helper replies")
    );
}

#[test]
fn udp_round_request_failure_plus_one_negative_preserves_previous_verified_open_verdict() {
    // Live parity: a helper setup failure is equivalent to a cancelled test in
    // MFC and must not combine with one negative reply to form a closed verdict.
    let mut state = KadFirewallState::default();
    let helper_a = "203.0.113.34".parse().unwrap();
    let helper_b = "203.0.113.35".parse().unwrap();

    let r1_start = datetime!(2026-03-22 22:46:00 UTC);
    let r1_reply = datetime!(2026-03-22 22:46:05 UTC);
    assert!(begin_test_round(&mut state, [helper_a], [41000], r1_start));
    assert!(matches!(
        state.record_firewall_udp_packet(helper_a, 0, 41000, r1_reply),
        FirewallUdpPacketOutcome::Open(_)
    ));

    let r2_start = datetime!(2026-03-22 22:47:00 UTC);
    let r2_done = datetime!(2026-03-22 22:47:30 UTC);
    assert!(begin_test_round(
        &mut state,
        [helper_a, helper_b],
        [41000],
        r2_start
    ));
    let _ = state.record_firewall_udp_packet(helper_a, 1, 41000, r2_done);
    state.record_helper_request_failed(helper_b, "connect failed");

    assert!(state.finish_udp_check(r2_done).is_none());
    assert!(state.udp_open);
    assert!(state.udp_verified);
    assert!(!state.udp_check_in_progress());
    assert!(!state.is_udp_firewalled());
}

#[test]
fn udp_verification_expires_after_two_inconclusive_rounds() {
    let mut state = KadFirewallState::default();
    let helper = "203.0.113.36".parse().unwrap();
    let verified_at = datetime!(2026-03-22 22:48:00 UTC);
    assert!(begin_test_round(&mut state, [helper], [41000], verified_at));
    assert!(matches!(
        state.record_firewall_udp_packet(helper, 0, 41000, verified_at),
        FirewallUdpPacketOutcome::Open(_)
    ));

    let first_check = verified_at + SignedDuration::minutes(1);
    assert!(begin_test_round(&mut state, [helper], [41000], first_check));
    assert!(state.finish_udp_check(first_check).is_none());
    assert!(!state.expire_udp_verification_if_stale(first_check));
    assert!(state.udp_verified);

    let second_check = verified_at + SignedDuration::minutes(2);
    assert!(begin_test_round(
        &mut state,
        [helper],
        [41000],
        second_check
    ));
    assert!(state.finish_udp_check(second_check).is_none());
    assert!(state.expire_udp_verification_if_stale(second_check));
    assert!(!state.udp_verified);
    assert!(state.udp_open);
    assert_eq!(
        state.last_error.as_deref(),
        Some("Kad UDP verification expired after repeated inconclusive checks")
    );
}

#[test]
fn udp_verification_expires_at_absolute_age_limit() {
    let mut state = KadFirewallState::default();
    let helper = "203.0.113.37".parse().unwrap();
    let verified_at = datetime!(2026-03-22 22:50:00 UTC);
    assert!(begin_test_round(&mut state, [helper], [41000], verified_at));
    assert!(matches!(
        state.record_firewall_udp_packet(helper, 0, 41000, verified_at),
        FirewallUdpPacketOutcome::Open(_)
    ));

    assert!(!state.expire_udp_verification_if_stale(
        verified_at + SignedDuration::hours(2) + SignedDuration::minutes(6)
            - SignedDuration::seconds(1)
    ));
    assert!(state.udp_verified);
    assert!(state.expire_udp_verification_if_stale(
        verified_at + SignedDuration::hours(2) + SignedDuration::minutes(6)
    ));
    assert!(!state.udp_verified);
}

#[test]
fn is_udp_firewalled_assumes_open_until_verified_closed() {
    // Mirrors IsFirewalledUDP(true): unknown/unverified -> open (false).
    let mut state = KadFirewallState::default();
    assert!(!state.is_udp_firewalled());

    // Verified open stays not-firewalled.
    state.udp_verified = true;
    state.udp_open = true;
    assert!(!state.is_udp_firewalled());

    // Only a verified-closed result reports firewalled.
    state.udp_open = false;
    assert!(state.is_udp_firewalled());

    // An unverified closed state is still treated as open.
    state.udp_verified = false;
    assert!(!state.is_udp_firewalled());
}

#[test]
fn udp_round_times_out_as_firewalled_after_completed_failed_tests() {
    let mut state = KadFirewallState::default();
    let helper_a = "203.0.113.10".parse().unwrap();
    let helper_b = "203.0.113.11".parse().unwrap();
    let started_at = datetime!(2026-03-22 22:31:00 UTC);
    let completed_at = datetime!(2026-03-22 22:31:20 UTC);

    assert!(begin_test_round(
        &mut state,
        [helper_a, helper_b],
        [41000],
        started_at
    ));
    state.record_udp_check_request_sent(helper_a);
    state.record_udp_check_request_sent(helper_b);
    state.record_helper_test_failed(helper_a, "helper disconnected during UDP probe");
    state.record_helper_test_failed(helper_b, "helper disconnected during UDP probe");
    let summary = state.finish_udp_check(completed_at).expect("summary");

    assert!(!summary.open);
    assert!(!state.udp_open);
    assert!(state.udp_verified);
    assert_eq!(summary.helpers_failed, 2);
}

#[test]
fn udp_recovery_requires_two_distinct_testers_and_keeps_the_internal_port_preference() {
    let started_at = datetime!(2026-03-22 22:32:00 UTC);
    let mut state = verified_closed_state(started_at - SignedDuration::minutes(1));
    let first = "203.0.113.20".parse().unwrap();
    let second = "203.0.113.21".parse().unwrap();
    let unarmed = "203.0.113.22".parse().unwrap();
    let binding = (Some("192.0.2.10".parse().unwrap()), 1);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    assert!(state.begin_udp_check_for_binding(
        [first],
        [41000, 53000],
        started_at,
        binding,
        deadline
    ));

    assert_eq!(
        state.record_firewall_udp_packet(first, 0, 53000, started_at),
        FirewallUdpPacketOutcome::Recorded
    );
    assert_eq!(
        state.record_firewall_udp_packet(first, 0, 53000, started_at),
        FirewallUdpPacketOutcome::Ignored
    );
    assert_eq!(
        state.record_firewall_udp_packet(first, 0, 41000, started_at),
        FirewallUdpPacketOutcome::Recorded
    );
    assert_eq!(
        state.record_firewall_udp_packet(unarmed, 0, 41000, started_at),
        FirewallUdpPacketOutcome::Ignored
    );
    assert!(state.is_udp_firewalled());
    assert_eq!(state.last_udp_check_succeeded_at, None);
    assert!(
        state
            .current_udp_peer_verification(binding, started_at)
            .is_none()
    );
    assert!(state.udp_check_needs_helper());
    assert!(state.add_udp_check_helper(second));
    assert!(!state.add_udp_check_helper(unarmed));

    let outcome = state.record_firewall_udp_packet(second, 0, 53000, started_at);
    let FirewallUdpPacketOutcome::Open(summary) = outcome else {
        panic!("expected confirmed UDP recovery, got {outcome:?}");
    };
    assert_eq!(summary.helpers_succeeded, 2);
    assert_eq!(summary.external_udp_port, None);
    assert_eq!(summary.verified_udp_port, Some(41000));
    assert!(!state.is_udp_firewalled());
    assert_eq!(
        state
            .current_udp_peer_verification(binding, started_at)
            .unwrap()
            .external_address
            .port(),
        41000
    );
}

#[test]
fn udp_recovery_does_not_open_at_timeout_with_one_vote() {
    let started_at = datetime!(2026-03-22 22:32:00 UTC);
    let first = "203.0.113.20".parse().unwrap();
    let second = "203.0.113.21".parse().unwrap();
    for explicit_failure in [false, true] {
        let mut state = verified_closed_state(started_at - SignedDuration::minutes(1));
        assert!(begin_test_round(
            &mut state,
            [first, second],
            [41000],
            started_at
        ));
        assert_eq!(
            state.record_firewall_udp_packet(first, 0, 41000, started_at),
            FirewallUdpPacketOutcome::Recorded
        );
        state.record_udp_check_request_sent(second);
        if explicit_failure {
            state.record_helper_test_failed(second, "helper disconnected during UDP probe");
        }
        let completed_at = started_at + SignedDuration::seconds(30);
        let verdict = state.finish_udp_check(completed_at);
        if explicit_failure {
            let verdict = verdict.unwrap();
            assert!(!verdict.open);
            assert_eq!((verdict.helpers_succeeded, verdict.helpers_failed), (1, 1));
        } else {
            assert!(verdict.is_none());
        }
        assert!(!state.udp_check_in_progress());
        assert!(state.is_udp_firewalled());
        assert_eq!(
            state.record_firewall_udp_packet(second, 0, 41000, completed_at),
            FirewallUdpPacketOutcome::Ignored
        );
    }
}

#[test]
fn udp_recovery_rejects_previous_round_and_late_votes_after_verdict_expiry() {
    let started_at = datetime!(2026-03-22 22:32:00 UTC);
    let mut state = verified_closed_state(started_at - SignedDuration::hours(3));
    assert!(state.expire_udp_verification_if_stale(started_at));
    let first = "203.0.113.20".parse().unwrap();
    let second = "203.0.113.21".parse().unwrap();
    let binding = (Some("192.0.2.10".parse().unwrap()), 1);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    assert!(state.begin_udp_check_for_binding([first], [41000], started_at, binding, deadline));
    assert_eq!(
        state.record_firewall_udp_packet(first, 0, 41000, started_at),
        FirewallUdpPacketOutcome::Recorded
    );
    assert!(state.finish_udp_check(started_at).is_none());

    assert!(state.begin_udp_check_for_binding([second], [41000], started_at, binding, deadline));
    assert_eq!(
        state.record_firewall_udp_packet(first, 0, 41000, started_at),
        FirewallUdpPacketOutcome::Ignored
    );
    assert_eq!(
        state.record_firewall_udp_packet(second, 0, 41000, started_at),
        FirewallUdpPacketOutcome::Recorded
    );
    // Expire the receive window independently of the wall clock used for evidence.
    assert!(state.add_udp_check_helper(first));
    state.active_round.as_mut().unwrap().deadline = tokio::time::Instant::now();
    assert_eq!(
        state.record_firewall_udp_packet(first, 0, 41000, started_at),
        FirewallUdpPacketOutcome::Ignored
    );
    assert!(state.finish_udp_check(started_at).is_none());
    assert!(!state.udp_open);
    assert!(!state.udp_verified);
}

#[test]
fn udp_round_prefers_a_timely_internal_port_after_external_success() {
    let mut state = KadFirewallState::default();
    let helper_a = "203.0.113.20".parse().unwrap();
    let helper_b = "203.0.113.21".parse().unwrap();
    let started_at = datetime!(2026-03-22 22:33:00 UTC);
    let observed_at = datetime!(2026-03-22 22:33:05 UTC);

    assert!(begin_test_round(
        &mut state,
        [helper_a, helper_b],
        [41000, 53000],
        started_at
    ));
    state.record_udp_check_request_sent(helper_a);
    state.record_udp_check_request_sent(helper_b);
    state.record_helper_test_failed(helper_a, "helper disconnected after write");
    state.record_helper_test_failed(helper_b, "helper disconnected after write");
    match state.record_firewall_udp_packet(helper_a, 0, 53000, observed_at) {
        FirewallUdpPacketOutcome::Open(summary) => {
            assert!(summary.open);
            assert_eq!(summary.external_udp_port, Some(53000));
        }
        other => panic!("expected open discovery result, got {other:?}"),
    }
    assert!(state.udp_open);
    assert!(state.udp_verified);
    assert!(matches!(
        state.record_firewall_udp_packet(
            helper_b,
            0,
            41000,
            observed_at + SignedDuration::seconds(10)
        ),
        FirewallUdpPacketOutcome::Ignored
    ));
    assert!(matches!(
        state.record_firewall_udp_packet(
            helper_b, 0, 41000, observed_at + SignedDuration::seconds(1)
        ),
        FirewallUdpPacketOutcome::Open(summary) if summary.external_udp_port.is_none()
    ));
}

#[test]
fn udp_round_does_not_trust_a_single_off_list_port() {
    let mut state = KadFirewallState::default();
    let helper_a = "203.0.113.22".parse().unwrap();
    let helper_b = "203.0.113.23".parse().unwrap();
    let started_at = datetime!(2026-03-22 22:34:00 UTC);
    let completed_at = datetime!(2026-03-22 22:34:20 UTC);

    assert!(begin_test_round(
        &mut state,
        [helper_a, helper_b],
        [41000],
        started_at
    ));
    // Only PONG reporters can establish an external candidate.
    let _ = state.record_firewall_udp_packet(helper_a, 0, 53000, completed_at);
    let _ = state.record_firewall_udp_packet(helper_b, 0, 53000, completed_at);
    let summary = state.finish_udp_check(completed_at);

    assert!(summary.is_none());
    assert!(!state.udp_verified);
    assert!(!state.is_udp_firewalled());
}

#[test]
fn udp_round_stays_unverified_when_no_tcp_request_can_be_sent() {
    let mut state = KadFirewallState::default();
    let helper = "203.0.113.12".parse().unwrap();
    let started_at = datetime!(2026-03-22 22:32:00 UTC);

    assert!(begin_test_round(&mut state, [helper], [41000], started_at));
    state.record_helper_request_failed(helper, "connect failed");

    assert!(state.finish_udp_check(started_at).is_none());
    assert!(!state.udp_verified);
    assert_eq!(
        state.last_error.as_deref(),
        Some("all UDP firewall-check TCP requests failed")
    );
}

#[test]
fn udp_round_needs_two_post_request_disconnects_to_verify_closed() {
    let mut state = KadFirewallState::default();
    let disconnected = "203.0.113.24".parse().unwrap();
    let silent = "203.0.113.25".parse().unwrap();
    let started_at = datetime!(2026-03-22 22:35:00 UTC);

    assert!(begin_test_round(
        &mut state,
        [disconnected, silent],
        [41000],
        started_at
    ));
    state.record_helper_test_failed(silent, "disconnect before successful request");
    state.record_udp_check_request_sent(silent);
    state.record_udp_check_request_sent(disconnected);
    state.record_helper_test_failed(disconnected, "disconnect after successful request");

    assert!(state.finish_udp_check(started_at).is_none());
    assert!(!state.udp_verified);
}

#[test]
fn external_port_discovery_resolves_after_two_matching_reporters() {
    let mut state = KadFirewallState::default();
    let started_at = datetime!(2026-04-03 02:00:00 UTC);
    let observed_at = datetime!(2026-04-03 02:00:02 UTC);

    state.begin_external_port_discovery(started_at);
    assert_eq!(
        state.record_external_port_candidate("203.0.113.10".parse().unwrap(), 52123, observed_at),
        ExternalPortDiscoveryOutcome::Recorded
    );
    assert_eq!(
        state.record_external_port_candidate("203.0.113.11".parse().unwrap(), 52123, observed_at),
        ExternalPortDiscoveryOutcome::Resolved(52123)
    );
    assert_eq!(state.external_udp_port_for_request(), 52123);
    assert!(!state.needs_external_port_discovery());
}

#[test]
fn external_port_discovery_marks_inconsistent_reports_unreliable() {
    let mut state = KadFirewallState::default();
    let started_at = datetime!(2026-04-03 02:01:00 UTC);
    let observed_at = datetime!(2026-04-03 02:01:03 UTC);

    state.begin_external_port_discovery(started_at);
    assert_eq!(
        state.record_external_port_candidate("203.0.113.10".parse().unwrap(), 52123, observed_at),
        ExternalPortDiscoveryOutcome::Recorded
    );
    assert_eq!(
        state.record_external_port_candidate("203.0.113.11".parse().unwrap(), 52124, observed_at),
        ExternalPortDiscoveryOutcome::Recorded
    );
    assert_eq!(
        state.record_external_port_candidate("203.0.113.12".parse().unwrap(), 52125, observed_at),
        ExternalPortDiscoveryOutcome::Unreliable
    );
    assert_eq!(state.external_udp_port_for_request(), 0);
    assert!(!state.needs_external_port_discovery());
}

#[test]
fn tcp_firewall_recheck_tracks_up_to_four_helper_responses() {
    let mut state = KadFirewallState::default();
    let started_at = datetime!(2026-04-02 23:00:00 UTC);

    state.refresh_tcp_recheck(true, started_at);
    assert!(state.tcp_recheck_active);

    let helpers = [
        "203.0.113.10".parse().unwrap(),
        "203.0.113.11".parse().unwrap(),
        "203.0.113.12".parse().unwrap(),
        "203.0.113.13".parse().unwrap(),
        "203.0.113.14".parse().unwrap(),
    ];

    for helper in helpers.iter().take(4) {
        assert!(state.try_begin_tcp_firewall_probe(*helper, started_at));
    }
    assert!(!state.try_begin_tcp_firewall_probe(helpers[4], started_at));

    for (index, helper) in helpers.iter().take(4).enumerate() {
        let outcome = state.record_firewalled_response(
            *helper,
            "198.51.100.44".parse().unwrap(),
            started_at + SignedDuration::seconds(index as i64 + 1),
        );
        if index < 3 {
            assert_eq!(outcome, FirewalledResponseOutcome::Recorded);
            assert!(state.tcp_recheck_active);
        } else {
            assert_eq!(outcome, FirewalledResponseOutcome::Completed);
            assert!(state.tcp_recheck_active);
        }
    }

    assert_eq!(
        state.last_reported_external_ip.as_deref(),
        Some("198.51.100.44")
    );
}

#[test]
fn tcp_firewall_recheck_ignores_untracked_responses() {
    let mut state = KadFirewallState::default();
    let started_at = datetime!(2026-04-02 23:05:00 UTC);
    state.refresh_tcp_recheck(true, started_at);

    let outcome = state.record_firewalled_response(
        "203.0.113.99".parse().unwrap(),
        "198.51.100.99".parse().unwrap(),
        started_at,
    );

    assert_eq!(outcome, FirewalledResponseOutcome::Ignored);
    assert!(state.tcp_recheck_active);
}

#[test]
fn tcp_verdict_unknown_before_any_recheck() {
    let state = KadFirewallState::default();
    assert_eq!(state.tcp_firewalled(), None);
}

#[test]
fn tcp_recheck_settles_open_after_two_open_acks() {
    let mut state = KadFirewallState::default();
    let now = datetime!(2026-04-03 10:00:00 UTC);
    let helper_a: std::net::IpAddr = "203.0.113.20".parse().unwrap();
    let helper_b: std::net::IpAddr = "203.0.113.21".parse().unwrap();

    state.begin_tcp_recheck(now);
    assert!(state.tcp_recheck_in_progress());
    // Probed helpers are accepted as firewall-check responders.
    assert!(state.try_begin_tcp_firewall_probe(helper_a, now));
    assert!(state.try_begin_tcp_firewall_probe(helper_b, now));

    // First open ack: not enough yet (threshold is 2), verdict still unknown.
    assert!(state.record_tcp_open_ack(helper_a, tokio::time::Instant::now(), now));
    assert_eq!(state.tcp_firewalled(), None);
    assert!(!state.record_tcp_open_ack(helper_a, tokio::time::Instant::now(), now));
    // Second open ack: settles "open" (not firewalled) immediately.
    assert!(state.record_tcp_open_ack(helper_b, tokio::time::Instant::now(), now));
    assert_eq!(state.tcp_firewalled(), Some(false));
    assert!(!state.tcp_recheck_in_progress());
    assert!(!state.record_tcp_open_ack(helper_b, tokio::time::Instant::now(), now));
}

#[test]
fn tcp_recheck_keeps_callback_slots_after_the_udp_reports_finish() {
    use std::net::IpAddr;

    let mut state = KadFirewallState::default();
    let now = datetime!(2026-04-03 10:00:00 UTC);
    let failed: IpAddr = "192.0.2.5".parse().unwrap();
    state.begin_tcp_recheck(now);
    assert!(state.try_begin_tcp_firewall_probe(failed, now));
    state.record_tcp_firewall_probe_failed(failed, "send failed");
    assert!(!state.record_tcp_open_ack(failed, tokio::time::Instant::now(), now));
    let helpers = [20, 21, 22, 23].map(|last| IpAddr::from([203, 0, 113, last]));
    let reported: IpAddr = "198.51.100.44".parse().unwrap();
    for ip in helpers {
        assert!(state.try_begin_tcp_firewall_probe(ip, now));
        assert_ne!(
            state.record_firewalled_response(ip, reported, now),
            FirewalledResponseOutcome::Ignored
        );
    }
    assert!(state.tcp_recheck_in_progress());
    assert_eq!(state.tcp_firewalled(), None);
    assert!(state.record_tcp_open_ack(helpers[0], tokio::time::Instant::now(), now));
    assert!(state.record_tcp_open_ack(helpers[1], tokio::time::Instant::now(), now));
    assert_eq!(state.tcp_firewalled(), Some(false));

    state.begin_tcp_recheck(now);
    assert!(!state.record_tcp_open_ack(helpers[0], tokio::time::Instant::now(), now));
    state.cancel_tcp_recheck();
    state.finish_tcp_recheck(now);
    assert_eq!(state.tcp_firewalled(), Some(false));
}

#[tokio::test(start_paused = true)]
async fn previously_accepted_socket_cannot_prove_a_fresh_kad_firewall_check() {
    use tokio::time::{Duration, Instant, advance};

    let mut state = KadFirewallState::default();
    let now = datetime!(2026-04-03 10:06:00 UTC);
    let ip = "203.0.113.21".parse().unwrap();
    let held = Instant::now();
    advance(Duration::from_secs(1)).await;
    state.begin_tcp_recheck(now);
    assert!(state.try_begin_tcp_firewall_probe(ip, now));
    let fresh = Instant::now();
    assert!(!state.record_tcp_open_ack(ip, held, now));
    assert_eq!(state.tcp_open_acks, 0);
    assert!(state.record_tcp_open_ack(ip, fresh, now));
    assert!(!state.record_tcp_open_ack(ip, fresh, now));
    advance(Duration::from_secs(1)).await;
    state.cancel_tcp_recheck();
    state.begin_tcp_recheck(now);
    assert!(state.try_begin_tcp_firewall_probe(ip, now));
    assert!(!state.record_tcp_open_ack(ip, fresh, now));
    assert!(state.record_tcp_open_ack(ip, Instant::now(), now));
}

#[test]
fn tcp_open_ack_rejected_from_unprobed_ip() {
    let mut state = KadFirewallState::default();
    let now = datetime!(2026-04-03 10:05:00 UTC);
    state.begin_tcp_recheck(now);
    // We never probed this IP, so its ack must not count (oracle
    // IsKadFirewallCheckIP guard).
    assert!(!state.record_tcp_open_ack(
        "203.0.113.99".parse().unwrap(),
        tokio::time::Instant::now(),
        now
    ));
    assert_eq!(state.tcp_firewalled(), None);
}

#[test]
fn tcp_firewall_check_ip_expires_after_ttl() {
    let mut state = KadFirewallState::default();
    let probed_at = datetime!(2026-04-03 10:10:00 UTC);
    let ip: std::net::IpAddr = "203.0.113.30".parse().unwrap();
    state.add_tcp_firewall_check_ip(ip, probed_at);
    assert!(state.is_tcp_firewall_check_ip(ip, probed_at + SignedDuration::seconds(179)));
    // Past the 180s window the IP is no longer an accepted responder.
    assert!(!state.is_tcp_firewall_check_ip(ip, probed_at + SignedDuration::seconds(181)));
}

#[test]
fn tcp_recheck_finalizes_firewalled_without_open_acks() {
    let mut state = KadFirewallState::default();
    let now = datetime!(2026-04-03 10:15:00 UTC);
    state.begin_tcp_recheck(now);
    // No open acks arrive; finalizing the round yields a firewalled verdict.
    state.finish_tcp_recheck(now + SignedDuration::seconds(30));
    assert_eq!(state.tcp_firewalled(), Some(true));
    assert!(!state.tcp_recheck_in_progress());
}

#[test]
fn tcp_recheck_reports_last_state_while_in_flight() {
    let mut state = KadFirewallState::default();
    let t0 = datetime!(2026-04-03 10:20:00 UTC);
    let helper_a: std::net::IpAddr = "203.0.113.40".parse().unwrap();
    let helper_b: std::net::IpAddr = "203.0.113.41".parse().unwrap();

    // First recheck converges open.
    state.begin_tcp_recheck(t0);
    assert!(state.try_begin_tcp_firewall_probe(helper_a, t0));
    assert!(state.try_begin_tcp_firewall_probe(helper_b, t0));
    state.record_tcp_open_ack(helper_a, tokio::time::Instant::now(), t0);
    state.record_tcp_open_ack(helper_b, tokio::time::Instant::now(), t0);
    assert_eq!(state.tcp_firewalled(), Some(false));

    // A new recheck snapshots the prior (open) state and reports it while in
    // flight, rather than flapping to an unknown/firewalled value mid-check.
    let t1 = t0 + SignedDuration::minutes(20);
    state.begin_tcp_recheck(t1);
    assert!(state.tcp_recheck_in_progress());
    assert_eq!(state.tcp_firewalled(), Some(false));
}

#[cfg(feature = "packet-diagnostics")]
#[test]
fn buddy_relay_fixture_prepares_only_reachability_state() {
    let mut state = KadFirewallState::default();
    let prepared_at = datetime!(2026-11-02 12:00:00 UTC);
    state.begin_tcp_recheck(prepared_at - SignedDuration::seconds(1));
    begin_test_round(
        &mut state,
        ["203.0.113.20".parse().unwrap()],
        [41000],
        prepared_at - SignedDuration::seconds(1),
    );

    let ip = Some("198.51.100.14".parse().unwrap());
    let binding = (ip, 42);
    state.prepare_buddy_relay_fixture(binding, prepared_at);

    assert!(!state.udp_check_in_progress());
    assert_eq!(state.current_udp_verdict(binding, prepared_at), Some(true));
    assert!(
        state
            .current_udp_peer_verification(binding, prepared_at)
            .is_none()
    );
    assert_eq!(state.current_udp_verdict((None, 0), prepared_at), None);
    assert_eq!(state.current_udp_verdict((None, 42), prepared_at), None);
    assert_eq!(state.current_udp_verdict((ip, 43), prepared_at), None);

    assert_eq!(state.tcp_firewalled(), Some(false));
    assert!(!state.tcp_recheck_in_progress());
    assert!(state.udp_verified);
    assert!(state.udp_open);
    assert_eq!(state.last_udp_check_succeeded_at, Some(prepared_at));
    assert_eq!(state.last_tcp_check_completed_at, Some(prepared_at));
    assert!(state.last_error.is_none());
}
