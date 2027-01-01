use super::{Clock, GatewayEpochs, MAX_GATEWAYS};
use crate::ProtocolVersion::{NatPmpV0, PcpV1, PcpV2};
use std::{net::Ipv4Addr, time::Duration};

const IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn later(start: Clock, monotonic: u64, wall: u64) -> Clock {
    Clock {
        instant: start.instant + Duration::from_secs(monotonic),
        wall: start.wall + Duration::from_secs(wall),
    }
}

#[test]
fn pcp_checks_signed_drift_against_each_previous_reply() {
    let start = Clock::now();
    for (seconds, delta, reset) in [
        (0, -1, false),
        (0, -2, true),
        (16, 13, false),
        (16, 12, true),
        (13, 16, false),
        (12, 16, true),
    ] {
        let mut tracker = GatewayEpochs::default();
        assert!(!tracker.observe(IP, PcpV2, 100, start).unwrap());
        assert_eq!(
            tracker
                .observe(
                    IP,
                    PcpV2,
                    (100_i32 + delta) as u32,
                    later(start, seconds, seconds)
                )
                .unwrap(),
            reset
        );
        assert_eq!(tracker.generation(IP), u64::from(reset));
    }

    let mut tracker = GatewayEpochs::default();
    assert!(!tracker.observe(IP, PcpV1, 10000, start).unwrap());
    assert!(
        !tracker
            .observe(IP, PcpV1, 10060, later(start, 60, 60))
            .unwrap()
    );
    assert!(
        tracker
            .observe(IP, PcpV1, 10058, later(start, 62, 62))
            .unwrap()
    );
}

#[test]
fn nat_pmp_only_resets_below_seven_eighths_minus_two() {
    let start = Clock::now();
    for (epoch, reset) in [(104, true), (105, false), (120, false), (u32::MAX, false)] {
        let mut tracker = GatewayEpochs::default();
        tracker.observe(IP, NatPmpV0, 100, start).unwrap();
        assert_eq!(
            tracker
                .observe(IP, NatPmpV0, epoch, later(start, 8, 8))
                .unwrap(),
            reset
        );
    }
}

#[test]
fn zero_is_an_epoch_and_delayed_pre_reset_packets_cannot_restore_it() {
    let start = Clock::now();
    for protocol in [NatPmpV0, PcpV2] {
        let mut tracker = GatewayEpochs::default();
        tracker.observe(IP, protocol, 900, start).unwrap();
        assert!(tracker.observe(IP, protocol, 0, start).unwrap());
        let generation = tracker.generation(IP);
        assert!(
            tracker
                .observe(IP, protocol, 901, later(start, 1, 1))
                .is_err()
        );
        assert!(
            !tracker
                .observe(IP, protocol, 2, later(start, 2, 2))
                .unwrap()
        );
        assert_eq!(tracker.generation(IP), generation);
        assert!(
            tracker
                .observe(IP, protocol, 3, later(start, 3, 25))
                .unwrap()
        );
    }
}

#[test]
fn request_deadlines_count_wait_and_suspend_and_reject_clock_rollback() {
    let start = Clock::now();
    let end = start.deadline(12, later(start, 1, 10)).unwrap();
    assert_eq!(end.instant, start.instant + Duration::from_secs(12));
    assert_eq!(end.wall, start.wall + Duration::from_secs(12));
    assert!(start.deadline(12, later(start, 1, 12)).is_err());
    assert!(start.deadline(12, later(start, 12, 10)).is_err());
    assert!(start.deadline(0, start).is_err());
    let mut tracker = GatewayEpochs::default();
    let later_wall = later(start, 0, 1);
    tracker.observe(IP, PcpV2, 0, later_wall).unwrap();
    assert!(tracker.observe(IP, PcpV2, 0, start).unwrap());
    assert!(later_wall.deadline(10, start).is_err());
}

#[test]
fn distinct_gateways_stay_independent_and_eviction_retires_old_tokens() {
    let mut tracker = GatewayEpochs::default();
    let now = Clock::now();
    let other = Ipv4Addr::new(192, 0, 2, 1);
    tracker.observe(IP, PcpV2, 42, now).unwrap();
    tracker.observe(other, PcpV2, 42, now).unwrap();
    assert!(tracker.observe(other, NatPmpV0, 42, now).unwrap());
    assert_eq!(tracker.generation(IP), 0);
    for host in 2..=MAX_GATEWAYS {
        tracker
            .observe(Ipv4Addr::new(192, 0, 2, host as u8), PcpV2, 7, now)
            .unwrap();
    }
    assert_eq!(tracker.recent.len(), MAX_GATEWAYS);
    assert_ne!(tracker.generation(IP), 0);
    tracker.observe(IP, PcpV2, 42, now).unwrap();
    assert_ne!(tracker.generation(IP), 0);
}
