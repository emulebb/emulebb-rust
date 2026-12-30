use super::*;

fn lot(count: usize) -> PublishDemand {
    PublishDemand {
        eligible: count,
        source_first: count,
        keyword_eligible: count,
        keyword_first: count,
        complete: true,
        ..Default::default()
    }
}

fn network() -> Network {
    Network {
        contacts: 4096,
        fanout: 10,
        pool: Limits::for_host(Some((8, 4096 * MIB))).searches(),
        upload_limit: 6_348_800,
        upload_rate: 0,
        traffic: Traffic::default(),
    }
}

fn converge(demand: PublishDemand, link: Network) -> Capacity {
    let start = Instant::now();
    let mut capacity = Capacity::new(start);
    for round in 0..80 {
        let after = start + Duration::from_secs(round * TICK);
        let rate = capacity.adjust(after, demand, link, true);
        assert!((BASE_PPS..=MAX_PPS).contains(&rate));
        assert!(capacity.budget() + reserved(link.pool) <= link.pool);
    }
    capacity
}

#[test]
fn a_small_library_and_a_one_cpu_host_keep_their_stock_limits() {
    for host in [None, Some((1, 4096 * MIB)), Some((4, 512 * MIB))] {
        let tier = Limits::for_host(host);
        assert_eq!(tier.searches(), BASE_POOL);
        let low = converge(
            lot(100_000),
            Network {
                pool: tier.searches(),
                ..network()
            },
        );
        assert!(low.coverage.capacity_limited);
        assert_eq!(
            (low.source_starts, low.keyword_starts, low.budget()),
            (1, 1, 8)
        );
    }
    for (n, link) in [
        (128, network()),
        (
            100_000,
            Network {
                contacts: 12,
                ..network()
            },
        ),
        (
            100_000,
            Network {
                upload_limit: 0,
                ..network()
            },
        ),
        (
            100_000,
            Network {
                upload_limit: 4096,
                ..network()
            },
        ),
    ] {
        let capacity = converge(lot(n), link);
        assert_eq!(capacity.coverage.publish_packets_per_second, 2);
        assert_eq!(capacity.budget(), 8);
        assert_eq!(capacity.coverage.capacity_limited, n > 128);
    }
}

#[test]
fn larger_cohorts_raise_starts_only_with_sufficient_upload_and_routing_headroom() {
    for (n, minimum) in [(20_000, 3), (50_000, 6), (100_000, 12)] {
        let capacity = converge(lot(n), network());
        assert!(capacity.source_starts >= minimum);
        assert!(capacity.keyword_starts >= 2);
        assert!(!capacity.coverage.capacity_limited);
        assert!(capacity.slots(Kind::Source) >= 2 * capacity.source_starts);
        assert_eq!(capacity.slots(Kind::Notes), 1);
        let low = converge(
            lot(n),
            Network {
                upload_limit: 480_000,
                ..network()
            },
        );
        assert!(low.coverage.capacity_limited);
        assert!(low.coverage.publish_packets_per_second <= 20);
    }
}

#[test]
fn latency_drives_slots_but_failures_destination_pressure_and_transfers_cut_the_rate() {
    let mut link = network();
    let demand = lot(100_000);
    let mut capacity = converge(demand, link);
    let start = capacity.window.start + Duration::from_secs(200);
    let rate = capacity.coverage.publish_packets_per_second;
    let initial = capacity.coverage.source_slots;
    for _ in 0..20 {
        capacity.source.observe(Duration::from_secs(14), true);
    }
    assert_eq!(capacity.adjust(start, demand, link, true), rate);
    assert!(capacity.coverage.source_slots > initial);
    let mut last = rate;
    for tick in 0..4 {
        match tick {
            0 => link.traffic.deferrals += 4,
            1 => {
                link.traffic.foreground_packets += 1;
                link.traffic.foreground_wait_ms += 300;
            }
            2 => {
                for _ in 0..3 {
                    capacity.source.observe(Duration::from_millis(1), false);
                }
            }
            _ => link.upload_rate = link.upload_limit,
        }
        let now = start + Duration::from_secs(TICK * tick);
        let next = capacity.adjust(now, demand, link, true);
        assert_eq!(next, (last / 2).max(BASE_PPS));
        assert!(capacity.coverage.capacity_limited);
        last = next;
    }
    link.upload_rate = 0;
    for tick in 4..7 {
        assert_eq!(
            capacity.adjust(start + Duration::from_secs(TICK * tick), demand, link, true),
            last
        );
    }
    assert!(capacity.adjust(start + Duration::from_secs(TICK * 7), demand, link, true) > last);
}

#[test]
fn attempts_are_distinct_per_lane_and_late_acks_do_not_credit_the_next_window() {
    let now = Instant::now();
    let hash = Ed2kHash([23; 16]);
    let mut capacity = Capacity::new(now);
    for _ in 0..5 {
        capacity.admitted(Kind::Source, hash);
        capacity.admitted(Kind::Keyword, hash);
        capacity.completed(Kind::Source, &[hash.to_string()], now, true);
        capacity.completed(Kind::Keyword, &[hash.to_string()], now, false);
    }
    let sample = capacity.snapshot();
    assert_eq!((sample.attempted_files, sample.acknowledged_files), (1, 1));
    assert_eq!(
        (
            sample.attempted_keyword_files,
            sample.acknowledged_keyword_files
        ),
        (1, 0)
    );
    capacity.adjust(
        now + Duration::from_secs(SOURCE_SECONDS as u64),
        lot(1),
        network(),
        false,
    );
    capacity.completed(Kind::Source, &[hash.to_string()], now, true);
    assert_eq!(capacity.snapshot().acknowledged_files, 0);
    assert_eq!(capacity.snapshot().attempted_files, 0);
}
