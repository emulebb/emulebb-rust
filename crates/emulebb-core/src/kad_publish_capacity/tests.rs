use super::*;

#[test]
fn five_hour_refresh_does_not_accumulate_tick_work_or_replay_misses() {
    let epoch = Instant::now();
    let mut tick = epoch;
    for _ in 0..9_000 {
        tick = next_tick(tick, tick + Duration::from_millis(30));
    }
    assert_eq!(tick - epoch, Duration::from_secs(5 * 60 * 60));
    let completed = tick + Duration::from_secs(5);
    assert_eq!(
        next_tick(tick, completed),
        completed + Duration::from_secs(TICK)
    );
}

#[test]
fn low_store_fanout_still_pays_for_a_full_lookup() {
    for (fanout, packets) in [(1, 11), (4, 14), (8, 18), (10, 22)] {
        assert_eq!(estimated_packets(fanout), packets);
    }
}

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
        operator_pps: MAX_PPS,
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
fn an_idle_lane_cannot_consume_the_others_share_of_a_large_refresh() {
    let demand = lot(100_000);
    let both = converge(demand, network());
    let sources = converge(
        PublishDemand {
            keyword_first: 0,
            ..demand
        },
        network(),
    );
    let keywords = converge(
        PublishDemand {
            source_first: 0,
            ..demand
        },
        network(),
    );
    assert!(sources.source_starts >= both.source_starts);
    assert!(keywords.keyword_starts >= both.keyword_starts);
    assert_eq!((sources.keyword_starts, keywords.source_starts), (1, 1));
    assert!(keywords.keyword_starts * KEYWORD_SECONDS / TICK as usize >= demand.keyword_eligible);
    assert_eq!(
        sources.coverage.limiting_factor,
        crate::kad_publish_diagnostics::KadPublishLimit::DestinationWindow
    );
}

#[test]
fn larger_cohorts_raise_starts_only_with_sufficient_upload_and_routing_headroom() {
    for (n, minimum) in [(20_000, 3), (50_000, 6), (100_000, 9)] {
        let capacity = converge(lot(n), network());
        assert!(capacity.source_starts >= minimum);
        assert!(capacity.keyword_starts >= if n >= 50_000 { 2 } else { 1 });
        assert_eq!(capacity.coverage.capacity_limited, n == 100_000);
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
fn sustained_rate_respects_the_minute_window_and_fractional_starts() {
    let link = network();
    let start = Instant::now();
    let source_only = PublishDemand {
        keyword_eligible: 0,
        keyword_first: 0,
        ..lot(100_000)
    };
    let mut capacity = Capacity::new(start);
    let mut starts = 0;
    let mut credit = 0;
    let mut mixed = Capacity::new(start);
    let mut source_count = 0;
    let mut keyword_count = 0;
    for tick in 0..SOURCE_SECONDS / TICK as usize {
        let now = start + Duration::from_secs(tick as u64 * TICK);
        let rate = capacity.adjust(now, source_only, link, true);
        assert!(rate <= MAX_PPS);
        if rate > BASE_PPS {
            credit += rate as usize * TICK as usize;
            // Before one full operation fits, the baseline may start a
            // paced lookup. Count only whole estimated work here.
            if rate as usize * TICK as usize >= 22 {
                starts += capacity.source_starts;
            }
        }
        mixed.adjust(now, lot(100_000), Network { fanout: 8, ..link }, true);
        source_count += mixed.source_starts;
        keyword_count += mixed.keyword_starts;
    }
    assert!(starts >= source_only.eligible);
    assert!(starts * 22 <= credit);
    assert!(source_count >= 100_000);
    assert!(keyword_count * KEYWORD_SECONDS / SOURCE_SECONDS >= 100_000);
    assert_eq!(MAX_PPS, 128);
}

#[test]
fn overlapping_six_second_searches_keep_fractional_turns_available() {
    use crate::KadSharedPublishActiveCounts;

    // Keep demand saturated and model three ticks of successful service.
    // At fanout ten, two 12-start turns can still occupy 24 slots when
    // the next turn gets 11 starts. Shrinking to 33 slots loses two.
    for mixed in [false, true] {
        let mut active = KadSharedPublishActiveCounts::default();
        let start = active.capacity.window.start;
        let mut link = network();
        let mut demand = lot(100_000);
        if mixed {
            link.fanout = 8;
        } else {
            demand.keyword_eligible = 0;
            demand.keyword_first = 0;
        }
        let mut pending = [[0usize; 2]; 3];
        let mut admitted = [0usize; 2];
        for tick in 0..SOURCE_SECONDS / TICK as usize {
            let batch = &mut pending[tick % 3];
            for (lane, kind) in [Kind::Source, Kind::Keyword].into_iter().enumerate() {
                for _ in 0..std::mem::take(&mut batch[lane]) {
                    active.finished(kind);
                    let service = if kind == Kind::Source {
                        &mut active.capacity.source
                    } else {
                        &mut active.capacity.keyword
                    };
                    service.observe(Duration::from_secs(3 * TICK), true);
                }
            }
            let now = start + Duration::from_secs(tick as u64 * TICK);
            let rate = active.capacity.adjust(now, demand, link, true);
            assert!(rate <= MAX_PPS);
            assert!(active.capacity.budget() + reserved(link.pool) <= link.pool);
            let turns = [
                active.capacity.source_starts,
                active.capacity.keyword_starts.min(demand.keyword_first),
            ];
            for (lane, kind) in [Kind::Source, Kind::Keyword].into_iter().enumerate() {
                for _ in 0..turns[lane] {
                    if !active.can_start(kind) {
                        break;
                    }
                    active.started(kind);
                    batch[lane] += 1;
                    admitted[lane] += 1;
                }
            }
        }
        eprintln!(
            "kad_overlap service_s={} fanout={} mixed={mixed} source_starts={} keyword_starts={}",
            3 * TICK,
            link.fanout,
            admitted[0],
            admitted[1]
        );
        assert!(admitted[0] >= demand.eligible, "{admitted:?}");
        assert!(admitted[1] * KEYWORD_SECONDS / SOURCE_SECONDS >= demand.keyword_eligible);
    }
}

#[test]
fn slow_mixed_searches_stay_inside_each_host_pool() {
    for cpus in 1..=4 {
        let limits = Limits::for_host(Some((cpus, 4096 * MIB)));
        let link = Network {
            pool: limits.searches(),
            ..network()
        };
        let mut capacity = Capacity::default();
        capacity.source.elapsed_ms = 140_000;
        capacity.keyword.elapsed_ms = 140_000;
        for tick in 0..80 {
            let now = capacity.window.start + Duration::from_secs(tick * TICK);
            assert!(capacity.adjust(now, lot(100_000), link, true) <= limits.pps);
            assert!(capacity.slots(Kind::Source) <= limits.source);
            assert!(capacity.slots(Kind::Keyword) <= limits.keyword);
            assert!(capacity.budget() + reserved(link.pool) <= link.pool);
        }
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
fn live_operator_ceiling_cannot_be_overridden_by_a_busy_refresh() {
    let mut capacity = converge(lot(100_000), network());
    let now = capacity.window.start + Duration::from_secs(300);
    let limited = Network {
        operator_pps: 2,
        ..network()
    };
    assert_eq!(capacity.adjust(now, lot(100_000), limited, true), 2);
    assert_eq!(
        capacity.coverage.limiting_factor,
        crate::kad_publish_diagnostics::KadPublishLimit::Operator
    );
    assert_eq!(capacity.budget(), 8);
    assert_eq!(
        capacity.adjust(
            now + Duration::from_secs(TICK),
            lot(100_000),
            network(),
            true
        ),
        4
    );
}

#[test]
fn attempts_are_distinct_per_lane_and_late_acks_do_not_credit_the_next_window() {
    let now = Instant::now();
    let hash = Ed2kHash([23; 16]);
    let mut capacity = Capacity::new(now);
    for _ in 0..5 {
        capacity.admitted(Kind::Source, hash, now, false);
        capacity.admitted(Kind::Keyword, hash, now, false);
        capacity.completed(Kind::Source, &[hash.to_string()], now, now, true);
        capacity.completed(Kind::Keyword, &[hash.to_string()], now, now, false);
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
    capacity.completed(
        Kind::Source,
        &[hash.to_string()],
        now,
        now + Duration::from_secs(SOURCE_SECONDS as u64),
        true,
    );
    assert_eq!(capacity.snapshot().acknowledged_files, 0);
    assert_eq!(capacity.snapshot().attempted_files, 0);
}

#[test]
fn an_ack_needs_an_admission_in_the_same_lane_and_window() {
    let start = Instant::now();
    let mut capacity = Capacity::new(start);
    let hash = Ed2kHash([33; 16]);
    capacity.admitted(Kind::Source, hash, start, false);
    capacity.completed(Kind::Keyword, &[hash.to_string()], start, start, true);
    capacity.completed(
        Kind::Source,
        &[Ed2kHash([34; 16]).to_string()],
        start,
        start,
        true,
    );
    let observed = capacity.snapshot();
    assert_eq!(observed.acknowledged_keyword_files, 0);
    assert_eq!(observed.acknowledged_files, 0);
}

#[test]
fn publication_periods_keep_the_original_boundary_after_an_idle_gap() {
    let start = Instant::now();
    let mut capacity = Capacity::new(start);
    let period = Duration::from_secs(SOURCE_SECONDS as u64);
    capacity.pause(
        start + period * 3 + Duration::from_secs(7),
        BASE_PPS,
        lot(1),
    );
    assert_eq!(capacity.snapshot().window_seconds, 7);
    capacity.adjust(start + period * 4, lot(1), network(), false);
    assert_eq!(capacity.snapshot().window_seconds, 0);
}

#[test]
fn a_keyword_hash_stays_with_its_first_term_cohort_through_retries() {
    use crate::kad_publish_schedule::KadPublishSchedule;
    use emulebb_metadata::{
        MetadataKadOutboundKeyword, MetadataKadOutboundPublish, MetadataKadOutboundPublishKey,
    };

    let start = Instant::now();
    let mut schedule = KadPublishSchedule::new();
    let hash = Ed2kHash([11; 16]);
    let second = Ed2kHash([12; 16]);
    let file = hash.to_string();
    let wall = 1_700_000_000;
    for key in [
        MetadataKadOutboundPublishKey::Source,
        MetadataKadOutboundPublishKey::Keyword(MetadataKadOutboundKeyword::new("archive").unwrap()),
    ] {
        schedule.hydrate_published(
            MetadataKadOutboundPublish {
                file_hash: file.clone(),
                key,
                published_at_s: wall - 90_000,
                source_route: None,
            },
            wall,
            start,
        );
    }
    assert!(schedule.has_source_clock(&file));
    assert!(schedule.has_keyword_clock(&file, "archive"));
    assert!(!schedule.has_keyword_clock(&file, "garden"));
    let mut window = Window::new(start);
    window.admit(Kind::Source, hash, schedule.has_source_clock(&file));
    window.admit(
        Kind::Keyword,
        hash,
        schedule.has_keyword_clock(&file, "garden"),
    );
    window.admit(
        Kind::Keyword,
        hash,
        schedule.has_keyword_clock(&file, "archive"),
    );
    window.admit(Kind::Keyword, second, true);
    window.admit(Kind::Keyword, second, false);
    for _ in 0..2 {
        window.acknowledge(Kind::Keyword, second);
        window.acknowledge(Kind::Keyword, hash);
        window.acknowledge(Kind::Source, hash);
    }
    let closed = window
        .advance(start + Duration::from_secs(SOURCE_SECONDS as u64))
        .unwrap();
    assert_eq!(closed.counts.source.refresh_acknowledged, 1);
    let k = closed.counts.keyword;
    assert_eq!((k.attempted, k.acknowledged), (2, 2));
    assert_eq!((k.refresh_attempted, k.refresh_acknowledged), (1, 1));
    assert_eq!(window.counts.source.attempted, 0);
    assert_eq!(window.counts.keyword.acknowledged, 0);
}

#[test]
fn a_full_window_keeps_both_lanes_for_tracked_files_and_resets_truncation() {
    let start = Instant::now();
    let mut window = Window::new(start);
    for id in 0..MAX_IDENTITIES {
        window.admit(Kind::Source, Ed2kHash((id as u128).to_be_bytes()), false);
    }
    assert!(!window.counts.truncated);
    let overflow = Ed2kHash([0xff; 16]);
    window.admit(Kind::Keyword, overflow, false);
    window.acknowledge(Kind::Keyword, overflow);
    let known = Ed2kHash([0; 16]);
    window.admit(Kind::Keyword, known, true);
    window.acknowledge(Kind::Keyword, known);
    window.acknowledge(Kind::Source, known);
    let totals = window
        .advance(start + Duration::from_secs(SOURCE_SECONDS as u64))
        .unwrap()
        .counts;
    assert!(totals.truncated);
    assert_eq!(totals.source.attempted, MAX_IDENTITIES);
    assert_eq!(totals.source.acknowledged, 1);
    assert_eq!(totals.keyword.attempted, 1);
    assert_eq!(totals.keyword.refresh_acknowledged, 1);
    assert!(!window.counts.truncated);
    window.admit(Kind::Source, overflow, true);
    assert_eq!(window.counts.source.refresh_attempted, 1);
}

#[test]
fn a_completion_reaped_after_the_boundary_cannot_reopen_its_window() {
    let period = Duration::from_secs(SOURCE_SECONDS as u64);
    let prior = Instant::now();
    let now = prior + period;
    let mut capacity = Capacity::new(prior);
    let hash = Ed2kHash([7; 16]);
    capacity.admitted(Kind::Source, hash, prior, false);
    // No demand sample between dispatch and completion.
    capacity.completed(Kind::Source, &[hash.to_string()], prior, now, true);
    assert_eq!(capacity.window.start, prior + period);
    assert_eq!(capacity.snapshot().attempted_files, 0);
    assert_eq!(capacity.snapshot().acknowledged_files, 0);
    capacity.admitted(Kind::Source, hash, now, true);
    capacity.completed(Kind::Source, &[hash.to_string()], prior, now, true);
    assert_eq!(capacity.snapshot().acknowledged_files, 0);
}

#[test]
fn a_delayed_tick_logs_one_path_free_publication_record_with_exact_counts() {
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };

    #[derive(Default, Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let out = Sink::default();
    let handle = out.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_writer(move || handle.clone())
        .finish();
    let start = Instant::now();
    let mut capacity = Capacity::new(start);
    let period = Duration::from_secs(SOURCE_SECONDS as u64);
    let first = Ed2kHash([1; 16]);
    let other = Ed2kHash([2; 16]);
    capacity.admitted(Kind::Keyword, first, start, false);
    capacity.admitted(Kind::Source, first, start, true);
    capacity.completed(Kind::Source, &[first.to_string()], start, start, true);
    tracing::subscriber::with_default(subscriber, || {
        capacity.pause(start + period - Duration::from_nanos(1), BASE_PPS, lot(0));
        capacity.admitted(Kind::Source, other, start + period * 3, true);
        capacity.pause(start + period * 3, BASE_PPS, lot(0));
    });
    let event: serde_json::Value = serde_json::from_slice(&out.0.lock().unwrap()).unwrap();
    assert_eq!(event["target"], "emulebb_core::kad_publish_capacity");
    assert_eq!(event["level"], "INFO");
    assert_eq!(
        event["fields"],
        serde_json::json!({
            "message":"Kad publication window completed",
            "window_seconds":18000, "window_index":1, "skipped_windows":2, "counts_truncated":false,
            "source_attempted":1, "source_acknowledged":1,
            "source_refresh_attempted":1, "source_refresh_acknowledged":1,
            "keyword_attempted":1, "keyword_acknowledged":0,
            "keyword_refresh_attempted":0, "keyword_refresh_acknowledged":0
        })
    );
    let next = capacity.window.advance(start + period * 4).unwrap();
    assert_eq!((next.index, next.skipped), (4, 0));
    assert_eq!(next.counts.source.attempted, 1);
}
