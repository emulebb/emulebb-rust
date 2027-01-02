//! Equal-budget source scheduler samples for #388.
use super::*;
use crate::kad_publish_schedule::{KAD_SOURCE_REPUBLISH_INTERVAL, KadPublishSchedule};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};

const CATALOG_COUNT: usize = 100_000;
const COHORT_SIZE: usize = 50;
const COHORT_TICKS: [u64; 2] = [4, 16];
const INITIAL_FILES: usize = CATALOG_COUNT - COHORT_TICKS.len() * COHORT_SIZE;
const WINDOW_TICKS: u64 = 24;
const START_SECS: u64 = 8 * 60 * 60;
const WALL_EPOCH_MS: i64 = 1_700_000_000_000;
const ACK_DELAY_SECS: u64 = 6;
const FIRST_PUBLISH_PERIOD: u64 = 10;

#[derive(Clone, Copy, Debug)]
enum Sample {
    WarmBacklog,
    DueRolloverAndWrap,
}

impl Sample {
    fn old_due_at(self, index: usize) -> u64 {
        let index = index as u64;
        match self {
            Self::WarmBacklog => START_SECS - 1 - (index * 31 % 3_600),
            Self::DueRolloverAndWrap => START_SECS - 8 + (index * 31 % 48),
        }
    }

    fn starting_cursor(self) -> usize {
        match self {
            Self::WarmBacklog => 0,
            Self::DueRolloverAndWrap => INITIAL_FILES - 64,
        }
    }

    fn blocked(tick: u64) -> bool {
        // Fixed pre-selection backpressure; a blocked tick never moves the
        // current scheduler's cursor or consumes a reserved new-file slot.
        matches!(tick, 5 | 12)
    }
}

#[derive(Clone, Copy, Debug)]
enum Policy {
    Current,
    NewFileLane,
}

#[derive(Default)]
struct FirstPublicationLane {
    // The existing population starts with prior source clocks, so only newly
    // added files enter the FIFO. Each file has at most one pending entry.
    new: VecDeque<usize>,
    due: BinaryHeap<Reverse<(u64, usize)>>,
    starts_since_first: u64,
}

impl FirstPublicationLane {
    fn choose(&mut self, now: u64) -> (Option<usize>, usize) {
        let reserved = self.starts_since_first + 1 >= FIRST_PUBLISH_PERIOD;
        let mut inspected = 0;
        if reserved && let Some(file) = self.new.pop_front() {
            return (Some(file), 1);
        }
        if let Some(&Reverse((due, index))) = self.due.peek() {
            inspected += 1;
            if now >= due {
                self.due.pop();
                return (Some(index), inspected);
            }
        }
        // If no older file is eligible, spend the available start on a new one.
        let selected = self.new.pop_front();
        inspected += usize::from(selected.is_some());
        (selected, inspected)
    }
}

#[derive(Default)]
struct Measurements {
    start_slots: u64,
    inspected: usize,
    peak_inspected: usize,
    old_lateness_secs: Vec<u64>,
    old_due_at_end: usize,
    new_started_at: Vec<Option<u64>>,
}

impl Measurements {
    fn new() -> Self {
        Self {
            new_started_at: vec![None; CATALOG_COUNT - INITIAL_FILES],
            ..Self::default()
        }
    }

    fn record_start(&mut self, sample: Sample, index: usize, now: u64) {
        if index < INITIAL_FILES {
            self.old_lateness_secs
                .push(now.checked_sub(sample.old_due_at(index)).unwrap());
        } else {
            let first = &mut self.new_started_at[index - INITIAL_FILES];
            assert!(first.replace(now).is_none());
        }
    }

    fn report(&self, sample: Sample, policy: Policy) {
        println!(
            "kad_source_scheduler sample={sample:?} policy={policy:?} files={CATALOG_COUNT} eligible_ticks={} inspected={} peak_inspected={} old_starts={} old_due_at_end={} old_overdue_p50_s={:?} old_overdue_p95_s={:?}",
            self.start_slots,
            self.inspected,
            self.peak_inspected,
            self.old_lateness_secs.len(),
            self.old_due_at_end,
            percentile(&self.old_lateness_secs, 50),
            percentile(&self.old_lateness_secs, 95),
        );
        for (cohort, tick) in COHORT_TICKS.into_iter().enumerate() {
            let start_time = seconds_at_tick(tick);
            let end = seconds_at_tick(WINDOW_TICKS);
            let measurements = &self.new_started_at[cohort * COHORT_SIZE..][..COHORT_SIZE];
            let starts = measurements
                .iter()
                .flatten()
                .map(|at| at - start_time)
                .collect::<Vec<_>>();
            let acks = measurements
                .iter()
                .flatten()
                .map(|at| at + ACK_DELAY_SECS)
                .filter(|at| *at <= end)
                .map(|at| at - start_time)
                .collect::<Vec<_>>();
            println!(
                "kad_source_cohort sample={sample:?} policy={policy:?} arrival_tick={tick} count={COHORT_SIZE} start_p50_s={:?} start_p95_s={:?} start_censored={} ack_p50_s={:?} ack_p95_s={:?} ack_censored={}",
                percentile(&starts, 50),
                percentile(&starts, 95),
                COHORT_SIZE - starts.len(),
                percentile(&acks, 50),
                percentile(&acks, 95),
                COHORT_SIZE - acks.len(),
            );
        }
    }
}

fn percentile(values: &[u64], percentile: usize) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    Some(sorted[(sorted.len() * percentile).div_ceil(100) - 1])
}

fn make_catalog_entry(index: usize) -> Ed2kSharedEntry {
    // The prefix encodes the fixture index. Mixed suffixes, priority tiers,
    // sizes and demand prevent the experiment from depending on a rank tie.
    let id = u32::try_from(index).unwrap();
    let mut hash = [0; 16];
    hash[..4].copy_from_slice(&id.to_be_bytes());
    hash[4..12].copy_from_slice(
        &u64::from(id)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .to_be_bytes(),
    );
    let priority = match index % 32 {
        0 => "release",
        1..=4 => "high",
        5..=9 => "low",
        _ => "normal",
    };
    let mut entry = Ed2kSharedEntry {
        file_hash: Ed2kHash::from_bytes(hash).to_string(),
        display_name: "Fixture.bin".to_string(),
        file_size: 16_384 + (index as u64 % 32) * 4_096,
        verified_complete: true,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: priority.to_string(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts: Vec::new(),
        publish: Default::default(),
    };
    if index < INITIAL_FILES {
        entry.all_time_uploaded_bytes = (index as u64 % 13) * 8192;
        entry.publish.all_time_request_count = index as u64 % 99;
        entry.publish.all_time_accept_count = entry.publish.all_time_request_count / 3;
    }
    entry
}

fn seconds_at_tick(tick: u64) -> u64 {
    START_SECS + tick * KAD_SHARED_FILE_PUBLISH_TICK_SECS
}

fn run_sample(catalog: &[Ed2kSharedEntry], sample: Sample, policy: Policy) -> Measurements {
    let origin = Instant::now();
    let republish_secs = KAD_SOURCE_REPUBLISH_INTERVAL.as_secs();
    let mut schedule = KadPublishSchedule::new();
    let mut lane = FirstPublicationLane::default();
    for (index, entry) in catalog[..INITIAL_FILES].iter().enumerate() {
        let due = sample.old_due_at(index);
        schedule.mark_source_published(
            &entry.file_hash,
            origin + Duration::from_secs(due - republish_secs),
            None,
        );
        if matches!(policy, Policy::NewFileLane) {
            lane.due.push(Reverse((due, index)));
        }
    }
    let mut in_flight_ack_times = VecDeque::new();
    let mut measurements = Measurements::new();
    let mut visible = INITIAL_FILES;
    schedule.advance_cursor(0, sample.starting_cursor(), visible);
    for tick in 0..WINDOW_TICKS {
        if COHORT_TICKS.contains(&tick) {
            if matches!(policy, Policy::NewFileLane) {
                lane.new.extend(visible..visible + COHORT_SIZE);
            }
            visible += COHORT_SIZE;
        }
        let now_secs = seconds_at_tick(tick);
        let now = origin + Duration::from_secs(now_secs);
        while in_flight_ack_times
            .front()
            .is_some_and(|at| *at <= now_secs)
        {
            in_flight_ack_times.pop_front();
        }
        if Sample::blocked(tick) || in_flight_ack_times.len() >= KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP {
            continue;
        }
        measurements.start_slots += 1;
        let (selected, inspected) = match policy {
            Policy::Current => {
                let window = compute_kad_publish_candidates(
                    &catalog[..visible],
                    &schedule,
                    now,
                    WALL_EPOCH_MS + i64::try_from(now_secs).unwrap() * 1_000,
                    KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET,
                );
                assert_eq!(window.source_item_count, visible);
                let selected = window
                    .source_scan
                    .iter()
                    .find(|candidate| schedule.source_due(&candidate.entry.file_hash, now, None))
                    .map(|candidate| {
                        usize::from_str_radix(&candidate.entry.file_hash[..8], 16).unwrap()
                    });
                // The native production loop continues inspecting its window
                // after the first source start and advances by the full window.
                let inspected = window.source_scan.len();
                schedule.advance_cursor(window.source_cursor_start, inspected, visible);
                if tick == 0 && matches!(sample, Sample::DueRolloverAndWrap) {
                    assert_eq!(schedule.cursor(visible), inspected - 64);
                }
                (selected, inspected)
            }
            Policy::NewFileLane => lane.choose(now_secs),
        };
        assert!(inspected <= KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET);
        measurements.inspected += inspected;
        measurements.peak_inspected = measurements.peak_inspected.max(inspected);
        if let Some(index) = selected {
            let hash = &catalog[index].file_hash;
            assert!(index < visible && schedule.source_due(hash, now, None));
            schedule.mark_source_published(hash, now, None);
            if matches!(policy, Policy::NewFileLane) {
                lane.due.push(Reverse((now_secs + republish_secs, index)));
                lane.starts_since_first = if index >= INITIAL_FILES {
                    0
                } else {
                    lane.starts_since_first + 1
                };
            }
            in_flight_ack_times.push_back(now_secs + ACK_DELAY_SECS);
            measurements.record_start(sample, index, now_secs);
        }
    }
    assert_eq!(visible, CATALOG_COUNT);
    let end = origin + Duration::from_secs(seconds_at_tick(WINDOW_TICKS));
    measurements.old_due_at_end = catalog[..INITIAL_FILES]
        .iter()
        .filter(|entry| schedule.source_due(&entry.file_hash, end, None))
        .count();
    measurements
}

#[test]
fn hundred_thousand_publication_members_mix_buddy_refresh_with_ordinary_work() {
    let old: std::net::SocketAddrV4 = "192.0.2.11:4672".parse().unwrap();
    let next = Some(std::net::SocketAddrV4::new(*old.ip(), 4772));
    let mut schedule = KadPublishSchedule::new();
    let base = Instant::now();
    let start = base + KAD_SOURCE_REPUBLISH_INTERVAL;
    let catalog: Vec<_> = (0..CATALOG_COUNT).map(make_catalog_entry).collect();
    // Half the files have reached their normal deadline. The other half
    // would still be waiting for two minutes on the old relay or direct.
    let early = |index: usize| (index / 32).is_multiple_of(2);
    let attempts: Vec<_> = catalog
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let at = if early(index) {
                base + Duration::from_secs(120)
            } else {
                base
            };
            let attempt = schedule.mark_source_published(&item.file_hash, at, Some(old));
            assert_eq!(
                schedule.source_due(&item.file_hash, start, Some(old)),
                !early(index)
            );
            assert_eq!(
                schedule.source_due(&item.file_hash, start, None),
                !early(index)
            );
            assert!(schedule.source_due(&item.file_hash, start, next));
            attempt
        })
        .collect();
    let mut in_flight = VecDeque::new();
    let (mut refresh, mut ordinary, mut peak) = (0, 0, 0);
    let sample = Instant::now();
    for tick in 0..12 {
        let elapsed = tick * KAD_SHARED_FILE_PUBLISH_TICK_SECS;
        while in_flight.front().is_some_and(|at| *at <= elapsed) {
            in_flight.pop_front();
        }
        if Sample::blocked(tick) || in_flight.len() >= KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP {
            continue;
        }
        let now = start + Duration::from_secs(elapsed);
        let window = compute_kad_publish_candidates(
            &catalog,
            &schedule,
            now,
            WALL_EPOCH_MS + i64::try_from(elapsed).unwrap() * 1000,
            KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET,
        );
        assert_eq!(
            window.source_scan.len(),
            KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
        );
        let row = window
            .source_scan
            .iter()
            .find(|row| schedule.source_due(&row.entry.file_hash, now, next))
            .unwrap();
        let hash = &row.entry.file_hash;
        let index = usize::from_str_radix(&hash[..8], 16).unwrap();
        if early(index) {
            refresh += 1;
        } else {
            ordinary += 1;
        }
        let current = schedule.mark_source_published(hash, now, next);
        assert!(!schedule.owns_source_attempt(hash, attempts[index]));
        assert!(schedule.owns_source_attempt(hash, current));
        assert!(!schedule.source_due(hash, now, next));
        schedule.advance_cursor(
            window.source_cursor_start,
            window.source_scan.len(),
            window.source_item_count,
        );
        in_flight.push_back(elapsed + ACK_DELAY_SECS);
        peak = peak.max(in_flight.len());
    }
    eprintln!(
        "100k buddy sample: refresh={refresh} ordinary={ordinary} peak={peak} elapsed={:?}",
        sample.elapsed()
    );
    assert!(refresh > 0 && ordinary > 0);
    assert_eq!(refresh + ordinary, 11);
    assert!(peak <= KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP);
}

#[test]
fn kad_source_scheduler_hundred_thousand_file_samples() {
    assert_eq!(KAD_SOURCE_PUBLISH_BUDGET, 1);
    assert_eq!(KAD_SHARED_FILE_PUBLISH_TICK_SECS, 2);
    assert_eq!(KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET, 256);
    let catalog = (0..CATALOG_COUNT)
        .map(make_catalog_entry)
        .collect::<Vec<_>>();
    println!(
        "kad_source_experiment initial_files={INITIAL_FILES} ticks={WINDOW_TICKS} tick_s={KAD_SHARED_FILE_PUBLISH_TICK_SECS} scripted_ack_s={ACK_DELAY_SECS} percentiles=completed_only windows=independent source_only=true five_hour_inference=none",
    );
    for sample in [Sample::WarmBacklog, Sample::DueRolloverAndWrap] {
        let current = run_sample(&catalog, sample, Policy::Current);
        let new_lane = run_sample(&catalog, sample, Policy::NewFileLane);
        assert_eq!(current.start_slots, new_lane.start_slots);
        let reserved_starts = new_lane.start_slots / FIRST_PUBLISH_PERIOD;
        assert_eq!(
            new_lane.new_started_at.iter().flatten().count() as u64,
            reserved_starts,
            "the continuously overdue fixture leaves the first-publication lane two starts"
        );
        assert_eq!(
            new_lane.old_lateness_secs.len() as u64,
            new_lane.start_slots - reserved_starts
        );
        current.report(sample, Policy::Current);
        new_lane.report(sample, Policy::NewFileLane);
    }
}
