//! Exercise the production deadline index with virtual time and a fixed
//! service model. All completions below are synthetic. No DHT, transport,
//! CPU quota, swap, independent discovery or network ACK is simulated here.

use super::*;
use crate::kad_publish_schedule::SourcePublishAttempt;
use emulebb_metadata::MetadataKadOutboundKeyword;
use std::collections::VecDeque;

const CATALOG_SIZES: [usize; 4] = [128, 20_000, 50_000, 100_000];
// Stock Search.cpp and the DHT encoder split each batch per contact.
// Keep this wire expectation independent of the scheduler's 150-file limit.
const FILES_PER_KEYWORD_REQUEST: usize = 50;
const STEP_S: usize = 2;
const PERIOD: usize = KAD_SOURCE_REPUBLISH_INTERVAL.as_secs() as usize / STEP_S;
const CYCLES: usize = 3;
const SERVICE_TICKS: usize = 2;
const RESTART: usize = PERIOD - 900 / STEP_S;
const EPOCH_S: i64 = 1_700_000_000;

#[test]
fn sustained_refresh_respects_the_foreground_packet_reserve() {
    // Compare whole refresh cycles over the common five-day period. Even
    // with instant completions, both deadlines must fit the same budget.
    let horizon = 120 * 60 * 60;
    let sources = horizon / KAD_SOURCE_REPUBLISH_INTERVAL.as_secs();
    let keywords = horizon / KAD_KEYWORD_REPUBLISH_INTERVAL.as_secs();
    let available = horizon * u64::from(emulebb_kad_dht::PUBLICATION_WINDOW_PPS);
    let packets = |stores: u64, lookups: u64, per_term| {
        let files = 100_000_u64;
        let starts = sources * files + keywords * files.div_ceil(per_term);
        starts * (stores + lookups)
    };
    // Both variants traverse at least K contacts. Fewer STORE destinations
    // cannot guarantee a shorter lookup under churn.
    assert!(packets(8, 10, 1) <= available);
    assert!(packets(8, 12, 1) > available);
    assert!(packets(10, 10, 1) > available);
    assert!(packets(10, 12, 32) <= available);
}

#[test]
#[ignore = "controlled mixed cold starts and simultaneous renewal, no network"]
fn unique_terms_and_source_refresh_share_the_adaptive_capacity() {
    const FILES: usize = 100_000;
    let check = |files, result: MixedRefresh| {
        assert_eq!(result.first_window, files);
        assert_eq!(result.keyword_files, files);
        assert!(result.last_source + elapsed(1) <= KAD_SOURCE_REPUBLISH_INTERVAL);
        assert!(result.last_keyword + elapsed(1) <= KAD_KEYWORD_REPUBLISH_INTERVAL);
    };
    for files in CATALOG_SIZES {
        check(files, mixed_refresh(files, 8, 10, 1, MixedStart::Cold));
        check(files, mixed_refresh(files, 8, 10, 1, MixedStart::Renewal));
    }
    // At ten contacts the same budget still fits batched keywords.
    check(FILES, mixed_refresh(FILES, 10, 12, 32, MixedStart::Renewal));
    // Negative control. Even before retries, refreshing 100k sources every
    // five hours AND 100k separate keywords daily at 22 sends per start
    // requires 148 pps. Check the actual shortfall and both lanes' progress.
    let constrained = mixed_refresh(FILES, 10, 12, 1, MixedStart::Renewal);
    assert!((85_000..FILES).contains(&constrained.first_window));
    assert!((88_000..FILES).contains(&constrained.keyword_files));
    assert!(constrained.last_source + elapsed(1) > KAD_SOURCE_REPUBLISH_INTERVAL);

    // Keep the planner's own estimate. Change only the service cost so two
    // extra lookup requests cannot disappear when the STORE count changes.
    let longer_walk = mixed_refresh(FILES, 8, 12, 1, MixedStart::Renewal);
    assert!(longer_walk.first_window < FILES || longer_walk.keyword_files < FILES);
    check(FILES, mixed_refresh(FILES, 8, 12, 32, MixedStart::Renewal));
}

enum MixedStart {
    Cold,
    Renewal,
}

struct MixedRefresh {
    first_window: usize,
    keyword_files: usize,
    last_source: Duration,
    last_keyword: Duration,
}

fn mixed_refresh(
    files: usize,
    fanout: usize,
    lookups: usize,
    group: usize,
    start: MixedStart,
) -> MixedRefresh {
    use crate::kad_publish_capacity::{Capacity, Limits, Network, Traffic};
    assert!(lookups >= emulebb_kad_proto::constants::K.max(fanout));
    let service_cost = lookups + fanout;
    let term = |i: usize| format!("archive{:06}", (i - 1) / group + 1);
    let catalog = IndexedSharedCatalog::from_entries(
        (1..=files)
            .map(|n| {
                let mut row = entry(n);
                row.display_name = format!("{}.iso", term(n));
                row
            })
            .collect(),
    );
    let epoch = Instant::now();
    let mut schedule = KadPublishSchedule::new();
    let publication = SharedKadFilePublication::default();
    let mut capacity = Capacity::default();
    let link = Network {
        contacts: 4096,
        pool: Limits::for_host(Some((8, 4 << 30))).searches(),
        fanout,
        operator_pps: emulebb_kad_dht::PUBLICATION_WINDOW_PPS,
        upload_limit: 6_348_800,
        upload_rate: 0,
        traffic: Traffic::default(),
    };
    // As in the daemon, reconcile membership before sampling demand. Only
    // renewal may build the index before the clock starts charging for work.
    assert_eq!(schedule.reconcile_catalog(&catalog, &publication), files);
    let cold = matches!(start, MixedStart::Cold);
    let (phase, offset) = match start {
        MixedStart::Cold => ("cold", Duration::ZERO),
        MixedStart::Renewal => {
            let due = epoch + KAD_KEYWORD_REPUBLISH_INTERVAL;
            for (i, row) in catalog.iter().enumerate() {
                schedule.mark_keyword_published(&row.file_hash, &term(i + 1), epoch);
                schedule.mark_source_published(
                    &row.file_hash,
                    due - KAD_SOURCE_REPUBLISH_INTERVAL,
                    None,
                );
            }
            let before = due - Duration::from_nanos(1);
            for _ in 0..files.div_ceil(WIDTH) {
                let held = select(&mut schedule, &catalog, &publication, before);
                assert!(held.source_scan.is_empty());
            }
            assert!(schedule.demand(before).complete);
            ("renewal", KAD_KEYWORD_REPUBLISH_INTERVAL)
        }
    };
    let due = epoch + offset;
    let mut indexed = 0;
    let mut index_ticks = 0usize;
    // Keep the small catalog on the daemon's full walk and retain the
    // narrower ranking window used by the existing scale controls.
    let budget = if files <= WIDTH { WIDTH } else { 48 };
    let mut terms = 0;
    let mut sources = 0;
    let mut source_starts = 0;
    let mut keyword_starts = 0;
    let mut seen = vec![false; files];
    let mut source_seen = vec![false; files];
    let mut last_keyword = Duration::ZERO;
    let mut last_source = Duration::ZERO;
    let mut modeled_datagrams = 0usize;
    let mut carry = 0;
    let mut first_window = 0;
    let timer = Instant::now();
    for tick in 0..(KAD_KEYWORD_REPUBLISH_INTERVAL.as_secs() as usize / STEP_S) {
        let at = due + elapsed(tick);
        let demand = schedule.demand(at);
        if cold {
            assert_eq!(demand.source_first + sources, indexed);
            assert_eq!(demand.keyword_first + terms, indexed);
        } else {
            assert_eq!((demand.source_first, demand.keyword_first), (0, 0));
        }
        let pps = capacity.adjust(at, demand, link, false) as usize;
        // Retain at most one incomplete operation of accrued service.
        assert!(pps <= emulebb_kad_dht::PUBLICATION_WINDOW_PPS as usize);
        let mut credit = pps * STEP_S + carry;
        carry = credit % service_cost;
        let mut source_turns = capacity.source_starts;
        let mut keyword_turns = capacity.keyword_starts;
        // A small catalog stays at baseline. Alternate single-operation
        // credits so the model's source-first loop cannot starve keywords.
        if files <= WIDTH
            && credit / service_cost == 1
            && keyword_starts < source_starts
            && terms < files
        {
            source_turns = 0;
        }
        let now_ms = (wall(tick) + offset.as_secs() as i64) * 1000;
        let rows = schedule.candidates(&catalog, &publication, None, at, now_ms, budget);
        let (observed, _, _) = schedule.candidate_work();
        assert!(observed <= WIDTH);
        indexed += observed;
        if observed > 0 {
            index_ticks += 1;
            if indexed == files && files > WIDTH {
                assert!(
                    sources > 0 && terms > 0,
                    "no mixed starts before the index filled"
                );
            }
        }
        for row in &rows.source_scan {
            if credit < service_cost || (source_turns == 0 && keyword_turns == 0) {
                break;
            }
            let hash = &row.entry.file_hash;
            let index = usize::from_str_radix(hash, 16).unwrap() - 1;
            if source_turns > 0 && row.source_selected && schedule.source_due(hash, at, None) {
                schedule.mark_source_published(hash, at, None);
                if !std::mem::replace(&mut source_seen[index], true) {
                    sources += 1;
                    last_source = elapsed(tick);
                    if tick < PERIOD {
                        first_window += 1;
                    }
                }
                source_turns -= 1;
                source_starts += 1;
                credit -= service_cost;
                modeled_datagrams += service_cost;
            }
            if credit >= service_cost
                && keyword_turns > 0
                && let Some(word) = row.keyword_terms.as_ref().and_then(|words| words.first())
                && schedule.keyword_due(hash, word, at)
            {
                let packet = schedule.keyword_files(
                    &catalog,
                    at,
                    now_ms,
                    hash,
                    word,
                    KAD_KEYWORD_PUBLISH_FILE_LIMIT,
                );
                assert!((1..=group.min(FILES_PER_KEYWORD_REQUEST)).contains(&packet.len()));
                assert_eq!(&packet[0].file_hash, hash);
                assert_eq!(word, &term(index + 1));
                let hashes: Vec<_> = packet.into_iter().map(|row| row.file_hash).collect();
                for sibling in &hashes {
                    let slot = usize::from_str_radix(sibling, 16).unwrap() - 1;
                    assert_eq!(word, &term(slot + 1));
                    assert!(!std::mem::replace(&mut seen[slot], true));
                    schedule.mark_keyword_published(sibling, word, at);
                    terms += 1;
                }
                schedule.pace_keyword(crate::keyword_target(word), at + elapsed(1));
                keyword_turns -= 1;
                keyword_starts += 1;
                last_keyword = elapsed(tick);
                credit -= service_cost;
                modeled_datagrams += service_cost;
            }
        }
        if terms == files && sources == files {
            break;
        }
    }
    assert_eq!(indexed, if cold { files } else { 0 });
    eprintln!(
        "kad_deadline_model kind=mixed phase={phase} group={group} fanout={fanout} lookups={lookups} cost={service_cost} eligible={files} index_ticks={index_ticks} keyword_files={terms} distinct_sources={sources} source_starts={source_starts} keyword_starts={keyword_starts} first_window={first_window} last_distinct_source_start_s={} last_distinct_keyword_start_s={} modeled_datagrams={modeled_datagrams} elapsed={:?}",
        last_source.as_secs(),
        last_keyword.as_secs(),
        timer.elapsed()
    );
    assert_eq!(sources, files);
    assert_eq!(
        modeled_datagrams,
        (source_starts + keyword_starts) * service_cost
    );
    assert!(
        modeled_datagrams
            <= emulebb_kad_dht::PUBLICATION_WINDOW_PPS as usize
                * KAD_KEYWORD_REPUBLISH_INTERVAL.as_secs() as usize
    );
    MixedRefresh {
        first_window,
        keyword_files: terms,
        last_source,
        last_keyword,
    }
}

fn elapsed(tick: usize) -> Duration {
    Duration::from_secs((tick * STEP_S) as u64)
}

fn wall(tick: usize) -> i64 {
    EPOCH_S + (tick * STEP_S) as i64
}

fn source(index: usize) -> Ed2kSharedEntry {
    entry(index + 1)
}

#[derive(Clone)]
struct File {
    added: usize,
    withdrawn: bool,
    started: Option<usize>,
    completed: Option<usize>,
}

impl File {
    fn new(added: usize) -> Self {
        Self {
            added,
            withdrawn: false,
            started: None,
            completed: None,
        }
    }
}

struct Pending {
    index: usize,
    attempt: SourcePublishAttempt,
    finish: usize,
}

#[derive(Default)]
struct Sample {
    starts: usize,
    completions: usize,
    retired: usize,
    first_delays: Vec<usize>,
    max_backlog: usize,
    max_overdue: Duration,
    lateness: Vec<usize>,
    incomplete_ticks: usize,
    inspected: usize,
    tokenized: usize,
    ranked: usize,
    max_ranked: usize,
    max_pending: usize,
}

impl Sample {
    fn report(&mut self, cycle: usize, run: &Run) {
        let start = cycle * PERIOD;
        // The only full fixture walks are at the checkpoint and window
        // boundaries. Count distinct, still-eligible file IDs in this window.
        let active = run.files.iter().filter(|file| !file.withdrawn);
        let eligible = active.clone().count();
        let started = active
            .clone()
            .filter(|file| file.started.is_some_and(|t| t >= start))
            .count();
        let completed = active
            .filter(|file| file.completed.is_some_and(|t| t >= start))
            .count();
        assert_eq!(eligible, run.catalog.completed_verified_len());
        self.first_delays.sort_unstable();
        self.lateness.sort_unstable();
        let p95 = self
            .lateness
            .get((self.lateness.len() * 95).div_ceil(100).saturating_sub(1))
            .copied();
        eprintln!(
            "kad_deadline_model kind=source eligible={eligible} cycle={} step_s={STEP_S} starts_per_step={} synthetic_latency_s={} starts={} distinct_started={started} completions={} distinct_completed={completed} shortfall={} withdrawn_pending={} peak_pending={} first_completions={} first_latency_min_s={:?} first_latency_max_s={:?} refresh_samples={} refresh_late_p95_s={p95:?} refresh_late_max_s={:?} peak_overdue={} peak_overdue_age_s={} incomplete_ticks={} observed={} retokenized={} ranked={} peak_ranked={}",
            cycle + 1,
            run.cap,
            SERVICE_TICKS * STEP_S,
            self.starts,
            self.completions,
            eligible - completed,
            self.retired,
            self.max_pending,
            self.first_delays.len(),
            self.first_delays.first(),
            self.first_delays.last(),
            self.lateness.len(),
            self.lateness.last(),
            self.max_backlog,
            self.max_overdue.as_secs(),
            self.incomplete_ticks,
            self.inspected,
            self.tokenized,
            self.ranked,
            self.max_ranked,
        );
        if run.cap == 1 {
            assert!(completed <= PERIOD && completed < eligible);
            assert!(run.first > 0);
            if cycle > 0 {
                assert!(self.max_backlog > 0);
                assert!(!self.lateness.is_empty());
                assert!(
                    !self.first_delays.is_empty(),
                    "the reserved turn must serve new work too"
                );
            }
        } else {
            assert_eq!((started, completed), (eligible, eligible));
            assert!(run.pending.is_empty());
            assert_eq!((run.first, run.overdue), (0, 0));
        }
    }
}

struct Run {
    catalog: IndexedSharedCatalog,
    schedule: KadPublishSchedule,
    publication: SharedKadFilePublication,
    files: Vec<File>,
    pending: VecDeque<Pending>,
    // Independent expected counts. Each owned start adds one future expiry.
    expiries: Vec<usize>,
    first: usize,
    overdue: usize,
    cap: usize,
    origin: Instant,
}

impl Run {
    fn new(count: usize, cap: usize) -> Self {
        let catalog = IndexedSharedCatalog::from_entries((0..count).map(source).collect());
        let mut schedule = KadPublishSchedule::new();
        let origin = Instant::now();
        // Hold the existing 24h keyword clocks throughout this 15h source
        // run. A second experiment measures the keyword deadline separately.
        for row in catalog.iter() {
            schedule.mark_keyword_published(&row.file_hash, "archive", origin);
        }
        Self {
            catalog,
            schedule,
            publication: SharedKadFilePublication::default(),
            files: vec![File::new(0); count],
            pending: VecDeque::new(),
            expiries: vec![0; (CYCLES + 1) * PERIOD],
            first: count,
            overdue: 0,
            cap,
            origin,
        }
    }

    fn restart(&mut self) {
        assert!(self.pending.is_empty());
        self.schedule = KadPublishSchedule::new();
        self.publication = SharedKadFilePublication::default();
        let mut restored = 0;
        for (row, file) in self.catalog.iter().zip(&self.files) {
            self.schedule.hydrate_published(
                MetadataKadOutboundPublish {
                    file_hash: row.file_hash.clone(),
                    key: MetadataKadOutboundPublishKey::Keyword(
                        MetadataKadOutboundKeyword::new("archive").unwrap(),
                    ),
                    published_at_s: wall(0),
                    source_route: None,
                },
                wall(RESTART),
                self.origin + elapsed(RESTART),
            );
            if let Some(tick) = file.started
                && !file.withdrawn
            {
                self.schedule.hydrate_published(
                    MetadataKadOutboundPublish {
                        file_hash: row.file_hash.clone(),
                        key: MetadataKadOutboundPublishKey::Source,
                        published_at_s: wall(tick),
                        source_route: None,
                    },
                    wall(RESTART),
                    self.origin + elapsed(RESTART),
                );
                restored += 1;
            }
        }
        assert_eq!(restored + self.first, self.files.len());
        eprintln!(
            "kad_deadline_model restart_at_s={} restored={restored}",
            RESTART * STEP_S
        );
    }

    fn replace_pending(&mut self, tick: usize) {
        let index = self.pending.back().expect("active source cohort").index;
        let old = &mut self.files[index];
        assert!(!old.withdrawn);
        old.withdrawn = true;
        self.expiries[old.started.unwrap() + PERIOD] -= 1;
        let hash = self.catalog[index].parsed_hash().unwrap();
        assert!(
            self.catalog
                .update_by_hash(&hash, |row| row.verified_complete = false)
        );
        let added = source(self.files.len());
        self.schedule.mark_keyword_published(
            &added.file_hash,
            "archive",
            self.origin + elapsed(tick),
        );
        self.catalog.push(added);
        self.files.push(File::new(tick));
        self.first += 1;
        self.schedule
            .reconcile_catalog(&self.catalog, &self.publication);
    }

    fn complete(&mut self, tick: usize, sample: &mut Sample) {
        while self.pending.front().is_some_and(|p| p.finish <= tick) {
            let pending = self.pending.pop_front().unwrap();
            let hash = &self.catalog[pending.index].file_hash;
            let file = &mut self.files[pending.index];
            let owns = self.schedule.owns_source_attempt(hash, pending.attempt);
            assert_eq!(owns, !file.withdrawn);
            if !owns {
                sample.retired += 1;
                continue;
            }
            self.publication.source_finished(hash, Some(wall(tick)));
            if file.completed.replace(tick).is_none() {
                sample.first_delays.push((tick - file.added) * STEP_S);
            }
            sample.completions += 1;
        }
    }

    fn admit(&mut self, tick: usize, sample: &mut Sample) {
        let now = self.origin + elapsed(tick);
        let width = self.cap * 2;
        let window = self.schedule.candidates(
            &self.catalog,
            &self.publication,
            None,
            now,
            wall(tick) * 1000,
            width,
        );
        let demand = self.schedule.demand(now);
        let (observed, tokenized, ranked) = self.schedule.candidate_work();
        assert!(observed <= WIDTH + 2 && tokenized <= WIDTH + 2);
        assert!(ranked <= width * 2 && window.source_scan.len() <= width);
        sample.inspected += observed;
        sample.tokenized += tokenized;
        sample.ranked += ranked;
        sample.max_ranked = sample.max_ranked.max(ranked);
        if demand.complete {
            assert_eq!(demand.source_first, self.first, "tick {tick}");
            assert_eq!(demand.source_overdue, self.overdue, "tick {tick}");
            assert_eq!(demand.keyword_eligible, demand.eligible);
            assert_eq!((demand.keyword_first, demand.keyword_overdue), (0, 0));
        } else {
            sample.incomplete_ticks += 1;
        }
        sample.max_backlog = sample.max_backlog.max(demand.source_overdue);
        sample.max_overdue = sample.max_overdue.max(demand.max_source_overdue);
        // Quiesce before the clock-only restart. No completions can cross owners.
        if (RESTART - SERVICE_TICKS..RESTART).contains(&tick) {
            return;
        }
        let slots = (self.cap * SERVICE_TICKS).max(4);
        let starts = self.cap.min(slots - self.pending.len());
        for row in window.source_scan.iter().take(starts) {
            let hash = &row.entry.file_hash;
            let index = usize::from_str_radix(hash, 16).unwrap() - 1;
            let file = &mut self.files[index];
            assert!(!file.withdrawn && row.source_selected);
            assert!(self.schedule.source_due(hash, now, None));
            if let Some(previous) = file.started.replace(tick) {
                assert!(tick >= previous + PERIOD, "early replay after restore");
                sample.lateness.push((tick - previous - PERIOD) * STEP_S);
                self.overdue -= 1;
            } else {
                self.first -= 1;
            }
            self.expiries[tick + PERIOD] += 1;
            let attempt = self.schedule.mark_source_published(hash, now, None);
            self.publication.source_started(hash);
            self.pending.push_back(Pending {
                index,
                attempt,
                finish: tick + SERVICE_TICKS,
            });
            sample.starts += 1;
        }
        sample.max_pending = sample.max_pending.max(self.pending.len());
    }
}

fn drive_sources(count: usize, cap: usize) {
    let started = Instant::now();
    let mut run = Run::new(count, cap);
    let churn = (count / (4 * cap)).min(50);
    for cycle in 0..CYCLES {
        let mut sample = Sample::default();
        for tick in cycle * PERIOD..(cycle + 1) * PERIOD {
            run.overdue += run.expiries[tick];
            if (PERIOD + 1..=PERIOD + churn).contains(&tick) {
                run.replace_pending(tick);
            }
            run.complete(tick, &mut sample);
            if tick == RESTART {
                run.restart();
            }
            run.admit(tick, &mut sample);
        }
        sample.report(cycle, &run);
        assert_eq!(sample.retired, if cycle == 1 { churn } else { 0 });
    }
    eprintln!(
        "kad_deadline_model files={count} cap={cap} elapsed={:?}",
        started.elapsed()
    );
}

#[test]
#[ignore = "controlled 15h source clock and service model, no network"]
fn cold_restart_and_two_refresh_windows_at_fixed_service_capacity() {
    for count in CATALOG_SIZES {
        drive_sources(count, 12);
    }
}

#[test]
#[ignore = "negative control with the original fixed start cap, no network"]
fn fixed_one_start_per_tick_leaves_a_measurable_100k_shortfall() {
    drive_sources(100_000, 1);
}

#[test]
#[ignore = "controlled 24h keyword rollover and bounded batch selection, no network"]
fn complete_keyword_cohort_at_24h_without_restarting_held_files() {
    for files in CATALOG_SIZES {
        drive_keyword_renewal(files);
    }
}

fn drive_keyword_renewal(files: usize) {
    const WORD: &str = "archive";
    let started = Instant::now();
    let catalog = IndexedSharedCatalog::from_entries((1..=files).map(entry).collect());
    let mut schedule = KadPublishSchedule::new();
    let publication = SharedKadFilePublication::default();
    let epoch = Instant::now();
    let due = epoch + KAD_KEYWORD_REPUBLISH_INTERVAL;
    let before = due - Duration::from_nanos(1);
    for row in catalog.iter() {
        schedule.mark_keyword_published(&row.file_hash, WORD, epoch);
        schedule.mark_source_published(&row.file_hash, before, None);
    }
    for _ in 0..files.div_ceil(WIDTH) {
        let quiet = select(&mut schedule, &catalog, &publication, before);
        assert!(quiet.source_scan.is_empty());
    }
    let held = schedule.demand(before);
    assert!(held.complete);
    assert_eq!(held.keyword_eligible, files);
    assert_eq!((held.keyword_overdue, held.keyword_first), (0, 0));

    let mut seen = vec![false; files];
    let mut sent = 0;
    let mut batches = 0;
    let mut requests_per_contact = 0;
    let mut batches_by_request_count =
        [0; KAD_KEYWORD_PUBLISH_FILE_LIMIT.div_ceil(FILES_PER_KEYWORD_REQUEST)];
    let mut ranked = 0;
    let mut peak = 0;
    let mut max_late = Duration::ZERO;
    // Each synthetic completion is followed by a full target window.
    // Source work can come due again but doesn't consume this keyword lane.
    let cadence = elapsed(1) + emulebb_kad_dht::DESTINATION_WINDOW;
    let target = crate::keyword_target(WORD);
    while sent < files {
        let offset = cadence * batches;
        assert!(
            offset + elapsed(1) <= KAD_KEYWORD_REPUBLISH_INTERVAL,
            "keyword cohort missed its deadline at {sent} files"
        );
        let at = due + offset;
        let wall_s = wall(0) + (KAD_KEYWORD_REPUBLISH_INTERVAL + offset).as_secs() as i64;
        let selection = schedule.candidates(&catalog, &publication, None, at, wall_s * 1000, 8);
        let demand = schedule.demand(at);
        if demand.complete {
            assert_eq!(demand.keyword_overdue, files - sent);
        }
        let work = schedule.candidate_work();
        assert_eq!((work.0, work.1), (0, 0));
        ranked += work.2;
        peak = peak.max(work.2);
        max_late = max_late.max(demand.max_keyword_overdue);
        let trigger = selection
            .source_scan
            .iter()
            .find(|row| row.keyword_terms.is_some())
            .expect("due keyword");
        assert_eq!(trigger.keyword_terms.as_ref().unwrap(), &[WORD]);
        let hash = &trigger.entry.file_hash;
        let batch = schedule.keyword_files(
            &catalog,
            at,
            wall_s * 1000,
            hash,
            WORD,
            KAD_KEYWORD_PUBLISH_FILE_LIMIT,
        );
        assert!((1..=KAD_KEYWORD_PUBLISH_FILE_LIMIT).contains(&batch.len()));
        assert_eq!(&batch[0].file_hash, hash);
        // Model one complete STORE train without retries or withdrawals.
        // All chunks share the same synthetic service and target hold.
        let requests = batch.len().div_ceil(FILES_PER_KEYWORD_REQUEST);
        batches_by_request_count[requests - 1] += 1;
        requests_per_contact += requests;
        let hashes: Vec<_> = batch.into_iter().map(|row| row.file_hash).collect();
        for hash in &hashes {
            let index = usize::from_str_radix(hash, 16).unwrap() - 1;
            assert!(
                !std::mem::replace(&mut seen[index], true),
                "duplicate keyword membership"
            );
            assert!(schedule.keyword_due(hash, WORD, at));
            schedule.mark_keyword_published(hash, WORD, at);
        }
        publication.keyword_started(&hashes, WORD);
        for hash in &hashes {
            assert!(schedule.owns_keyword_attempt(hash, WORD, at));
        }
        publication.keyword_finished(&hashes, WORD, Some(wall_s + STEP_S as i64));
        schedule.pace_keyword(target, at + elapsed(1));
        assert!(!schedule.keyword_due("unpublished", WORD, at + cadence - Duration::from_nanos(1)));
        assert!(schedule.keyword_due("unpublished", WORD, at + cadence));
        sent += hashes.len();
        batches += 1;
    }
    let [single, double, triple] = batches_by_request_count;
    assert_eq!(single + double + triple, batches);
    assert!(requests_per_contact >= files.div_ceil(FILES_PER_KEYWORD_REQUEST));
    let elapsed_to_completion = cadence * (batches - 1) + elapsed(1);
    let final_demand = schedule.demand(due + elapsed_to_completion);
    assert!(final_demand.complete);
    assert_eq!(final_demand.keyword_overdue, 0);
    assert!(seen.into_iter().all(|present| present));
    eprintln!(
        "kad_deadline_model kind=keyword phase=renewal eligible={files} interval_h=24 distinct_completed={sent} batches={batches} single={single} double={double} triple={triple} modeled_store_requests_per_contact={requests_per_contact} synthetic_service_s={} max_late_s={} ranked={ranked} peak_ranked={peak} elapsed={:?}",
        elapsed_to_completion.as_secs(),
        max_late.as_secs(),
        started.elapsed()
    );
}
