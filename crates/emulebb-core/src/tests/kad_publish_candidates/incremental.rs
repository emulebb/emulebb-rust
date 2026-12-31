//! Controlled clocks, independent of DHT start capacity or network ACKs.
use super::*;
use crate::kad_publish_schedule::{
    KAD_KEYWORD_REPUBLISH_INTERVAL, KAD_SOURCE_REPUBLISH_INTERVAL, KadPublishSchedule,
};
use crate::shared_file_publication::SharedKadFilePublication;
use emulebb_ed2k::ed2k_transfer::IndexedSharedCatalog;
use emulebb_metadata::{MetadataKadOutboundPublish, MetadataKadOutboundPublishKey};

mod controlled;

const WIDTH: usize = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;

fn entry(index: usize) -> Ed2kSharedEntry {
    let mut file = ranked_publication_fixture(index);
    file.display_name = "archive.iso".into();
    file
}

fn select(
    schedule: &mut KadPublishSchedule,
    catalog: &IndexedSharedCatalog,
    publication: &SharedKadFilePublication,
    now: Instant,
) -> KadPublishCandidateSets {
    schedule.candidates(catalog, publication, None, now, 1_700_000_000_000, WIDTH)
}

#[test]
fn packet_uses_the_admission_instant_and_fills_vacancies_before_truncation() {
    const WORD: &str = "archive";
    let start = Instant::now();
    let end = start + emulebb_kad_dht::DESTINATION_WINDOW;
    let last_held = end - Duration::from_nanos(1);
    let publication = SharedKadFilePublication::default();
    for count in [10, WIDTH + KAD_KEYWORD_PUBLISH_FILE_LIMIT] {
        let catalog = IndexedSharedCatalog::from_entries((1..=count).map(entry).collect());
        let mut schedule = KadPublishSchedule::new();
        let trigger = &catalog[0].file_hash;
        let width = KAD_KEYWORD_PUBLISH_FILE_LIMIT.min(count / 2);
        let packet =
            |s: &KadPublishSchedule, at| s.keyword_files(&catalog, at, 1, trigger, WORD, width);
        let cold = packet(&schedule, start);
        assert_eq!(cold.len(), width);
        let recent = &cold[1].file_hash;
        schedule.mark_keyword_published(recent, WORD, start);
        schedule.pace_keyword(crate::keyword_target(WORD), start);
        assert!(packet(&schedule, last_held).is_empty());
        select(&mut schedule, &catalog, &publication, last_held);
        assert!(packet(&schedule, last_held).is_empty());
        // No second scan at the deadline. A fresh sibling must take the
        // recent member's place, even with a small, unindexed packet walk.
        let ready = packet(&schedule, end);
        assert_eq!(ready.len(), width);
        assert_eq!(&ready[0].file_hash, trigger);
        assert!(ready.iter().all(|row| &row.file_hash != recent));
        schedule.mark_keyword_published(trigger, WORD, end);
        assert!(packet(&schedule, end).is_empty());
    }
}

#[test]
fn keyword_group_includes_lower_slots_without_revisiting_the_trigger() {
    let count = WIDTH.max(KAD_KEYWORD_PUBLISH_FILE_LIMIT * 2) + 1;
    let catalog = IndexedSharedCatalog::from_entries(
        (0..count)
            .map(|index| {
                let mut file = entry(index);
                if (1..=32).contains(&index) {
                    file.display_name = "collection.iso".into();
                }
                file
            })
            .collect(),
    );
    let now = Instant::now();
    let publication = SharedKadFilePublication::default();
    let mut schedule = KadPublishSchedule::new();
    for _ in 0..count.div_ceil(WIDTH) {
        select(&mut schedule, &catalog, &publication, now);
    }
    schedule.mark_keyword_published(&catalog[1].file_hash, "collection", now);
    let trigger = &catalog[32].file_hash;
    let group = schedule.keyword_files(
        &catalog,
        now,
        1,
        trigger,
        "collection",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
    );
    assert_eq!(group.len(), 31);
    // Compare with the whole-catalog ranker, including deterministic jitter.
    let expected = select_kad_keyword_files(
        &catalog,
        1,
        trigger,
        "collection",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
        |_| true,
    );
    assert_eq!(group[0].file_hash, *trigger);
    assert!(
        group.iter().map(|row| &row.file_hash).eq(expected
            .iter()
            .filter(|row| row.file_hash != catalog[1].file_hash)
            .map(|row| &row.file_hash))
    );
    let edge = &catalog[0].file_hash;
    let wrapped = schedule.keyword_files(&catalog, now, 1, edge, "archive", count);
    assert_eq!(wrapped[0].file_hash, *edge);
    let unique: std::collections::BTreeSet<_> = wrapped.iter().map(|row| &row.file_hash).collect();
    assert_eq!(unique.len(), count - 32);
    assert_eq!(wrapped.len(), unique.len());
}

#[test]
fn oldest_refresh_first_and_the_tenth_start_is_reserved_per_class() {
    let mut schedule = KadPublishSchedule::new();
    let publication = SharedKadFilePublication::default();
    let epoch = Instant::now();
    let mut entries: Vec<_> = (0..23).map(entry).collect();
    entries[0].upload_priority = "low".into();
    entries[19].upload_priority = "release".into();
    for (i, file) in entries.iter().take(20).enumerate() {
        let at = epoch + Duration::from_secs(i as u64);
        schedule.mark_source_published(&file.file_hash, at, None);
        schedule.mark_keyword_published(&file.file_hash, "archive", at);
    }
    let catalog = IndexedSharedCatalog::from_entries(entries);
    let now = epoch + KAD_KEYWORD_REPUBLISH_INTERVAL + Duration::from_secs(100);
    let window = select(&mut schedule, &catalog, &publication, now);
    let rows = &window.source_scan;
    for (i, row) in rows.iter().take(9).enumerate() {
        assert_eq!(row.entry.file_hash, catalog[i].file_hash);
        assert!(row.source_selected && row.keyword_terms.is_some());
    }
    assert!(
        catalog[20..]
            .iter()
            .any(|row| row.file_hash == rows[9].entry.file_hash)
    );
    assert_eq!(rows[10].entry.file_hash, catalog[9].file_hash);
    let initial = schedule.demand(now);
    assert!(initial.complete);
    assert_eq!((initial.source_first, initial.source_overdue), (3, 20));
    assert_eq!((initial.keyword_first, initial.keyword_overdue), (3, 20));
    assert_eq!(initial.max_keyword_overdue, Duration::from_secs(100));
    // One keyword lookup includes all nine files. Only sources earned the
    // reserved turn. Merely planning a second pass doesn't consume it.
    for row in rows.iter().take(9) {
        schedule.mark_source_published(&row.entry.file_hash, now, None);
        schedule.mark_keyword_published(&row.entry.file_hash, "archive", now);
    }
    for _ in 0..2 {
        let next = select(&mut schedule, &catalog, &publication, now);
        let source = next
            .source_scan
            .iter()
            .find(|row| row.source_selected)
            .unwrap();
        let word = next
            .source_scan
            .iter()
            .find(|row| row.keyword_terms.is_some())
            .unwrap();
        assert_eq!(source.entry.file_hash, rows[9].entry.file_hash);
        assert_eq!(word.entry.file_hash, catalog[9].file_hash);
    }
    let packet = schedule.keyword_files(&catalog, now, 1, &catalog[9].file_hash, "archive", 150);
    assert_eq!(packet[0].file_hash, catalog[9].file_hash);
    assert_eq!(packet.len(), 14);
    schedule.mark_source_published(&rows[9].entry.file_hash, now, None);
    let next = select(&mut schedule, &catalog, &publication, now);
    assert_eq!(next.source_scan[0].entry.file_hash, catalog[9].file_hash);
    schedule.reset_source(&catalog[0].file_hash, None);
    schedule.reset_keyword(&catalog[1].file_hash, "archive");
    let after = schedule.demand(now);
    assert_eq!((after.source_first, after.source_overdue), (3, 11));
    assert_eq!((after.keyword_first, after.keyword_overdue), (4, 11));
}

#[test]
fn local_refusal_keeps_exact_retry_deadlines_through_reindexing() {
    let mut schedule = KadPublishSchedule::new();
    let publication = SharedKadFilePublication::default();
    let mut catalog = IndexedSharedCatalog::from_entries((0..WIDTH * 2).map(entry).collect());
    let now = Instant::now();
    let retry = now + emulebb_kad_dht::DESTINATION_WINDOW;
    let hash = catalog[0].file_hash.clone();
    let id = hash.parse().unwrap();
    catalog.update_by_hash(&id, |row| row.rating = 4);
    for row in catalog.iter() {
        schedule.mark_source_published(&row.file_hash, now, None);
        schedule.mark_keyword_published(&row.file_hash, "archive", now);
    }
    schedule.mark_notes_published(&hash, now);
    for _ in 0..2 {
        select(&mut schedule, &catalog, &publication, now);
    }
    schedule.reset_source(&hash, Some(retry));
    schedule.reset_notes(&hash, Some(retry));
    catalog.update_by_hash(&id, |row| row.rating = 5);

    let early = retry - Duration::from_nanos(1);
    let held = select(&mut schedule, &catalog, &publication, early);
    assert!(held.source_scan.is_empty());
    assert_eq!(held.best_notes_hash, None);
    assert_eq!(schedule.demand(early).source_overdue, 0);
    let due = select(&mut schedule, &catalog, &publication, retry);
    assert_eq!(due.best_notes_hash.as_ref(), Some(&hash));
    assert_eq!(due.source_scan.len(), 1);
    assert_eq!(due.source_scan[0].entry.file_hash, hash);
    assert!(due.source_scan[0].source_selected);
    assert_eq!(schedule.demand(retry).source_overdue, 1);
}

#[test]
fn renamed_partial_and_notes_reconcile_under_one_slot_journal() {
    let mut schedule = KadPublishSchedule::new();
    let publication = SharedKadFilePublication::default();
    let mut catalog = IndexedSharedCatalog::from_entries((0..WIDTH * 2).map(entry).collect());
    let now = Instant::now();
    for row in catalog.iter() {
        schedule.mark_source_published(&row.file_hash, now, None);
        schedule.mark_keyword_published(&row.file_hash, "archive", now);
    }
    for _ in 0..2 {
        assert!(
            select(&mut schedule, &catalog, &publication, now)
                .source_scan
                .is_empty()
        );
    }
    let hash = catalog.last().unwrap().file_hash.clone();
    let id = hash.parse().unwrap();
    catalog.update_by_hash(&id, |row| {
        row.display_name = "replacement.iso".into();
        row.rating = 4;
    });
    let changed = select(&mut schedule, &catalog, &publication, now);
    assert_eq!(changed.best_notes_hash.as_deref(), Some(hash.as_str()));
    assert_eq!(changed.source_scan.len(), 1);
    assert_eq!(
        changed.source_scan[0].keyword_terms.as_ref().unwrap(),
        &["replacement"]
    );
    assert_eq!(schedule.candidate_work(), (1, 1, 2));
    assert!(!schedule.owns_keyword_attempt(&hash, "archive", now));
    schedule.mark_notes_published(&hash, now);
    schedule.mark_keyword_published(&hash, "replacement", now);
    catalog.update_by_hash(&id, |row| {
        row.verified_complete = false;
        row.complete_parts.push(true);
    });
    schedule.reset_source(&hash, None);
    let partial = select(&mut schedule, &catalog, &publication, now);
    assert_eq!(partial.source_scan.len(), 1);
    assert!(!partial.source_scan[0].completed);
    assert!(partial.source_scan[0].keyword_terms.is_none());
    assert_eq!(schedule.demand(now).keyword_eligible, catalog.len() - 1);
    catalog.upsert_verified(id, None);
    let removed = select(&mut schedule, &catalog, &publication, now);
    assert!(removed.source_scan.is_empty());
    assert_eq!(schedule.demand(now).eligible, catalog.len());
    assert!(!schedule.owns_notes_attempt(&hash, now));
}

// Count separately owned buffers and their capacities while the selection
// is live. Transient ranking storage, index maintenance and allocator overhead
// are excluded. No global instrumentation runs on other test threads.
fn returned_storage(window: &KadPublishCandidateSets) -> (usize, usize) {
    let (mut buffers, mut bytes) = (0, 0);
    let mut record = |capacity: usize| {
        buffers += usize::from(capacity != 0);
        bytes += capacity;
    };
    record(window.source_scan.capacity() * std::mem::size_of::<KadSourcePublishCandidate>());
    record(window.best_notes_hash.as_ref().map_or(0, String::capacity));
    for row in &window.source_scan {
        let entry = &row.entry;
        record(entry.file_hash.capacity());
        record(entry.display_name.capacity());
        record(entry.aich_root.as_ref().map_or(0, String::capacity));
        record(entry.upload_priority.capacity());
        record(entry.comment.capacity());
        if let Some(terms) = &row.keyword_terms {
            record(terms.capacity() * std::mem::size_of::<String>());
            for term in terms {
                record(term.capacity());
            }
        }
    }
    (buffers, bytes)
}

type LockedCatalog = tokio::sync::RwLock<IndexedSharedCatalog>;

#[derive(Default)]
struct SparseTicks {
    ticks: u32,
    elapsed: Duration,
    longest: Duration,
    peak_work: (usize, usize, usize),
    peak_buffers: usize,
    peak_bytes: usize,
    max_overdue: Duration,
}

impl SparseTicks {
    fn sample(
        &mut self,
        schedule: &mut KadPublishSchedule,
        catalog: &LockedCatalog,
        publication: &SharedKadFilePublication,
        now: Instant,
    ) -> KadPublishCandidateSets {
        // Mirror kad_publishable_shared_files_at. Time the work under the
        // read guard, excluding acquisition, contention and accounting.
        let guard = catalog.try_read().unwrap();
        let start = Instant::now();
        let window = select(schedule, &guard, publication, now);
        let elapsed = start.elapsed();
        drop(guard);
        self.ticks += 1;
        self.elapsed += elapsed;
        self.longest = self.longest.max(elapsed);
        let (buffers, bytes) = returned_storage(&window);
        self.peak_buffers = self.peak_buffers.max(buffers);
        self.peak_bytes = self.peak_bytes.max(bytes);
        let (visited, tokenized, ranked) = schedule.candidate_work();
        self.peak_work.0 = self.peak_work.0.max(visited);
        self.peak_work.1 = self.peak_work.1.max(tokenized);
        self.peak_work.2 = self.peak_work.2.max(ranked);
        let demand = schedule.demand(now);
        assert!(demand.complete);
        let catalog = catalog.try_read().unwrap();
        assert_eq!(demand.eligible, catalog.len());
        assert_eq!(demand.keyword_eligible, catalog.completed_verified_len());
        self.max_overdue = self
            .max_overdue
            .max(demand.max_source_overdue)
            .max(demand.max_keyword_overdue);
        window
    }

    fn report(&self, case: &str) {
        let (visited, tokenized, ranked) = self.peak_work;
        eprintln!(
            "kad_sparse base=100000 case={case} ticks={} peak_visited={visited} peak_retokenized={tokenized} peak_ranked={ranked} read_guard_mean_ns={} read_guard_max_ns={} peak_returned_buffers={} peak_returned_capacity_bytes={} max_overdue_s={}",
            self.ticks,
            (self.elapsed / self.ticks).as_nanos(),
            self.longest.as_nanos(),
            self.peak_buffers,
            self.peak_bytes,
            self.max_overdue.as_secs()
        );
    }
}

fn check_sparse_mutations(
    schedule: &mut KadPublishSchedule,
    catalog: &mut LockedCatalog,
    publication: &SharedKadFilePublication,
    now: Instant,
) {
    // Measure warm-index ticks only. The initial catalog reconciliation and
    // bounded scan are covered by the existing build measurement below.
    let base = catalog.get_mut().len();
    let mut check = |samples: &mut SparseTicks, catalog: &LockedCatalog| {
        let actual = samples.sample(schedule, catalog, publication, now);
        let (visited, tokenized, ranked) = schedule.candidate_work();
        assert!(visited <= 1 && tokenized <= 1 && ranked <= 5);

        // The prefix stays fresh at frozen time. Only the appended suffix
        // has never published. Distinct priorities keep its reference order
        // independent of the sequence offset used for rank jitter.
        let catalog = catalog.try_read().unwrap();
        let expected = compute_kad_publish_candidates(
            &catalog[base..],
            schedule,
            now,
            1_700_000_000_000,
            WIDTH,
        );
        assert_eq!(actual.source_item_count, catalog.len());
        assert_eq!(actual.source_scan, expected.source_scan);
        assert_eq!(actual.best_notes_hash, expected.best_notes_hash);
    };

    let mut unchanged = SparseTicks::default();
    for _ in 0..WIDTH {
        check(&mut unchanged, catalog);
    }
    assert_eq!(unchanged.peak_work, (0, 0, 0));
    assert_eq!(unchanged.max_overdue, Duration::ZERO);
    assert_eq!(unchanged.peak_buffers, 0);
    assert_eq!(unchanged.peak_bytes, 0);
    unchanged.report("unchanged");

    let mut inserts = SparseTicks::default();
    let mut removals = SparseTicks::default();
    catalog.get_mut().push(entry(base + 1));
    check(&mut inserts, catalog);
    assert_eq!(inserts.peak_work, (1, 1, 2));

    // Debug upsert verifies the entire hash index after every removal.
    // Exercise both orders there and sustain churn for a full width in release.
    let rounds = if cfg!(debug_assertions) { 4 } else { WIDTH };
    for i in 0..rounds {
        let mut next = entry(base + 2 + i);
        if i.is_multiple_of(2) {
            next.upload_priority = "release".into();
            next.rating = 4;
        }
        let previous = catalog.get_mut()[base].parsed_hash().unwrap();
        catalog.get_mut().push(next);
        check(&mut inserts, catalog);
        catalog.get_mut().upsert_verified(previous, None);
        check(&mut removals, catalog);
    }
    inserts.report("insert");
    removals.report("swap_remove");

    let id = catalog.get_mut()[base].parsed_hash().unwrap();
    let mut rename = SparseTicks::default();
    assert!(
        catalog
            .get_mut()
            .update_by_hash(&id, |row| row.display_name = "renamed.iso".into())
    );
    check(&mut rename, catalog);
    rename.report("rename");

    let mut partial = SparseTicks::default();
    assert!(catalog.get_mut().update_by_hash(&id, |row| {
        row.verified_complete = false;
        row.complete_parts.push(true);
    }));
    check(&mut partial, catalog);
    partial.report("partial");

    catalog.get_mut().upsert_verified(id, None);
    let mut removed = SparseTicks::default();
    check(&mut removed, catalog);
    removed.report("remove_tail");
    assert_eq!(catalog.get_mut().len(), base);
}

#[test]
fn bounded_index_reaches_a_restored_tail_clock_under_churn_then_tracks_rollover() {
    const TOTAL: usize = 100_000;
    let mut schedule = KadPublishSchedule::new();
    let publication = SharedKadFilePublication::default();
    let mut catalog = IndexedSharedCatalog::from_entries((1..=TOTAL).map(entry).collect());
    let now = Instant::now();
    let tail = catalog.last().unwrap().file_hash.clone();
    for row in catalog.iter() {
        if row.file_hash != tail {
            schedule.mark_source_published(&row.file_hash, now, None);
        }
        schedule.mark_keyword_published(&row.file_hash, "archive", now);
    }
    let age = KAD_SOURCE_REPUBLISH_INTERVAL.as_secs() + 73;
    schedule.hydrate_published(
        MetadataKadOutboundPublish {
            file_hash: tail.clone(),
            key: MetadataKadOutboundPublishKey::Source,
            published_at_s: 1_700_000_000 - age as i64,
            source_route: None,
        },
        1_700_000_000,
        now,
    );

    let first = catalog[0].parsed_hash().unwrap();
    let start = Instant::now();
    let mut observed = 0;
    let mut retokenized = 0;
    let mut ranked = 0;
    let rounds = TOTAL.div_ceil(WIDTH);
    for tick in 1..=rounds {
        // A repeated metadata edit must not restart the scan at the head.
        catalog.update_by_hash(&first, |row| {
            row.display_name = format!(
                "archive.{}",
                if tick.is_multiple_of(2) { "iso" } else { "bin" }
            )
        });
        let window = select(&mut schedule, &catalog, &publication, now);
        let work = schedule.candidate_work();
        assert!(work.0 <= WIDTH + 1 && work.1 <= WIDTH + 1);
        observed += work.0;
        retokenized += work.1;
        ranked += work.2;
        if tick < rounds {
            assert!(window.source_scan.is_empty());
            assert!(!schedule.demand(now).complete);
        } else {
            assert_eq!(window.source_scan.len(), 1);
            assert_eq!(window.source_scan[0].entry.file_hash, tail);
        }
    }
    let build = start.elapsed();
    let due = schedule.demand(now);
    assert!(due.complete);
    assert_eq!(due.source_overdue, 1);
    assert_eq!(due.max_source_overdue, Duration::from_secs(73));
    let mut catalog = LockedCatalog::new(catalog);
    let mut single = SparseTicks::default();
    let hit = single.sample(&mut schedule, &catalog, &publication, now);
    assert_eq!(hit.source_scan.len(), 1);
    assert_eq!(hit.source_scan[0].entry.file_hash, tail);
    assert!(hit.source_scan[0].source_selected && hit.source_scan[0].keyword_terms.is_none());
    assert_eq!(single.peak_work, (0, 0, 1));
    assert_eq!(single.max_overdue, due.max_source_overdue);
    assert!(single.peak_buffers > 0);
    single.report("restored_tail");

    schedule.mark_source_published(&tail, now, None);
    let start = Instant::now();
    for _ in 0..1_000 {
        assert!(
            select(&mut schedule, catalog.get_mut(), &publication, now)
                .source_scan
                .is_empty()
        );
        assert_eq!(schedule.candidate_work(), (0, 0, 0));
    }
    let quiet = start.elapsed();
    check_sparse_mutations(&mut schedule, &mut catalog, &publication, now);
    let catalog = catalog.into_inner();
    let source = now + KAD_SOURCE_REPUBLISH_INTERVAL;
    assert_eq!(
        schedule
            .demand(source - Duration::from_nanos(1))
            .source_overdue,
        0
    );
    let start = Instant::now();
    let window = select(&mut schedule, &catalog, &publication, source);
    let rollover = start.elapsed();
    assert_eq!(window.source_scan.len(), WIDTH);
    assert_eq!(schedule.candidate_work(), (0, 0, WIDTH));
    assert!(
        window
            .source_scan
            .iter()
            .all(|row| row.keyword_terms.is_none())
    );
    let initial = schedule.demand(source);
    assert!(!initial.complete && initial.source_overdue < TOTAL);
    for _ in 0..TOTAL.div_ceil(4 * WIDTH) {
        schedule.demand(source);
    }
    let demand = schedule.demand(source);
    assert!(demand.complete);
    assert_eq!(demand.source_overdue, TOTAL);
    assert_eq!(demand.keyword_overdue, 0);
    let keyword = now + KAD_KEYWORD_REPUBLISH_INTERVAL;
    assert_eq!(
        schedule
            .demand(keyword - Duration::from_nanos(1))
            .keyword_overdue,
        0
    );
    let selection = select(&mut schedule, &catalog, &publication, keyword);
    assert!(selection.source_scan.len() <= WIDTH);
    let trigger = &selection
        .source_scan
        .iter()
        .find(|row| row.keyword_terms.is_some())
        .unwrap()
        .entry
        .file_hash;
    let start = Instant::now();
    let packet = schedule.keyword_files(
        &catalog,
        keyword,
        1,
        trigger,
        "archive",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
    );
    let packet_time = start.elapsed();
    assert_eq!(packet.len(), KAD_KEYWORD_PUBLISH_FILE_LIMIT);
    assert_eq!(packet[0].file_hash, *trigger);
    eprintln!(
        "100k incremental Kad: rounds={rounds} rows={observed} retokenized={retokenized} ranked={ranked} build={build:?} quiet_1000={quiet:?} expiry={rollover:?} keyword={packet_time:?}"
    );
}
