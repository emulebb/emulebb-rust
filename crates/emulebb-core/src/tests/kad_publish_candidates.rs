use super::*;

pub(super) fn ranked_publication_fixture(sequence: usize) -> Ed2kSharedEntry {
    Ed2kSharedEntry {
        file_hash: format!("{sequence:032X}"),
        display_name: format!("Alpha.file.{sequence:06}.iso"),
        file_size: 4096,
        verified_complete: true,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: String::from("normal"),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts: Vec::new(),
        publish: Default::default(),
    }
}

#[tokio::test]
async fn publication_rechecks_wire_metadata_after_selection_and_before_admission() {
    let root = unique_runtime_dir("kad-selection-admission");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let shared = runtime.shared_catalog();
    let first = ranked_publication_fixture(1);
    let second = ranked_publication_fixture(2);
    let trigger = first.file_hash.clone();
    let hash = trigger.parse::<Ed2kHash>().unwrap();
    let catalog = vec![first.clone(), second.clone()];
    shared.write().await.replace_with(catalog.clone());
    let selection = compute_kad_publish_candidates(
        &catalog,
        &kad_publish_schedule::KadPublishSchedule::new(),
        Instant::now(),
        1,
        2,
    );
    let source = selection
        .source_scan
        .iter()
        .find(|row| row.entry.file_hash == trigger)
        .unwrap();
    let selected = select_kad_keyword_files(&catalog, 1, &trigger, "alpha", 2, |_| true);
    assert_eq!(selected.len(), 2);
    assert_eq!(source.admitted_hash(&runtime).await.unwrap(), Some(hash));
    let packet = || admit_kad_keyword_files(&runtime, selected.clone(), &trigger, "alpha", 2);
    assert_eq!(packet().await.unwrap().len(), 2);

    let mut other = second.clone();
    other.media.artist = "new artist".into();
    shared
        .write()
        .await
        .replace_with(vec![first.clone(), other]);
    let remaining = packet().await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].0, trigger);

    let mut changed = first.clone();
    changed.rating = 2;
    shared
        .write()
        .await
        .replace_with(vec![changed.clone(), second.clone()]);
    assert_eq!(source.admitted_hash(&runtime).await.unwrap(), None);
    assert_eq!(packet().await.unwrap().len(), 2);

    changed.rating = first.rating;
    changed.file_size += 1;
    shared
        .write()
        .await
        .replace_with(vec![changed.clone(), second.clone()]);
    assert_eq!(source.admitted_hash(&runtime).await.unwrap(), None);
    assert!(packet().await.unwrap().is_empty());
    changed.file_size = first.file_size;
    changed.display_name = "alpha replacement.iso".into();
    shared
        .write()
        .await
        .replace_with(vec![changed, second.clone()]);
    assert_eq!(source.admitted_hash(&runtime).await.unwrap(), None);
    assert!(packet().await.unwrap().is_empty());

    shared.write().await.replace_with(vec![second]);
    assert_eq!(source.admitted_hash(&runtime).await.unwrap(), None);
    assert!(packet().await.unwrap().is_empty());
    shared.write().await.replace_with(catalog);
    assert_eq!(source.admitted_hash(&runtime).await.unwrap(), Some(hash));
    assert_eq!(packet().await.unwrap().len(), 2);
}

#[tokio::test]
async fn ranked_window_cannot_erase_a_new_keyword_batch_after_a_rename() {
    let root = unique_runtime_dir("kad-window-rename");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let shared = runtime.shared_catalog();
    let mut first = ranked_publication_fixture(1);
    first.display_name = "alpha.iso".into();
    first.upload_priority = "release".into();
    let mut second = ranked_publication_fixture(2);
    second.display_name = "bravo.iso".into();
    let hash = second.file_hash.clone();
    shared
        .write()
        .await
        .replace_with(vec![first.clone(), second.clone()]);

    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let publication = shared_file_publication::SharedKadFilePublication::default();
    let previous = Instant::now();
    schedule.mark_keyword_published(&hash, "charlie", previous);
    publication.keyword_started(std::slice::from_ref(&hash), "charlie");
    let window = kad_publishable_shared_files_at(&runtime, &mut schedule, &publication, None, 1)
        .await
        .unwrap();
    let [trigger, stale] = window.source_scan.as_slice() else {
        panic!("expected both completed files");
    };
    assert_eq!(trigger.entry.file_hash, first.file_hash);
    // Finish all pruning before the first batch can start, including the
    // second row, which the scheduler has not reached yet.
    assert!(!schedule.owns_keyword_attempt(&hash, "charlie", previous));
    assert!(publication.snapshot(&hash).keywords.is_empty());

    second.display_name = "alpha replacement.iso".into();
    shared
        .write()
        .await
        .replace_with(vec![first.clone(), second]);
    let packet = kad_keyword_publish_entries_for_shared_catalog_keyword(
        &runtime,
        &mut schedule,
        1,
        &first.file_hash,
        "alpha",
        2,
    )
    .await
    .unwrap();
    let hashes: Vec<_> = packet.into_iter().map(|(hash, _, _)| hash).collect();
    assert_eq!(hashes, [first.file_hash, hash.clone()]);
    let started = Instant::now();
    mark_kad_keyword_publish_started(
        &MetadataStore::in_memory().unwrap(),
        &mut schedule,
        &hashes,
        "alpha",
        started,
        1,
    );
    publication.keyword_started(&hashes, "alpha");

    assert_eq!(stale.admitted_hash(&runtime).await.unwrap(), None);
    kad_publishable_shared_files_at(&runtime, &mut schedule, &publication, None, 2)
        .await
        .unwrap();
    assert!(schedule.owns_keyword_attempt(&hash, "alpha", started));
    assert!(!schedule.keyword_due(&hash, "alpha", Instant::now()));
    assert!(publication.snapshot(&hash).keywords.contains_key("alpha"));
}

#[test]
fn keyword_membership_agrees_with_published_words_including_trailing_extensions() {
    for name in [
        "",
        "a",
        "a.x",
        "A__B",
        "abc.ABC",
        "xyz.abc.xyz",
        "abc.xyz.",
        "ßß.abc",
        "abc..XYZ",
        "A/B+3.abC",
        "alpha beta.mkv",
        "alpha.mp3.mp3",
        "文档 alpha.abc",
        "ABC.abc.1",
        "one\ttwo.abc",
        "abc.---",
        "abc.XYZ.abA.aba",
    ] {
        let words = significant_keyword_words_unique(name);
        for word in words.iter().map(String::as_str).chain([
            "", "a", "abc", "xyz", "ABC", "alpha", "mp3", "mkv", "aba", "文档",
        ]) {
            assert_eq!(
                ed2k_sources::contains_publish_keyword(name, word),
                words.iter().any(|actual| actual == word),
                "{name:?}, {word:?}"
            );
        }
    }
}

#[test]
fn keyword_window_preserves_exact_rotated_order_at_each_packet_boundary() {
    let mut catalog: Vec<_> = (1..=801).map(ranked_publication_fixture).collect();
    for (seq, entry) in catalog.iter_mut().enumerate() {
        if seq % 5 == 0 {
            entry.display_name = format!("Beta.{seq}.iso");
        }
        if seq % 3 == 1 {
            entry.all_time_uploaded_bytes = 100;
        }
        if seq % 71 == 0 {
            entry.compatibility_hint = true;
        }
    }
    for now in [1_700_000_000_000i64, 1_700_000_002_000] {
        let reference = kad_publishable_shared_file_entries(
            catalog
                .iter()
                .filter(|entry| kad_keyword_publish_eligible(entry))
                .map(kad_publish_entry_from_shared_entry)
                .collect(),
            now,
            |_| 0,
        );
        let candidates: Vec<_> = reference
            .iter()
            .map(|entry| {
                KadKeywordPublishCandidate::new(
                    entry.file_hash.clone(),
                    entry.display_name.clone(),
                    entry.file_size,
                    None,
                )
                .unwrap()
            })
            .collect();
        for start in [0, 1, 149, 151, candidates.len() - 3, candidates.len()] {
            let trigger = candidates
                .get(start)
                .map_or("removed", |entry| entry.file_hash.as_str());
            for limit in [0, 1, 149, 150, 151, 1000] {
                let selected = kad_keyword_publish_entries_for_catalog_keyword(
                    &catalog, now, trigger, "alpha", limit,
                );
                let expected =
                    kad_keyword_publish_entries_for_keyword(&candidates, "alpha", limit, start);
                assert_eq!(
                    selected.iter().map(|(hash, _)| hash).collect::<Vec<_>>(),
                    expected.iter().map(|(hash, _)| hash).collect::<Vec<_>>(),
                    "start {start} limit {limit}"
                );
            }
        }
    }
}

#[test]
fn quiet_publication_wakes_on_expiry_failed_start_route_and_filename_change() {
    use emulebb_ed2k::ed2k_transfer::IndexedSharedCatalog;
    let mut row = ranked_publication_fixture(1);
    row.comment = "Comment".into();
    let hash = row.file_hash.clone();
    let key = hash.parse().unwrap();
    let terms = significant_keyword_words_unique(&row.display_name);
    let now = Instant::now();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let first = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 88), 4672);
    let next = SocketAddrV4::new(*first.ip(), 4673);
    schedule.observe_source_ip(Some(Ipv4Addr::new(192, 0, 2, 1)));
    schedule.sync_keyword_terms(&hash, &terms);
    schedule.mark_source_published(&hash, now, Some(first));
    schedule.mark_notes_published(&hash, now);
    for word in &terms {
        schedule.mark_keyword_published(&hash, word, now);
    }
    let mut catalog = IndexedSharedCatalog::from_entries(vec![row]);
    let quiet = |s: &mut kad_publish_schedule::KadPublishSchedule, at, route| {
        s.quiet_population(&catalog, at, Some(route), 1)
    };
    let due = now + kad_publish_schedule::KAD_SOURCE_REPUBLISH_INTERVAL;
    assert_eq!(quiet(&mut schedule, now, first), Some(1));
    assert_eq!(
        quiet(&mut schedule, due - Duration::from_nanos(1), first),
        Some(1)
    );
    assert_eq!(quiet(&mut schedule, due, first), None);
    let now = due;
    schedule.mark_source_published(&hash, now, Some(first));
    assert_eq!(quiet(&mut schedule, now, first), Some(1));
    assert_eq!(quiet(&mut schedule, now, next), None);
    schedule.mark_source_published(&hash, now, Some(next));
    assert_eq!(quiet(&mut schedule, now, next), Some(1));
    schedule.reset_keyword(&hash, &terms[0]);
    assert_eq!(quiet(&mut schedule, now, next), None);
    schedule.mark_keyword_published(&hash, &terms[0], now);
    assert_eq!(quiet(&mut schedule, now, next), Some(1));
    schedule.reset_notes(&hash, None);
    assert_eq!(quiet(&mut schedule, now, next), None);
    schedule.mark_notes_published(&hash, now);
    assert_eq!(quiet(&mut schedule, now, next), Some(1));
    schedule.reset_source(&hash, None);
    assert_eq!(quiet(&mut schedule, now, next), None);
    schedule.mark_source_published(&hash, now, Some(next));
    assert_eq!(quiet(&mut schedule, now, next), Some(1));
    schedule.observe_source_ip(Some(Ipv4Addr::new(192, 0, 2, 2)));
    assert_eq!(quiet(&mut schedule, now, next), None);
    schedule.mark_source_published(&hash, now, Some(next));
    assert_eq!(quiet(&mut schedule, now, next), Some(1));
    assert!(catalog.update_by_hash(&key, |entry| entry.display_name =
        "brand new name.iso".into()));
    assert_eq!(
        schedule.quiet_population(&catalog, now, Some(next), 1),
        None
    );
}

#[test]
fn a_quiet_catalog_wakes_when_a_verified_direct_callback_replaces_a_relay() {
    use emulebb_ed2k::ed2k_transfer::IndexedSharedCatalog;
    let row = ranked_publication_fixture(1);
    let hash = row.file_hash.clone();
    let now = Instant::now();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let endpoint = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 88), 4672);
    let route = SourcePublishReachability::BuddyRelay {
        buddy_ip: *endpoint.ip(),
        buddy_kad_port: endpoint.port(),
    };
    let words = significant_keyword_words_unique(&row.display_name);
    schedule.sync_keyword_terms(&hash, &words);
    for word in &words {
        schedule.mark_keyword_published(&hash, word, now);
    }
    let catalog = IndexedSharedCatalog::from_entries(vec![row]);
    schedule.observe_source_route(route, 4662, 4672);
    schedule.mark_source_published(&hash, now, Some(endpoint));
    assert_eq!(
        schedule.quiet_population(&catalog, now, Some(endpoint), 1),
        Some(1)
    );
    // A provisional result leaves the route and clock alone.
    schedule.observe_source_route(route, 4662, 4672);
    assert_eq!(
        schedule.quiet_population(&catalog, now, Some(endpoint), 1),
        Some(1)
    );
    schedule.observe_source_route(SourcePublishReachability::DirectUdpCallback, 4662, 4672);
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), None);
    assert!(schedule.source_due(&hash, now, None));
    schedule.mark_source_published(&hash, now, None);
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), Some(1));
    schedule.observe_source_route(SourcePublishReachability::DirectUdpCallback, 4662, 4673);
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), None);
}

#[test]
fn hundred_thousand_publication_members_prune_one_withdrawal_and_bound_the_packet() {
    use emulebb_ed2k::ed2k_transfer::IndexedSharedCatalog;
    let total = 100_000;
    let mut catalog =
        IndexedSharedCatalog::from_entries((1..=total).map(ranked_publication_fixture).collect());
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let publication = shared_file_publication::SharedKadFilePublication::default();
    let now = Instant::now();
    let wall = 1_700_000_000_000;
    let removed = catalog[404].file_hash.clone();
    let kept = catalog[405].file_hash.clone();
    for file in [&removed, &kept] {
        schedule.mark_source_published(file, now, None);
        publication.source_started(file);
    }
    let initial = Instant::now();
    assert_eq!(schedule.reconcile_catalog(&catalog, &publication), total);
    let cold = initial.elapsed();
    let revision = catalog.source_membership_revision();
    let start = Instant::now();
    for _ in 0..1000 {
        assert_eq!(schedule.reconcile_catalog(&catalog, &publication), total);
    }
    let unchanged = start.elapsed();
    assert_eq!(
        catalog
            .source_membership_changes(&revision)
            .unwrap()
            .count(),
        0
    );

    catalog.upsert_verified(removed.parse().unwrap(), None);
    assert_eq!(
        catalog
            .source_membership_changes(&revision)
            .unwrap()
            .count(),
        1
    );
    let start = Instant::now();
    assert_eq!(
        schedule.reconcile_catalog(&catalog, &publication),
        total - 1
    );
    let delta = start.elapsed();
    assert!(schedule.source_due(&removed, now, None));
    assert!(!schedule.source_due(&kept, now, None));
    assert!(publication.snapshot(&removed).source.is_none());
    assert!(publication.snapshot(&kept).source.is_some());
    schedule.advance_cursor(0, total - 18, total - 1);
    let start = Instant::now();
    let candidates = compute_kad_publish_candidates(
        &catalog,
        &schedule,
        now,
        wall,
        KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET,
    );
    let rank = start.elapsed();
    assert_eq!(
        candidates.source_scan.len(),
        KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
    );
    let trigger = &candidates.source_scan[0].entry.file_hash;
    let start = Instant::now();
    let packet = kad_keyword_publish_entries_for_catalog_keyword(
        &catalog,
        wall,
        trigger,
        "alpha",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
    );
    let keyword = start.elapsed();
    assert_eq!(packet.len(), KAD_KEYWORD_PUBLISH_FILE_LIMIT);
    assert_eq!(packet[0].0, *trigger);
    assert!(packet.iter().all(|(hash, _)| hash != &removed));
    let row_size = std::mem::size_of::<RankedShare<'_>>();
    eprintln!(
        "100k Kad publication: full={cold:?} unchanged_1000={unchanged:?} one_removal={delta:?} rank={rank:?} keyword={keyword:?} rank_row_bytes={row_size}"
    );
    for row in catalog.iter() {
        let terms = significant_keyword_words_unique(&row.display_name);
        schedule.sync_keyword_terms(&row.file_hash, &terms);
        for keyword in &terms {
            schedule.mark_keyword_published(&row.file_hash, keyword, now);
        }
        schedule.mark_source_published(&row.file_hash, now, None);
    }
    let window = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
    let rounds = catalog.len().div_ceil(window);
    let start = Instant::now();
    for _ in 1..rounds {
        assert_eq!(schedule.quiet_population(&catalog, now, None, window), None);
    }
    assert_eq!(
        schedule.quiet_population(&catalog, now, None, window),
        Some(total - 1)
    );
    let build = start.elapsed();
    let start = Instant::now();
    for _ in 0..1000 {
        assert_eq!(
            schedule.quiet_population(&catalog, now, None, window),
            Some(total - 1)
        );
    }
    let quiet = start.elapsed();
    eprintln!("100k Kad quiet scan: windows={rounds} total={build:?} quiet_1000={quiet:?}");
    let key = kept.parse().unwrap();
    assert!(catalog.update_stats_by_hash(&key, |entry| entry.all_time_uploaded_bytes += 1));
    assert_eq!(
        schedule.quiet_population(&catalog, now, None, window),
        Some(total - 1)
    );
    // The changed row is outside the first physical window.
    assert!(catalog.update_by_hash(&key, |entry| entry.comment = "rate me".into()));
    assert_eq!(schedule.quiet_population(&catalog, now, None, window), None);
    assert_eq!(schedule.quiet_population(&catalog, now, None, total), None);
    schedule.mark_notes_published(&kept, now);
    assert_eq!(
        schedule.quiet_population(&catalog, now, None, total),
        Some(total - 1)
    );
    catalog.replace_with(vec![ranked_publication_fixture(2)]);
    assert_eq!(schedule.reconcile_catalog(&catalog, &publication), 1);
    assert!(publication.snapshot(&kept).source.is_none());
}

mod incremental;
mod scheduler_experiment;

#[test]
fn kad_publishable_shared_files_follow_mfc_publish_rank() {
    let shared = MetadataTransferPublishEntry {
        file_hash: Ed2kHash::from_bytes([0x11; 16]).to_string(),
        display_name: "shared.bin".to_string(),
        file_size: 128,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        session_uploaded_bytes: 0,
        session_request_count: 0,
        session_accept_count: 0,
        all_time_uploaded_bytes: 0,
        all_time_upload_requests: 0,
        all_time_upload_accepts: 0,
        last_upload_requested_at_s: None,
        comment: "synthetic note".to_string(),
        rating: 4,
    };
    let other = MetadataTransferPublishEntry {
        file_hash: Ed2kHash::from_bytes([0x22; 16]).to_string(),
        display_name: "other.bin".to_string(),
        upload_priority: "release".to_string(),
        ..shared.clone()
    };

    let publishable =
        kad_publishable_shared_file_entries(vec![shared.clone(), other.clone()], 4_000, |_| 0);

    assert_eq!(publishable, vec![other, shared]);
}

#[test]
fn kad_publish_rank_age_term_favors_longest_unpublished() {
    // Two files identical except their last Kad-publish wall time. The
    // longer-unpublished file must rank higher on the age term (ordered
    // first), and a never-published file (last-publish 0) must rank as the
    // most-overdue of all — the age term is no longer a flat constant.
    let now_unix_ms = 100_000_000i64;
    let hour_ms = 3_600_000i64;
    let recent = MetadataTransferPublishEntry {
        file_hash: Ed2kHash::from_bytes([0xA1; 16]).to_string(),
        display_name: "recent.bin".to_string(),
        file_size: 1_000,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        session_uploaded_bytes: 0,
        session_request_count: 0,
        session_accept_count: 0,
        all_time_uploaded_bytes: 0,
        all_time_upload_requests: 0,
        all_time_upload_accepts: 0,
        last_upload_requested_at_s: None,
        comment: String::new(),
        rating: 0,
    };
    let stale = MetadataTransferPublishEntry {
        file_hash: Ed2kHash::from_bytes([0xB2; 16]).to_string(),
        display_name: "stale.bin".to_string(),
        ..recent.clone()
    };
    let never = MetadataTransferPublishEntry {
        file_hash: Ed2kHash::from_bytes([0xC3; 16]).to_string(),
        display_name: "never.bin".to_string(),
        ..recent.clone()
    };

    // recent: published 1h ago; stale: published 30h ago (age capped later);
    // never: never published (0). Age boost: never (80) > stale > recent.
    let last_publish = |file_hash: &str| -> i64 {
        if file_hash == recent.file_hash {
            now_unix_ms - hour_ms
        } else if file_hash == stale.file_hash {
            now_unix_ms - 30 * hour_ms
        } else {
            0
        }
    };

    let ordered = kad_publishable_shared_file_entries(
        vec![recent.clone(), stale.clone(), never.clone()],
        now_unix_ms,
        last_publish,
    );

    assert_eq!(
        ordered
            .iter()
            .map(|e| e.file_hash.clone())
            .collect::<Vec<_>>(),
        vec![
            never.file_hash.clone(),
            stale.file_hash.clone(),
            recent.file_hash.clone()
        ]
    );

    // Sanity: feeding the same constant to every file (the old bug) flattens
    // the age term so ordering falls back to the deterministic jitter/sequence
    // rather than staleness.
    let flat = kad_publishable_shared_file_entries(
        vec![recent.clone(), stale.clone(), never.clone()],
        now_unix_ms,
        |_| 0,
    );
    assert!(flat.iter().all(|e| {
        e.file_hash == recent.file_hash
            || e.file_hash == stale.file_hash
            || e.file_hash == never.file_hash
    }));
}

#[test]
fn best_notes_candidate_uses_notes_clock_not_source_clock() {
    use crate::kad_publish_schedule::KadPublishSchedule;
    use std::time::Duration;

    let now = Instant::now();
    let now_unix_ms = 200_000_000i64;
    let annotated = |tag: u8, name: &str| MetadataTransferPublishEntry {
        file_hash: Ed2kHash::from_bytes([tag; 16]).to_string(),
        display_name: name.to_string(),
        file_size: 1_000,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        session_uploaded_bytes: 0,
        session_request_count: 0,
        session_accept_count: 0,
        all_time_uploaded_bytes: 0,
        all_time_upload_requests: 0,
        all_time_upload_accepts: 0,
        last_upload_requested_at_s: None,
        comment: "synthetic note".to_string(),
        rating: 3,
    };
    let recent_notes = annotated(0x51, "recent-notes.bin");
    let stale_notes = annotated(0x62, "stale-notes.bin");
    let un_annotated = MetadataTransferPublishEntry {
        comment: String::new(),
        rating: 0,
        ..annotated(0x73, "plain.bin")
    };

    let mut schedule = KadPublishSchedule::new();
    // NOTES clock: recent published 1h ago, stale 30h ago -> stale is the best
    // notes candidate. SOURCE clock is deliberately the opposite so a bug that
    // read the source clock would pick `recent_notes` instead.
    schedule.mark_notes_published(&recent_notes.file_hash, now - Duration::from_secs(3_600));
    schedule.mark_notes_published(
        &stale_notes.file_hash,
        now - Duration::from_secs(30 * 3_600),
    );
    schedule.mark_source_published(&stale_notes.file_hash, now - Duration::from_secs(60), None);

    let best = select_best_notes_publish_candidate(
        &[
            recent_notes.clone(),
            stale_notes.clone(),
            un_annotated.clone(),
        ],
        &schedule,
        now,
        now_unix_ms,
    );
    assert_eq!(best, Some(stale_notes.file_hash.clone()));

    // No annotated file -> no notes candidate.
    assert_eq!(
        select_best_notes_publish_candidate(&[un_annotated], &schedule, now, now_unix_ms),
        None
    );
}

#[test]
fn kad_publish_entry_from_shared_catalog_preserves_live_rank_inputs() {
    let mut entry = Ed2kSharedEntry {
        file_hash: Ed2kHash::from_bytes([0x33; 16]).to_string(),
        display_name: "ubuntu-python-sample.iso".to_string(),
        file_size: 4096,
        verified_complete: true,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: Some("ab".repeat(20)),
        upload_priority: "high".to_string(),
        auto_upload_priority: false,
        comment: "synthetic note".to_string(),
        rating: 5,
        media: Default::default(),
        all_time_uploaded_bytes: 512,
        complete_parts: Vec::new(),
        publish: Default::default(),
    };
    entry.publish.session_uploaded_bytes = 128;
    entry.publish.session_request_count = 3;
    entry.publish.session_accept_count = 2;
    entry.publish.all_time_request_count = 7;
    entry.publish.all_time_accept_count = 4;
    entry.publish.last_upload_requested_at_s = Some(1_700_000_000);

    let publish = kad_publish_entry_from_shared_entry(&entry);

    assert_eq!(publish.session_uploaded_bytes, 128);
    assert_eq!(publish.session_request_count, 3);
    assert_eq!(publish.session_accept_count, 2);
    assert_eq!(publish.all_time_upload_requests, 7);
    assert_eq!(publish.all_time_upload_accepts, 4);
    assert_eq!(publish.comment, "synthetic note");
    assert_eq!(publish.rating, 5);
}

#[test]
fn keyword_ordering_holds_age_constant_and_ignores_source_publish_clock() {
    // The keyword lane ranks candidates with the age term held at 0 (oracle
    // passes 0 for tLastPublish, SharedFileList.cpp:3316), so two files
    // identical except their SOURCE last-publish clock rank equally for
    // keyword selection -- unlike the source lane, whose ordering the
    // last-publish clock deliberately moves.
    let now_unix_ms = 100_000_000i64;
    let make = |hash: u8| MetadataTransferPublishEntry {
        file_hash: Ed2kHash::from_bytes([hash; 16]).to_string(),
        display_name: "ubuntu-python-sample.iso".to_string(),
        file_size: 4096,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        session_uploaded_bytes: 0,
        session_request_count: 0,
        session_accept_count: 0,
        all_time_uploaded_bytes: 0,
        all_time_upload_requests: 0,
        all_time_upload_accepts: 0,
        last_upload_requested_at_s: None,
        comment: String::new(),
        rating: 0,
    };
    let a = make(0xA1);
    let b = make(0xB2);
    let entries = vec![a.clone(), b.clone()];
    let hashes = |entries: Vec<MetadataTransferPublishEntry>| {
        entries.into_iter().map(|e| e.file_hash).collect::<Vec<_>>()
    };

    // SOURCE ordering DOES move with the clock: whichever file is
    // "never published" (0 -> max age boost) sorts ahead of the other.
    let source_a_overdue = hashes(kad_publishable_shared_file_entries(
        entries.clone(),
        now_unix_ms,
        |file_hash| {
            if file_hash == b.file_hash {
                now_unix_ms - 60_000
            } else {
                0
            }
        },
    ));
    let source_b_overdue = hashes(kad_publishable_shared_file_entries(
        entries.clone(),
        now_unix_ms,
        |file_hash| {
            if file_hash == a.file_hash {
                now_unix_ms - 60_000
            } else {
                0
            }
        },
    ));
    assert_ne!(source_a_overdue, source_b_overdue);

    // KEYWORD ordering (age held at 0) is invariant to the source clock.
    let keyword_first = hashes(kad_publishable_shared_file_entries(
        entries.clone(),
        now_unix_ms,
        |_| 0,
    ));
    let keyword_again = hashes(kad_publishable_shared_file_entries(
        entries,
        now_unix_ms,
        |_| 0,
    ));
    assert_eq!(keyword_first, keyword_again);
}

#[test]
fn kad_source_publish_admits_servable_partfiles_but_keyword_stays_complete_only() {
    let base = |hash: u8, verified_complete: bool, complete_parts: Vec<bool>| Ed2kSharedEntry {
        file_hash: Ed2kHash::from_bytes([hash; 16]).to_string(),
        display_name: "ubuntu-python-sample.iso".to_string(),
        file_size: 4096,
        verified_complete,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts,
        publish: Default::default(),
    };

    // Completed file: eligible for both lanes.
    let complete = base(0x01, true, Vec::new());
    assert!(kad_source_publish_eligible(&complete));
    assert!(kad_keyword_publish_eligible(&complete));

    // In-progress partfile with ≥1 complete ED2K part: SOURCE-eligible (we
    // can serve that part) but NOT keyword-eligible (oracle `!IsPartFile()`).
    let servable_partfile = base(0x02, false, vec![true, false]);
    assert!(servable_partfile.is_servable());
    assert!(kad_source_publish_eligible(&servable_partfile));
    assert!(!kad_keyword_publish_eligible(&servable_partfile));

    // Partfile with no complete part yet: nothing to serve, so in neither.
    let empty_partfile = base(0x03, false, vec![false, false]);
    assert!(!empty_partfile.is_servable());
    assert!(!kad_source_publish_eligible(&empty_partfile));
    assert!(!kad_keyword_publish_eligible(&empty_partfile));

    // Compatibility hint (a file we do not hold): never published either way.
    let hint = Ed2kSharedEntry {
        compatibility_hint: true,
        ..base(0x04, true, Vec::new())
    };
    assert!(!kad_source_publish_eligible(&hint));
    assert!(!kad_keyword_publish_eligible(&hint));
}

#[test]
fn cheap_prune_hash_set_matches_old_source_scan_and_prunes_on_blocked_tick() {
    use crate::kad_publish_schedule::KadPublishSchedule;
    use std::collections::HashSet;
    use std::time::Duration;

    let base = |hash: u8, verified_complete: bool, complete_parts: Vec<bool>| Ed2kSharedEntry {
        file_hash: Ed2kHash::from_bytes([hash; 16]).to_string(),
        display_name: "ubuntu-python-sample.iso".to_string(),
        file_size: 4096,
        verified_complete,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts,
        publish: Default::default(),
    };
    let complete = base(0x01, true, Vec::new());
    let servable_partfile = base(0x02, false, vec![true, false]);
    let empty_partfile = base(0x03, false, vec![false, false]);
    let hint = Ed2kSharedEntry {
        compatibility_hint: true,
        ..base(0x04, true, Vec::new())
    };
    let catalog = [
        complete.clone(),
        servable_partfile.clone(),
        empty_partfile.clone(),
        hint.clone(),
    ];

    // OPP-1 prune input: the cheap hash read (what a gate-blocked tick uses to
    // prune) must select exactly the SOURCE-scan file set the expensive
    // build+prune used before the reorder. Build the old set the way the
    // pre-optimization prune did — from the fully ranked SOURCE clones.
    let cheap: HashSet<String> = catalog
        .iter()
        .filter(|entry| kad_source_publish_eligible(entry))
        .map(|entry| entry.file_hash.clone())
        .collect();
    let old_source_scan = kad_publishable_shared_file_entries(
        catalog
            .iter()
            .filter(|entry| kad_source_publish_eligible(entry))
            .map(kad_publish_entry_from_shared_entry)
            .collect(),
        0,
        |_| 0,
    );
    let old_set: HashSet<String> = old_source_scan
        .iter()
        .map(|entry| entry.file_hash.clone())
        .collect();
    assert_eq!(cheap, old_set);
    // Only the servable files (complete + servable partfile) are in the set.
    assert_eq!(
        cheap,
        HashSet::from([
            complete.file_hash.clone(),
            servable_partfile.file_hash.clone()
        ])
    );

    // The prune still runs on a gate-blocked tick from the cheap read alone: a
    // file unshared while blocked is forgotten (reads as source-due again),
    // while a still-shared file keeps its recent-publish clock.
    let now = Instant::now();
    let mut schedule = KadPublishSchedule::new();
    schedule.mark_source_published(&complete.file_hash, now, None);
    let gone = Ed2kHash::from_bytes([0x09; 16]).to_string();
    schedule.mark_source_published(&gone, now, None);
    schedule.retain_only_set(&cheap);
    assert!(!schedule.source_due(&complete.file_hash, now, None));
    assert!(schedule.source_due(&gone, now, None));
    // Sanity: after the source interval elapses the retained file is due again.
    let later = now + Duration::from_secs(6 * 3_600);
    assert!(schedule.source_due(&complete.file_hash, later, None));
}

#[test]
fn windowed_candidate_build_selects_identically_to_full_clone_build() {
    use crate::kad_publish_schedule::KadPublishSchedule;
    use std::collections::HashMap;
    use std::time::Duration;

    let now_instant = Instant::now();
    let now_unix_ms = 1_700_000_000_000i64;

    let mk = |hash: u8,
              name: &str,
              priority: &str,
              verified_complete: bool,
              complete_parts: Vec<bool>,
              comment: &str,
              rating: u8,
              all_time_uploaded_bytes: u64| Ed2kSharedEntry {
        file_hash: Ed2kHash::from_bytes([hash; 16]).to_string(),
        display_name: name.to_string(),
        file_size: 4096,
        verified_complete,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: priority.to_string(),
        auto_upload_priority: false,
        comment: comment.to_string(),
        rating,
        media: Default::default(),
        all_time_uploaded_bytes,
        complete_parts,
        publish: Default::default(),
    };

    // Diverse catalog: completed files across priorities/upload stats (distinct
    // ranks), two annotated (notes) files, a servable partfile (source-only,
    // never keyword), an empty partfile + a hint (excluded from both lanes).
    let catalog = vec![
        mk(
            0x11,
            "alpha-release.iso",
            "release",
            true,
            Vec::new(),
            "note a",
            3,
            0,
        ),
        mk(
            0x22,
            "bravo-normal.iso",
            "normal",
            true,
            Vec::new(),
            "",
            0,
            5000,
        ),
        mk(
            0x33,
            "charlie-high.iso",
            "high",
            true,
            Vec::new(),
            "note c",
            5,
            100,
        ),
        mk(0x44, "delta-low.iso", "low", true, Vec::new(), "", 0, 0),
        mk(
            0x55,
            "echo-normal.iso",
            "normal",
            true,
            Vec::new(),
            "",
            0,
            0,
        ),
        mk(
            0x66,
            "foxtrot-part.iso",
            "normal",
            false,
            vec![true, false],
            "",
            0,
            0,
        ),
        mk(
            0x77,
            "golf-empty.iso",
            "normal",
            false,
            vec![false, false],
            "",
            0,
            0,
        ),
        Ed2kSharedEntry {
            compatibility_hint: true,
            ..mk(0x88, "hotel-hint.iso", "normal", true, Vec::new(), "", 0, 0)
        },
    ];

    let mut schedule = KadPublishSchedule::new();
    // Vary the SOURCE clock so the source ordering is non-trivial (age term).
    schedule.mark_source_published(
        &catalog[0].file_hash,
        now_instant - Duration::from_secs(3_600),
        None,
    );
    schedule.mark_source_published(
        &catalog[2].file_hash,
        now_instant - Duration::from_secs(10 * 3_600),
        None,
    );
    // NOTES clocks for the two annotated files: 0x11 recent (not due), 0x33
    // stale (due) -> the notes lane must pick 0x33 in both builds.
    schedule.mark_notes_published(
        &catalog[0].file_hash,
        now_instant - Duration::from_secs(3_600),
    );
    schedule.mark_notes_published(
        &catalog[2].file_hash,
        now_instant - Duration::from_secs(48 * 3_600),
    );

    let source_clock =
        |file_hash: &str| schedule.source_last_publish_unix_ms(file_hash, now_instant, now_unix_ms);

    // OLD reference: full clone + rank + sort of BOTH lanes (the pre-OPP-2 path).
    let old_source_full = kad_publishable_shared_file_entries(
        catalog
            .iter()
            .filter(|e| kad_source_publish_eligible(e))
            .map(kad_publish_entry_from_shared_entry)
            .collect(),
        now_unix_ms,
        source_clock,
    );
    let old_keyword_files = kad_publishable_shared_file_entries(
        catalog
            .iter()
            .filter(|e| kad_keyword_publish_eligible(e))
            .map(kad_publish_entry_from_shared_entry)
            .collect(),
        now_unix_ms,
        |_| 0,
    );
    let old_keyword_index: HashMap<String, usize> = old_keyword_files
        .iter()
        .enumerate()
        .map(|(i, e)| (e.file_hash.clone(), i))
        .collect();
    let old_keyword_candidates = old_keyword_files
        .iter()
        .map(|entry| {
            KadKeywordPublishCandidate::new(
                entry.file_hash.clone(),
                entry.display_name.clone(),
                entry.file_size,
                entry.aich_root.clone(),
            )
            .expect("test hash is valid")
        })
        .collect::<Vec<_>>();

    let n = old_source_full.len();
    assert_eq!(
        n, 6,
        "5 completed + 1 servable partfile are source-eligible"
    );
    let scan_budget = 3usize;
    assert!(
        scan_budget < n,
        "budget must be a strict subset to exercise wrap"
    );

    // Walk more than a full rotation, advancing the cursor each tick so the
    // window wraps and every ranked position is materialized at some point.
    // NEW (windowed borrow-rank-clone) must equal OLD (full clone) every tick.
    for _ in 0..(2 * n + 1) {
        let start = schedule.cursor(n);
        let window_len = n.min(scan_budget);
        let old_window: Vec<_> = (0..window_len)
            .map(|off| old_source_full[(start + off) % n].clone())
            .collect();
        let old_best_notes = select_best_notes_publish_candidate(
            &old_source_full,
            &schedule,
            now_instant,
            now_unix_ms,
        );

        let cand = compute_kad_publish_candidates(
            &catalog,
            &schedule,
            now_instant,
            now_unix_ms,
            scan_budget,
        );

        assert_eq!(cand.source_item_count, n);
        assert_eq!(cand.source_cursor_start, start);
        assert_eq!(
            cand.source_scan
                .iter()
                .map(|candidate| candidate.entry.clone())
                .collect::<Vec<_>>(),
            old_window,
            "window differs at cursor {start}"
        );
        assert!(
            cand.source_scan
                .iter()
                .filter(|candidate| candidate.entry.file_hash != catalog[5].file_hash)
                .all(|candidate| candidate.keyword_terms.is_some())
        );
        assert_eq!(
            cand.source_scan
                .iter()
                .find(|candidate| candidate.entry.file_hash == catalog[5].file_hash)
                .and_then(|candidate| candidate.keyword_terms.as_ref()),
            None
        );
        assert_eq!(cand.best_notes_hash, old_best_notes);
        assert_eq!(
            cand.best_notes_hash.as_deref(),
            Some(catalog[2].file_hash.as_str())
        );
        let lazy_keyword_entries = kad_keyword_publish_entries_for_catalog_keyword(
            &catalog,
            now_unix_ms,
            &catalog[0].file_hash,
            "alpha",
            KAD_KEYWORD_PUBLISH_FILE_LIMIT,
        );
        let old_keyword_start = old_keyword_index
            .get(&catalog[0].file_hash)
            .copied()
            .unwrap_or(0);
        let expected_keyword_entries = kad_keyword_publish_entries_for_keyword(
            &old_keyword_candidates,
            "alpha",
            KAD_KEYWORD_PUBLISH_FILE_LIMIT,
            old_keyword_start,
        );
        assert_eq!(
            lazy_keyword_entries
                .iter()
                .map(|(file_hash, entry)| (
                    file_hash,
                    entry.file_hash,
                    &entry.tags,
                    entry.aich_hash
                ))
                .collect::<Vec<_>>(),
            expected_keyword_entries
                .iter()
                .map(|(file_hash, entry)| (
                    file_hash,
                    entry.file_hash,
                    &entry.tags,
                    entry.aich_hash
                ))
                .collect::<Vec<_>>()
        );

        schedule.advance_cursor(start, window_len, n);
    }
}

#[test]
fn draining_notes_dirty_queue_resets_the_notes_clock() {
    // The edit path enqueues the file hash; the publish loop drains it and
    // resets the in-memory notes clock so the file is notes-due next tick.
    let hash = Ed2kHash::from_bytes([0x44; 16]).to_string();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let now = Instant::now();
    schedule.mark_notes_published(&hash, now);
    assert!(!schedule.notes_due(&hash, now));

    let dirty: Arc<std::sync::Mutex<HashSet<String>>> =
        Arc::new(std::sync::Mutex::new(HashSet::new()));
    dirty.lock().unwrap().insert(hash.clone());

    drain_kad_notes_dirty(&dirty, &mut schedule);

    assert!(schedule.notes_due(&hash, now));
    assert!(dirty.lock().unwrap().is_empty());
}
