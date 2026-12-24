//! File-cache expiry and request work relative to the former vector scans.

use super::*;
use crate::kad_store::{
    entry_store::FilePublish, notes, notes_result_tags, search_response, source, source_result_tags,
};
use emulebb_kad_proto::{SearchRes, SearchResultEntry};
use emulebb_metadata::MetadataKadPublishChange::Delete;
use std::{hint::black_box, time::Instant};

#[test]
fn file_cache_expires_by_observation_and_journals_in_insertion_order() {
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        source_capacity: 3,
        notes_capacity: 3,
        ..config()
    });
    let target = numbered_node_id(0);
    let other = numbered_node_id(1);
    store.merge_publish_snapshot(
        KadPublishCacheSnapshot {
            source_publishes: vec![
                source_snapshot(5, target, 1, 1),
                source_snapshot(1, other, 2, 2),
                source_snapshot(3, target, 3, 3),
            ],
            note_publishes: vec![
                note_snapshot(5, target, 1, 1, "first"),
                note_snapshot(1, other, 2, 2, "second"),
                note_snapshot(3, target, 3, 3, "third"),
            ],
            ..Default::default()
        },
        ts(10),
    );
    let expected: Vec<_> = store
        .source_entries
        .target(target)
        .map(|(_, entry)| Delete(source::persisted_key(entry)))
        .chain(
            store
                .notes_entries
                .target(target)
                .map(|(_, entry)| Delete(notes::persisted_key(entry))),
        )
        .collect();
    assert_eq!(expected.len(), 4);

    // A refusal cannot consume positions, journal changes or reschedule expiry.
    let position = store.next_publish_position;
    let absent = numbered_node_id(4);
    assert_eq!(
        store.record_source_publish(
            absent,
            numbered_node_id(4),
            numbered_ipv4(4),
            5004,
            &source_publish_tags(4004),
            ts(11),
        ),
        Refused
    );
    assert_eq!(
        store.record_notes_publish(
            absent,
            numbered_node_id(4),
            numbered_ipv4(4),
            &[Tag::filesize(900)],
            ts(11),
        ),
        Refused
    );
    assert_eq!(store.next_publish_position, position);
    assert!(store.take_publish_cache_delta().is_none());
    assert!(!store.take_publish_cache_reconciliation_request());

    // Move the middle entry's expiry forward and then back, retaining its position.
    for at in [20, 15] {
        assert_eq!(
            store.record_source_publish(
                other,
                numbered_node_id(2),
                numbered_ipv4(2),
                5002,
                &source_publish_tags(4002),
                ts(at)
            ),
            Refreshed(0)
        );
        assert_eq!(
            store.record_notes_publish(
                other,
                numbered_node_id(2),
                numbered_ipv4(2),
                &[Tag::filesize(900)],
                ts(at)
            ),
            Refreshed(0)
        );
    }
    assert_eq!(store.take_publish_cache_delta().unwrap().len(), 4);
    store.expire_publish_cache_at(ts(65));
    assert_eq!(
        store.take_publish_cache_delta().unwrap().as_ref(),
        expected.as_slice()
    );
    let remaining = store.publish_snapshot(ts(74));
    assert_eq!(remaining.source_publishes.len(), 1);
    assert_eq!(remaining.source_publishes[0].target, other);
    assert_eq!(remaining.note_publishes.len(), 1);
    assert_eq!(remaining.note_publishes[0].target, other);
    store.expire_publish_cache_at(ts(75));
    assert_eq!(store.take_publish_cache_delta().unwrap().len(), 2);
    assert_eq!(
        store.publish_snapshot(ts(80)),
        KadPublishCacheSnapshot::default()
    );
    assert!(store.take_publish_cache_delta().is_none());
}

#[test]
fn expiry_preserves_positions_and_reconciles_only_past_the_journal_limit() {
    use crate::kad_store::publish_journal::MAX_PENDING_ROWS;

    let over = MAX_PENDING_ROWS + 1;
    for (expired, live) in [(MAX_PENDING_ROWS, 3), (over, 3), (over, over)] {
        let mut store = KadLocalStore::new(KadLocalStoreConfig {
            source_capacity: expired + live,
            ..config()
        });
        let sources = (0..expired + live)
            .map(|i| {
                let observed = if i < expired { 1 + (i % 2) as i64 } else { 3 };
                source_snapshot(observed, numbered_node_id(expired + live - i), 1, 1)
            })
            .collect();
        store.merge_publish_snapshot(
            KadPublishCacheSnapshot {
                source_publishes: sources,
                ..Default::default()
            },
            ts(10),
        );
        assert!(!store.take_publish_cache_reconciliation_request());
        let original = store.source_entries.after(None, u64::MAX);
        let expected: Vec<_> = original
            .map(|(position, entry)| (position, source::persisted_key(entry)))
            .collect();
        assert_eq!(expected.len(), expired + live);
        store.expire_publish_cache_at(ts(62));
        let mut deleted = Vec::new();
        while let Some(batch) = store.take_publish_cache_delta() {
            deleted.extend_from_slice(&batch);
        }
        if expired > MAX_PENDING_ROWS {
            assert!(deleted.is_empty());
            assert!(store.take_publish_cache_reconciliation_request());
        } else {
            assert!(!store.take_publish_cache_reconciliation_request());
            let keys: Vec<_> = expected[..expired]
                .iter()
                .map(|(_, key)| Delete(key.clone()))
                .collect();
            assert_eq!(deleted, keys);
        }
        let cursor = expected[expired - 1].0;
        let survivors: Vec<_> = store
            .source_entries
            .after(Some(cursor), u64::MAX)
            .map(|(position, entry)| (position, source::persisted_key(entry)))
            .collect();
        assert_eq!(survivors, expected[expired..]);
        assert_eq!(store.publish_snapshot(ts(5)).source_publishes.len(), live);
        store.expire_publish_cache_at(ts(63));
        assert_eq!(store.source_entry_count(), 0);
    }
}

// The old vector layout included the position. Use its retain + reverse scan
// with one matching row, no pagination and wildcard size for the comparison.
fn vector_reply<T: FilePublish>(
    rows: &mut Vec<(u64, T)>,
    target: NodeId,
    materialize: impl Fn(&T) -> SearchResultEntry,
) -> Option<SearchRes> {
    let now = ts(10);
    let ttl = Duration::from_secs(60);
    rows.retain(|(_, entry)| entry.observed_at() + ttl > now);
    let results = rows
        .iter()
        .rev()
        .filter(|(_, entry)| entry.target() == target)
        .take(1)
        .map(|(_, entry)| materialize(entry))
        .collect();
    search_response(target, target, results)
}

fn pair_latency(mut pair: impl FnMut() -> (Option<SearchRes>, Option<SearchRes>)) -> Duration {
    let started = Instant::now();
    for _ in 0..32 {
        black_box(pair());
    }
    started.elapsed() / 32
}

#[test]
fn file_cache_lookup_work_with_unrelated_targets() {
    let target = numbered_node_id(0);
    // Count the two target/position keys and the age key, less the old
    // inline position. Excludes tree nodes, spare capacity and allocator costs.
    let bytes =
        2 * size_of::<([u8; 16], u64)>() + size_of::<(OffsetDateTime, u64)>() - size_of::<u64>();
    let defaults = KadLocalStoreConfig::default();
    eprintln!(
        "extra index payload bytes per row={bytes}, at default combined capacity={}",
        bytes * (defaults.source_capacity + defaults.notes_capacity)
    );
    for total in [1, 256, 8192] {
        let mut store = KadLocalStore::new(KadLocalStoreConfig {
            source_capacity: total,
            notes_capacity: total,
            ..config()
        });
        store.merge_publish_snapshot(
            KadPublishCacheSnapshot {
                source_publishes: (0..total)
                    .map(|i| source_snapshot(1, numbered_node_id(i), 1, 1))
                    .collect(),
                note_publishes: (0..total)
                    .map(|i| note_snapshot(1, numbered_node_id(i), 1, 1, "note"))
                    .collect(),
                ..Default::default()
            },
            ts(10),
        );
        let mut sources: Vec<_> = store
            .source_entries
            .after(None, store.next_publish_position)
            .map(|(position, entry)| (position, entry.clone()))
            .collect();
        let mut notes: Vec<_> = store
            .notes_entries
            .after(None, store.next_publish_position)
            .map(|(position, entry)| (position, entry.clone()))
            .collect();
        assert_eq!((sources.len(), notes.len()), (total, total));
        assert_eq!(store.source_entries.target(target).count(), 1);
        assert_eq!(store.notes_entries.target(target).count(), 1);
        let mut vector = || {
            (
                vector_reply(&mut sources, target, |entry| SearchResultEntry {
                    entry_id: source_entry_id(entry.publisher_id),
                    tags: source_result_tags(entry),
                }),
                vector_reply(&mut notes, target, |entry| SearchResultEntry {
                    entry_id: Ed2kHash::from_bytes(entry.publisher_id.to_be_bytes()),
                    tags: notes_result_tags(entry),
                }),
            )
        };
        let mut indexed = || {
            (
                store.source_search_response(
                    target,
                    &SearchSourceReq {
                        target,
                        start_position: 0,
                        size: 0,
                    },
                    1,
                    ts(10),
                ),
                store.notes_search_response(target, &SearchNotesReq { target, size: 0 }, 1, ts(10)),
            )
        };
        let expected = vector();
        assert!(expected.0.is_some() && expected.1.is_some());
        assert_eq!(indexed(), expected);
        // Timing is diagnostic only. Do not turn scheduler noise into a failure.
        eprintln!(
            "rows per family={total}, target candidates per family vector={total} indexed=1, mean source + note reply time vector={:?} indexed={:?}",
            pair_latency(vector),
            pair_latency(indexed)
        );
    }
}

#[test]
fn file_cache_publication_and_lookup_at_default_capacity() {
    use std::sync::{Mutex, mpsc::sync_channel};

    const SLOTS: usize = 32;
    let config = KadLocalStoreConfig {
        enabled: true,
        source_ttl: Duration::from_secs(60),
        notes_ttl: Duration::from_secs(60),
        ..Default::default()
    };
    let mut store = KadLocalStore::new(config);
    let target = numbered_node_id(0);
    // Keep the cold fixtures tag-free. One row per family expires at 61,
    // then the remaining unrelated rows expire together at 62.
    let source = KadSourcePublishSnapshot {
        tags: Vec::new(),
        ..source_snapshot(2, target, 1, 1)
    };
    let note = KadNotePublishSnapshot {
        tags: Vec::new(),
        ..note_snapshot(2, target, 1, 1, "note")
    };
    let observed = |i| if i == 1 { ts(1) } else { ts(2) };
    store.merge_publish_snapshot(
        KadPublishCacheSnapshot {
            source_publishes: (1..=config.source_capacity - SLOTS)
                .map(|i| KadSourcePublishSnapshot {
                    observed_at: observed(i),
                    target: numbered_node_id(i),
                    ..source.clone()
                })
                .collect(),
            note_publishes: (1..=config.notes_capacity - SLOTS)
                .map(|i| KadNotePublishSnapshot {
                    observed_at: observed(i),
                    target: numbered_node_id(i),
                    ..note.clone()
                })
                .collect(),
            ..Default::default()
        },
        ts(10),
    );
    assert!(!store.take_publish_cache_reconciliation_request());

    let publish = |store: &mut KadLocalStore, index, now| {
        let id = numbered_node_id(index);
        let ip = numbered_ipv4(index);
        let source =
            store.record_source_publish(target, id, ip, 5001, &source_publish_tags(4001), now);
        let note = store.record_notes_publish(target, id, ip, &[Tag::filesize(900)], now);
        (source.reply_load(), note.reply_load())
    };
    let lookup = |store: &mut KadLocalStore, count, now| {
        let started = Instant::now();
        let source = store
            .source_search_response(
                target,
                &SearchSourceReq {
                    target,
                    start_position: 0,
                    size: 456,
                },
                SLOTS + 2,
                now,
            )
            .unwrap();
        let note = store
            .notes_search_response(
                target,
                &SearchNotesReq { target, size: 900 },
                SLOTS + 2,
                now,
            )
            .unwrap();
        let elapsed = started.elapsed();
        for response in [source, note] {
            assert!(
                response
                    .results
                    .iter()
                    .map(|result| result.entry_id)
                    .eq((1..=count)
                        .rev()
                        .map(|i| source_entry_id(numbered_node_id(i))))
            );
        }
        elapsed
    };
    let load = |count: usize| {
        let percent = |limit: usize| {
            if count == 0 {
                1
            } else {
                (count * 100 / limit) as u8
            }
        };
        (
            Some(percent(config.source_per_file_capacity)),
            Some(percent(config.notes_per_file_capacity)),
        )
    };

    // Hand off at the cache lock between publications so every run samples
    // exactly the same occupancies. Keep coordination out of the timings.
    let shared = Mutex::new(store);
    let (publish_time, lookup_time) = std::thread::scope(|scope| {
        let (published, ready) = sync_channel(0);
        let (searched, resume) = sync_channel(0);
        let cache = &shared;
        let writer = scope.spawn(move || {
            let mut elapsed = Duration::ZERO;
            for i in 1..=SLOTS {
                let mut store = cache.lock().unwrap();
                let started = Instant::now();
                let reply = publish(&mut store, i, ts(10));
                elapsed += started.elapsed();
                assert_eq!(reply, load(i - 1));
                drop(store);
                published.send(i).unwrap();
                resume.recv().unwrap();
            }
            elapsed
        });
        let mut elapsed = Duration::ZERO;
        for count in ready {
            elapsed += lookup(&mut shared.lock().unwrap(), count, ts(10));
            searched.send(()).unwrap();
        }
        (writer.join().unwrap(), elapsed)
    });
    let mut store = shared.into_inner().unwrap();
    let full = |store: &KadLocalStore| {
        assert_eq!(store.source_entry_count(), config.source_capacity);
        assert_eq!(store.notes_entry_count(), config.notes_capacity);
    };
    full(&store);
    assert_eq!(publish(&mut store, SLOTS + 1, ts(60)), (None, None));
    assert_eq!(publish(&mut store, 1, ts(60)), load(SLOTS));
    lookup(&mut store, SLOTS, ts(60));
    let started = Instant::now();
    assert_eq!(publish(&mut store, SLOTS + 1, ts(61)), load(SLOTS));
    let refill_time = started.elapsed();
    full(&store);
    lookup(&mut store, SLOTS + 1, ts(61));
    assert!(!store.take_publish_cache_reconciliation_request());
    // Each family journaled the initial inserts, one refresh, one expiry and
    // one refill. The rejected publication must have left no delta.
    let changes: usize = std::iter::from_fn(|| store.take_publish_cache_delta())
        .map(|batch| batch.len())
        .sum();
    assert_eq!(changes, 2 * (SLOTS + 3));

    let burst_time = lookup(&mut store, SLOTS + 1, ts(62));
    assert_eq!(store.source_entry_count(), SLOTS + 1);
    assert_eq!(store.notes_entry_count(), SLOTS + 1);
    assert!(store.take_publish_cache_reconciliation_request());
    eprintln!(
        "capacity source={} notes={}, {SLOTS} accepted pairs in {publish_time:?}, {SLOTS} paired lookups in {lookup_time:?}, one expiry and refill per family in {refill_time:?}, paired lookup expiring {} unrelated rows in {burst_time:?}",
        config.source_capacity,
        config.notes_capacity,
        config.source_capacity + config.notes_capacity - 2 * (SLOTS + 1)
    );
}
