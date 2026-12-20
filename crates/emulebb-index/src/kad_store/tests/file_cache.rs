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
            Some(0)
        );
        assert_eq!(
            store.record_notes_publish(
                other,
                numbered_node_id(2),
                numbered_ipv4(2),
                &[Tag::filesize(900)],
                ts(at)
            ),
            Some(0)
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
