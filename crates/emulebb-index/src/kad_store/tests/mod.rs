mod file_cache;
mod helpers;
mod shared_udp;

use super::{
    KadFilePublishOutcome::{Inserted, Refreshed, Refused, Replaced},
    KadLocalStore, KadLocalStoreConfig,
    restrictive_search::{DEFAULT_RESTRICTIVE_SEARCH_LIMITS, RestrictiveSearchLimits},
    source_entry_id,
};
use emulebb_kad_proto::{
    Ed2kHash, NodeId, PublishEntry, SearchKeyReq, SearchNotesReq, SearchSourceReq, Tag, TagName,
    TagValue, tag_name,
};
use std::{net::Ipv4Addr, time::Duration};
use time::OffsetDateTime;

use crate::{
    KadKeywordPublishSnapshot, KadKeywordPublisherObservation, KadNotePublishSnapshot,
    KadPublishCacheSnapshot, KadSourcePublishSnapshot,
};

use helpers::*;

fn config() -> KadLocalStoreConfig {
    KadLocalStoreConfig {
        enabled: true,
        keyword_ttl: Duration::from_secs(60),
        source_ttl: Duration::from_secs(60),
        notes_ttl: Duration::from_secs(60),
        keyword_capacity: 2,
        source_capacity: 2,
        notes_capacity: 2,
        // Per-file caps default to the stock constants; the per-file-cap
        // tests below raise the global caps and rely on these.
        source_per_file_capacity: super::STOCK_MAX_SOURCES_PER_FILE,
        notes_per_file_capacity: super::STOCK_MAX_NOTES_PER_FILE,
    }
}

fn ts(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

fn publisher_ip() -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, 7)
}

fn unnamed_keyword_vote(at: i64) -> KadKeywordPublisherObservation {
    KadKeywordPublisherObservation {
        publisher: publisher_ip(),
        name: None,
        first_seen: ts(at),
        last_seen: ts(at),
        aich_root: None,
    }
}

fn source_snapshot(
    observed_at: i64,
    target: NodeId,
    publisher_index: usize,
    endpoint_index: usize,
) -> KadSourcePublishSnapshot {
    let source_tcp_port = 4_000 + endpoint_index as u16;
    KadSourcePublishSnapshot {
        observed_at: ts(observed_at),
        target,
        publisher_id: numbered_node_id(publisher_index),
        source_ip: numbered_ipv4(endpoint_index),
        source_tcp_port,
        source_udp_port: 5_000 + endpoint_index as u16,
        tags: source_publish_tags(source_tcp_port),
        load: None,
    }
}

fn note_snapshot(
    observed_at: i64,
    target: NodeId,
    publisher_index: usize,
    endpoint_index: usize,
    description: &str,
) -> KadNotePublishSnapshot {
    KadNotePublishSnapshot {
        observed_at: ts(observed_at),
        target,
        publisher_id: numbered_node_id(publisher_index),
        publisher_ip: numbered_ipv4(endpoint_index),
        tags: vec![
            Tag::filesize(900),
            Tag::new_short(tag_name::DESCRIPTION, TagValue::String(description.into())),
        ],
        load: None,
    }
}

fn aich_result_roots(tags: &[Tag]) -> Vec<(u8, [u8; 20])> {
    let payload = tags.iter().find_map(|tag| match (&tag.name, &tag.value) {
        (TagName::Short(name), TagValue::SmallBlob(payload))
            if *name == tag_name::KADAICHHASHRESULT =>
        {
            Some(payload)
        }
        _ => None,
    });
    let Some(payload) = payload else {
        return Vec::new();
    };
    let count = usize::from(payload[0]);
    assert!(payload.len() > count * 21);
    payload[1..1 + count * 21]
        .as_chunks::<21>()
        .0
        .iter()
        .map(|record| (record[0], record[1..].try_into().unwrap()))
        .collect()
}

#[test]
fn default_source_ttl_matches_master_kademliarepublishtimes() {
    // Master inbound source entry lifetime = KADEMLIAREPUBLISHTIMES (5h),
    // KademliaUDPListener.cpp:1349. Keyword/notes keep the 24h lifetimes.
    let config = KadLocalStoreConfig::default();
    assert_eq!(config.source_ttl, Duration::from_secs(5 * 60 * 60));
    assert_eq!(config.keyword_ttl, Duration::from_secs(24 * 60 * 60));
    assert_eq!(config.notes_ttl, Duration::from_secs(24 * 60 * 60));
}

#[test]
fn full_keyword_store_preserves_other_targets_and_journals_only_exact_refreshes() {
    use emulebb_metadata::MetadataKadPublishChange::UpsertKeyword;

    let mut store = KadLocalStore::new(config());
    let target = numbered_node_id(1);
    let other = numbered_node_id(2);
    let row = keyword_entries_with_names(&["A.bin", "B.bin", "C.bin"]);
    let publish = |store: &mut KadLocalStore, target, entries: &[PublishEntry], at| {
        store.record_keyword_publish_batch(target, entries, publisher_ip(), ts(at))
    };
    assert_eq!(publish(&mut store, target, &row[..1], 1), 1);
    assert_eq!(publish(&mut store, other, &row[1..2], 2), 1);
    let original = store.publish_snapshot(ts(2));
    assert_eq!(store.take_publish_cache_delta().unwrap().len(), 2);

    let resized = PublishEntry {
        hash: row[0].hash,
        tags: vec![Tag::filename("A.bin"), Tag::filesize(124)],
    };
    assert_eq!(publish(&mut store, target, &[resized], 3), 100);
    assert_eq!(publish(&mut store, numbered_node_id(3), &row[2..], 4), 100);
    assert_eq!(store.publish_snapshot(ts(4)), original);
    assert!(store.take_publish_cache_delta().is_none());
    assert!(!store.take_publish_cache_reconciliation_request());

    for (at, batch) in [
        (5, [row[2].clone(), row[0].clone()]),
        (6, [row[0].clone(), row[2].clone()]),
    ] {
        assert_eq!(publish(&mut store, target, &batch, at), 100);
        let changes = store.take_publish_cache_delta().unwrap();
        let [UpsertKeyword(change)] = changes.as_ref() else {
            panic!("only the refresh can change storage");
        };
        assert_eq!(change.file_hash, row[0].hash.to_string());
        assert_eq!((change.size_bytes, change.observed_at_s), (123, at));
        assert_eq!(store.keyword_entry_count(), 2);
    }

    // A delayed packet from the same publisher must not age the row
    // ahead of its vote or replace the newer tags.
    let delayed = PublishEntry {
        hash: row[0].hash,
        tags: vec![Tag::filename("Old.bin"), Tag::filesize(123)],
    };
    publish(&mut store, target, &[delayed], 5);

    // Only B expires. A was refreshed at 6 and must retain its slot.
    assert_eq!(publish(&mut store, other, &row[2..], 62), 1);
    let snapshot = store.publish_snapshot(ts(62));
    assert_eq!(snapshot.keyword_publishes.len(), 2);
    assert_eq!(snapshot.keyword_publishes[0].file_hash, row[0].hash);
    assert_eq!(snapshot.keyword_publishes[1].file_hash, row[2].hash);

    // The delayed clock would expire at 65. The original publisher
    // must survive a second peer refreshing A while B is refused.
    let peer = Ipv4Addr::new(192, 0, 2, 9);
    assert_eq!(
        store.record_keyword_publish_batch(target, &row[..2], peer, ts(65)),
        100
    );
    let after = store.publish_snapshot(ts(65));
    let votes = &after
        .keyword_publishes
        .iter()
        .find(|entry| entry.file_hash == row[0].hash)
        .unwrap()
        .publisher_observations;
    assert_eq!(votes.len(), 2);
    assert!(
        votes
            .iter()
            .any(|v| v.publisher == publisher_ip() && v.last_seen == ts(6))
    );
    let retained = &snapshot.keyword_publishes[0];
    assert_eq!(retained.observed_at, ts(6));
    assert_eq!(super::stock_first_filename(&retained.tags), Some("A.bin"));
}

#[test]
fn keyword_store_dedupes_and_expires_entries() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let entry = PublishEntry {
        hash: Ed2kHash::from_bytes([2; 16]),
        tags: vec![Tag::filename("ubuntu linux.iso"), Tag::filesize(123)],
    };

    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            std::slice::from_ref(&entry),
            publisher_ip(),
            ts(0)
        ),
        1
    );
    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            std::slice::from_ref(&entry),
            publisher_ip(),
            ts(5)
        ),
        0
    );
    assert_eq!(store.keyword_entry_count(), 1);

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(30),
        )
        .expect("keyword response");
    assert_eq!(response.results.len(), 1);

    let expired = store.keyword_search_response(
        NodeId::from_bytes([9; 16]),
        &SearchKeyReq {
            target,
            start_position: 0,
            restrictive_payload: Vec::new(),
        },
        10,
        ts(70),
    );
    assert!(expired.is_none());
    assert_eq!(store.keyword_entry_count(), 0);
}

#[test]
fn keyword_publish_rejects_entries_without_stock_name_or_size() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let missing_name = PublishEntry {
        hash: Ed2kHash::from_bytes([2; 16]),
        tags: vec![Tag::filesize(123)],
    };
    let missing_size = PublishEntry {
        hash: Ed2kHash::from_bytes([3; 16]),
        tags: vec![Tag::filename("ubuntu linux.iso")],
    };
    let zero_size = PublishEntry {
        hash: Ed2kHash::from_bytes([4; 16]),
        tags: vec![Tag::filename("ubuntu linux.iso"), Tag::filesize(0)],
    };
    let empty_name = PublishEntry {
        hash: Ed2kHash::from_bytes([5; 16]),
        tags: vec![Tag::filename(""), Tag::filesize(123)],
    };

    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            &[missing_name, missing_size, zero_size, empty_name],
            publisher_ip(),
            ts(0),
        ),
        0
    );
    assert_eq!(store.keyword_entry_count(), 0);
}

#[test]
fn keyword_publish_replaces_same_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let first = PublishEntry {
        hash: file_hash,
        tags: vec![
            Tag::filename("ubuntu linux.iso"),
            Tag::filesize(123),
            Tag::sources(1),
        ],
    };
    let replacement = PublishEntry {
        hash: file_hash,
        tags: vec![
            Tag::filename("ubuntu linux.iso"),
            Tag::filesize(123),
            Tag::sources(9),
        ],
    };

    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            std::slice::from_ref(&first),
            publisher_ip(),
            ts(0)
        ),
        1
    );
    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            std::slice::from_ref(&replacement),
            publisher_ip(),
            ts(5)
        ),
        0
    );
    assert_eq!(store.keyword_entry_count(), 1);
    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(10),
        )
        .expect("keyword response");
    assert_eq!(response.results.len(), 1);
    assert!(response.results[0].tags.iter().any(|tag| {
        matches!(
            (&tag.name, &tag.value),
            (TagName::Short(name), TagValue::UInt(value))
                if *name == tag_name::SOURCES && *value == 9
        )
    }));
}

#[test]
fn keyword_publish_uses_primary_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let entry = PublishEntry {
        hash: file_hash,
        tags: vec![
            Tag::filename("ubuntu linux.iso"),
            Tag::new_short(tag_name::FILESIZE, TagValue::U32(123)),
            Tag::new_short(tag_name::FILESIZE, TagValue::U32(999)),
        ],
    };

    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            std::slice::from_ref(&entry),
            publisher_ip(),
            ts(0)
        ),
        1
    );
    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(1),
        )
        .expect("keyword response");
    assert!(matches!(
        response.results[0].tags[1].value,
        TagValue::UInt(value) if value == 123
    ));
}

#[test]
fn keyword_publish_accepts_bsob_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let size = (2_u64 << 32) | 1;
    let entry = PublishEntry {
        hash: Ed2kHash::from_bytes([2; 16]),
        tags: vec![
            Tag::filename("large.bin"),
            Tag::new_short(
                tag_name::FILESIZE,
                TagValue::SmallBlob(size.to_le_bytes().into()),
            ),
        ],
    };

    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            std::slice::from_ref(&entry),
            publisher_ip(),
            ts(0)
        ),
        1
    );
    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(1),
        )
        .expect("keyword response");
    assert!(matches!(
        response.results[0].tags[1].value,
        TagValue::UInt(value) if value == size
    ));
}

#[test]
fn keyword_publish_drops_duplicate_name_and_size_tags_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let entry = PublishEntry {
        hash: file_hash,
        tags: vec![
            Tag::filename("ubuntu linux.iso"),
            Tag::filesize(123),
            Tag::filename("ignored.iso"),
            Tag::filesize(999),
        ],
    };

    store.record_keyword_publish_batch(target, std::slice::from_ref(&entry), publisher_ip(), ts(0));
    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(1),
        )
        .expect("keyword response");

    assert_eq!(
        short_tag_names(&response.results[0].tags),
        vec![
            tag_name::FILENAME,
            tag_name::FILESIZE,
            tag_name::PUBLISHINFO,
        ]
    );
}

#[test]
fn keyword_search_materializes_stock_publish_info_and_aich_result_tags() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let aich_hash = [0xAB; 20];
    let entry = PublishEntry {
        hash: file_hash,
        tags: vec![
            Tag::new_short(tag_name::SOURCES, TagValue::UInt(7)),
            Tag::filesize(123),
            Tag::filename("ubuntu linux.iso"),
            Tag::kad_aich_hash_pub(aich_hash),
            Tag::new_short(tag_name::PUBLISHINFO, TagValue::U32(0xFFFF_FFFF)),
            Tag::new_short(tag_name::KADAICHHASHRESULT, TagValue::SmallBlob(vec![0])),
        ],
    };

    assert_eq!(
        store.record_keyword_publish_batch(
            target,
            std::slice::from_ref(&entry),
            publisher_ip(),
            ts(0)
        ),
        1
    );
    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(1),
        )
        .expect("keyword response");
    let result_tags = &response.results[0].tags;
    assert_eq!(
        short_tag_names(result_tags),
        vec![
            tag_name::FILENAME,
            tag_name::FILESIZE,
            tag_name::SOURCES,
            tag_name::PUBLISHINFO,
            tag_name::KADAICHHASHRESULT,
        ]
    );
    assert!(matches!(
        result_tags[3].value,
        TagValue::U32(value) if value == 0x0101_03E8
    ));
    assert!(matches!(
        &result_tags[4].value,
        TagValue::SmallBlob(value)
            if value.len() == 22 && value[0] == 1 && value[1] == 1 && value[2..] == aich_hash
    ));
}

#[test]
fn keyword_aich_aggregation_counts_live_publishers_and_keeps_conflicts() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let publish = |root| PublishEntry {
        hash: file_hash,
        tags: vec![
            Tag::filename("consensus.iso"),
            Tag::filesize(123),
            Tag::kad_aich_hash_pub(root),
        ],
    };

    store.record_keyword_publish_batch(
        target,
        &[publish([0xAA; 20])],
        Ipv4Addr::new(198, 51, 100, 1),
        ts(1),
    );
    store.record_keyword_publish_batch(
        target,
        &[publish([0xAA; 20])],
        Ipv4Addr::new(203, 0, 113, 2),
        ts(2),
    );
    store.record_keyword_publish_batch(
        target,
        &[publish([0xBB; 20])],
        Ipv4Addr::new(192, 0, 2, 3),
        ts(3),
    );

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(4),
        )
        .unwrap();
    assert_eq!(
        aich_result_roots(&response.results[0].tags),
        vec![(2, [0xAA; 20]), (1, [0xBB; 20])]
    );
}

#[test]
fn keyword_aich_refresh_replaces_or_removes_the_publishers_old_root() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let ip = publisher_ip();
    let publish = |aich_tag: Option<Tag>| PublishEntry {
        hash: file_hash,
        tags: vec![Tag::filename("refresh.iso"), Tag::filesize(123)]
            .into_iter()
            .chain(aich_tag)
            .collect(),
    };
    let request = SearchKeyReq {
        target,
        start_position: 0,
        restrictive_payload: Vec::new(),
    };

    store.record_keyword_publish_batch(
        target,
        &[publish(Some(Tag::kad_aich_hash_pub([0xAA; 20])))],
        ip,
        ts(1),
    );
    store.record_keyword_publish_batch(
        target,
        &[publish(Some(Tag::kad_aich_hash_pub([0xBB; 20])))],
        ip,
        ts(2),
    );
    let changed = store
        .keyword_search_response(NodeId::from_bytes([9; 16]), &request, 10, ts(3))
        .unwrap();
    assert_eq!(
        aich_result_roots(&changed.results[0].tags),
        vec![(1, [0xBB; 20])]
    );

    store.record_keyword_publish_batch(target, &[publish(None)], ip, ts(4));
    let omitted = store
        .keyword_search_response(NodeId::from_bytes([9; 16]), &request, 10, ts(5))
        .unwrap();
    assert!(aich_result_roots(&omitted.results[0].tags).is_empty());

    store.record_keyword_publish_batch(
        target,
        &[publish(Some(Tag::new_short(
            tag_name::KADAICHHASHPUB,
            TagValue::SmallBlob(vec![0xCC; 19]),
        )))],
        ip,
        ts(6),
    );
    let malformed = store
        .keyword_search_response(NodeId::from_bytes([9; 16]), &request, 10, ts(7))
        .unwrap();
    assert!(aich_result_roots(&malformed.results[0].tags).is_empty());
}

#[test]
fn keyword_aich_expires_publishers_independently_of_the_file_entry() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let publish = |root| PublishEntry {
        hash: file_hash,
        tags: vec![
            Tag::filename("expiry.iso"),
            Tag::filesize(123),
            Tag::kad_aich_hash_pub(root),
        ],
    };
    let fresh_ip = Ipv4Addr::new(203, 0, 113, 2);
    store.record_keyword_publish_batch(
        target,
        &[publish([0xAA; 20])],
        Ipv4Addr::new(198, 51, 100, 1),
        ts(0),
    );
    store.record_keyword_publish_batch(target, &[publish([0xBB; 20])], fresh_ip, ts(30));
    store.record_keyword_publish_batch(target, &[publish([0xBB; 20])], fresh_ip, ts(61));

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(61),
        )
        .unwrap();
    assert_eq!(
        aich_result_roots(&response.results[0].tags),
        vec![(1, [0xBB; 20])]
    );
}

#[test]
fn keyword_aich_publisher_and_result_bounds_are_deterministic() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let mut publish = |index, at| {
        store.record_keyword_publish_batch(
            target,
            &[PublishEntry {
                hash: file_hash,
                tags: vec![
                    Tag::filename("bounded.iso"),
                    Tag::filesize(123),
                    Tag::kad_aich_hash_pub([index; 20]),
                ],
            }],
            Ipv4Addr::new(10, 0, index, 1),
            ts(at),
        );
    };
    for index in 0..101u8 {
        publish(index, 1);
    }
    // The evicted publisher cannot reclaim a slot with an older vote.
    publish(0, 0);

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(2),
        )
        .unwrap();
    let roots = aich_result_roots(&response.results[0].tags);
    assert_eq!(roots.len(), 11);
    assert_eq!(roots[0], (1, [1; 20]), "oldest publisher was evicted");
    assert_eq!(roots[10], (1, [11; 20]));
    let payload_len = response.results[0]
        .tags
        .iter()
        .find_map(|tag| match (&tag.name, &tag.value) {
            (TagName::Short(name), TagValue::SmallBlob(payload))
                if *name == tag_name::KADAICHHASHRESULT =>
            {
                Some(payload.len())
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(payload_len, 232);
}

#[test]
fn keyword_filename_votes_lead_matching_and_survive_sqlite_restore() {
    let target = NodeId::from_bytes([1; 16]);
    let hash = Ed2kHash::from_bytes([2; 16]);
    let first = Ipv4Addr::new(192, 0, 2, 1);
    let second = Ipv4Addr::new(192, 0, 2, 2);
    let third = Ipv4Addr::new(192, 0, 2, 3);
    let sender = NodeId::from_bytes([9; 16]);
    let mut store = KadLocalStore::new(config());
    let publish = |store: &mut KadLocalStore, ip, name, size, time| {
        store.record_keyword_publish_batch(
            target,
            &[PublishEntry {
                hash,
                tags: vec![Tag::filename(name), Tag::filesize(size)],
            }],
            ip,
            ts(time),
        );
    };
    let request = |payload: Vec<u8>| SearchKeyReq {
        target,
        start_position: if payload.is_empty() { 0 } else { 0x8000 },
        restrictive_payload: payload,
    };
    let filenames = |store: &mut KadLocalStore, query: &SearchKeyReq, time| {
        store
            .keyword_search_response(sender, query, 10, ts(time))
            .into_iter()
            .flat_map(|reply| reply.results)
            .filter_map(|result| super::stock_first_filename(&result.tags).map(str::to_owned))
            .collect::<Vec<_>>()
    };
    publish(&mut store, first, "Release.ISO", 123, 1);
    publish(&mut store, second, "release.iso", 123, 2);
    publish(&mut store, third, "Alternate.mp3", 123, 4);
    // An equal hash at another size has its own names and publisher evidence.
    publish(&mut store, first, "Separate.txt", 456, 5);
    publish(&mut store, second, "Separate.txt", 456, 5);
    let by_word = request(restrictive_string_payload("release"));
    let by_extension = request(restrictive_meta_string_payload("iso", tag_name::FILEFORMAT));
    let minority = request(restrictive_string_payload("alternate"));
    assert_eq!(filenames(&mut store, &by_word, 6), ["Release.ISO"]);
    assert_eq!(filenames(&mut store, &by_extension, 6), ["Release.ISO"]);
    assert!(filenames(&mut store, &minority, 6).is_empty());

    let database = emulebb_metadata::MetadataStore::in_memory().unwrap();
    let cache = crate::metadata_from_publish_snapshot(&store.publish_snapshot(ts(6))).unwrap();
    database.replace_kad_publish_cache(&cache).unwrap();
    drop(store);
    let snapshot =
        crate::publish_snapshot_from_metadata(database.load_kad_publish_cache().unwrap()).unwrap();
    let mut restored = KadLocalStore::new(config());
    restored.merge_publish_snapshot(snapshot, ts(7));
    assert_eq!(filenames(&mut restored, &by_word, 7), ["Release.ISO"]);
    assert_eq!(filenames(&mut restored, &by_extension, 7), ["Release.ISO"]);

    // One publisher changes its vote. Republish replaces it exactly once.
    publish(&mut restored, second, "alternate.MP3", 123, 10);
    publish(&mut restored, second, "alternate.MP3", 123, 11);
    assert!(filenames(&mut restored, &by_word, 12).is_empty());
    assert_eq!(filenames(&mut restored, &minority, 12), ["Alternate.mp3"]);
    publish(&mut restored, third, "Alternate.mp3", 123, 54);
    let reply = restored
        .keyword_search_response(sender, &minority, 10, ts(72))
        .unwrap();
    let tags = &reply.results[0].tags;
    assert_eq!(super::stock_first_filename(tags), Some("Alternate.mp3"));
    assert!(tags.iter().any(|tag| {
        tag.name == TagName::Short(tag_name::PUBLISHINFO)
            && matches!(tag.value, TagValue::U32(bits) if bits >> 16 == 0x0101)
    }));
}

#[test]
fn keyword_aich_observations_survive_sqlite_restore_and_expire_per_publisher() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let second = Ipv4Addr::new(192, 0, 2, 2);
    let publish = |store: &mut KadLocalStore, ip, root, time| {
        store.record_keyword_publish_batch(
            target,
            &[PublishEntry {
                hash: file_hash,
                tags: vec![
                    Tag::filename("Sample Title.iso"),
                    Tag::filesize(123),
                    Tag::kad_aich_hash_pub(root),
                ],
            }],
            ip,
            ts(time),
        );
    };
    publish(&mut store, publisher_ip(), [0xAA; 20], 1);
    publish(&mut store, second, [0xBB; 20], 30);
    let snapshot = store.publish_snapshot(ts(31));
    assert!(
        snapshot.keyword_publishes[0]
            .tags
            .iter()
            .all(|tag| { tag.name != TagName::Short(tag_name::KADAICHHASHPUB) })
    );
    let database = emulebb_metadata::MetadataStore::in_memory().unwrap();
    let metadata = crate::metadata_from_publish_snapshot(&snapshot).unwrap();
    database.replace_kad_publish_cache(&metadata).unwrap();
    let persisted =
        crate::publish_snapshot_from_metadata(database.load_kad_publish_cache().unwrap()).unwrap();
    let mut restored = KadLocalStore::new(config());
    restored.merge_publish_snapshot(persisted, ts(31));
    let request = SearchKeyReq {
        target,
        start_position: 0,
        restrictive_payload: Vec::new(),
    };
    let roots = |store: &mut KadLocalStore, time| {
        let response = store
            .keyword_search_response(NodeId::from_bytes([9; 16]), &request, 10, ts(time))
            .unwrap();
        aich_result_roots(&response.results[0].tags)
    };
    assert_eq!(
        roots(&mut restored, 32),
        vec![(1, [0xAA; 20]), (1, [0xBB; 20])]
    );
    assert_eq!(roots(&mut restored, 62), vec![(1, [0xBB; 20])]);
    publish(&mut restored, second, [0xCC; 20], 63);
    assert_eq!(roots(&mut restored, 64), vec![(1, [0xCC; 20])]);
}

#[test]
fn keyword_search_skips_untracked_rows_before_spending_page_slots() {
    let target = numbered_node_id(1);
    let entries = keyword_entries_with_names(&["Sample First.bin", "Sample Second.bin"]);
    let mut store = KadLocalStore::new(config());
    store.record_keyword_publish_batch(target, &entries, publisher_ip(), ts(1));
    // Exercise the result guard independently of the checks on cache hydration.
    store.keyword_tracker.remove((target, entries[0].hash, 123));
    let request = SearchKeyReq {
        target,
        start_position: 0,
        restrictive_payload: Vec::new(),
    };
    let page = store
        .keyword_search_response(numbered_node_id(9), &request, 1, ts(2))
        .unwrap();
    assert_eq!(page.results[0].entry_id, entries[1].hash);
    let bounds = store.publish_reconciliation_bounds(ts(2));
    let changes = store
        .publish_reconciliation_page(super::KadPublishReconcileCursor::Keyword(None), bounds)
        .unwrap()
        .changes;
    assert_eq!(changes.len(), 1);
}

#[test]
fn keyword_restart_clamps_search_and_reconciliation_to_the_last_publisher() {
    use super::KadPublishReconcileCursor::Keyword;
    use emulebb_metadata::MetadataKadPublishChange::UpsertKeyword;

    let sender = numbered_node_id(9);
    let target = numbered_node_id(1);
    let hash = Ed2kHash::from_bytes([2; 16]);
    let live = KadKeywordPublisherObservation {
        aich_root: Some([0xbb; 20]),
        ..unnamed_keyword_vote(5)
    };
    let row = KadKeywordPublishSnapshot {
        observed_at: ts(10),
        target,
        file_hash: hash,
        tags: vec![Tag::filename("Sample.bin"), Tag::filesize(123)],
        load: None,
        publisher_observations: vec![
            KadKeywordPublisherObservation {
                publisher: Ipv4Addr::new(192, 0, 2, 1),
                name: Some("Earlier.bin".into()),
                aich_root: Some([0xaa; 20]),
                ..unnamed_keyword_vote(1)
            },
            live.clone(),
        ],
    };
    // Restore before and exactly at the first expiry. A timestamp correction
    // alone must schedule the repair, even when no votes have expired yet.
    for restored_at in [11, 61] {
        let mut restored = KadLocalStore::new(config());
        restored.merge_publish_snapshot(
            KadPublishCacheSnapshot {
                keyword_publishes: vec![row.clone()],
                ..Default::default()
            },
            ts(restored_at),
        );
        assert!(restored.take_publish_cache_reconciliation_request());
        let checkpoint = |at| {
            let bounds = restored.publish_reconciliation_bounds(ts(at));
            restored
                .publish_reconciliation_page(Keyword(None), bounds)
                .unwrap()
                .changes
        };
        let expected = KadKeywordPublishSnapshot {
            observed_at: ts(5),
            publisher_observations: vec![live.clone()],
            ..row.clone()
        };
        let change = UpsertKeyword(super::metadata_keyword_publish(&expected).unwrap());
        assert_eq!(checkpoint(61).as_ref(), [change]);
        assert!(checkpoint(65).is_empty());

        for (start_position, restrictive_payload) in [
            (0, Vec::new()),
            (0x8000, restrictive_string_payload("sample")),
        ] {
            let mut store = restored.clone();
            let request = SearchKeyReq {
                target,
                start_position,
                restrictive_payload,
            };
            let result = store
                .keyword_search_response(sender, &request, 1, ts(64))
                .unwrap();
            let tags = &result.results[0].tags;
            assert_eq!(super::stock_first_filename(tags), Some("Sample.bin"));
            assert_eq!(aich_result_roots(tags), [(1, [0xbb; 20])]);
            assert!(
                tags.iter()
                    .any(|tag| tag.name == TagName::Short(tag_name::PUBLISHINFO)
                        && matches!(tag.value, TagValue::U32(bits) if bits >> 16 == 0x0101))
            );
            assert_eq!(
                store.take_publish_cache_delta().is_some(),
                restored_at == 11
            );
            assert!(
                store
                    .keyword_search_response(sender, &request, 1, ts(65))
                    .is_none()
            );
            assert_eq!(store.keyword_entry_count(), 0);
            assert_eq!(
                store.take_publish_cache_delta().unwrap().as_ref(),
                [super::keyword_deletion((target, hash, 123))]
            );
        }
    }
}

#[test]
fn snapshot_restore_preserves_refresh_and_recycle_but_rejects_global_overflow() {
    let mut config = config();
    config.source_capacity = 3;
    config.source_per_file_capacity = 1;
    config.notes_capacity = 3;
    config.notes_per_file_capacity = 1;
    let mut store = KadLocalStore::new(config);

    let source_target = NodeId::from_bytes([0xA1; 16]);
    let source_unrelated = NodeId::from_bytes([0xB2; 16]);
    let source_rejected = NodeId::from_bytes([0xC3; 16]);
    let note_target = NodeId::from_bytes([0xD4; 16]);
    let note_unrelated = NodeId::from_bytes([0xE5; 16]);
    let note_rejected = NodeId::from_bytes([0xF6; 16]);
    let keyword_target = numbered_node_id(7);
    let keyword = |id: u8, millis| {
        let at = ts(5) + Duration::from_millis(millis);
        KadKeywordPublishSnapshot {
            observed_at: at,
            target: keyword_target,
            file_hash: Ed2kHash::from_bytes([id; 16]),
            tags: vec![Tag::filename("Sample.bin"), Tag::filesize(123)],
            load: None,
            publisher_observations: vec![KadKeywordPublisherObservation {
                first_seen: at,
                last_seen: at,
                ..unnamed_keyword_vote(5)
            }],
        }
    };

    store.merge_publish_snapshot(
        KadPublishCacheSnapshot {
            // SQLite orders ties by row ID. A refresh can leave an older
            // vote at a later position within the same second.
            keyword_publishes: vec![
                keyword(1, 750),
                keyword(2, 625),
                keyword(3, 875),
                keyword(4, 125),
            ],
            source_publishes: vec![
                source_snapshot(1, source_target, 1, 1),
                source_snapshot(2, source_target, 2, 2),
                source_snapshot(3, source_unrelated, 3, 3),
                source_snapshot(4, source_rejected, 4, 4),
                source_snapshot(5, source_target, 5, 2),
                source_snapshot(6, source_target, 6, 6),
            ],
            note_publishes: vec![
                note_snapshot(1, note_target, 11, 11, "first"),
                note_snapshot(2, note_target, 12, 12, "second"),
                note_snapshot(3, note_unrelated, 13, 13, "unrelated"),
                note_snapshot(4, note_rejected, 14, 14, "rejected"),
                note_snapshot(5, note_target, 15, 12, "refreshed"),
                note_snapshot(6, note_target, 16, 16, "recycled"),
            ],
        },
        ts(10),
    );

    let restored = store.publish_snapshot(ts(10));
    assert_eq!(
        restored.keyword_publishes,
        [keyword(1, 750), keyword(3, 875)]
    );
    for id in [2, 4] {
        let key = (keyword_target, Ed2kHash::from_bytes([id; 16]), 123);
        assert!(store.keyword_tracker.snapshot_observations(key).is_empty());
    }
    assert!(store.take_publish_cache_reconciliation_request());
    assert_eq!(
        restored
            .source_publishes
            .iter()
            .map(|entry| (entry.target, entry.publisher_id))
            .collect::<Vec<_>>(),
        vec![
            (source_target, numbered_node_id(5)),
            (source_unrelated, numbered_node_id(3)),
            (source_target, numbered_node_id(6)),
        ]
    );
    assert_eq!(
        restored
            .note_publishes
            .iter()
            .map(|entry| (entry.target, entry.publisher_id))
            .collect::<Vec<_>>(),
        vec![
            (note_target, numbered_node_id(15)),
            (note_unrelated, numbered_node_id(13)),
            (note_target, numbered_node_id(16)),
        ]
    );
    assert!(
        restored
            .source_publishes
            .iter()
            .all(|entry| entry.target != source_rejected)
    );
    assert!(
        restored
            .note_publishes
            .iter()
            .all(|entry| entry.target != note_rejected)
    );
}

#[test]
fn source_global_capacity_rejects_new_publish_without_eviction() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher_one = NodeId::from_bytes([
        0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x0C, 0x0B, 0x0A, 0x09, 0x10, 0x0F, 0x0E,
        0x0D,
    ]);
    let publisher_two = NodeId::from_bytes([
        0x14, 0x13, 0x12, 0x11, 0x18, 0x17, 0x16, 0x15, 0x1C, 0x1B, 0x1A, 0x19, 0x20, 0x1F, 0x1E,
        0x1D,
    ]);
    let publisher_three = NodeId::from_bytes([
        0x24, 0x23, 0x22, 0x21, 0x28, 0x27, 0x26, 0x25, 0x2C, 0x2B, 0x2A, 0x29, 0x30, 0x2F, 0x2E,
        0x2D,
    ]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::filesize(456),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    assert_eq!(
        store.record_source_publish(
            target,
            publisher_one,
            Ipv4Addr::new(1, 1, 1, 1),
            4672,
            &tags,
            ts(1),
        ),
        Inserted(1)
    );
    assert_eq!(
        store.record_source_publish(
            target,
            publisher_two,
            Ipv4Addr::new(2, 2, 2, 2),
            4673,
            &tags,
            ts(2),
        ),
        Inserted(0)
    );
    assert_eq!(
        store.record_source_publish(
            target,
            publisher_three,
            Ipv4Addr::new(3, 3, 3, 3),
            4674,
            &tags,
            ts(3),
        ),
        Refused
    );

    assert_eq!(store.source_entry_count(), 2);
    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size: 456,
            },
            10,
            ts(3),
        )
        .expect("source response");
    assert_eq!(response.results.len(), 2);
    assert_eq!(response.results[0].entry_id, source_entry_id(publisher_two));
    assert_eq!(response.results[1].entry_id, source_entry_id(publisher_one));
    assert!(
        response
            .results
            .iter()
            .all(|entry| entry.entry_id != source_entry_id(publisher_three))
    );
    assert!(response.results.iter().all(|entry| {
        entry
            .tags
            .iter()
            .any(|tag| matches!(&tag.name, TagName::Short(name) if *name == tag_name::SOURCEIP))
    }));
}

#[test]
fn source_publish_without_stock_source_type_is_rejected() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);
    let tags = vec![
        Tag::filesize(456),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    assert_eq!(
        store.record_source_publish(
            target,
            publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            4672,
            &tags,
            ts(1),
        ),
        Refused
    );
    assert_eq!(store.source_entry_count(), 0);
}

#[test]
fn source_publish_without_stock_tcp_port_is_rejected() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::filesize(456),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(0)),
    ];

    assert_eq!(
        store.record_source_publish(
            target,
            publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            4672,
            &tags,
            ts(1),
        ),
        Refused
    );
    assert_eq!(store.source_entry_count(), 0);
}

#[test]
fn source_publish_without_stock_ip_or_udp_port_is_rejected() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::filesize(456),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    assert_eq!(
        store.record_source_publish(
            target,
            publisher,
            Ipv4Addr::new(0, 0, 0, 0),
            4672,
            &tags,
            ts(1),
        ),
        Refused
    );
    assert_eq!(
        store.record_source_publish(
            target,
            publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            0,
            &tags,
            ts(1),
        ),
        Refused
    );
    assert_eq!(store.source_entry_count(), 0);
}

#[test]
fn source_publish_replaces_same_ip_and_tcp_or_udp_port_like_stock() {
    let mut config = config();
    config.source_capacity = 1;
    let mut store = KadLocalStore::new(config);
    let target = NodeId::from_bytes([3; 16]);
    let first_publisher = NodeId::from_bytes([4; 16]);
    let second_publisher = NodeId::from_bytes([5; 16]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::filesize(456),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    assert_eq!(
        store.record_source_publish(
            target,
            first_publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            4672,
            &tags,
            ts(1),
        ),
        Inserted(1)
    );
    assert_eq!(
        store.record_source_publish(
            target,
            second_publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            4673,
            &tags,
            ts(2),
        ),
        Refreshed(0)
    );

    assert_eq!(store.source_entry_count(), 1);
    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size: 456,
            },
            10,
            ts(2),
        )
        .expect("source response");
    assert_eq!(response.results.len(), 1);
    assert_eq!(
        response.results[0].entry_id,
        source_entry_id(second_publisher)
    );
}

#[test]
fn source_search_materializes_stock_source_tag_shape() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);
    let first_buddy_hash = Tag::new_short(tag_name::BUDDYHASH, TagValue::String("é".repeat(64)));
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U32(65537)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::UInt(4662)),
        Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0x0202_0202)),
        Tag::new_short(tag_name::SOURCEUPORT, TagValue::U32(0)),
        Tag::new_short(tag_name::SOURCEUPORT, TagValue::U32(4672)),
        Tag::filesize(456),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::UInt(9999)),
        Tag::new_short(tag_name::SOURCEUPORT, TagValue::UInt(9999)),
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(2)),
        Tag::new_short(tag_name::BUDDYHASH, TagValue::Hash(Ed2kHash([5; 16]))),
        Tag::new_short(tag_name::BUDDYHASH, TagValue::String("a".repeat(65))),
        first_buddy_hash.clone(),
        Tag::new_short(tag_name::BUDDYHASH, TagValue::String("ab".repeat(16))),
    ];

    assert_eq!(
        store.record_source_publish(
            target,
            publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            4672,
            &tags,
            ts(1),
        ),
        Inserted(1)
    );
    let mut snapshot = store.publish_snapshot(ts(1));
    assert!(!short_tag_names(&snapshot.source_publishes[0].tags).contains(&tag_name::SOURCEIP));
    snapshot.source_publishes[0].tags.push(Tag::new_short(
        tag_name::SOURCEIP,
        TagValue::U32(0x0202_0202),
    ));
    let mut restored = KadLocalStore::new(config());
    restored.merge_publish_snapshot(snapshot, ts(1));
    let request = SearchSourceReq {
        target,
        start_position: 0,
        size: 456,
    };
    let requester = NodeId::from_bytes([9; 16]);
    let response = store
        .source_search_response(requester, &request, 10, ts(1))
        .expect("source response");
    let restored_response = restored
        .source_search_response(requester, &request, 10, ts(1))
        .expect("restored source response");
    let result_tags = &response.results[0].tags;
    assert_eq!(&restored_response.results[0].tags, result_tags);
    assert_eq!(
        short_tag_names(result_tags),
        vec![
            tag_name::FILESIZE,
            tag_name::SOURCEIP,
            tag_name::SOURCETYPE,
            tag_name::SOURCEPORT,
            tag_name::SOURCEUPORT,
            tag_name::BUDDYHASH,
        ]
    );
    assert!(matches!(
        result_tags[1].value,
        TagValue::U32(value) if value == 0x0101_0101
    ));
    assert_eq!(result_tags[2].value, TagValue::UInt(1));
    assert!(matches!(
        result_tags[3].value,
        TagValue::U32(value) if value == 4662
    ));
    assert!(matches!(
        result_tags[4].value,
        TagValue::U32(value) if value == 4672
    ));
    assert_eq!(result_tags[5], first_buddy_hash);
}

#[test]
fn source_search_backfills_missing_udp_port_from_datagram() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::UInt(4662)),
        Tag::filesize(456),
    ];

    store.record_source_publish(
        target,
        NodeId::from_bytes([4; 16]),
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &tags,
        ts(1),
    );
    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size: 456,
            },
            10,
            ts(1),
        )
        .expect("source response");

    assert_eq!(
        response.results[0].tags.last(),
        Some(&Tag::new_short(tag_name::SOURCEUPORT, TagValue::UInt(4672)))
    );
}

#[test]
fn advertised_source_udp_port_survives_restore_and_keys_refresh() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let source_ip = Ipv4Addr::new(192, 0, 2, 10);
    let advertised_port = 4672;
    let mut tags = [
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
        Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(advertised_port)),
    ];
    store.record_source_publish(
        target,
        NodeId::from_bytes([4; 16]),
        source_ip,
        5000,
        &tags,
        ts(1),
    );
    let mut snapshot = store.publish_snapshot(ts(1));
    assert_eq!(
        snapshot.source_publishes[0].source_udp_port,
        advertised_port
    );
    // Earlier runtimes saved the observed port alongside the advertised tag.
    snapshot.source_publishes[0].source_udp_port = 5000;
    let mut restored = KadLocalStore::new(config());
    restored.merge_publish_snapshot(snapshot, ts(2));
    assert!(restored.take_publish_cache_reconciliation_request());
    tags[1].value = TagValue::U16(4663);
    let next_publisher = NodeId::from_bytes([5; 16]);
    // The old key cannot certify a separate sender. An exact TCP refresh
    // supplies live evidence again, even when the publisher ID changes.
    assert_eq!(
        restored.record_source_publish(target, next_publisher, source_ip, 5001, &tags, ts(3)),
        Refused
    );
    tags[1].value = TagValue::U16(4662);
    assert_eq!(
        restored.record_source_publish(target, next_publisher, source_ip, 5001, &tags, ts(3)),
        Refreshed(0)
    );

    let entries = restored.publish_snapshot(ts(3)).source_publishes;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].publisher_id, next_publisher);
    assert_eq!(entries[0].source_udp_port, advertised_port);
}

#[test]
fn source_publish_normalizes_relay_fields_on_intake_and_restore() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::UInt(4662)),
        Tag::new_short(tag_name::SERVERIP, TagValue::String("bad".into())),
        Tag::new_short(tag_name::SERVERIP, TagValue::U64(1 << 40)),
        Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x0202_0202)),
        Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x0303_0303)),
        Tag::new_short(tag_name::SERVERPORT, TagValue::U64(65_537)),
        Tag::new_short(tag_name::SERVERPORT, TagValue::U64(4672)),
        Tag::new_short(tag_name::SERVERPORT, TagValue::U16(4673)),
        Tag::new_short(tag_name::ENCRYPTION, TagValue::U32(256)),
        Tag::new_short(tag_name::ENCRYPTION, TagValue::U64(3)),
        Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(4)),
        Tag::filesize(456),
    ];

    store.record_source_publish(
        target,
        NodeId::from_bytes([4; 16]),
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &tags,
        ts(1),
    );
    let mut snapshot = store.publish_snapshot(ts(1));
    // Simulate the ambiguous tags written by older versions.
    snapshot.source_publishes[0].tags = tags;
    let persisted = crate::metadata_from_publish_snapshot(&snapshot).unwrap();
    let snapshot = crate::publish_snapshot_from_metadata(persisted).unwrap();
    let mut restored = KadLocalStore::new(config());
    restored.merge_publish_snapshot(snapshot, ts(1));
    assert!(restored.take_publish_cache_reconciliation_request());
    for source in [&mut store, &mut restored] {
        let response = source
            .source_search_response(
                NodeId::from_bytes([9; 16]),
                &SearchSourceReq {
                    target,
                    start_position: 0,
                    size: 456,
                },
                10,
                ts(1),
            )
            .expect("source response");
        let relay_tags = response.results[0].tags.iter().filter(|tag| {
            matches!(
                tag.name,
                TagName::Short(tag_name::SERVERIP | tag_name::SERVERPORT | tag_name::ENCRYPTION)
            )
        });
        assert!(relay_tags.eq([
            &Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x0202_0202)),
            &Tag::new_short(tag_name::SERVERPORT, TagValue::U16(4672)),
            &Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(3)),
        ]));
    }
}

#[test]
fn source_publish_filters_result_only_tags_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
        Tag::new_short(tag_name::PUBLISHINFO, TagValue::U32(0xFFFF_FFFF)),
        Tag::new_short(tag_name::KADAICHHASHRESULT, TagValue::SmallBlob(vec![1])),
    ];

    store.record_source_publish(
        target,
        NodeId::from_bytes([4; 16]),
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &tags,
        ts(1),
    );

    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size: 0,
            },
            10,
            ts(2),
        )
        .expect("source response");
    let tag_names = short_tag_names(&response.results[0].tags);
    assert!(!tag_names.contains(&tag_name::PUBLISHINFO));
    assert!(!tag_names.contains(&tag_name::KADAICHHASHRESULT));
}

#[test]
fn source_search_zero_size_matches_known_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);

    store.record_source_publish(
        target,
        publisher,
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &source_publish_tags(4662),
        ts(1),
    );

    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size: 0,
            },
            10,
            ts(2),
        )
        .expect("source response");
    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].entry_id, source_entry_id(publisher));
}

#[test]
fn source_search_matches_split_large_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);
    let size = (2_u64 << 32) | 1;
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::FILESIZE, TagValue::U32(1)),
        Tag::new_short(tag_name::FILESIZE_HI, TagValue::U32(2)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    store.record_source_publish(
        target,
        publisher,
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &tags,
        ts(1),
    );

    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size,
            },
            10,
            ts(2),
        )
        .expect("source response");
    assert_eq!(response.results.len(), 1);
    assert!(matches!(
        response.results[0].tags[0].value,
        TagValue::UInt(value) if value == size
    ));
}

#[test]
fn source_search_matches_bsob_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);
    let size = (2_u64 << 32) | 1;
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(
            tag_name::FILESIZE,
            TagValue::SmallBlob(size.to_le_bytes().into()),
        ),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    store.record_source_publish(
        target,
        publisher,
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &tags,
        ts(1),
    );

    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size,
            },
            10,
            ts(2),
        )
        .expect("source response");
    assert_eq!(response.results.len(), 1);
    assert!(matches!(
        response.results[0].tags[0].value,
        TagValue::UInt(value) if value == size
    ));
}

#[test]
fn source_search_offset_applies_before_size_filter_like_stock() {
    let mut config = config();
    config.source_capacity = 3;
    let mut store = KadLocalStore::new(config);
    let target = NodeId::from_bytes([3; 16]);
    let other_size_tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::FILESIZE, TagValue::UInt(456)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];
    let requested_size_tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::FILESIZE, TagValue::UInt(123)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    store.record_source_publish(
        target,
        NodeId::from_bytes([1; 16]),
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &requested_size_tags,
        ts(1),
    );
    store.record_source_publish(
        target,
        NodeId::from_bytes([2; 16]),
        Ipv4Addr::new(2, 2, 2, 2),
        4672,
        &requested_size_tags,
        ts(2),
    );
    store.record_source_publish(
        target,
        NodeId::from_bytes([3; 16]),
        Ipv4Addr::new(3, 3, 3, 3),
        4672,
        &other_size_tags,
        ts(3),
    );
    assert_eq!(store.source_entry_count(), 3);

    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 1,
                size: 123,
            },
            10,
            ts(4),
        )
        .expect("source response");

    assert_eq!(response.results.len(), 2);
    assert_eq!(
        response.results[0].entry_id,
        source_entry_id(NodeId::from_bytes([2; 16]))
    );
    assert_eq!(
        response.results[1].entry_id,
        source_entry_id(NodeId::from_bytes([1; 16]))
    );
}

#[test]
fn source_search_result_uses_primary_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([3; 16]);
    let publisher = NodeId::from_bytes([4; 16]);
    let tags = vec![
        Tag::new_short(tag_name::SOURCETYPE, TagValue::UInt(1)),
        Tag::new_short(tag_name::FILESIZE, TagValue::U32(123)),
        Tag::new_short(tag_name::FILESIZE, TagValue::U32(999)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
    ];

    store.record_source_publish(
        target,
        publisher,
        Ipv4Addr::new(1, 1, 1, 1),
        4672,
        &tags,
        ts(1),
    );

    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size: 123,
            },
            10,
            ts(2),
        )
        .expect("source response");
    assert!(matches!(
        response.results[0].tags[0].value,
        TagValue::UInt(value) if value == 123
    ));
}

#[test]
fn source_publish_load_matches_stock_source_count_percentage() {
    let mut config = config();
    config.source_capacity = super::STOCK_MAX_SOURCES_PER_FILE + 2;
    config.source_ttl = std::time::Duration::from_secs(10_000);
    let mut store = KadLocalStore::new(config);
    let target = NodeId::from_bytes([3; 16]);

    for index in 0..super::STOCK_MAX_SOURCES_PER_FILE {
        let source_tcp_port = 4000 + index as u16;
        let expected_load = if index == 0 {
            1
        } else {
            (index * 100 / super::STOCK_MAX_SOURCES_PER_FILE) as u8
        };
        assert_eq!(
            store.record_source_publish(
                target,
                numbered_node_id(index),
                numbered_ipv4(index),
                5000 + index as u16,
                &source_publish_tags(source_tcp_port),
                ts(index as i64),
            ),
            Inserted(expected_load),
            "unexpected stock source load at index {index}"
        );
    }

    let full_index = super::STOCK_MAX_SOURCES_PER_FILE;
    assert_eq!(
        store.record_source_publish(
            target,
            numbered_node_id(full_index),
            numbered_ipv4(full_index),
            5000 + full_index as u16,
            &source_publish_tags(4000 + full_index as u16),
            ts(full_index as i64),
        ),
        Inserted(100)
    );
    assert_eq!(
        store.source_entry_count(),
        super::STOCK_MAX_SOURCES_PER_FILE + 1
    );

    let overflow_index = super::STOCK_MAX_SOURCES_PER_FILE + 1;
    assert_eq!(
        store.record_source_publish(
            target,
            numbered_node_id(overflow_index),
            numbered_ipv4(overflow_index),
            5000 + overflow_index as u16,
            &source_publish_tags(4000 + overflow_index as u16),
            ts(overflow_index as i64),
        ),
        Replaced
    );
    assert_eq!(
        store.source_entry_count(),
        super::STOCK_MAX_SOURCES_PER_FILE + 1
    );
}

#[test]
fn per_file_and_global_source_caps_are_independent() {
    // Per-file cap is per target; the global cap bounds the whole store.
    // The per-file cap uses stock `> cap` semantics, so one file settles at
    // `per_file_capacity + 1` entries (matching the existing stock-load
    // test). With a larger global cap, a second file fills independently
    // until the global cap engages across files.
    let mut config = config();
    config.source_per_file_capacity = 2; // one file settles at 3 entries
    config.source_capacity = 5; // global across all files
    config.source_ttl = std::time::Duration::from_secs(10_000);
    let mut store = KadLocalStore::new(config);
    let file_a = NodeId::from_bytes([0xA1; 16]);
    let file_b = NodeId::from_bytes([0xB2; 16]);

    // Five sources for file A: the per-file cap (2) holds it at cap+1 = 3.
    for index in 0..5 {
        store.record_source_publish(
            file_a,
            numbered_node_id(index),
            numbered_ipv4(index),
            5000 + index as u16,
            &source_publish_tags(4000 + index as u16),
            ts(index as i64),
        );
    }
    assert_eq!(
        store.source_entry_count(),
        3,
        "file A bounded by per-file cap"
    );

    // Two sources for file B: file B settles within its own per-file cap and
    // the store total (3 + 2 = 5) is exactly the global cap.
    for index in 100..102 {
        store.record_source_publish(
            file_b,
            numbered_node_id(index),
            numbered_ipv4(index),
            5000 + index as u16,
            &source_publish_tags(4000 + index as u16),
            ts(index as i64),
        );
    }
    assert_eq!(store.source_entry_count(), 5);

    // A third source for file B is within file B's per-file cap, but would
    // push the store to 6 entries. Global saturation rejects it without
    // evicting any source from file A.
    assert_eq!(
        store.record_source_publish(
            file_b,
            numbered_node_id(102),
            numbered_ipv4(102),
            5102,
            &source_publish_tags(4102),
            ts(102),
        ),
        Refused
    );
    assert_eq!(
        store.source_entry_count(),
        5,
        "global cap bounds the whole store across files"
    );
    let snapshot = store.publish_snapshot(ts(103));
    assert_eq!(
        snapshot
            .source_publishes
            .iter()
            .filter(|entry| entry.target == file_a)
            .count(),
        3
    );
    assert_eq!(
        snapshot
            .source_publishes
            .iter()
            .filter(|entry| entry.target == file_b)
            .count(),
        2
    );
    assert!(
        snapshot
            .source_publishes
            .iter()
            .all(|entry| entry.source_ip != numbered_ipv4(102))
    );
}

#[test]
fn default_source_caps_do_not_conflate_per_file_and_global() {
    // Regression for the conflated defaults: the global source cap must be
    // strictly larger than the per-file cap so the two are distinct.
    let cfg = KadLocalStoreConfig::default();
    assert!(cfg.source_capacity > cfg.source_per_file_capacity);
    assert!(cfg.notes_capacity > cfg.notes_per_file_capacity);
    assert_eq!(
        cfg.source_per_file_capacity,
        super::STOCK_MAX_SOURCES_PER_FILE
    );
    assert_eq!(cfg.notes_per_file_capacity, super::STOCK_MAX_NOTES_PER_FILE);
}

#[test]
fn source_overflow_evicts_tail_position_not_refreshed_timestamp_like_stock() {
    let mut config = config();
    config.source_capacity = super::STOCK_MAX_SOURCES_PER_FILE + 1;
    config.source_ttl = std::time::Duration::from_secs(10_000);
    let mut store = KadLocalStore::new(config);
    let target = NodeId::from_bytes([3; 16]);

    for index in 0..=super::STOCK_MAX_SOURCES_PER_FILE {
        store.record_source_publish(
            target,
            numbered_node_id(index),
            numbered_ipv4(index),
            5000 + index as u16,
            &source_publish_tags(4000 + index as u16),
            ts(index as i64),
        );
    }

    let refreshed_first_publisher = NodeId::from_bytes([0xEE; 16]);
    store.record_source_publish(
        target,
        refreshed_first_publisher,
        numbered_ipv4(0),
        5000,
        &source_publish_tags(4000),
        ts(2_000),
    );
    store.record_source_publish(
        target,
        numbered_node_id(super::STOCK_MAX_SOURCES_PER_FILE + 1),
        numbered_ipv4(super::STOCK_MAX_SOURCES_PER_FILE + 1),
        5000 + (super::STOCK_MAX_SOURCES_PER_FILE + 1) as u16,
        &source_publish_tags(4000 + (super::STOCK_MAX_SOURCES_PER_FILE + 1) as u16),
        ts(2_001),
    );

    let response = store
        .source_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchSourceReq {
                target,
                start_position: 0,
                size: 456,
            },
            super::STOCK_MAX_SOURCES_PER_FILE + 2,
            ts(2_002),
        )
        .expect("source response");
    let result_ids = response
        .results
        .iter()
        .map(|entry| entry.entry_id)
        .collect::<Vec<_>>();
    assert!(!result_ids.contains(&source_entry_id(refreshed_first_publisher)));
    assert!(result_ids.contains(&source_entry_id(numbered_node_id(1))));
}

#[test]
fn notes_store_filters_by_size_when_available() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([7; 16]);
    let publisher_id = NodeId::from_bytes([8; 16]);
    let tags = vec![
        Tag::filesize(900),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("good".into())),
    ];

    assert_eq!(
        store.record_notes_publish(
            target,
            publisher_id,
            Ipv4Addr::new(1, 1, 1, 1),
            &tags,
            ts(1),
        ),
        Inserted(1)
    );

    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size: 900 },
            10,
            ts(10),
        )
        .expect("notes response");
    assert_eq!(store.notes_entry_count(), 1);
    assert_eq!(response.results.len(), 1);
    assert_eq!(
        response.results[0].entry_id,
        Ed2kHash::from_bytes(publisher_id.to_be_bytes())
    );

    let missing = store.notes_search_response(
        NodeId::from_bytes([9; 16]),
        &SearchNotesReq { target, size: 901 },
        10,
        ts(10),
    );
    assert!(missing.is_none());
}

#[test]
fn notes_search_zero_size_matches_known_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([7; 16]);
    let publisher_id = NodeId::from_bytes([8; 16]);
    let tags = vec![
        Tag::filesize(900),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("good".into())),
    ];

    store.record_notes_publish(
        target,
        publisher_id,
        Ipv4Addr::new(1, 1, 1, 1),
        &tags,
        ts(1),
    );

    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size: 0 },
            10,
            ts(2),
        )
        .expect("notes response");
    assert_eq!(response.results.len(), 1);
    assert_eq!(
        response.results[0].entry_id,
        Ed2kHash::from_bytes(publisher_id.to_be_bytes())
    );
}

#[test]
fn notes_search_matches_split_large_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([7; 16]);
    let publisher_id = NodeId::from_bytes([8; 16]);
    let size = (2_u64 << 32) | 1;
    let tags = vec![
        Tag::new_short(tag_name::FILESIZE, TagValue::U32(1)),
        Tag::new_short(tag_name::FILESIZE_HI, TagValue::U32(2)),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("good".into())),
    ];

    store.record_notes_publish(
        target,
        publisher_id,
        Ipv4Addr::new(1, 1, 1, 1),
        &tags,
        ts(1),
    );

    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size },
            10,
            ts(2),
        )
        .expect("notes response");
    assert_eq!(response.results.len(), 1);
    assert!(matches!(
        response.results[0].tags[0].value,
        TagValue::UInt(value) if value == size
    ));
}

#[test]
fn notes_publish_ignores_bsob_file_size_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([7; 16]);
    let publisher_id = NodeId::from_bytes([8; 16]);
    let size = (2_u64 << 32) | 1;
    let tags = vec![
        Tag::new_short(
            tag_name::FILESIZE,
            TagValue::SmallBlob(size.to_le_bytes().into()),
        ),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("good".into())),
    ];

    store.record_notes_publish(
        target,
        publisher_id,
        Ipv4Addr::new(1, 1, 1, 1),
        &tags,
        ts(1),
    );

    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size },
            10,
            ts(2),
        )
        .expect("notes response");
    assert_eq!(response.results.len(), 1);
    assert!(!short_tag_names(&response.results[0].tags).contains(&tag_name::FILESIZE));
}

#[test]
fn notes_publish_rejects_empty_stock_identity_or_tags() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([7; 16]);
    let publisher_id = NodeId::from_bytes([8; 16]);

    assert_eq!(
        store.record_notes_publish(
            target,
            publisher_id,
            Ipv4Addr::new(0, 0, 0, 0),
            &[Tag::filesize(900)],
            ts(1),
        ),
        Refused
    );
    assert_eq!(
        store.record_notes_publish(target, publisher_id, Ipv4Addr::new(1, 1, 1, 1), &[], ts(1),),
        Refused
    );
    assert_eq!(store.notes_entry_count(), 0);
}

#[test]
fn notes_publish_replaces_same_ip_or_publisher_like_stock() {
    let mut config = config();
    config.notes_capacity = 1;
    let mut store = KadLocalStore::new(config);
    let target = NodeId::from_bytes([7; 16]);
    let first_publisher = NodeId::from_bytes([8; 16]);
    let second_publisher = NodeId::from_bytes([9; 16]);
    let first_tags = vec![
        Tag::filesize(900),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("first".into())),
    ];
    let replacement_tags = vec![
        Tag::filesize(900),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("second".into())),
    ];

    assert_eq!(
        store.record_notes_publish(
            target,
            first_publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            &first_tags,
            ts(1),
        ),
        Inserted(1)
    );
    assert_eq!(
        store.record_notes_publish(
            target,
            second_publisher,
            Ipv4Addr::new(1, 1, 1, 1),
            &replacement_tags,
            ts(2),
        ),
        Refreshed(0)
    );

    assert_eq!(store.notes_entry_count(), 1);
    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size: 900 },
            10,
            ts(3),
        )
        .expect("notes response");
    assert_eq!(response.results.len(), 1);
    assert_eq!(
        response.results[0].entry_id,
        Ed2kHash::from_bytes(second_publisher.to_be_bytes())
    );
    assert!(response.results[0].tags.iter().any(|tag| {
        matches!(
            (&tag.name, &tag.value),
            (TagName::Short(name), TagValue::String(value))
                if *name == tag_name::DESCRIPTION && value == "second"
        )
    }));
}

#[test]
fn notes_global_capacity_rejects_new_publish_without_eviction() {
    let mut store = KadLocalStore::new(config());
    let targets = [
        NodeId::from_bytes([0x71; 16]),
        NodeId::from_bytes([0x72; 16]),
        NodeId::from_bytes([0x73; 16]),
    ];
    let tags = vec![
        Tag::filesize(900),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("note".into())),
    ];

    for (index, target) in targets.iter().copied().take(2).enumerate() {
        assert_eq!(
            store.record_notes_publish(
                target,
                numbered_node_id(index),
                numbered_ipv4(index),
                &tags,
                ts(index as i64 + 1),
            ),
            Inserted(1)
        );
    }
    assert_eq!(
        store.record_notes_publish(
            targets[2],
            numbered_node_id(2),
            numbered_ipv4(2),
            &tags,
            ts(3),
        ),
        Refused
    );
    assert_eq!(store.notes_entry_count(), 2);
    assert!(
        store
            .notes_search_response(
                NodeId::from_bytes([9; 16]),
                &SearchNotesReq {
                    target: targets[0],
                    size: 900,
                },
                10,
                ts(4),
            )
            .is_some()
    );
    assert!(
        store
            .notes_search_response(
                NodeId::from_bytes([9; 16]),
                &SearchNotesReq {
                    target: targets[1],
                    size: 900,
                },
                10,
                ts(4),
            )
            .is_some()
    );
    assert!(
        store
            .notes_search_response(
                NodeId::from_bytes([9; 16]),
                &SearchNotesReq {
                    target: targets[2],
                    size: 900,
                },
                10,
                ts(4),
            )
            .is_none()
    );
}

#[test]
fn notes_search_materializes_stock_tag_shape() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([7; 16]);
    let publisher_id = NodeId::from_bytes([8; 16]);
    let tags = vec![
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("good".into())),
        Tag::filesize(900),
        Tag::filename("ubuntu linux.iso"),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("better".into())),
        Tag::filesize(901),
        Tag::filename("ignored.iso"),
    ];

    assert_eq!(
        store.record_notes_publish(
            target,
            publisher_id,
            Ipv4Addr::new(1, 1, 1, 1),
            &tags,
            ts(1),
        ),
        Inserted(1)
    );
    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size: 900 },
            10,
            ts(2),
        )
        .expect("notes response");
    let result_tags = &response.results[0].tags;
    assert_eq!(
        short_tag_names(result_tags),
        vec![
            tag_name::FILENAME,
            tag_name::FILESIZE,
            tag_name::DESCRIPTION,
            tag_name::DESCRIPTION,
        ]
    );
    assert!(matches!(
        &result_tags[0].value,
        TagValue::String(value) if value == "ubuntu linux.iso"
    ));
    assert!(matches!(
        result_tags[1].value,
        TagValue::UInt(value) if value == 900
    ));
}

#[test]
fn notes_publish_filters_result_only_tags_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([7; 16]);
    let tags = vec![
        Tag::filename("ubuntu linux.iso"),
        Tag::filesize(123),
        Tag::new_short(tag_name::PUBLISHINFO, TagValue::U32(0xFFFF_FFFF)),
        Tag::new_short(tag_name::KADAICHHASHRESULT, TagValue::SmallBlob(vec![1])),
    ];

    store.record_notes_publish(
        target,
        NodeId::from_bytes([8; 16]),
        Ipv4Addr::new(1, 1, 1, 1),
        &tags,
        ts(1),
    );

    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size: 0 },
            10,
            ts(2),
        )
        .expect("notes response");
    let tag_names = short_tag_names(&response.results[0].tags);
    assert!(!tag_names.contains(&tag_name::PUBLISHINFO));
    assert!(!tag_names.contains(&tag_name::KADAICHHASHRESULT));
}

#[test]
fn notes_overflow_evicts_tail_position_not_refreshed_timestamp_like_stock() {
    let mut config = config();
    config.notes_capacity = super::STOCK_MAX_NOTES_PER_FILE + 1;
    config.notes_ttl = std::time::Duration::from_secs(10_000);
    let mut store = KadLocalStore::new(config);
    let target = NodeId::from_bytes([7; 16]);
    let tags = vec![
        Tag::filesize(900),
        Tag::new_short(tag_name::DESCRIPTION, TagValue::String("good".into())),
    ];

    for index in 0..=super::STOCK_MAX_NOTES_PER_FILE {
        store.record_notes_publish(
            target,
            numbered_node_id(index),
            numbered_ipv4(index),
            &tags,
            ts(index as i64),
        );
    }

    let refreshed_first_publisher = NodeId::from_bytes([0xEE; 16]);
    store.record_notes_publish(
        target,
        refreshed_first_publisher,
        numbered_ipv4(0),
        &tags,
        ts(2_000),
    );
    store.record_notes_publish(
        target,
        numbered_node_id(super::STOCK_MAX_NOTES_PER_FILE + 1),
        numbered_ipv4(super::STOCK_MAX_NOTES_PER_FILE + 1),
        &tags,
        ts(2_001),
    );

    let response = store
        .notes_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchNotesReq { target, size: 900 },
            super::STOCK_MAX_NOTES_PER_FILE + 2,
            ts(2_002),
        )
        .expect("notes response");
    let result_ids = response
        .results
        .iter()
        .map(|entry| entry.entry_id)
        .collect::<Vec<_>>();
    assert!(!result_ids.contains(&Ed2kHash::from_bytes(
        refreshed_first_publisher.to_be_bytes()
    )));
    assert!(result_ids.contains(&Ed2kHash::from_bytes(numbered_node_id(1).to_be_bytes())));
}

#[test]
fn keyword_search_reports_computed_publish_info_not_a_constant() {
    // Two distinct-/24 publishers of the same (keyword, file) with two
    // distinct filenames: FT_PUBLISHINFO must report names=2, publishers=2,
    // and trust = 10/1 + 10/1 = 20.0 (*100 = 2000), NOT the old fixed
    // (names=1, publishers=1, trust=10.0) constant.
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    let file = Ed2kHash::from_bytes([2; 16]);
    store.record_keyword_publish_batch(
        target,
        &[PublishEntry {
            hash: file,
            tags: vec![Tag::filename("ubuntu linux.iso"), Tag::filesize(123)],
        }],
        Ipv4Addr::new(198, 51, 100, 7),
        ts(1),
    );
    store.record_keyword_publish_batch(
        target,
        &[PublishEntry {
            hash: file,
            tags: vec![Tag::filename("ubuntu-linux.iso"), Tag::filesize(123)],
        }],
        Ipv4Addr::new(203, 0, 113, 9),
        ts(2),
    );

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(3),
        )
        .expect("keyword response");
    assert_eq!(response.results.len(), 1);
    let publish_info = response.results[0]
        .tags
        .iter()
        .find_map(|tag| match (&tag.name, &tag.value) {
            (TagName::Short(name), TagValue::U32(v)) if *name == tag_name::PUBLISHINFO => Some(*v),
            _ => None,
        })
        .expect("PUBLISHINFO tag present");
    let names = (publish_info >> 24) & 0xFF;
    let publishers = (publish_info >> 16) & 0xFF;
    let trust_times_100 = publish_info & 0xFFFF;
    assert_eq!(names, 2, "two distinct filenames");
    assert_eq!(publishers, 2, "two distinct publisher IPs");
    assert_eq!(trust_times_100, 2000, "trust = 10/1 + 10/1 = 20.0");
}

#[test]
fn keyword_search_publish_info_penalises_a_spammy_subnet() {
    // One /24 that has published MANY distinct files (spam) yields a low
    // per-entry trust: each of its entries scores 10 / (global /24 count).
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        keyword_capacity: 50,
        ..config()
    });
    let target = NodeId::from_bytes([1; 16]);
    let spam_ip = Ipv4Addr::new(203, 0, 113, 50);
    for i in 0..5u8 {
        store.record_keyword_publish_batch(
            target,
            &[PublishEntry {
                hash: Ed2kHash::from_bytes([10 + i; 16]),
                tags: vec![Tag::filename(format!("spam-{i}.iso")), Tag::filesize(1)],
            }],
            spam_ip,
            ts(1),
        );
    }
    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            10,
            ts(2),
        )
        .expect("keyword response");
    // Each spam entry: 1 publisher whose /24 published 5 entries -> 10/5 = 2.0.
    for result in &response.results {
        let info = result
            .tags
            .iter()
            .find_map(|tag| match (&tag.name, &tag.value) {
                (TagName::Short(name), TagValue::U32(v)) if *name == tag_name::PUBLISHINFO => {
                    Some(*v)
                }
                _ => None,
            })
            .expect("PUBLISHINFO tag");
        assert_eq!(info & 0xFFFF, 200, "spammy-subnet entry trust = 10/5 = 2.0");
    }
}

#[test]
fn keyword_search_paginates_trusted_matches_before_lower_trust_matches() {
    // Indexed.cpp in stock eMule ac3d52e and aMule 87baca46
    // advances the offset only after matching the current trust tier.
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        keyword_capacity: 64,
        ..config()
    });
    let target = NodeId::from_bytes([1; 16]);
    let other_target = NodeId::from_bytes([2; 16]);
    let busy_subnet = Ipv4Addr::new(192, 0, 2, 1);
    let threshold_subnet = Ipv4Addr::new(198, 51, 100, 1);
    let independent_subnet = Ipv4Addr::new(203, 0, 113, 1);
    let fillers = keyword_entries_with_names(&["other"; 9]);
    for publisher in [busy_subnet, threshold_subnet] {
        store.record_keyword_publish_batch(other_target, &fillers, publisher, ts(1));
    }
    let entries = keyword_entries_with_names(&[
        "linux one",
        "different",
        "linux three",
        "linux four",
        "linux five",
    ]);
    for (entry, publisher) in entries.iter().zip([
        busy_subnet,
        independent_subnet,
        threshold_subnet,
        independent_subnet,
        busy_subnet,
    ]) {
        store.record_keyword_publish_batch(target, std::slice::from_ref(entry), publisher, ts(1));
    }
    let expected = [
        (0, vec![], vec![2, 3, 4, 1, 5]),
        (
            0x8000,
            restrictive_string_payload("linux"),
            vec![3, 4, 1, 5],
        ),
    ];
    for (flags, restrictive_payload, ranked) in expected {
        for offset in 0..ranked.len() {
            let response = store
                .keyword_search_response(
                    NodeId::from_bytes([9; 16]),
                    &SearchKeyReq {
                        target,
                        start_position: flags | offset as u16,
                        restrictive_payload: restrictive_payload.clone(),
                    },
                    2,
                    ts(2),
                )
                .expect("keyword response");
            let expected_ids = ranked[offset..]
                .iter()
                .take(2)
                .map(|seed| Ed2kHash::from_bytes([*seed; 16]))
                .collect::<Vec<_>>();
            assert_eq!(
                response
                    .results
                    .iter()
                    .map(|entry| entry.entry_id)
                    .collect::<Vec<_>>(),
                expected_ids
            );
        }
    }
}

#[test]
fn restrictive_keyword_searches_filter_local_results_like_stock() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    store.record_keyword_publish_batch(
        target,
        &[
            PublishEntry {
                hash: Ed2kHash::from_bytes([2; 16]),
                tags: vec![Tag::filename("ubuntu linux.iso"), Tag::filesize(123)],
            },
            PublishEntry {
                hash: Ed2kHash::from_bytes([3; 16]),
                tags: vec![Tag::filename("fedora workstation.iso"), Tag::filesize(456)],
            },
        ],
        publisher_ip(),
        ts(1),
    );

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0x8000,
                restrictive_payload: restrictive_string_payload("linux"),
            },
            10,
            ts(2),
        )
        .expect("restrictive keyword response");
    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].entry_id, Ed2kHash::from_bytes([2; 16]));
}

#[test]
fn restrictive_keyword_searches_apply_stock_offset_after_filtering() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    store.record_keyword_publish_batch(
        target,
        &[
            PublishEntry {
                hash: Ed2kHash::from_bytes([2; 16]),
                tags: vec![Tag::filename("ubuntu linux.iso"), Tag::filesize(123)],
            },
            PublishEntry {
                hash: Ed2kHash::from_bytes([3; 16]),
                tags: vec![Tag::filename("debian linux.iso"), Tag::filesize(456)],
            },
        ],
        publisher_ip(),
        ts(1),
    );

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0x8001,
                restrictive_payload: restrictive_string_payload("linux"),
            },
            10,
            ts(2),
        )
        .expect("restrictive keyword response");
    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].entry_id, Ed2kHash::from_bytes([3; 16]));
}

#[test]
fn invalid_restrictive_keyword_payload_does_not_emit_local_results() {
    let mut store = KadLocalStore::new(config());
    let target = NodeId::from_bytes([1; 16]);
    store.record_keyword_publish_batch(
        target,
        &[PublishEntry {
            hash: Ed2kHash::from_bytes([2; 16]),
            tags: vec![Tag::filename("ubuntu linux.iso"), Tag::filesize(123)],
        }],
        publisher_ip(),
        ts(1),
    );

    let response = store.keyword_search_response(
        NodeId::from_bytes([9; 16]),
        &SearchKeyReq {
            target,
            start_position: 0x8000,
            restrictive_payload: vec![0xAA],
        },
        10,
        ts(2),
    );
    assert!(response.is_none());
}

#[test]
fn restrictive_keyword_search_stops_at_request_wide_candidate_budget() {
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        keyword_capacity: 4,
        ..config()
    });
    let target = NodeId::from_bytes([1; 16]);
    store.record_keyword_publish_batch(
        target,
        &keyword_entries_with_names(&["linux one", "linux two", "linux three"]),
        publisher_ip(),
        ts(1),
    );
    let limits = RestrictiveSearchLimits {
        candidate_entries: 2,
        ..DEFAULT_RESTRICTIVE_SEARCH_LIMITS
    };

    let response = store
        .keyword_search_response_with_limits(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0x8000,
                restrictive_payload: restrictive_string_payload("linux"),
            },
            10,
            ts(2),
            limits,
        )
        .expect("bounded partial response");

    assert_eq!(response.results.len(), 2);
}

#[test]
fn restrictive_keyword_search_ignores_unrelated_entries_beyond_default_budget() {
    let candidate_cap = DEFAULT_RESTRICTIVE_SEARCH_LIMITS.candidate_entries;
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        keyword_capacity: candidate_cap + 1,
        ..config()
    });
    let entries = keyword_entries_with_names(&["sample match"]);
    for index in 0..candidate_cap {
        store.record_keyword_publish_batch(
            numbered_node_id(index),
            &entries,
            publisher_ip(),
            ts(2),
        );
    }
    let target = numbered_node_id(candidate_cap);
    store.record_keyword_publish_batch(target, &entries, publisher_ip(), ts(1));
    assert_eq!(store.keyword_entry_count(), candidate_cap + 1);

    let sender = NodeId::from_bytes([9; 16]);
    let request = SearchKeyReq {
        target,
        start_position: 0x8000,
        restrictive_payload: restrictive_string_payload("match"),
    };
    let response = store
        .keyword_search_response(sender, &request, 10, ts(3))
        .expect("matching entry after unrelated entries");
    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].entry_id, entries[0].hash);
    assert!(
        store
            .keyword_search_response(sender, &request, 10, ts(61))
            .is_none()
    );
    assert_eq!(store.keyword_entry_count(), candidate_cap);
}

#[test]
fn restrictive_keyword_search_caps_large_same_key_bucket_at_default_budget() {
    let candidate_cap = DEFAULT_RESTRICTIVE_SEARCH_LIMITS.candidate_entries;
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        keyword_capacity: candidate_cap + 1,
        ..config()
    });
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = |index| Ed2kHash::from_bytes(numbered_node_id(index).0);
    store.merge_publish_snapshot(
        KadPublishCacheSnapshot {
            keyword_publishes: (0..=candidate_cap)
                .map(|index| KadKeywordPublishSnapshot {
                    observed_at: ts(1),
                    target,
                    file_hash: file_hash(index),
                    tags: vec![
                        Tag::filename(if index >= candidate_cap - 1 {
                            "sample match"
                        } else {
                            "sample other"
                        }),
                        Tag::filesize(123),
                    ],
                    load: None,
                    publisher_observations: vec![unnamed_keyword_vote(1)],
                })
                .collect(),
            ..KadPublishCacheSnapshot::default()
        },
        ts(2),
    );
    assert_eq!(store.keyword_entry_count(), candidate_cap + 1);

    let response = store
        .keyword_search_response(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0x8000,
                restrictive_payload: restrictive_string_payload("match"),
            },
            10,
            ts(3),
        )
        .expect("matching entry at the candidate cap");
    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].entry_id, file_hash(candidate_cap - 1));
}

#[test]
fn restrictive_keyword_search_stops_at_request_wide_tag_value_budget() {
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        keyword_capacity: 3,
        ..config()
    });
    let target = NodeId::from_bytes([1; 16]);
    let entries = [1_u8, 2].map(|seed| PublishEntry {
        hash: Ed2kHash::from_bytes([seed; 16]),
        tags: vec![
            Tag::filename(format!("video {seed}.mkv")),
            Tag::filesize(123),
            Tag::new_short(0xF1, TagValue::String("video".into())),
        ],
    });
    store.record_keyword_publish_batch(target, &entries, publisher_ip(), ts(1));
    let limits = RestrictiveSearchLimits {
        compared_tag_values: 4,
        ..DEFAULT_RESTRICTIVE_SEARCH_LIMITS
    };

    let response = store
        .keyword_search_response_with_limits(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0x8000,
                restrictive_payload: restrictive_meta_string_payload("video", 0xF1),
            },
            10,
            ts(2),
            limits,
        )
        .expect("first result emitted before shared budget is exhausted");

    assert_eq!(response.results.len(), 1);
    assert_eq!(response.results[0].entry_id, Ed2kHash::from_bytes([1; 16]));
}

#[test]
fn restrictive_keyword_search_caps_results_independently_of_caller_limit() {
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        keyword_capacity: 4,
        ..config()
    });
    let target = NodeId::from_bytes([1; 16]);
    store.record_keyword_publish_batch(
        target,
        &keyword_entries_with_names(&["linux one", "linux two", "linux three"]),
        publisher_ip(),
        ts(1),
    );
    let limits = RestrictiveSearchLimits {
        results_emitted: 2,
        ..DEFAULT_RESTRICTIVE_SEARCH_LIMITS
    };

    let response = store
        .keyword_search_response_with_limits(
            NodeId::from_bytes([9; 16]),
            &SearchKeyReq {
                target,
                start_position: 0x8000,
                restrictive_payload: restrictive_string_payload("linux"),
            },
            10,
            ts(2),
            limits,
        )
        .expect("bounded response");

    assert_eq!(response.results.len(), 2);
}

fn keyword_entries_with_names(names: &[&str]) -> Vec<PublishEntry> {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| PublishEntry {
            hash: Ed2kHash::from_bytes([(index + 1) as u8; 16]),
            tags: vec![Tag::filename(*name), Tag::filesize(123)],
        })
        .collect()
}

fn restrictive_meta_string_payload(value: &str, name: u8) -> Vec<u8> {
    let mut payload = vec![0x02];
    payload.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
    payload.extend(value.as_bytes());
    payload.extend(1_u16.to_le_bytes());
    payload.push(name);
    payload
}

#[test]
fn stock_first_file_size_uses_primary_size_and_first_high_part() {
    let size = super::size_tags::stock_first_file_size(&[
        Tag::new_short(tag_name::FILESIZE, TagValue::U32(1)),
        Tag::new_short(tag_name::FILESIZE, TagValue::U32(999)),
        Tag::new_short(tag_name::FILESIZE_HI, TagValue::U32(2)),
        Tag::new_short(tag_name::FILESIZE_HI, TagValue::U32(9)),
    ]);
    assert_eq!(size, Some((2_u64 << 32) | 1));
}
