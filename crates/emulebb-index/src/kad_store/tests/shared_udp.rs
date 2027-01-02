//! Direct listeners behind one IPv4 may advertise the same Kad service.

use super::*;
use crate::KadFilePublishOutcome;
use emulebb_kad_proto::{KadPacket, SearchRes};
use emulebb_metadata::{MetadataKadPublishChange, MetadataKadPublishKey, MetadataStore};

const TARGET: NodeId = NodeId([0x37; 16]);
const SHARED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

#[derive(Clone, Copy)]
struct Publisher {
    id: u8,
    sender: u16,
    tcp: u16,
    udp: u16,
    crypt: u8,
}

const A: Publisher = Publisher {
    id: 1,
    sender: 51001,
    tcp: 41001,
    udp: 4672,
    crypt: 3,
};
const B: Publisher = Publisher {
    id: 2,
    sender: 51002,
    tcp: 41002,
    udp: 4672,
    crypt: 1,
};

fn size(kind: u8) -> u64 {
    if kind == 4 { (1 << 32) + 456 } else { 456 }
}

impl Publisher {
    fn publisher_id(self) -> NodeId {
        numbered_node_id(usize::from(self.id))
    }

    fn tags(self, kind: u8) -> Vec<Tag> {
        vec![
            Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(kind)),
            Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0xc000_0201)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(self.tcp)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(self.udp)),
            Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(self.crypt)),
            Tag::filesize(size(kind)),
        ]
    }

    fn send(self, store: &mut KadLocalStore, kind: u8, at: i64) -> KadFilePublishOutcome {
        store.record_source_publish(
            TARGET,
            self.publisher_id(),
            SHARED,
            self.sender,
            &self.tags(kind),
            ts(at),
        )
    }

    fn key(self) -> MetadataKadPublishKey {
        MetadataKadPublishKey::Source {
            target_node_id: TARGET.to_string(),
            source_ip: SHARED.to_string(),
            source_tcp_port: self.tcp,
            source_udp_port: self.udp,
        }
    }
}

fn store_with_limits(per_file: usize, global: usize) -> KadLocalStore {
    KadLocalStore::new(KadLocalStoreConfig {
        source_per_file_capacity: per_file,
        source_capacity: global,
        ..config()
    })
}

fn query(store: &mut KadLocalStore, offset: u16, limit: usize, at: i64) -> SearchRes {
    store
        .source_search_response(
            numbered_node_id(99),
            &SearchSourceReq {
                target: TARGET,
                start_position: offset,
                size: 0,
            },
            limit,
            ts(at),
        )
        .unwrap()
}

#[test]
fn shared_udp_preserves_complete_direct_results_in_both_orders() {
    for kind in [1, 4] {
        for [first, second] in [[A, B], [B, A]] {
            let mut store = store_with_limits(2, 2);
            assert_eq!(first.send(&mut store, kind, 1), Inserted(1));
            assert_eq!(second.send(&mut store, kind, 2), Inserted(50));
            assert_eq!(first.send(&mut store, kind, 3), Refreshed(100));
            assert_eq!(store.source_entry_count(), 2);

            let packet = KadPacket::SearchRes(query(&mut store, 0, 2, 3))
                .encode()
                .unwrap();
            assert_eq!(packet.len(), if kind == 4 { 154 } else { 142 });
            let KadPacket::SearchRes(reply) = KadPacket::decode(&packet).unwrap() else {
                panic!("expected SEARCH_RES");
            };
            assert_eq!(reply.results.len(), 2);
            for (record, publisher) in reply.results.iter().zip([second, first]) {
                assert_eq!(record.entry_id, source_entry_id(publisher.publisher_id()));
                let file_size = if kind == 4 {
                    TagValue::U64(size(kind))
                } else {
                    TagValue::U16(456)
                };
                assert_eq!(
                    record.tags,
                    [
                        Tag::new_short(tag_name::FILESIZE, file_size),
                        Tag::new_short(tag_name::SOURCEIP, TagValue::U32(u32::from(SHARED))),
                        Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(kind)),
                        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(publisher.tcp)),
                        Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(publisher.udp)),
                        Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(publisher.crypt)),
                    ]
                );
            }
        }
    }
}

#[test]
fn shared_udp_requires_distinct_live_senders_and_consistent_claims() {
    let mut store = store_with_limits(8, 8);
    assert_eq!(A.send(&mut store, 1, 1), Inserted(1));
    let original = store.publish_snapshot(ts(1));
    let position = store.next_publish_position;
    assert_eq!(store.take_publish_cache_delta().unwrap().len(), 1);
    for invalid in [
        Publisher {
            sender: A.sender,
            ..B
        },
        Publisher { sender: 0, ..B },
        Publisher { id: 0, ..B },
        Publisher { id: A.id, ..B },
        Publisher { tcp: 0, ..B },
    ] {
        assert_eq!(invalid.send(&mut store, 1, 2), Refused);
    }
    for conflicting in [
        Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(6)),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(42000)),
        Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(49000)),
    ] {
        let mut tags = B.tags(1);
        tags.push(conflicting);
        assert_eq!(
            store.record_source_publish(TARGET, B.publisher_id(), SHARED, B.sender, &tags, ts(2)),
            Refused
        );
    }
    assert_eq!(store.next_publish_position, position);
    assert_eq!(store.publish_snapshot(ts(2)), original);
    assert!(store.take_publish_cache_delta().is_none());
    assert!(!store.take_publish_cache_reconciliation_request());
    assert_eq!(B.send(&mut store, 1, 3), Inserted(12));
}

#[test]
fn shared_udp_limits_churn_per_address_without_trimming_distinct_services() {
    let mut store = store_with_limits(8, 8);
    let third = Publisher {
        id: 3,
        sender: 51003,
        tcp: 41003,
        udp: 4673,
        crypt: 0,
    };
    assert_eq!(third.send(&mut store, 1, 1), Inserted(1));
    assert_eq!(A.send(&mut store, 1, 2), Inserted(12));
    assert_eq!(B.send(&mut store, 1, 3), Inserted(25));
    assert_eq!(store.take_publish_cache_delta().unwrap().len(), 3);
    let position = store.next_publish_position;
    for id in 4..54 {
        for udp in [A.udp, third.udp] {
            let rotated = Publisher {
                id,
                sender: 51000 + u16::from(id),
                tcp: 41000 + u16::from(id),
                udp,
                crypt: 0,
            };
            assert_eq!(rotated.send(&mut store, 1, 4), Refused);
        }
    }
    // Combining A's sender with B's TCP listener cannot select either key.
    assert_eq!(
        (Publisher { tcp: B.tcp, ..A }).send(&mut store, 1, 4),
        Refused
    );
    assert_eq!(store.next_publish_position, position);
    assert!(store.take_publish_cache_delta().is_none());

    // The original service keeps its place before the second shared listener.
    let first_page = query(&mut store, 0, 2, 4);
    assert_eq!(first_page.results.len(), 2);
    assert_eq!(
        first_page.results[0].entry_id,
        source_entry_id(B.publisher_id())
    );
    assert_eq!(
        first_page.results[1].entry_id,
        source_entry_id(third.publisher_id())
    );
    let second_page = query(&mut store, 2, 2, 4);
    assert_eq!(second_page.results.len(), 1);
    assert_eq!(
        second_page.results[0].entry_id,
        source_entry_id(A.publisher_id())
    );
    // A second address for this file has its own allowance.
    for publisher in [A, B] {
        assert!(
            store
                .record_source_publish(
                    TARGET,
                    publisher.publisher_id(),
                    publisher_ip(),
                    publisher.sender,
                    &publisher.tags(1),
                    ts(5)
                )
                .reply_load()
                .is_some()
        );
    }
    assert_eq!(store.source_entry_count(), 5);
}

#[test]
fn shared_udp_extra_slot_never_evicts_or_acknowledges_at_capacity() {
    for (per_file, global) in [(1, 5), (2, 1)] {
        let mut store = store_with_limits(per_file, global);
        assert_eq!(A.send(&mut store, 1, 1), Inserted(1));
        assert_eq!(store.take_publish_cache_delta().unwrap().len(), 1);
        assert_eq!(B.send(&mut store, 1, 2).reply_load(), None);
        assert!(store.take_publish_cache_delta().is_none());
        for id in 4..54 {
            let rotated = Publisher { id, crypt: 0, ..A };
            assert_eq!(
                rotated.send(&mut store, 1, 3),
                Refreshed(if per_file == 1 { 100 } else { 50 })
            );
        }
        let reply = query(&mut store, 0, 3, 3);
        assert_eq!(reply.results.len(), 1);
        assert_eq!(
            reply.results[0].entry_id,
            source_entry_id(numbered_node_id(53))
        );
        assert_eq!(
            reply.results[0].tags.last(),
            Some(&Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(0)))
        );
    }
}

#[test]
fn same_endpoint_replacement_replays_only_the_new_publisher_until_expiry() -> anyhow::Result<()> {
    let replacement = Publisher { id: B.id, ..A };
    // In the same second, only the publisher ID differs in SQLite. A later
    // replacement must also survive the original publisher's expiry.
    for at in [1, 10] {
        let database = MetadataStore::in_memory()?;
        let load = || crate::publish_snapshot_from_metadata(database.load_kad_publish_cache()?);
        let mut store = store_with_limits(1, 1);
        assert_eq!(A.send(&mut store, 1, 1), Inserted(1));
        database.apply_kad_publish_cache_delta(&store.take_publish_cache_delta().unwrap())?;
        assert_eq!(load()?.source_publishes[0].publisher_id, A.publisher_id());
        assert_eq!(replacement.send(&mut store, 1, at), Refreshed(100));
        database.apply_kad_publish_cache_delta(&store.take_publish_cache_delta().unwrap())?;

        let expires = at + 60;
        let new_id = replacement.publisher_id();
        let live = query(&mut store, 0, 2, expires - 1);
        assert_eq!(live.results.len(), 1);
        assert_eq!(live.results[0].entry_id, source_entry_id(new_id));
        drop(store);

        let snapshot = load()?;
        assert_eq!(snapshot.source_publishes.len(), 1);
        assert_eq!(snapshot.source_publishes[0].publisher_id, new_id);
        assert_eq!(snapshot.source_publishes[0].observed_at, ts(at));
        let mut restored = store_with_limits(1, 1);
        restored.merge_publish_snapshot(snapshot, ts(expires - 1));
        assert_eq!(query(&mut restored, 0, 2, expires - 1), live);

        restored.expire_publish_cache_at(ts(expires));
        assert_eq!(restored.source_entry_count(), 0);
        let delta = restored.take_publish_cache_delta().unwrap();
        assert_eq!(delta.as_ref(), &[MetadataKadPublishChange::Delete(A.key())]);
        database.apply_kad_publish_cache_delta(&delta)?;
        assert!(load()?.source_publishes.is_empty());
    }
    Ok(())
}

#[test]
fn shared_udp_replays_moved_keys_and_expires_each_listener_independently() -> anyhow::Result<()> {
    let database = MetadataStore::in_memory()?;
    let mut store = store_with_limits(2, 2);
    assert_eq!(A.send(&mut store, 1, 1), Inserted(1));
    assert_eq!(B.send(&mut store, 1, 2), Inserted(50));
    database.apply_kad_publish_cache_delta(&store.take_publish_cache_delta().unwrap())?;

    let moved = Publisher {
        tcp: 42002,
        crypt: 0,
        ..B
    };
    assert_eq!(moved.send(&mut store, 1, 10), Refreshed(100));
    let delta = store.take_publish_cache_delta().unwrap();
    let [MetadataKadPublishChange::ReplaceSource { previous, publish }] = delta.as_ref() else {
        panic!("a move must replace exactly one source");
    };
    assert_eq!(*previous, B.key());
    assert_eq!(publish.source_tcp_port, moved.tcp);
    assert_eq!(publish.source_udp_port, B.udp);
    store.retry_publish_cache_delta(&delta);
    database.apply_kad_publish_cache_delta(&store.take_publish_cache_delta().unwrap())?;

    let persisted = crate::publish_snapshot_from_metadata(database.load_kad_publish_cache()?)?;
    assert_eq!(persisted.source_publishes.len(), 2);
    let mut restored = store_with_limits(2, 2);
    restored.merge_publish_snapshot(persisted, ts(11));
    assert!(!restored.take_publish_cache_reconciliation_request());
    assert_eq!(query(&mut restored, 0, 2, 11), query(&mut store, 0, 2, 11));

    // The live sender remains unknown after hydration. An exact renewal of
    // B replaces only B, including while the store is full.
    assert_eq!(moved.send(&mut restored, 1, 20), Refreshed(100));
    let refresh = restored.take_publish_cache_delta().unwrap();
    assert!(
        matches!(refresh.as_ref(), [MetadataKadPublishChange::ReplaceSource { previous, .. }] if previous == &moved.key())
    );
    database.apply_kad_publish_cache_delta(&refresh)?;
    restored.expire_publish_cache_at(ts(61));
    let expired = restored.take_publish_cache_delta().unwrap();
    assert_eq!(
        expired.as_ref(),
        &[MetadataKadPublishChange::Delete(A.key())]
    );
    database.apply_kad_publish_cache_delta(&expired)?;
    let rows = database.load_kad_publish_cache()?.source_publishes;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].source_tcp_port, moved.tcp);
    assert_eq!(rows[0].observed_at_s, 20);
    assert_eq!(A.send(&mut restored, 1, 62), Inserted(50));
    assert_eq!(restored.source_entry_count(), 2);
    Ok(())
}

#[test]
fn shared_udp_reload_keeps_the_stock_overflow_slot_after_a_late_refresh() -> anyhow::Result<()> {
    let mut store = store_with_limits(2, 3);
    let third = Publisher {
        id: 3,
        sender: 51003,
        tcp: 41003,
        udp: 4673,
        crypt: 0,
    };
    assert_eq!(A.send(&mut store, 1, 1), Inserted(1));
    assert_eq!(B.send(&mut store, 1, 2), Inserted(50));
    assert_eq!(third.send(&mut store, 1, 3), Inserted(100));
    assert!(matches!(B.send(&mut store, 1, 4), Refreshed(_)));
    let database = MetadataStore::in_memory()?;
    database.apply_kad_publish_cache_delta(&store.take_publish_cache_delta().unwrap())?;
    let rows = crate::publish_snapshot_from_metadata(database.load_kad_publish_cache()?)?;
    let mut restored = store_with_limits(2, 3);
    restored.merge_publish_snapshot(rows, ts(5));
    assert_eq!(restored.source_entry_count(), 3);
    assert!(!restored.take_publish_cache_reconciliation_request());
    Ok(())
}

#[test]
fn shared_udp_keeps_callback_routes_out_of_the_direct_listener_allowance() {
    for kind in [3, 5, 6] {
        let callback = Publisher { crypt: 0x08, ..B };
        let mut tags = callback.tags(kind);
        if kind != 6 {
            tags.extend([
                Tag::new_short(tag_name::BUDDYHASH, TagValue::String("12".repeat(16))),
                Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x0102_00c0)),
                Tag::new_short(tag_name::SERVERPORT, TagValue::U16(4675)),
            ]);
        }
        let publish_callback = |store: &mut KadLocalStore| {
            store.record_source_publish(
                TARGET,
                callback.publisher_id(),
                SHARED,
                callback.sender,
                &tags,
                ts(1),
            )
        };
        let mut store = store_with_limits(4, 4);
        assert_eq!(A.send(&mut store, 1, 1), Inserted(1));
        assert_eq!(publish_callback(&mut store), Refused);
        assert_eq!(store.source_entry_count(), 1);
        let response = query(&mut store, 0, 4, 2);
        assert_eq!(
            response.results[0].entry_id,
            source_entry_id(A.publisher_id())
        );
        assert!(!short_tag_names(&response.results[0].tags).contains(&tag_name::BUDDYHASH));

        let mut store = store_with_limits(4, 4);
        assert_eq!(publish_callback(&mut store), Inserted(1));
        assert_eq!(A.send(&mut store, 1, 2), Refused);
        // Nominal callback TCP ports do not acquire collision slots.
        let next = Publisher {
            tcp: callback.tcp,
            udp: 4674,
            crypt: 0x08,
            ..A
        };
        let mut replacement = next.tags(kind);
        if kind != 6 {
            replacement.extend([
                Tag::new_short(tag_name::BUDDYHASH, TagValue::String("34".repeat(16))),
                Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x0202_00c0)),
                Tag::new_short(tag_name::SERVERPORT, TagValue::U16(4676)),
            ]);
        }
        assert_eq!(
            store.record_source_publish(
                TARGET,
                next.publisher_id(),
                SHARED,
                next.sender,
                &replacement,
                ts(3)
            ),
            Refreshed(25)
        );
        let response = query(&mut store, 0, 4, 4);
        assert_eq!(response.results.len(), 1);
        assert_eq!(
            response.results[0].entry_id,
            source_entry_id(next.publisher_id())
        );
        let buddies = response.results[0]
            .tags
            .iter()
            .filter(|tag| tag.name == TagName::Short(tag_name::BUDDYHASH))
            .collect::<Vec<_>>();
        if kind == 6 {
            assert!(buddies.is_empty());
            assert!(
                response.results[0]
                    .tags
                    .contains(&Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(0x08)))
            );
        } else {
            assert_eq!(buddies.len(), 1);
            assert_eq!(buddies[0].value, TagValue::String("34".repeat(16)));
        }
    }
}
