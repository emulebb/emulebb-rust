//! RUST-BUG-641. Same corpus and SEARCH_KEY_REQ bytes as the native Kad probe.
//! Serving tests the winning published name. Receiving tests every offered name.

use super::*;
use emulebb_index::{KadLocalStore, KadLocalStoreConfig};
use emulebb_kad_proto::{KadPacket, PublishEntry, SearchRes, SearchResultEntry};
use std::net::Ipv4Addr;
use time::OffsetDateTime;

const LITERAL: &str = "sample Alpha Beta alternate.bin";
const SEPARATED: &str = "sample Alpha Other Beta alternate.bin";
const FILES: [(u8, &[&str]); 7] = [
    (1, &["sample Alpha Beta.bin"]),
    (2, &["sample Alpha.Beta.bin"]),
    (3, &["sample Alpha-Beta.bin"]),
    (4, &["sample Alpha Other Beta.bin"]),
    (5, &["sample Beta Alpha.bin"]),
    (6, &[LITERAL, SEPARATED]),
    (7, &["sample Delta.bin"]),
];

fn hash(id: u8) -> Ed2kHash {
    Ed2kHash::from_bytes([id; 16])
}

fn seed_index(target: NodeId, now: OffsetDateTime) -> KadLocalStore {
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        enabled: true,
        ..Default::default()
    });
    for (id, names) in FILES {
        // Give the last alternate a second vote from a different publisher.
        for (voter, &name) in (1_u8..).zip(names.iter().chain(names.last())) {
            store.record_keyword_publish_batch(
                target,
                &[PublishEntry {
                    hash: hash(id),
                    tags: vec![Tag::filename(name), Tag::filesize(4096)],
                }],
                Ipv4Addr::new(192, 0, 2, voter),
                now,
            );
        }
    }
    store
}

fn offered_files(sender_id: NodeId, target: NodeId) -> SearchRes {
    SearchRes {
        sender_id,
        target,
        results: FILES
            .into_iter()
            .map(|(id, names)| {
                let mut tags = names.iter().copied().map(Tag::filename).collect::<Vec<_>>();
                tags.push(Tag::filesize(4096));
                SearchResultEntry {
                    entry_id: hash(id),
                    tags,
                }
            })
            .collect(),
    }
}

fn decode_results(response: SearchRes) -> Vec<KadSearchResult> {
    let bytes = KadPacket::SearchRes(response).encode().unwrap();
    let KadPacket::SearchRes(wire) = KadPacket::decode(&bytes).unwrap() else {
        panic!("expected SEARCH_RES");
    };
    wire.results
        .into_iter()
        .map(|entry| KadSearchResult::from_tags(entry.entry_id, entry.tags))
        .collect()
}

fn check(
    query: &str,
    payload: &[u8],
    served_ids: &[u8],
    retained_ids: &[u8],
    alternate_names: &[&str],
) {
    let now = OffsetDateTime::from_unix_timestamp(1_900_000_000).unwrap();
    let (req, primary) = kad_public_search_request(&request(query)).unwrap();
    let bytes = KadPacket::SearchKeyReq(req).encode().unwrap();
    let KadPacket::SearchKeyReq(wire) = KadPacket::decode(&bytes).unwrap() else {
        panic!("expected SEARCH_KEY_REQ");
    };
    assert_eq!(primary, "sample");
    assert_eq!(wire.target, keyword_hash_target("sample"));
    assert_eq!(wire.start_position, 0x8000);
    assert_eq!(wire.restrictive_payload, payload);
    let sender = NodeId::from_bytes([9; 16]);
    let served = seed_index(wire.target, now)
        .keyword_search_response(sender, &wire, FILES.len(), now)
        .unwrap();
    let served = decode_results(served);
    assert_eq!(served.len(), served_ids.len(), "served for {query}");
    for &id in served_ids {
        let result = served.iter().find(|row| row.hash == hash(id)).unwrap();
        let (_, names) = FILES[usize::from(id - 1)];
        assert_eq!(
            result.names,
            [*names.last().unwrap()],
            "served {id} for {query}"
        );
    }

    // Inject all candidates independently. Reusing the filtered page above
    // would hide false positives and the non-leading literal name on hash 6.
    let mut retained = Vec::new();
    for mut result in decode_results(offered_files(sender, wire.target)) {
        retain_matching_keyword_names(&mut result, &primary, &wire.restrictive_payload);
        if !result.names.is_empty() {
            retained.push(result);
        }
    }
    assert_eq!(retained.len(), retained_ids.len(), "retained for {query}");
    for &id in retained_ids {
        let result = retained.iter().find(|row| row.hash == hash(id)).unwrap();
        let (_, names) = FILES[usize::from(id - 1)];
        let expected = if id == 6 { alternate_names } else { names };
        assert_eq!(
            result.names.as_slice(),
            expected,
            "retained {id} for {query}"
        );
    }
    let observations = |rows: &[KadSearchResult]| {
        rows.iter()
            .map(|row| (row.hash.0[0], row.names.clone()))
            .collect::<Vec<_>>()
    };
    eprintln!(
        "query={query:?} wire={} served={:?} retained={:?}",
        hex::encode(&bytes),
        observations(&served),
        observations(&retained)
    );
}

#[test]
fn quoted_phrase_requires_literal_space() {
    check(
        r#"sample "Alpha Beta""#,
        b"\x01\x13\x00sample \"Alpha Beta\"",
        &[1],
        &[1, 6],
        &[LITERAL],
    );
}

#[test]
fn negated_phrase_excludes_only_literal_names() {
    check(
        r#"sample NOT "Alpha Beta""#,
        b"\x00\x02\x01\x06\x00sample\x01\x0c\x00\"Alpha Beta\"",
        &[2, 3, 4, 5, 6, 7],
        &[2, 3, 4, 5, 6, 7],
        &[SEPARATED],
    );
}

#[test]
fn ordinary_terms_need_neither_adjacency_nor_order() {
    let ids = &[1, 2, 3, 4, 5, 6];
    check(
        "sample Alpha Beta",
        b"\x01\x11\x00sample Alpha Beta",
        ids,
        ids,
        &[LITERAL, SEPARATED],
    );
}
