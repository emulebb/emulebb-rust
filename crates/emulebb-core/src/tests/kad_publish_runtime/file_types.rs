use super::*;
use emulebb_ed2k::ed2k_server::encode_kad_search_expression;
use emulebb_kad_proto::{PublishEntry, PublishKeyReq, matches_restrictive_keyword_payload};

const FILES: &[(&str, Option<&str>)] = &[
    ("Sample.m4b", Some("Audio")),
    ("Sample.xlsx", Some("Doc")),
    ("Sample.heic", Some("Image")),
    ("Sample.M4B", Some("Audio")),
    ("Sample.final.XlSx", Some("Doc")),
    ("Sample.HEiC", Some("Image")),
    ("Sample.hevc", Some("Video")),
    ("Sample.msix", Some("Pro")),
    ("Sample.zst", Some("Pro")),
    ("Sample.vhdx", Some("Pro")),
    ("Sample.emulecollection", Some("EmuleCollection")),
    // Stock 0.72a assigns these families even though aMule 3.2.0 omits them.
    ("Sample.kar", Some("Audio")),
    ("Sample.m3u", Some("Audio")),
    ("Sample.pbk", Some("Image")),
    ("Sample.ini", Some("Doc")),
    ("Sample.srt", Some("Doc")),
    ("Sample.dll", Some("Pro")),
    ("Sample.sys", Some("Pro")),
    ("Sample.dmz", Some("Pro")),
    ("Sample.nra", Some("Pro")),
    ("Sample.unrecognized", None),
    ("Sample", None),
];

fn decoded_keyword_publication() -> PublishKeyReq {
    let candidates: Vec<_> = (1_u8..)
        .zip(FILES)
        .map(|(seed, &(name, _))| {
            KadKeywordPublishCandidate::new(
                Ed2kHash::from_bytes([seed; 16]).to_string(),
                name.to_owned(),
                4096,
                None,
            )
            .unwrap()
        })
        .collect();
    let entries = kad_keyword_publish_entries_for_keyword(&candidates, "sample", FILES.len(), 0)
        .into_iter()
        .map(|(_, entry)| PublishEntry {
            hash: entry.file_hash,
            tags: entry.tags,
        })
        .collect();
    let packet = KadPacket::PublishKeyReq(PublishKeyReq {
        target: crate::ed2k_sources::keyword_target("sample"),
        entries,
    });
    let KadPacket::PublishKeyReq(request) = KadPacket::decode(&packet.encode().unwrap()).unwrap()
    else {
        panic!("expected a keyword publication");
    };
    assert_eq!(request.entries.len(), FILES.len());
    request
}

#[test]
fn keyword_publication_uses_one_stock_string_tag_or_omits_the_type() {
    let request = decoded_keyword_publication();
    for (entry, &(name, expected)) in request.entries.iter().zip(FILES) {
        assert!(entry.tags.contains(&Tag::filename(name)), "{name}");
        let mut types = entry
            .tags
            .iter()
            .filter(|tag| tag.name == TagName::Short(tag_name::FILETYPE));
        assert_eq!(types.next(), expected.map(Tag::filetype).as_ref(), "{name}");
        assert!(types.next().is_none(), "duplicate type for {name}");
    }
}

#[test]
fn keyword_type_filters_agree_at_the_index_and_receiving_client() {
    let publication = decoded_keyword_publication();
    let mut store = KadLocalStore::new(KadLocalStoreConfig {
        enabled: true,
        ..Default::default()
    });
    let now = OffsetDateTime::now_utc();
    store.record_keyword_publish_batch(
        publication.target,
        &publication.entries,
        Ipv4Addr::new(192, 0, 2, 1),
        now,
    );
    let sender = NodeId::from_bytes([0x22; 16]);
    let untyped = store
        .keyword_search_response(
            sender,
            &SearchKeyReq {
                target: publication.target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            FILES.len(),
            now,
        )
        .unwrap();
    assert_eq!(untyped.results.len(), FILES.len());

    for filter in [
        None,
        Some("Audio"),
        Some("Video"),
        Some("Image"),
        Some("Doc"),
        Some("Pro"),
        Some("EmuleCollection"),
    ] {
        let criteria = SearchCriteria {
            file_type: filter.map(str::to_owned),
            ..Default::default()
        };
        let payload = encode_kad_search_expression("sample", &criteria).unwrap();
        let query = SearchKeyReq {
            target: publication.target,
            start_position: 0x8000,
            restrictive_payload: payload,
        };
        let response = store
            .keyword_search_response(sender, &query, FILES.len(), now)
            .unwrap();
        for (entry, &(name, family)) in publication.entries.iter().zip(FILES) {
            let expected = filter.is_none() || filter == family;
            assert_eq!(
                response
                    .results
                    .iter()
                    .any(|result| result.entry_id == entry.hash),
                expected,
                "index: {name} {filter:?}"
            );
            // Apply the same filter locally to the index's untyped reply, including misses.
            let hit = untyped
                .results
                .iter()
                .find(|result| result.entry_id == entry.hash)
                .unwrap();
            assert_eq!(
                matches_restrictive_keyword_payload(name, &hit.tags, &query.restrictive_payload),
                expected,
                "client: {name} {filter:?}"
            );
        }
    }
}

#[tokio::test]
async fn local_share_index_uses_the_published_display_name_and_unknown_fallback() {
    let root = unique_runtime_dir("kad-file-types");
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    configure_test_shared_root(&core, &root.join("source.bin")).await;
    for (name, expected) in [
        ("Sample.m4b", "Audio"),
        ("Sample.XlSx", "Doc"),
        ("Sample.heic", "Image"),
        ("Sample.zst", "Pro"),
        ("Sample.unrecognized", "unknown"),
    ] {
        let path = root.join(format!("{name}.bin"));
        std::fs::write(&path, name.as_bytes()).unwrap();
        let share = core
            .share_local_file(LocalShareCreate {
                path: path.display().to_string(),
                name: Some(name.to_owned()),
            })
            .await
            .unwrap();
        let indexed = core
            .metadata_store
            .find_indexed_file_by_hash(&share.hash)
            .unwrap()
            .unwrap();
        assert_eq!(indexed.content_type, expected, "{name}");
    }
    core.persistence_owner.close_and_drain().await.unwrap();
    core.ed2k_transfers.drain_local_mutations().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
