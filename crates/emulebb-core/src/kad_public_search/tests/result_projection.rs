//! Exercise the public queue, actual Kad expression and packet codec, final
//! filter and committed result pages without opening a network socket.
use super::*;
use crate::{
    EmulebbCore, FileIndex,
    search_queue::{ConcreteSearchLane, SEARCH_QUEUE_DRAIN_SLOT, SearchBackendReadiness},
};
use emulebb_kad_proto::{KadPacket, SearchRes, SearchResultEntry, TagValue, tag_name};
use emulebb_metadata::{
    MetadataSearchResultHeader, MetadataSearchResultSort, MetadataSearchResultsQuery,
    MetadataSearchSortOrder, MetadataSortedSearchResults,
};
use std::time::Instant;

fn fixture() -> impl Fn() -> EmulebbCore {
    let root = crate::unique_runtime_dir("kad-projection");
    let network =
        crate::tests::test_network_config_with_store(&root, Default::default(), Default::default());
    move || {
        EmulebbCore::new_with_network(
            "test",
            FileIndex::open(root.join("metadata.sqlite")).unwrap(),
            root.join("transfers"),
            Some(network.clone()),
        )
        .unwrap()
    }
}

async fn collect(
    core: &EmulebbCore,
    now: &mut Instant,
    spec: SearchCreate,
    replies: impl IntoIterator<Item = (u8, Vec<Tag>)>,
) -> (i64, usize) {
    let session = core.create_search(spec).await.unwrap();
    let ready = SearchBackendReadiness {
        server: false,
        kad: true,
    };
    let tick = core.search_queue.lock().tick(*now, ready);
    let [dispatch] = tick.dispatches.as_slice() else {
        panic!("expected one Kad dispatch")
    };
    assert_eq!(dispatch.lane, ConcreteSearchLane::Kad);
    assert_eq!(dispatch.entry.search_id, session.id);
    *now += SEARCH_QUEUE_DRAIN_SLOT;
    core.update_search_status(&session.id, "running", None, Some("kad"))
        .await;
    let (wire, primary) = kad_public_search_request(&session.spec).unwrap();
    assert_eq!(primary, "sample");
    let mut accepted = 0;
    for (peer, tags) in replies {
        let bytes = KadPacket::SearchRes(SearchRes {
            sender_id: NodeId::from_bytes([peer; 16]),
            target: wire.target,
            results: vec![SearchResultEntry {
                entry_id: Ed2kHash::from_bytes([42; 16]),
                tags,
            }],
        })
        .encode()
        .unwrap();
        let KadPacket::SearchRes(reply) = KadPacket::decode(&bytes).unwrap() else {
            panic!("expected a Kad keyword reply")
        };
        let entry = reply.results.into_iter().next().unwrap();
        let mut raw = KadSearchResult::from_tags(entry.entry_id, entry.tags);
        raw.reporter_endpoint = Some(format!("192.0.2.{peer}:4672").parse().unwrap());
        retain_matching_keyword_names(&mut raw, &primary, &wire.restrictive_payload);
        if !raw.names.is_empty() {
            accepted += 1;
            let result = search_result_from_kad(&session.id, &session.spec, raw.clone());
            let update = crate::search_observations::kad(result, &raw);
            core.apply_search_live_update(&session.id, &session.spec, update)
                .await
                .unwrap();
        }
    }
    core.search_queue.lock().finish(dispatch.lane);
    core.complete_search_with_results(&session.id, &session.spec, "kad", None, None)
        .await;
    let id = session.id.parse().unwrap();
    let saved = core.search_header(id).await.unwrap();
    let header = saved.value().as_ref().unwrap();
    assert_eq!(header.data.status, "completed");
    assert_eq!(header.data.spec.method, session.spec.method);
    assert_eq!(header.data.resolved_method.as_deref(), Some("kad"));
    (id, accepted)
}

async fn saved_result(core: &EmulebbCore, id: i64) -> Option<MetadataSearchResultHeader> {
    let page = core
        .search_results_page(MetadataSearchResultsQuery {
            session_id: id,
            after_claim_id: None,
            sort: MetadataSearchResultSort::FileType,
            order: MetadataSearchSortOrder::Asc,
            limit: 4,
        })
        .await
        .unwrap();
    let MetadataSortedSearchResults::Page(page) = page.value() else {
        panic!("saved session missing")
    };
    assert!(!page.has_more);
    let header = core.search_header(id).await.unwrap();
    assert_eq!(
        header.value().as_ref().unwrap().result_count,
        page.items.len() as u64
    );
    assert!(page.items.len() <= 1);
    page.items.first().cloned()
}

const UPPER: &str = "\u{039f}\u{03a3}";
const KAD_LOWER: &str = "\u{03bf}\u{03c3}";

#[tokio::test]
async fn kad_media_acceptance_survives_the_final_filter_for_explicit_and_automatic_searches() {
    let open = fixture();
    let core = open();
    assert!(core.search_queue.lock().claim_drain_task());
    let mut now = Instant::now();
    for method in ["kad", "automatic"] {
        for (requested, actual, artist, expected) in [
            (KAD_LOWER, UPPER, UPPER, true),
            ("sample", "SAMPLE", "SAMPLE", true),
            (KAD_LOWER, UPPER, "Someone else", false),
        ] {
            let spec = SearchCreate {
                method: method.into(),
                artist: requested.into(),
                album: requested.into(),
                title: requested.into(),
                codec: requested.into(),
                ..request("Sample")
            };
            let string = |tag, value: &str| Tag::new_short(tag, TagValue::String(value.into()));
            let tags = vec![
                Tag::filename("Sample.flac"),
                Tag::filesize(4096),
                string(tag_name::MEDIA_ARTIST, artist),
                string(tag_name::MEDIA_ALBUM, actual),
                string(tag_name::MEDIA_TITLE, actual),
                string(tag_name::MEDIA_CODEC, actual),
            ];
            let (id, accepted) = collect(&core, &mut now, spec, [(1, tags)]).await;
            assert_eq!(accepted, usize::from(expected), "{method} {artist}");
            let row = saved_result(&core, id).await;
            assert_eq!(row.is_some(), expected, "{method} {artist}");
            if let Some(row) = row {
                let summary = row.summary;
                assert_eq!(summary.media_artist, artist);
                assert_eq!(summary.media_album, actual);
                assert_eq!(summary.media_title, actual);
                assert_eq!(summary.media_codec, actual);
            }
        }
    }
    assert!(core.search_queue.lock().release_drain_task_if_idle());
    core.drain_persistence().await.unwrap();
}

#[test]
fn automatic_server_media_matches_keep_unicode_final_sigma() {
    use crate::search_query::{apply_search_filters, search_result_from_ed2k};
    let mut spec = SearchCreate {
        method: "automatic".into(),
        ..request("Sample")
    };
    let mut file = crate::search_observations::tests::raw_file();
    file.media_artist = Some(UPPER.into());
    for origin in ["server", "global"] {
        for (requested, expected) in [(KAD_LOWER, 0), ("\u{03bf}\u{03c2}", 1)] {
            spec.artist = requested.into();
            let mut results = vec![search_result_from_ed2k(
                "1",
                &spec,
                origin,
                None,
                file.clone(),
            )];
            apply_search_filters(&mut results, &spec);
            assert_eq!(results.len(), expected);
        }
    }
}

fn aliases(names: &[&str], family: Option<&str>) -> Vec<Tag> {
    let mut tags = vec![Tag::filesize(4096), Tag::sources(3)];
    tags.extend(names.iter().copied().map(Tag::filename));
    tags.extend(family.map(Tag::filetype));
    tags
}

#[tokio::test]
async fn kad_filter_evidence_counts_entries_across_coalesced_notifications_and_aliases() {
    let open = fixture();
    let core = open();
    assert!(core.search_queue.lock().claim_drain_task());
    let spec = request("Sample");
    let session = core.create_search(spec.clone()).await.unwrap();
    let id = &session.id;
    let (tx, rx) = watch::channel(0);
    let (sink, mut updates) = mpsc::channel(8);
    let mut progress = KeywordProgress {
        rejections: Some(rx),
        reported: 0,
        sink: Some(&sink),
    };
    let candidate = |names: &[&str]| {
        let mut raw =
            KadSearchResult::from_tags(Ed2kHash::from_bytes([42; 16]), aliases(names, None));
        raw.reporter_endpoint = Some("192.0.2.6:4672".parse().unwrap());
        raw
    };
    let filter = KeywordResultFilter::new(Some("sample".into()), None);
    let mut rejected = candidate(&["Unrelated.7z", "Samples.iso"]);
    filter.retain_matching_names(&mut rejected);
    assert!(rejected.names.is_empty());
    // The DHT now counts this exclusion before the distinct-hash limit.
    tx.send_replace(1);
    tx.send_replace(4);
    let mut accepted = candidate(&["Sample.7z", "Sample.iso"]);
    filter.retain_matching_names(&mut accepted);
    let mut stream = tokio_stream::iter([accepted]);
    let raw = progress.next_match(&mut stream).await.unwrap();
    assert_eq!(raw.names.len(), 2);
    // A final notification may race the end of the stream. Count every
    // upstream exclusion once, including those coalesced into a newer total.
    tx.send_replace(6);
    drop(tx);
    assert!(progress.next_match(&mut stream).await.is_none());
    while let Ok(update) = updates.try_recv() {
        core.apply_search_live_update(id, &spec, update)
            .await
            .unwrap();
    }
    let filtered = core.search_progress(id).await.unwrap();
    assert_eq!(
        (
            filtered.observed_candidates,
            filtered.locally_filtered_candidates
        ),
        (6, 6)
    );
    assert!(saved_result(&core, id.parse().unwrap()).await.is_none());
    let result = search_result_from_kad(id, &spec, raw.clone());
    core.apply_search_live_update(id, &spec, crate::search_observations::kad(result, &raw))
        .await
        .unwrap();
    core.complete_search_with_results(id, &spec, "kad", None, None)
        .await;
    let progress = core.search_progress(id).await.unwrap();
    assert_eq!(
        (
            progress.observed_candidates,
            progress.locally_filtered_candidates
        ),
        (7, 6)
    );
    assert!(saved_result(&core, id.parse().unwrap()).await.is_some());
    core.clear_searches().await.unwrap();
    assert!(core.search_queue.lock().release_drain_task_if_idle());
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn kad_alias_order_preserves_filtered_family_and_unfiltered_raw_evidence() {
    let open = fixture();
    let core = open();
    assert!(core.search_queue.lock().claim_drain_task());
    let mut now = Instant::now();
    let mut cases = Vec::new();
    let pair = ["Sample.iso", "Sample.7z"];
    for (names, tag, filter, name, family) in [
        (pair, Some("Pro"), "arc", "Sample.7z", "Arc"),
        (pair, Some("Pro"), "iso", "Sample.iso", "Iso"),
        (pair, Some("Pro"), "", "Sample.7z", "Arc"),
        (pair, None, "", "Sample.7z", "Arc"),
        (pair, Some("Audio"), "audio", "Sample.7z", "Audio"),
        (
            ["Sample B.iso", "Sample A.iso"],
            Some("Pro"),
            "iso",
            "Sample A.iso",
            "Iso",
        ),
        (
            ["Sample Z.7z", "Sample A.iso"],
            None,
            "",
            "Sample A.iso",
            "Iso",
        ),
    ] {
        for order in [names, [names[1], names[0]]] {
            let spec = SearchCreate {
                r#type: filter.into(),
                ..request("Sample")
            };
            let (id, accepted) = collect(&core, &mut now, spec, [(1, aliases(&order, tag))]).await;
            assert_eq!(accepted, 1);
            cases.push((id, names, tag, name, family));
        }
    }
    // The broad wire match cannot turn an archive or disc image into a program.
    let spec = SearchCreate {
        r#type: "pro".into(),
        ..request("Sample")
    };
    let (id, accepted) = collect(&core, &mut now, spec, [(1, aliases(&pair, Some("Pro")))]).await;
    assert_eq!(accepted, 1);
    assert!(saved_result(&core, id).await.is_none());
    let progress = core.search_progress(&id.to_string()).await.unwrap();
    assert_eq!(
        (
            progress.observed_candidates,
            progress.locally_filtered_candidates
        ),
        (1, 1)
    );
    assert!(core.search_queue.lock().release_drain_task_if_idle());
    core.drain_persistence().await.unwrap();
    drop(core);
    let core = open();
    for (id, mut names, tag, name, family) in cases {
        let row = saved_result(&core, id).await.unwrap();
        assert_eq!(row.summary.name, name);
        assert_eq!(row.summary.file_type, family);
        let raw = core
            .search_result_observations_page(id, row.claim_id, 0, 4, Default::default())
            .await
            .unwrap();
        let mut observed = raw
            .value()
            .as_ref()
            .unwrap()
            .items
            .iter()
            .map(|item| {
                let metadata = &item.observation.event.metadata;
                assert_eq!(metadata.file_type.as_deref(), tag);
                metadata.name.as_deref().unwrap()
            })
            .collect::<Vec<_>>();
        observed.sort_unstable();
        names.sort_unstable();
        assert_eq!(observed, names);
    }
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn kad_type_tracks_the_winning_reporters_unless_a_specific_tag_wins() {
    let open = fixture();
    let core = open();
    assert!(core.search_queue.lock().claim_drain_task());
    let mut now = Instant::now();
    for specific in [false, true] {
        for reversed in [false, true] {
            let mut replies = vec![
                (1, aliases(&["Sample.7z", "Sample.iso"], Some("Pro"))),
                (2, aliases(&["Sample.iso"], None)),
                (
                    3,
                    aliases(
                        &["Sample.zip"],
                        Some(if specific { "Audio" } else { "Pro" }),
                    ),
                ),
            ];
            if reversed {
                replies.reverse();
            }
            let (id, accepted) = collect(&core, &mut now, request("Sample"), replies).await;
            assert_eq!(accepted, 3);
            let row = saved_result(&core, id).await.unwrap();
            assert_eq!(row.summary.name, "Sample.iso");
            assert_eq!(
                row.summary.file_type,
                if specific { "Audio" } else { "Iso" }
            );
        }
    }
    assert!(core.search_queue.lock().release_drain_task_if_idle());
    core.drain_persistence().await.unwrap();
}
