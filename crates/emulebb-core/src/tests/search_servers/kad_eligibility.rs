//! Admission and post-filtering for Automatic searches with Kad available.
use super::*;
use crate::{
    search_observations,
    search_query::search_result_from_ed2k,
    search_queue::{ConcreteSearchLane, SEARCH_QUEUE_DRAIN_SLOT, SearchBackendReadiness},
};
use emulebb_metadata::MetadataObservationOrigin;

fn fixture(ed2k: bool) -> EmulebbCore {
    let root = unique_runtime_dir("kad-search-eligibility");
    let network = test_network_config_with_store(&root, Default::default(), Default::default());
    let core = EmulebbCore::new_with_network(
        "test",
        test_index_with_settings(
            FileIndex::in_memory().unwrap(),
            serde_json::json!({"network": {"ed2kEnabled": ed2k, "kadEnabled": true}}),
        ),
        root.join("transfers"),
        Some(network),
    )
    .unwrap();
    // Control the readiness of both networks at the same instant.
    assert!(core.search_queue.lock().claim_drain_task());
    core
}

fn requests() -> [(SearchCreate, &'static str, &'static str); 4] {
    let sample = SearchCreate {
        query: "Sample".into(),
        method: "automatic".into(),
        ..Default::default()
    };
    [
        (
            SearchCreate {
                query: "ab cd".into(),
                ..sample.clone()
            },
            "3 UTF-8 bytes",
            "ab cd Sample.bin",
        ),
        (
            SearchCreate {
                query: "HD AND TV".into(),
                ..sample.clone()
            },
            "3 UTF-8 bytes",
            "HD TV.bin",
        ),
        (
            SearchCreate {
                extension: ".tar.gz".into(),
                ..sample.clone()
            },
            "compound extensions",
            "Sample.tar.GZ",
        ),
        (
            SearchCreate {
                min_availability: Some(65_501),
                ..sample
            },
            "65500",
            "Sample.bin",
        ),
    ]
}

#[tokio::test]
async fn automatic_mixed_search_dispatches_once_when_only_kad_is_ready() {
    assert_single_automatic_kad_dispatch("(linux OR ubuntu) AND debian").await;
}

#[tokio::test]
async fn automatic_search_with_a_required_phrase_dispatches_once_when_only_kad_is_ready() {
    assert_single_automatic_kad_dispatch(r#"(alpha OR beta) AND "red pine""#).await;
    assert_single_automatic_kad_dispatch(r#"alpha OR beta AND "red pine""#).await;
}

async fn assert_single_automatic_kad_dispatch(query: &str) {
    let core = fixture(true);
    let search = core
        .create_search(SearchCreate {
            query: query.into(),
            method: "automatic".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    {
        let mut queue = core.search_queue.lock();
        let now = std::time::Instant::now();
        let ready = |server| SearchBackendReadiness { server, kad: true };
        let tick = queue.tick(now, ready(false));
        let [dispatch] = tick.dispatches.as_slice() else {
            panic!("one Kad dispatch expected for {query}");
        };
        assert_eq!(dispatch.lane, ConcreteSearchLane::Kad);
        assert_eq!(dispatch.entry.search_id, search.id);
        assert_eq!(dispatch.entry.request.query, query);
        assert_eq!(dispatch.entry.request, search.spec);
        assert_eq!(dispatch.entry.send_attempts, 1);
        queue.finish(dispatch.lane);
        assert!(
            queue
                .tick(now + SEARCH_QUEUE_DRAIN_SLOT, ready(true))
                .dispatches
                .is_empty()
        );
        assert!(queue.release_drain_task_if_idle());
    }
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn kad_only_rejects_impossible_searches_before_allocation_but_accepts_the_ceiling() {
    let core = fixture(false);
    for (mut request, reason, _) in requests() {
        for method in ["automatic", "kad"] {
            request.method = method.into();
            let error = core
                .create_search(request.clone())
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(reason), "{error}");
        }
    }
    assert_eq!(
        core.metadata_store.table_count("search_sessions").unwrap(),
        0
    );
    assert_eq!(core.search_queue.lock().pending_len(), 0);
    let search = core
        .create_search(SearchCreate {
            query: "ab Sample".into(),
            method: "automatic".into(),
            min_availability: Some(65_500),
            ..Default::default()
        })
        .await
        .unwrap();
    {
        let mut queue = core.search_queue.lock();
        let ready = SearchBackendReadiness {
            server: false,
            kad: true,
        };
        let tick = queue.tick(std::time::Instant::now(), ready);
        let [dispatch] = tick.dispatches.as_slice() else {
            panic!("one Kad dispatch expected")
        };
        assert_eq!(dispatch.lane, ConcreteSearchLane::Kad);
        assert_eq!(dispatch.entry.search_id, search.id);
        assert_eq!(dispatch.entry.request, search.spec);
        queue.finish(dispatch.lane);
        assert!(queue.release_drain_task_if_idle());
    }
    let raw = emulebb_kad_dht::SearchResult::from_tags(
        Ed2kHash::from_bytes([5; 16]),
        vec![
            Tag::filename("ab Sample.bin"),
            Tag::filesize(4096),
            Tag::sources(65_500),
        ],
    );
    assert_eq!(raw.source_count, Some(65_500));
    core.update_search_status(&search.id, "running", None, Some("kad"))
        .await;
    let result = crate::search_query::search_result_from_kad(&search.id, &search.spec, raw.clone());
    core.apply_search_live_update(
        &search.id,
        &search.spec,
        search_observations::kad(result, &raw),
    )
    .await
    .unwrap();
    core.complete_search_with_results(&search.id, &search.spec, "kad", None, None)
        .await;
    let header = core
        .search_header(search.id.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(header.value().as_ref().unwrap().result_count, 1);
    drop(header);
    core.drain_persistence().await.unwrap();
}

async fn deliver(core: &EmulebbCore, session: &Search, name: &str, sources: u32, id: u8) {
    let mut raw = search_observations::tests::raw_file();
    raw.file_hash.0[0] = id;
    raw.file_name = Some(name.into());
    raw.file_size = Some(4096);
    raw.source_count = Some(sources);
    let server = Some("192.0.2.1:4661".parse().unwrap());
    let projected =
        search_result_from_ed2k(&session.id, &session.spec, "server", server, raw.clone());
    let live =
        search_observations::ed2k(projected, MetadataObservationOrigin::Server, server, &raw);
    core.apply_search_live_update(&session.id, &session.spec, live)
        .await
        .unwrap();
}

#[tokio::test]
async fn automatic_kad_ineligible_searches_wait_for_one_server_slot_and_keep_matching_results() {
    let core = fixture(true);
    let mut sessions = Vec::new();
    for (request, _, name) in requests() {
        let session = core.create_search(request).await.unwrap();
        assert_eq!(
            session.status_reason.as_deref(),
            Some("waiting-for-server-connection")
        );
        sessions.push((session, name));
    }
    let mut now = std::time::Instant::now();
    let ready = |server| SearchBackendReadiness { server, kad: true };
    assert!(
        core.search_queue
            .lock()
            .tick(now, ready(false))
            .dispatches
            .is_empty()
    );
    for (session, name) in sessions {
        {
            let mut queue = core.search_queue.lock();
            let tick = queue.tick(now, ready(true));
            let [dispatch] = tick.dispatches.as_slice() else {
                panic!("one server dispatch and no Kad dispatch expected")
            };
            assert_eq!(dispatch.lane, ConcreteSearchLane::Server);
            assert_eq!(dispatch.entry.send_attempts, 1);
            assert_eq!(dispatch.entry.search_id, session.id);
            assert_eq!(dispatch.entry.request.method, "automatic");
            assert_eq!(dispatch.entry.request, session.spec);
            now += SEARCH_QUEUE_DRAIN_SLOT;
            // Even a ready Kad lane and elapsed slot cannot take the next
            // pending search while the server is occupied.
            assert!(queue.tick(now, ready(true)).dispatches.is_empty());
        }
        core.update_search_status(&session.id, "running", None, Some("global"))
            .await;
        deliver(&core, &session, name, 65_501, 1).await;
        if session.spec.extension == "tar.gz" {
            deliver(&core, &session, "Sample.gz", 65_501, 2).await;
        }
        if session.spec.min_availability.is_some() {
            deliver(&core, &session, name, 65_500, 3).await;
        }
        core.search_queue.lock().finish(ConcreteSearchLane::Server);
        core.complete_search_with_results(&session.id, &session.spec, "global", None, None)
            .await;
        let id = session.id.parse().unwrap();
        let header = core.search_header(id).await.unwrap();
        let saved = header.value().as_ref().unwrap();
        assert_eq!(saved.data.spec.method, "automatic");
        assert_eq!(saved.data.resolved_method.as_deref(), Some("global"));
        assert_eq!(saved.result_count, 1);
        let page = core.search_result_headers_page(id, 0, 3).await.unwrap();
        let [result] = page.value().as_ref().unwrap().items.as_slice() else {
            panic!("one matching result")
        };
        assert_eq!(result.summary.name, name);
        assert_eq!(result.summary.source_count, 65_501);
    }
    assert!(core.search_queue.lock().release_drain_task_if_idle());
    core.drain_persistence().await.unwrap();
}
