//! Queue identity must preserve the exact size evidence used by the final filter.
use super::*;
use crate::{EmulebbCore, FileIndex, search_observations, search_query, unique_runtime_dir};

async fn deliver_sizes(core: &EmulebbCore, session: &crate::Search) {
    core.update_search_status(&session.id, "running", None, Some("server"))
        .await;
    for (id, size) in [(1, None), (2, Some(0)), (3, Some(1))] {
        let mut raw = search_observations::tests::raw_file();
        raw.file_hash.0[0] = id;
        raw.file_size = size;
        let projected = search_query::search_result_from_ed2k(
            &session.id,
            &session.spec,
            "server",
            None,
            raw.clone(),
        );
        let update = search_observations::ed2k(
            projected,
            emulebb_metadata::MetadataObservationOrigin::Server,
            None,
            &raw,
        );
        core.apply_search_live_update(&session.id, &session.spec, update)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn zero_size_bounds_remain_distinct_from_absence_through_restart() {
    for bounded_first in [true, false] {
        let root = unique_runtime_dir("queued-size-bounds");
        let network = crate::tests::test_network_config_with_store(
            &root,
            Default::default(),
            Default::default(),
        );
        let open = || {
            EmulebbCore::new_with_network(
                "test",
                FileIndex::open(root.join("metadata.sqlite")).unwrap(),
                root.join("transfers"),
                Some(network.clone()),
            )
            .unwrap()
        };
        let core = open();
        // Drive real dispatch slots ourselves, with no live server connection.
        assert!(core.search_queue.lock().claim_drain_task());
        let parse = |text: &str| serde_json::from_str::<SearchCreate>(text).unwrap();
        let omitted = parse(r#"{"method":"server","query":"Sample"}"#);
        let null = parse(r#"{"method":"server","query":"Sample","maxSizeBytes":null}"#);
        assert_eq!(null, omitted);
        let maximum = parse(r#"{"method":"server","query":"Sample","maxSizeBytes":"0"}"#);
        let minimum = parse(r#"{"method":"server","query":"Sample","minSizeBytes":"0"}"#);
        let mut requests = [maximum, omitted, minimum];
        if !bounded_first {
            requests.swap(0, 1);
        }
        let mut sessions = Vec::new();
        for spec in &requests {
            let search = core.create_search(spec.clone()).await.unwrap();
            assert_eq!(&search.spec, spec);
            let duplicate = core.create_search(spec.clone()).await.unwrap_err();
            assert!(duplicate.to_string().contains("already queued"));
            sessions.push(search);
        }
        assert_ne!(sessions[0].id, sessions[1].id);
        assert!(
            core.create_search(null)
                .await
                .unwrap_err()
                .to_string()
                .contains("already queued")
        );
        assert_eq!(core.search_queue.lock().pending_len(), 3);

        let mut now = Instant::now();
        for session in &sessions {
            let tick = core.search_queue.lock().tick(now, ready(true, false));
            let [dispatch] = tick.dispatches.as_slice() else {
                panic!("one server search per slot")
            };
            assert_eq!(dispatch.entry.search_id, session.id);
            assert_eq!(dispatch.entry.request, session.spec);
            deliver_sizes(&core, session).await;
            core.search_queue.lock().finish(dispatch.lane);
            core.complete_search_with_results(&session.id, &session.spec, "server", None, None)
                .await;
            now += SEARCH_QUEUE_DRAIN_SLOT;
        }
        assert!(core.search_queue.lock().release_drain_task_if_idle());
        core.drain_persistence().await.unwrap();
        drop(core);

        let reopened = open();
        for session in sessions {
            let id = session.id.parse().unwrap();
            let header = reopened.search_header(id).await.unwrap();
            let data = &header.value().as_ref().unwrap().data;
            assert_eq!(data.status, "completed");
            assert_eq!(data.spec.min_size_bytes, session.spec.min_size_bytes);
            assert_eq!(data.spec.max_size_bytes, session.spec.max_size_bytes);
            let page = reopened.search_result_headers_page(id, 0, 4).await.unwrap();
            let mut sizes = page
                .value()
                .as_ref()
                .unwrap()
                .items
                .iter()
                .map(|row| row.size_bytes)
                .collect::<Vec<_>>();
            sizes.sort_unstable();
            match (data.spec.min_size_bytes, data.spec.max_size_bytes) {
                (None, Some(0)) => assert_eq!(sizes, [Some(0)]),
                (Some(0), None) => assert_eq!(sizes, [Some(0), Some(1)]),
                (None, None) => assert_eq!(sizes, [None, Some(0), Some(1)]),
                _ => panic!("unexpected bounds"),
            }
        }
        reopened.drain_persistence().await.unwrap();
    }
}
