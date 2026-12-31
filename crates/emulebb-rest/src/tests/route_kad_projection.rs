//! Verify the public REST page from the committed Kad presentation votes.
use crate::rest_test_support::*;
use emulebb_metadata::{
    MetadataContentClaim, MetadataContentMetadata, MetadataContentObservationEvent,
    MetadataObservationOrigin, MetadataSearchData, MetadataSearchNameVote,
    MetadataSearchProjection, MetadataSearchResultFields, MetadataSearchSpec, MetadataSearchStatus,
    MetadataSearchTransition, MetadataStore,
};

fn seed_aliases(store: &MetadataStore, filter: &str, names: [(&str, &'static str); 2]) -> i64 {
    seed_reports(store, filter, names.map(|(name, family)| (name, family, 2)))
}

fn seed_reports<const N: usize>(
    store: &MetadataStore,
    filter: &str,
    names: [(&str, &'static str, u8); N],
) -> i64 {
    let session_id = store
        .create_search(&MetadataSearchData {
            parent_search_id: None,
            normalized_query: "sample".into(),
            spec: MetadataSearchSpec {
                query: "Sample".into(),
                method: "automatic".into(),
                file_type: filter.into(),
                extension: String::new(),
                min_size_bytes: None,
                max_size_bytes: None,
                min_availability: None,
                min_complete_sources: None,
                min_bitrate_kbps: None,
                min_length_seconds: None,
                codec: String::new(),
                title: String::new(),
                album: String::new(),
                artist: String::new(),
            },
            resolved_method: Some("kad".into()),
            status: "running".into(),
            status_reason: None,
            created_at_s: 1,
            updated_at_s: 1,
            completed_at_s: None,
        })
        .unwrap();
    let origin = MetadataObservationOrigin::Kad;
    let endpoint = |network| Some(format!("192.0.{network}.1:4672").parse().unwrap());
    let events = names.map(|(name, _, network)| MetadataContentObservationEvent {
        claim: MetadataContentClaim {
            hash: [42; 16],
            size_bytes: Some(4096),
        },
        origin,
        reporter_endpoint: endpoint(network),
        metadata: MetadataContentMetadata {
            name: Some(name.into()),
            file_type: Some("Pro".into()),
            ..Default::default()
        },
        observed_at_s: 2,
    });
    let name_votes = names
        .into_iter()
        .filter(|(_, family, _)| filter.is_empty() || family.eq_ignore_ascii_case(filter))
        .map(|(name, family, network)| MetadataSearchNameVote {
            normalized_name: name.into(),
            inferred_file_type: Some(family),
            origin,
            reporter_endpoint: endpoint(network),
            quality: Default::default(),
        })
        .collect();
    let fields = MetadataSearchResultFields {
        quality: Default::default(),
        source_client_id: None,
        source_client_port: None,
        file_type: String::new(),
        media_artist: String::new(),
        media_album: String::new(),
        media_title: String::new(),
        media_length_seconds: 0,
        media_bitrate_kbps: 0,
        media_codec: String::new(),
        rating: None,
        aich_hash: String::new(),
        complete: false,
        directory: String::new(),
    };
    store
        .ingest_search_observations(
            &events,
            &MetadataSearchProjection {
                session_id,
                name_votes,
                fields: vec![fields],
            },
        )
        .unwrap()
        .unwrap();
    store
        .transition_search(
            session_id,
            &MetadataSearchTransition {
                status: MetadataSearchStatus::Completed,
                status_reason: None,
                resolved_method: None,
                updated_at_s: 3,
            },
            &[],
        )
        .unwrap();
    session_id
}

#[tokio::test]
async fn kad_alias_order_keeps_rest_filename_and_type_together() {
    let mut cases = Vec::new();
    let core = test_search_core_with_seed(&[], |store| {
        let iso = ("Sample.iso", "Iso");
        let archive = ("Sample.7z", "Arc");
        for names in [[iso, archive], [archive, iso]] {
            for (filter, expected) in [("arc", archive), ("iso", iso), ("", archive)] {
                cases.push((seed_aliases(store, filter, names), expected));
            }
        }
    });
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    for (id, (name, family)) in cases {
        let uri = format!("/api/v1/searches/{id}/results?sort=fileType&order=asc");
        let (status, response) = request(&app, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        let [row] = response["data"].as_array().unwrap().as_slice() else {
            panic!("expected one result")
        };
        assert_eq!(row["displayName"], name);
        assert_eq!(row["fileType"], family);
        assert_eq!(row.get("nameWarning"), Some(&serde_json::Value::Null));
    }
}

#[tokio::test]
async fn conflicting_titles_report_counts_consistently_without_blocking_the_result() {
    let mut id = 0;
    let core = test_search_core_with_seed(&[], |store| {
        id = seed_reports(
            store,
            "",
            [
                ("Sample Mountain Observatory.zip", "Arc", 1),
                ("Sample Mountain Observatory.zip", "Arc", 2),
                ("Sample Coastal Wildlife.zip", "Arc", 3),
                ("Sample Coastal Wildlife.zip", "Arc", 4),
                ("Sample Orchard Handbook.zip", "Arc", 5),
                ("Sample Orchard Handbook.zip", "Arc", 6),
            ],
        );
    });
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let uri = format!("/api/v1/searches/{id}/results");
    let (status, response) = request(&app, "GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    let [row] = response["data"].as_array().unwrap().as_slice() else {
        panic!("expected one result")
    };
    assert_eq!(
        row["nameWarning"],
        serde_json::json!({
            "reason":"conflicting-titles", "distinctTitles":3, "reportingNetworks":6,
            "observationsReviewed":6, "truncated":false
        })
    );
    let item = format!("{uri}/{}", row["id"].as_str().unwrap());
    let (status, detail) = request(&app, "GET", &item, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["data"], *row);
}
