use crate::rest_test_support::*;

#[test]
fn observation_projection_preserves_remote_note_and_claimed_publisher() {
    use emulebb_metadata::*;
    let observation = MetadataContentObservation {
        receipt: MetadataContentObservationReceipt {
            claim_id: 1,
            observation_id: 2,
            first_seen_at_s: 3,
            last_seen_at_s: 4,
            observation_count: 1,
        },
        event: MetadataContentObservationEvent {
            claim: MetadataContentClaim {
                hash: [0x41; 16],
                size_bytes: None,
            },
            origin: MetadataObservationOrigin::Kad,
            reporter_endpoint: None,
            observed_at_s: 4,
            metadata: MetadataContentMetadata {
                comment: Some("Remote note".into()),
                publisher_id: Some([0x53; 16]),
                rating: Some(4),
                ..Default::default()
            },
        },
    };
    let row = MetadataSearchResultObservation {
        observation,
        first_seen_at_s: 3,
        last_seen_at_s: 4,
        observation_count: 1,
    };
    let value = super::observation_response(&row);
    assert_eq!(value["comment"], "Remote note");
    assert_eq!(value["publisherId"], "53".repeat(16));
    assert_eq!(value["rating"], 4);
    assert!(value["reporterEndpoint"].is_null());
    assert!(value["sizeBytes"].is_null());
}

async fn fixture() -> (Arc<EmulebbCore>, Router, String, String) {
    fixture_with_seed(|_| {}).await
}

async fn fixture_with_seed(
    seed: impl FnOnce(&emulebb_metadata::MetadataStore),
) -> (Arc<EmulebbCore>, Router, String, String) {
    let mut a = IndexedFile {
        ed2k_hash: "00112233445566778899aabbccddeeff".into(),
        name: "Alpha.bin".into(),
        size_bytes: 42,
        content_type: "pro".into(),
        availability_score: 2,
    };
    let mut files = vec![a.clone()];
    a.name = "Beta.bin".into();
    files.push(a);
    let core = test_search_core_with_seed(&files, seed);
    let headers = core.search_headers_page(None, 1).await.unwrap();
    let session = headers.value().items[0].id;
    drop(headers);
    let rows = core
        .search_result_headers_page(session, 0, 1)
        .await
        .unwrap();
    let claim = rows.value().as_ref().unwrap().items[0].claim_id;
    drop(rows);
    let app = router(
        Arc::clone(&core),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    (core, app, session.to_string(), claim.to_string())
}

#[tokio::test]
async fn provenance_pages_preserve_raw_values_and_session_local_occurrences() {
    let (_core, app, session, claim) = fixture().await;
    let path = format!("/api/v1/searches/{session}/results/{claim}/observations");
    let (status, first) = request(&app, "GET", &format!("{path}?limit=1"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["data"].as_array().unwrap().len(), 1);
    assert_eq!(first["data"][0]["rawName"], "Alpha.bin");
    assert_eq!(first["data"][0]["normalizedName"], "Alpha.bin");
    assert_eq!(first["data"][0]["sources"], 2);
    assert!(first["data"][0]["completeSources"].is_null());
    assert!(first["data"][0]["firstSeenAt"].is_number());
    assert_eq!(first["data"][0]["observationCount"], 1);
    assert_eq!(first["meta"]["hasMore"], true);
    let cursor = first["meta"]["nextCursor"].as_str().unwrap();
    let (status, second) = request(
        &app,
        "GET",
        &format!("{path}?limit=1&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["data"][0]["rawName"], "Beta.bin");
    assert_eq!(second["meta"]["hasMore"], false);
    assert!(second["meta"]["nextCursor"].is_null());
    assert_ne!(first["data"][0]["id"], second["data"][0]["id"]);
}

#[tokio::test]
async fn provenance_cursor_identity_query_bounds_and_membership_are_enforced() {
    let (_core, app, session, claim) = fixture().await;
    let path = format!("/api/v1/searches/{session}/results/{claim}/observations");
    for suffix in [
        "?limit=0",
        "?limit=201",
        "?cursor=invalid",
        "?surprise=1",
        "?scope=unknown",
    ] {
        assert_eq!(
            request(&app, "GET", &format!("{path}{suffix}"), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let (_, first) = request(&app, "GET", &format!("{path}?limit=1"), None).await;
    let cursor = first["meta"]["nextCursor"].as_str().unwrap();
    let wrong = format!("/api/v1/searches/{session}/results/999/observations?cursor={cursor}");
    assert_eq!(
        request(&app, "GET", &wrong, None).await.0,
        StatusCode::BAD_REQUEST
    );
    for wrong in [
        format!("/api/v1/searches/01/results/{claim}/observations"),
        format!("/api/v1/searches/{session}/results/9223372036854775808/observations"),
    ] {
        assert_eq!(
            request(&app, "GET", &wrong, None).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("/api/v1/searches/{session}/results/999/observations"),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn provenance_note_scope_keeps_exact_claims_receipts_and_cursors_distinct() {
    use emulebb_metadata::*;

    let mut foreign_claim = None;
    let (_core, app, session, claim) = fixture_with_seed(|store| {
        let hash = hex::decode("00112233445566778899aabbccddeeff")
            .unwrap()
            .try_into()
            .unwrap();
        let note = |size_bytes, publisher, rating, observed_at_s| MetadataContentObservationEvent {
            claim: MetadataContentClaim { hash, size_bytes },
            origin: MetadataObservationOrigin::Kad,
            reporter_endpoint: Some("192.0.2.8:4672".parse().unwrap()),
            metadata: MetadataContentMetadata {
                publisher_id: Some([publisher; 16]),
                comment: Some("A remote note".into()),
                rating,
                ..Default::default()
            },
            observed_at_s,
        };
        let receipts = store
            .ingest_content_observations(&[
                note(Some(42), 0x12, Some(0), 10),
                note(Some(42), 0x12, Some(0), 11),
                note(Some(42), 0x34, None, 15),
                note(None, 0x56, Some(2), 16),
                note(Some(43), 0x78, Some(5), 17),
            ])
            .unwrap();
        foreign_claim = Some(receipts[4].claim_id);
    })
    .await;
    let path = format!("/api/v1/searches/{session}/results/{claim}/observations");

    let (status, membership) = request(&app, "GET", &format!("{path}?limit=1"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(membership["data"][0]["origin"], "server");
    assert_eq!(membership["data"][0]["observationCount"], 1);
    let member_cursor = membership["meta"]["nextCursor"].as_str().unwrap();

    let (status, notes) = request(&app, "GET", &format!("{path}?scope=notes&limit=1"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(notes["data"][0]["origin"], "kad");
    assert_eq!(notes["data"][0]["publisherId"], "12".repeat(16));
    assert_eq!(notes["data"][0]["reporterEndpoint"], "192.0.2.8:4672");
    assert_eq!(notes["data"][0]["rating"], 0);
    assert_eq!(notes["data"][0]["observationCount"], 2);
    assert_eq!(notes["data"][0]["firstSeenAt"], 10);
    assert_eq!(notes["data"][0]["lastSeenAt"], 11);
    let note_cursor = notes["meta"]["nextCursor"].as_str().unwrap();

    let (status, notes) = request(
        &app,
        "GET",
        &format!("{path}?scope=notes&limit=1&cursor={note_cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(notes["data"][0]["publisherId"], "34".repeat(16));
    assert_eq!(notes["data"][0]["sizeBytes"], "42");
    assert_eq!(notes["data"][0]["rating"], Value::Null);
    assert_eq!(notes["meta"]["hasMore"], false);
    assert_eq!(notes["meta"]["nextCursor"], Value::Null);

    for wrong_scope in [
        format!("cursor={note_cursor}"),
        format!("scope=notes&cursor={member_cursor}"),
    ] {
        assert_eq!(
            request(&app, "GET", &format!("{path}?{wrong_scope}"), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let foreign = foreign_claim.unwrap();
    let foreign_path =
        format!("/api/v1/searches/{session}/results/{foreign}/observations?scope=notes");
    assert_eq!(
        request(&app, "GET", &foreign_path, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn provenance_reports_closed_admission_through_the_common_persistence_mapping() {
    let (core, app, session, claim) = fixture().await;
    core.drain_persistence().await.unwrap();
    let (status, body) = request(
        &app,
        "GET",
        &format!("/api/v1/searches/{session}/results/{claim}/observations"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "PERSISTENCE_CLOSING");
}
