use crate::rest_test_support::*;

#[tokio::test]
async fn diagnostic_search_capture_reads_bounded_durable_summaries() {
    let files = (0..260)
        .map(|index| IndexedFile {
            ed2k_hash: format!("{index:032x}"),
            name: format!("Sample-{index:03}.bin"),
            size_bytes: 4096,
            content_type: "pro".into(),
            availability_score: index + 1,
        })
        .collect::<Vec<_>>();
    let core = test_search_core(&files);
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, bundle) = request(
        &app,
        "POST",
        "/api/v1/diagnostics/bundles",
        Some(json!({"confirmCapture":true,"maxBytes":4194304})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let searches = &bundle["operationalSnapshots"]["searches"];
    assert!(searches["total"].is_null());
    assert_eq!(searches["included"], 1);
    assert_eq!(searches["hasMore"], false);
    let snapshot = &searches["items"][0];
    assert_eq!(snapshot["session"]["resultCount"], 260);
    assert!(snapshot["session"]["createdAt"].is_i64());
    let results = &snapshot["results"];
    assert_eq!(results["included"], 128);
    assert_eq!(results["total"], 260);
    assert_eq!(results["omittedAfterLimit"], 132);
    assert_eq!(results["hasMore"], true);
    assert_eq!(results["items"][0]["displayName"], "Sample-259.bin");
    assert!(serde_json::to_vec(&searches["items"]).unwrap().len() <= 1024 * 1024);
}

#[tokio::test]
async fn download_source_friend_routes_report_closed_persistence() {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let (_, download) = core.create_download(serde_json::from_value(json!({
        "source":{"type":"ed2k-link","link":"ed2k://|file|Sample.bin|4096|00112233445566778899aabbccddeeff|/|sources,192.0.2.10:4662:135:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/"},
        "intent":"stopped"
    })).unwrap()).await.unwrap();
    let id = download.id;
    drop(download);
    let sources = core.download_sources_page(id, 0, 1).await.unwrap().unwrap();
    let source_id = sources.sources[0].id;
    drop(sources);
    core.drain_persistence().await.unwrap();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    for action in ["add-friend", "remove-friend"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/v1/downloads/{id}/sources/{source_id}/operations/{action}"
                    ))
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"]["code"], "PERSISTENCE_CLOSING");
    }
}

#[tokio::test]
async fn servers_use_canonical_crud_routes() {
    let app = test_router();
    let payload = json!({"address":" 192.0.2.20 ","port":4661,"priority":"low","static":true});
    let (status, created) = request(&app, "POST", "/api/v1/servers", Some(payload.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["data"]["id"].as_str().unwrap();
    let path = format!("/api/v1/servers/{id}");
    let (status, resource) = request(&app, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resource["data"]["id"], id);
    assert_eq!(resource["data"]["address"], "192.0.2.20");
    assert_eq!(resource["data"]["name"], "");
    assert_eq!(resource["data"]["priority"], "low");
    assert_eq!(resource["data"]["static"], true);
    for enabled in [false, true] {
        let (status, _) = request(
            &app,
            "PATCH",
            &path,
            Some(json!({"priority":"high", "enabled": enabled})),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (_, value) = request(&app, "GET", &path, None).await;
        assert_eq!(value["data"]["enabled"], enabled);
        assert_eq!(value["data"]["priority"], "high");
    }
    let (status, _) = request(&app, "POST", "/api/v1/servers", Some(payload.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, unchanged) = request(&app, "GET", &path, None).await;
    assert_eq!(unchanged["data"]["priority"], "high");
    let (status, body) = request(&app, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(body.is_null());
    assert_eq!(
        request(&app, "GET", &path, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "DELETE", &path, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, recreated) = request(&app, "POST", "/api/v1/servers", Some(payload)).await;
    assert!(
        recreated["data"]["id"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            > id.parse::<i64>().unwrap()
    );
}

#[tokio::test]
async fn server_pages_continue_after_deleted_anchor_and_count_only_live_resources() {
    let app = test_router();
    for last in 1..=3 {
        assert_eq!(
            request(
                &app,
                "POST",
                "/api/v1/servers",
                Some(json!({"address":format!("192.0.2.{last}"),"port":4661,"enabled":false}))
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
    let (status, first) =
        request(&app, "GET", "/api/v1/servers?limit=1&countTotal=true", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["data"].as_array().unwrap().len(), 1);
    assert_eq!(first["meta"]["total"], 3);
    assert_eq!(first["meta"]["hasMore"], true);
    let id = first["data"][0]["id"].as_str().unwrap();
    assert_eq!(
        request(&app, "DELETE", &format!("/api/v1/servers/{id}"), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let cursor = first["meta"]["nextCursor"].as_str().unwrap();
    let (status, next) = request(
        &app,
        "GET",
        &format!("/api/v1/servers?limit=2&countTotal=true&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(next["data"].as_array().unwrap().len(), 2);
    assert_eq!(next["meta"]["total"], 2);
    assert_eq!(next["meta"]["hasMore"], false);
    assert!(next["meta"]["nextCursor"].is_null());
    let (_, default) = request(&app, "GET", "/api/v1/servers", None).await;
    assert!(default["meta"].get("total").is_none());
    for query in ["limit=0", "limit=201", "cursor=00"] {
        assert_eq!(
            request(&app, "GET", &format!("/api/v1/servers?{query}"), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn categories_use_canonical_crud_routes() {
    let app = test_router();
    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/categories")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"name":"Media","tempDir":null,"destinationDir":null,"comment":"queue"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::OK);
    let body = to_bytes(create.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["name"], "Media");
    assert!(value["data"]["tempDir"].is_null());
    let conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/categories")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"name":"MEDIA"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let body = to_bytes(conflict.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["code"], "CATEGORY_NAME_CONFLICT");
    let updated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/categories/media")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"tempDir":null}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let deleted = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/categories/Media")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
}

#[tokio::test]
async fn category_page_defaults_to_100_and_resumes_after_a_deleted_anchor() {
    let index = FileIndex::in_memory().unwrap();
    let store = index.metadata_store();
    for number in (1..=101).rev() {
        store
            .create_category(
                &format!("Category-{number}"),
                None,
                None,
                "",
                std::path::Path::new("incoming"),
            )
            .unwrap();
    }
    let core = Arc::new(EmulebbCore::new_in_memory("test", index).unwrap());
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, page) = request(&app, "GET", "/api/v1/categories", None).await;
    assert_eq!(status, StatusCode::OK);
    let rows = page["data"].as_array().unwrap();
    assert_eq!(rows.len(), 100);
    assert_eq!(rows[0]["name"], "Category-101");
    assert_eq!(rows[99]["name"], "Category-2");
    assert!(rows[0].get("id").is_none());
    assert_eq!(page["meta"]["apiVersion"], "v1");
    assert_eq!(page["meta"]["hasMore"], true);
    let next = page["meta"]["nextCursor"].as_str().unwrap();
    assert_eq!(
        request(&app, "DELETE", "/api/v1/categories/Category-2", None)
            .await
            .0,
        StatusCode::OK
    );
    let uri = format!("/api/v1/categories?limit=1&cursor={next}");
    let (status, page) = request(&app, "GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    assert_eq!(page["data"][0]["name"], "Category-1");
    assert_eq!(page["meta"]["hasMore"], false);
    assert!(page["meta"]["nextCursor"].is_null());

    let wrong_scope = hex::encode("library-tags|1");
    for query in [
        "limit=0".to_owned(),
        "limit=101".to_owned(),
        format!("cursor={wrong_scope}"),
    ] {
        let uri = format!("/api/v1/categories?{query}");
        let (status, body) = request(&app, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "INVALID_ARGUMENT");
    }
}

#[tokio::test]
async fn category_page_shortens_by_escaped_wire_bytes_and_keeps_the_next_row() {
    let app = test_router();
    let comment = "\u{0001}".repeat(140_000);
    for name in ["First", "Second", "Third"] {
        let (status, _) = request(
            &app,
            "POST",
            "/api/v1/categories",
            Some(json!({"name": name, "comment": comment})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, page) = request(&app, "GET", "/api/v1/categories", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"].as_array().unwrap().len(), 2);
    assert_eq!(page["data"][0]["comment"], comment);
    assert_eq!(page["data"][1]["name"], "Second");
    let next = page["meta"]["nextCursor"].as_str().unwrap();
    assert_eq!(page["meta"]["hasMore"], true);
    let (status, page) = request(
        &app,
        "GET",
        &format!("/api/v1/categories?cursor={next}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    assert_eq!(page["data"][0]["name"], "Third");
    assert_eq!(page["meta"]["hasMore"], false);
}

#[tokio::test]
async fn category_page_reports_a_row_too_large_for_any_page() {
    let index = FileIndex::in_memory().unwrap();
    index
        .metadata_store()
        .create_category(
            "Oversized",
            None,
            None,
            &"a".repeat(emulebb_core::CATEGORY_PAGE_WIRE_BYTES),
            std::path::Path::new("incoming"),
        )
        .unwrap();
    let core = Arc::new(EmulebbCore::new_in_memory("test", index).unwrap());
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, response) = request(&app, "GET", "/api/v1/categories", None).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response["error"]["code"], "PERSISTENCE_TOO_LARGE");
}

#[tokio::test]
async fn friends_use_canonical_crud_routes() {
    let app = test_router();
    let user_hash = "00112233445566778899aabbccddeeff";

    let list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/friends")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let body = to_bytes(list.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["items"].as_array().unwrap().len(), 0);

    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/friends")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(format!(
                    r#"{{"userHash":"{user_hash}","name":"Harness Peer"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::OK);
    let body = to_bytes(create.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["userHash"], user_hash);
    assert_eq!(value["data"]["name"], "Harness Peer");
    assert_eq!(value["data"]["lastSeen"], Value::Null);
    assert_eq!(value["data"]["address"], Value::Null);
    assert_eq!(value["data"]["port"], 0);

    let duplicate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/friends")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(format!(
                    r#"{{"userHash":"{user_hash}","name":"Ignored Rename"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::OK);
    let body = to_bytes(duplicate.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["name"], "Harness Peer");

    let invalid = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/friends")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"userHash":"00112233445566778899AABBCCDDEEFF"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/friends/{user_hash}"))
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::OK);

    let missing = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/friends/{user_hash}"))
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn search_clear_requires_canonical_query_confirmation() {
    let app = test_search_router();
    for query in ["first", "second"] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/api/v1/searches",
                Some(json!({"query":query,"method":"automatic"}))
            )
            .await
            .0,
            StatusCode::CREATED
        );
    }
    assert_eq!(
        request(&app, "DELETE", "/api/v1/searches", None).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(&app, "DELETE", "/api/v1/searches?confirm=true", None)
            .await
            .0,
        StatusCode::OK
    );
    let (status, body) = request(&app, "GET", "/api/v1/searches", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn search_delete_uses_canonical_ok_response() {
    let app = test_search_router();
    let (status, created) = request(
        &app,
        "POST",
        "/api/v1/searches",
        Some(json!({"query":"sample query"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["data"]["id"].as_str().unwrap();
    let (status, deleted) = request(&app, "DELETE", &format!("/api/v1/searches/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted["data"]["ok"], true);
    assert_eq!(
        request(&app, "GET", &format!("/api/v1/searches/{id}"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn search_resources_use_bounded_scoped_cursors_and_all_twelve_global_sorts() {
    let core = test_search_core(&[
        IndexedFile {
            ed2k_hash: "11".repeat(16),
            name: "Alpha.bin".into(),
            size_bytes: 9_007_199_254_740_993,
            content_type: "pro".into(),
            availability_score: 2,
        },
        IndexedFile {
            ed2k_hash: "22".repeat(16),
            name: "Beta.bin".into(),
            size_bytes: 84,
            content_type: "pro".into(),
            availability_score: 3,
        },
        IndexedFile {
            ed2k_hash: "33".repeat(16),
            name: "Gamma.bin".into(),
            size_bytes: u64::MAX,
            content_type: "pro".into(),
            availability_score: 4,
        },
    ]);
    let headers = core.search_headers_page(None, 1).await.unwrap();
    let id = headers.value().items[0].id;
    drop(headers);
    let results = core.search_result_headers_page(id, 0, 1).await.unwrap();
    let mut rated = results.value().as_ref().unwrap().items[0].clone();
    drop(results);
    rated.summary.rating = Some(0);
    assert_eq!(
        crate::responses::search_summary_response(id, &rated)["rating"],
        0
    );
    rated.summary.name = r"Folder.v1\Readme".into();
    let network_name = crate::responses::search_summary_response(id, &rated);
    assert_eq!(network_name["displayName"], r"Folder.v1\Readme");
    assert_eq!(network_name["extension"], "");
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, metadata) = request(&app, "GET", &format!("/api/v1/searches/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(metadata["data"]["resultCount"], 3);
    assert_eq!(metadata["data"]["status"], "completed");
    assert_eq!(metadata["data"].get("progress"), Some(&Value::Null));
    assert!(metadata["data"]["createdAt"].is_number());
    let path = format!("/api/v1/searches/{id}/results");
    let (status, first) = request(
        &app,
        "GET",
        &format!("{path}?sort=displayName&order=asc&limit=1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["data"][0]["displayName"], "Alpha.bin");
    assert_eq!(first["data"][0]["sizeBytes"], "9007199254740993");
    assert_eq!(first["data"][0].get("rating"), Some(&Value::Null));
    let (status, by_size) = request(
        &app,
        "GET",
        &format!("{path}?sort=sizeBytes&order=asc"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(by_size["data"][0]["sizeBytes"], "84");
    assert_eq!(by_size["data"][1]["sizeBytes"], "9007199254740993");
    assert_eq!(by_size["data"][2]["sizeBytes"], "18446744073709551615");

    assert_eq!(first["meta"]["hasMore"], true);
    let cursor = first["meta"]["nextCursor"].as_str().unwrap();
    assert!(cursor.len() <= 512);
    let (status, next) = request(
        &app,
        "GET",
        &format!("{path}?sort=displayName&order=asc&limit=1&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(next["data"][0]["displayName"], "Beta.bin");
    let last_claim = by_size["data"][2]["id"].as_str().unwrap();
    let terminal = hex::encode(format!("search-results:{id}:displayName:asc|{last_claim}"));
    let (status, page) = request(
        &app,
        "GET",
        &format!("{path}?sort=displayName&order=asc&cursor={terminal}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"], json!([]));
    assert_eq!(page["meta"]["hasMore"], false);
    assert!(page["meta"]["nextCursor"].is_null());

    let absent = hex::encode(format!("search-results:{id}:displayName:asc|{}", i64::MAX));
    let (status, rejected) = request(
        &app,
        "GET",
        &format!("{path}?sort=displayName&order=asc&cursor={absent}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(rejected["error"]["code"], "CURSOR_EXPIRED");
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("{path}?sort=sizeBytes&order=asc&cursor={cursor}"),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let claim = first["data"][0]["id"].as_str().unwrap();
    let (status, selected) = request(&app, "GET", &format!("{path}/{claim}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(selected["data"], first["data"][0]);
    for sort in [
        "displayName",
        "sizeBytes",
        "sources",
        "completeSources",
        "rating",
        "fileType",
        "artist",
        "album",
        "title",
        "lengthSeconds",
        "bitrateKbps",
        "codec",
    ] {
        for order in ["asc", "desc"] {
            let (status, page) = request(
                &app,
                "GET",
                &format!("{path}?sort={sort}&order={order}&limit=1"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{sort} {order}: {page}");
            assert_eq!(page["data"].as_array().unwrap().len(), 1);
        }
    }
    assert_eq!(
        request(&app, "GET", &format!("{path}?limit=201"), None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(&app, "DELETE", &format!("/api/v1/searches/{id}"), None)
            .await
            .0,
        StatusCode::OK
    );
    let (status, missing) = request(
        &app,
        "GET",
        &format!("{path}?sort=displayName&order=asc&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing["error"]["code"], "NOT_FOUND");
}

#[tokio::test]
async fn search_to_download_flow_uses_recorded_network_observation() {
    let core = test_search_core(&[
        IndexedFile {
            ed2k_hash: "00112233445566778899aabbccddeeff".to_string(),
            name: "Indexed.Result.iso".to_string(),
            size_bytes: 42,
            content_type: "iso".to_string(),
            availability_score: 2,
        },
        IndexedFile {
            ed2k_hash: "00112233445566778899aabbccddeeff".into(),
            name: "Conflicting.Size.iso".into(),
            size_bytes: 84,
            content_type: "iso".into(),
            availability_score: 2,
        },
    ]);
    let observed_search_id = core
        .search_headers_page(None, 1)
        .await
        .unwrap()
        .value()
        .items[0]
        .id
        .to_string();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/searches/{observed_search_id}/results"))
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    let search_id = &observed_search_id;
    let items = value["data"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_ne!(items[0]["id"], items[1]["id"]);
    let result_id = items.iter().find(|item| item["sizeBytes"] == "84").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let download_uri = format!("/api/v1/searches/{search_id}/results/{result_id}/download");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(download_uri)
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert!(value["data"]["id"].is_string());
    let admitted_id = value["data"]["id"].clone();
    assert_eq!(
        location,
        format!("/api/v1/downloads/{}", admitted_id.as_str().unwrap())
    );
    assert_eq!(
        request(&app, "GET", &location, None).await.0,
        StatusCode::OK
    );
    assert_eq!(value["data"]["sizeBytes"], 84);
    assert_eq!(value["data"]["hash"], "00112233445566778899aabbccddeeff");

    let duplicate = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/searches/{search_id}/results/{result_id}/download"
                ))
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"redownload":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::OK);
    assert!(!duplicate.headers().contains_key("location"));
    let body = to_bytes(duplicate.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["id"], admitted_id);
}

#[tokio::test]
async fn search_result_download_checks_aich_without_persisting_search_root() {
    let files: Vec<_> = [0x11, 0x22, 0x33]
        .into_iter()
        .map(|byte| IndexedFile {
            ed2k_hash: format!("{byte:02x}").repeat(16),
            name: "Search.Result.iso".into(),
            size_bytes: 84,
            content_type: "iso".into(),
            availability_score: 2,
        })
        .collect();
    let search_root = [0x12; 20];
    let mut fixture = None;
    let core = test_search_core_with_seed(&[], |store| {
        let search_id = seed_recorded_search(store, &files, Some(search_root));
        fixture = Some((search_id, store.clone()));
    });
    let (search_id, store) = fixture.unwrap();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let base = format!("/api/v1/searches/{search_id}/results");
    let (status, page) = request(&app, "GET", &base, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let results = page["data"].as_array().unwrap();
    assert_eq!(results.len(), files.len());
    let search_root_text = data_encoding::BASE32_NOPAD.encode(&search_root);
    let download_path = |file: &IndexedFile| {
        let result = results
            .iter()
            .find(|result| result["hash"] == file.ed2k_hash.as_str())
            .unwrap();
        assert_eq!(result["sizeBytes"], "84");
        assert_eq!(result["aichHash"], search_root_text.as_str());
        format!("{base}/{}/download", result["id"].as_str().unwrap())
    };

    for (file, operator_root, expected_status) in [
        (&files[0], [0x34; 20], StatusCode::CONFLICT),
        (&files[1], search_root, StatusCode::OK),
    ] {
        let root = data_encoding::BASE32_NOPAD.encode(&operator_root);
        let link = format!("ed2k://|file|Operator.iso|84|{}|h={root}|/", file.ed2k_hash);
        let (status, existing) = request(
            &app,
            "POST",
            "/api/v1/downloads",
            Some(json!({"source":{"type":"ed2k-link","link":link},"intent":"stopped"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{existing}");
        let path = download_path(file);
        let (status, reply) = request(&app, "POST", &path, Some(json!({"intent":"stopped"}))).await;
        assert_eq!(status, expected_status, "{reply}");
        if expected_status == StatusCode::CONFLICT {
            assert_eq!(reply["error"]["code"], "DOWNLOAD_CONFLICT");
        } else {
            assert_eq!(reply["data"]["id"], existing["data"]["id"]);
        }
        let result_path = path.strip_suffix("/download").unwrap();
        let (status, result) = request(&app, "GET", result_path, None).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(
            result["data"]["local"].get("downloadId"),
            Some(if expected_status == StatusCode::CONFLICT {
                &Value::Null
            } else {
                &existing["data"]["id"]
            })
        );
        let (status, removed) = request(
            &app,
            "POST",
            "/api/v1/downloads/remove",
            Some(json!({"ids":[existing["data"]["id"]],"deleteData":false})),
        )
        .await;
        assert_eq!(status, StatusCode::MULTI_STATUS, "{removed}");
        let (status, result) = request(&app, "GET", result_path, None).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        let local = &result["data"]["local"];
        assert_eq!(local["downloadId"], Value::Null);
        if expected_status == StatusCode::CONFLICT {
            assert_eq!(local["lastCancellation"], Value::Null);
        } else {
            assert_eq!(
                local["lastCancellation"]["downloadId"],
                existing["data"]["id"]
            );
            assert!(local["lastCancellation"]["cancelledAt"].as_i64().unwrap() > 0);
        }
    }

    let (status, reply) = request(
        &app,
        "POST",
        &download_path(&files[2]),
        Some(json!({"intent":"stopped"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    let id = reply["data"]["id"].as_str().unwrap().parse().unwrap();
    let job = store.download_job(id).unwrap().unwrap();
    let identity = store
        .download_job_aich_identity(job.token)
        .unwrap()
        .unwrap();
    assert_eq!(identity.root, None);
    assert_eq!(identity.origin, None);
}

#[tokio::test]
async fn search_result_download_accepts_stopped_intent() {
    const DISPLAY_NAME: &str = "A&eacute;.iso";
    let core = test_search_core(&[IndexedFile {
        ed2k_hash: "00112233445566778899aabbccddeeff".to_string(),
        name: "A&amp;amp;eacute;.iso".to_string(),
        size_bytes: 42,
        content_type: "iso".to_string(),
        availability_score: 2,
    }]);
    let observed_search_id = core
        .search_headers_page(None, 1)
        .await
        .unwrap()
        .value()
        .items[0]
        .id
        .to_string();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/searches/{observed_search_id}/results"))
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    let search_id = &observed_search_id;
    let result_id = value["data"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(value["data"][0]["displayName"], DISPLAY_NAME);
    assert_eq!(value["data"][0]["local"]["downloadId"], Value::Null);
    assert_eq!(value["data"][0]["local"]["inLibrary"], false);
    assert_eq!(value["data"][0]["local"]["onDisk"], false);

    let download_uri = format!("/api/v1/searches/{search_id}/results/{result_id}/download");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(download_uri)
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"intent":"stopped"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response.headers()["location"].clone();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert!(value["data"]["id"].is_string());
    assert_eq!(value["data"]["intent"], "stopped");
    assert_eq!(value["data"]["name"], DISPLAY_NAME);
    assert_eq!(value["data"]["hash"], "00112233445566778899aabbccddeeff");
    let id = value["data"]["id"].as_str().unwrap();
    assert_eq!(
        location.to_str().unwrap(),
        format!("/api/v1/downloads/{id}")
    );
    for (uri, field) in [
        (location.to_str().unwrap(), "name"),
        (
            "/api/v1/library/files/00112233445566778899aabbccddeeff",
            "displayName",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(uri)
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["data"][field], DISPLAY_NAME);
    }
    let result_uri = format!("/api/v1/searches/{search_id}/results/{result_id}");
    for cancelled in [false, true] {
        if cancelled {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/downloads/remove")
                        .header("X-API-Key", "secret")
                        .header("Content-Type", "application/json")
                        .body(Body::from(
                            serde_json::json!({"ids": [id], "deleteData": false}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::MULTI_STATUS);
        }
        let response = app
            .clone()
            .oneshot(
                Request::get(result_uri.as_str())
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        let local = &value["data"]["local"];
        assert_eq!(local["inLibrary"], true);
        assert_eq!(local["onDisk"], false);
        assert_eq!(local["lastCompletedAt"], Value::Null);
        if cancelled {
            assert_eq!(local["downloadId"], Value::Null);
            assert_eq!(local["lastCancellation"]["downloadId"], id);
            assert!(local["lastCancellation"]["cancelledAt"].as_i64().unwrap() > 0);
        } else {
            assert_eq!(local["downloadId"], id);
            assert_eq!(local["lastCancellation"], Value::Null);
        }
    }
}

#[tokio::test]
async fn kad_import_frontdoor_reports_closed_persistence() {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    core.drain_persistence().await.unwrap();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/kad/operations/import-nodes-url")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"url":"http://127.0.0.1:1/nodes.dat"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["code"], "PERSISTENCE_CLOSING");
}

#[tokio::test]
async fn server_connect_frontdoors_report_closed_persistence() {
    let root = unique_test_dir("server-persistence-fault");
    let mut network = test_network_config(&root);
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.p2p_bind_ip = None;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.nat_config.enabled = false;
    let core = Arc::new(
        EmulebbCore::new_with_network(
            "test",
            FileIndex::in_memory().unwrap(),
            &root,
            Some(network),
        )
        .unwrap(),
    );
    core.create_server_resource(&emulebb_metadata::MetadataServerCreate {
        address: "127.0.0.1".into(),
        port: 1,
        priority: "normal".into(),
        static_server: false,
        enabled: true,
    })
    .await
    .unwrap();
    core.drain_persistence().await.unwrap();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    for (uri, body) in [
        ("/api/v1/servers/operations/connect", ""),
        ("/api/v1/servers/1/operations/connect", ""),
        ("/api/v1/servers", r#"{"address":"127.0.0.2","port":1}"#),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("X-API-Key", "secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"]["code"], "PERSISTENCE_CLOSING", "{uri}");
    }
}

#[tokio::test]
async fn kad_stop_frontdoor_reports_closed_persistence() {
    let root = unique_test_dir("kad-stop-persistence-fault");
    let mut network = test_network_config(&root);
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.p2p_bind_ip = None;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.nat_config.enabled = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    let core = Arc::new(
        EmulebbCore::new_with_network(
            "test",
            FileIndex::in_memory().unwrap(),
            &root,
            Some(network),
        )
        .unwrap(),
    );
    core.connect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
    let app = router(
        Arc::clone(&core),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/kad/operations/stop")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["code"], "PERSISTENCE_CLOSING");
    core.disconnect_ed2k_after_persistence().await.unwrap();
}

#[tokio::test]
async fn search_mutations_report_closed_admission_and_preserve_sessions() {
    let root = unique_test_dir("search-closed-admission");
    let index = FileIndex::open(root.join("metadata.sqlite")).unwrap();
    let metadata = index.metadata_store();
    let core = Arc::new(
        EmulebbCore::new_with_network("test", index, &root, Some(test_network_config(&root)))
            .unwrap(),
    );
    let id = core
        .create_search(
            serde_json::from_value(json!({"query":"preserved session", "method":"server"}))
                .unwrap(),
        )
        .await
        .unwrap()
        .id;
    core.drain_persistence().await.unwrap();
    let app = router(
        Arc::clone(&core),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    for uri in [
        format!("/api/v1/searches/{id}"),
        "/api/v1/searches?confirm=true".into(),
    ] {
        let (status, body) = request(&app, "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"]["code"], "PERSISTENCE_CLOSING");
        assert!(
            metadata
                .search_header(id.parse().unwrap())
                .unwrap()
                .is_some()
        );
    }
    let (status, body) = request(
        &app,
        "POST",
        "/api/v1/searches",
        Some(json!({
            "query": "closed admission", "method": "server",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "PERSISTENCE_CLOSING");
    assert_eq!(
        metadata.search_headers_page(None, 10).unwrap().items.len(),
        1
    );
}

#[tokio::test]
async fn search_creation_returns_committed_metadata_and_its_location() {
    let app = test_search_router();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/searches")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"query":"sample query","method":"automatic"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response.headers()["Location"].to_str().unwrap().to_owned();
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(
        location,
        format!("/api/v1/searches/{}", body["data"]["id"].as_str().unwrap())
    );
    assert_eq!(body["data"]["resultCount"], 0);
    assert!(body["data"]["createdAt"].is_number());
    let (status, metadata) = request(&app, "GET", &location, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(metadata["data"]["id"], body["data"]["id"]);
    for row in [&body["data"], &metadata["data"]] {
        assert_eq!(row["progress"]["observedCandidates"], 0);
        assert_eq!(row["progress"]["locallyFilteredCandidates"], 0);
    }
}

#[tokio::test]
async fn stop_search_preserves_collected_results_and_returns_no_content() {
    let core = test_search_core(&[]);
    let created = core
        .create_search(
            serde_json::from_value(json!({"query":"stop proof", "method":"server"})).unwrap(),
        )
        .await
        .unwrap();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let path = format!("/api/v1/searches/{}/stop", created.id);
    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(
                Request::post(&path)
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .is_empty()
        );
    }
    let (_, metadata) = request(
        &app,
        "GET",
        &format!("/api/v1/searches/{}", created.id),
        None,
    )
    .await;
    assert_eq!(metadata["data"]["status"], "stopped");
    assert_eq!(metadata["data"]["resultCount"], 0);
    let progress = &metadata["data"]["progress"];
    assert_eq!(progress["phase"], "stopped");
    assert_eq!(progress["observedCandidates"], 0);
    assert_eq!(progress["locallyFilteredCandidates"], 0);
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/searches/9223372036854775807/stop",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn linked_creation_uses_supplied_criteria_and_unlinks_without_deleting_children() {
    let core = test_search_core(&[IndexedFile {
        ed2k_hash: "11".repeat(16),
        name: "Parent.bin".into(),
        size_bytes: 42,
        content_type: "pro".into(),
        availability_score: 1,
    }]);
    let parent = core
        .search_headers_page(None, 1)
        .await
        .unwrap()
        .value()
        .items[0]
        .id
        .to_string();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, created) = request(
        &app,
        "POST",
        "/api/v1/searches",
        Some(json!({"parentSearchId":parent,"query":"edited child", "method":"server"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let child = created["data"]["id"].as_str().unwrap();
    assert_eq!(created["data"]["parentSearchId"], parent);
    assert_eq!(created["data"]["query"], "edited child");
    assert_eq!(created["data"]["resultCount"], 0);
    assert_eq!(
        request(&app, "DELETE", &format!("/api/v1/searches/{parent}"), None)
            .await
            .0,
        StatusCode::OK
    );
    let (status, metadata) = request(&app, "GET", &format!("/api/v1/searches/{child}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(metadata["data"]["parentSearchId"].is_null());
    assert_eq!(metadata["data"]["query"], "edited child");
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/searches",
            Some(json!({"parentSearchId":parent,"query":"missing parent", "method":"server"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    for invalid in [
        json!(1),
        json!("0"),
        json!("01"),
        json!("9223372036854775808"),
    ] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/api/v1/searches",
                Some(json!({"parentSearchId":invalid,"query":"invalid parent", "method":"server"}))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
}
