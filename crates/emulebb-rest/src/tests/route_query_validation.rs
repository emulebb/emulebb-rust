use crate::rest_test_support::*;

#[tokio::test]
async fn known_peer_cursor_keeps_id_order_and_normalizes_the_filter() {
    let index = FileIndex::in_memory().unwrap();
    let metadata = index.metadata_store();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let hash = [0xab; 16];
    let remember = |hash, port, at| {
        metadata
            .observe_browse_peer(
                hash,
                std::net::SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), port),
                true,
                at,
            )
            .unwrap()
    };
    let first = remember(hash, 4661, now);
    let second = remember(hash, 4662, now);
    remember([1; 16], 4663, now);
    let app = router(
        Arc::new(EmulebbCore::new_in_memory("test", index).unwrap()),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (_, page) = request(
        &app,
        "GET",
        &format!("/api/v1/peers?limit=1&userHash={}", hex::encode_upper(hash)),
        None,
    )
    .await;
    assert_eq!(page["data"][0]["id"], second.to_string());
    assert_eq!(page["meta"]["hasMore"], true);
    let cursor = page["meta"]["nextCursor"].as_str().unwrap();
    assert_eq!(remember(hash, 4661, now + 1), first);
    remember(hash, 4664, now + 2);
    let (_, continued) = request(
        &app,
        "GET",
        &format!(
            "/api/v1/peers?limit=1&userHash={}&cursor={cursor}",
            hex::encode(hash)
        ),
        None,
    )
    .await;
    assert_eq!(continued["data"][0]["id"], first.to_string());
    assert_eq!(continued["meta"]["nextCursor"], Value::Null);
    assert_eq!(continued["meta"]["hasMore"], false);
    assert_eq!(
        request(&app, "GET", &format!("/api/v1/peers?cursor={cursor}"), None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let browse = format!("/api/v1/peers/{second}/browse-snapshot");
    assert_eq!(
        request(&app, "GET", &format!("{browse}?offset=100000"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, error) = request(&app, "GET", &format!("{browse}?offset=100001"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"]["details"]["constraint"], "0..100000");
}

async fn query_error_value(uri: &str) -> (StatusCode, Value) {
    let response = test_router()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn pagination_rejects_out_of_range_bounds_with_details() {
    let (status, value) = query_error_value("/api/v1/kad/nodes?limit=5000").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
    assert_eq!(value["error"]["message"], "limit is out of range");
    assert_eq!(value["error"]["details"]["field"], "limit");
    assert_eq!(value["error"]["details"]["constraint"], "1..1000");

    let (status, value) = query_error_value("/api/v1/kad/nodes?limit=0").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["message"], "limit is out of range");
    assert_eq!(value["error"]["details"]["constraint"], "1..1000");

    let (status, value) = query_error_value("/api/v1/kad/nodes?limit=-1").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        value["error"]["message"],
        "limit must be an unsigned number"
    );
    assert_eq!(value["error"]["details"], json!({}));

    let (status, value) = query_error_value("/api/v1/kad/nodes?limit=abc").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        value["error"]["message"],
        "limit must be an unsigned number"
    );

    let (status, value) = query_error_value("/api/v1/kad/nodes?offset=2147483648").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["message"], "offset is out of range");
    assert_eq!(value["error"]["details"]["field"], "offset");
    assert_eq!(value["error"]["details"]["constraint"], "0..2147483647");

    let (status, value) = query_error_value("/api/v1/kad/nodes?offset=-1").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        value["error"]["message"],
        "offset must be an unsigned number"
    );

    let response = test_router()
        .oneshot(
            Request::builder()
                .uri("/api/v1/kad/nodes?limit=10&offset=5")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn search_result_sort_query_is_strict() {
    for (uri, expected_message) in [
        (
            "/api/v1/searches/1/results?sort=invalid",
            "sort must be one of displayName, sizeBytes, sources, completeSources, rating, fileType, artist, album, title, lengthSeconds, bitrateKbps, codec",
        ),
        (
            "/api/v1/searches/1/results?sort=sources&order=descending",
            "order must be one of asc, desc",
        ),
    ] {
        let (status, value) = query_error_value(uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(value["error"]["message"], expected_message);
    }

    for sort in [
        "fileType",
        "artist",
        "album",
        "title",
        "lengthSeconds",
        "bitrateKbps",
        "codec",
    ] {
        let (status, value) =
            query_error_value(&format!("/api/v1/searches/1/results?sort={sort}&order=asc")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{sort}: {value}");
    }
}

#[tokio::test]
async fn all_limited_routes_reject_out_of_range_limit_with_canonical_bounds() {
    for (uri, bounds) in [
        ("/api/v1/snapshot?limit=0", "1..1000"),
        ("/api/v1/logs?limit=5000", "1..1000"),
        ("/api/v1/library/files?limit=0", "1..200"),
        ("/api/v1/upload-queue?limit=5000", "1..1000"),
        ("/api/v1/kad/nodes?limit=0", "1..1000"),
    ] {
        let (status, value) = query_error_value(uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
        assert_eq!(value["error"]["message"], "limit is out of range");
        assert_eq!(value["error"]["details"]["field"], "limit");
        assert_eq!(value["error"]["details"]["constraint"], bounds);
    }
}

#[tokio::test]
async fn library_filename_search_requires_three_characters() {
    for query in ["", "ab", "%C3%A9%F0%9F%99%82", "%C4%B0A"] {
        let (status, value) = query_error_value(&format!("/api/v1/library/files?q={query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
        assert_eq!(
            value["error"]["message"],
            "q must contain at least 3 characters"
        );
    }
}

#[tokio::test]
async fn downloads_category_query_uses_name_validation() {
    let cases = [
        (
            "/api/v1/downloads?category=-invalid",
            "category must be a valid category name",
        ),
        (
            "/api/v1/downloads?category=invalid_name",
            "category must be a valid category name",
        ),
        (
            "/api/v1/downloads?category=invalid.name",
            "category must be a valid category name",
        ),
    ];
    for (uri, expected_message) in cases {
        let (status, value) = query_error_value(uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
        assert_eq!(value["error"]["message"], expected_message);
    }

    let response = test_router()
        .oneshot(
            Request::builder()
                .uri("/api/v1/downloads?category=Media")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn destructive_query_confirmations_use_canonical_validation() {
    let cases = [
        ("DELETE", "/api/v1/searches"),
        ("DELETE", "/api/v1/searches?confirm=false"),
    ];

    for (method, uri) in cases {
        let response = test_router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method} {uri}");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
        assert_eq!(value["error"]["message"], "confirm must be true");
    }
}
