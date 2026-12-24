use crate::rest_test_support::*;

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    body.map(|value| value.to_string()).unwrap_or_default(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, value)
}

#[tokio::test]
async fn category_write_checks_resolved_native_path_bytes_and_preserves_clearing() {
    use emulebb_metadata::NativePath;
    use std::path::{MAIN_SEPARATOR_STR, Path};

    let profile = unique_test_dir("category-path-limit");
    let index = FileIndex::in_memory().unwrap();
    let metadata = index.metadata_store();
    let core = Arc::new(EmulebbCore::new("test", index, profile.join("transfers")).unwrap());
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, _, created) = request(
        &app,
        "POST",
        "/api/v1/categories",
        Some(json!({"name": "Media", "tempDir": "scratch"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["data"]["tempDir"], json!(profile.join("scratch")));

    let units = NativePath::STORAGE_BYTE_LIMIT / if cfg!(windows) { 2 } else { 1 };
    let component = format!("{}{MAIN_SEPARATOR_STR}", "a".repeat(199));
    let relative = component.repeat(units / 200) + &"a".repeat(units % 200);
    assert!(NativePath::fits_storage_byte_limit(Path::new(&relative)));
    assert!(!NativePath::fits_storage_byte_limit(
        &profile.join(&relative)
    ));
    for (method, uri, body) in [
        (
            "POST",
            "/api/v1/categories",
            json!({"name": "Rejected", "tempDir": relative}),
        ),
        (
            "PATCH",
            "/api/v1/categories/Media",
            json!({"destinationDir": relative, "tempDir": null}),
        ),
    ] {
        assert_invalid_json_response(
            app.clone(),
            method,
            uri,
            body.to_string(),
            "category path exceeds 65536 native bytes",
        )
        .await;
    }
    let categories = metadata.load_categories().unwrap();
    assert_eq!(categories.len(), 1);
    assert_eq!(
        categories[0].temp_dir.as_deref(),
        profile.join("scratch").to_str()
    );
    assert!(categories[0].destination_dir.is_none());

    let (status, _, patched) = request(
        &app,
        "PATCH",
        "/api/v1/categories/Media",
        Some(json!({"tempDir": null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(patched["data"]["tempDir"].is_null());
    assert!(metadata.load_categories().unwrap()[0].temp_dir.is_none());
}

#[tokio::test]
async fn storage_view_reports_a_typed_error_when_its_inventory_exceeds_the_budget() {
    let root = unique_test_dir("storage-inventory-limit");
    let index = FileIndex::in_memory().unwrap();
    let component = "x".repeat(200);
    let mut base = root.clone();
    for _ in 0..128 {
        base.push(&component);
    }
    let metadata = index.metadata_store();
    for number in 0..24 {
        let path = base.join(format!("temp-{number}"));
        assert!(emulebb_metadata::NativePath::fits_storage_byte_limit(&path));
        metadata
            .create_category(
                &format!("Media-{number}"),
                path.to_str(),
                None,
                "",
                &root.join("incoming"),
            )
            .unwrap();
    }
    let core = Arc::new(EmulebbCore::new("test", index, root).unwrap());
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, _, body) = request(&app, "GET", "/api/v1/storage", None).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["error"]["code"], "PERSISTENCE_TOO_LARGE");
}

#[tokio::test]
async fn storage_view_retains_response_bytes_until_the_last_transport_slice_is_dropped() {
    use emulebb_ed2k::ed2k_transfer::TransferPersistenceLimits;
    use emulebb_metadata::MetadataStore;
    use http_body_util::BodyExt;

    let root = unique_test_dir("storage-response-admission");
    let core = Arc::new(EmulebbCore::new("test", FileIndex::in_memory().unwrap(), root).unwrap());
    let app = router(
        Arc::clone(&core),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/storage")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let frame = response.into_body().frame().await.unwrap().unwrap();
    let bytes = frame.into_data().unwrap();
    let transport_slice = bytes.slice(..1);
    drop(bytes);

    // The isolated Core uses Native's default budget. Leave room for the
    // retained inventory itself, with all remaining bytes under test pressure.
    let pressure = TransferPersistenceLimits::default().transient_bytes()
        - MetadataStore::STORAGE_INVENTORY_BYTES;
    let input = core.storage_paths().await.unwrap().retained;
    let error = input.try_project(pressure, |_| Ok(())).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<emulebb_core::LocalMutationError>(),
        Some(emulebb_core::LocalMutationError::Busy)
    ));
    drop(transport_slice);

    let input = core.storage_paths().await.unwrap().retained;
    let held = input.try_project(pressure, |_| Ok(())).unwrap();
    let (status, headers, value) = request(&app, "GET", "/api/v1/storage", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
    assert_eq!(value["error"]["code"], "PERSISTENCE_BUSY");
    assert_eq!(headers["retry-after"], "1");
    drop(held);
    let (status, headers, _) = request(&app, "GET", "/api/v1/storage", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("retry-after"));
}

#[tokio::test]
async fn storage_view_reports_each_configured_root_with_all_its_roles() {
    let fixture = unique_test_dir("storage-capacity");
    let profile = fixture.join("profile");
    let temp = fixture.join("temp");
    let incoming = fixture.join("incoming");
    let shared = fixture.join("library");
    let web = fixture.join("web");
    let old_category_temp = fixture.join("old-category-temp");
    let old_category_incoming = fixture.join("old-category-incoming");
    for directory in [
        &profile,
        &temp,
        &incoming,
        &shared,
        &web,
        &old_category_temp,
        &old_category_incoming,
    ] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let index = FileIndex::in_memory().unwrap();
    let metadata = index.metadata_store();
    let core = Arc::new(
        EmulebbCore::new_with_network("test", index, &temp, None)
            .unwrap()
            .with_profile_dir(profile.clone())
            .with_incoming_dir(incoming.clone()),
    );
    let app = router(
        Arc::clone(&core),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: Some(web.clone()),
        },
    );
    let (status, _, _) = request(
        &app,
        "POST",
        "/api/v1/library/roots",
        Some(json!({"path": shared})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _) = request(
        &app,
        "POST",
        "/api/v1/categories",
        Some(json!({
            "name": "TV", "tempDir": old_category_temp, "destinationDir": old_category_incoming,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let category = core.category_by_name("TV").await.unwrap().unwrap();
    let admitted = metadata
        .admit_download_job(&emulebb_metadata::DownloadJobRequest {
            file_hash: "31".repeat(16),
            display_name: "Sample.bin".into(),
            expected_size_bytes: Some(8),
            category_id: Some(category.id),
            intent: emulebb_metadata::DownloadIntent::Started,
            piece_size: 9_728_000,
        })
        .unwrap();
    let allocated = metadata
        .start_download_job(admitted.job.token, &old_category_temp)
        .unwrap()
        .unwrap();
    let mut manifest = metadata
        .download_job_manifest(allocated.token.job_id)
        .unwrap()
        .unwrap();
    manifest.completed = true;
    manifest.md4_hashset_acquired = true;
    manifest.verified_ranges = vec![emulebb_metadata::MetadataTransferRange { start: 0, end: 8 }];
    metadata.upsert_transfer_manifest(&manifest).unwrap();
    let attempt_id = uuid::Uuid::new_v4();
    let attempt = metadata
        .begin_transfer_delivery_attempt(
            allocated.token,
            attempt_id,
            &old_category_incoming.join("Sample.bin"),
            &old_category_incoming.join(format!(".emulebb-delivery-{attempt_id}.tmp")),
            &incoming,
        )
        .unwrap();
    assert!(metadata.stop_download_job(allocated.token).unwrap());
    assert_eq!(
        request(
            &app,
            "PATCH",
            "/api/v1/categories/TV",
            Some(json!({"tempDir": temp, "destinationDir": shared}))
        )
        .await
        .0,
        StatusCode::OK
    );

    let unauthorized = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/storage")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        request(&app, "GET", "/api/v1/storage?path=unexpected", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let (status, _, value) = request(&app, "GET", "/api/v1/storage", None).await;
    assert_eq!(status, StatusCode::OK);
    let locations = value["data"]["locations"].as_array().unwrap();
    for (path, kinds) in [
        (&profile, &["profile"][..]),
        (&temp, &["temp", "categoryTemp"]),
        (&old_category_temp, &["temp"]),
        (&old_category_incoming, &["incoming"]),
        (&incoming, &["incoming"]),
        (&shared, &["shared", "categoryIncoming"]),
        (&web, &["webUi"]),
    ] {
        let path = emulebb_core::normal_path_display(path);
        let matches: Vec<_> = locations
            .iter()
            .filter(|row| row["displayPath"] == path)
            .collect();
        assert_eq!(matches.len(), 1, "{path}");
        let entry = matches[0];
        let exact = std::path::Path::new(entry["path"].as_str().unwrap());
        assert!(exact.is_absolute());
        assert_eq!(emulebb_core::normal_path_display(exact), path);
        let total = entry["totalBytes"].as_u64().unwrap();
        assert!(total > 0);
        assert!(entry["availableBytes"].as_u64().unwrap() <= total);
        for kind in kinds {
            let role = entry["roles"]
                .as_array()
                .unwrap()
                .iter()
                .find(|role| role["kind"] == *kind)
                .unwrap();
            if kind.starts_with("category") {
                assert_eq!(role["name"], "TV");
            }
        }
    }
    let old_path = emulebb_core::normal_path_display(&old_category_temp);
    let retained = locations
        .iter()
        .find(|row| row["displayPath"] == old_path)
        .unwrap();
    assert_eq!(retained["roles"], json!([{"kind": "temp"}]));
    let old_destination = emulebb_core::normal_path_display(&old_category_incoming);
    let retained = locations
        .iter()
        .find(|row| row["displayPath"] == old_destination)
        .unwrap();
    assert_eq!(retained["roles"], json!([{"kind": "incoming"}]));

    assert!(
        metadata
            .remove_download_job(allocated.token.job_id)
            .unwrap()
    );
    assert!(
        metadata
            .finalize_transfer_retirement(allocated.token.job_id)
            .unwrap()
    );
    let (status, _, value) = request(&app, "GET", "/api/v1/storage", None).await;
    assert_eq!(status, StatusCode::OK);
    let locations = value["data"]["locations"].as_array().unwrap();
    assert!(!locations.iter().any(|row| row["displayPath"] == old_path));
    assert!(
        locations
            .iter()
            .any(|row| row["displayPath"] == old_destination)
    );

    let cleanup = metadata
        .removed_download_cleanup_snapshot(allocated.token.job_id)
        .unwrap()
        .unwrap();
    assert!(
        metadata
            .settle_recovered_delivery_attempt(cleanup.token, &attempt)
            .unwrap()
    );
    let (status, _, value) = request(&app, "GET", "/api/v1/storage", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !value["data"]["locations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["displayPath"] == old_destination)
    );
}

#[tokio::test]
async fn root_resources_preserve_identity_ownership_and_independent_watch_policy() {
    let temp = unique_test_dir("library-root-resources");
    let incoming = temp.join("incoming");
    let parent = temp.join("library");
    let child = parent.join("rare");
    let sibling = temp.join("library-other");
    for path in [&incoming, &child, &sibling] {
        std::fs::create_dir_all(path).unwrap();
    }
    let payload = child.join("sample.bin");
    std::fs::write(&payload, b"preserved root payload").unwrap();
    let core = Arc::new(
        EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap())
            .unwrap()
            .with_incoming_dir(incoming),
    );
    let app = router(
        core.clone(),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let (status, headers, created) = request(
        &app,
        "POST",
        "/api/v1/library/roots",
        Some(json!({"path":child})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["data"]["id"].as_str().unwrap().to_owned();
    assert_eq!(headers["location"], format!("/api/v1/library/roots/{id}"));
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(created["data"]["watchEnabled"], false);
    assert_eq!(created["data"]["scanRequired"], false);
    assert_eq!(created["data"]["managed"], false);
    for path in [&child, &parent] {
        let (status, _, value) = request(
            &app,
            "POST",
            "/api/v1/library/roots",
            Some(json!({"path":path,"watchEnabled":true})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(value["error"]["code"], "ROOT_CONFLICT");
    }
    let (status, _, second) = request(
        &app,
        "POST",
        "/api/v1/library/roots",
        Some(json!({"path":sibling,"watchEnabled":true})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(second["data"]["watchEnabled"], true);
    let uri = format!("/api/v1/library/roots/{id}");
    let (status, headers, value) =
        request(&app, "PATCH", &uri, Some(json!({"watchEnabled":true}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(value["data"]["id"], id);
    assert_eq!(value["data"]["path"], created["data"]["path"]);
    assert_eq!(value["data"]["watchEnabled"], true);

    let mut cursor = None;
    let mut roots = Vec::new();
    for _ in 0..4 {
        let path = cursor.as_ref().map_or_else(
            || "/api/v1/library/roots?limit=1".to_owned(),
            |cursor| format!("/api/v1/library/roots?limit=1&cursor={cursor}"),
        );
        let (status, _, value) = request(&app, "GET", &path, None).await;
        assert_eq!(status, StatusCode::OK);
        let rows = value["data"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        roots.push(rows[0].clone());
        cursor = value["meta"]["nextCursor"].as_str().map(str::to_owned);
        assert_eq!(value["meta"]["hasMore"], cursor.is_some());
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(roots.len(), 3);
    let managed_id = roots.iter().find(|root| root["managed"] == true).unwrap()["id"]
        .as_str()
        .unwrap();
    let managed_uri = format!("/api/v1/library/roots/{managed_id}");
    assert_eq!(
        request(
            &app,
            "PATCH",
            &managed_uri,
            Some(json!({"watchEnabled":true}))
        )
        .await
        .0,
        StatusCode::OK
    );
    let (status, _, value) = request(&app, "DELETE", &managed_uri, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "ROOT_MANAGED");
    let (status, _, value) = request(&app, "DELETE", &uri, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(value.is_null());
    assert_eq!(std::fs::read(&payload).unwrap(), b"preserved root payload");
    assert_eq!(
        request(&app, "GET", &uri, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, _, replacement) = request(
        &app,
        "POST",
        "/api/v1/library/roots",
        Some(json!({"path":child})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(
        replacement["data"]["id"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            > id.parse::<i64>().unwrap()
    );
    assert_eq!(
        request(&app, "PATCH", &uri, Some(json!({"watchEnabled":true})))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    for path in [
        "/api/v1/library/roots/01",
        "/api/v1/library/roots?limit=101",
        "/api/v1/library/roots?cursor=invalid",
    ] {
        assert_eq!(
            request(&app, "GET", path, None).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let (status, headers, scan) = request(&app, "POST", "/api/v1/library/scan", None).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(headers["location"], "/api/v1/library/scan");
    assert!(scan["data"]["hashingCount"].is_number());
    assert!(scan["data"]["reloadProgress"].is_object());
    assert_eq!(
        request(&app, "GET", "/api/v1/library/scan", None).await.0,
        StatusCode::OK
    );
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir_all(temp).unwrap();
}
