use crate::rest_test_support::*;
use futures_util::StreamExt;

#[tokio::test]
async fn stream_baseline_precedes_identity_only_create_and_remove_notifications() {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/events")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut stream = response.into_body().into_data_stream();
    let baseline = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8(baseline.to_vec()).unwrap();
    let baseline: Value = serde_json::from_str(
        text.lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(baseline["type"], "sync.reset");
    assert_eq!(baseline["reason"], "initial");
    let epoch = baseline["epoch"].as_str().unwrap();
    create(&app, 0x71, None, "stopped").await;
    let changed = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8(changed.to_vec()).unwrap();
    let changed: Value = serde_json::from_str(
        text.lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        changed,
        json!({"type":"download.changed","id":1,"epoch":epoch,"downloadId":"1"})
    );
    assert!(text.contains(&format!("id: {epoch}:1")));
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/downloads/remove",
        Some(json!({"ids":["1"],"deleteData":false})),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    let removed = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8(removed.to_vec()).unwrap();
    let removed: Value = serde_json::from_str(
        text.lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        removed,
        json!({"type":"download.removed","id":2,"epoch":epoch,"downloadId":"1"})
    );
}

#[tokio::test]
async fn stalled_authenticated_bodies_and_observers_leave_download_commands_responsive() {
    use crate::request_body_policy::MAX_API_REQUEST_BODY_BYTES;
    use axum::body::Bytes;
    use emulebb_ed2k::ed2k_transfer::TransferPersistenceLimits;
    use futures_util::stream;
    use std::{convert::Infallible, sync::Weak, time::Duration};
    use tokio::time::{Instant, timeout_at};

    const READS: usize = 4;
    const PREFIX: usize = MAX_API_REQUEST_BODY_BYTES - 1;
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let app = router(
        core.clone(),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let subscribe = async |cursor: Option<&str>| {
        let mut request = Request::get("/api/v1/events").header("X-API-Key", "secret");
        if let Some(id) = cursor {
            request = request.header("Last-Event-ID", id);
        }
        let request = request.body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut stream = response.into_body().into_data_stream();
        let frame = timeout_at(deadline, stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        (stream, String::from_utf8(frame.to_vec()).unwrap())
    };
    let (observer, initial) = subscribe(None).await;
    let cursor = initial
        .lines()
        .find_map(|s| s.strip_prefix("id: "))
        .unwrap();

    // Take a weak reference only when middleware pulls each distinct body.
    // Never send EOF. The partial requests must not own a handler or a writer.
    let body_deadline = crate::RemoteBodyDeadline(deadline + Duration::from_secs(30));
    let mut reads = tokio::task::JoinSet::new();
    let mut owners = Vec::new();
    for _ in 0..READS {
        let (started, pulled) = tokio::sync::oneshot::channel();
        let prefix = stream::once(async move {
            let bytes = Arc::<[u8]>::from(vec![b' '; PREFIX]);
            started.send(Arc::downgrade(&bytes)).unwrap();
            Ok::<_, Infallible>(Bytes::from_owner(bytes))
        });
        let request = Request::post("/api/v1/downloads")
            .header("X-API-Key", "secret")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(body_deadline)
            .body(Body::from_stream(prefix.chain(stream::pending())))
            .unwrap();
        reads.spawn(app.clone().oneshot(request));
        owners.push(timeout_at(deadline, pulled).await.unwrap().unwrap());
    }
    let buffered = || {
        owners
            .iter()
            .filter_map(Weak::upgrade)
            .map(|bytes| bytes.len())
            .sum::<usize>()
    };
    assert_eq!(buffered(), READS * PREFIX);

    let browse = request_response(&app, "GET", "/api/v1/downloads", None);
    let response = timeout_at(deadline, browse).await.expect("operator list");
    assert_eq!(response.status(), StatusCode::OK);
    let mut pages = response.into_body().into_data_stream();
    let page = pages.next().await.unwrap().unwrap();
    drop(pages);
    // A zero-byte projection leaves only the wire backing charged against
    // the isolated transfer budget. Probe both sides of its exact boundary.
    let reserve = async |bytes| {
        let counts = core.download_counts().await.unwrap();
        let probe = counts.try_project(0, |_| Ok(())).unwrap();
        probe.try_project(bytes, |_| Ok(()))
    };
    let limit = TransferPersistenceLimits::default().transient_bytes();
    reserve(limit - page.len()).await.unwrap();
    let error = reserve(limit - page.len() + 1).await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<emulebb_core::LocalMutationError>(),
        Some(emulebb_core::LocalMutationError::Busy)
    ));

    timeout_at(deadline, create(&app, 0x72, Some(16), "stopped"))
        .await
        .expect("operator create and detail read");
    let queued = core.download_event_diagnostics();
    assert_eq!(queued.subscriber_count, 1);
    assert_eq!(queued.queued_event_count, 1);
    assert_eq!(queued.latest_event_id, 1);
    assert_eq!(buffered(), READS * PREFIX);
    drop(page);
    reserve(limit).await.unwrap();
    drop(observer);
    assert_eq!(core.download_event_diagnostics().subscriber_count, 0);

    let (stream, text) = subscribe(Some(cursor)).await;
    let expected = format!("id: {}:{}", queued.epoch, queued.latest_event_id);
    assert!(text.lines().any(|line| line == expected));
    assert!(text.contains("event: sync.reset"));
    assert!(text.contains(r#""reason":"reconnect""#));
    drop(stream);
    assert_eq!(core.download_event_diagnostics().subscriber_count, 0);
    reads.shutdown().await;
    assert_eq!(buffered(), 0);
    assert_eq!(core.download_counts().await.unwrap().unfinished, 1);
}

async fn create(app: &Router, hash: u8, size: Option<u64>, intent: &str) -> Value {
    let response=request_response(app,"POST","/api/v1/downloads",Some(json!({
        "source":{"type":"content","hash":format!("{hash:02x}").repeat(16),"name":"Sample.bin","sizeBytes":size},"intent":intent
    }))).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        location,
        format!(
            "/api/v1/downloads/{}",
            value["data"]["id"].as_str().unwrap()
        )
    );
    assert_eq!(request(app, "GET", &location, None).await.0, StatusCode::OK);
    value["data"].clone()
}

#[tokio::test]
async fn waiting_detail_is_present_only_on_detail_and_only_queued_jobs_have_a_cause() {
    let app = test_router();
    for (hash, intent) in [(0x58, "started"), (0x59, "stopped")] {
        let job = create(&app, hash, Some(16), intent).await;
        assert!(job.get("waitingDetail").is_none());
        let uri = format!("/api/v1/downloads/{}", job["id"].as_str().unwrap());
        let (status, response) = request(&app, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        let detail = &response["data"];
        assert_eq!(detail["waitingReason"], job["waitingReason"]);
        let wait = detail.get("waitingDetail").unwrap();
        if intent == "started" {
            assert_eq!(detail["waitingReason"], "network");
            assert_eq!(
                *wait,
                json!({"code": "network-unavailable", "nextEligibleAt": null})
            );
        } else {
            assert_eq!(detail["state"], intent);
            assert!(wait.is_null());
        }
    }
}

#[tokio::test]
async fn download_stop_reports_committed_when_catalogue_publication_fails() {
    let root = unique_test_dir("committed-download-stop");
    let database = root.join("metadata.sqlite");
    let core = Arc::new(
        EmulebbCore::new(
            "test",
            FileIndex::open(&database).unwrap(),
            root.join("transfers"),
        )
        .unwrap(),
    );
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let created = create(&app, 0x73, Some(16), "started").await;
    let id = created["id"].as_str().unwrap();
    let sql = rusqlite::Connection::open(&database).unwrap();
    // Job reads and the STOP transaction do not need this table, but the
    // subsequent sharing-policy projection does.
    sql.execute_batch("ALTER TABLE library_files RENAME TO unavailable_library_files")
        .unwrap();
    let (status, reply) = request(
        &app,
        "POST",
        "/api/v1/downloads/stop",
        Some(json!({"ids":[id]})),
    )
    .await;
    let intent: String = sql
        .query_row(
            "SELECT intent FROM download_jobs WHERE id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    sql.execute_batch("ALTER TABLE unavailable_library_files RENAME TO library_files")
        .unwrap();

    assert_eq!(intent, "stopped");
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert_eq!(
        reply["data"],
        json!([{"id":id,"status":"failed","httpStatus":503,"error":{
            "code":"PERSISTENCE_COMMITTED",
            "message":"persistence committed but derived publication did not complete",
            "details":{"committed":true}
        }}])
    );
}

#[tokio::test]
async fn download_bulk_stop_ends_after_an_uncertain_commit() {
    let root = unique_test_dir("uncertain-download-stop");
    let database = root.join("metadata.sqlite");
    let core = Arc::new(
        EmulebbCore::new(
            "test",
            FileIndex::open(&database).unwrap(),
            root.join("transfers"),
        )
        .unwrap(),
    );
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let first = create(&app, 0x74, Some(16), "started").await;
    let second = create(&app, 0x75, Some(16), "started").await;
    let third = create(&app, 0x76, Some(16), "started").await;
    let ids = [&first, &second, &third].map(|job| job["id"].as_str().unwrap());
    let sql = rusqlite::Connection::open(&database).unwrap();
    sql.execute_batch(
        "CREATE TABLE fixture_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE fixture_child(id INTEGER REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER refuse_second_stop AFTER UPDATE OF intent ON download_jobs
         WHEN new.intent='stopped' AND new.id=(SELECT id FROM download_jobs ORDER BY id LIMIT 1 OFFSET 1)
         BEGIN INSERT INTO fixture_child VALUES(1); END;",
    )
    .unwrap();

    let (status, reply) = request(
        &app,
        "POST",
        "/api/v1/downloads/stop",
        Some(json!({"ids":ids})),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    let rows = reply["data"].as_array().unwrap();
    assert_eq!(rows.len(), ids.len());
    assert_eq!(
        rows[0],
        json!({"id":ids[0],"status":"accepted","httpStatus":202})
    );
    for (row, id, code) in [
        (&rows[1], ids[1], "PERSISTENCE_UNAVAILABLE"),
        (&rows[2], ids[2], "PERSISTENCE_CLOSING"),
    ] {
        assert_eq!(row["id"], id);
        assert_eq!(row["status"], "failed");
        assert_eq!(row["httpStatus"], 503);
        assert_eq!(row["error"]["code"], code);
        assert_eq!(row["error"]["details"], json!({}));
    }

    let (status, reply) = request(
        &app,
        "POST",
        "/api/v1/downloads/stop",
        Some(json!({"ids":[ids[2]]})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply["error"]["code"], "PERSISTENCE_UNAVAILABLE");
    for (id, expected) in ids.into_iter().zip(["stopped", "started", "started"]) {
        let intent: String = sql
            .query_row(
                "SELECT intent FROM download_jobs WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(intent, expected);
    }
}

#[tokio::test]
async fn download_action_delivers_the_maximum_batch_with_long_ids() {
    let app = test_router();
    let ids = (i64::MAX - 99..=i64::MAX)
        .rev()
        .map(|id| id.to_string())
        .collect::<Vec<_>>();
    let (status, reply) = request(
        &app,
        "POST",
        "/api/v1/downloads/verify",
        Some(json!({"ids":ids})),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert_eq!(reply["meta"], json!({"apiVersion":"v1"}));
    let results = reply["data"].as_array().unwrap();
    assert_eq!(results.len(), ids.len());
    for (row, id) in results.iter().zip(ids) {
        assert_eq!(row["id"], id);
        assert_eq!(row["status"], "failed");
        assert_eq!(
            row["httpStatus"], 404,
            "unexpected verification result: {row}"
        );
        assert_eq!(
            row["error"]["code"], "NOT_FOUND",
            "unexpected verification result: {row}"
        );
    }
}

#[tokio::test]
async fn category_delete_emits_one_bulk_reset_after_affected_downloads_are_visible() {
    let app = test_router();
    for name in ["Assigned", "Empty"] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/api/v1/categories",
                Some(json!({"name":name}))
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let mut paths = Vec::new();
    for hash in [0x65, 0x66] {
        let job = create(&app, hash, Some(16), "stopped").await;
        let path = format!("/api/v1/downloads/{}", job["id"].as_str().unwrap());
        assert_eq!(
            request(&app, "PATCH", &path, Some(json!({"category":"Assigned"})))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        let (_, detail) = request(&app, "GET", &path, None).await;
        assert_eq!(detail["data"]["category"], "Assigned");
        paths.push(path);
    }
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/events")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    let decode = |bytes: &[u8]| -> Value {
        serde_json::from_str(
            std::str::from_utf8(bytes)
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .unwrap(),
        )
        .unwrap()
    };
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let baseline = decode(&frame);
    let baseline_id = baseline["id"].as_u64().unwrap();
    assert_eq!(baseline["reason"], "initial");
    assert_eq!(
        request(
            &app,
            "PATCH",
            "/api/v1/categories/Assigned",
            Some(json!({"comment":""}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "DELETE", "/api/v1/categories/Missing", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "DELETE", "/api/v1/categories/Empty", None)
            .await
            .0,
        StatusCode::OK
    );
    let (_, status) = request(&app, "GET", "/api/v1/events/status", None).await;
    assert_eq!(status["data"]["latestEventId"], baseline_id);

    assert_eq!(
        request(&app, "DELETE", "/api/v1/categories/Assigned", None)
            .await
            .0,
        StatusCode::OK
    );
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        decode(&frame),
        json!({"type":"sync.reset","id":baseline_id + 1,"epoch":baseline["epoch"],"reason":"bulk-change"})
    );
    for path in paths {
        let (status, detail) = request(&app, "GET", &path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(detail["data"]["category"].is_null());
    }
    let (_, status) = request(&app, "GET", "/api/v1/events/status", None).await;
    assert_eq!(status["data"]["latestEventId"], baseline_id + 1);
}

#[tokio::test]
async fn peer_browse_download_cannot_supply_a_peer_or_reuse_an_expired_listing() {
    let app = test_router();
    let source = json!({
        "type":"peer-browse", "browseId":"1", "hash":"42".repeat(16),
        "name":"Second.bin", "sizeBytes":2048,
    });
    let (status, value) = request(
        &app,
        "POST",
        "/api/v1/downloads",
        Some(json!({"source":source})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"]["message"], "peer browse expired");
    for (key, invalid) in [
        ("endpoint", json!("127.0.0.1:4662")),
        ("userHash", json!("37".repeat(16))),
        ("browseId", json!(1)),
        ("browseId", json!("01")),
        ("browseId", json!("0")),
        ("sizeBytes", Value::Null),
    ] {
        let mut changed = source.clone();
        changed[key] = invalid;
        let (status, _) = request(
            &app,
            "POST",
            "/api/v1/downloads",
            Some(json!({"source":changed})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // Ordinary content remains independent of browsing.
    assert_eq!(create(&app, 0x42, Some(2048), "stopped").await["id"], "1");
}

#[tokio::test]
async fn creation_uses_durable_ids_and_preserves_active_duplicate_fields() {
    let app = test_router();
    let first = create(&app, 0x31, None, "stopped").await;
    assert_eq!(first["id"], "1");
    assert_eq!(first["sizeBytes"], Value::Null);
    assert_eq!(first["progress"], Value::Null);
    assert_eq!(first["intent"], "stopped");
    assert!(first["createdAt"].as_i64().unwrap() < 10_000_000_000);
    let duplicate=request_response(&app,"POST","/api/v1/downloads",Some(json!({
        "source":{"type":"content","hash":"31".repeat(16),"name":"Other.bin","sizeBytes":32},"intent":"started"
    }))).await;
    assert_eq!(duplicate.status(), StatusCode::OK);
    assert!(!duplicate.headers().contains_key("location"));
    let bytes = to_bytes(duplicate.into_body(), 4096).await.unwrap();
    let duplicate: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(duplicate["data"], first);
}

#[tokio::test]
async fn conflicting_size_returns_conflict_and_link_source_is_parsed_server_side() {
    let app = test_router();
    let first = create(&app, 0x32, Some(32), "stopped").await;
    let (status,value)=request(&app,"POST","/api/v1/downloads",Some(json!({"source":{"type":"content","hash":"32".repeat(16),"name":"Other.bin","sizeBytes":33}}))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert_eq!(value["error"]["code"], "DOWNLOAD_CONFLICT");
    let (status, value) = request(&app, "GET", "/api/v1/downloads/1", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["data"]["name"], first["name"]);
    let (status,value)=request(&app,"POST","/api/v1/downloads",Some(json!({"source":{"type":"ed2k-link","link":"ed2k://|file|Linked.bin|4096|33333333333333333333333333333333|/"},"intent":"stopped"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    assert_eq!(value["data"]["sizeBytes"], 4096);
    assert_eq!(value["data"]["name"], "Linked.bin");
}

#[tokio::test]
async fn blank_size_ed2k_link_queues_then_accepts_one_supported_size() {
    let app = test_router();
    let uri = "/api/v1/downloads";
    let hash = "35".repeat(16);
    let link = |size: &str| {
        json!({
            "source": {"type": "ed2k-link", "link": format!("ed2k://|file|Unknown.bin|{size}|{hash}|/")}
        })
    };
    let (status, created) = request(&app, "POST", uri, Some(link(""))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["data"]["sizeBytes"], Value::Null);
    assert_eq!(created["data"]["state"], "waiting-metadata");
    let job = format!("{uri}/{}", created["data"]["id"].as_str().unwrap());

    for size in [0, emulebb_metadata::ED2K_MAX_FILE_SIZE + 1] {
        let (status, result) = request(&app, "PATCH", &job, Some(json!({"sizeBytes": size}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{result}");
        let (status, result) = request(&app, "POST", uri, Some(link(&size.to_string()))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{result}");
    }
    let (status, result) = request(&app, "PATCH", &job, Some(json!({"sizeBytes": 8192}))).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{result}");
    let (status, result) = request(&app, "POST", uri, Some(link("8193"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{result}");
    let (status, result) = request(&app, "GET", &job, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["data"]["sizeBytes"], 8192);
}

#[tokio::test]
async fn maximum_download_size_appears_in_both_native_read_models() {
    let app = test_router();
    let size = emulebb_metadata::ED2K_MAX_FILE_SIZE;
    let created = create(&app, 0x34, Some(size), "stopped").await;
    let id = created["id"].as_str().unwrap();

    let (status, detail) = request(&app, "GET", &format!("/api/v1/downloads/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["data"]["sizeBytes"], size);
    assert_eq!(
        detail["data"]["delivery"],
        json!({"state":"pending","ownership":"none","path":null,"displayPath":null})
    );

    let (status, page) = request(&app, "GET", "/api/v1/downloads?view=all", None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["data"][0]["id"], id);
    assert_eq!(page["data"][0]["sizeBytes"], size);
}

#[tokio::test]
async fn link_contract_preserves_literal_names_and_rejects_empty_patch() {
    let app = test_router();
    let source = |scheme: &str, name: &str| {
        json!({"source":{"type":"ed2k-link",
        "link":format!("{scheme}://|file|{name}||{}|/", "36".repeat(16))}})
    };
    for bad_name in ["raw space", "%20", "%00"] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/api/v1/downloads",
                Some(source("ed2k", bad_name))
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    let (status, result) = request(
        &app,
        "POST",
        "/api/v1/downloads",
        Some(source("ED2K", "Literal%25C3%25A9.bin")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(result["data"]["name"], "Literal%C3%A9.bin");
    let path = format!(
        "/api/v1/downloads/{}",
        result["data"]["id"].as_str().unwrap()
    );
    assert_eq!(
        request(&app, "PATCH", &path, Some(json!({}))).await.0,
        StatusCode::BAD_REQUEST
    );
    let patched_name = "Changed%C3%A9.bin";
    assert_eq!(
        request(&app, "PATCH", &path, Some(json!({"name": patched_name})))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (_, updated) = request(&app, "GET", &path, None).await;
    assert_eq!(updated["data"]["name"], patched_name);
}

#[tokio::test]
async fn newest_id_pages_have_scoped_opaque_continuation_and_independent_evidence() {
    let app = test_router();
    for hash in 1..=5 {
        create(&app, hash, None, "stopped").await;
    }
    let (status, first) = request(&app, "GET", "/api/v1/downloads?limit=2", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["data"][0]["id"], "5");
    assert_eq!(first["data"][1]["id"], "4");
    assert_eq!(first["meta"]["hasMore"], true);
    let cursor = first["meta"]["nextCursor"].as_str().unwrap();
    let (status, second) = request(
        &app,
        "GET",
        &format!("/api/v1/downloads?limit=3&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        second["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["3", "2", "1"]
    );
    assert_eq!(second["meta"]["hasMore"], false);
    assert!(second["meta"]["nextCursor"].is_null());
    for path in [
        format!("/api/v1/downloads?view=completed&cursor={cursor}"),
        format!("/api/v1/downloads/1/sources?cursor={cursor}"),
    ] {
        assert_eq!(
            request(&app, "GET", &path, None).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    for resource in ["sources", "comments", "parts"] {
        let (status, value) = request(
            &app,
            "GET",
            &format!("/api/v1/downloads/1/{resource}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"], json!([]));
        assert_eq!(value["meta"]["hasMore"], false);
    }
}

#[tokio::test]
async fn guarded_rename_preserves_job_and_reloads_the_sanitized_delivery_name() {
    let app = test_router();
    let job = create(&app, 0x7a, Some(16), "stopped").await;
    assert!(job.get("nameEditable").is_none() && job.get("sanitizedName").is_none());
    let path = format!("/api/v1/downloads/{}", job["id"].as_str().unwrap());
    let (_, initial) = request(&app, "GET", &path, None).await;
    assert_eq!(initial["data"]["nameEditable"], true);
    assert_eq!(initial["data"]["sanitizedName"], "Sample.bin");
    for invalid in [
        json!({"expectedName":"Sample.bin"}),
        json!({"expectedName":null,"name":"Bad.bin"}),
        json!({"expectedName":123,"name":"Bad.bin"}),
        json!({"expectedName":"","name":"Bad.bin"}),
        json!({"expectedName":"x".repeat(65537),"name":"Bad.bin"}),
        json!({"expectedName":"Sample.bin","name":" "}),
        json!({"expectedName":"Sample.bin","name":"Bad.bin","category":null}),
        json!({"expectedName":"Sample.bin","name":"Bad.bin","sizeBytes":16}),
    ] {
        assert_eq!(
            request(&app, "PATCH", &path, Some(invalid)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let rename = json!({"name":"NUL.txt","expectedName":initial["data"]["name"]});
    assert_eq!(
        request(&app, "PATCH", &path, Some(rename)).await.0,
        StatusCode::NO_CONTENT
    );
    let (status, conflict) = request(
        &app,
        "PATCH",
        &path,
        Some(json!({"name":"Later.bin","expectedName":"Sample.bin"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"]["code"], "DOWNLOAD_CONFLICT");
    let (_, updated) = request(&app, "GET", &path, None).await;
    assert_eq!(updated["data"]["name"], "NUL.txt");
    assert_eq!(updated["data"]["sanitizedName"], "NUL_.txt");
    for field in [
        "id",
        "hash",
        "intent",
        "category",
        "sizeBytes",
        "delivery",
        "nameEditable",
    ] {
        assert_eq!(initial["data"][field], updated["data"][field], "{field}");
    }
}

#[tokio::test]
async fn combined_patch_returns_no_content_and_contradiction_is_atomic() {
    let app = test_router();
    create(&app, 0x34, None, "stopped").await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/categories",
            Some(json!({"name":"Movies"}))
        )
        .await
        .0,
        StatusCode::OK
    );
    let (status, value) = request(
        &app,
        "PATCH",
        "/api/v1/downloads/1",
        Some(json!({"name":"Updated.bin","category":"movies","sizeBytes":8192})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{value}");
    assert!(value.is_null());
    let (_, detail) = request(&app, "GET", "/api/v1/downloads/1", None).await;
    assert_eq!(detail["data"]["name"], "Updated.bin");
    assert_eq!(detail["data"]["category"], "Movies");
    assert_eq!(detail["data"]["sizeBytes"], 8192);
    assert!(detail["data"]["delivery"]["path"].is_null());
    let (status, _) = request(
        &app,
        "PATCH",
        "/api/v1/downloads/1",
        Some(json!({"name":"MustStayUnchanged.bin","sizeBytes":8193})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, detail) = request(&app, "GET", "/api/v1/downloads/1", None).await;
    assert_eq!(detail["data"]["name"], "Updated.bin");
    let (_, parts) = request(&app, "GET", "/api/v1/downloads/1/parts", None).await;
    assert_eq!(parts["data"][0]["start"], 0);
    assert_eq!(parts["data"][0]["end"], 8191);
    assert_eq!(parts["data"][0]["sizeBytes"], 8192);
    assert_eq!(parts["data"][0]["presentBytes"], 0);
    assert_eq!(parts["data"][0]["complete"], false);
}

#[tokio::test]
async fn delivery_retry_never_falls_back_to_start_for_malformed_or_stopped_work() {
    let app = test_router();
    let id = create(&app, 0x5b, Some(16), "stopped").await["id"].clone();
    let uri = "/api/v1/downloads/start";
    for invalid in [
        json!({"retryDelivery":null}),
        json!({"retryDelivery":[id,"1"]}),
        json!({"retryDelivery":{"id":id,"generation":1}}),
        json!({"retryDelivery":{"id":id,"generation":"01"}}),
        json!({"ids":[id],"retryDelivery":{"id":id,"generation":"1"}}),
        json!({"retryDelivery":{"id":id,"generation":"9223372036854775808"}}),
    ] {
        assert_eq!(
            request(&app, "POST", uri, Some(invalid)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let retry = json!({"retryDelivery":{"id":id,"generation":"1"}});
    let (status, result) = request(&app, "POST", uri, Some(retry)).await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{result}");
    assert_eq!(result["data"][0]["status"], "unchanged");
    let (_, detail) = request(
        &app,
        "GET",
        &format!("/api/v1/downloads/{}", id.as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(detail["data"]["state"], "stopped");
    assert_eq!(detail["data"].get("deliveryRetry"), Some(&Value::Null));
}

// Use the native importer in an isolated catalog to supply a real two-part
// hashset without granting the download any pre-existing local file authority.
async fn verification_fixture(
    root: &std::path::Path,
    index: &FileIndex,
    name: &str,
    part: u32,
    bytes: &[u8],
) -> (String, std::path::PathBuf) {
    use emulebb_ed2k::ed2k_transfer::{ED2K_PART_SIZE, Ed2kTransferRuntime, new_transfer_job};
    use emulebb_metadata::{DownloadIntent, DownloadJobRequest};
    use std::io::{Seek, SeekFrom, Write};
    let seed = emulebb_ed2k::long_path::long_path(&root.join(format!("seed-{name}")));
    let offset = u64::from(part) * ED2K_PART_SIZE;
    let size = offset + bytes.len() as u64;
    {
        let mut file = std::fs::File::create(&seed).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(bytes).unwrap();
    }
    let source = FileIndex::in_memory().unwrap().metadata_store();
    let importer = Ed2kTransferRuntime::load_or_create_with_metadata(
        &root.join(format!("import-{name}")),
        source.clone(),
    )
    .unwrap();
    let file_hash = importer
        .ingest_local_file(&seed, name)
        .await
        .unwrap()
        .file_hash;
    let instance = source.local_file_instance(&seed).unwrap().unwrap();
    let content = source
        .verified_local_content_for_instance(instance)
        .unwrap();
    let hashset = content
        .md4_hashset
        .iter()
        .map(|hash| hex::decode(hash).unwrap().try_into().unwrap())
        .collect();
    let transfers = root.join("transfers");
    let metadata = index.metadata_store();
    let runtime =
        Ed2kTransferRuntime::load_or_create_with_metadata(&transfers, metadata.clone()).unwrap();
    let admitted = metadata
        .admit_download_job(&DownloadJobRequest {
            file_hash: file_hash.clone(),
            display_name: name.into(),
            expected_size_bytes: Some(size),
            category_id: None,
            intent: DownloadIntent::Started,
            piece_size: ED2K_PART_SIZE,
        })
        .unwrap()
        .job;
    let token = metadata
        .start_download_job(admitted.token, &transfers)
        .unwrap()
        .unwrap()
        .token;
    let job = new_transfer_job(token, file_hash.parse().unwrap(), name.into(), size);
    drop(runtime.ensure_job(&job).await.unwrap());
    drop(runtime.store_md4_hashset(token, hashset).await.unwrap());
    runtime.store_piece_data(token, part, bytes).await.unwrap();
    (
        token.job_id.to_string(),
        runtime.payload_path(token.job_id).unwrap(),
    )
}

#[tokio::test]
async fn delivery_retry_survives_restart_and_controller_reconnects_without_events() {
    use std::fs;

    let root = unique_test_dir("delivery-reconnect");
    let database = root.join("metadata.sqlite");
    let probe = root.join("profile-probe");
    let incoming = root.join("incoming");
    let payload = b"verified delivery payload";
    let open = |index| {
        EmulebbCore::new("test", index, root.join("transfers"))
            .unwrap()
            .with_profile_dir(probe.clone())
            .with_incoming_dir(incoming.clone())
    };

    // No REST router or event subscriber exists until after the restart.
    let (id, failed) = {
        let index = FileIndex::open(&database).unwrap();
        let metadata = index.metadata_store();
        let (id, _) = verification_fixture(&root, &index, "Sample.bin", 0, payload).await;
        let job_id = id.parse().unwrap();
        let core = open(index);

        // An unavailable profile volume probe defers the copy on every disk size.
        fs::create_dir_all(&incoming).unwrap();
        fs::write(&probe, b"unavailable").unwrap();
        for _ in 0..2 {
            assert_eq!(core.maintain_download_delivery().await.unwrap(), 1);
            let pending = core.download_detail(job_id).await.unwrap().unwrap();
            assert!(pending.payload_verified && pending.failure.is_none());
            assert_eq!(
                pending.delivery_retry,
                Some(emulebb_core::DownloadDeliveryRetry::Automatic)
            );
        }

        // The next automatic attempt encounters a real destination failure.
        fs::remove_file(&probe).unwrap();
        fs::create_dir(&probe).unwrap();
        fs::remove_dir(&incoming).unwrap();
        fs::write(&incoming, b"blocked").unwrap();
        assert_eq!(core.maintain_download_delivery().await.unwrap(), 1);
        let failed = metadata.download_job(job_id).unwrap().unwrap();
        assert_eq!(core.maintain_download_delivery().await.unwrap(), 0);
        core.drain_persistence().await.unwrap();
        (id, failed)
    };

    let core = Arc::new(open(FileIndex::open(&database).unwrap()));
    let connect = || {
        router(
            Arc::clone(&core),
            RestServerSettings {
                api_key: "secret".into(),
                web_root_dir: None,
            },
        )
    };
    assert_eq!(core.maintain_download_delivery().await.unwrap(), 0);
    let app = connect();
    let (status, page) = request(&app, "GET", "/api/v1/downloads", None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let listed_id = page["data"][0]["id"].as_str().unwrap();
    assert_eq!(listed_id, id);
    let path = format!("/api/v1/downloads/{listed_id}");
    let (status, detail) = request(&app, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let job = &detail["data"];
    assert_eq!(job["id"], id);
    assert_eq!(job["intent"], "started");
    assert_eq!(job["state"], "failed");
    assert_eq!(job["payloadVerified"], true);
    assert_eq!(job["delivery"]["state"], "pending");
    assert_eq!(job.get("completedAt"), Some(&Value::Null));
    let fault = failed.storage_failure.unwrap();
    assert!(fault.message().contains("incoming"));
    assert_eq!(
        job["failure"],
        json!({
            "code": "DELIVERY_FAILED",
            "message": fault.message(),
            "failedAt": fault.failed_at_s()
        })
    );
    assert_eq!(
        job["deliveryRetry"],
        json!({"mode":"manual","generation":failed.token.generation.to_string()})
    );

    fs::remove_file(&incoming).unwrap();
    fs::create_dir(&incoming).unwrap();
    assert_eq!(core.maintain_download_delivery().await.unwrap(), 0);
    let retry = json!({
        "retryDelivery": {"id": job["id"], "generation": job["deliveryRetry"]["generation"]}
    });
    let (status, result) = request(&app, "POST", "/api/v1/downloads/start", Some(retry)).await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{result}");
    assert_eq!(
        result["data"],
        json!([{"id":id,"status":"accepted","httpStatus":202}])
    );
    drop(app);

    assert_eq!(core.maintain_download_delivery().await.unwrap(), 1);
    assert_eq!(core.maintain_download_delivery().await.unwrap(), 0);
    let (status, detail) = request(&connect(), "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let done = &detail["data"];
    assert_eq!(done["id"], id);
    assert_eq!(done["state"], "completed");
    assert_eq!(done["delivery"]["state"], "delivered");
    assert_eq!(done["delivery"]["ownership"], "owned");
    assert_eq!(done.get("failure"), Some(&Value::Null));
    assert_eq!(done.get("deliveryRetry"), Some(&Value::Null));
    assert_eq!(fs::read_dir(&incoming).unwrap().count(), 1);
    assert_eq!(
        done["delivery"]["displayPath"],
        emulebb_ed2k::long_path::normal_path_display(incoming.join("Sample.bin"))
    );
    let output = done["delivery"]["path"].as_str().unwrap();
    assert_eq!(fs::read(output).unwrap(), payload);
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn verify_reports_only_the_bytes_checked_per_item_across_delivery_and_damage() {
    let root = unique_test_dir("verify-coverage");
    let incoming = root.join("incoming");
    std::fs::create_dir(&incoming).unwrap();
    let index = FileIndex::in_memory().unwrap();
    let (full, _) = verification_fixture(&root, &index, "Full.bin", 0, b"whole").await;
    let (partial, payload) = verification_fixture(&root, &index, "Partial.bin", 1, b"tail").await;
    let core = Arc::new(
        EmulebbCore::new("test", index, root.join("transfers"))
            .unwrap()
            .with_incoming_dir(incoming.clone()),
    );
    let app = router(
        Arc::clone(&core),
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let stopped = create(&app, 0x5c, None, "stopped").await["id"].clone();
    let path = "/api/v1/downloads/verify";
    let (status, value) = request(
        &app,
        "POST",
        path,
        Some(json!({"ids":[full,stopped,partial,"999"]})),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{value}");
    assert_eq!(
        value["data"][0],
        json!({"id":full,"status":"accepted","httpStatus":200,"verification":"full"})
    );
    assert_eq!(
        value["data"][1],
        json!({"id":stopped,"status":"unchanged","httpStatus":200,"verification":"no-storage"})
    );
    assert_eq!(
        value["data"][2],
        json!({"id":partial,"status":"accepted","httpStatus":200,"verification":"partial"})
    );
    assert_eq!(value["data"][3]["error"]["code"], "NOT_FOUND");
    assert!(value["data"][3].get("verification").is_none());

    assert_eq!(core.maintain_download_delivery().await.unwrap(), 1);
    let output = incoming.join("Full.bin");
    assert_eq!(std::fs::read(&output).unwrap(), b"whole");
    std::fs::write(payload, b"").unwrap();
    std::fs::remove_file(&output).unwrap();
    std::fs::write(&output, b"wrong").unwrap();
    for (code, evidence) in [
        ("OUTPUT_DAMAGED", "partial-damaged"),
        ("OUTPUT_MISSING", "no-verified-parts"),
    ] {
        let (status, value) =
            request(&app, "POST", path, Some(json!({"ids":[full,partial]}))).await;
        assert_eq!(status, StatusCode::MULTI_STATUS, "{value}");
        assert_eq!(value["data"][0]["error"]["code"], code, "{value}");
        assert!(value["data"][0].get("verification").is_none());
        assert_eq!(value["data"][1]["verification"], evidence, "{value}");
        if code == "OUTPUT_DAMAGED" {
            std::fs::remove_file(&output).unwrap();
        }
    }
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn admitted_actions_return_ordered_multistatus_and_failed_items_have_typed_errors() {
    let app = test_router();
    create(&app, 0x35, None, "started").await;
    create(&app, 0x36, None, "started").await;
    let (status, value) = request(
        &app,
        "POST",
        "/api/v1/downloads/stop",
        Some(json!({"ids":["1","999","2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert_eq!(value["data"][0]["status"], "accepted");
    assert_eq!(value["data"][0]["httpStatus"], 202);
    assert!(value["data"][0].get("error").is_none());
    assert_eq!(value["data"][1]["status"], "failed");
    assert_eq!(value["data"][1]["httpStatus"], 404);
    assert_eq!(value["data"][1]["error"]["code"], "NOT_FOUND");
    assert!(value["data"][1]["error"]["details"].is_object());
    assert_eq!(value["data"][2]["id"], "2");
    assert!(
        value["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item.get("verification").is_none())
    );
    let (_, value) = request(
        &app,
        "POST",
        "/api/v1/downloads/verify",
        Some(json!({"ids":["1","2"]})),
    )
    .await;
    assert!(
        value["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["status"] == "unchanged" && item["verification"] == "no-storage"),
        "unexpected verification items: {value}"
    );
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/downloads/remove",
        Some(json!({"ids":["1"],"deleteData":false})),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert_eq!(
        request(&app, "GET", "/api/v1/downloads/1", None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn malformed_actions_and_ids_are_rejected_before_effects() {
    let app = test_router();
    create(&app, 0x37, None, "started").await;
    for body in [
        json!({"ids":[]}),
        json!({"ids":["1","1"]}),
        json!({"ids":[1]}),
        json!({"ids":["01"]}),
        json!({"ids":["1"],"unexpected":true}),
    ] {
        let (status, _) = request(&app, "POST", "/api/v1/downloads/stop", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/downloads/remove",
            Some(json!({"ids":["1"]}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (_, detail) = request(&app, "GET", "/api/v1/downloads/1", None).await;
    assert_eq!(detail["data"]["intent"], "started");
    for id in ["0", "01", "-1", "9223372036854775808"] {
        assert_eq!(
            request(&app, "GET", &format!("/api/v1/downloads/{id}"), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        request(&app, "GET", "/api/v1/downloads/9223372036854775807", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "GET", "/api/v1/downloads/start", None)
            .await
            .0,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn download_source_ids_round_trip_routes_and_never_reuse_retired_rows() {
    use emulebb_metadata::{
        DownloadDiscoverySource, MetadataDownloadPeerDelta, MetadataDownloadSourceRoute,
        MetadataTransferFileNameObservation, MetadataTransferSource,
    };

    let index = FileIndex::in_memory().unwrap();
    let metadata = index.metadata_store().clone();
    let core = Arc::new(EmulebbCore::new_in_memory("test", index).unwrap());
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    let download = create(&app, 0x92, Some(16), "started").await;
    let job_id = download["id"].as_str().unwrap().parse().unwrap();
    let token = metadata.download_job(job_id).unwrap().unwrap().token;
    let shared_hash = "11".repeat(16);
    let client_id = u32::from_le_bytes([192, 0, 2, 0]);
    let callback = |server: &str| {
        Some(MetadataDownloadSourceRoute::ServerLowId {
            client_id,
            server: server.parse().unwrap(),
        })
    };
    let insert = |route, hash: Option<String>| {
        let source = MetadataTransferSource {
            ip: "192.0.2.0".into(),
            tcp_port: 4662,
            user_hash: hash,
            connect_options: None,
            file_comment: String::new(),
            file_rating: 0,
        };
        assert!(
            metadata
                .apply_download_peer_delta(
                    token,
                    &MetadataDownloadPeerDelta::DiscoveredSource {
                        source,
                        route,
                        discovery_source: Some(DownloadDiscoverySource::ServerTcp),
                    },
                )
                .unwrap()
                .changed
        );
    };
    insert(None, Some(shared_hash.clone()));
    insert(callback("198.51.100.20:4661"), None);
    insert(callback("198.51.100.21:4661"), Some(shared_hash.clone()));
    for (address, user_hash, name) in [
        ("192.0.2.0", None, "endpoint-only.bin"),
        ("203.0.113.9", Some(shared_hash.clone()), "hash-scoped.bin"),
    ] {
        assert!(
            metadata
                .apply_download_peer_delta(
                    token,
                    &MetadataDownloadPeerDelta::ObserveName {
                        observation: MetadataTransferFileNameObservation {
                            source_ip: Some(address.into()),
                            source_tcp_port: Some(4662),
                            user_hash,
                            client_software: String::new(),
                            origin: "peer".into(),
                            reporter_endpoint: None,
                            raw_name: name.into(),
                            normalized_name: name.into(),
                            observed_at_s: 1,
                        },
                        source: None,
                    },
                )
                .unwrap()
                .changed
        );
    }

    let collection = format!("/api/v1/downloads/{job_id}/sources");
    let (status, page) = request(&app, "GET", &collection, None).await;
    assert_eq!(status, StatusCode::OK);
    let rows = page["data"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let [direct, hashless, shared] = rows.as_slice() else {
        unreachable!()
    };
    assert_eq!(direct["lowId"], false);
    assert_eq!(hashless["userHash"], Value::Null);
    assert_eq!(shared["userHash"], direct["userHash"]);
    assert_eq!(direct["address"], "192.0.2.0");
    assert_eq!(direct["port"], 4662);
    assert_eq!(hashless["reportedFileNames"], json!([]));
    assert_eq!(hashless["reportedFileNamesHasMore"], false);
    assert_eq!(shared["reportedFileNames"][0]["rawName"], "hash-scoped.bin");
    assert_eq!(shared["reportedFileNames"], direct["reportedFileNames"]);
    for source in [hashless, shared] {
        assert_eq!(source["address"], "");
        assert_eq!(source["port"], 0);
        assert_eq!(source["userName"], "");
        assert_eq!(source["viewSharedFiles"], false);
        assert_eq!(source["sharedFilesRequestPending"], false);
    }
    let route_path = |source: &Value| format!("{collection}/{}", source["id"].as_str().unwrap());
    for source in rows {
        let (status, detail) = request(&app, "GET", &route_path(source), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&detail["data"], source);
        assert!(source.get("clientId").is_none());
    }
    let direct_path = route_path(direct);
    let hashless_path = route_path(hashless);
    let (status, error) = request(
        &app,
        "POST",
        &format!("{hashless_path}/operations/ban"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"]["code"], "INVALID_ARGUMENT");
    let (status, error) = request(
        &app,
        "POST",
        &format!("{hashless_path}/operations/browse"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no direct address")
    );
    for (route, payload) in [
        (hashless_path.clone(), json!({"scope":"peer"})),
        (route_path(shared), json!({"scope":"ipv4"})),
        (direct_path.clone(), json!({"scope":null})),
        (direct_path.clone(), json!({"scope":"both"})),
        (direct_path.clone(), json!({"scope":"identity"})),
        (direct_path.clone(), json!({"scop":"peer"})),
        (direct_path.clone(), json!([])),
    ] {
        let (status, error) = request(
            &app,
            "POST",
            &format!("{route}/operations/ban"),
            Some(payload),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["error"]["code"], "INVALID_ARGUMENT");
    }
    let bans = "/api/v1/bans";
    let (status, initial) = request(&app, "GET", bans, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["data"], json!([]));
    let control = |route: String, op: &str| format!("{route}/operations/{op}");
    let (status, response) = request(
        &app,
        "POST",
        &control(route_path(shared), "ban"),
        Some(json!({"scope":"peer"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(
        response["data"],
        json!({"ok":true,"scope":"peer","banned":true,"changed":true,"retiredUploads":0})
    );
    let (_, page) = request(&app, "GET", &format!("{bans}?limit=1"), None).await;
    let peer = &page["data"][0];
    assert_eq!(peer["scope"], "peer");
    assert_eq!(peer["target"], shared_hash);
    assert_eq!(peer["origin"], "downloadSource");
    assert!((1..=14400).contains(&peer["expiresInSeconds"].as_u64().unwrap()));
    let expired = format!("{bans}/{}/operations/revoke", peer["id"].as_str().unwrap());

    let (status, response) = request(
        &app,
        "POST",
        &control(direct_path.clone(), "ban"),
        Some(json!({"scope":"ipv4"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["data"]["scope"], "ipv4");
    let (_, page) = request(&app, "GET", &format!("{bans}?limit=1"), None).await;
    assert_eq!(page["meta"]["hasMore"], true);
    let cursor = page["meta"]["nextCursor"].as_str().unwrap();
    let (_, next) = request(
        &app,
        "GET",
        &format!("{bans}?limit=1&cursor={cursor}"),
        None,
    )
    .await;
    assert_ne!(page["data"][0]["id"], next["data"][0]["id"]);
    assert_eq!(next["meta"]["hasMore"], false);
    let (_, outcome) = request(
        &app,
        "POST",
        &control(direct_path.clone(), "unban"),
        Some(json!({"scope":"peer"})),
    )
    .await;
    assert_eq!(outcome["data"]["changed"], true);
    assert_eq!(outcome["data"]["banned"], true);
    assert_eq!(
        request(&app, "POST", &expired, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, page) = request(&app, "GET", bans, None).await;
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    assert_eq!(page["data"][0]["scope"], "ipv4");
    assert_eq!(page["data"][0]["target"], "192.0.2.0");

    // Legacy callers omit the body. This refresh creates a new opaque ID.
    let (status, outcome) =
        request(&app, "POST", &format!("{direct_path}/operations/ban"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outcome["data"]["banned"], true);
    assert_eq!(outcome["data"]["scope"], "both");
    let (_, page) = request(&app, "GET", bans, None).await;
    let listed = page["data"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    let identity = listed
        .iter()
        .find(|entry| entry["scope"] == "peer")
        .unwrap();
    let revoke = format!(
        "{bans}/{}/operations/revoke",
        identity["id"].as_str().unwrap()
    );
    assert_ne!(expired, revoke);

    let stale_path = route_path(shared);
    let remove = format!("{stale_path}/operations/remove");
    let stale_id: emulebb_core::DownloadSourceId = shared["id"].as_str().unwrap().parse().unwrap();
    let remove_source = || async {
        use std::time::Duration;
        use tokio::time::{Instant, sleep};

        // WHY: the removal's initial job read can be refused before admission
        // while the in-memory fixture's previous workers finish. Retry only
        // that typed outcome, which cannot have removed the source.
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let response = request(&app, "POST", &remove, None).await;
            if response.0 != StatusCode::SERVICE_UNAVAILABLE
                || response.1["error"]["code"] != "PERSISTENCE_BUSY"
                || Instant::now() >= deadline
            {
                break response;
            }
            sleep(Duration::from_millis(50)).await;
        }
    };
    let (status, body) = remove_source().await;
    assert_eq!(status, StatusCode::OK, "remove source response: {body}");
    assert_eq!(body["data"]["ok"], true);
    assert_eq!(
        request(&app, "GET", &direct_path, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "GET", &hashless_path, None).await.0,
        StatusCode::OK
    );

    let (status, reply) = request(&app, "POST", &revoke, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(
        reply["data"],
        json!({"ok":true,"revoked":true,"scope":"peer"})
    );
    assert_eq!(
        request(&app, "POST", &revoke, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, page) = request(&app, "GET", bans, None).await;
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    assert_eq!(page["data"][0]["scope"], "ipv4");
    let (_, reply) = request(
        &app,
        "POST",
        &control(direct_path.clone(), "unban"),
        Some(json!({})),
    )
    .await;
    assert_eq!(reply["data"]["banned"], false);

    insert(callback("198.51.100.21:4661"), Some(shared_hash));
    let (_, page) = request(&app, "GET", &collection, None).await;
    let replacement = &page["data"][2];
    let replacement_id: emulebb_core::DownloadSourceId =
        replacement["id"].as_str().unwrap().parse().unwrap();
    assert!(replacement_id > stale_id);
    assert_eq!(
        request(&app, "GET", &stale_path, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, body) = remove_source().await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "stale remove response: {body}"
    );
    assert_eq!(body["error"]["code"], "NOT_FOUND");
    assert_eq!(
        request(&app, "GET", &route_path(replacement), None).await.0,
        StatusCode::OK
    );
}
