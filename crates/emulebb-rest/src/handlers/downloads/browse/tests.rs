use crate::rest_test_support::*;
use emulebb_metadata::{
    MetadataDownloadPeerDelta, MetadataTransferFileNameObservation, MetadataTransferSource,
};
use http_body_util::BodyExt;

#[tokio::test]
async fn download_source_wire_frames_keep_their_native_read_charge() {
    let index = FileIndex::in_memory().unwrap();
    let metadata = index.metadata_store();
    let core = Arc::new(EmulebbCore::new_in_memory("test", index).unwrap());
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
        "/api/v1/downloads",
        Some(json!({
            "source": {
                "type": "content",
                "hash": "43".repeat(16),
                "name": "Sample.bin",
                "sizeBytes": 16
            },
            "intent": "started"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["data"]["id"].as_str().unwrap();
    let job = metadata.download_job(id.parse().unwrap()).unwrap().unwrap();
    let ip = "192.0.2.10";
    let port = 4662;
    metadata
        .apply_download_peer_delta(
            job.token,
            &MetadataDownloadPeerDelta::Source {
                source: MetadataTransferSource {
                    ip: ip.into(),
                    tcp_port: port,
                    user_hash: None,
                    connect_options: None,
                    file_comment: String::new(),
                    file_rating: 0,
                },
                description_only: false,
            },
        )
        .unwrap();
    // Eight names stay below the bounded source-name window with enough exact
    // wire bytes to exercise admission in the fixed-budget test runtime.
    let raw_padding = " ".repeat(48 * 1024);
    for index in 0..8 {
        let normalized_name = format!("Sample-{index}.bin");
        let raw_name = format!("{normalized_name}{raw_padding}");
        metadata
            .apply_download_peer_delta(
                job.token,
                &MetadataDownloadPeerDelta::ObserveName {
                    observation: MetadataTransferFileNameObservation {
                        source_ip: Some(ip.into()),
                        source_tcp_port: Some(port),
                        user_hash: None,
                        client_software: String::new(),
                        origin: "peer".into(),
                        reporter_endpoint: None,
                        normalized_name,
                        raw_name,
                        observed_at_s: index,
                    },
                    source: None,
                },
            )
            .unwrap();
    }
    let collection = format!("/api/v1/downloads/{id}/sources");
    let (status, page) = request(&app, "GET", &collection, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page["data"][0]["reportedFileNames"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        page["meta"],
        json!({"apiVersion":"v1","nextCursor":null,"hasMore":false})
    );
    let source_id = page["data"][0]["id"].as_str().unwrap();
    let detail = format!("{collection}/{source_id}");
    let (status, item) = request(&app, "GET", &detail, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item["data"], page["data"][0]);
    assert_eq!(item["meta"], json!({"apiVersion":"v1"}));

    assert_download_frames_hold_read_charge(&app, &collection).await;
    assert_download_frames_hold_read_charge(&app, &detail).await;
}

#[tokio::test]
async fn download_list_wire_frames_keep_their_native_read_charge() {
    use emulebb_metadata::{DownloadIntent, DownloadJobRequest};

    let index = FileIndex::in_memory().unwrap();
    let metadata = index.metadata_store();
    for value in 0x51..=0x59 {
        metadata
            .admit_download_job(&DownloadJobRequest {
                file_hash: format!("{value:02x}").repeat(16),
                display_name: format!("Sample-{value}-{}.bin", "x".repeat(48 * 1024)),
                expected_size_bytes: Some(16),
                category_id: None,
                intent: DownloadIntent::Stopped,
                piece_size: emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE,
            })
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
    let path = "/api/v1/downloads?limit=8";
    let (status, page) = request(&app, "GET", path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"].as_array().unwrap().len(), 8);
    assert_eq!(page["data"][0]["id"], "9");
    assert_eq!(page["meta"]["hasMore"], true);
    let next = page["meta"]["nextCursor"].as_str().unwrap();
    let (status, page) = request(&app, "GET", &format!("{path}&cursor={next}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    assert_eq!(page["data"][0]["id"], "1");
    assert_eq!(
        page["meta"],
        json!({"apiVersion":"v1","nextCursor":null,"hasMore":false})
    );
    assert_download_frames_hold_read_charge(&app, path).await;
}

async fn assert_download_frames_hold_read_charge(app: &Router, path: &str) {
    let request = || {
        Request::builder()
            .uri(path)
            .header("X-API-Key", "secret")
            .body(Body::empty())
            .unwrap()
    };
    let mut retained = Vec::new();
    let mut refused = false;
    for _ in 0..48 {
        let response = app.clone().oneshot(request()).await.unwrap();
        if response.status() == StatusCode::SERVICE_UNAVAILABLE {
            let error: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(error["error"]["code"], "PERSISTENCE_BUSY");
            refused = true;
            break;
        }
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(frame.len() > 384 * 1024);
        retained.push(frame.clone());
        drop(frame);
        drop(body);
    }
    assert!(!retained.is_empty(), "{path}");
    assert!(
        refused,
        "response frames must exhaust read capacity for {path}"
    );
    drop(retained);
    assert_eq!(
        app.clone().oneshot(request()).await.unwrap().status(),
        StatusCode::OK
    );
}
