use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use emulebb_core::EmulebbCore;
use emulebb_index::FileIndex;
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

use crate::{RestServerSettings, log_buffer, record_log, router};

fn test_router() -> axum::Router {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    router(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
    )
}

#[tokio::test]
async fn logs_limit_matches_master_query_semantics() {
    let _guard = log_buffer::test_log_guard().await;
    log_buffer::clear_logs();
    record_log("info", "oldest log", false);
    record_log("warning", "middle log", false);
    record_log("error", "newest log", true);
    let app = test_router();

    let limited = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/logs?limit=1")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::OK);
    assert_eq!(limited.headers()["x-log-sequence"], "3");
    assert_eq!(limited.headers()["x-log-retained"], "3");
    let body = to_bytes(limited.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(value["data"]["items"][0]["message"], "newest log");
    assert_eq!(value["data"]["items"][0]["level"], "error");
    assert_eq!(value["data"]["items"][0]["debug"], true);

    let default_limit = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/logs")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(default_limit.status(), StatusCode::OK);
    let body = to_bytes(default_limit.into_body(), usize::MAX)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["items"].as_array().unwrap().len(), 3);

    let zero_is_rejected = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/logs?limit=0")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zero_is_rejected.status(), StatusCode::BAD_REQUEST);
    assert!(!zero_is_rejected.headers().contains_key("x-log-instance"));
    let body = to_bytes(zero_is_rejected.into_body(), usize::MAX)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
    assert_eq!(value["error"]["message"], "limit is out of range");
    log_buffer::clear_logs();
}

#[tokio::test]
async fn snapshot_includes_bounded_recent_logs() {
    let _guard = log_buffer::test_log_guard().await;
    log_buffer::clear_logs();
    record_log("info", "older snapshot log", false);
    record_log("warning", "newer snapshot log", true);
    let app = test_router();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshot?limit=1")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["logs"].as_array().unwrap().len(), 1);
    assert_eq!(value["data"]["logs"][0]["message"], "newer snapshot log");
    assert_eq!(value["data"]["logs"][0]["level"], "warning");
    assert_eq!(value["data"]["logs"][0]["debug"], true);
    log_buffer::clear_logs();
}

#[tokio::test]
async fn dashboard_snapshot_limits_only_the_embedded_log_tail() {
    let _guard = log_buffer::test_log_guard().await;
    log_buffer::clear_logs();
    let line = "x".repeat(1024);
    for index in 0..500 {
        record_log("info", format!("{index:03} {line}"), false);
    }
    let app = test_router();
    let read = async |limit: usize| {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/snapshot?limit={limit}"))
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["data"]["logs"].as_array().unwrap().len(), limit);
        (value, body.len())
    };
    let (full, full_bytes) = read(500).await;
    let (dashboard, dashboard_bytes) = read(1).await;
    log_buffer::clear_logs();
    assert_eq!(dashboard["data"]["logs"][0], full["data"]["logs"][0]);
    assert!(full["data"]["downloads"].is_object());
    assert_eq!(dashboard["data"]["downloads"], full["data"]["downloads"]);
    assert!(full_bytes > dashboard_bytes + 499 * line.len());
    eprintln!("snapshot_bytes logs_500={full_bytes} logs_1={dashboard_bytes}");
}

#[tokio::test]
async fn snapshot_limits_escape_heavy_logs_to_whole_rows_under_wire_budget() {
    let _guard = log_buffer::test_log_guard().await;
    log_buffer::clear_logs();
    let message = "\u{0001}".repeat(2048);
    for index in 0..1000 {
        record_log("info", format!("{index:04}:{message}"), false);
    }
    let response = test_router()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshot?limit=1000")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    log_buffer::clear_logs();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    let logs = value["data"]["logs"].as_array().unwrap();
    let encoded_bytes = serde_json::to_vec(logs).unwrap().len();
    assert!(!logs.is_empty());
    assert!(logs.len() < 1000);
    assert!(encoded_bytes <= log_buffer::SNAPSHOT_LOGS_WIRE_BYTES);
    // Every synthetic row has the same serialized size. The next row cannot fit.
    let last_row_bytes = serde_json::to_vec(logs.last().unwrap()).unwrap().len();
    assert!(encoded_bytes + 1 + last_row_bytes > log_buffer::SNAPSHOT_LOGS_WIRE_BYTES);
    for (index, log) in logs.iter().enumerate() {
        assert_eq!(log["message"], format!("{:04}:{message}", 999 - index));
    }
}

async fn log_headers(app: &axum::Router) -> axum::http::HeaderMap {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/logs")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_parts().0.headers
}

#[tokio::test]
async fn logs_clear_requires_canonical_confirmation() {
    let _guard = log_buffer::test_log_guard().await;
    let app = test_router();
    log_buffer::clear_logs();
    record_log("info", "before clear", false);
    let before = log_headers(&app).await;
    let clears = before["x-log-clears"]
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(
        before["x-log-instance"]
            .to_str()
            .unwrap()
            .parse::<uuid::Uuid>()
            .is_ok()
    );

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/logs/operations/clear")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmClearLogs":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);

    let unchanged = log_headers(&app).await;
    assert_eq!(unchanged["x-log-clears"], before["x-log-clears"]);
    assert_eq!(unchanged["x-log-sequence"], "1");

    let cleared = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/logs/operations/clear")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmClearLogs":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cleared.status(), StatusCode::OK);
    let body = to_bytes(cleared.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["ok"], true);
    let after = log_headers(&app).await;
    assert_eq!(after["x-log-instance"], before["x-log-instance"]);
    assert_eq!(after["x-log-clears"], (clears + 1).to_string());
    assert_eq!(after["x-log-sequence"], "0");
    assert_eq!(after["x-log-retained"], "0");
}
