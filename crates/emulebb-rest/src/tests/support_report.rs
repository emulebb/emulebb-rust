use crate::{SupportReportCapture, rest_test_support::*};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

const PATH: &str = "/api/v1/diagnostics/support-report";
const PRIVATE: &str = "private-key-0123456789abcdef";

fn request() -> Request<Body> {
    Request::builder()
        .uri(PATH)
        .header("X-API-Key", "secret")
        .body(Body::empty())
        .unwrap()
}

fn app_with(reader: impl Fn() -> anyhow::Result<Value> + Send + Sync + 'static) -> Router {
    test_router().layer(axum::Extension(SupportReportCapture::new(reader)))
}

#[tokio::test]
async fn support_report_authenticates_and_rejects_inputs_before_dispatch() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let app = app_with(move || {
        count.fetch_add(1, Ordering::Relaxed);
        Ok(json!({"schema":"emulebb.support-diagnostics/2","recentLogs":[]}))
    });
    let unauthenticated = Request::builder().uri(PATH).body(Body::empty()).unwrap();
    let denied = app.clone().oneshot(unauthenticated).await.unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let mut query = request();
    *query.uri_mut() = format!("{PATH}?{PRIVATE}=input").parse().unwrap();
    let mut body = request();
    *body.body_mut() = Body::from(PRIVATE);
    for invalid in [query, body] {
        let result = app.clone().oneshot(invalid).await.unwrap();
        assert_eq!(result.status(), StatusCode::BAD_REQUEST);
        let data = to_bytes(result.into_body(), 4096).await.unwrap();
        assert!(!String::from_utf8_lossy(&data).contains(PRIVATE));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let response = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["content-type"], "application/json");
    use http_body_util::BodyExt;
    let mut body = response.into_body();
    let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let retained = data.clone();
    drop(body);
    let json: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(
        json,
        json!({"data":{"schema":"emulebb.support-diagnostics/2","recentLogs":[]},"meta":{"apiVersion":"v1"}})
    );
    drop(data);
    let private = Request::builder()
        .method("POST")
        .uri("/api/v1/diagnostics/bundles")
        .header("X-API-Key", "secret")
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"confirmCapture":true,"maxBytes":4194304}"#))
        .unwrap();
    let busy = app.clone().oneshot(private).await.unwrap();
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.headers()["retry-after"], "1");
    drop(retained);
    assert_eq!(
        app.oneshot(request()).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn support_report_never_falls_back_to_private_capture_or_prints_reader_errors() {
    let unavailable = test_router().oneshot(request()).await.unwrap();
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!unavailable.headers().contains_key("retry-after"));
    let calls = AtomicUsize::new(0);
    let app = app_with(move || match calls.fetch_add(1, Ordering::Relaxed) {
        0 => anyhow::bail!("failed to read /private/{PRIVATE}"),
        _ => Ok(json!({"oversized":PRIVATE.repeat(8192)})),
    });
    for _ in 0..2 {
        let result = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(result.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = to_bytes(result.into_body(), 4096).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(PRIVATE));
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["error"]["message"],
            "could not read the limited support report"
        );
    }
}

#[tokio::test]
async fn support_report_keeps_cancelled_blocking_work_charged() {
    let started = Arc::new(tokio::sync::Notify::new());
    let signal = started.clone();
    let (release, wait) = std::sync::mpsc::channel();
    let gate = Mutex::new(wait);
    let calls = AtomicUsize::new(0);
    let app = app_with(move || {
        if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            signal.notify_one();
            gate.lock().unwrap().recv_timeout(Duration::from_secs(10))?;
        }
        Ok(json!({"schema":"emulebb.support-diagnostics/2"}))
    });
    let first = tokio::spawn(app.clone().oneshot(request()));
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let busy = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let response = app.clone().oneshot(request()).await.unwrap();
            if response.status() == StatusCode::OK {
                break;
            }
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
