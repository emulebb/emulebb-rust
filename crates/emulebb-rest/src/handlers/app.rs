//! App lifecycle, diagnostics, settings, and dashboard REST handlers
//! (`/app`, `/app/shutdown`, `/diagnostics/*`, `/status`,
//! `/stats`, `/snapshot`).

use crate::ErrorCode;

use axum::{
    body::{Body, Bytes},
    extract::{RawQuery, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream;
use serde::Serialize;
use serde_json::json;
use std::convert::Infallible;

use emulebb_core::{DownloadEvent, DownloadEventResetReason};
use tokio::sync::broadcast;

use crate::diagnostic_bundle::{
    MAX_DIAGNOSTIC_BUNDLE_BYTES, MIN_DIAGNOSTIC_BUNDLE_BYTES, capture as capture_bundle,
};
use crate::handlers::prelude::*;
use crate::log_buffer::{LogRecord, SNAPSHOT_LOGS_WIRE_BYTES, snapshot_logs};

pub(crate) async fn app(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(app_info_response(state.core.app_info()))
}

pub(crate) async fn capabilities(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(capabilities_response(state.core.app_info()))
}

pub(crate) async fn events(
    headers: HeaderMap,
    State(state): State<RestState>,
) -> impl IntoResponse {
    let reason = if headers.contains_key("Last-Event-ID") {
        DownloadEventResetReason::Reconnect
    } else {
        DownloadEventResetReason::Initial
    };
    let subscription = state.core.subscribe_download_events(reason, None);
    let receiver = subscription.receiver;
    let shutdown = state.shutdown.as_ref().map(|request| request.subscribe());
    let core = state.core.clone();
    let pending_reset = Some(subscription.reset);
    let stream = stream::unfold(
        (receiver, core, pending_reset, shutdown),
        |(mut receiver, core, pending_reset, mut shutdown)| async move {
            if shutdown
                .as_ref()
                .is_some_and(|request| *request.borrow() || request.has_changed().is_err())
            {
                return None;
            }
            if let Some(event) = pending_reset {
                return Some((
                    Ok::<_, Infallible>(sse_event(&event)),
                    (receiver, core, None, shutdown),
                ));
            }
            // WHY: a live SSE response otherwise keeps HTTP graceful shutdown
            // waiting forever, delaying network teardown and embedded-host exit.
            let event = if let Some(request) = shutdown.as_mut() {
                tokio::select! {
                    biased;
                    _ = request.wait_for(|requested| *requested) => return None,
                    event = receiver.recv() => event,
                }
            } else {
                receiver.recv().await
            };
            match event {
                Ok(event) => Some((
                    Ok::<_, Infallible>(sse_event(&event)),
                    (receiver, core, None, shutdown),
                )),
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    let subscription = core
                        .subscribe_download_events(DownloadEventResetReason::Lagged, Some(missed));
                    let event = subscription.reset;
                    Some((
                        Ok::<_, Infallible>(sse_event(&event)),
                        (subscription.receiver, core, None, shutdown),
                    ))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        },
    );
    (
        [
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache, no-transform"),
            ),
            (
                HeaderName::from_static("x-accel-buffering"),
                HeaderValue::from_static("no"),
            ),
        ],
        Sse::new(stream).keep_alive(KeepAlive::default()),
    )
}

pub(crate) async fn event_status(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(state.core.download_event_diagnostics())
}

fn sse_event(event: &DownloadEvent) -> Event {
    let id = event.cursor();
    let event_type = event.sse_name();
    let data = serde_json::to_string(event)
        .expect("download events contain only serializable scalar identities");
    Event::default().id(id).event(event_type).data(data)
}

pub(crate) async fn shutdown_app(State(state): State<RestState>, body: Bytes) -> impl IntoResponse {
    let request = match parse_required_json_body::<ShutdownRequest>(&body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    if !request.confirm_shutdown {
        return api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            "confirmShutdown must be true",
        )
        .into_response();
    }
    if let Some(shutdown) = state.shutdown.as_ref() {
        shutdown.send_replace(true);
    }
    api_ok(json!({"ok": true})).into_response()
}

/// The capture slot follows encoded backing through body/frame clones, including
/// a slow receiver; constructing the response does not release its ownership.
struct DiagnosticBundleBody {
    bytes: Box<[u8]>,
    _capture: tokio::sync::OwnedSemaphorePermit,
}

impl AsRef<[u8]> for DiagnosticBundleBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn capture_slot(state: &RestState) -> Result<tokio::sync::OwnedSemaphorePermit, Box<Response>> {
    // WHY: a caller can retain a completed body indefinitely. Bound aggregate
    // capture work and backing until that body is actually dropped, not queued.
    state
        .diagnostic_capture
        .clone()
        .try_acquire_owned()
        .map_err(|reason| {
            let response = api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::ServiceBusy,
                "a diagnostic capture or its response is already active",
            )
            .into_response();
            Box::new(match reason {
                tokio::sync::TryAcquireError::NoPermits => {
                    super::resource::retry_after_capacity(response)
                }
                tokio::sync::TryAcquireError::Closed => response,
            })
        })
}

fn diagnostic_response(bundle: Box<[u8]>, capture: tokio::sync::OwnedSemaphorePermit) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, bundle.len().to_string())
        .body(Body::from(Bytes::from_owner(DiagnosticBundleBody {
            bytes: bundle,
            _capture: capture,
        })))
        .expect("diagnostic response must be valid")
}

/// Install the host's allowlisted support reader for its active profile.
/// A worker retains the provider and its profile lease through cancellation.
/// The request cannot select a path, a private bundle or an alternate reader.
#[derive(Clone)]
pub struct SupportReportCapture(
    std::sync::Arc<dyn Fn() -> anyhow::Result<serde_json::Value> + Send + Sync>,
);

impl SupportReportCapture {
    pub fn new(
        read: impl Fn() -> anyhow::Result<serde_json::Value> + Send + Sync + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(read))
    }

    fn encode(self) -> anyhow::Result<Box<[u8]>> {
        const MAX_RESPONSE_BYTES: usize = 128 * 1024;
        let report = (self.0)()?;
        let (_, axum::Json(envelope)) = api_ok(report);
        let bytes = crate::diagnostic_bundle::json_encoded_len(&envelope)?;
        anyhow::ensure!(
            bytes <= MAX_RESPONSE_BYTES,
            "support report exceeds response budget"
        );
        let mut encoded = Vec::with_capacity(bytes);
        serde_json::to_writer(&mut encoded, &envelope)?;
        Ok(encoded.into_boxed_slice())
    }
}

pub(crate) async fn support_report(
    State(state): State<RestState>,
    provider: Option<axum::Extension<SupportReportCapture>>,
) -> Response {
    let Some(axum::Extension(provider)) = provider else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::ServiceBusy,
            "support report is unavailable for this listener",
        )
        .into_response();
    };
    let capture = match capture_slot(&state) {
        Ok(permit) => permit,
        Err(response) => return *response,
    };
    // Do not expose filesystem, worker or parser diagnostics to a support export.
    match tokio::task::spawn_blocking(move || (provider.encode(), capture)).await {
        Ok((Ok(bytes), permit)) => diagnostic_response(bytes, permit),
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
            "could not read the limited support report",
        )
        .into_response(),
    }
}

pub(crate) async fn capture_diagnostic_bundle(
    State(state): State<RestState>,
    body: Bytes,
) -> Response {
    let request = match parse_required_json_body::<DiagnosticBundleCaptureRequest>(&body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    if !request.confirm_capture {
        return api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            "confirmCapture must be true",
        )
        .into_response();
    }
    if !(MIN_DIAGNOSTIC_BUNDLE_BYTES..=MAX_DIAGNOSTIC_BUNDLE_BYTES).contains(&request.max_bytes) {
        return api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            format!(
                "maxBytes must be in the range {MIN_DIAGNOSTIC_BUNDLE_BYTES}..={MAX_DIAGNOSTIC_BUNDLE_BYTES}"
            ),
        )
        .into_response();
    }
    let capture = match capture_slot(&state) {
        Ok(permit) => permit,
        Err(response) => return *response,
    };
    match capture_bundle(&state, request.max_bytes, capture).await {
        Ok((bundle, capture)) => diagnostic_response(bundle, capture),
        Err(error) if error.is::<tokio::task::JoinError>() => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
            "diagnostic artifact worker failed",
        )
        .into_response(),
        Err(error) => super::persistence::persistence_error(error),
    }
}

pub(crate) async fn trigger_diagnostic_crash_test(body: Bytes) -> impl IntoResponse {
    let request = match parse_required_json_body::<DiagnosticCrashTestRequest>(&body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    if !request.confirm_crash {
        return api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            "confirmCrash must be true",
        )
        .into_response();
    }
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::process::abort();
    });
    api_ok(json!({"ok": true})).into_response()
}

pub(crate) async fn status(State(state): State<RestState>) -> impl IntoResponse {
    match status_response(&state).await {
        Ok(value) => api_ok(value).into_response(),
        Err(error) => super::persistence::persistence_error(error),
    }
}

pub(crate) async fn diagnostics(State(state): State<RestState>) -> impl IntoResponse {
    match runtime_diagnostics_response(&state).await {
        Ok(value) => api_ok(value).into_response(),
        Err(error) => super::persistence::persistence_error(error),
    }
}

pub(crate) async fn vpn_guard(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(vpn_guard_response(&state.core.vpn_guard_status()))
}

pub(crate) async fn probe_vpn_guard(State(state): State<RestState>) -> impl IntoResponse {
    state.core.run_vpn_guard_egress_probe().await;
    api_ok(vpn_guard_response(&state.core.vpn_guard_status()))
}

pub(crate) async fn network(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(network_document(&state.core).await)
}

pub(crate) async fn nat(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(nat_response(&state.core.nat_status().await))
}

pub(crate) async fn refresh_nat(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(nat_response(&state.core.refresh_nat_status().await))
}

pub(crate) async fn stats(State(state): State<RestState>) -> impl IntoResponse {
    let status = state.core.status().await;
    let transfers = match state.core.transfer_stats().await {
        Ok(value) => value,
        Err(error) => return super::persistence::persistence_error(error),
    };
    let upload_policy = state.core.upload_policy_metrics().await;
    let throughput = state.core.transfer_throughput_stats();
    let scan = state.core.library_scan();
    api_ok(stats_response(
        &status,
        &transfers,
        &upload_policy,
        &throughput,
        &scan,
    ))
    .into_response()
}

pub(crate) async fn snapshot(
    State(state): State<RestState>,
    RawQuery(raw_query): RawQuery,
) -> impl IntoResponse {
    let query = match parse_optional_query::<SnapshotQuery>(raw_query.as_deref()) {
        Ok(query) => query,
        Err(response) => return *response,
    };
    let limit = snapshot_limit(query.limit);
    let status = match status_response(&state).await {
        Ok(value) => value,
        Err(error) => return super::persistence::persistence_error(error),
    };
    let network = status["network"].clone();
    let kad = status["kad"].clone();
    let downloads = match state.core.download_counts().await {
        Ok(downloads) => downloads,
        Err(error) => return super::persistence::persistence_error(error),
    };
    // The encoded array allowance also bounds the strings cloned into the projection.
    let projection_bytes = SNAPSHOT_LOGS_WIRE_BYTES
        + limit * size_of::<LogRecord>()
        + size_of::<emulebb_core::DownloadCounts>();
    let snapshot = match downloads.try_project(projection_bytes, |downloads| {
        Ok((downloads, snapshot_logs(limit)))
    }) {
        Ok(snapshot) => snapshot,
        Err(error) => return super::persistence::persistence_error(error),
    };
    let (downloads, logs) = &*snapshot;
    super::resource::retained_json(
        &snapshot,
        &super::resource::item_document(SnapshotResponse {
            app: app_info_response(state.core.app_info()),
            status,
            downloads,
            kad,
            network,
            logs,
        }),
    )
}

/// Borrow the admitted download counts while encoding the dashboard envelope.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotResponse<'a> {
    app: serde_json::Value,
    status: serde_json::Value,
    downloads: &'a emulebb_core::DownloadCounts,
    kad: serde_json::Value,
    network: serde_json::Value,
    logs: &'a [LogRecord],
}
