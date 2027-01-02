//! Router construction, API-key middleware, and the fallback / 405-rewrite
//! response shaping.
//!
//! Extracted verbatim from `lib.rs` during the maintainability restructuring;
//! behavior is unchanged. The route table wires the per-domain handlers from
//! `crate::handlers`.

use crate::ErrorCode;

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderName, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, delete, get, post},
};
use emulebb_core::EmulebbCore;
use serde_json::json;
use tokio::sync::watch;

use crate::envelope::api_error;
use crate::handlers::*;
#[cfg(feature = "packet-diagnostics")]
use crate::protocol_fixtures::{
    create_queued_lowid_source_fixture, prepare_buddy_relay_eligibility_fixture,
    prepare_client_udp_queue_pressure_fixture, wake_queued_source_reask,
};
use crate::request_body_policy::enforce_api_request_body_limit;
use crate::responses::CONTRACT_VERSION;
use crate::route_metadata::validate_route_metadata;
use crate::webui::mount_webui;
use crate::{RestServerSettings, RestState};

pub fn router(core: Arc<EmulebbCore>, config: RestServerSettings) -> Router {
    router_with_shutdown(core, config, None)
}

pub fn router_with_shutdown(
    core: Arc<EmulebbCore>,
    config: RestServerSettings,
    shutdown: Option<watch::Sender<bool>>,
) -> Router {
    let state = RestState {
        core,
        api_key: Arc::new(config.api_key),
        shutdown,
        process_resources: Arc::default(),
        diagnostic_capture: Arc::new(tokio::sync::Semaphore::new(1)),
        storage_probe: Arc::default(),
        web_root_dir: config.web_root_dir.clone(),
    };
    let health_router = Router::new()
        .route("/healthz", get(health))
        .with_state(state.clone());
    let api_router = Router::new()
        .route("/api/v1/app", get(app))
        .route("/api/v1/capabilities", get(capabilities))
        .route("/api/v1/events", get(events))
        .route("/api/v1/events/status", get(event_status))
        .route("/api/v1/app/shutdown", post(shutdown_app))
        .route("/api/v1/diagnostics", get(diagnostics))
        .route("/api/v1/diagnostics/support-report", get(support_report))
        .route("/api/v1/storage", get(storage))
        .route(
            "/api/v1/diagnostics/bundles",
            post(capture_diagnostic_bundle),
        )
        .route(
            "/api/v1/diagnostics/crash-tests",
            post(trigger_diagnostic_crash_test),
        )
        .route("/api/v1/settings/surface", get(settings_surface))
        .route("/api/v1/settings", get(settings).patch(update_settings))
        .route("/api/v1/status", get(status))
        .route("/api/v1/stats", get(stats))
        .route("/api/v1/snapshot", get(snapshot))
        .route("/api/v1/network", get(network))
        .route("/api/v1/nat", get(nat))
        .route("/api/v1/nat/operations/refresh", post(refresh_nat))
        .route("/api/v1/vpn-guard", get(vpn_guard))
        .route("/api/v1/vpn-guard/operations/probe", post(probe_vpn_guard))
        .route(
            "/api/v1/library/tags",
            get(library_tags).post(create_library_tag),
        )
        .route(
            "/api/v1/library/tags/{tagName}",
            get(library_tag).delete(delete_library_tag),
        )
        .route("/api/v1/library/files/{hash}/tags", get(library_file_tags))
        .route(
            "/api/v1/library/files/{hash}/locations",
            get(library_file_locations),
        )
        .route("/api/v1/library/files/sharing", post(set_library_sharing))
        .route(
            "/api/v1/library/files/tags/add",
            post(add_library_file_tags),
        )
        .route(
            "/api/v1/library/files/tags/remove",
            post(remove_library_file_tags),
        )
        .route("/api/v1/categories", get(categories).post(create_category))
        .route(
            "/api/v1/categories/{categoryName}",
            get(category).patch(update_category).delete(delete_category),
        )
        .route("/api/v1/friends", get(friends).post(create_friend))
        .route("/api/v1/friends/{userHash}", delete(delete_friend))
        .route("/api/v1/peers", get(known_peers))
        .route(
            "/api/v1/peers/{peerId}/operations/browse",
            post(peer_browse),
        )
        .route(
            "/api/v1/peers/{peerId}/operations/browse/{browseId}",
            get(peer_browse_page),
        )
        .route(
            "/api/v1/peers/{peerId}/browse-snapshot",
            get(peer_browse_snapshot),
        )
        .route("/api/v1/ip-filter", get(ip_filter))
        .route(
            "/api/v1/ip-filter/operations/reload",
            post(reload_ip_filter),
        )
        .route("/api/v1/kad", get(kad))
        .route("/api/v1/kad/nodes", get(kad_nodes))
        .route(
            "/api/v1/kad/operations/import-nodes-file",
            post(kad_import_nodes_file),
        )
        .route(
            "/api/v1/kad/operations/import-nodes-url",
            post(kad_import_nodes_url),
        )
        .route("/api/v1/kad/operations/start", post(kad_start))
        .route("/api/v1/kad/operations/stop", post(kad_stop))
        .route("/api/v1/kad/operations/bootstrap", post(kad_bootstrap))
        .route(
            "/api/v1/kad/operations/recheck-firewall",
            post(kad_recheck_firewall),
        )
        .route("/api/v1/servers", get(servers).post(create_server))
        .route("/api/v1/servers/operations/connect", post(servers_connect))
        .route(
            "/api/v1/servers/operations/disconnect",
            post(servers_disconnect),
        )
        .route(
            "/api/v1/servers/operations/import-met-file",
            post(servers_import_met_file),
        )
        .route(
            "/api/v1/servers/operations/import-met-url",
            post(servers_import_met_url),
        )
        .route(
            "/api/v1/servers/{serverId}",
            get(server).patch(update_server).delete(delete_server),
        )
        .route(
            "/api/v1/servers/{serverId}/operations/connect",
            post(connect_server),
        )
        .route(
            "/api/v1/searches",
            get(searches).post(create_search).delete(delete_searches),
        )
        .route(
            "/api/v1/searches/{searchId}",
            get(search).delete(delete_search),
        )
        .route("/api/v1/searches/{searchId}/stop", post(stop_search))
        .route("/api/v1/searches/{searchId}/results", get(search_results))
        .route(
            "/api/v1/searches/{searchId}/results/{resultId}",
            get(search_result),
        )
        .route(
            "/api/v1/searches/{searchId}/results/{resultId}/observations",
            get(search_result_observations),
        )
        .route("/api/v1/library/files", get(library_files))
        .route(
            "/api/v1/library/files/{hash}",
            get(library_file).patch(update_library_file),
        )
        .route(
            "/api/v1/library/roots",
            get(library_roots).post(create_library_root),
        )
        .route(
            "/api/v1/library/roots/{id}",
            get(library_root)
                .patch(update_library_root)
                .delete(delete_library_root),
        )
        .route(
            "/api/v1/library/ignores",
            get(shared_file_ignores)
                .post(add_shared_file_ignore_pattern)
                .delete(remove_shared_file_ignore_pattern),
        )
        .route(
            "/api/v1/library/ignores/defaults/{ruleKey}",
            axum::routing::patch(update_shared_file_ignore_rule),
        )
        .route("/api/v1/library/scan", get(library_scan).post(scan_library))
        .route(
            "/api/v1/searches/{searchId}/results/{resultId}/download",
            post(download_search_result),
        )
        .route("/api/v1/downloads", get(downloads).post(create_download))
        .route("/api/v1/downloads/start", post(download_start))
        .route("/api/v1/downloads/stop", post(download_stop))
        .route("/api/v1/downloads/verify", post(download_verify))
        .route("/api/v1/downloads/remove", post(download_remove))
        .route(
            "/api/v1/downloads/{id}",
            get(download).patch(update_download),
        )
        .route("/api/v1/downloads/{id}/parts", get(download_parts))
        .route("/api/v1/downloads/{id}/sources", get(download_sources))
        .route("/api/v1/downloads/{id}/comments", get(download_comments))
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}",
            get(download_source),
        )
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}/operations/browse",
            post(download_source_browse),
        )
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}/operations/browse/{browseId}",
            get(download_source_browse_page),
        )
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}/operations/add-friend",
            post(download_source_add_friend),
        )
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}/operations/remove-friend",
            post(download_source_remove_friend),
        )
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}/operations/remove",
            post(download_source_remove),
        )
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}/operations/ban",
            post(download_source_ban),
        )
        .route(
            "/api/v1/downloads/{id}/sources/{sourceId}/operations/unban",
            post(download_source_unban),
        )
        .route("/api/v1/bans", get(client_bans))
        .route(
            "/api/v1/bans/{id}/operations/revoke",
            post(revoke_client_ban),
        )
        .route("/api/v1/uploads", get(uploads))
        .route("/api/v1/uploads/{id}", get(upload))
        .route(
            "/api/v1/uploads/{id}/operations/remove",
            post(upload_remove),
        )
        .route(
            "/api/v1/uploads/{id}/operations/release-slot",
            post(upload_release_slot),
        )
        .route(
            "/api/v1/uploads/{id}/operations/add-friend",
            post(upload_add_friend),
        )
        .route(
            "/api/v1/uploads/{id}/operations/remove-friend",
            post(upload_remove_friend),
        )
        .route("/api/v1/uploads/{id}/operations/ban", post(upload_ban))
        .route("/api/v1/uploads/{id}/operations/unban", post(upload_unban))
        .route("/api/v1/upload-queue", get(upload_queue))
        .route("/api/v1/upload-queue/{id}", get(upload_queue_client))
        .route(
            "/api/v1/upload-queue/{id}/operations/remove",
            post(upload_remove),
        )
        .route(
            "/api/v1/upload-queue/{id}/operations/release-slot",
            post(upload_release_slot),
        )
        .route(
            "/api/v1/upload-queue/{id}/operations/add-friend",
            post(upload_add_friend),
        )
        .route(
            "/api/v1/upload-queue/{id}/operations/remove-friend",
            post(upload_remove_friend),
        )
        .route(
            "/api/v1/upload-queue/{id}/operations/ban",
            post(upload_queue_ban),
        )
        .route(
            "/api/v1/upload-queue/{id}/operations/unban",
            post(upload_queue_unban),
        )
        .route("/api/v1/logs", get(logs))
        .route("/api/v1/logs/operations/clear", post(clear_logs))
        .merge(protocol_fixture_router())
        .route("/api/v1", any(fallback))
        .route("/api/v1/{*path}", any(fallback))
        .layer(middleware::map_response(rewrite_method_not_allowed))
        .layer(middleware::from_fn(validate_route_metadata))
        .layer(middleware::from_fn_with_state(
            state.shutdown.clone(),
            enforce_api_request_body_limit,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ))
        .layer(middleware::map_response(add_contract_version_header))
        .with_state(state);

    mount_webui(api_router.merge(health_router), config.web_root_dir)
        .layer(middleware::map_response(add_security_headers))
}

#[cfg(feature = "packet-diagnostics")]
fn protocol_fixture_router() -> Router<RestState> {
    Router::new()
        .route(
            "/api/v1/diagnostics/protocol-fixtures/queued-lowid-sources",
            post(create_queued_lowid_source_fixture),
        )
        .route(
            "/api/v1/diagnostics/protocol-fixtures/buddy-relay-eligibility",
            post(prepare_buddy_relay_eligibility_fixture),
        )
        .route(
            "/api/v1/diagnostics/protocol-fixtures/client-udp-queue-pressure",
            post(prepare_client_udp_queue_pressure_fixture),
        )
        .route(
            "/api/v1/diagnostics/protocol-controls/queued-source-reasks",
            post(wake_queued_source_reask),
        )
}

#[cfg(not(feature = "packet-diagnostics"))]
fn protocol_fixture_router() -> Router<RestState> {
    Router::new()
}

fn shutdown_requested(state: &RestState) -> bool {
    state.shutdown.as_ref().is_some_and(|stop| *stop.borrow())
}

async fn health(State(state): State<RestState>) -> impl IntoResponse {
    let status = if state.core.is_shutting_down() || shutdown_requested(&state) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::NO_CONTENT
    };
    (
        status,
        [("x-emulebb-instance", state.core.instance_id().to_owned())],
    )
}

async fn require_api_key(
    State(state): State<RestState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if state.api_key.is_empty() {
        return unauthorized_api_key();
    }
    let supplied = request
        .headers()
        .get("X-API-Key")
        .and_then(|value| value.to_str().ok());
    if !supplied.is_some_and(|value| constant_time_eq(value, state.api_key.as_str())) {
        return unauthorized_api_key();
    }
    // A request already on a keepalive connection can race Axum's graceful
    // stop. Fence it before reading its body or invoking a handler.
    if shutdown_requested(&state) {
        return crate::request_body_policy::shutdown_response();
    }
    next.run(request).await
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

fn unauthorized_api_key() -> Response {
    api_error(
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthorized,
        "missing or invalid API key",
    )
    .into_response()
}

async fn add_contract_version_header(mut response: Response) -> Response {
    response.headers_mut().insert(
        HeaderName::from_static("x-contract-version"),
        HeaderValue::from_static(CONTRACT_VERSION),
    );
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

async fn add_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; base-uri 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'",
        ),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    response
}

async fn fallback() -> impl IntoResponse {
    api_error(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        "API route not found",
    )
}

/// Replaces axum's default 405 body with the standard REST error envelope while
/// preserving the `Allow` header the method router already set, so the response
/// matches the emulebb master byte-for-byte (status 405 + `Allow` + envelope).
async fn rewrite_method_not_allowed(response: Response) -> Response {
    if response.status() != StatusCode::METHOD_NOT_ALLOWED {
        return response;
    }
    let (mut parts, _body) = response.into_parts();
    let body = serde_json::to_vec(&json!({
        "error": {
            "code": ErrorCode::MethodNotAllowed,
            "message": "HTTP method is not allowed for this API route",
            "details": {}
        }
    }))
    .unwrap_or_default();
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(body))
}
