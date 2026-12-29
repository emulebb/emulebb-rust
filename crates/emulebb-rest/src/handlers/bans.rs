//! Authenticated client ban controls. The queue and store own all state changes.

use super::{prelude::*, resource};
use crate::ErrorCode;
use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emulebb_core::{BanKey, BanOrigin, BanOutcome, BanScope};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default = "legacy_scope", deserialize_with = "explicit_scope")]
    scope: BanScope,
}

fn legacy_scope() -> BanScope {
    BanScope::Both
}

fn explicit_scope<'de, D: serde::Deserializer<'de>>(input: D) -> Result<BanScope, D::Error> {
    // Accept only a JSON string. Serde unit variants also accept tagged objects.
    match String::deserialize(input)?.as_str() {
        "peer" => Ok(BanScope::Peer),
        "ipv4" => Ok(BanScope::Ipv4),
        _ => Err(serde::de::Error::custom("expected peer or ipv4")),
    }
}

/// Only omission preserves the original operation. Never treat an explicit
/// null, spelling error or duplicate field as authority to block both keys.
pub(super) fn parse_scope(body: &[u8]) -> Result<BanScope, Box<Response>> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(BanScope::Both);
    }
    let request = body
        .trim_ascii()
        .starts_with(b"{")
        .then(|| serde_json::from_slice::<Request>(body).ok())
        .flatten()
        .ok_or_else(|| {
            Box::new(
                api_error(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidArgument,
                    "expected a ban object with optional scope peer or ipv4",
                )
                .into_response(),
            )
        })?;
    Ok(request.scope)
}

pub(super) fn response(outcome: BanOutcome) -> Value {
    let scope = match outcome.scope {
        BanScope::Peer => "peer",
        BanScope::Ipv4 => "ipv4",
        BanScope::Both => "both",
    };
    json!({"ok":true, "scope":scope, "banned":outcome.banned,
        "changed":outcome.changed, "retiredUploads":outcome.retired_uploads})
}

async fn apply(
    State(state): State<RestState>,
    Path(id): Path<String>,
    body: Bytes,
    waiting: bool,
    ban: bool,
) -> Response {
    let scope = match parse_scope(&body) {
        Ok(scope) => scope,
        Err(error) => return *error,
    };
    match state.core.change_upload_ban(&id, waiting, scope, ban).await {
        Ok(Some(outcome)) => api_ok(response(outcome)).into_response(),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "upload client not found",
        )
        .into_response(),
        Err(error) => api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            error.to_string(),
        )
        .into_response(),
    }
}

pub(crate) async fn upload_ban(
    state: State<RestState>,
    path: Path<String>,
    body: Bytes,
) -> Response {
    apply(state, path, body, false, true).await
}

pub(crate) async fn upload_unban(
    state: State<RestState>,
    path: Path<String>,
    body: Bytes,
) -> Response {
    apply(state, path, body, false, false).await
}

pub(crate) async fn upload_queue_ban(
    state: State<RestState>,
    path: Path<String>,
    body: Bytes,
) -> Response {
    apply(state, path, body, true, true).await
}

pub(crate) async fn upload_queue_unban(
    state: State<RestState>,
    path: Path<String>,
    body: Bytes,
) -> Response {
    apply(state, path, body, true, false).await
}

fn describe(key: BanKey) -> (&'static str, String) {
    match key {
        BanKey::Peer(hash) => ("peer", hex::encode(hash)),
        BanKey::Ipv4(ip) => ("ipv4", ip.to_string()),
    }
}

pub(crate) async fn client_bans(
    State(state): State<RestState>,
    RawQuery(raw): RawQuery,
) -> Response {
    let query = match parse_optional_query::<UploadPageQuery>(raw.as_deref()) {
        Ok(query) => query,
        Err(error) => return *error,
    };
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return out_of_range_response("limit", 1, 100);
    }
    let after = match query
        .cursor
        .as_deref()
        .map(|value| resource::decode_cursor(value, "bans"))
        .transpose()
    {
        Ok(Some(value)) => match uuid::Uuid::try_parse(&value)
            .ok()
            .filter(|id| id.to_string() == value)
        {
            Some(id) => Some(id),
            None => return resource::invalid_cursor(),
        },
        Ok(None) => None,
        Err(error) => return *error,
    };
    let page = match state.core.client_bans(after, limit) {
        Ok(page) => page,
        Err(_) => return out_of_range_response("limit", 1, 100),
    };
    let entries: Vec<_> = page
        .entries
        .into_iter()
        .map(|entry| {
            let (scope, target) = describe(entry.key);
            let origin = match entry.origin {
                BanOrigin::Automatic => "automatic",
                BanOrigin::Upload => "upload",
                BanOrigin::UploadQueue => "uploadQueue",
                BanOrigin::DownloadSource => "downloadSource",
            };
            json!({"id":entry.id.to_string(), "scope":scope, "target":target,
            "origin":origin, "expiresInSeconds":entry.expires_in_seconds})
        })
        .collect();
    let next = page
        .next_after
        .map(|id| resource::encode_cursor("bans", &id.to_string()));
    let more = next.is_some();
    Json(resource::page_document(entries, next, more, None)).into_response()
}

pub(crate) async fn revoke_client_ban(
    State(state): State<RestState>,
    Path(id): Path<String>,
) -> Response {
    let Some(id) = uuid::Uuid::try_parse(&id)
        .ok()
        .filter(|value| value.to_string() == id)
    else {
        return api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            "invalid ban id",
        )
        .into_response();
    };
    match state.core.revoke_client_ban(id).await {
        Some(key) => {
            let (scope, _) = describe(key);
            api_ok(json!({"ok":true, "scope":scope, "revoked":true})).into_response()
        }
        None => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "ban expired, replaced or absent",
        )
        .into_response(),
    }
}
