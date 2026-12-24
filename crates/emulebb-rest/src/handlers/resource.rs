//! Shared typed resource envelopes and bounded, collection-scoped cursors.

use crate::ErrorCode;
use crate::envelope::api_error;
use axum::{
    Json,
    body::{Body, Bytes},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Success<T> {
    data: T,
    meta: PageMeta,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PageMeta {
    api_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    has_more: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settings_revision: Option<emulebb_settings::product::SettingsRevision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<u64>,
}
pub(super) fn item<T: Serialize>(status: StatusCode, data: T) -> Response {
    (status, Json(item_document(data))).into_response()
}

pub(super) fn item_document<T: Serialize>(data: T) -> Success<T> {
    Success {
        data,
        meta: PageMeta {
            api_version: "v1",
            next_cursor: None,
            has_more: None,
            settings_revision: None,
            total: None,
        },
    }
}

/// Only callers that proved a refusal before admission or a repeatable read
/// may suggest another attempt. A busy mutation can have committed already.
pub(super) fn retry_after_capacity(mut response: Response) -> Response {
    if response.status() == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
    }
    response
}

/// Borrow the admitted rows for framing. Only exact wire backing needs another
/// allowance; the input remains charged until the handler drops its owner.
pub(super) fn retained_json<T, U: Serialize>(
    owner: &emulebb_core::RetainedRead<T>,
    document: &U,
) -> Response {
    try_retained_json(owner, document).unwrap_or_else(super::persistence::persistence_error)
}

/// Keep the typed refusal available to reads with explicit retry semantics.
pub(super) fn try_retained_json<T, U: Serialize>(
    owner: &emulebb_core::RetainedRead<T>,
    document: &U,
) -> anyhow::Result<Response> {
    let bytes = owner.serialize_json_ref(document)?;
    Ok(wire_json(Bytes::from_owner(bytes)))
}

pub(super) fn library_reply_json<T, U: Serialize>(
    owner: &emulebb_core::LibraryReply<T>,
    document: &U,
) -> Response {
    match owner.serialize_json_ref(document) {
        Ok(bytes) => wire_json(bytes),
        Err(error) => super::persistence::persistence_error(error.into()),
    }
}

pub(super) fn wire_json(bytes: Bytes) -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        Body::from(bytes),
    )
        .into_response()
}
pub(super) fn settings_document<T: Serialize>(
    data: T,
    revision: emulebb_settings::product::SettingsRevision,
) -> Success<T> {
    let mut document = item_document(data);
    document.meta.settings_revision = Some(revision);
    document
}

pub(super) fn page<T: Serialize>(data: T, next_cursor: Option<String>, has_more: bool) -> Response {
    (
        StatusCode::OK,
        Json(Success {
            data,
            meta: PageMeta {
                api_version: "v1",
                next_cursor: Some(next_cursor),
                has_more: Some(has_more),
                settings_revision: None,
                total: None,
            },
        }),
    )
        .into_response()
}
pub(super) fn invalid(message: impl Into<String>) -> Response {
    api_error(StatusCode::BAD_REQUEST, ErrorCode::InvalidArgument, message).into_response()
}

pub(super) fn page_document<T: Serialize>(
    data: T,
    next_cursor: Option<String>,
    has_more: bool,
    total: Option<u64>,
) -> Success<T> {
    Success {
        data,
        meta: PageMeta {
            api_version: "v1",
            next_cursor: Some(next_cursor),
            has_more: Some(has_more),
            settings_revision: None,
            total,
        },
    }
}
pub(super) fn identity(value: &str) -> Result<i64, Box<Response>> {
    value
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == value)
        .ok_or_else(|| Box::new(invalid("identity must be a positive decimal i64 string")))
}
pub(super) fn encode_cursor(scope: &str, position: &str) -> String {
    hex::encode(format!("{scope}|{position}"))
}

pub(super) fn invalid_cursor() -> Response {
    invalid("cursor is invalid for this collection")
}

pub(super) fn decode_cursor(value: &str, scope: &str) -> Result<String, Box<Response>> {
    let reject = || Box::new(invalid_cursor());
    if value.len() > 512 {
        return Err(reject());
    }
    let decoded = hex::decode(value).map_err(|_| reject())?;
    let decoded = std::str::from_utf8(&decoded).map_err(|_| reject())?;
    let prefix = format!("{scope}|");
    let position = decoded
        .strip_prefix(&prefix)
        .filter(|value| !value.is_empty())
        .ok_or_else(reject)?;
    Ok(position.to_owned())
}

/// One ordered outcome for an explicitly selected library hash.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct HashOutcome {
    hash: String,
    status: &'static str,
    http_status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<serde_json::Value>,
}
impl HashOutcome {
    pub(super) fn success(hash: String, changed: bool) -> Self {
        Self {
            hash,
            status: if changed { "accepted" } else { "unchanged" },
            http_status: 200,
            error: None,
        }
    }
    pub(super) fn failed(
        hash: String,
        status: StatusCode,
        code: ErrorCode,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self {
            hash,
            status: "failed",
            http_status: status.as_u16(),
            error: Some(
                serde_json::json!({"code": code, "message": message.into(), "details": details}),
            ),
        }
    }
}
