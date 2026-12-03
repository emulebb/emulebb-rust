//! Shared REST envelope, pagination, and request-parsing helpers.
//!
//! These free functions build the canonical `{data,meta}` / `{error}` response
//! envelopes, validate pagination bounds, and parse JSON bodies / query strings
//! into typed values. Extracted verbatim from `lib.rs` during the
//! maintainability restructuring; behavior is unchanged.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    PageQuery,
    request_body_policy::{MAX_API_REQUEST_BODY_BYTES, payload_too_large_response},
};

pub(crate) use crate::ErrorCode;

pub(crate) fn api_ok<T: Serialize>(data: T) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "data": data,
            "meta": api_meta()
        })),
    )
}

pub(crate) fn api_collection<T: Serialize>(items: Vec<T>) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "data": { "items": items },
            "meta": api_meta()
        })),
    )
}

pub(crate) fn api_collection_page<T: Serialize>(items: Vec<T>, query: PageQuery) -> Response {
    let (offset, limit) = match resolve_page_bounds(query.offset, query.limit) {
        Ok(bounds) => bounds,
        Err(response) => return *response,
    };
    let total = items.len();
    let items = items
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();
    api_ok(json!({
        "items": items,
        "total": total,
        "offset": offset,
        "limit": limit
    }))
    .into_response()
}

pub(crate) fn api_meta() -> Value {
    json!({ "apiVersion": "v1" })
}

pub(crate) fn snapshot_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(100)
}

pub(crate) fn api_error(
    status: StatusCode,
    code: ErrorCode,
    message: impl Into<String>,
) -> (StatusCode, Json<Value>) {
    api_error_with_details(status, code, message, json!({}))
}

pub(crate) fn api_error_with_details(
    status: StatusCode,
    code: ErrorCode,
    message: impl Into<String>,
    details: Value,
) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({
            "error": {
                "code": code,
                "message": message.into(),
                "details": details
            }
        })),
    )
}

pub(crate) fn download_creation_error(error: anyhow::Error) -> Response {
    if error.is::<emulebb_core::MetadataContentConflict>() {
        return api_error(
            StatusCode::CONFLICT,
            ErrorCode::DownloadConflict,
            error.to_string(),
        )
        .into_response();
    }
    if let Some(choice) = error.downcast_ref::<emulebb_core::MetadataLocalContentChoiceRequired>() {
        let availability = match choice.0 {
            emulebb_core::LocalContentAvailability::Present => "present",
            emulebb_core::LocalContentAvailability::Unavailable => "unavailable",
            emulebb_core::LocalContentAvailability::ConfirmedAbsent => "absent",
        };
        return api_error_with_details(
            StatusCode::CONFLICT,
            ErrorCode::LocalContentChoiceRequired,
            error.to_string(),
            json!({"availability":availability}),
        )
        .into_response();
    }
    crate::handlers::persistence::persistence_error(error)
}

/// Builds the canonical out-of-range error for a bounded scalar query field.
/// Kept identical to the emulebb master (`SetBoundedConstraintDetails`) so both
/// stacks emit the same message and `{field, constraint}` details.
pub(crate) fn out_of_range_response(field: &str, min: u64, max: u64) -> Response {
    api_error_with_details(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidArgument,
        format!("{field} is out of range"),
        json!({ "field": field, "constraint": format!("{min}..{max}") }),
    )
    .into_response()
}

/// REST pagination bounds, matching the emulebb master: `limit` in 1..=1000,
/// `offset` in 0..=2147483647. Out-of-range values are rejected (not clamped).
pub(crate) const PAGE_LIMIT_MIN: usize = 1;
pub(crate) const PAGE_LIMIT_MAX: usize = 1000;
pub(crate) const PAGE_OFFSET_MAX: usize = 2_147_483_647;

/// Validates an optional `limit` query value against the published bounds,
/// returning the effective limit (default 100) or a rejection response.
pub(crate) fn resolve_limit(limit: Option<usize>) -> Result<usize, Box<Response>> {
    match limit {
        Some(limit) if !(PAGE_LIMIT_MIN..=PAGE_LIMIT_MAX).contains(&limit) => {
            Err(out_of_range_response("limit", PAGE_LIMIT_MIN as u64, PAGE_LIMIT_MAX as u64).into())
        }
        Some(limit) => Ok(limit),
        None => Ok(100),
    }
}

/// Validates optional `offset`/`limit` query values, returning the effective
/// (offset, limit) pair or a rejection response.
pub(crate) fn resolve_page_bounds(
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<(usize, usize), Box<Response>> {
    let limit = resolve_limit(limit)?;
    let offset = match offset {
        Some(offset) if offset > PAGE_OFFSET_MAX => {
            return Err(out_of_range_response("offset", 0, PAGE_OFFSET_MAX as u64).into());
        }
        Some(offset) => offset,
        None => 0,
    };
    Ok((offset, limit))
}

pub(crate) fn parse_required_json_body<T>(body: &[u8]) -> Result<T, Box<Response>>
where
    T: DeserializeOwned,
{
    // WHY: direct callers of the parser still need the transport's byte limit.
    if body.len() > MAX_API_REQUEST_BODY_BYTES {
        return Err(payload_too_large_response(MAX_API_REQUEST_BODY_BYTES).into());
    }
    let mut decoder = serde_json::Deserializer::from_slice(body);
    T::deserialize(&mut decoder)
        .and_then(|request| {
            decoder.end()?;
            Ok(request)
        })
        .map_err(|error| {
            api_error(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidArgument,
                json_error_message(&error),
            )
            .into_response()
            .into()
        })
}

pub(crate) fn parse_optional_query<T>(query: Option<&str>) -> Result<T, Box<Response>>
where
    T: DeserializeOwned + Default,
{
    match query {
        Some(query) if !query.is_empty() => serde_urlencoded::from_str(query).map_err(|error| {
            api_error(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidArgument,
                structured_error_message(error.to_string()),
            )
            .into_response()
            .into()
        }),
        _ => Ok(T::default()),
    }
}

pub(crate) fn json_error_message(error: &serde_json::Error) -> String {
    structured_error_message(error.to_string())
}

pub(crate) fn structured_error_message(message: String) -> String {
    if let Some(field) = unknown_json_field(&message) {
        return format!("unknown JSON field: {field}");
    }
    trim_json_location(message)
}

pub(crate) fn unknown_json_field(message: &str) -> Option<&str> {
    let (_, rest) = message.split_once("unknown field `")?;
    let (field, _) = rest.split_once('`')?;
    Some(field)
}

pub(crate) fn trim_json_location(message: String) -> String {
    if let Some((prefix, _)) = message.rsplit_once(" at line ") {
        prefix.to_string()
    } else {
        message
    }
}

pub(crate) fn optional_json_body<T>(body: &[u8]) -> Result<T, Box<Response>>
where
    T: DeserializeOwned + Default,
{
    if body.is_empty() {
        Ok(T::default())
    } else {
        parse_required_json_body(body)
    }
}
