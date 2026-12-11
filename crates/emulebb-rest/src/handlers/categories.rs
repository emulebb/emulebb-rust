//! Download-category REST handlers.
use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use emulebb_core::{
    CATEGORY_PAGE_MAX_ROWS, CATEGORY_PAGE_WIRE_BYTES, Category, CategoryCreate, CategoryUpdate,
    PersistenceError,
};
use emulebb_ed2k::ed2k_transfer::bounded_json_len;

use super::resource::{decode_cursor, encode_cursor, identity, page_document, wire_json};
use crate::handlers::prelude::*;

const CURSOR_SCOPE: &str = "categories";

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Paging {
    limit: Option<usize>,
    cursor: Option<String>,
}

fn category_page_document(categories: &[Category], next_id: Option<i64>) -> impl Serialize + '_ {
    let cursor = next_id.map(|id| encode_cursor(CURSOR_SCOPE, &id.to_string()));
    page_document(categories, cursor, next_id.is_some(), None)
}

pub(crate) async fn categories(
    State(state): State<RestState>,
    RawQuery(raw): RawQuery,
) -> Response {
    let query = match parse_optional_query::<Paging>(raw.as_deref()) {
        Ok(query) => query,
        Err(error) => return *error,
    };
    let limit = query.limit.unwrap_or(CATEGORY_PAGE_MAX_ROWS);
    if !(1..=CATEGORY_PAGE_MAX_ROWS).contains(&limit) {
        return out_of_range_response("limit", 1, CATEGORY_PAGE_MAX_ROWS as u64);
    }
    let after = match query.cursor.as_deref() {
        Some(cursor) => {
            match decode_cursor(cursor, CURSOR_SCOPE).and_then(|value| identity(&value)) {
                Ok(id) => id,
                Err(error) => return *error,
            }
        }
        None => 0,
    };
    let reply = match state
        .core
        .category_page(after, limit, |next_id| {
            bounded_json_len(
                &category_page_document(&[], next_id),
                CATEGORY_PAGE_WIRE_BYTES,
            )
            .map_err(|_| PersistenceError::Worker)
        })
        .await
    {
        Ok(reply) => reply,
        Err(error) => return category_error(error),
    };
    let page = reply.value();
    let document = category_page_document(&page.categories, page.next_id);
    match reply.serialize_json_ref_with_limit(&document, CATEGORY_PAGE_WIRE_BYTES) {
        Ok(bytes) => wire_json(bytes),
        Err(error) => category_error(error.into()),
    }
}

pub(crate) async fn create_category(
    State(state): State<RestState>,
    body: Bytes,
) -> impl IntoResponse {
    let request = match parse_required_json_body::<CategoryCreate>(&body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    match state.core.create_category(request).await {
        Ok(category) => api_ok(category).into_response(),
        Err(error) => category_error(error),
    }
}

pub(crate) async fn category(
    State(state): State<RestState>,
    Path(category_name): Path<String>,
) -> impl IntoResponse {
    match state.core.category_by_name(&category_name).await {
        Ok(Some(category)) => api_ok(category).into_response(),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "category not found",
        )
        .into_response(),
        Err(error) => category_error(error),
    }
}

pub(crate) async fn update_category(
    State(state): State<RestState>,
    Path(category_name): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let request = match parse_required_json_body::<CategoryUpdate>(&body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    let category_id = match state.core.category_by_name(&category_name).await {
        Ok(Some(category)) => category.id,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                ErrorCode::NotFound,
                "category not found",
            )
            .into_response();
        }
        Err(error) => return category_error(error),
    };
    match state.core.update_category(category_id, request).await {
        Ok(Some(category)) => api_ok(category).into_response(),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "category not found",
        )
        .into_response(),
        Err(error) => category_error(error),
    }
}

pub(crate) async fn delete_category(
    State(state): State<RestState>,
    Path(category_name): Path<String>,
) -> impl IntoResponse {
    let category_id = match state.core.category_by_name(&category_name).await {
        Ok(Some(category)) => category.id,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                ErrorCode::NotFound,
                "category not found",
            )
            .into_response();
        }
        Err(error) => return category_error(error),
    };
    match state.core.delete_category(category_id).await {
        Ok(Some(_category)) => api_ok(json!({ "ok": true })).into_response(),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "category not found",
        )
        .into_response(),
        Err(error) => category_error(error),
    }
}

fn category_error(error: anyhow::Error) -> axum::response::Response {
    if error
        .downcast_ref::<emulebb_core::CategoryNameConflict>()
        .is_some()
    {
        api_error(
            StatusCode::CONFLICT,
            ErrorCode::CategoryNameConflict,
            error.to_string(),
        )
        .into_response()
    } else {
        super::persistence::persistence_error(error)
    }
}
