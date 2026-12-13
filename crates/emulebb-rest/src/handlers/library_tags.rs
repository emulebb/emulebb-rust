//! Immutable tag resources and explicit, bounded hash assignment actions.

use super::prelude::*;
use super::resource::{
    HashOutcome, decode_cursor, encode_cursor, invalid, invalid_cursor, item_document,
    page_document, wire_json,
};
use crate::ErrorCode;
use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use emulebb_core::LibraryTagError;
use emulebb_core::{LibraryTagChange, LibraryTagRequest, LibraryTagValue};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assign {
    tag: String,
    hashes: Vec<String>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Paging {
    limit: Option<usize>,
    cursor: Option<String>,
}

fn error(error: anyhow::Error) -> Response {
    match error.downcast_ref::<LibraryTagError>() {
        Some(LibraryTagError::InvalidName) => invalid("invalid tag name"),
        Some(LibraryTagError::AlreadyExists) => api_error(
            StatusCode::CONFLICT,
            ErrorCode::TagNameConflict,
            "tag name already exists",
        )
        .into_response(),
        Some(LibraryTagError::NotFound) => missing("library tag not found"),
        Some(LibraryTagError::UnknownFile) => missing("library file not found"),
        None => super::persistence::persistence_error(error),
    }
}
fn missing(message: &'static str) -> Response {
    api_error(StatusCode::NOT_FOUND, ErrorCode::NotFound, message).into_response()
}
fn unexpected() -> Response {
    super::persistence::persistence_error(emulebb_core::PersistenceError::Worker.into())
}

fn tag_json(status: StatusCode, body: Result<Bytes, emulebb_core::PersistenceError>) -> Response {
    match body {
        Ok(bytes) => {
            let mut response = wire_json(bytes);
            *response.status_mut() = status;
            response
        }
        Err(error) => super::persistence::persistence_error(error.into()),
    }
}

pub(crate) async fn create_library_tag(State(state): State<RestState>, body: Bytes) -> Response {
    let request = match parse_required_json_body::<Create>(&body) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    match state
        .core
        .library_tags(&LibraryTagRequest::Create(request.name))
        .await
    {
        Err(value) => error(value),
        Ok(reply) => {
            let LibraryTagValue::Tag(Some(tag)) = reply.value() else {
                return unexpected();
            };
            let location = format!("/api/v1/library/tags/{}", tag.name);
            let mut response = tag_json(
                StatusCode::CREATED,
                reply.into_json(|value| match value {
                    LibraryTagValue::Tag(Some(tag)) => item_document(tag),
                    _ => unreachable!(),
                }),
            );
            if response.status() == StatusCode::CREATED {
                response.headers_mut().insert(
                    header::LOCATION,
                    location.parse().expect("ASCII tag identity"),
                );
            }
            response
        }
    }
}
pub(crate) async fn library_tag(
    State(state): State<RestState>,
    Path(name): Path<String>,
) -> Response {
    match state.core.library_tags(&LibraryTagRequest::Get(name)).await {
        Err(value) => error(value),
        Ok(reply) => match reply.value() {
            LibraryTagValue::Tag(None) => missing("library tag not found"),
            LibraryTagValue::Tag(Some(_)) => tag_json(
                StatusCode::OK,
                reply.into_json(|value| match value {
                    LibraryTagValue::Tag(Some(tag)) => item_document(tag),
                    _ => unreachable!(),
                }),
            ),
            _ => unexpected(),
        },
    }
}
pub(crate) async fn delete_library_tag(
    State(state): State<RestState>,
    Path(name): Path<String>,
) -> Response {
    match state
        .core
        .library_tags(&LibraryTagRequest::Delete(name))
        .await
    {
        Err(value) => error(value),
        Ok(reply) => match reply.value() {
            LibraryTagValue::Deleted(true) => StatusCode::NO_CONTENT.into_response(),
            LibraryTagValue::Deleted(false) => missing("library tag not found"),
            _ => unexpected(),
        },
    }
}
async fn list(state: RestState, hash: Option<String>, raw: Option<String>) -> Response {
    let query = match parse_optional_query::<Paging>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let limit = query.limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return out_of_range_response("limit", 1, 200).into_response();
    }
    let scope = hash.as_ref().map_or_else(
        || "library-tags".into(),
        |hash| format!("library-file-tags:{hash}"),
    );
    let after = match query
        .cursor
        .as_deref()
        .map(|cursor| decode_cursor(cursor, &scope))
        .transpose()
    {
        Ok(value) => value,
        Err(error) => return *error,
    };
    if after
        .as_deref()
        .is_some_and(|name| !emulebb_core::valid_category_name(name))
    {
        return invalid_cursor();
    }
    match state
        .core
        .library_tags(&LibraryTagRequest::Page { hash, after, limit })
        .await
    {
        Err(value) => error(value),
        Ok(reply) => {
            let (next, more) = match reply.value() {
                LibraryTagValue::Page(Some(value)) => (
                    value
                        .next_after
                        .as_deref()
                        .map(|name| encode_cursor(&scope, name)),
                    value.has_more,
                ),
                LibraryTagValue::Page(None) => return missing("library file not found"),
                _ => return unexpected(),
            };
            tag_json(
                StatusCode::OK,
                reply.into_json(|value| match value {
                    LibraryTagValue::Page(Some(value)) => {
                        page_document(value.tags, next, more, None)
                    }
                    _ => unreachable!(),
                }),
            )
        }
    }
}
pub(crate) async fn library_tags(
    State(state): State<RestState>,
    RawQuery(raw): RawQuery,
) -> Response {
    list(state, None, raw).await
}
pub(crate) async fn library_file_tags(
    State(state): State<RestState>,
    Path(hash): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    list(state, Some(hash), raw).await
}

async fn change(state: RestState, body: Bytes, assigned: bool) -> Response {
    let request = match parse_required_json_body::<Assign>(&body) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    match state
        .core
        .library_tags(&LibraryTagRequest::Change {
            tag: request.tag,
            hashes: request.hashes,
            assigned,
        })
        .await
    {
        Err(value) => error(value),
        Ok(reply) => {
            if !matches!(reply.value(), LibraryTagValue::Assignments(_)) {
                return unexpected();
            }
            tag_json(
                StatusCode::MULTI_STATUS,
                reply.into_json(|value| {
                    let LibraryTagValue::Assignments(values) = value else {
                        unreachable!()
                    };
                    let outcomes = values
                        .into_iter()
                        .map(|value| match value.change {
                            LibraryTagChange::Changed => HashOutcome::success(value.hash, true),
                            LibraryTagChange::Unchanged => HashOutcome::success(value.hash, false),
                            LibraryTagChange::NotFound => HashOutcome::failed(
                                value.hash,
                                StatusCode::NOT_FOUND,
                                ErrorCode::NotFound,
                                "library file not found",
                                serde_json::json!({}),
                            ),
                            LibraryTagChange::Failed(error) => {
                                let (status, code, details) =
                                    super::persistence::persistence_fields(&error);
                                HashOutcome::failed(
                                    value.hash,
                                    status,
                                    code,
                                    error.to_string(),
                                    details,
                                )
                            }
                        })
                        .collect::<Vec<_>>();
                    item_document(outcomes)
                }),
            )
        }
    }
}
pub(crate) async fn add_library_file_tags(State(state): State<RestState>, body: Bytes) -> Response {
    change(state, body, true).await
}
pub(crate) async fn remove_library_file_tags(
    State(state): State<RestState>,
    body: Bytes,
) -> Response {
    change(state, body, false).await
}
