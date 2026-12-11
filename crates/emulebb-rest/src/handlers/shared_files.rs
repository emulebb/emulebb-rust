//! Library ignore-policy handlers.
use super::persistence::persistence_error;
use super::resource::{item_document, wire_json};
use crate::handlers::prelude::*;
use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emulebb_core::{
    SharedFileIgnorePatternUpdate, SharedFileIgnoreRuleUpdate, SharedFileIgnoresReply,
};

fn ignore_response(reply: anyhow::Result<SharedFileIgnoresReply>) -> Response {
    match reply {
        Ok(reply) => match reply.into_json(item_document) {
            Ok(bytes) => wire_json(bytes),
            Err(error) => persistence_error(error.into()),
        },
        Err(error) => persistence_error(error),
    }
}

pub(crate) async fn shared_file_ignores(State(state): State<RestState>) -> impl IntoResponse {
    ignore_response(state.core.shared_file_ignores().await)
}

pub(crate) async fn add_shared_file_ignore_pattern(
    State(state): State<RestState>,
    body: Bytes,
) -> impl IntoResponse {
    let request = match parse_required_json_body::<SharedFileIgnorePatternUpdate>(&body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    ignore_response(
        state
            .core
            .add_shared_file_ignore_pattern(&request.pattern)
            .await,
    )
}

pub(crate) async fn remove_shared_file_ignore_pattern(
    State(state): State<RestState>,
    RawQuery(raw_query): RawQuery,
) -> impl IntoResponse {
    let query = match parse_optional_query::<SharedFileIgnorePatternQuery>(raw_query.as_deref()) {
        Ok(query) => query,
        Err(response) => return *response,
    };
    let Some(pattern) = query.pattern else {
        return api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            "pattern is required",
        )
        .into_response();
    };
    ignore_response(state.core.remove_shared_file_ignore_pattern(&pattern).await)
}

pub(crate) async fn update_shared_file_ignore_rule(
    State(state): State<RestState>,
    Path(rule_key): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let request = match parse_required_json_body::<SharedFileIgnoreRuleUpdate>(&body) {
        Ok(request) => request,
        Err(response) => return *response,
    };
    ignore_response(
        state
            .core
            .set_shared_file_ignore_rule_enabled(&rule_key, request.enabled)
            .await,
    )
}
