//! Durable download resources; execution geometry and evidence are separate pages.
mod actions;
mod browse;
mod sources;
pub(crate) use actions::{download_remove, download_start, download_stop, download_verify};
pub(crate) use browse::{
    download_comments, download_parts, download_source, download_sources, downloads,
};
pub(crate) use sources::*;

use super::resource::{invalid, invalid_cursor, item_document, page, wire_json};
use crate::handlers::prelude::*;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emulebb_core::{
    DownloadCreate, DownloadCreateReply, DownloadPatchError, DownloadSourceId, DownloadUpdate,
    JobId, PersistenceError,
};
use serde::{Deserialize, Serialize};

fn missing() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        "download not found",
    )
    .into_response()
}
fn job_id(value: &str) -> Result<JobId, Box<Response>> {
    value
        .parse()
        .map_err(|_| Box::new(invalid("id must be a positive decimal i64 string")))
}

fn source_id(value: &str) -> Result<DownloadSourceId, Box<Response>> {
    value
        .parse()
        .map_err(|_| Box::new(invalid("sourceId must be a positive decimal i64 string")))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PageQuery {
    limit: Option<usize>,
    cursor: Option<String>,
}
impl PageQuery {
    fn limit(&self) -> Result<usize, Box<Response>> {
        let limit = self.limit.unwrap_or(100);
        if !(1..=200).contains(&limit) {
            return Err(Box::new(out_of_range_response("limit", 1, 200)));
        }
        Ok(limit)
    }
    fn boundary(&self, scope: &str) -> Result<Option<u64>, Box<Response>> {
        self.cursor
            .as_deref()
            .map(|value| decode_cursor(value, scope))
            .transpose()
    }
}
fn encode_cursor(scope: &str, position: u64) -> String {
    super::resource::encode_cursor(scope, &position.to_string())
}
fn decode_cursor(value: &str, scope: &str) -> Result<u64, Box<Response>> {
    let position = super::resource::decode_cursor(value, scope)?;
    if !position.bytes().all(|byte| byte.is_ascii_digit())
        || (position.len() > 1 && position.starts_with('0'))
    {
        return Err(Box::new(invalid_cursor()));
    }
    position.parse().map_err(|_| Box::new(invalid_cursor()))
}

pub(crate) async fn create_download(State(state): State<RestState>, body: Bytes) -> Response {
    let request = match parse_required_json_body::<DownloadCreate>(&body) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    match state.core.create_download(request).await {
        Ok((created, value)) => creation_response(created, value),
        Err(error) => download_creation_error(error),
    }
}

pub(super) fn creation_response(created: bool, download: DownloadCreateReply) -> Response {
    let id = download.id;
    let bytes = match download.into_json(item_document) {
        Ok(bytes) => bytes,
        Err(error) => {
            let error = match (created, error) {
                (true, PersistenceError::TooLarge) => PersistenceError::CommittedReplyTooLarge,
                (true, _) => PersistenceError::CommittedAfterWorkerFailure,
                (false, _) => PersistenceError::Worker,
            };
            return download_creation_error(error.into());
        }
    };
    let mut response = wire_json(bytes);
    if created {
        *response.status_mut() = StatusCode::CREATED;
        response.headers_mut().insert(
            axum::http::header::LOCATION,
            format!("/api/v1/downloads/{id}")
                .parse()
                .expect("allocated download identity is a valid path"),
        );
    }
    response
}
pub(crate) async fn download(State(state): State<RestState>, Path(id): Path<String>) -> Response {
    let id = match job_id(&id) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    match state.core.download_detail(id).await {
        Ok(Some(value)) => {
            super::resource::retained_json(&value, &super::resource::item_document(&*value))
        }
        Ok(None) => missing(),
        Err(error) => super::persistence::persistence_error(error),
    }
}
pub(crate) async fn update_download(
    State(state): State<RestState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let id = match job_id(&id) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let update = match parse_required_json_body::<DownloadUpdate>(&body) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    match state.core.patch_download(id, update).await {
        Ok(emulebb_core::DownloadChange::NotFound) => missing(),
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => match error.downcast_ref::<DownloadPatchError>() {
            Some(
                DownloadPatchError::NameFixed
                | DownloadPatchError::NameChanged
                | DownloadPatchError::SizeConflict
                | DownloadPatchError::Stale,
            ) => api_error(
                StatusCode::CONFLICT,
                ErrorCode::DownloadConflict,
                error.to_string(),
            )
            .into_response(),
            Some(DownloadPatchError::CategoryNotFound) => api_error(
                StatusCode::NOT_FOUND,
                ErrorCode::NotFound,
                error.to_string(),
            )
            .into_response(),
            _ => super::persistence::persistence_error(error),
        },
    }
}
