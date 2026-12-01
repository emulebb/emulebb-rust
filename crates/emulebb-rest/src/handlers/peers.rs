use axum::{
    extract::{Path, RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

use super::{persistence::persistence_error, prelude::*, resource::invalid};
use crate::ErrorCode;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Paging {
    offset: Option<usize>,
    limit: Option<usize>,
    user_hash: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerBrowseQuery {
    pub(crate) offset: Option<usize>,
    pub(crate) limit: Option<usize>,
    pub(crate) filter: Option<String>,
    pub(crate) directory: Option<String>,
}

impl PeerBrowseQuery {
    pub(crate) fn into_query(self) -> Result<emulebb_core::PeerBrowseQuery, Response> {
        if self.filter.as_ref().is_some_and(|value| value.len() > 256)
            || self
                .directory
                .as_ref()
                .is_some_and(|value| value.len() > 4096)
        {
            return Err(invalid(
                "peer browse filter or directory exceeds its byte limit",
            ));
        }
        let (offset, limit) = page_window(self.offset, self.limit)?;
        Ok(emulebb_core::PeerBrowseQuery {
            offset,
            limit,
            filter: self.filter.unwrap_or_default(),
            directory: self.directory,
        })
    }
}

fn page_window(offset: Option<usize>, limit: Option<usize>) -> Result<(usize, usize), Response> {
    let offset = offset.unwrap_or_default();
    if offset > 100_000 {
        return Err(invalid("offset must be between 0 and 100000"));
    }
    let limit = limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return Err(out_of_range_response("limit", 1, 200).into_response());
    }
    Ok((offset, limit))
}

fn missing_peer() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        "peer or browse not found",
    )
    .into_response()
}

fn peer_id(text: &str) -> Option<i64> {
    let id: i64 = text.parse().ok()?;
    (id > 0 && id.to_string() == text).then_some(id)
}

pub(crate) async fn known_peers(
    State(state): State<RestState>,
    RawQuery(raw): RawQuery,
) -> Response {
    let query = match parse_optional_query::<Paging>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let (offset, limit) = match page_window(query.offset, query.limit) {
        Ok(page) => page,
        Err(error) => return error,
    };
    let hash = if let Some(value) = query.user_hash {
        let mut hash = [0; 16];
        if hex::decode_to_slice(value, &mut hash).is_err() {
            return invalid("userHash must be a 32-digit hexadecimal string");
        }
        Some(hash)
    } else {
        None
    };
    match state.core.known_peers(offset, limit + 1, hash).await {
        Ok(mut items) => {
            let has_more = items.len() > limit;
            items.truncate(limit);
            api_ok(json!({"items":items,"offset":offset,"hasMore":has_more})).into_response()
        }
        Err(error) => persistence_error(error),
    }
}

pub(crate) async fn peer_browse(
    State(state): State<RestState>,
    Path(peer): Path<String>,
) -> Response {
    let Some(id) = peer_id(&peer) else {
        return invalid("invalid peerId");
    };
    match state.core.browse_known_peer(id).await {
        Ok(Some(start)) => api_ok(json!({
            "ok":true,"alreadyPending":start.already_pending,"searchId":start.search_id.to_string()
        }))
        .into_response(),
        Ok(None) => missing_peer(),
        Err(error) => persistence_error(error),
    }
}

pub(crate) fn browse_page_response(page: emulebb_core::PeerBrowsePage) -> Response {
    let files: Vec<_> = page
        .files
        .into_iter()
        .map(|row| {
            json!({
                "directory":row.directory.as_deref(),
                "fileHash":row.file.file_hash.to_string(),
                "displayName":row.file.display_name,
                "sizeBytes":row.file.file_size,
            })
        })
        .collect();
    api_ok(json!({
        "searchId":page.search_id.to_string(),"status":page.status.as_str(),
        "offset":page.offset,"total":page.total,"files":files
    }))
    .into_response()
}

pub(crate) async fn peer_browse_page(
    State(state): State<RestState>,
    Path((peer, browse)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(id) = peer_id(&peer) else {
        return invalid("invalid peerId");
    };
    let Some(search) = browse
        .parse::<u64>()
        .ok()
        .filter(|id| *id != 0 && id.to_string() == browse)
    else {
        return invalid("invalid searchId");
    };
    let query = match parse_optional_query::<PeerBrowseQuery>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let query = match query.into_query() {
        Ok(page) => page,
        Err(error) => return error,
    };
    match state.core.known_peer_browse_page(id, search, query).await {
        Ok(Some(page)) => browse_page_response(page),
        Ok(None) => missing_peer(),
        Err(error) => persistence_error(error),
    }
}

pub(crate) async fn peer_browse_snapshot(
    State(state): State<RestState>,
    Path(peer): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(id) = peer_id(&peer) else {
        return invalid("invalid peerId");
    };
    let query = match parse_optional_query::<PeerBrowseQuery>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let query = match query.into_query() {
        Ok(page) => page,
        Err(error) => return error,
    };
    match state.core.saved_peer_browse_page(id, query).await {
        Ok(Some(page)) => api_ok(json!(page)).into_response(),
        Ok(None) => missing_peer(),
        Err(error) => persistence_error(error),
    }
}
