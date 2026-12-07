use axum::{
    extract::{Path, RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

use super::{
    persistence::persistence_error,
    prelude::*,
    resource::{decode_cursor, encode_cursor, identity, invalid, invalid_cursor, page},
};
use crate::{ErrorCode, route_metadata::parse_peer_browse_id};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Paging {
    cursor: Option<String>,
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
    pub(crate) fn into_query(self) -> Result<emulebb_core::PeerBrowseQuery, Box<Response>> {
        if self.filter.as_ref().is_some_and(|value| value.len() > 256)
            || self
                .directory
                .as_ref()
                .is_some_and(|value| value.len() > 4096)
        {
            return Err(invalid("peer browse filter or directory exceeds its byte limit").into());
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

fn page_window(
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<(usize, usize), Box<Response>> {
    let offset = offset.unwrap_or_default();
    if offset > emulebb_core::PEER_BROWSE_MAX_OFFSET {
        return Err(out_of_range_response(
            "offset",
            0,
            emulebb_core::PEER_BROWSE_MAX_OFFSET as u64,
        )
        .into());
    }
    let limit = limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return Err(out_of_range_response("limit", 1, 200).into());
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
    let limit = query.limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return out_of_range_response("limit", 1, 200).into_response();
    }
    let hash = if let Some(value) = query.user_hash {
        let mut hash = [0; 16];
        if hex::decode_to_slice(value, &mut hash).is_err() {
            return invalid("userHash must be a 32-digit hexadecimal string");
        }
        Some(hash)
    } else {
        None
    };
    let scope = format!("peers:{}", hash.map(hex::encode).unwrap_or_default());
    let before_id = match query.cursor {
        Some(cursor) => match decode_cursor(&cursor, &scope).and_then(|value| identity(&value)) {
            Ok(id) => Some(id),
            Err(_) => return invalid_cursor(),
        },
        None => None,
    };
    match state.core.known_peers(before_id, limit + 1, hash).await {
        Ok(mut items) => {
            let has_more = items.len() > limit;
            items.truncate(limit);
            let next = has_more.then(|| {
                encode_cursor(
                    &scope,
                    &items.last().expect("a continued page contains peers").id,
                )
            });
            page(items, next, has_more)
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
        Ok(Some(start)) => browse_start_response(start.search_id, start.already_pending),
        Ok(None) => missing_peer(),
        Err(error) => persistence_error(error),
    }
}

pub(crate) fn browse_start_response(browse_id: u64, already_pending: bool) -> Response {
    api_ok(json!({
        "ok": true,
        "alreadyPending": already_pending,
        "browseId": browse_id.to_string(),
    }))
    .into_response()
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
        "browseId":page.search_id.to_string(),"status":page.status.as_str(),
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
    let browse_id = match parse_peer_browse_id(&browse) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let query = match parse_optional_query::<PeerBrowseQuery>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let query = match query.into_query() {
        Ok(page) => page,
        Err(error) => return *error,
    };
    match state
        .core
        .known_peer_browse_page(id, browse_id, query)
        .await
    {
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
        Err(error) => return *error,
    };
    match state.core.saved_peer_browse_page(id, query).await {
        Ok(Some(page)) => api_ok(json!(page)).into_response(),
        Ok(None) => missing_peer(),
        Err(error) => persistence_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_core::{PeerBrowsePage, PeerBrowseStatus};

    #[tokio::test]
    async fn browse_replies_preserve_the_maximum_id_as_a_string() {
        let id = u64::MAX;
        let start = browse_start_response(id, false);
        let page = browse_page_response(PeerBrowsePage {
            search_id: id,
            status: PeerBrowseStatus::Pending,
            total: 0,
            offset: 0,
            files: Vec::new(),
        });
        for (response, expected) in [
            (
                start,
                json!({"ok":true,"alreadyPending":false,"browseId":"18446744073709551615"}),
            ),
            (
                page,
                json!({"browseId":"18446744073709551615","status":"pending","offset":0,"total":0,"files":[]}),
            ),
        ] {
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["data"], expected);
        }
    }
}
