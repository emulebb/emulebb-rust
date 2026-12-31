use super::*;
use crate::ErrorCode;
use crate::handlers::bans;
use crate::handlers::peers::{PeerBrowseQuery, browse_page_response, browse_start_response};
use crate::route_metadata::parse_peer_browse_id;
use axum::extract::RawQuery;
use serde_json::json;

enum Action {
    AddFriend,
    RemoveFriend,
    Remove,
    Ban(emulebb_core::BanScope, bool),
}
async fn apply(
    State(state): State<RestState>,
    Path((id, source)): Path<(String, String)>,
    action: Action,
) -> Response {
    let id = match job_id(&id) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let source_id = match source_id(&source) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let result = match action {
        Action::AddFriend => state
            .core
            .add_download_source_friend(id, source_id)
            .await
            .map(|value| value.map(|friend| json!(friend))),
        Action::RemoveFriend => state
            .core
            .remove_download_source_friend(id, source_id)
            .await
            .map(|value| value.map(|_| json!({"ok":true}))),
        Action::Remove => state
            .core
            .remove_download_source(id, source_id)
            .await
            .map(|value| value.map(|_| json!({"ok":true}))),
        Action::Ban(scope, ban) => state
            .core
            .change_download_source_ban(id, source_id, scope, ban)
            .await
            .map(|value| value.map(bans::response)),
    };
    match result {
        Ok(Some(value)) => api_ok(value).into_response(),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "download source or friend not found",
        )
        .into_response(),
        Err(error) => super::super::persistence::persistence_error(error),
    }
}
pub(crate) async fn download_source_browse(
    State(state): State<RestState>,
    Path((id, source)): Path<(String, String)>,
) -> Response {
    let id = match job_id(&id) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let source_id = match source_id(&source) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    match state.core.browse_download_source(id, source_id).await {
        Ok(Some(start)) => browse_start_response(start.search_id, start.already_pending),
        Ok(None) => missing_browse(),
        Err(error) => super::super::persistence::persistence_error(error),
    }
}

pub(crate) async fn download_source_browse_page(
    State(state): State<RestState>,
    Path((id, source, browse_id)): Path<(String, String, String)>,
    RawQuery(raw): RawQuery,
) -> Response {
    let id = match job_id(&id) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let source_id = match source_id(&source) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let browse_id = match parse_peer_browse_id(&browse_id) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let query = match parse_optional_query::<PeerBrowseQuery>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let query = match query.into_query() {
        Ok(window) => window,
        Err(error) => return *error,
    };
    match state
        .core
        .filtered_download_source_browse_page(id, source_id, browse_id, query)
        .await
    {
        Ok(Some(page)) => browse_page_response(page),
        Ok(None) => missing_browse(),
        Err(error) => super::super::persistence::persistence_error(error),
    }
}

fn missing_browse() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        "download source or browse request not found",
    )
    .into_response()
}
pub(crate) async fn download_source_add_friend(
    state: State<RestState>,
    path: Path<(String, String)>,
) -> Response {
    apply(state, path, Action::AddFriend).await
}
pub(crate) async fn download_source_remove_friend(
    state: State<RestState>,
    path: Path<(String, String)>,
) -> Response {
    apply(state, path, Action::RemoveFriend).await
}
pub(crate) async fn download_source_remove(
    state: State<RestState>,
    path: Path<(String, String)>,
) -> Response {
    apply(state, path, Action::Remove).await
}
pub(crate) async fn download_source_ban(
    state: State<RestState>,
    path: Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    match bans::parse_scope(&body) {
        Ok(scope) => apply(state, path, Action::Ban(scope, true)).await,
        Err(error) => *error,
    }
}
pub(crate) async fn download_source_unban(
    state: State<RestState>,
    path: Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    match bans::parse_scope(&body) {
        Ok(scope) => apply(state, path, Action::Ban(scope, false)).await,
        Err(error) => *error,
    }
}
