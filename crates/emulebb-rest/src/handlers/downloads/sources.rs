use super::*;
use crate::ErrorCode;
use crate::handlers::peers::{PeerBrowseQuery, browse_page_response};
use axum::extract::RawQuery;
use serde_json::json;

enum Action {
    AddFriend,
    RemoveFriend,
    Remove,
    Ban,
    Unban,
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
        Action::Ban => state
            .core
            .ban_download_source(id, source_id)
            .await
            .map(|value| value.map(|banned| json!({"ok":true,"banned":banned}))),
        Action::Unban => state
            .core
            .unban_download_source(id, source_id)
            .await
            .map(|value| value.map(|banned| json!({"ok":true,"banned":banned}))),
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
        Ok(Some(start)) => api_ok(json!({
            "ok": true,
            "alreadyPending": start.already_pending,
            "searchId": start.search_id.to_string(),
        }))
        .into_response(),
        Ok(None) => missing_browse(),
        Err(error) => super::super::persistence::persistence_error(error),
    }
}

pub(crate) async fn download_source_browse_page(
    State(state): State<RestState>,
    Path((id, source, search_id)): Path<(String, String, String)>,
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
    let Some(search_id) = search_id
        .parse::<u64>()
        .ok()
        .filter(|value| *value != 0 && value.to_string() == search_id)
    else {
        return invalid("searchId must be a positive decimal u64 string");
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
        .filtered_download_source_browse_page(id, source_id, search_id, query)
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
) -> Response {
    apply(state, path, Action::Ban).await
}
pub(crate) async fn download_source_unban(
    state: State<RestState>,
    path: Path<(String, String)>,
) -> Response {
    apply(state, path, Action::Unban).await
}
