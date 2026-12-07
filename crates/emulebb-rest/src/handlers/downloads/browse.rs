use super::super::resource;
use super::*;
use crate::ErrorCode;
use axum::extract::RawQuery;
use emulebb_core::{DownloadJobQuery, DownloadJobView};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DownloadsQuery {
    limit: Option<usize>,
    cursor: Option<String>,
    view: Option<String>,
    category: Option<String>,
}
pub(crate) async fn downloads(State(state): State<RestState>, RawQuery(raw): RawQuery) -> Response {
    let query = match parse_optional_query::<DownloadsQuery>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let paging = PageQuery {
        limit: query.limit,
        cursor: query.cursor,
    };
    let limit = match paging.limit() {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let view_name = query.view.as_deref().unwrap_or("unfinished");
    let view = match view_name {
        "unfinished" => DownloadJobView::Unfinished,
        "completed" => DownloadJobView::Completed,
        "all" => DownloadJobView::All,
        _ => return invalid("view must be unfinished, completed or all"),
    };
    if query
        .category
        .as_deref()
        .is_some_and(|name| !emulebb_core::valid_category_name(name))
    {
        return invalid("category must be a valid category name");
    }
    let category_id = match query.category {
        None => None,
        Some(name) => match state.core.category_by_name(&name).await {
            Ok(Some(category)) => Some(category.id),
            Ok(None) if paging.cursor.is_some() => return invalid_cursor(),
            Ok(None) => return page(Vec::<emulebb_core::DownloadSummary>::new(), None, false),
            Err(error) => return super::super::persistence::persistence_error(error),
        },
    };
    // Category names can be reused after deletion. Bind a continuation to
    // the ID of the saved category it was issued for.
    let scope = match category_id {
        Some(id) => format!("downloads:{view_name}:category:{id}"),
        None => format!("downloads:{view_name}:"),
    };
    let before = match paging.boundary(&scope) {
        Ok(None) => None,
        Ok(Some(value)) => match i64::try_from(value)
            .ok()
            .and_then(|value| JobId::new(value).ok())
        {
            Some(id) => Some(id),
            None => return invalid_cursor(),
        },
        Err(error) => return *error,
    };
    match state
        .core
        .download_page(DownloadJobQuery {
            view,
            category_id,
            before,
            limit,
        })
        .await
    {
        Ok(value) => {
            let next = value
                .next_before
                .map(|id| encode_cursor(&scope, id.get() as u64));
            let document = resource::page_document(&value.downloads, next, value.has_more, None);
            resource::retained_json(&value, &document)
        }
        Err(error) => super::super::persistence::persistence_error(error),
    }
}

async fn evidence(
    State(state): State<RestState>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
    kind: &str,
) -> Response {
    let id = match job_id(&id) {
        Ok(id) => id,
        Err(error) => return *error,
    };
    let paging = match parse_optional_query::<PageQuery>(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let limit = match paging.limit() {
        Ok(value) => value,
        Err(error) => return *error,
    };
    let scope = format!("downloads:{id}:{kind}");
    let after = match paging.boundary(&scope) {
        Ok(value) => value,
        Err(error) => return *error,
    };
    if kind == "parts" {
        let after = match after.map(u32::try_from).transpose() {
            Ok(value) => value,
            Err(_) => return invalid_cursor(),
        };
        return match state.core.download_parts_page(id, after, limit).await {
            Ok(Some(value)) => {
                let next = value
                    .next_after
                    .map(|position| encode_cursor(&scope, u64::from(position)));
                let document = resource::page_document(&value.parts, next, value.has_more, None);
                resource::retained_json(&value, &document)
            }
            Ok(None) => missing(),
            Err(error) => super::super::persistence::persistence_error(error),
        };
    }
    let after = match i64::try_from(after.unwrap_or(0)) {
        Ok(value) => value,
        Err(_) => return invalid_cursor(),
    };
    if kind == "sources" {
        return match state.core.download_sources_page(id, after, limit).await {
            Ok(Some(value)) => {
                let next = value
                    .next_after
                    .map(|position| encode_cursor(&scope, position as u64));
                let document = resource::page_document(&value.sources, next, value.has_more, None);
                resource::retained_json(&value, &document)
            }
            Ok(None) => missing(),
            Err(error) => super::super::persistence::persistence_error(error),
        };
    }
    match state.core.download_comments_page(id, after, limit).await {
        Ok(Some(value)) => {
            let next = value
                .next_after
                .map(|position| encode_cursor(&scope, position as u64));
            let document = resource::page_document(&value.comments, next, value.has_more, None);
            resource::retained_json(&value, &document)
        }
        Ok(None) => missing(),
        Err(error) => super::super::persistence::persistence_error(error),
    }
}
pub(crate) async fn download_sources(
    state: State<RestState>,
    id: Path<String>,
    query: RawQuery,
) -> Response {
    evidence(state, id, query, "sources").await
}
pub(crate) async fn download_comments(
    state: State<RestState>,
    id: Path<String>,
    query: RawQuery,
) -> Response {
    evidence(state, id, query, "comments").await
}
pub(crate) async fn download_parts(
    state: State<RestState>,
    id: Path<String>,
    query: RawQuery,
) -> Response {
    evidence(state, id, query, "parts").await
}
pub(crate) async fn download_source(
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
    match state.core.download_source(id, source_id).await {
        Ok(Some(value)) => resource::retained_json(&value, &resource::item_document(&*value)),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "download source not found",
        )
        .into_response(),
        Err(error) => super::super::persistence::persistence_error(error),
    }
}

#[cfg(test)]
mod tests;
