//! IP filter REST handlers (`/ip-filter` and reload operation).

use axum::{extract::State, http::StatusCode, response::IntoResponse};

use crate::handlers::prelude::*;

pub(crate) async fn ip_filter(State(state): State<RestState>) -> impl IntoResponse {
    api_ok(state.core.ip_filter_status())
}

pub(crate) async fn reload_ip_filter(State(state): State<RestState>) -> impl IntoResponse {
    match state.core.reload_ip_filter_status().await {
        Ok(status) => api_ok(status).into_response(),
        Err(error) if error.is::<tokio::sync::TryLockError>() => {
            super::resource::retry_after_capacity(
                api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ErrorCode::ServiceBusy,
                    "an IP filter reload is already running",
                )
                .into_response(),
            )
        }
        Err(error) if error.is::<tokio::task::JoinError>() => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
            "IP filter reload worker failed",
        )
        .into_response(),
        Err(error) => api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidArgument,
            error.to_string(),
        )
        .into_response(),
    }
}
