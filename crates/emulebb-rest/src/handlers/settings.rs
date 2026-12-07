//! Canonical settings use one CAS document and the shared profile owner.
use crate::handlers::prelude::*;
use axum::{
    body::Bytes,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emulebb_core::SettingsMutationError;
use emulebb_settings::product::{SettingsError, SettingsPatch};
use serde_json::json;
use std::sync::LazyLock;

fn invalid(error: &SettingsError) -> Response {
    let (status, code) = if *error == SettingsError::DocumentTooLarge {
        (StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::PayloadTooLarge)
    } else {
        (StatusCode::BAD_REQUEST, ErrorCode::InvalidArgument)
    };
    let details = match error {
        SettingsError::Validation(issues) => json!({"issues": issues}),
        _ => json!({}),
    };
    api_error_with_details(status, code, error.to_string(), details).into_response()
}
fn failure(error: anyhow::Error) -> Response {
    match error.downcast_ref::<SettingsMutationError>() {
        Some(SettingsMutationError::Invalid(error)) => invalid(error),
        Some(SettingsMutationError::Conflict { actual }) => api_error_with_details(
            StatusCode::CONFLICT,
            ErrorCode::SettingsConflict,
            "Saved settings changed; read the latest revision.",
            json!({"actualRevision": actual}),
        )
        .into_response(),
        Some(SettingsMutationError::RevisionExhausted) => api_error(
            StatusCode::CONFLICT,
            ErrorCode::SettingsRevisionExhausted,
            "Saved settings revision is exhausted.",
        )
        .into_response(),
        None => super::persistence::persistence_error(error),
    }
}

pub(crate) async fn settings(State(state): State<RestState>) -> Response {
    match state.core.settings().await {
        Ok(reply) => {
            let snapshot = reply.value();
            let document = super::resource::settings_document(snapshot.data(), snapshot.revision());
            super::resource::library_reply_json(&reply, &document)
        }
        Err(error) => failure(error),
    }
}
pub(crate) async fn settings_surface() -> Response {
    // Only compiled defaults and schemas are present. Every response can share
    // the same immutable bytes, including while another client holds a frame.
    static BODY: LazyLock<Result<Bytes, serde_json::Error>> = LazyLock::new(|| {
        let document = super::resource::item_document(emulebb_settings::settings_surface());
        serde_json::to_vec(&document).map(Bytes::from)
    });
    match BODY.as_ref() {
        Ok(bytes) => super::resource::wire_json(bytes.clone()),
        Err(_) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
            "Could not encode the settings surface.",
        )
        .into_response(),
    }
}
pub(crate) async fn update_settings(State(state): State<RestState>, body: Bytes) -> Response {
    let patch = match SettingsPatch::from_json(&body) {
        Ok(patch) => patch,
        Err(error) => return invalid(&error),
    };
    match state.core.update_settings(&patch).await {
        Ok(reply) => match reply.into_json(|snapshot| {
            let revision = snapshot.revision();
            super::resource::settings_document(snapshot.into_data(), revision)
        }) {
            Ok(bytes) => super::resource::wire_json(bytes),
            Err(error) => super::persistence::persistence_error(error.into()),
        },
        Err(error) => failure(error),
    }
}
