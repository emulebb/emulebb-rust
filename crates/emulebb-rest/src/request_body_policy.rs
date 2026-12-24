//! Single buffering and size policy for authenticated `/api/v1` requests.
//!
//! This middleware owns the REST request-body ceiling. It runs after API-key
//! authentication and before route metadata validation, buffers at most the
//! configured maximum once, and shares those bytes with metadata validation.

use crate::ErrorCode;

use std::error::Error as _;

use axum::{
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::State,
    http::{Request, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body_util::LengthLimitError;

use crate::envelope::api_error;

pub(crate) const MAX_API_REQUEST_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct BufferedApiRequestBody(Bytes);

impl BufferedApiRequestBody {
    pub(crate) fn as_bytes(&self) -> &Bytes {
        &self.0
    }
}

pub(crate) fn shutdown_response() -> Response {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::ServiceBusy,
        "daemon shutdown in progress",
    )
    .into_response()
}

pub(crate) async fn enforce_api_request_body_limit(
    State(stop): State<Option<tokio::sync::watch::Sender<bool>>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let maximum = if request.uri().path() == "/api/v1/settings" {
        emulebb_settings::product::MAX_PATCH_BYTES
    } else {
        MAX_API_REQUEST_BODY_BYTES
    };
    if declared_body_is_oversized(&request, maximum) {
        return payload_too_large_response(maximum);
    }

    let (mut parts, body) = request.into_parts();
    // An authenticated client still sending its body has not entered a
    // handler. Do not hold shutdown open for more bytes. After dispatch,
    // leave the handler (including the shutdown response) alone.
    let buffered = if let Some(stop) = &stop
        && !body.is_end_stream()
    {
        let mut stopping = stop.subscribe();
        tokio::select! {
            biased;
            _ = stopping.wait_for(|requested| *requested) => return shutdown_response(),
            result = to_bytes(body, maximum) => result,
        }
    } else {
        to_bytes(body, maximum).await
    };
    let body = match buffered {
        Ok(body) => body,
        Err(error)
            if error
                .source()
                .is_some_and(|source| source.is::<LengthLimitError>()) =>
        {
            return payload_too_large_response(maximum);
        }
        Err(error) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidArgument,
                format!("invalid request body: {error}"),
            )
            .into_response();
        }
    };

    if stop.as_ref().is_some_and(|sender| *sender.borrow()) {
        return shutdown_response();
    }
    parts
        .extensions
        .insert(BufferedApiRequestBody(body.clone()));
    next.run(Request::from_parts(parts, Body::from(body))).await
}

fn declared_body_is_oversized(request: &Request<Body>, maximum: usize) -> bool {
    request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > maximum as u64)
}

pub(crate) fn payload_too_large_response(maximum: usize) -> Response {
    api_error(
        StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::PayloadTooLarge,
        format!("request body exceeds the {maximum}-byte limit"),
    )
    .into_response()
}
