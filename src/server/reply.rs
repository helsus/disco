use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};

pub(super) const XML: &str = "text/xml; charset=utf-8";
pub(super) const JSON: &str = "application/json";

pub(super) fn xml(body: std::io::Result<Vec<u8>>) -> Response {
    match body {
        Ok(body) => ([(CONTENT_TYPE, XML)], body).into_response(),
        Err(e) => internal_error("rendering xml", e),
    }
}

/// The cause goes to the log only, never to the client.
pub(super) fn internal_error(what: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "{what}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// 413 for a body over the limit, 400 for anything else wrong with it; never axum's text.
pub(super) fn body_error(status: StatusCode) -> Response {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    }
    .into_response()
}
