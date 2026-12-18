//! `/.well-known` documents: the PACC JSON and the CalDAV/CardDAV bootstrap redirects.

use axum::extract::State;
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any};

use super::AppState;
use super::lookup::{by_host, request_host};
use super::reply::{JSON, internal_error};
use crate::format::pacc::{self, PaccError};
use crate::provider::{Catalog, WebProtocol};

/// The same bytes for every domain of a provider: the digest in DNS covers them.
pub(super) async fn pacc_document(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(provider) = by_host(&state.catalog, &headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match pacc::render(provider) {
        Ok(body) => ([(CONTENT_TYPE, JSON)], body).into_response(),
        Err(PaccError::Json(e)) => internal_error("rendering pacc", e),
        // Not expressible in PACC; `disco check` says why.
        Err(
            PaccError::TextServer(_)
            | PaccError::Username
            | PaccError::UrlPort(_)
            | PaccError::Name
            | PaccError::ShortName,
        ) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) fn dav_route(protocol: WebProtocol, own_path: &'static str) -> MethodRouter<AppState> {
    any(
        move |State(state): State<AppState>, headers: HeaderMap| async move {
            dav_redirect(&state.catalog, &headers, protocol, own_path)
        },
    )
}

/// 301 to the configured URL; the target never comes from the request.
fn dav_redirect(
    catalog: &Catalog,
    headers: &HeaderMap,
    protocol: WebProtocol,
    own_path: &'static str,
) -> Response {
    let Some(provider) = by_host(catalog, headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(service) = provider.web_services().find(|w| w.protocol == protocol) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // A URL naming this very resource would redirect to itself.
    let url = &service.url;
    if url.path() == own_path
        && url.port().is_none_or(|p| p == 443)
        && request_host(headers).as_ref() == Some(url.host())
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match HeaderValue::from_str(url.as_str()) {
        Ok(location) => (StatusCode::MOVED_PERMANENTLY, [(LOCATION, location)]).into_response(),
        Err(e) => internal_error("DAV redirect location", e),
    }
}
