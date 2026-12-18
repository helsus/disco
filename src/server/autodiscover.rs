//! Outlook autodiscover: POX (XML) and the v2 JSON pointer.

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::AppState;
use super::lookup::{resolve_or_host, served_host};
use super::reply::{JSON, body_error, internal_error, xml};
use crate::address::Address;
use crate::format::{autodiscover, pox_request};
use crate::provider::Catalog;

/// Some clients only GET; the domain then comes from `Host`.
pub(super) async fn pox_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    pox(&state.catalog, &headers, None)
}

pub(super) async fn pox_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(body) => body,
        Err(e) => return body_error(e.status()),
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(request) = pox_request::read(text) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if request
        .schema
        .is_some_and(|s| s != autodiscover::NS_OUTLOOK)
    {
        return xml(autodiscover::invalid_request());
    }
    let address = match request.email.as_deref().map(Address::parse) {
        None => None,
        Some(Ok(a)) => Some(a),
        Some(Err(_)) => return StatusCode::BAD_REQUEST.into_response(),
    };
    pox(&state.catalog, &headers, address.as_ref())
}

/// Without IMAP or POP3 Outlook has nothing to use. On the `Host` fallback, `LoginName` only
/// if it carries the domain, else it names that provider's user of the same local part.
fn pox(catalog: &Catalog, headers: &HeaderMap, address: Option<&Address>) -> Response {
    match resolve_or_host(catalog, headers, address) {
        Some((provider, domain)) if provider.has_incoming() => {
            let fallback = address.is_some_and(|a| a.domain() != domain.as_ref());
            let login = address.filter(|_| !fallback || provider.username.names_domain());
            xml(autodiscover::render(provider, login))
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct V2Query {
    #[serde(rename = "Email", alias = "email")]
    email: Option<String>,
    #[serde(rename = "Protocol", alias = "protocol")]
    protocol: Option<String>,
}

pub(super) async fn v2_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<V2Query>, QueryRejection>,
) -> Response {
    let Ok(Query(q)) = query else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    v2(
        &state.catalog,
        &headers,
        q.protocol.as_deref(),
        q.email.as_deref(),
    )
}

pub(super) async fn v2_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    address: Result<Path<String>, PathRejection>,
    query: Result<Query<V2Query>, QueryRejection>,
) -> Response {
    let (Ok(Path(address)), Ok(Query(q))) = (address, query) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    v2(
        &state.catalog,
        &headers,
        q.protocol.as_deref(),
        Some(&address),
    )
}

/// Only `AutodiscoverV1` gets an answer; every other protocol, `ActiveSync` above all,
/// is 404 so New Outlook falls back to IMAP.
fn v2(
    catalog: &Catalog,
    headers: &HeaderMap,
    protocol: Option<&str>,
    email: Option<&str>,
) -> Response {
    if !protocol.is_some_and(|p| p.eq_ignore_ascii_case("AutodiscoverV1")) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(address) = email.and_then(|e| Address::parse(e).ok()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // No pointer to a POX endpoint that would answer 404.
    if !resolve_or_host(catalog, headers, Some(&address)).is_some_and(|(p, _)| p.has_incoming()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // The pointer names this host, so it must serve a provider.
    let Some(host) = served_host(catalog, headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match autodiscover::v2_pointer(&host) {
        Ok(body) => ([(CONTENT_TYPE, JSON)], body).into_response(),
        Err(e) => internal_error("rendering v2 pointer", e),
    }
}
