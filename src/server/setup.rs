//! The setup page, its form result, and its hashed assets.

use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{
    ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_LANGUAGE, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    USER_AGENT,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::borrow::Cow;

use super::AppState;
use super::lookup::{find_host, record, record_miss, request_host};
use super::middleware::{APPLE, client_family};
use super::reply::{body_error, internal_error};
use crate::address::Address;
use crate::ui;

pub(super) const HTML: &str = "text/html; charset=utf-8";

#[derive(Debug, Deserialize)]
pub(super) struct LangQuery {
    lang: Option<String>,
}

pub(super) async fn setup_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<LangQuery>, QueryRejection>,
) -> Response {
    let lang = query.ok().and_then(|Query(q)| q.lang);
    setup(&state, &headers, lang.as_deref(), None, Profile::Ready)
}

#[derive(Debug, Deserialize)]
pub(super) struct SetupForm {
    emailaddress: Option<String>,
    lang: Option<String>,
}

pub(super) async fn setup_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<SetupForm>, FormRejection>,
) -> Response {
    // Another site could prefill the address, one click from a signature.
    if super::profile::cross_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let form = match form {
        Ok(Form(form)) => form,
        Err(e) => return body_error(e.status()),
    };
    let submitted = form.emailaddress.unwrap_or_default();
    setup(
        &state,
        &headers,
        form.lang.as_deref(),
        Some(submitted.trim()),
        Profile::Ready,
    )
}

/// Whether the profile for a submitted address can be had just now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Profile {
    Ready,
    /// 503, with a note on the page.
    Unavailable,
}

/// The page for the host it is served on; with a submitted address, its result.
pub(super) fn setup(
    state: &AppState,
    headers: &HeaderMap,
    lang: Option<&str>,
    submitted: Option<&str>,
    profile: Profile,
) -> Response {
    let Some(page_host) = request_host(headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((host_provider, host)) = find_host(&state.catalog, &page_host) else {
        record_miss(&page_host);
        return StatusCode::NOT_FOUND.into_response();
    };
    let accept = headers.get(ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
    let apple = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| client_family(ua) == APPLE);
    let address = submitted.map(Address::parse);
    let (status, outcome) = match &address {
        Some(Ok(a)) => {
            let p = state.catalog.find(a.domain());
            let found = match profile {
                Profile::Ready => {
                    record(a.domain(), p);
                    StatusCode::OK
                }
                // The profile handler recorded these already.
                Profile::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            };
            match p {
                Some(p) => (found, ui::Outcome::Found(p, a)),
                None => (StatusCode::NOT_FOUND, ui::Outcome::Unknown(a.domain())),
            }
        }
        Some(Err(_)) => {
            record(&host, Some(host_provider));
            (StatusCode::BAD_REQUEST, ui::Outcome::Invalid)
        }
        None => {
            record(&host, Some(host_provider));
            (StatusCode::OK, ui::Outcome::Form)
        }
    };
    let field = submitted.map_or_else(|| Cow::Owned(format!("@{host}")), Cow::Borrowed);
    let page = ui::Page {
        ui: &state.ui,
        lang: ui::pick(lang, accept),
        host_provider,
        host: &page_host,
        field: &field,
        apple,
        unavailable: profile == Profile::Unavailable,
        outcome,
    };
    match ui::render(&page) {
        Ok(body) => (
            status,
            [
                (CONTENT_TYPE, HeaderValue::from_static(HTML)),
                (CONTENT_SECURITY_POLICY, HeaderValue::from_static(ui::CSP)),
                (CONTENT_LANGUAGE, HeaderValue::from_static(page.lang.code)),
            ],
            body,
        )
            .into_response(),
        Err(e) => internal_error("rendering setup page", e),
    }
}

/// Hashed names cache for a year. The CSP applies when an asset is opened directly: an
/// operator SVG then runs no script. Served for any `Host` on purpose.
pub(super) async fn asset(
    State(state): State<AppState>,
    Path((hash, name)): Path<(String, String)>,
) -> Response {
    match state.ui.asset(&hash, &name) {
        Some((content_type, body)) => (
            [
                (CONTENT_TYPE, content_type),
                (CACHE_CONTROL, "public, max-age=31536000, immutable"),
                (
                    CONTENT_SECURITY_POLICY,
                    "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                ),
            ],
            body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
