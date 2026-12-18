//! Thunderbird autoconfig, v1.1 and the v1.2 draft.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use serde::Deserialize;

use super::AppState;
use super::lookup::resolve_or_host;
use super::reply::xml;
use crate::address::Address;
use crate::format::autoconfig::{self, Version};
use crate::provider::Catalog;

#[derive(Debug, Deserialize)]
struct AutoconfigQuery {
    emailaddress: Option<String>,
}

pub(super) fn route(version: Version) -> MethodRouter<AppState> {
    get(
        move |State(state): State<AppState>,
              headers: HeaderMap,
              query: Result<Query<AutoconfigQuery>, QueryRejection>| async move {
            autoconfig(&state.catalog, &headers, query, version)
        },
    )
}

fn autoconfig(
    catalog: &Catalog,
    headers: &HeaderMap,
    query: Result<Query<AutoconfigQuery>, QueryRejection>,
    version: Version,
) -> Response {
    // An unusable or unserved address falls back to Host: MX-fallback clients ask
    // autoconfig.<mx domain> with the user's own address.
    let address = query
        .ok()
        .and_then(|Query(q)| q.emailaddress)
        .and_then(|a| Address::parse(&a).ok());
    let Some((provider, domain)) = resolve_or_host(catalog, headers, address.as_ref()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    xml(autoconfig::render(provider, &domain, version))
}
