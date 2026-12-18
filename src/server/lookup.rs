//! Provider lookup from the address or `Host`, recorded in the request span.

use std::borrow::Cow;

use axum::http::HeaderMap;
use axum::http::header::HOST;

use crate::address::{Address, Domain};
use crate::provider::{Catalog, Provider};

pub(super) fn by_address<'c>(catalog: &'c Catalog, address: &Address) -> Option<&'c Provider> {
    let found = catalog.find(address.domain());
    record(address.domain(), found);
    found
}

pub(super) fn by_host<'c>(catalog: &'c Catalog, headers: &HeaderMap) -> Option<&'c Provider> {
    lookup_host(catalog, request_host(headers)?).map(|(p, _)| p)
}

/// As `find_host`, and records the span fields.
fn lookup_host(catalog: &Catalog, host: Domain) -> Option<(&Provider, Domain)> {
    let Some((p, d)) = find_host(catalog, &host) else {
        record_miss(&host);
        return None;
    };
    record(&d, Some(p));
    let d = match d {
        Cow::Owned(bare) => bare,
        Cow::Borrowed(_) => host,
    };
    Some((p, d))
}

/// The provider for the address domain, else for `Host`: clients that follow MX
/// (Thunderbird, Outlook mobile) ask the mail host's name with the user's own address.
pub(super) fn resolve_or_host<'c, 'a>(
    catalog: &'c Catalog,
    headers: &HeaderMap,
    address: Option<&'a Address>,
) -> Option<(&'c Provider, Cow<'a, Domain>)> {
    // One record per request: the text log shows every record of a field.
    let Some(a) = address else {
        let host = request_host(headers)?;
        return lookup_host(catalog, host).map(|(p, d)| (p, Cow::Owned(d)));
    };
    if let Some(p) = catalog.find(a.domain()) {
        record(a.domain(), Some(p));
        return Some((p, Cow::Borrowed(a.domain())));
    }
    let Some(host) = request_host(headers) else {
        record(a.domain(), None);
        return None;
    };
    lookup_host(catalog, host).map(|(p, d)| (p, Cow::Owned(d)))
}

/// The host as sent if a provider names it exactly, else without its service label, so
/// `*.example.com` does not swallow `autoconfig.example.com`.
pub(super) fn find_host<'c, 'h>(
    catalog: &'c Catalog,
    host: &'h Domain,
) -> Option<(&'c Provider, Cow<'h, Domain>)> {
    if let Some(p) = catalog.find_exact(host) {
        return Some((p, Cow::Borrowed(host)));
    }
    match host.service_parent() {
        Some(bare) => catalog.find(&bare).map(|p| (p, Cow::Owned(bare))),
        None => catalog.find(host).map(|p| (p, Cow::Borrowed(host))),
    }
}

/// Call once per request: a second call adds to the text log rather than overwriting.
pub(super) fn record(domain: &Domain, provider: Option<&Provider>) {
    let span = tracing::Span::current();
    span.record("domain", domain.as_str());
    if let Some(p) = provider {
        span.record("provider", &*p.id);
    }
}

/// Without the service label.
pub(super) fn record_miss(host: &Domain) {
    record(host.service_parent().as_ref().unwrap_or(host), None);
}

/// `Host`, if a provider serves it; always with a `*` provider.
pub(super) fn served_host(catalog: &Catalog, headers: &HeaderMap) -> Option<Domain> {
    request_host(headers).filter(|h| find_host(catalog, h).is_some())
}

pub(super) fn request_host(headers: &HeaderMap) -> Option<Domain> {
    Domain::from_host(headers.get(HOST)?.to_str().ok()?)
}
