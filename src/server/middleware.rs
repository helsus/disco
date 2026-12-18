//! Request middleware: path case, request target checks, forwarded http, security headers, logging.

use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, HOST, LOCATION, REFERRER_POLICY, USER_AGENT,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::uri::PathAndQuery;
use axum::http::{HeaderValue, Method, StatusCode, Uri, Version};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::Instrument as _;

use super::lookup::served_host;
use super::{AppState, HEALTHZ, MAX_URI};

/// Lower-cases the first two segments of `/autodiscover/...` paths; the rest (an
/// address in the v2 path form) is kept as sent.
pub(super) async fn lowercase_autodiscover(mut req: Request, next: Next) -> Response {
    if let Some(uri) = lowercase_path(req.uri()) {
        *req.uri_mut() = uri;
    }
    next.run(req).await
}

pub(super) fn lowercase_path(uri: &Uri) -> Option<Uri> {
    let (first, rest) = uri.path().strip_prefix('/')?.split_once('/')?;
    if !first.eq_ignore_ascii_case("autodiscover") {
        return None;
    }
    let (second, tail) = rest
        .split_once('/')
        .map_or((rest, None), |(s, t)| (s, Some(t)));
    if first == "autodiscover" && !second.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let mut path = format!("/autodiscover/{}", second.to_ascii_lowercase());
    if let Some(tail) = tail {
        path.push('/');
        path.push_str(tail);
    }
    if let Some(q) = uri.query() {
        path.push('?');
        path.push_str(q);
    }
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::try_from(path).ok()?);
    Uri::from_parts(parts).ok()
}

/// A target over `MAX_URI` is 414. Two `Host` headers, or an absolute-form target whose
/// host could disagree with `Host`, are 400 (RFC 9112 3.2): disco and the proxy must agree
/// on the host.
pub(super) async fn check_target(req: Request, next: Next) -> Response {
    let len = req.uri().path_and_query().map_or(0, |pq| pq.as_str().len());
    if len > MAX_URI {
        return StatusCode::URI_TOO_LONG.into_response();
    }
    // RFC 9112 3.2: HTTP/1.1 needs exactly one Host; 1.0 may have none.
    let hosts = req.headers().get_all(HOST).iter().count();
    let missing = hosts == 0 && req.version() == Version::HTTP_11;
    if req.uri().authority().is_some() || hosts > 1 || missing {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // Refused now, not after waiting out the timeout for a body that will not fit.
    let too_big = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > super::MAX_BODY));
    if too_big {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    next.run(req).await
}

/// Plain http seen by the proxy: redirect served hosts to https, refuse the rest. With a `*`
/// provider every host is served, so any `Host` is reflected into `Location`.
pub(super) async fn forwarded_http(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    // Chained proxies append: the first value is the client's leg.
    let plain = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .is_some_and(|first| first.trim().eq_ignore_ascii_case("http"));
    if !plain {
        return next.run(req).await;
    }
    let Some(host) = served_host(&state.catalog, req.headers()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Origin-form only: `OPTIONS *` would give `https://host*`.
    let path = req
        .uri()
        .path_and_query()
        .map(PathAndQuery::as_str)
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/");
    // 302 for GET and HEAD, what Outlook's redirect probe expects; 307 keeps a POST body.
    let status = if matches!(*req.method(), Method::GET | Method::HEAD) {
        StatusCode::FOUND
    } else {
        StatusCode::TEMPORARY_REDIRECT
    };
    match HeaderValue::try_from(format!("https://{host}{path}")) {
        Ok(location) => (status, [(LOCATION, location)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

pub(super) async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Not no-referrer: under it a same-origin form post sends `Origin: null`.
    h.insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.entry(CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    res
}

/// One line per request: route, client family, domain, provider, status.
pub(super) async fn log_request(req: Request, next: Next) -> Response {
    // The route template, never the URI: it may carry an address.
    let matched = req.extensions().get::<MatchedPath>().cloned();
    let route = matched.as_ref().map_or("other", MatchedPath::as_str);
    let client = req
        .headers()
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map_or("other", client_family);
    let span = tracing::info_span!(
        "request",
        method = method_name(req.method()),
        %route,
        client,
        domain = tracing::field::Empty,
        provider = tracing::field::Empty,
    );
    let start = Instant::now();
    let res = next.run(req).instrument(span.clone()).await;
    let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let status = res.status().as_u16();
    // Probes every few seconds would drown the log.
    if route == HEALTHZ {
        span.in_scope(|| tracing::debug!(status, latency_us, "done"));
    } else {
        span.in_scope(|| tracing::info!(status, latency_us, "done"));
    }
    res
}

/// A method from a fixed list: an extension method is whatever the client sent.
fn method_name(m: &Method) -> &'static str {
    const KNOWN: [&str; 11] = [
        "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT", "PROPFIND",
        "REPORT",
    ];
    KNOWN
        .into_iter()
        .find(|k| *k == m.as_str())
        .unwrap_or("other")
}

/// The family of Apple devices, which the setup page also puts first.
pub(super) const APPLE: &str = "apple";

pub(super) fn client_family(ua: &str) -> &'static str {
    const FAMILIES: [(&str, &str); 8] = [
        ("OutlookMobileCloudService", "ms-autodetect"),
        ("Thunderbird", "thunderbird"),
        ("K-9", "k9"),
        ("Outlook", "outlook"),
        ("Microsoft Office", "outlook"),
        ("iPhone", APPLE),
        ("iPad", APPLE),
        ("Macintosh", APPLE),
    ];
    FAMILIES
        .iter()
        .find(|(needle, _)| ua.contains(needle))
        .map_or("other", |(_, family)| family)
}

/// 408 when a handler, reading its body included, takes longer than `TIMEOUT`.
pub(super) async fn timeout(req: Request, next: Next) -> Response {
    tokio::time::timeout(super::TIMEOUT, next.run(req))
        .await
        .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_extension_method_is_not_logged() {
        let m = |s: &str| Method::from_bytes(s.as_bytes()).unwrap();
        assert_eq!(method_name(&m("PROPFIND")), "PROPFIND");
        assert_eq!(method_name(&m("GET")), "GET");
        assert_eq!(method_name(&m("ALICE%40EXAMPLE.COM")), "other");
    }
}
