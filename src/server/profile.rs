//! Apple configuration profile download, signed when `[sign]` is set.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, RawQuery, State};
use axum::http::header::{ACCEPT, CONTENT_DISPOSITION, CONTENT_TYPE, HOST, ORIGIN, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::AppState;
use super::lookup::{by_address, served_host};
use super::reply::{body_error, internal_error};
use super::setup::{Profile, setup};
use crate::address::{Address, Domain};
use crate::format::mobileconfig;
use crate::provider::Provider;
use crate::sign::{Refused, Signing};

pub(super) const PROFILE_TYPE: &str = "application/x-apple-aspen-config";

#[derive(Debug, Deserialize)]
pub(super) struct ProfileForm {
    emailaddress: String,
    /// The setup page's language, for its 503 note.
    lang: Option<String>,
}

pub(super) async fn profile(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    form: Result<Form<ProfileForm>, FormRejection>,
) -> Response {
    if cross_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // The form is in the body; a query only serves to dodge a proxy's per-path limit.
    if query.is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let form = match form {
        Ok(Form(f)) => f,
        Err(e) => return body_error(e.status()),
    };
    let Ok(address) = Address::parse(&form.emailaddress) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(provider) = by_address(&state.catalog, &address).filter(|p| p.has_incoming()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Signed: one profile per provider, without the address, so a request reuses a
    // signature rather than spending one. Unsigned costs nothing, so it is prefilled.
    if let Some(signing) = &state.signing {
        // With per_address, prefilled too while the budget has more than its reserve.
        if state.per_address
            && let Some(signed) = own(signing, provider, &address).await
        {
            return download(address.domain(), Bytes::from_owner(signed));
        }
        let signed = match signing.shared(&provider.id) {
            Some(signed) => Ok(signed),
            None => match mobileconfig::render(provider, None) {
                Ok(body) => signing.sign_shared(&provider.id, body).await,
                Err(e) => return internal_error("rendering profile", e),
            },
        };
        match signed {
            Ok(signed) => return download(address.domain(), Bytes::from_owner(signed)),
            // Unsigned anyway, so prefilled as without [sign].
            Err(Refused::NotValid) => {}
            Err(e) => {
                return match e.retry_after() {
                    Some(wait) => unavailable(&state, &headers, &form, wait),
                    None => internal_error("signing profile", e),
                };
            }
        }
    }
    match mobileconfig::render(provider, Some(&address)) {
        Ok(body) => download(address.domain(), Bytes::from(body)),
        Err(e) => internal_error("rendering profile", e),
    }
}

/// The profile signed for `address`, or `None` to fall back to the shared one.
async fn own(signing: &Arc<Signing>, provider: &Provider, address: &Address) -> Option<Arc<[u8]>> {
    let key = address.to_string();
    if let Some(signed) = signing.own(&key) {
        return Some(signed);
    }
    let body = mobileconfig::render(provider, Some(address)).ok()?;
    signing.sign_own(&key, body).await.ok()
}

fn download(domain: &Domain, body: Bytes) -> Response {
    // The domain is LDH, so it needs no quoting rules beyond the quotes.
    let disposition = format!("attachment; filename=\"{domain}.mobileconfig\"");
    match HeaderValue::try_from(disposition) {
        Ok(d) => (
            [
                (CONTENT_TYPE, HeaderValue::from_static(PROFILE_TYPE)),
                (CONTENT_DISPOSITION, d),
            ],
            body,
        )
            .into_response(),
        Err(e) => internal_error("profile Content-Disposition", e),
    }
}

/// 503 with `Retry-After`. A browser that posted the setup page's
/// form gets that page back with a note, not a blank error.
fn unavailable(
    state: &AppState,
    headers: &HeaderMap,
    form: &ProfileForm,
    retry_after: u64,
) -> Response {
    // The page only for a host it serves: else `setup` would turn the 503 into a 404.
    let served = served_host(&state.catalog, headers).is_some();
    let mut res = if navigation(headers) && served {
        setup(
            state,
            headers,
            form.lang.as_deref(),
            Some(&form.emailaddress),
            Profile::Unavailable,
        )
    } else {
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    };
    res.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after));
    res
}

/// A page load, which shows what comes back, as opposed to a script or a client app.
fn navigation(headers: &HeaderMap) -> bool {
    match headers.get("sec-fetch-mode") {
        Some(mode) => mode.as_bytes() == b"navigate",
        None => headers
            .get(ACCEPT)
            .is_some_and(|a| a.as_bytes().windows(9).any(|w| w == b"text/html")),
    }
}

/// A post another page made, even one on a sibling host: it would spend a signature on
/// that page's visitors. `Sec-Fetch-Site` where the browser sends it, else an `Origin`
/// for another host; ports are ignored, as a proxy may pass `Host` without one.
pub(super) fn cross_site(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return !matches!(site.as_bytes(), b"same-origin" | b"none");
    }
    let Some(origin) = headers.get(ORIGIN) else {
        return false;
    };
    let from = origin
        .as_bytes()
        .splitn(2, |&b| b == b':')
        .nth(1)
        .and_then(|rest| rest.strip_prefix(b"//"));
    match (from, headers.get(HOST)) {
        (Some(from), Some(to)) => !host_name(from).eq_ignore_ascii_case(host_name(to.as_bytes())),
        // `Origin: null`, or no Host to compare with.
        (None, _) | (_, None) => true,
    }
}

/// `host[:port]` without the port; a bracketed IPv6 literal whole, brackets included.
fn host_name(authority: &[u8]) -> &[u8] {
    let end = if authority.first() == Some(&b'[') {
        authority
            .iter()
            .position(|&b| b == b']')
            .map_or(authority.len(), |i| i + 1)
    } else {
        authority
            .iter()
            .position(|&b| b == b':')
            .unwrap_or(authority.len())
    };
    authority.get(..end).unwrap_or(authority)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::SignError;

    #[test]
    fn a_device_failure_is_a_503_and_a_bug_a_500() {
        let failed = |e| Refused::Failed(e).retry_after();
        assert_eq!(
            failed(SignError::Device("CKR_DEVICE_ERROR".into())),
            Some(60)
        );
        assert_eq!(
            failed(SignError::Unauthorized("CKR_PIN_INCORRECT".into())),
            Some(60)
        );
        assert_eq!(Refused::Locked.retry_after(), Some(60));
        assert_eq!(Refused::Busy.retry_after(), Some(60));
        assert_eq!(Refused::NotValid.retry_after(), None);
        assert_eq!(failed(SignError::Encode("bad DER".into())), None);
    }
}
