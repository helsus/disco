//! Raw providers into validated ones: names, domains, username, oauth.

use std::collections::HashMap;

use toml::Spanned;

use super::raw::{Kind, Raw, RawOAuth, RawProvider};
use super::report::{Report, Severity};
use super::server::{check_server_set, servers};
use crate::format::pacc;
use crate::provider::{DomainPattern, HttpsUrl, OAuth, Provider, Server, Username};

const NAME_WARN: usize = 30;
const SHORT_NAME_WARN: usize = 12;
/// Ids go into logs: no room for a forged line.
const MAX_ID: usize = 64;
/// disco's own RFC 6764 routes.
const DAV_BOOTSTRAP: [&str; 2] = [crate::server::CALDAV, crate::server::CARDDAV];

pub(super) fn validate(raw: &Raw, report: &mut Report) -> Vec<Provider> {
    if raw.providers.is_empty() {
        report.push(
            Severity::Warning,
            None,
            "no providers: every request gets 404".into(),
        );
    }
    let mut owners = HashMap::new();
    let mut providers = Vec::new();
    // File order, so a duplicate is reported at its second listing.
    let mut in_file: Vec<_> = raw.providers.iter().collect();
    in_file.sort_by_key(|(id, _)| id.span().start);
    for &(id, p) in &in_file {
        check_id(id, report);
        let domains = domains(id.get_ref(), &p.domains, &mut owners, report);
        let servers = servers(&p.servers, report);
        if let Some(provider) = provider(id, p, domains, servers, report) {
            providers.push(provider);
        }
    }
    // Second pass: a loop can run through another provider's domain.
    let served: Vec<&DomainPattern> = owners
        .keys()
        .filter(|d| **d != DomainPattern::Any)
        .collect();
    for (_, p) in in_file {
        check_dav_loops(p, &served, report);
    }
    providers
}

fn check_id(id: &Spanned<String>, report: &mut Report) {
    let s = id.get_ref();
    let ok = (1..=MAX_ID).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        report.error(
            id.span(),
            format!("provider id {s:?}: letters, digits, _ and - only, 1-{MAX_ID} bytes"),
        );
    }
}

/// A DAV URL on a bootstrap path of a served host would redirect disco to itself. `served`
/// omits the catch-all (it says nothing about DNS); a port other than 443 is another server.
fn check_dav_loops(p: &RawProvider, served: &[&DomainPattern], report: &mut Report) {
    for s in p.servers.get_ref() {
        let r = s.get_ref();
        let (Kind::CalDav | Kind::CardDav, Some(url)) = (r.kind, &r.url) else {
            continue;
        };
        let Ok(parsed) = HttpsUrl::parse(url.get_ref()) else {
            continue;
        };
        if !DAV_BOOTSTRAP.contains(&parsed.path()) || parsed.port().is_some_and(|p| p != 443) {
            continue;
        }
        let host = parsed.host();
        let bare = host.service_parent();
        let mail_domain = served.iter().any(|d| d.matches(host));
        // A service name such as autoconfig.x.com is disco itself; a mail domain may be a
        // website or DAV server of its own, and if disco does answer for it, it gives 404.
        let (severity, why) =
            if bare.is_some_and(|b| mail_domain || served.iter().any(|d| d.matches(&b))) {
                (Severity::Error, "is disco's own bootstrap redirect")
            } else if mail_domain {
                (Severity::Warning, "gets 404 if disco answers for its host")
            } else {
                continue;
            };
        report.push(
            severity,
            Some(url.span()),
            format!(
                "url {:?} {why}; point it at the real DAV server",
                url.get_ref()
            ),
        );
    }
}

fn provider(
    id: &Spanned<String>,
    p: &RawProvider,
    domains: Vec<DomainPattern>,
    servers: Vec<Server>,
    report: &mut Report,
) -> Option<Provider> {
    let name = display_text(
        "name",
        &p.name,
        NAME_WARN,
        " is cut off by some clients",
        report,
    );
    let short_name = p
        .short_name
        .as_ref()
        .map(|s| display_text("short_name", s, SHORT_NAME_WARN, "", report));
    let help_url = p.help_url.as_ref().and_then(|u| https(u, report));
    let username = match &p.username {
        None => Some(Username::default()),
        Some(u) => Username::parse(u.get_ref())
            .map_err(|e| report.error(u.span(), e.to_string()))
            .ok(),
    };
    let oauth = p.oauth.as_ref().and_then(|o| oauth(o, report));
    if p.domains.get_ref().is_empty() {
        report.error(p.domains.span(), "provider serves no domain");
    }
    check_server_set(&servers, p.servers.get_ref(), p.servers.span(), report);
    let provider = Provider {
        id: id.get_ref().as_str().into(),
        name: name.into(),
        short_name: short_name.map(Into::into),
        help_url,
        username: username?,
        domains,
        servers,
        oauth,
    };
    if let Err(e) = pacc::render(&provider) {
        report.warn(id.span(), format!("no PACC document: {e}"));
        if let Some(o) = &p.oauth {
            report.warn(
                o.issuer.span(),
                "oauth is only served in PACC, which this provider cannot use",
            );
        }
    }
    Some(provider)
}

/// Errors on blank text or control characters, warns past `max`; returns the trimmed text.
fn display_text<'a>(
    field: &str,
    s: &'a Spanned<String>,
    max: usize,
    why: &str,
    report: &mut Report,
) -> &'a str {
    let text = s.get_ref().trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        report.error(s.span(), format!("{field} must be non-empty text"));
    } else if text.chars().count() > max {
        report.warn(
            s.span(),
            format!("{field} longer than {max} characters{why}"),
        );
    }
    text
}

fn oauth(o: &RawOAuth, report: &mut Report) -> Option<OAuth> {
    let issuer = https(&o.issuer, report)?;
    if issuer.as_str().contains('?') {
        report.error(o.issuer.span(), "issuer must not have a query");
        return None;
    }
    Some(OAuth {
        issuer,
        username_endpoint: https(&o.username_endpoint, report)?,
    })
}

fn domains<'a>(
    id: &'a str,
    raw: &Spanned<Vec<Spanned<String>>>,
    owners: &mut HashMap<DomainPattern, &'a str>,
    report: &mut Report,
) -> Vec<DomainPattern> {
    let mut out = Vec::new();
    for d in raw.get_ref() {
        let text = d.get_ref().as_str();
        let pattern = match DomainPattern::parse(text) {
            Ok(p) => p,
            Err(e) => {
                report.error(d.span(), format!("domain {text:?}: {e}"));
                continue;
            }
        };
        if let Some(owner) = owners.get(&pattern) {
            let what = if *owner == id {
                format!("domain {text:?} is listed twice")
            } else if pattern == DomainPattern::Any {
                format!("only one provider may be the catch-all \"*\"; {owner:?} already is")
            } else {
                let key = pattern.to_string();
                format!("domain {key:?} is already served by provider {owner:?}")
            };
            report.error(d.span(), what);
            continue;
        }
        owners.insert(pattern.clone(), id);
        out.push(pattern);
    }
    out
}

pub(super) fn https(u: &Spanned<String>, report: &mut Report) -> Option<HttpsUrl> {
    HttpsUrl::parse(u.get_ref())
        .map_err(|e| report.error(u.span(), e.to_string()))
        .ok()
}
