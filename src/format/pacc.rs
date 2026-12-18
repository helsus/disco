//! PACC (draft-ietf-mailmaint-pacc-05) JSON and its digest. The bytes are digest-pinned in
//! DNS: fixed field order, compact, no trailing newline, the same for every domain.

use base64ct::{Base64, Encoding as _};
use serde::Serialize;

use crate::hash::sha256;
use crate::provider::{MailProtocol, Provider, Security, WebProtocol};

/// The revision served; printed next to the digest.
pub(crate) const DRAFT: &str = "draft-ietf-mailmaint-pacc-05";
const NAME_MAX: usize = 60;
const SHORT_NAME_MAX: usize = 20;

/// Why a provider has no PACC document. `disco check` prints it as a warning.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PaccError {
    #[error("{0} has no server on implicit TLS and its default port")]
    TextServer(&'static str),
    #[error("username is not %EMAILADDRESS% (PACC uses the full address)")]
    Username,
    #[error("{0} URL has an explicit port")]
    UrlPort(&'static str),
    #[error("name is longer than {NAME_MAX} characters")]
    Name,
    #[error("short_name is longer than {SHORT_NAME_MAX} characters")]
    ShortName,
    #[error("encoding: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Serialize)]
struct Document<'a> {
    protocols: Protocols<'a>,
    authentication: Authentication<'a>,
    info: Info<'a>,
}

#[derive(Serialize)]
struct Protocols<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    jmap: Option<Url<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imap: Option<Host<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pop3: Option<Host<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    submit: Option<Host<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    caldav: Option<Url<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    carddav: Option<Url<'a>>,
}

#[derive(Serialize)]
struct Url<'a> {
    url: &'a str,
}

#[derive(Serialize)]
struct Host<'a> {
    host: &'a str,
}

#[derive(Serialize)]
struct Authentication<'a> {
    #[serde(rename = "oauth-public", skip_serializing_if = "Option::is_none")]
    oauth_public: Option<OAuthPublic<'a>>,
    password: bool,
}

#[derive(Serialize)]
struct OAuthPublic<'a> {
    issuer: &'a str,
    #[serde(rename = "usernameEndpoint")]
    username_endpoint: &'a str,
}

#[derive(Serialize)]
struct Info<'a> {
    provider: ProviderInfo<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    help: Option<Help<'a>>,
}

#[derive(Serialize)]
struct ProviderInfo<'a> {
    name: &'a str,
    #[serde(rename = "shortName", skip_serializing_if = "Option::is_none")]
    short_name: Option<&'a str>,
}

#[derive(Serialize)]
struct Help<'a> {
    documentation: &'a str,
}

pub(crate) fn render(p: &Provider) -> Result<Vec<u8>, PaccError> {
    if p.username.template() != "%EMAILADDRESS%" {
        return Err(PaccError::Username);
    }
    if p.name.chars().count() > NAME_MAX {
        return Err(PaccError::Name);
    }
    if p.short_name
        .as_deref()
        .is_some_and(|s| s.chars().count() > SHORT_NAME_MAX)
    {
        return Err(PaccError::ShortName);
    }
    let doc = Document {
        protocols: Protocols {
            jmap: web(p, WebProtocol::Jmap)?,
            imap: mail_host(p, MailProtocol::Imap)?,
            pop3: mail_host(p, MailProtocol::Pop3)?,
            submit: mail_host(p, MailProtocol::Smtp)?,
            caldav: web(p, WebProtocol::CalDav)?,
            carddav: web(p, WebProtocol::CardDav)?,
        },
        authentication: Authentication {
            oauth_public: p.oauth.as_ref().map(|o| OAuthPublic {
                issuer: o.issuer.as_str(),
                username_endpoint: o.username_endpoint.as_str(),
            }),
            password: true,
        },
        info: Info {
            provider: ProviderInfo {
                name: &p.name,
                short_name: p.short_name.as_deref(),
            },
            help: p.help_url.as_ref().map(|u| Help {
                documentation: u.as_str(),
            }),
        },
    };
    Ok(serde_json::to_vec(&doc)?)
}

/// `d=` of the `_ua-auto-config` TXT record: Base64 of SHA-256 over the exact bytes.
pub(crate) fn digest(body: &[u8]) -> String {
    let hash = sha256(&[body]);
    let mut buf = [0u8; 44];
    // 32 bytes always fit 44 Base64 characters.
    Base64::encode(hash.as_ref(), &mut buf)
        .unwrap_or_default()
        .to_owned()
}

pub(crate) fn txt(body: &[u8]) -> String {
    format!("v=UAAC1; a=sha256; d={}", digest(body))
}

/// The first server of a kind on implicit TLS and the default port; a kind offered
/// only otherwise makes the provider inexpressible.
fn mail_host(p: &Provider, protocol: MailProtocol) -> Result<Option<Host<'_>>, PaccError> {
    let mut servers = p.mail_servers().filter(|m| m.protocol == protocol);
    if !p.mail_servers().any(|m| m.protocol == protocol) {
        return Ok(None);
    }
    servers
        .find(|m| m.security == Security::Tls && m.port == protocol.default_port(Security::Tls))
        .map(|m| {
            Some(Host {
                host: m.host.as_str(),
            })
        })
        .ok_or(PaccError::TextServer(protocol.as_str()))
}

fn web(p: &Provider, protocol: WebProtocol) -> Result<Option<Url<'_>>, PaccError> {
    let Some(service) = p.web_services().find(|w| w.protocol == protocol) else {
        return Ok(None);
    };
    if service.url.port().is_some() {
        return Err(PaccError::UrlPort(protocol.as_str()));
    }
    Ok(Some(Url {
        url: service.url.as_str(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn render_for(body: &str) -> Result<Vec<u8>, PaccError> {
        let text = format!("[providers.x]\nname = \"X\"\ndomains = [\"example.com\"]\n{body}\n");
        let (c, _) = config::parse("t.toml", text).unwrap();
        render(&c.catalog.providers()[0])
    }

    const BASE: &str = r#"servers = [{ type = "imap", host = "imap.example.com" }, { type = "smtp", host = "smtp.example.com" }]"#;

    #[test]
    fn starttls_alternative_is_left_out() {
        let body = render_for(
            r#"servers = [{ type = "imap", host = "a.example.com", socket = "starttls" }, { type = "imap", host = "b.example.com" }, { type = "smtp", host = "s.example.com" }]"#,
        );
        let body = String::from_utf8(body.unwrap()).unwrap();
        assert!(
            body.contains(r#""imap":{"host":"b.example.com"}"#),
            "{body}"
        );
    }

    #[test]
    fn refuses_what_pacc_cannot_express() {
        let cases = [
            (
                r#"servers = [{ type = "imap", host = "i.example.com", port = 1993 }, { type = "smtp", host = "s.example.com" }]"#,
                "imap has no server",
            ),
            (
                r#"servers = [{ type = "imap", host = "i.example.com" }, { type = "smtp", host = "s.example.com", socket = "starttls" }]"#,
                "smtp has no server",
            ),
            (
                &format!("username = \"%EMAILLOCALPART%\"\n{BASE}"),
                "username",
            ),
            (
                r#"servers = [{ type = "imap", host = "i.example.com" }, { type = "smtp", host = "s.example.com" }, { type = "caldav", url = "https://dav.example.com:8443/" }]"#,
                "caldav URL has an explicit port",
            ),
        ];
        for (body, want) in cases {
            let e = render_for(body).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
        }
    }
}
