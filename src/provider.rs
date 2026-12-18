//! The validated model: providers, their servers, and domain lookup.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::num::NonZeroU16;

use crate::address::{Address, Domain, DomainError};

#[derive(Debug)]
pub(crate) struct Provider {
    pub(crate) id: Box<str>,
    pub(crate) name: Box<str>,
    pub(crate) short_name: Option<Box<str>>,
    pub(crate) help_url: Option<HttpsUrl>,
    pub(crate) username: Username,
    pub(crate) domains: Vec<DomainPattern>,
    /// Preference order, as configured.
    pub(crate) servers: Vec<Server>,
    pub(crate) oauth: Option<OAuth>,
}

impl Provider {
    /// The first exact domain: identifies the provider in DNS and profiles.
    pub(crate) fn primary_domain(&self) -> Option<&Domain> {
        self.domains.iter().find_map(|d| match d {
            DomainPattern::Exact(d) => Some(d),
            DomainPattern::Below(_) | DomainPattern::Any => None,
        })
    }

    pub(crate) fn mail_servers(&self) -> impl Iterator<Item = &MailServer> {
        self.servers.iter().filter_map(Server::as_mail)
    }

    /// IMAP or POP3: what Apple profiles and Outlook need.
    pub(crate) fn has_incoming(&self) -> bool {
        self.mail_servers().any(|m| m.protocol.is_incoming())
    }

    pub(crate) fn web_services(&self) -> impl Iterator<Item = &WebService> {
        self.servers.iter().filter_map(Server::as_web)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum DomainPattern {
    Exact(Domain),
    /// `*.suffix`: any name strictly below the suffix.
    Below(Domain),
    /// `*`: the catch-all.
    Any,
}

impl DomainPattern {
    pub(crate) fn matches(&self, domain: &Domain) -> bool {
        match self {
            Self::Exact(d) => d == domain,
            Self::Below(suffix) => domain.is_below(suffix),
            Self::Any => true,
        }
    }

    /// `*`, `*.suffix` or an exact name.
    pub(crate) fn parse(s: &str) -> Result<Self, DomainError> {
        if s == "*" {
            Ok(Self::Any)
        } else if let Some(suffix) = s.strip_prefix("*.") {
            Domain::parse_host_name(suffix).map(Self::Below)
        } else {
            Domain::parse_host_name(s).map(Self::Exact)
        }
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(d) => write!(f, "{d}"),
            Self::Below(d) => write!(f, "*.{d}"),
            Self::Any => f.write_str("*"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Server {
    Mail(MailServer),
    Web(WebService),
}

impl Server {
    pub(crate) fn as_mail(&self) -> Option<&MailServer> {
        match self {
            Self::Mail(m) => Some(m),
            Self::Web(_) => None,
        }
    }

    pub(crate) fn as_web(&self) -> Option<&WebService> {
        match self {
            Self::Web(w) => Some(w),
            Self::Mail(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MailServer {
    pub(crate) protocol: MailProtocol,
    pub(crate) host: Domain,
    pub(crate) port: u16,
    pub(crate) security: Security,
    /// POP3 only; `None` leaves it to the client.
    pub(crate) leave_on_server: Option<LeaveOnServer>,
}

/// Whether a POP3 client keeps mail on the server after downloading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaveOnServer {
    No,
    /// Autoconfig has no "forever": a client keeps its own default age without days.
    Days(NonZeroU16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MailProtocol {
    Imap,
    Pop3,
    Smtp,
}

impl MailProtocol {
    pub(crate) fn is_incoming(self) -> bool {
        match self {
            Self::Imap | Self::Pop3 => true,
            Self::Smtp => false,
        }
    }

    pub(crate) fn default_port(self, security: Security) -> u16 {
        match (self, security) {
            (Self::Imap, Security::Tls) => 993,
            (Self::Imap, Security::StartTls) => 143,
            (Self::Pop3, Security::Tls) => 995,
            (Self::Pop3, Security::StartTls) => 110,
            (Self::Smtp, Security::Tls) => 465,
            (Self::Smtp, Security::StartTls) => 587,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Smtp => "smtp",
        }
    }

    /// The upper-case name Outlook and people read.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Imap => "IMAP",
            Self::Pop3 => "POP3",
            Self::Smtp => "SMTP",
        }
    }
}

/// RFC 8314: implicit TLS by default, STARTTLS on request, never plain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Security {
    Tls,
    StartTls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WebService {
    pub(crate) protocol: WebProtocol,
    pub(crate) url: HttpsUrl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WebProtocol {
    Jmap,
    CalDav,
    CardDav,
}

impl WebProtocol {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Jmap => "jmap",
            Self::CalDav => "caldav",
            Self::CardDav => "carddav",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OAuth {
    pub(crate) issuer: HttpsUrl,
    pub(crate) username_endpoint: HttpsUrl,
}

/// An absolute `https` URL with an LDH host; no userinfo, fragment or space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpsUrl {
    url: Box<str>,
    host: Domain,
    port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum UrlError {
    #[error("URL must start with https://")]
    Scheme,
    #[error("URL host must be a domain name, optionally with a port 1-65535")]
    Host,
    #[error("URL contains a character that needs escaping, a fragment or userinfo")]
    Char,
    #[error("URL contains a % not followed by two hex digits")]
    Percent,
}

impl HttpsUrl {
    pub(crate) fn parse(s: &str) -> Result<Self, UrlError> {
        let rest = s.strip_prefix("https://").ok_or(UrlError::Scheme)?;
        if !s.bytes().all(is_url_byte) || s.contains(['#', '@']) {
            return Err(UrlError::Char);
        }
        if !percent_escapes_ok(s) {
            return Err(UrlError::Percent);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, _) = rest.split_at(end);
        let (name, port) = match authority.split_once(':') {
            Some((name, port)) => (name, Some(parse_port(port).ok_or(UrlError::Host)?)),
            None => (authority, None),
        };
        let host = Domain::parse_host_name(name).map_err(|_| UrlError::Host)?;
        Ok(Self {
            url: s.into(),
            host,
            port,
        })
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.url
    }

    pub(crate) fn host(&self) -> &Domain {
        &self.host
    }

    pub(crate) fn port(&self) -> Option<u16> {
        self.port
    }

    /// The path without the query; `/` when the URL has none.
    pub(crate) fn path(&self) -> &str {
        let rest = self.url.strip_prefix("https://").unwrap_or(&self.url);
        let rest = rest.split_once('?').map_or(rest, |(before, _)| before);
        rest.find('/').map_or("/", |i| rest.split_at(i).1)
    }
}

impl fmt::Display for HttpsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.url)
    }
}

/// Visible ASCII except what must be percent-encoded in a URL.
fn is_url_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b)
}

/// RFC 3986 port, stricter: `u16::from_str` takes `+443` and `0443`.
fn parse_port(s: &str) -> Option<u16> {
    if s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|p| *p != 0)
}

fn percent_escapes_ok(s: &str) -> bool {
    s.split('%').skip(1).all(|after| {
        after
            .as_bytes()
            .get(..2)
            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

/// A username template: text and the three Thunderbird placeholders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Username {
    template: Box<str>,
    parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(Box<str>),
    Address,
    Local,
    Domain,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum UsernameError {
    #[error("unknown placeholder {0}: use %EMAILADDRESS%, %EMAILLOCALPART% or %EMAILDOMAIN%")]
    Placeholder(String),
    #[error("unterminated placeholder")]
    Unterminated,
    #[error("username template is empty or contains spaces or control characters")]
    Char,
}

impl Username {
    pub(crate) fn parse(s: &str) -> Result<Self, UsernameError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(UsernameError::Char);
        }
        let mut parts = Vec::new();
        let mut rest = s;
        while let Some((text, after)) = rest.split_once('%') {
            let (name, tail) = after.split_once('%').ok_or(UsernameError::Unterminated)?;
            if !text.is_empty() {
                parts.push(Part::Text(text.into()));
            }
            parts.push(match name {
                "EMAILADDRESS" => Part::Address,
                "EMAILLOCALPART" => Part::Local,
                "EMAILDOMAIN" => Part::Domain,
                _ => return Err(UsernameError::Placeholder(format!("%{name}%"))),
            });
            rest = tail;
        }
        if !rest.is_empty() {
            parts.push(Part::Text(rest.into()));
        }
        Ok(Self {
            template: s.into(),
            parts,
        })
    }

    /// Whether the name carries the address domain, so it cannot name the user of the
    /// same local part in another domain.
    pub(crate) fn names_domain(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, Part::Address | Part::Domain))
    }

    /// The name when it is the same for every address: no placeholder in it.
    pub(crate) fn fixed(&self) -> Option<&str> {
        let fixed = self.parts.iter().all(|p| matches!(p, Part::Text(_)));
        fixed.then_some(&*self.template)
    }

    pub(crate) fn template(&self) -> &str {
        &self.template
    }

    /// A local part that looks like a placeholder is not expanded.
    pub(crate) fn render(&self, address: &Address) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Text(t) => out.push_str(t),
                // Writing to a String cannot fail.
                Part::Address => _ = write!(out, "{address}"),
                Part::Local => out.push_str(address.local().as_str()),
                Part::Domain => out.push_str(address.domain().as_str()),
            }
        }
        out
    }
}

impl Default for Username {
    fn default() -> Self {
        Self {
            template: "%EMAILADDRESS%".into(),
            parts: vec![Part::Address],
        }
    }
}

/// Domain lookup: exact name, then the longest `*.suffix`, then `*`.
#[derive(Debug, Default)]
pub(crate) struct Catalog {
    providers: Vec<Provider>,
    exact: BTreeMap<Domain, usize>,
    /// Longest suffix first.
    below: Vec<(Domain, usize)>,
    any: Option<usize>,
}

impl Catalog {
    /// Callers guarantee every pattern is unique across providers (config validation).
    pub(crate) fn new(providers: Vec<Provider>) -> Self {
        let mut catalog = Self::default();
        for (i, p) in providers.iter().enumerate() {
            for d in &p.domains {
                match d {
                    DomainPattern::Exact(d) => {
                        catalog.exact.insert(d.clone(), i);
                    }
                    DomainPattern::Below(d) => catalog.below.push((d.clone(), i)),
                    DomainPattern::Any => catalog.any = Some(i),
                }
            }
        }
        catalog
            .below
            .sort_by_key(|(d, _)| std::cmp::Reverse(d.as_str().len()));
        catalog.providers = providers;
        catalog
    }

    pub(crate) fn find(&self, domain: &Domain) -> Option<&Provider> {
        let i = self
            .exact
            .get(domain)
            .copied()
            .or_else(|| {
                self.below
                    .iter()
                    .find(|(s, _)| domain.is_below(s))
                    .map(|(_, i)| *i)
            })
            .or(self.any)?;
        self.providers.get(i)
    }

    /// Exact names only, no patterns.
    pub(crate) fn find_exact(&self, domain: &Domain) -> Option<&Provider> {
        self.providers.get(*self.exact.get(domain)?)
    }

    pub(crate) fn providers(&self) -> &[Provider] {
        &self.providers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(id: &str, domains: Vec<DomainPattern>) -> Provider {
        Provider {
            id: id.into(),
            name: id.into(),
            short_name: None,
            help_url: None,
            username: Username::default(),
            domains,
            servers: Vec::new(),
            oauth: None,
        }
    }

    fn d(s: &str) -> Domain {
        Domain::parse(s).unwrap()
    }

    #[test]
    fn lookup_order() {
        let catalog = Catalog::new(vec![
            provider("exact", vec![DomainPattern::Exact(d("a.example.com"))]),
            provider("short", vec![DomainPattern::Below(d("example.com"))]),
            provider("long", vec![DomainPattern::Below(d("b.example.com"))]),
            provider("all", vec![DomainPattern::Any]),
        ]);
        let find = |s: &str| catalog.find(&d(s)).map(|p| &*p.id);
        assert_eq!(find("a.example.com"), Some("exact"));
        assert_eq!(find("x.b.example.com"), Some("long"));
        assert_eq!(find("b.example.com"), Some("short"));
        assert_eq!(find("example.com"), Some("all"));
        assert_eq!(
            Catalog::default().find(&d("example.com")).map(|p| &*p.id),
            None
        );
    }

    #[test]
    fn urls_must_be_https_with_a_name_and_no_userinfo_or_fragment() {
        let u = HttpsUrl::parse("https://Dav.example.com:8443/dav/?x=1").unwrap();
        assert_eq!(
            (u.host().as_str(), u.port()),
            ("dav.example.com", Some(8443))
        );
        assert_eq!(u.path(), "/dav/");
        assert_eq!(HttpsUrl::parse("https://a.b?q=/x").unwrap().path(), "/");
        assert_eq!(HttpsUrl::parse("https://a.b").unwrap().path(), "/");
        for bad in [
            "http://a.b",
            "https://",
            "https://a.b/ x",
            "https://u@a.b",
            "https://a.b/#f",
            "https://a.b:0/",
            "https://1.2.3.4:x/",
            "https://192.0.2.1/",
            "https://192.0.2.300:8443/dav",
        ] {
            assert!(HttpsUrl::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn url_ports_and_escapes_are_strict() {
        for (url, want) in [
            ("https://a.b:1/", Ok(Some(1))),
            ("https://a.b:65535/", Ok(Some(65535))),
            ("https://a.b/%2Fx%aa", Ok(None)),
            ("https://a.b:+443/", Err(UrlError::Host)),
            ("https://a.b:-1/", Err(UrlError::Host)),
            ("https://a.b:0443/", Err(UrlError::Host)),
            ("https://a.b:00/", Err(UrlError::Host)),
            ("https://a.b:65536/", Err(UrlError::Host)),
            ("https://a.b:/", Err(UrlError::Host)),
            ("https://a.b:4a/", Err(UrlError::Host)),
            ("https://a.b/%", Err(UrlError::Percent)),
            ("https://a.b/%2", Err(UrlError::Percent)),
            ("https://a.b/%zz", Err(UrlError::Percent)),
            ("https://a.b/?q=%2g", Err(UrlError::Percent)),
        ] {
            assert_eq!(HttpsUrl::parse(url).map(|u| u.port()), want, "{url}");
        }
    }

    #[test]
    fn patterns_refuse_all_numeric_names() {
        for bad in ["192.0.2.1", "*.2.1", "42"] {
            assert_eq!(
                DomainPattern::parse(bad),
                Err(DomainError::Numeric),
                "{bad}"
            );
        }
        assert!(DomainPattern::parse("*.mail.42").is_ok());
    }

    #[test]
    fn usernames_allow_known_placeholders_and_render_each_once() {
        assert!(Username::parse("%EMAILLOCALPART%+x@%EMAILDOMAIN%").is_ok());
        assert_eq!(
            Username::parse("%USER%"),
            Err(UsernameError::Placeholder("%USER%".into()))
        );
        assert_eq!(Username::parse("%EMAIL"), Err(UsernameError::Unterminated));
        assert_eq!(Username::parse("a b"), Err(UsernameError::Char));
        let addr = Address::parse("%EMAILDOMAIN%@example.com").unwrap();
        let render = |t: &str| Username::parse(t).unwrap().render(&addr);
        assert_eq!(render("%EMAILADDRESS%"), "%EMAILDOMAIN%@example.com");
        assert_eq!(
            render("x-%EMAILLOCALPART%.%EMAILDOMAIN%-y"),
            "x-%EMAILDOMAIN%.example.com-y"
        );
        assert_eq!(render("fixed"), "fixed");
    }
}
