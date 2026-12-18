//! Email addresses and domain names.

use std::fmt;

/// RFC 5321 limits.
const MAX_ADDRESS: usize = 254;
const MAX_LOCAL: usize = 64;
const MAX_DOMAIN: usize = 253;
const MAX_LABEL: usize = 63;

/// Service labels (`autoconfig.example.com`), stripped from a `Host` no provider names exactly.
const SERVICE_LABELS: [&str; 3] = ["autoconfig", "autodiscover", "ua-auto-config"];

/// A lower-case LDH domain name; IDNs only as A-labels.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Domain(Box<str>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum DomainError {
    #[error("empty domain")]
    Empty,
    #[error("domain longer than {} bytes", MAX_DOMAIN)]
    TooLong,
    #[error(
        "invalid label: letters, digits and inner hyphens only, 1-{} bytes",
        MAX_LABEL
    )]
    Label,
    #[error("all-numeric name: an IP address, not a host name")]
    Numeric,
}

impl Domain {
    pub(crate) fn parse(s: &str) -> Result<Self, DomainError> {
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return Err(DomainError::Empty);
        }
        if s.len() > MAX_DOMAIN {
            return Err(DomainError::TooLong);
        }
        if !s.split('.').all(is_ldh_label) {
            return Err(DomainError::Label);
        }
        Ok(Self(s.to_ascii_lowercase().into()))
    }

    /// The domain of an HTTP `Host` header: port removed, IP literals refused.
    pub(crate) fn from_host(host: &str) -> Option<Self> {
        let name = match host.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
            Some(_) => return None,
            None => host,
        };
        Self::parse_host_name(name).ok()
    }

    /// `parse`, refusing all-numeric names: a dotted quad is valid LDH, never a mail host.
    pub(crate) fn parse_host_name(s: &str) -> Result<Self, DomainError> {
        let domain = Self::parse(s)?;
        if domain
            .0
            .split('.')
            .all(|l| l.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(DomainError::Numeric);
        }
        Ok(domain)
    }

    /// `autoconfig.example.com` -> `Some(example.com)`; `None` when there is no label to strip.
    pub(crate) fn service_parent(&self) -> Option<Self> {
        match self.0.split_once('.') {
            Some((first, rest)) if SERVICE_LABELS.contains(&first) => Some(Self(rest.into())),
            _ => None,
        }
    }

    /// True if `self` is strictly below `parent` (`a.b.c` below `b.c`, not `b.c` itself).
    pub(crate) fn is_below(&self, parent: &Self) -> bool {
        self.0
            .strip_suffix(&*parent.0)
            .is_some_and(|head| head.len() > 1 && head.ends_with('.'))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_ldh_label(label: &str) -> bool {
    let b = label.as_bytes();
    (1..=MAX_LABEL).contains(&b.len())
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
}

/// An RFC 5321 dot-atom local part: ASCII atext, single inner dots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalPart(Box<str>);

impl LocalPart {
    fn parse(s: &str) -> Option<Self> {
        let ok = (1..=MAX_LOCAL).contains(&s.len())
            && s.split('.')
                .all(|atom| !atom.is_empty() && atom.bytes().all(is_atext));
        ok.then(|| Self(s.into()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_atext(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
}

/// A mail address the way disco accepts it: dot-atom local part, LDH domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    local: LocalPart,
    domain: Domain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AddressError {
    #[error("address longer than {} bytes", MAX_ADDRESS)]
    TooLong,
    #[error("address without @")]
    NoAt,
    #[error("local part is not a plain dot-atom of 1-{} bytes", MAX_LOCAL)]
    LocalPart,
    #[error(transparent)]
    Domain(#[from] DomainError),
}

impl Address {
    pub(crate) fn parse(s: &str) -> Result<Self, AddressError> {
        if s.len() > MAX_ADDRESS {
            return Err(AddressError::TooLong);
        }
        let (local, domain) = s.rsplit_once('@').ok_or(AddressError::NoAt)?;
        let local = LocalPart::parse(local).ok_or(AddressError::LocalPart)?;
        Ok(Self {
            local,
            domain: Domain::parse_host_name(domain)?,
        })
    }

    pub(crate) fn local(&self) -> &LocalPart {
        &self.local
    }

    pub(crate) fn domain(&self) -> &Domain {
        &self.domain
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local.as_str(), self.domain)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn domains_lowercase_drop_root_dot_and_refuse_non_ldh() {
        assert_eq!(
            Domain::parse("Example.COM.").unwrap().as_str(),
            "example.com"
        );
        assert_eq!(
            Domain::parse("xn--bcher-kva.de").unwrap().as_str(),
            "xn--bcher-kva.de"
        );
        for bad in [
            "",
            ".",
            "a..b",
            "-a.b",
            "a-.b",
            "a_b.c",
            "b\u{fc}cher.de",
            "a b",
        ] {
            assert!(Domain::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Domain::parse(&"a".repeat(64)).is_err());
    }

    #[test]
    fn hosts_drop_port_and_service_label_and_refuse_ip_literals() {
        let host =
            |h: &str| Domain::from_host(h).map(|d| d.service_parent().unwrap_or(d).to_string());
        assert_eq!(
            host("autoconfig.Example.com:443"),
            Some("example.com".into())
        );
        assert_eq!(
            host("ua-auto-config.example.com"),
            Some("example.com".into())
        );
        assert_eq!(host("mail.example.com"), Some("mail.example.com".into()));
        assert_eq!(host("autoconfig"), Some("autoconfig".into()));
        assert_eq!(host("192.0.2.1:80"), None);
        assert_eq!(host("[::1]:80"), None);
        assert_eq!(host("example.com:x"), None);
    }

    #[test]
    fn host_names_refuse_all_numeric() {
        for (name, want) in [
            ("192.0.2.300", Err(DomainError::Numeric)),
            ("42", Err(DomainError::Numeric)),
            ("1.2.3.4.", Err(DomainError::Numeric)),
            ("a_b", Err(DomainError::Label)),
            ("1a.example", Ok("1a.example")),
            ("mail.42", Ok("mail.42")),
        ] {
            let got = Domain::parse_host_name(name);
            assert_eq!(got.as_ref().map(Domain::as_str), want.as_deref(), "{name}");
        }
    }

    #[test]
    fn below() {
        let d = |s| Domain::parse(s).unwrap();
        assert!(d("a.b.example.com").is_below(&d("example.com")));
        assert!(!d("example.com").is_below(&d("example.com")));
        assert!(!d("badexample.com").is_below(&d("example.com")));
    }

    #[test]
    fn addresses_lowercase_domain_and_refuse_non_dot_atoms() {
        let a = Address::parse("John.Doe+tag@Example.com").unwrap();
        assert_eq!(a.to_string(), "John.Doe+tag@example.com");
        assert_eq!(Address::parse("x"), Err(AddressError::NoAt));
        for bad in [
            "@example.com",
            ".a@example.com",
            "a..b@example.com",
            "\"a b\"@example.com",
            "a@b@c",
        ] {
            assert!(Address::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Address::parse(&format!("{}@example.com", "a".repeat(65))).is_err());
    }

    #[test]
    fn addresses_refuse_all_numeric_domains() {
        for s in ["a@192.0.2.1", "a@42", "a@1.2.3.4."] {
            assert_eq!(
                Address::parse(s),
                Err(AddressError::Domain(DomainError::Numeric)),
                "{s}"
            );
        }
        assert!(Address::parse("a@mail.42").is_ok());
    }

    proptest! {
        #[test]
        fn parsers_never_panic(s in "\\PC{0,300}") {
            let _ = Address::parse(&s);
            let _ = Domain::from_host(&s);
        }

        #[test]
        fn accepted_domains_are_lower_ldh(s in "[a-zA-Z0-9.-]{0,80}") {
            if let Ok(d) = Domain::parse(&s) {
                prop_assert!(d.as_str().bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
                prop_assert_eq!(Domain::parse(d.as_str()), Ok(d));
            }
        }

        #[test]
        fn accepted_addresses_round_trip(s in "[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,70}@[a-z0-9.-]{1,40}") {
            if let Ok(a) = Address::parse(&s) {
                prop_assert_eq!(Address::parse(&a.to_string()), Ok(a.clone()));
                prop_assert!(!a.local().as_str().contains(".."));
            }
        }

        #[test]
        fn below_matches_naive(child in "[a-c]{1,3}(\\.[a-c]{1,3}){0,3}", parent in "[a-c]{1,3}(\\.[a-c]{1,3}){0,2}") {
            let (c, p) = (Domain::parse(&child).unwrap(), Domain::parse(&parent).unwrap());
            let naive = child.ends_with(&format!(".{parent}"));
            prop_assert_eq!(c.is_below(&p), naive);
        }
    }
}
