//! Apple configuration profile (unsigned): mail, plus calendar and contacts when configured.
//! Without an address it leaves out the address and any username naming it (iOS asks at
//! install), so one signature serves every user. Stable ids: a reinstall replaces it.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io;

use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesText, Event};

use crate::address::Address;
use crate::format::{W, el, text, void};
use crate::hash::{hex, sha256};
use crate::provider::{MailProtocol, MailServer, Provider, Security, WebProtocol, WebService};

const DOCTYPE: &str = r#"plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd""#;

/// Strings borrow from the provider where they can: about 25 per profile.
enum Value<'a> {
    Str(Cow<'a, str>),
    Int(u16),
    Bool(bool),
    Dict(Vec<(&'static str, Value<'a>)>),
    Array(Vec<Value<'a>>),
}

fn s<'a>(v: impl Into<Cow<'a, str>>) -> Value<'a> {
    Value::Str(v.into())
}

/// The profile for `address`, which must belong to `provider`, or with `None` for anyone.
pub(crate) fn render(provider: &Provider, address: Option<&Address>) -> io::Result<Vec<u8>> {
    let id = identifier(provider, address);
    let mut content = vec![mail(provider, address, &id)];
    content.extend(
        provider
            .web_services()
            .filter_map(|web| dav(provider, address, &id, web)),
    );
    let top = Value::Dict(vec![
        ("PayloadContent", Value::Array(content)),
        ("PayloadDisplayName", s(&*provider.name)),
        ("PayloadIdentifier", s(&id)),
        ("PayloadOrganization", s(&*provider.name)),
        ("PayloadRemovalDisallowed", Value::Bool(false)),
        ("PayloadType", s("Configuration")),
        ("PayloadUUID", s(uuid(&id, "Configuration"))),
        ("PayloadVersion", Value::Int(1)),
    ]);
    let mut w = Writer::new_with_indent(Vec::new(), b'\t', 1);
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))?;
    w.write_event(Event::DocType(BytesText::from_escaped(DOCTYPE)))?;
    el(&mut w, "plist", &[("version", "1.0")], |w| value(w, &top))?;
    let mut out = w.into_inner();
    out.push(b'\n');
    Ok(out)
}

/// `<primary domain reversed>.disco.<16 hex of SHA-256(address or provider id)>`.
fn identifier(provider: &Provider, address: Option<&Address>) -> String {
    let domain = provider.primary_domain().or(address.map(Address::domain));
    let hash = match address {
        Some(address) => {
            // Any case, same profile; the domain is lowercase already.
            let local = address.local().as_str().to_ascii_lowercase();
            sha256(&[local.as_bytes(), b"@", address.domain().as_str().as_bytes()])
        }
        None => sha256(&[b"provider:", provider.id.as_bytes()]),
    };
    let mut id = String::with_capacity(domain.map_or(0, |d| d.as_str().len()) + 23);
    for label in domain.iter().flat_map(|d| d.as_str().rsplit('.')) {
        id.push_str(label);
        id.push('.');
    }
    id.push_str("disco.");
    id.push_str(&hex(hash.as_ref().get(..8).unwrap_or_default()));
    id
}

/// First 16 bytes of SHA-256(identifier, 0, payload type) as a version-8 UUID.
fn uuid(identifier: &str, payload_type: &str) -> String {
    let hash = sha256(&[identifier.as_bytes(), &[0], payload_type.as_bytes()]);
    let mut b: [u8; 16] = hash.as_ref().first_chunk().copied().unwrap_or_default();
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// IMAP if offered, else POP3; within the kind, implicit TLS first.
fn incoming(p: &Provider) -> Option<&MailServer> {
    let kind = if p.mail_servers().any(|m| m.protocol == MailProtocol::Imap) {
        MailProtocol::Imap
    } else {
        MailProtocol::Pop3
    };
    preferred(p, kind)
}

fn preferred(p: &Provider, kind: MailProtocol) -> Option<&MailServer> {
    let of_kind = || p.mail_servers().filter(move |m| m.protocol == kind);
    of_kind()
        .find(|m| m.security == Security::Tls)
        .or_else(|| of_kind().next())
}

fn mail<'a>(p: &'a Provider, address: Option<&Address>, id: &str) -> Value<'a> {
    let id = format!("{id}.mail");
    let user = username(p, address);
    let mut keys = vec![("EmailAccountDescription", s(&*p.name))];
    // Left out, iOS asks for it at install.
    if let Some(address) = address {
        keys.push(("EmailAddress", s(address.to_string())));
    }
    // Callers refuse a provider without one (JMAP only), as `has_incoming` tells.
    if let Some(m) = incoming(p) {
        let kind = match m.protocol {
            MailProtocol::Pop3 => "EmailTypePOP",
            MailProtocol::Imap | MailProtocol::Smtp => "EmailTypeIMAP",
        };
        keys.extend([
            ("EmailAccountType", s(kind)),
            ("IncomingMailServerAuthentication", s("EmailAuthPassword")),
            ("IncomingMailServerHostName", s(m.host.as_str())),
            ("IncomingMailServerPortNumber", Value::Int(m.port)),
            ("IncomingMailServerUseSSL", Value::Bool(true)),
        ]);
        if let Some(user) = &user {
            keys.push(("IncomingMailServerUsername", s(user.clone())));
        }
    }
    if let Some(m) = preferred(p, MailProtocol::Smtp) {
        keys.extend([
            ("OutgoingMailServerAuthentication", s("EmailAuthPassword")),
            ("OutgoingMailServerHostName", s(m.host.as_str())),
            ("OutgoingMailServerPortNumber", Value::Int(m.port)),
            ("OutgoingMailServerUseSSL", Value::Bool(true)),
        ]);
        if let Some(user) = user {
            keys.push(("OutgoingMailServerUsername", s(user)));
        }
        keys.push(("OutgoingPasswordSameAsIncomingPassword", Value::Bool(true)));
    }
    keys.extend(payload("com.apple.mail.managed", id, &p.name));
    Value::Dict(keys)
}

/// A DAV account payload; none for JMAP.
fn dav<'a>(
    p: &'a Provider,
    address: Option<&Address>,
    id: &str,
    web: &'a WebService,
) -> Option<Value<'a>> {
    let (names, payload_type, suffix) = match web.protocol {
        WebProtocol::CalDav => (
            [
                "CalDAVAccountDescription",
                "CalDAVHostName",
                "CalDAVPort",
                "CalDAVPrincipalURL",
                "CalDAVUseSSL",
                "CalDAVUsername",
            ],
            "com.apple.caldav.account",
            "caldav",
        ),
        WebProtocol::CardDav => (
            [
                "CardDAVAccountDescription",
                "CardDAVHostName",
                "CardDAVPort",
                "CardDAVPrincipalURL",
                "CardDAVUseSSL",
                "CardDAVUsername",
            ],
            "com.apple.carddav.account",
            "carddav",
        ),
        WebProtocol::Jmap => return None,
    };
    let [description, host, port, principal, ssl, user_key] = names;
    let id = format!("{id}.{suffix}");
    let mut keys = vec![
        (description, s(&*p.name)),
        (host, s(web.url.host().as_str())),
        (port, Value::Int(web.url.port().unwrap_or(443))),
        (principal, s(web.url.as_str())),
        (ssl, Value::Bool(true)),
    ];
    if let Some(user) = username(p, address) {
        keys.push((user_key, s(user)));
    }
    keys.extend(payload(payload_type, id, &p.name));
    Some(Value::Dict(keys))
}

/// The username for `address`; for anyone, only one that does not depend on the address.
fn username(p: &Provider, address: Option<&Address>) -> Option<String> {
    match address {
        Some(address) => Some(p.username.render(address)),
        None => p.username.fixed().map(str::to_owned),
    }
}

fn payload<'a>(payload_type: &'a str, id: String, name: &'a str) -> [(&'static str, Value<'a>); 5] {
    let uuid = uuid(&id, payload_type);
    [
        ("PayloadDisplayName", s(name)),
        ("PayloadIdentifier", s(id)),
        ("PayloadType", s(payload_type)),
        ("PayloadUUID", s(uuid)),
        ("PayloadVersion", Value::Int(1)),
    ]
}

fn value(w: &mut W, v: &Value<'_>) -> io::Result<()> {
    match v {
        Value::Str(s) => text(w, "string", s),
        Value::Int(n) => text(w, "integer", &n.to_string()),
        Value::Bool(b) => void(w, if *b { "true" } else { "false" }, &[]),
        Value::Dict(entries) => el(w, "dict", &[], |w| {
            for (k, v) in entries {
                text(w, "key", k)?;
                value(w, v)?;
            }
            Ok(())
        }),
        Value::Array(items) => el(w, "array", &[], |w| {
            items.iter().try_for_each(|v| value(w, v))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_is_version_8_and_stable() {
        let u = uuid("com.example.disco.0123", "Configuration");
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "8");
        assert!(matches!(&u[19..20], "8" | "9" | "A" | "B"), "{u}");
        assert_eq!(u, uuid("com.example.disco.0123", "Configuration"));
        assert_ne!(u, uuid("com.example.disco.0123", "com.apple.mail.managed"));
    }

    #[test]
    fn the_profile_for_anyone_names_no_one() {
        let text = |username: &str| {
            format!(
                "[providers.x]\nname = \"X\"\ndomains = [\"example.com\"]\nusername = \"{username}\"\nservers = [{{ type = \"imap\", host = \"i.example.com\" }}, {{ type = \"smtp\", host = \"s.example.com\" }}, {{ type = \"caldav\", url = \"https://d.example.com/\" }}]\n"
            )
        };
        let body = |username: &str| {
            let (c, _) = crate::config::parse("t.toml", text(username)).unwrap();
            String::from_utf8(render(&c.catalog.providers()[0], None).unwrap()).unwrap()
        };
        // Asked for at install when it depends on the address; kept when it does not.
        let templated = body("%EMAILLOCALPART%");
        assert!(
            !templated.contains("Username") && !templated.contains("EmailAddress"),
            "{templated}"
        );
        let fixed = body("shared-login");
        assert_eq!(
            fixed.matches("<string>shared-login</string>").count(),
            3,
            "{fixed}"
        );
    }

    #[test]
    fn identity_follows_primary_domain_and_address() {
        let text = "[providers.x]\nname = \"X\"\ndomains = [\"*.example.net\", \"example.com\"]\nservers = [{ type = \"pop3\", host = \"p.example.com\", socket = \"starttls\" }, { type = \"smtp\", host = \"s.example.com\" }]\n";
        let (c, _) = crate::config::parse("t.toml", text.to_owned()).unwrap();
        let p = &c.catalog.providers()[0];
        let a = Address::parse("jane@a.example.net").unwrap();
        let id = identifier(p, Some(&a));
        assert!(id.starts_with("com.example.disco."), "{id}");
        assert_eq!(id.len(), "com.example.disco.".len() + 16);
        assert_ne!(
            id,
            identifier(p, Some(&Address::parse("john@a.example.net").unwrap()))
        );
        assert_eq!(
            id,
            identifier(p, Some(&Address::parse("Jane@A.example.net").unwrap()))
        );
        let body = String::from_utf8(render(p, Some(&a)).unwrap()).unwrap();
        // POP3 offered with STARTTLS only: its port, UseSSL true.
        assert!(body.contains("<string>EmailTypePOP</string>"), "{body}");
        assert!(
            body.contains(
                "<key>IncomingMailServerPortNumber</key>\n\t\t\t\t<integer>110</integer>"
            ),
            "{body}"
        );
    }
}
