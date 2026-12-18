//! `disco dns`: the records an operator publishes for a domain, as a zone-file fragment.
//! Print only: disco never resolves anything.

use std::fmt::Write as _;

use crate::address::Domain;
use crate::format::pacc;
use crate::provider::{MailProtocol, Provider, Security, WebProtocol};

/// RFC 6186 and RFC 8314 services, printed in this order when not offered.
const MAIL_SERVICES: [(MailProtocol, Security); 6] = [
    (MailProtocol::Imap, Security::Tls),
    (MailProtocol::Imap, Security::StartTls),
    (MailProtocol::Pop3, Security::Tls),
    (MailProtocol::Pop3, Security::StartTls),
    (MailProtocol::Smtp, Security::Tls),
    (MailProtocol::Smtp, Security::StartTls),
];

fn service_label(protocol: MailProtocol, security: Security) -> &'static str {
    match (protocol, security) {
        (MailProtocol::Imap, Security::Tls) => "_imaps",
        (MailProtocol::Imap, Security::StartTls) => "_imap",
        (MailProtocol::Pop3, Security::Tls) => "_pop3s",
        (MailProtocol::Pop3, Security::StartTls) => "_pop3",
        (MailProtocol::Smtp, Security::Tls) => "_submissions",
        (MailProtocol::Smtp, Security::StartTls) => "_submission",
    }
}

/// RFC 8620 2.2: where a client that found the host by SRV asks for the session.
const JMAP_WELL_KNOWN: &str = "/.well-known/jmap";

/// Gap between priorities, so operators can slot a record in between.
const STEP: usize = 10;

enum Line {
    Comment(String),
    Record {
        name: String,
        data: String,
        note: Option<&'static str>,
    },
}

fn record(name: String, data: String) -> Line {
    Line::Record {
        name,
        data,
        note: None,
    }
}

/// A CNAME from `name` to `alias`, or a comment when `name` is the disco host itself.
fn cname(name: &str, alias: &str, target: &Domain, note: Option<&'static str>) -> Line {
    if name == target.as_str() {
        Line::Comment(format!("{name} is the disco host itself"))
    } else {
        Line::Record {
            name: format!("{name}."),
            data: format!("CNAME {alias}."),
            note,
        }
    }
}

/// How Outlook finds the disco host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Autodiscover {
    /// `autodiscover.<domain>` CNAME; needs a certificate for that name.
    Cname,
    /// `_autodiscover._tcp` SRV to a shared host; Outlook classic asks to confirm.
    Srv,
}

/// Everything `disco dns` prints. `target` is the host the proxy serves disco on.
pub(crate) fn zone(
    provider: &Provider,
    domain: &Domain,
    target: &Domain,
    autodiscover: Autodiscover,
) -> String {
    let mut lines = vec![Line::Comment(format!("disco host: {target}"))];
    let mut certs = Vec::new();
    let mut hosts = vec![("autoconfig", "Thunderbird and friends")];
    if autodiscover == Autodiscover::Cname {
        hosts.push(("autodiscover", "Outlook, Microsoft AutoDetect"));
    }
    for (label, who) in hosts {
        let name = format!("{label}.{domain}");
        lines.push(cname(&name, target.as_str(), target, Some(who)));
        certs.push(name);
    }
    if autodiscover == Autodiscover::Srv {
        lines.push(Line::Comment(
            "Outlook classic asks the user to confirm; AutoDetect ignores SRV".to_owned(),
        ));
        lines.push(record(
            format!("_autodiscover._tcp.{domain}."),
            format!("SRV 0 0 443 {target}."),
        ));
    }

    lines.push(Line::Comment("RFC 6186 / RFC 8314".to_owned()));
    mail_srv(provider, domain, &mut lines);
    web_srv(provider, domain, &mut lines);
    let pacc = pacc_records(provider, domain, target, &mut lines);
    if pacc {
        certs.push(format!("ua-auto-config.{domain} (TLS 1.3)"));
    }

    lines.push(Line::Comment(format!(
        "the proxy on {target} needs a certificate valid for: {}",
        certs.join(", ")
    )));
    // On the disco host itself autoconfig has an address, not a CNAME.
    let autoconfig = format!("autoconfig.{domain}");
    let kind = if autoconfig == target.as_str() {
        ""
    } else {
        "CNAME "
    };
    let mut verify =
        format!("verify: dig +short {kind}{autoconfig}; dig +short SRV _imaps._tcp.{domain}");
    if pacc {
        let _ = write!(verify, "; dig +short TXT _ua-auto-config.{domain}");
    }
    lines.push(Line::Comment(verify));
    print(&lines)
}

/// Priority follows the configured preference order, incoming and outgoing apart.
fn mail_srv(provider: &Provider, domain: &Domain, lines: &mut Vec<Line>) {
    let (mut incoming, mut outgoing) = (0, 0);
    for m in provider.mail_servers() {
        let rank = if m.protocol == MailProtocol::Smtp {
            &mut outgoing
        } else {
            &mut incoming
        };
        let priority = *rank * STEP;
        *rank += 1;
        let label = service_label(m.protocol, m.security);
        lines.push(record(
            format!("{label}._tcp.{domain}."),
            format!("SRV {priority} 1 {} {}.", m.port, m.host),
        ));
    }
    let missing = MAIL_SERVICES.iter().filter(|(p, s)| {
        !provider
            .mail_servers()
            .any(|m| m.protocol == *p && m.security == *s)
    });
    for (n, &(p, s)) in missing.enumerate() {
        lines.push(Line::Record {
            name: format!("{}._tcp.{domain}.", service_label(p, s)),
            data: "SRV 0 0 0 .".to_owned(),
            note: (n == 0).then_some("not offered"),
        });
    }
}

/// RFC 8620 JMAP and RFC 6764 CalDAV/CardDAV, with the RFC 6764 path TXT. Config allows
/// one of each, so every priority is 0.
fn web_srv(provider: &Provider, domain: &Domain, lines: &mut Vec<Line>) {
    if provider.web_services().next().is_some() {
        lines.push(Line::Comment("RFC 8620 / RFC 6764".to_owned()));
    }
    for web in provider.web_services() {
        let label = match web.protocol {
            WebProtocol::Jmap => "_jmap",
            WebProtocol::CalDav => "_caldavs",
            WebProtocol::CardDav => "_carddavs",
        };
        let path = web.url.path();
        if web.protocol == WebProtocol::Jmap && path != JMAP_WELL_KNOWN {
            lines.push(Line::Comment(format!(
                "no {label}._tcp SRV: the jmap url path is {path}, not {JMAP_WELL_KNOWN}"
            )));
            continue;
        }
        let name = format!("{label}._tcp.{domain}.");
        let port = web.url.port().unwrap_or(443);
        lines.push(record(
            name.clone(),
            format!("SRV 0 1 {port} {}.", web.url.host()),
        ));
        if web.protocol != WebProtocol::Jmap && path != "/" {
            lines.push(record(name, format!("TXT \"path={path}\"")));
        }
    }
}

/// The primary domain publishes the digest; every other domain delegates both names
/// to it (PACC draft 5.2.2.4). Returns whether the provider has a PACC document.
fn pacc_records(
    provider: &Provider,
    domain: &Domain,
    target: &Domain,
    lines: &mut Vec<Line>,
) -> bool {
    let body = match pacc::render(provider) {
        Ok(body) => body,
        Err(e) => {
            lines.push(Line::Comment(format!(
                "PACC: no document for this provider: {e}"
            )));
            return false;
        }
    };
    let host = format!("ua-auto-config.{domain}");
    let txt = format!("_ua-auto-config.{domain}.");
    let (comment, alias, txt_data) = match provider.primary_domain().filter(|p| *p != domain) {
        None => (
            format!(
                "PACC ({}). When the digest changes, keep the old TXT for one TTL",
                pacc::DRAFT
            ),
            target.to_string(),
            format!("TXT \"{}\"", pacc::txt(&body)),
        ),
        Some(primary) => (
            format!("PACC, delegated to the primary domain {primary}: publish both or neither"),
            format!("ua-auto-config.{primary}"),
            format!("CNAME _ua-auto-config.{primary}."),
        ),
    };
    lines.push(Line::Comment(comment));
    lines.push(cname(&host, &alias, target, None));
    lines.push(record(txt, txt_data));
    true
}

fn print(lines: &[Line]) -> String {
    let width = lines
        .iter()
        .filter_map(|l| match l {
            Line::Record { name, .. } => Some(name.len()),
            Line::Comment(_) => None,
        })
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for line in lines {
        // Writing to a String cannot fail.
        let _ = match line {
            Line::Comment(c) => writeln!(out, "; {c}"),
            Line::Record { name, data, note } => match note {
                Some(n) => writeln!(out, "{name:<width$}  {data}  ; {n}"),
                None => writeln!(out, "{name:<width$}  {data}"),
            },
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn zone_for(servers: &str, autodiscover: Autodiscover) -> String {
        zone_of(
            &["example.com"],
            servers,
            "example.com",
            "disco.example.net",
            autodiscover,
        )
    }

    fn zone_of(
        domains: &[&str],
        servers: &str,
        domain: &str,
        target: &str,
        autodiscover: Autodiscover,
    ) -> String {
        let domains = domains
            .iter()
            .map(|d| format!("{d:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let text =
            format!("[providers.x]\nname = \"X\"\ndomains = [{domains}]\nservers = [{servers}]\n");
        let (c, _) = config::parse("t.toml", text).unwrap();
        let p = &c.catalog.providers()[0];
        let d = Domain::parse(domain).unwrap();
        let t = Domain::parse(target).unwrap();
        zone(p, &d, &t, autodiscover)
    }

    fn data(zone: &str, name: &str) -> Vec<String> {
        zone.lines()
            .filter(|l| l.starts_with(&format!("{name} ")))
            .map(|l| l.split_whitespace().skip(1).collect::<Vec<_>>().join(" "))
            .collect()
    }

    const IMAP_POP_SMTP: &str = r#"{ type = "imap", host = "imap.example.com" }, { type = "pop3", host = "pop.example.com" }, { type = "smtp", host = "smtp.example.com" }, { type = "smtp", host = "smtp.example.com", socket = "starttls" }"#;

    #[test]
    fn shared_host_uses_srv() {
        let z = zone_for(IMAP_POP_SMTP, Autodiscover::Srv);
        assert_eq!(data(&z, "autodiscover.example.com."), Vec::<String>::new());
        assert_eq!(
            data(&z, "_autodiscover._tcp.example.com."),
            ["SRV 0 0 443 disco.example.net."]
        );
        assert!(
            z.contains("certificate valid for: autoconfig.example.com, ua-auto-config.example.com (TLS 1.3)\n"),
            "{z}"
        );
    }

    #[test]
    fn jmap_srv_only_for_the_well_known_path() {
        for url in [
            "https://jmap.example.com/",
            "https://jmap.example.com/jmap/session",
        ] {
            let z = zone_for(
                &format!(r#"{IMAP_POP_SMTP}, {{ type = "jmap", url = "{url}" }}"#),
                Autodiscover::Cname,
            );
            assert_eq!(data(&z, "_jmap._tcp.example.com."), Vec::<String>::new());
            assert!(
                z.contains("; no _jmap._tcp SRV: the jmap url path is /"),
                "{z}"
            );
        }
    }

    #[test]
    fn pacc_delegates_to_primary() {
        let other = zone_of(
            &["example.com", "example.org"],
            IMAP_POP_SMTP,
            "example.org",
            "disco.example.net",
            Autodiscover::Cname,
        );
        assert_eq!(
            data(&other, "_ua-auto-config.example.org."),
            ["CNAME _ua-auto-config.example.com."]
        );
        assert_eq!(
            data(&other, "ua-auto-config.example.org."),
            ["CNAME ua-auto-config.example.com."]
        );
    }

    #[test]
    fn verify_asks_for_an_address_on_the_disco_host() {
        let own = zone_of(
            &["example.com"],
            IMAP_POP_SMTP,
            "example.com",
            "autoconfig.example.com",
            Autodiscover::Cname,
        );
        assert!(
            own.contains("verify: dig +short autoconfig.example.com;"),
            "{own}"
        );
        let other = zone_for(IMAP_POP_SMTP, Autodiscover::Cname);
        assert!(
            other.contains("verify: dig +short CNAME autoconfig.example.com;"),
            "{other}"
        );
    }

    #[test]
    fn delegated_pacc_on_the_disco_host_gets_no_cname() {
        let z = zone_of(
            &["example.com", "example.org"],
            IMAP_POP_SMTP,
            "example.org",
            "ua-auto-config.example.org",
            Autodiscover::Cname,
        );
        assert_eq!(
            data(&z, "ua-auto-config.example.org."),
            Vec::<String>::new()
        );
        assert!(
            z.contains("; ua-auto-config.example.org is the disco host itself\n"),
            "{z}"
        );
    }
}
