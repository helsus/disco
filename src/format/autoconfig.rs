//! Mozilla autoconfig (draft-ietf-mailmaint-autoconfig-07). Usernames are placeholders:
//! nothing the requester sent is echoed.

use std::io;

use quick_xml::Writer;
use quick_xml::events::{BytesDecl, Event};

use crate::address::Domain;
use crate::format::{W, el, leaf, text};
use crate::provider::{
    LeaveOnServer, MailProtocol, MailServer, Provider, Security, WebProtocol, WebService,
};

/// Legacy paths keep 1.1, which old parsers have seen; the draft path gets 1.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    V1_1,
    V1_2,
}

impl Version {
    fn as_str(self) -> &'static str {
        match self {
            Self::V1_1 => "1.1",
            Self::V1_2 => "1.2",
        }
    }
}

pub(crate) fn render(
    provider: &Provider,
    domain: &Domain,
    version: Version,
) -> io::Result<Vec<u8>> {
    let mut w = Writer::new_with_indent(Vec::new(), b' ', 2);
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))?;
    el(
        &mut w,
        "clientConfig",
        &[("version", version.as_str())],
        |w| {
            email_provider(w, provider, domain)?;
            for web in provider.web_services() {
                let element = match web.protocol {
                    WebProtocol::CalDav => "calendar",
                    WebProtocol::CardDav => "addressbook",
                    WebProtocol::Jmap => continue,
                };
                url_server(w, element, web, provider)?;
            }
            Ok(())
        },
    )?;
    let mut out = w.into_inner();
    out.push(b'\n');
    Ok(out)
}

fn email_provider(w: &mut W, p: &Provider, domain: &Domain) -> io::Result<()> {
    let id = p.primary_domain().unwrap_or(domain);
    el(w, "emailProvider", &[("id", id.as_str())], |w| {
        text(w, "domain", domain.as_str())?;
        text(w, "displayName", &p.name)?;
        if let Some(short) = &p.short_name {
            text(w, "displayShortName", short)?;
        }
        for m in p.mail_servers().filter(|m| m.protocol.is_incoming()) {
            mail(w, "incomingServer", m, p)?;
        }
        // After IMAP and POP3: shipped parsers stop at an unknown type.
        for web in p.web_services().filter(|s| s.protocol == WebProtocol::Jmap) {
            url_server(w, "incomingServer", web, p)?;
        }
        for m in p
            .mail_servers()
            .filter(|m| m.protocol == MailProtocol::Smtp)
        {
            mail(w, "outgoingServer", m, p)?;
        }
        if let Some(help) = &p.help_url {
            el(w, "documentation", &[("url", help.as_str())], |w| {
                leaf(w, "descr", &[("lang", "en")], &p.name)
            })?;
        }
        Ok(())
    })
}

fn mail(w: &mut W, element: &str, m: &MailServer, p: &Provider) -> io::Result<()> {
    let socket = match m.security {
        Security::Tls => "SSL",
        Security::StartTls => "STARTTLS",
    };
    el(w, element, &[("type", m.protocol.as_str())], |w| {
        text(w, "hostname", m.host.as_str())?;
        text(w, "port", &m.port.to_string())?;
        text(w, "socketType", socket)?;
        text(w, "authentication", "password-cleartext")?;
        text(w, "username", p.username.template())?;
        let Some(leave) = m.leave_on_server else {
            return Ok(());
        };
        el(w, "pop3", &[], |w| match leave {
            LeaveOnServer::No => text(w, "leaveMessagesOnServer", "false"),
            LeaveOnServer::Days(n) => {
                text(w, "leaveMessagesOnServer", "true")?;
                text(w, "daysToLeaveMessagesOnServer", &n.to_string())
            }
        })
    })
}

fn url_server(w: &mut W, element: &str, web: &WebService, p: &Provider) -> io::Result<()> {
    el(w, element, &[("type", web.protocol.as_str())], |w| {
        text(w, "url", web.url.as_str())?;
        leaf(w, "authentication", &[("system", "http")], "Basic")?;
        text(w, "username", p.username.template())
    })
}
