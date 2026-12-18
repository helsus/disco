//! Outlook POX Autodiscover v1 responses and the v2 JSON pointer to them.

use std::io;

use quick_xml::Writer;
use quick_xml::events::{BytesDecl, Event};
use serde::Serialize;

use crate::address::{Address, Domain};
use crate::format::{W, el, text, void};
use crate::provider::{MailProtocol, MailServer, Provider, Security};

const NS_RESPONSE: &str = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006";
/// The only schema served; `mobilesync` and anything else get error 600.
pub(crate) const NS_OUTLOOK: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";

/// Incoming servers, then SMTP, each in config order. `LoginName` only with an address.
pub(crate) fn render(provider: &Provider, address: Option<&Address>) -> io::Result<Vec<u8>> {
    document(|w| {
        el(w, "Response", &[("xmlns", NS_OUTLOOK)], |w| {
            el(w, "Account", &[], |w| {
                text(w, "AccountType", "email")?;
                text(w, "Action", "settings")?;
                let login = address.map(|a| provider.username.render(a));
                let incoming = provider.mail_servers().filter(|m| m.protocol.is_incoming());
                let outgoing = provider
                    .mail_servers()
                    .filter(|m| !m.protocol.is_incoming());
                for m in incoming.chain(outgoing) {
                    protocol(w, m, login.as_deref())?;
                }
                Ok(())
            })
        })
    })
}

/// HTTP 200 with POX error 600: the answer to `mobilesync` and other schemas.
pub(crate) fn invalid_request() -> io::Result<Vec<u8>> {
    document(|w| {
        el(w, "Response", &[], |w| {
            // Attributes as Exchange's response schema has them.
            let attrs = [("Time", "00:00:00.0000000"), ("Id", "0")];
            el(w, "Error", &attrs, |w| {
                text(w, "ErrorCode", "600")?;
                text(w, "Message", "Invalid Request")?;
                void(w, "DebugData", &[])
            })
        })
    })
}

fn document(body: impl FnOnce(&mut W) -> io::Result<()>) -> io::Result<Vec<u8>> {
    let mut w = Writer::new_with_indent(Vec::new(), b' ', 2);
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), None)))?;
    el(&mut w, "Autodiscover", &[("xmlns", NS_RESPONSE)], body)?;
    let mut out = w.into_inner();
    out.push(b'\n');
    Ok(out)
}

fn protocol(w: &mut W, m: &MailServer, login: Option<&str>) -> io::Result<()> {
    let encryption = match m.security {
        Security::Tls => "SSL",
        Security::StartTls => "TLS",
    };
    el(w, "Protocol", &[], |w| {
        text(w, "Type", m.protocol.label())?;
        text(w, "Server", m.host.as_str())?;
        text(w, "Port", &m.port.to_string())?;
        if let Some(login) = login {
            text(w, "LoginName", login)?;
        }
        text(w, "SPA", "off")?;
        text(w, "SSL", "on")?;
        text(w, "Encryption", encryption)?;
        text(w, "AuthRequired", "on")?;
        if m.protocol == MailProtocol::Smtp {
            text(w, "UsePOPAuth", "on")?;
        }
        Ok(())
    })
}

#[derive(Serialize)]
struct Pointer {
    #[serde(rename = "Protocol")]
    protocol: &'static str,
    #[serde(rename = "Url")]
    url: String,
}

/// The v2 answer for `Protocol=AutodiscoverV1`: where the POX endpoint is.
pub(crate) fn v2_pointer(host: &Domain) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&Pointer {
        protocol: "AutodiscoverV1",
        url: format!("https://{host}/autodiscover/autodiscover.xml"),
    })
}
