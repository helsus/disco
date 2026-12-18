//! Server entries, and the rules a provider's whole server set must meet.

use std::num::NonZeroU16;
use std::ops::Range;

use toml::Spanned;

use super::provider::https;
use super::raw::{Kind, RawServer};
use super::report::Report;
use crate::address::Domain;
use crate::provider::{
    LeaveOnServer, MailProtocol, MailServer, Security, Server, WebProtocol, WebService,
};

pub(super) fn servers(raw: &Spanned<Vec<Spanned<RawServer>>>, report: &mut Report) -> Vec<Server> {
    raw.get_ref()
        .iter()
        .filter_map(|s| server(s, report))
        .collect()
}

fn server(s: &Spanned<RawServer>, report: &mut Report) -> Option<Server> {
    let r = s.get_ref();
    let protocol = match r.kind {
        Kind::Imap => MailProtocol::Imap,
        Kind::Pop3 => MailProtocol::Pop3,
        Kind::Smtp => MailProtocol::Smtp,
        Kind::Jmap => return web_server(s, WebProtocol::Jmap, report),
        Kind::CalDav => return web_server(s, WebProtocol::CalDav, report),
        Kind::CardDav => return web_server(s, WebProtocol::CardDav, report),
    };
    if r.url.is_some() {
        report.error(
            s.span(),
            format!("{} takes host, not url", protocol.as_str()),
        );
        return None;
    }
    let Some(host) = &r.host else {
        report.error(s.span(), format!("{} needs a host", protocol.as_str()));
        return None;
    };
    let host = Domain::parse_host_name(host.get_ref())
        .map_err(|e| report.error(host.span(), format!("host: {e}")))
        .ok()?;
    let security = r.socket.as_ref().map_or(Security::Tls, |s| *s.get_ref());
    let port = match &r.port {
        None => protocol.default_port(security),
        Some(p) if *p.get_ref() == 0 => {
            report.error(p.span(), "port must be 1-65535");
            return None;
        }
        Some(p) => *p.get_ref(),
    };
    let leave_on_server = leave_on_server(r, protocol, s.span(), report).ok()?;
    Some(Server::Mail(MailServer {
        protocol,
        host,
        port,
        security,
        leave_on_server,
    }))
}

/// `leave_on_server` and `days_on_server`; days imply leaving. `Err` once reported.
fn leave_on_server(
    r: &RawServer,
    protocol: MailProtocol,
    span: Range<usize>,
    report: &mut Report,
) -> Result<Option<LeaveOnServer>, ()> {
    let mut error = |span, message: &str| {
        report.error(span, message);
        Err(())
    };
    let (leave, days) = (r.leave_on_server.as_ref(), r.days_on_server.as_ref());
    if protocol != MailProtocol::Pop3 && (leave.is_some() || days.is_some()) {
        return error(span, "leave_on_server and days_on_server are for pop3");
    }
    match (leave.map(|l| *l.get_ref()), days) {
        (None, None) => Ok(None),
        (Some(false), None) => Ok(Some(LeaveOnServer::No)),
        (Some(true), None) => error(
            span,
            "leave_on_server = true needs days_on_server: clients apply their own age otherwise",
        ),
        (Some(false), Some(d)) => error(d.span(), "days_on_server needs leave_on_server = true"),
        (Some(true) | None, Some(d)) => match NonZeroU16::new(*d.get_ref()) {
            Some(n) => Ok(Some(LeaveOnServer::Days(n))),
            None => error(d.span(), "days_on_server must be 1-65535"),
        },
    }
}

fn web_server(
    s: &Spanned<RawServer>,
    protocol: WebProtocol,
    report: &mut Report,
) -> Option<Server> {
    let r = s.get_ref();
    if r.host.is_some()
        || r.port.is_some()
        || r.socket.is_some()
        || r.leave_on_server.is_some()
        || r.days_on_server.is_some()
    {
        report.error(
            s.span(),
            format!("{} takes url, not host, port or socket", protocol.as_str()),
        );
        return None;
    }
    let Some(url) = &r.url else {
        report.error(s.span(), format!("{} needs a url", protocol.as_str()));
        return None;
    };
    Some(Server::Web(WebService {
        protocol,
        url: https(url, report)?,
    }))
}

/// Whole-provider rules: what clients need, and RFC 8314 preference order. What is missing
/// goes by `raw`: an entry refused for a bad value is reported already, not also missing.
pub(super) fn check_server_set(
    servers: &[Server],
    raw: &[Spanned<RawServer>],
    span: Range<usize>,
    report: &mut Report,
) {
    let has = |kinds: &[Kind]| raw.iter().any(|s| kinds.contains(&s.get_ref().kind));
    let mail = || servers.iter().filter_map(Server::as_mail);
    let web_count = |p: WebProtocol| {
        servers
            .iter()
            .filter_map(Server::as_web)
            .filter(|w| w.protocol == p)
            .count()
    };
    let has_imap_or_pop3 = has(&[Kind::Imap, Kind::Pop3]);
    let incoming = has_imap_or_pop3 || has(&[Kind::Jmap]);
    if !incoming {
        report.error(span.clone(), "no incoming server: add imap, pop3 or jmap");
    }
    if !has(&[Kind::Smtp]) {
        report.error(span.clone(), "no smtp server");
    }
    if incoming && !has_imap_or_pop3 {
        report.warn(
            span.clone(),
            "no imap or pop3: no Apple profile and no Outlook settings for this provider",
        );
    }
    for web in [WebProtocol::Jmap, WebProtocol::CalDav, WebProtocol::CardDav] {
        if web_count(web) > 1 {
            report.error(
                span.clone(),
                format!("more than one {}: clients take one", web.as_str()),
            );
        }
    }
    // Clients take the first server of a protocol.
    for p in [MailProtocol::Imap, MailProtocol::Pop3, MailProtocol::Smtp] {
        let mut of = mail().filter(|m| m.protocol == p);
        if of.next().is_some_and(|m| m.security == Security::StartTls) {
            let how = if of.any(|m| m.security == Security::Tls) {
                "lists STARTTLS before implicit TLS; clients take the first"
            } else {
                "offers STARTTLS only; RFC 8314 prefers implicit TLS"
            };
            report.warn(span.clone(), format!("{} {how}", p.as_str()));
        }
    }
}
