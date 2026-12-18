//! The page sections: head, header, form, outcome and footer.

use std::io;

use quick_xml::events::{BytesText, Event};

use super::qr::qr;
use super::{LANGS, Lang, Outcome, Page};
use crate::address::Address;
use crate::format::{W, el, leaf, text, void};
use crate::provider::{Provider, Security, WebProtocol};

pub(super) fn head(w: &mut W, page: &Page<'_>) -> io::Result<()> {
    let ui = page.ui;
    let title = format!("{}: {}", page.host_provider.name, page.lang.title);
    let meta = |w: &mut W, name, content| void(w, "meta", &[("name", name), ("content", content)]);
    let stylesheet = |w: &mut W, name| {
        let href = ui.asset_path(name);
        void(w, "link", &[("rel", "stylesheet"), ("href", href)])
    };
    el(w, "head", &[], |w| {
        void(w, "meta", &[("charset", "utf-8")])?;
        meta(w, "viewport", "width=device-width, initial-scale=1")?;
        meta(w, "referrer", "same-origin")?;
        meta(w, "robots", "noindex")?;
        // Before the stylesheet loads: no white flash in the dark scheme.
        meta(w, "color-scheme", "light dark")?;
        text(w, "title", &title)?;
        stylesheet(w, "disco.css")?;
        // After disco.css: the operator's rules win at equal specificity.
        if let Some(css) = &ui.css {
            stylesheet(w, css)?;
        }
        if let Some(favicon) = &ui.favicon {
            let href = ui.asset_path(favicon);
            void(w, "link", &[("rel", "icon"), ("href", href)])?;
        }
        leaf(
            w,
            "script",
            &[("src", ui.asset_path("disco.js")), ("defer", "")],
            "",
        )
    })
}

pub(super) fn body(w: &mut W, page: &Page<'_>) -> io::Result<()> {
    let t = page.lang;
    let name = &page.host_provider.name;
    el(w, "header", &[], |w| {
        if let Some(logo) = &page.ui.logo {
            let src = page.ui.asset_path(logo);
            void(w, "img", &[("src", src), ("alt", name)])?;
        }
        text(w, "h1", name)?;
        text(w, "p", t.intro)
    })?;
    el(w, "main", &[], |w| {
        lookup_form(w, page)?;
        match &page.outcome {
            Outcome::Form => Ok(()),
            Outcome::Invalid => error(w, t.invalid, None),
            Outcome::Unknown(domain) => error(w, t.unknown, Some(domain.as_str())),
            Outcome::Found(provider, address) => result(w, page, provider, address),
        }
    })?;
    el(w, "footer", &[], |w| {
        for other in LANGS.iter().filter(|l| l.code != t.code) {
            let href = format!("/?lang={}", other.code);
            let attrs = [
                ("href", href.as_str()),
                ("hreflang", other.code),
                ("lang", other.code),
            ];
            leaf(w, "a", &attrs, other.language)?;
        }
        if let Some(help) = &page.host_provider.help_url {
            leaf(w, "a", &[("href", help.as_str())], t.help)?;
        }
        Ok(())
    })
}

fn lookup_form(w: &mut W, page: &Page<'_>) -> io::Result<()> {
    let t = page.lang;
    let mut input = vec![
        ("id", "emailaddress"),
        ("name", "emailaddress"),
        ("type", "email"),
        ("autocomplete", "email"),
        ("autocapitalize", "off"),
        ("spellcheck", "false"),
        ("required", ""),
        ("value", page.field),
    ];
    // The error below the form describes the field.
    if matches!(page.outcome, Outcome::Invalid | Outcome::Unknown(_)) {
        input.extend([("aria-invalid", "true"), ("aria-describedby", "error")]);
    }
    let form = [("class", "lookup"), ("method", "post"), ("action", "/")];
    el(w, "form", &form, |w| {
        leaf(w, "label", &[("for", "emailaddress")], t.label)?;
        void(w, "input", &input)?;
        hidden(w, "lang", t.code)?;
        leaf(w, "button", &[("type", "submit")], t.submit)
    })
}

fn error(w: &mut W, message: &str, detail: Option<&str>) -> io::Result<()> {
    let attrs = [("id", "error"), ("class", "error"), ("role", "alert")];
    el(w, "p", &attrs, |w| {
        w.write_event(Event::Text(BytesText::new(message)))?;
        if let Some(detail) = detail {
            w.write_event(Event::Text(BytesText::new(" ")))?;
            text(w, "code", detail)?;
        }
        Ok(())
    })
}

fn result(w: &mut W, page: &Page<'_>, provider: &Provider, address: &Address) -> io::Result<()> {
    let t = page.lang;
    // The script moves focus here: the result is below the form.
    let heading = fill(t.result, &address.to_string());
    leaf(w, "h2", &[("id", "result"), ("tabindex", "-1")], &heading)?;
    // Apple first on Apple devices; none without IMAP or POP3.
    let profile = provider.has_incoming();
    if profile && page.apple {
        apple(w, page, address)?;
    }
    section(w, "others", t.others, |w| text(w, "p", t.others_text))?;
    section(w, "manual", t.manual, |w| {
        servers(w, t, provider, address)?;
        text(w, "p", t.outlook1)?;
        text(w, "p", t.outlook2)
    })?;
    if profile && !page.apple {
        apple(w, page, address)?;
    }
    // The copy buttons' aria-label hides their text change; the script announces it here.
    leaf(w, "p", &[("class", "status"), ("role", "status")], "")
}

fn section(
    w: &mut W,
    id: &str,
    title: &str,
    inner: impl FnOnce(&mut W) -> io::Result<()>,
) -> io::Result<()> {
    el(w, "section", &[("aria-labelledby", id)], |w| {
        leaf(w, "h3", &[("id", id)], title)?;
        inner(w)
    })
}

fn apple(w: &mut W, page: &Page<'_>, address: &Address) -> io::Result<()> {
    let t = page.lang;
    section(w, "apple", t.apple, |w| {
        if page.unavailable {
            error(w, t.unavailable, None)?;
        }
        let form = [
            ("class", "install"),
            ("method", "post"),
            ("action", "/profile.mobileconfig"),
        ];
        el(w, "form", &form, |w| {
            hidden(w, "emailaddress", &address.to_string())?;
            hidden(w, "lang", t.code)?;
            leaf(w, "button", &[("type", "submit")], t.install)
        })?;
        el(w, "ol", &[], |w| {
            [t.step1, t.step2, t.step3]
                .into_iter()
                .try_for_each(|step| text(w, "li", step))
        })?;
        text(w, "p", t.safari)?;
        if !page.apple {
            qr(w, t, page.host)?;
        }
        Ok(())
    })
}

/// The username once, then one block per server, in config order.
fn servers(w: &mut W, t: &Lang, provider: &Provider, address: &Address) -> io::Result<()> {
    let user = provider.username.render(address);
    el(w, "dl", &[("class", "account")], |w| {
        row(w, t.username, |w| copyable(w, t, t.username, &user))
    })?;
    for m in provider.mail_servers() {
        let security = match m.security {
            Security::Tls => "SSL/TLS",
            Security::StartTls => "STARTTLS",
        };
        let port = m.port.to_string();
        server(
            w,
            t,
            m.protocol.label(),
            m.host.as_str(),
            Some(&port),
            security,
        )?;
    }
    for web in provider.web_services() {
        let kind = match web.protocol {
            WebProtocol::Jmap => "JMAP",
            WebProtocol::CalDav => "CalDAV",
            WebProtocol::CardDav => "CardDAV",
        };
        server(w, t, kind, web.url.as_str(), None, "HTTPS")?;
    }
    Ok(())
}

fn server(
    w: &mut W,
    t: &Lang,
    kind: &str,
    host: &str,
    port: Option<&str>,
    security: &str,
) -> io::Result<()> {
    el(w, "div", &[("class", "server")], |w| {
        text(w, "h4", kind)?;
        el(w, "dl", &[], |w| {
            let name = fill(t.server_kind, kind);
            row(w, t.server, |w| copyable(w, t, &name, host))?;
            if let Some(port) = port {
                row(w, t.port, |w| text(w, "code", port))?;
            }
            // Picked from a list in the app, not typed: no code face.
            row(w, t.security, |w| {
                w.write_event(Event::Text(BytesText::new(security)))?;
                Ok(())
            })
        })
    })
}

fn row(w: &mut W, field: &str, value: impl FnOnce(&mut W) -> io::Result<()>) -> io::Result<()> {
    el(w, "div", &[], |w| {
        text(w, "dt", field)?;
        el(w, "dd", &[], value)
    })
}

/// A value with a copy button, shown by the script; `name` completes its accessible name.
fn copyable(w: &mut W, t: &Lang, name: &str, value: &str) -> io::Result<()> {
    // A long URL breaks after a slash, not mid-word; the button copies `data-copy`.
    el(w, "code", &[], |w| {
        for (i, part) in value.split_inclusive('/').enumerate() {
            if i > 0 {
                void(w, "wbr", &[])?;
            }
            w.write_event(Event::Text(BytesText::new(part)))?;
        }
        Ok(())
    })?;
    let label = fill(t.copy_label, name);
    let attrs = [
        ("type", "button"),
        ("class", "copy"),
        ("hidden", ""),
        ("aria-label", label.as_str()),
        ("data-copy", value),
        ("data-done", t.copied),
        ("data-fail", t.copy_failed),
    ];
    leaf(w, "button", &attrs, t.copy)
}

/// `template` with its `{}` set to `value`; build.rs checks every translation keeps it.
fn fill(template: &str, value: &str) -> String {
    template.replacen("{}", value, 1)
}

fn hidden(w: &mut W, name: &str, value: &str) -> io::Result<()> {
    void(
        w,
        "input",
        &[("type", "hidden"), ("name", name), ("value", value)],
    )
}
