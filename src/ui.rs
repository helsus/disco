//! The setup page. HTML goes through the escaping XML writer: no raw slot.

mod accept;
mod assets;
mod lang;
mod qr;
mod sections;
#[cfg(test)]
mod tests;

use std::io;

use quick_xml::Writer;
use quick_xml::events::{BytesText, Event};

use crate::address::{Address, Domain};
use crate::format::el;
use crate::provider::Provider;

use self::assets::Asset;
pub(crate) use self::assets::{Brand, BrandFile};
pub(crate) use self::lang::pick;

pub(crate) const CSP: &str = "default-src 'none'; img-src 'self'; style-src 'self'; \
     script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

// Here, not in lang.rs: children may read the private generated fields.
// `Lang`, one `LANG_<TAG>` per locale, `LANGS` and `SOURCE_LANG`, from locales/ (build.rs).
include!(concat!(env!("OUT_DIR"), "/lang.rs"));

/// Assets of the page, built-ins plus `[ui]` overrides; fixed at startup.
#[derive(Debug)]
pub(crate) struct Ui {
    assets: Vec<Asset>,
    css: Option<String>,
    logo: Option<String>,
    favicon: Option<String>,
}

impl Default for Ui {
    fn default() -> Self {
        Self::new(Brand::default())
    }
}

impl Ui {
    pub(crate) fn new(brand: Brand) -> Self {
        let mut assets = assets::builtin();
        let mut add = |kind: &str, file: Option<BrandFile>| {
            file.map(|f| {
                let name = format!("{kind}.{}", f.ext);
                assets.push(Asset::new(name.clone(), f.content_type, f.body.into()));
                name
            })
        };
        let css = add("brand", brand.css);
        let logo = add("logo", brand.logo);
        let favicon = add("favicon", brand.favicon);
        Self {
            assets,
            css,
            logo,
            favicon,
        }
    }
}

/// What the page shows below the form.
pub(crate) enum Outcome<'a> {
    Form,
    Invalid,
    Unknown(&'a Domain),
    Found(&'a Provider, &'a Address),
}

pub(crate) struct Page<'a> {
    pub(crate) ui: &'a Ui,
    pub(crate) lang: &'static Lang,
    /// The provider of the host the page is served on: its name heads the page.
    pub(crate) host_provider: &'a Provider,
    /// The host as asked, service label kept: the QR code links back to it.
    pub(crate) host: &'a Domain,
    pub(crate) field: &'a str,
    pub(crate) apple: bool,
    /// The profile could not be made just now: the Apple section says to try later.
    pub(crate) unavailable: bool,
    pub(crate) outcome: Outcome<'a>,
}

pub(crate) fn render(page: &Page<'_>) -> io::Result<Vec<u8>> {
    let mut w = Writer::new(Vec::new());
    w.write_event(Event::DocType(BytesText::from_escaped("html")))?;
    el(&mut w, "html", &[("lang", page.lang.code)], |w| {
        sections::head(w, page)?;
        el(w, "body", &[], |w| sections::body(w, page))
    })?;
    let mut out = w.into_inner();
    out.push(b'\n');
    Ok(out)
}
