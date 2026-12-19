//! The serde schema, spans kept so diagnostics can point at values.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use serde::Deserialize;
use toml::Spanned;

use super::Log;
use crate::provider::Security;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Raw {
    pub(super) listen: Option<Spanned<SocketAddr>>,
    #[serde(default)]
    pub(super) log: Log,
    pub(super) threads: Option<Spanned<i64>>,
    #[serde(default)]
    pub(super) providers: BTreeMap<Spanned<String>, RawProvider>,
    pub(super) sign: Option<Spanned<RawSign>>,
    pub(super) ui: Option<RawUi>,
}

/// `[ui]`: operator files for the setup page, paths only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawUi {
    pub(super) css: Option<Spanned<String>>,
    pub(super) logo: Option<Spanned<String>>,
    pub(super) favicon: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSign {
    pub(super) cert: Spanned<String>,
    pub(super) key: Spanned<String>,
    pub(super) password_file: Option<Spanned<String>>,
    pub(super) max_per_hour: Option<Spanned<u32>>,
    pub(super) max_per_day: Option<Spanned<u32>>,
    pub(super) per_address: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawProvider {
    pub(super) name: Spanned<String>,
    pub(super) short_name: Option<Spanned<String>>,
    pub(super) help_url: Option<Spanned<String>>,
    pub(super) username: Option<Spanned<String>>,
    pub(super) domains: Spanned<Vec<Spanned<String>>>,
    pub(super) servers: Spanned<Vec<Spanned<RawServer>>>,
    pub(super) oauth: Option<RawOAuth>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawServer {
    #[serde(rename = "type")]
    pub(super) kind: Kind,
    pub(super) host: Option<Spanned<String>>,
    pub(super) port: Option<Spanned<u16>>,
    pub(super) socket: Option<Spanned<Security>>,
    pub(super) url: Option<Spanned<String>>,
    pub(super) leave_on_server: Option<Spanned<bool>>,
    pub(super) days_on_server: Option<Spanned<u16>>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Kind {
    Imap,
    Pop3,
    Smtp,
    Jmap,
    CalDav,
    CardDav,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawOAuth {
    pub(super) issuer: Spanned<String>,
    pub(super) username_endpoint: Spanned<String>,
}
