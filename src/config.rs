//! The TOML config: schema, defaults, and validation that points at the offending value.

mod provider;
mod raw;
mod report;
mod server;
mod signing;
#[cfg(test)]
mod tests;
mod ui;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::provider::Catalog;
use crate::sign::{Files, Late, Limits, SignError, Signer, Stamp};
use crate::ui::Ui;

use self::raw::Raw;
pub(crate) use self::report::Report;

#[derive(Debug)]
pub(crate) struct Config {
    pub(crate) listen: SocketAddr,
    pub(crate) log: Log,
    /// Runtime worker threads.
    pub(crate) threads: usize,
    pub(crate) catalog: Catalog,
    pub(crate) sign: Option<SignConfig>,
    pub(crate) ui: Ui,
}

/// What a command does with the `[sign]` key: each load may cost a PIN try and a device
/// signature outside `max_per_hour`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignKey {
    /// `[sign]` is ignored.
    Skip,
    /// Loaded; any failure is an error.
    Check,
    /// Loaded; a device that is down leaves signing off until a retry loads it.
    Serve,
}

/// `[sign]` with its pair loaded and validated.
#[derive(Debug)]
pub(crate) struct SignConfig {
    pub(crate) files: Files,
    /// `Err` when the key was refused or its device is down: `serve` runs with signing off.
    pub(crate) signer: Result<Signer, SignError>,
    /// The files before `signer` was read: a change since then reloads.
    pub(crate) stamp: Stamp,
    pub(crate) limits: Limits,
    /// Signs a profile per address while the budget has more than its reserve.
    pub(crate) per_address: bool,
    /// The startup load, when it outran its deadline; `signer` is then an `Err`.
    pub(crate) late: Option<Late>,
}

#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Log {
    #[default]
    Text,
    Json,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum LoadError {
    #[error("reading {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Invalid(Report),
}

/// On success the report holds the warnings.
pub(crate) fn load(path: Option<&Path>, sign: SignKey) -> Result<(Config, Report), LoadError> {
    let Some(path) = path else {
        return parse_in("<defaults>", String::new(), None, sign);
    };
    parse_in(
        &path.display().to_string(),
        read(path)?,
        base_dir(path),
        sign,
    )
}

/// A piped config has no directory to resolve against: `/dev` is not where its files are.
fn base_dir(path: &Path) -> Option<&Path> {
    // `/dev/stdin` redirected from a file is a regular file too.
    let special = ["/dev/stdin", "/dev/fd", "/proc"]
        .iter()
        .any(|p| path.starts_with(p));
    path.parent().filter(|_| !special && path.is_file())
}

/// Any file, a pipe included: `disco -c /dev/stdin check` checks a config piped in.
fn read(path: &Path) -> Result<String, LoadError> {
    std::fs::File::open(path)
        .and_then(text)
        .map_err(|source| LoadError::Read {
            path: path.to_owned(),
            source,
        })
}

/// A regular file only: the probe must not wait on a pipe.
fn read_regular(path: &Path) -> std::io::Result<String> {
    crate::fs::open_regular(path).and_then(text)
}

/// A config is a few KiB; `/dev/zero` must not fill memory.
fn text(f: std::fs::File) -> std::io::Result<String> {
    let mut buf = Vec::new();
    crate::fs::read_capped(f, 1 << 20, &mut buf)?;
    String::from_utf8(buf).map_err(|_| std::io::Error::other("not UTF-8"))
}

/// Only `listen`, for the health probe. A config broken since start must not get the server
/// killed: then the top-level `listen` line if one parses, else the default.
pub(crate) fn listen(path: Option<&Path>) -> SocketAddr {
    #[derive(Deserialize)]
    struct Listen {
        #[serde(default = "default_listen")]
        listen: SocketAddr,
    }
    let Some(text) = path.and_then(|p| read_regular(p).ok()) else {
        return default_listen();
    };
    toml::from_str::<Listen>(&text).map_or_else(
        |_| scan_listen(&text).unwrap_or_else(default_listen),
        |l| l.listen,
    )
}

/// `listen = "..."` before the first table, in a file TOML refuses.
fn scan_listen(text: &str) -> Option<SocketAddr> {
    text.lines()
        .map(str::trim)
        .take_while(|l| !l.starts_with('['))
        .find_map(|l| {
            let value = l
                .strip_prefix("listen")?
                .trim_start()
                .strip_prefix('=')?
                .trim_start();
            // The quoted string alone: a trailing comment is common.
            let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let (addr, _) = value.get(1..)?.split_once(quote)?;
            addr.parse().ok()
        })
}

#[cfg(test)]
pub(crate) fn parse(origin: &str, text: String) -> Result<(Config, Report), LoadError> {
    parse_in(origin, text, None, SignKey::Check)
}

#[cfg(test)]
pub(crate) fn parse_as(text: String, sign: SignKey) -> Result<(Config, Report), LoadError> {
    parse_in("t.toml", text, None, sign)
}

fn parse_in(
    origin: &str,
    text: String,
    base: Option<&Path>,
    sign: SignKey,
) -> Result<(Config, Report), LoadError> {
    let parsed = toml::from_str::<Raw>(&text);
    let mut report = Report::new(origin.to_owned(), text);
    let raw = match parsed {
        Ok(raw) => raw,
        Err(e) => {
            report.push_toml(&e);
            return Err(LoadError::Invalid(report));
        }
    };
    let listen = raw
        .listen
        .as_ref()
        .map_or_else(default_listen, |l| *l.get_ref());
    if let Some(l) = raw.listen.as_ref().filter(|l| l.get_ref().port() == 0) {
        // The probe could not find the port the system picked.
        report.error(l.span(), "listen: port 0 is not allowed");
    }
    let threads = threads(raw.threads.as_ref(), &mut report);
    let providers = provider::validate(&raw, &mut report);
    let files = (raw.sign.as_ref()).and_then(|s| signing::files(s.get_ref(), base, &mut report));
    let secrets = files.as_ref().map_or_else(Vec::new, Files::secrets);
    let ui = ui::ui(raw.ui.as_ref(), base, &secrets, &mut report);
    // Last, so it can skip loading the key on a broken config. No providers: no profile to sign.
    let sign = if providers.is_empty() {
        SignKey::Skip
    } else {
        sign
    };
    let sign = (raw.sign.as_ref())
        .zip(files)
        .and_then(|(s, files)| signing::signing(s, files, sign, &mut report));
    if report.has_errors() {
        return Err(LoadError::Invalid(report));
    }
    let config = Config {
        listen,
        log: raw.log,
        threads,
        catalog: Catalog::new(providers),
        sign,
        ui,
    };
    Ok((config, report))
}

fn threads(raw: Option<&toml::Spanned<i64>>, report: &mut Report) -> usize {
    let Some(n) = raw else { return 1 };
    if let Ok(t @ 1..) = usize::try_from(*n.get_ref()) {
        return t;
    }
    report.error(n.span(), "threads must be at least 1");
    1
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

/// A relative `path` is taken from `base`, so a config works from any working directory.
fn resolve(base: Option<&Path>, path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    base.map_or_else(|| path.to_owned(), |dir| dir.join(path))
}
