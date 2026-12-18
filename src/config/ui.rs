//! `[ui]`: stylesheet, logo and favicon, read once at load.

use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use toml::Spanned;

use super::raw::RawUi;
use super::report::Report;
use super::resolve;
use crate::ui::{Brand, BrandFile, Ui};

const KEY_MARK: &[u8] = b"PRIVATE KEY-----";

/// Per file: plenty for a logo or stylesheet, and all of it stays in memory.
const MAX_BYTES: usize = 1 << 20;

/// Allowed extensions for a field and their content types.
type Kinds = &'static [(&'static str, &'static str)];

const CSS: Kinds = &[("css", "text/css; charset=utf-8")];
const LOGO: Kinds = &[
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("webp", "image/webp"),
];
const FAVICON: Kinds = &[
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("ico", "image/x-icon"),
];

pub(super) fn ui(
    raw: Option<&RawUi>,
    base: Option<&Path>,
    secrets: &[&Path],
    report: &mut Report,
) -> Ui {
    let Some(raw) = raw else {
        return Ui::default();
    };
    // By device and inode: a symlink or another spelling of the path is the same file.
    let secrets: Vec<(u64, u64)> = secrets
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok())
        .map(|m| (m.dev(), m.ino()))
        .collect();
    let mut file = |field, s: &Option<Spanned<String>>, kinds| {
        let s = s.as_ref()?;
        brand_file(field, s, base, kinds, &secrets, report)
    };
    let brand = Brand {
        css: file("css", &raw.css, CSS),
        logo: file("logo", &raw.logo, LOGO),
        favicon: file("favicon", &raw.favicon, FAVICON),
    };
    Ui::new(brand)
}

/// `path` is `s` resolved; `s` gives the span. Messages name `field`, not the path: the
/// report points at the value, which may be a secret pasted in the wrong place.
fn read(
    field: &str,
    s: &Spanned<String>,
    path: &Path,
    secrets: &[(u64, u64)],
    report: &mut Report,
) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    // The open file's identity, so a swap after the check cannot pass.
    let read = crate::fs::open_regular(path).and_then(|f| {
        let m = f.metadata()?;
        if secrets.contains(&(m.dev(), m.ino())) {
            return Ok(None);
        }
        crate::fs::read_capped(f, MAX_BYTES, &mut body).map(Some)
    });
    let msg = match read {
        Ok(None) => format!("{field} is a [sign] file"),
        Err(e) => format!("reading {field}: {e}"),
        // Served to anyone: a key file named here by mistake must not be.
        Ok(Some(())) if body.windows(KEY_MARK.len()).any(|w| w == KEY_MARK) => {
            format!("{field}: holds a private key")
        }
        Ok(Some(())) => return Some(body),
    };
    report.error(s.span(), msg);
    None
}

/// The content type comes from the extension; the browser is not left to sniff. Text
/// must be UTF-8, as its content type says.
fn brand_file(
    field: &str,
    s: &Spanned<String>,
    base: Option<&Path>,
    kinds: Kinds,
    secrets: &[(u64, u64)],
    report: &mut Report,
) -> Option<BrandFile> {
    let path = resolve(base, s.get_ref());
    let ext = path.extension().and_then(OsStr::to_str).unwrap_or_default();
    let Some(&(ext, content_type)) = kinds.iter().find(|(e, _)| e.eq_ignore_ascii_case(ext)) else {
        let msg = if let [(e, _)] = kinds {
            format!("{field} must be a .{e} file")
        } else {
            let allowed: Vec<String> = kinds.iter().map(|(e, _)| format!(".{e}")).collect();
            format!("{field} must be one of {}", allowed.join(", "))
        };
        report.error(s.span(), msg);
        return None;
    };
    let body = read(field, s, &path, secrets, report)?;
    if content_type.starts_with("text/") && std::str::from_utf8(&body).is_err() {
        report.error(s.span(), format!("{field}: not UTF-8"));
        return None;
    }
    Some(BrandFile {
        ext,
        content_type,
        body,
    })
}
