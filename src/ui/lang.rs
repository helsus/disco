//! Language choice from the query and `Accept-Language`.

use super::{LANGS, Lang, SOURCE_LANG, accept};

/// An explicit `lang` wins, then the best `Accept-Language` match, then the source language.
pub(crate) fn pick(explicit: Option<&str>, accept_language: Option<&str>) -> &'static Lang {
    explicit
        .and_then(by_tag)
        .or_else(|| accept_language.and_then(accepted))
        .unwrap_or(SOURCE_LANG)
}

/// The exact tag, else the first locale with its primary subtag; case-insensitive.
fn by_tag(tag: &str) -> Option<&'static Lang> {
    let wanted = primary(tag);
    LANGS
        .iter()
        .find(|l| l.code.eq_ignore_ascii_case(tag))
        .or_else(|| {
            LANGS
                .iter()
                .find(|l| primary(l.code).eq_ignore_ascii_case(wanted))
        })
}

/// The highest `q` wins, the earlier tag on a tie; `q=0` excludes.
fn accepted(header: &str) -> Option<&'static Lang> {
    accept::ranges(header)
        .filter_map(|(range, q)| by_tag(range).filter(|_| q > 0).map(|lang| (lang, q)))
        .reduce(|best, next| if next.1 > best.1 { next } else { best })
        .map(|(lang, _)| lang)
}

fn primary(tag: &str) -> &str {
    tag.split('-').next().unwrap_or(tag)
}
