//! Compiles `locales/` into `$OUT_DIR/lang.rs`. The one `.pot` is the source (msgctxt: field,
//! msgid: text); every `.po` must translate exactly its entries, none fuzzy.

use std::error::Error;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::{env, fs};

use proc_macro2::{Ident, Span};
use quote::{format_ident, quote};

// Build script: errors only reach the developer, so no typed errors.
type Result<T> = std::result::Result<T, Box<dyn Error>>;

const DIR: &str = "locales";

struct Entry {
    ctxt: String,
    id: String,
    text: String,
    fuzzy: bool,
}

fn main() -> Result<()> {
    println!("cargo::rerun-if-changed={DIR}");
    let (pot, translations) = locale_files(Path::new(DIR))?;
    let (source, template) = load(&pot)?;
    for e in &template {
        check_field(&pot, &e.ctxt)?;
    }

    let mut locales = vec![(source, template.iter().map(|e| e.id.clone()).collect())];
    for path in &translations {
        let (tag, entries) = load(path)?;
        if tag == source {
            let (po, pot) = (path.display(), pot.display());
            return Err(format!("{po}: {tag} is the source language, edit {pot}").into());
        }
        locales.push((tag, translate(path, &template, &entries)?));
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?).join("lang.rs");
    fs::write(&out, generate(&template, &locales))
        .map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(())
}

/// The one `.pot` and the `.po` files, sorted. Dot files (editor locks) are skipped.
fn locale_files(dir: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut templates = Vec::new();
    let mut translations = Vec::new();
    for entry in fs::read_dir(dir).map_err(io)? {
        let path = entry.map_err(io)?.path();
        let name = path.file_name().and_then(OsStr::to_str);
        if name.is_none_or(|n| n.starts_with('.')) {
            continue;
        }
        match path.extension().and_then(OsStr::to_str) {
            Some("pot") => templates.push(path),
            Some("po") => translations.push(path),
            _ => {}
        }
    }
    translations.sort();
    let [pot] = <[PathBuf; 1]>::try_from(templates).map_err(|found| {
        format!(
            "{}: want exactly one .pot (the source language), found {}",
            dir.display(),
            found.len()
        )
    })?;
    Ok((pot, translations))
}

/// The `ll-RR` tag a locale file is named after, and its entries in file order.
fn load(path: &Path) -> Result<(&str, Vec<Entry>)> {
    let file = path.display();
    let is_tag = |t: &&str| {
        t.split_once('-').is_some_and(|(lang, region)| {
            (2..=3).contains(&lang.len())
                && lang.bytes().all(|b| b.is_ascii_lowercase())
                && region.len() == 2
                && region.bytes().all(|b| b.is_ascii_uppercase())
        })
    };
    let tag = path
        .file_stem()
        .and_then(OsStr::to_str)
        .filter(is_tag)
        .ok_or_else(|| format!("{file}: name it <ll-RR>.po, e.g. de-DE.po"))?;

    let catalog = polib::po_file::parse(path).map_err(|e| format!("{file}: {e}"))?;
    // The header may say de_DE or de-DE, or nothing (the .pot).
    let language = &catalog.metadata.language;
    if !language.is_empty() && language.replace('_', "-") != tag {
        return Err(
            format!("{file}: header says Language: {language}, file name says {tag}").into(),
        );
    }

    let mut entries: Vec<Entry> = Vec::new();
    for m in catalog.messages() {
        let id = m.msgid();
        let ctxt = m
            .msgctxt()
            .ok_or_else(|| format!("{file}: {id:?} has no msgctxt"))?;
        let text = m
            .msgstr()
            .map_err(|_| format!("{file}: {ctxt:?}: plural forms are not supported"))?;
        // polib keys entries by (msgctxt, msgid), so one msgctxt can still come twice.
        if entries.iter().any(|e| e.ctxt == ctxt) {
            return Err(format!("{file}: {ctxt:?} twice").into());
        }
        entries.push(Entry {
            ctxt: ctxt.to_owned(),
            id: id.to_owned(),
            text: text.to_owned(),
            fuzzy: m.is_fuzzy(),
        });
    }
    Ok((tag, entries))
}

/// msgctxt becomes a struct field, emitted raw (`r#type`). `code` is taken; crate, self and
/// super cannot be raw.
fn check_field(path: &Path, s: &str) -> Result<()> {
    let ident = s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !ident || matches!(s, "code" | "crate" | "self" | "super") {
        let why = if ident {
            "is reserved"
        } else {
            "is not a field name"
        };
        return Err(format!("{}: msgctxt {s:?} {why}", path.display()).into());
    }
    Ok(())
}

/// The texts of `entries` in `template` order: every entry translated, none extra or stale.
fn translate(path: &Path, template: &[Entry], entries: &[Entry]) -> Result<Vec<String>> {
    let file = path.display();
    for e in entries {
        let ctxt = &e.ctxt;
        let Some(source) = template.iter().find(|t| t.ctxt == *ctxt) else {
            return Err(format!("{file}: {ctxt:?} is not a known entry").into());
        };
        if source.id != e.id {
            return Err(
                format!("{file}: {ctxt:?}: msgid differs from the source text (stale)").into(),
            );
        }
        if e.fuzzy || e.text.is_empty() {
            return Err(format!("{file}: {ctxt:?}: not translated").into());
        }
        if e.text.matches("{}").count() != source.id.matches("{}").count() {
            return Err(
                format!("{file}: {ctxt:?}: keep the source text's {{}} placeholders").into(),
            );
        }
    }
    template
        .iter()
        .map(|t| {
            let found = entries.iter().find(|e| e.ctxt == t.ctxt);
            let found = found.ok_or_else(|| format!("{file}: no entry for {:?}", t.ctxt))?;
            Ok(found.text.clone())
        })
        .collect()
}

/// Tags and fields are checked (`load`, `check_field`), so the idents cannot panic.
fn generate(template: &[Entry], locales: &[(&str, Vec<String>)]) -> String {
    let fields: Vec<Ident> = template
        .iter()
        .map(|e| Ident::new_raw(&e.ctxt, Span::call_site()))
        .collect();
    let idents: Vec<Ident> = locales
        .iter()
        .map(|(tag, _)| format_ident!("LANG_{}", tag.replace('-', "_").to_ascii_uppercase()))
        .collect();
    let consts = locales.iter().zip(&idents).map(|((tag, texts), ident)| {
        let fields = &fields;
        quote! { const #ident: Lang = Lang { code: #tag, #(#fields: #texts,)* }; }
    });
    quote! {
        #[derive(Debug)]
        pub(crate) struct Lang {
            pub(crate) code: &'static str,
            #(#fields: &'static str,)*
        }
        #(#consts)*
        /// Every locale, the source language first.
        pub(crate) const LANGS: &[Lang] = &[#(#idents),*];
        pub(crate) const SOURCE_LANG: &Lang = &LANGS[0];
    }
    .to_string()
}
