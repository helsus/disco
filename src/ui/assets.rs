//! The stylesheet, script and `[ui]` files, served under a content hash.

use std::fmt;

use axum::body::Bytes;

use super::Ui;
use crate::hash::{hex, sha256};

const CSS: &str = include_str!("../../assets/disco.css");
const JS: &str = include_str!("../../assets/disco.js");

/// `[ui]` files, read and checked at load time.
#[derive(Debug, Default)]
pub(crate) struct Brand {
    pub(crate) css: Option<BrandFile>,
    pub(crate) logo: Option<BrandFile>,
    pub(crate) favicon: Option<BrandFile>,
}

#[derive(Debug)]
pub(crate) struct BrandFile {
    /// Served as `<kind>.<ext>`; a stylesheet as `brand.css`.
    pub(crate) ext: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) body: Vec<u8>,
}

pub(super) struct Asset {
    name: String,
    content_type: &'static str,
    body: Bytes,
    hash: String,
    /// `/assets/<hash>/<name>`, made once: every page links it.
    path: String,
}

// A body may be a MiB: keep it out of debug output.
impl fmt::Debug for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Asset")
            .field("name", &self.name)
            .field("content_type", &self.content_type)
            .field("len", &self.body.len())
            .field("hash", &self.hash)
            .field("path", &self.path)
            .finish()
    }
}

impl Asset {
    pub(super) fn new(name: String, content_type: &'static str, body: Bytes) -> Self {
        let hash = hex(sha256(&[&body]).as_ref().get(..8).unwrap_or_default());
        let path = format!("/assets/{hash}/{name}");
        Self {
            name,
            content_type,
            body,
            hash,
            path,
        }
    }
}

pub(super) fn builtin() -> Vec<Asset> {
    vec![
        Asset::new(
            "disco.css".into(),
            "text/css; charset=utf-8",
            Bytes::from_static(CSS.as_bytes()),
        ),
        Asset::new(
            "disco.js".into(),
            "text/javascript; charset=utf-8",
            Bytes::from_static(JS.as_bytes()),
        ),
    ]
}

impl Ui {
    /// Content type and body for `/assets/<hash>/<name>`; a stale hash is not found.
    pub(crate) fn asset(&self, hash: &str, name: &str) -> Option<(&'static str, Bytes)> {
        self.assets
            .iter()
            .find(|a| a.name == name && a.hash == hash)
            .map(|a| (a.content_type, a.body.clone()))
    }

    pub(super) fn asset_path(&self, name: &str) -> &str {
        self.assets
            .iter()
            .find(|a| a.name == name)
            .map_or("", |a| a.path.as_str())
    }
}
