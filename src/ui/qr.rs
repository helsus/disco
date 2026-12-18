//! A QR code back to this page, as inline SVG.

use std::fmt::Write as _;
use std::io;

use qrcodegen::{QrCode, QrCodeEcc};

use super::Lang;
use crate::address::Domain;
use crate::format::{W, el, leaf, text, void};

// Presentation attributes: the CSP forbids `style=`.
pub(super) fn qr(w: &mut W, t: &Lang, host: &Domain) -> io::Result<()> {
    // This page on the host it was asked on; never the address.
    let target = format!("https://{host}/");
    let Ok(code) = QrCode::encode_text(&target, QrCodeEcc::Medium) else {
        return Ok(());
    };
    // Quiet zone the QR spec requires.
    let border = 4;
    let mut path = String::new();
    for y in 0..code.size() {
        for x in 0..code.size() {
            if code.get_module(x, y) {
                let _ = write!(path, "M{},{}h1v1h-1z", x + border, y + border);
            }
        }
    }
    let size = (code.size() + 2 * border).to_string();
    let view_box = format!("0 0 {size} {size}");
    let svg = [
        ("xmlns", "http://www.w3.org/2000/svg"),
        ("viewBox", view_box.as_str()),
        ("role", "img"),
        ("aria-labelledby", "qr-title"),
        ("shape-rendering", "crispEdges"),
    ];
    // Black on white in both schemes: scanners want the contrast.
    let rect = [
        ("width", size.as_str()),
        ("height", &size),
        ("fill", "#fff"),
    ];
    el(w, "figure", &[], |w| {
        el(w, "svg", &svg, |w| {
            leaf(w, "title", &[("id", "qr-title")], t.qr_title)?;
            void(w, "rect", &rect)?;
            void(w, "path", &[("d", &path), ("fill", "#000")])
        })?;
        text(w, "figcaption", t.qr_caption)
    })
}
