use super::*;

use crate::config;

const CONFIG: &str = r#"
[providers.example]
name = "Example Mail"
domains = ["example.com"]
help_url = "https://help.example.com/"
servers = [
  { type = "imap", host = "imap.example.com" },
  { type = "smtp", host = "smtp.example.com" },
]
"#;

fn code(explicit: Option<&str>, accept: Option<&str>) -> &'static str {
    pick(explicit, accept).code
}

#[test]
fn language_choice() {
    let pick = code;
    assert_eq!(pick(None, None), "en-US");
    assert_eq!(pick(None, Some("de-DE,de;q=0.9,en;q=0.8")), "de-DE");
    assert_eq!(pick(None, Some("fr-FR, en;q=0.5, de;q=0.7")), "de-DE");
    assert_eq!(pick(None, Some("de;q=0, en;q=0.1")), "en-US");
    assert_eq!(pick(None, Some("de;q=bogus")), "en-US");
    assert_eq!(pick(None, Some("de-AT")), "de-DE");
    assert_eq!(pick(None, Some("en-GB, de-DE")), "en-US");
    assert_eq!(pick(None, Some("en;q=0.5, de;q=0.5")), "en-US");
    assert_eq!(pick(None, Some("de;Q=0.1, en;q=0.5")), "en-US");
    assert_eq!(pick(Some("en"), Some("de")), "en-US");
    assert_eq!(pick(Some("xx"), Some("de")), "de-DE");
    for explicit in ["de", "DE", "de-de", "de-DE"] {
        assert_eq!(pick(Some(explicit), None), "de-DE", "{explicit}");
    }
}

#[test]
fn every_language_is_reachable() {
    for lang in LANGS {
        let primary = lang.code.split('-').next().unwrap();
        for tag in [lang.code, &lang.code.to_ascii_lowercase(), primary] {
            assert_eq!(code(Some(tag), None), lang.code, "lang={tag}");
        }
        let header = format!("xx, {};q=0.9", lang.code);
        assert_eq!(code(None, Some(&header)), lang.code, "{header}");
    }
}

#[test]
fn language_codes() {
    assert_eq!(SOURCE_LANG.code, "en-US");
    assert_eq!(LANGS[0].code, "en-US");
    let codes: std::collections::BTreeSet<_> = LANGS.iter().map(|l| l.code).collect();
    assert_eq!(codes.len(), LANGS.len(), "{codes:?}");
}

#[test]
fn page_per_language() {
    let (config, _) = config::parse("t.toml", CONFIG.to_owned()).unwrap();
    let ui = Ui::default();
    let provider = &config.catalog.providers()[0];
    let address = Address::parse("jane@example.com").unwrap();
    let host = Domain::parse("autoconfig.example.com").unwrap();
    for lang in LANGS {
        let page = Page {
            ui: &ui,
            lang,
            host_provider: provider,
            host: &host,
            field: "jane@example.com",
            apple: false,
            unavailable: false,
            outcome: Outcome::Found(provider, &address),
        };
        let html = String::from_utf8(render(&page).unwrap()).unwrap();
        let code = lang.code;
        assert!(!html.contains("{}"), "{code}: {html}");
        if code == "de-DE" {
            for want in [
                "Einstellungen f\u{fc}r jane@example.com",
                r#"aria-label="IMAP-Server kopieren""#,
                r#"aria-label="Benutzername kopieren""#,
            ] {
                assert!(html.contains(want), "{want}: {html}");
            }
        }
        assert!(
            html.starts_with(&format!("<!DOCTYPE html><html lang=\"{code}\">")),
            "{html}"
        );
        assert!(
            html.contains(&format!("<title>Example Mail: {}</title>", lang.title)),
            "{html}"
        );
        assert!(html.contains("<code>imap.example.com</code>"), "{html}");
        let copies = html.matches(r#"data-copy="jane@example.com""#).count();
        assert_eq!(copies, 1, "{html}");
        assert!(
            html.contains(r#"<p class="status" role="status"></p>"#),
            "{html}"
        );
        assert!(!html.contains("<img"), "{html}");
        assert!(!html.contains("rel=\"icon\""), "{html}");
        for other in LANGS.iter().filter(|o| o.code != code) {
            let link = format!(
                r#"<a href="/?lang={0}" hreflang="{0}" lang="{0}">{1}</a>"#,
                other.code, other.language
            );
            assert!(html.contains(&link), "{code}: no link {link}");
        }
        let own = format!(r#"href="/?lang={code}""#);
        assert!(!html.contains(&own), "{code} links to itself");
    }
}

#[test]
fn brand_assets_are_hashed_by_content() {
    let brand = |body: &[u8]| Brand {
        css: Some(BrandFile {
            ext: "css",
            content_type: "text/css; charset=utf-8",
            body: b"a { color: red; }".to_vec(),
        }),
        logo: Some(BrandFile {
            ext: "svg",
            content_type: "image/svg+xml",
            body: body.to_vec(),
        }),
        favicon: None,
    };
    let a = Ui::new(brand(b"<svg/>"));
    let b = Ui::new(brand(b"<svg></svg>"));
    assert_ne!(a.asset_path("logo.svg"), b.asset_path("logo.svg"));
    assert_eq!(a.asset_path("brand.css"), b.asset_path("brand.css"));
    let path = a.asset_path("logo.svg");
    let hash = path.split('/').nth(2).unwrap();
    let (content_type, body) = a.asset(hash, "logo.svg").unwrap();
    assert_eq!((content_type, &body[..]), ("image/svg+xml", &b"<svg/>"[..]));
}
