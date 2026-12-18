use super::*;
use crate::address::Domain;
use crate::provider::Security;
use std::num::NonZeroU32;

use crate::sign::{KeySource, Limits};
use crate::testing::Scratch;

const GOOD: &str = r#"
[providers.example]
name = "Example Mail"
domains = ["example.com", "*.example.net"]
servers = [
  { type = "imap", host = "imap.example.com" },
  { type = "smtp", host = "smtp.example.com", socket = "starttls" },
  { type = "carddav", url = "https://dav.example.com/" },
]
"#;

fn errors(text: &str) -> String {
    match parse("t.toml", text.to_owned()) {
        Err(LoadError::Invalid(r)) => r.to_string(),
        other => panic!("expected errors, got {other:?}"),
    }
}

#[test]
fn empty_is_defaults() {
    let (c, report) = parse("t.toml", String::new()).unwrap();
    assert_eq!(c.listen, default_listen());
    assert_eq!(c.log, Log::Text);
    assert!(report.lines().next().unwrap().contains("no providers"));
}

#[test]
fn good_config_loads_and_warns_on_starttls_only() {
    let (c, report) = parse("t.toml", GOOD.to_owned()).unwrap();
    let p = &c.catalog.providers()[0];
    assert_eq!(p.servers.len(), 3);
    let smtp = p.mail_servers().nth(1).unwrap();
    assert_eq!((smtp.port, smtp.security), (587, Security::StartTls));
    assert!(
        report
            .to_string()
            .contains("smtp offers STARTTLS only; RFC 8314 prefers implicit TLS"),
        "{report}"
    );
    let d = Domain::parse("a.example.net").unwrap();
    assert_eq!(c.catalog.find(&d).map(|p| &*p.id), Some("example"));
}

#[test]
fn unknown_key_points_at_it() {
    let e = errors("lisen = \"127.0.0.1:1\"\n");
    assert!(
        e.starts_with("t.toml:1: error: unknown field, expected one of `listen`"),
        "{e}"
    );
}

#[test]
fn duplicate_domains_and_catch_alls_are_errors() {
    let text = format!(
        "{GOOD}\n[providers.other]\nname = \"O\"\ndomains = [\"example.com\", \"*\", \"*\"]\nservers = [{{ type = \"pop3\", host = \"p.o.com\" }}, {{ type = \"smtp\", host = \"s.o.com\" }}]\n"
    );
    let e = errors(&text);
    assert!(
        e.contains(
            "t.toml:13: error: domain \"example.com\" is already served by provider \"example\""
        ),
        "{e}"
    );
    assert!(e.contains("domain \"*\" is listed twice"), "{e}");
    let text = format!(
        "{GOOD}\n[providers.other]\nname = \"O\"\ndomains = [\"example.com\"]\nservers = [{{ type = \"pop3\", host = \"p.o.com\" }}, {{ type = \"smtp\", host = \"s.o.com\" }}]\n"
    );
    let e = errors(&text);
    assert!(e.contains("already served"), "{e}");
    assert!(!e.contains("serves no domain"), "one cause, one error: {e}");
}

#[test]
fn errors_are_collected() {
    let x = "[providers.x]\nname = \"X\"\ndomains = [\"x.com\"]\n";
    let mail = "{ type = \"imap\", host = \"i.x.com\" }, { type = \"smtp\", host = \"s.x.com\" }";
    for (text, want) in [
        (
            format!(
                "{x}servers = [{{ type = \"jmap\", host = \"a.b\" }}, {{ type = \"imap\", url = \"https://a.b/\" }}, {{ type = \"caldav\", url = \"http://a.b/\" }}, {{ type = \"smtp\", host = \"a_b\" }}, {{ type = \"pop3\", host = \"a.b\", port = 0 }}]\nusername = \"%USER%\"\n"
            ),
            &[
                "t.toml:4: error: jmap takes url",
                "imap takes host",
                "URL must start with https://",
                "host: invalid label",
                "port must be 1-65535",
                "unknown placeholder %USER%",
            ][..],
        ),
        (
            format!("{x}servers = [{{ type = \"imap\", host = \"a.b\", socket = \"plain\" }}]\n"),
            &["unknown variant, expected `tls` or `starttls`"],
        ),
        (
            format!(
                "{x}short_name = \"a\\u0001b\"\nservers = [{mail}, {{ type = \"caldav\", url = \"https://a.x.com/\" }}, {{ type = \"caldav\", url = \"https://b.x.com/\" }}]\n"
            ),
            &["short_name must be non-empty text", "more than one caldav"],
        ),
        (
            format!("{x}short_name = \" \"\nservers = [{mail}]\n"),
            &["short_name must be non-empty text"],
        ),
        (
            format!(
                "{x}servers = [{mail}, {{ type = \"jmap\", url = \"https://j.x.com/\" }}, {{ type = \"jmap\", url = \"https://k.x.com/\" }}]\n"
            ),
            &["error: more than one jmap: clients take one"],
        ),
        (
            format!(
                "{x}servers = [{mail}, {{ type = \"pop3\", host = \"192.0.2.300\" }}, {{ type = \"caldav\", url = \"https://192.0.2.1/dav\" }}]\n"
            ),
            &[
                "error: host: all-numeric name: an IP address, not a host name",
                "error: URL host must be a domain name, optionally with a port",
            ],
        ),
        (
            format!(
                "{x}servers = [{mail}, {{ type = \"jmap\", url = \"https://j.x.com:0443/\" }}]\n"
            ),
            &["error: URL host must be a domain name, optionally with a port 1-65535"],
        ),
    ] {
        let e = errors(&text);
        for want in want {
            assert!(e.contains(want), "{want}: {e}");
        }
    }
}

#[test]
fn jmap_only_warns() {
    let text = "[providers.x]\nname = \"X\"\ndomains = [\"x.com\"]\nservers = [{ type = \"jmap\", url = \"https://j.x.com/\" }, { type = \"smtp\", host = \"s.x.com\" }]\n";
    let (_, report) = parse("t.toml", text.to_owned()).unwrap();
    assert!(report.to_string().contains("no imap or pop3"), "{report}");
}

#[test]
fn health_reads_only_listen() {
    let s = Scratch::new("listen");
    // Unreadable key paths and an unknown provider key: none of it is looked at.
    let path = s.file(
        "disco.toml",
        "listen = \"127.0.0.1:9\"\n[sign]\ncert = \"/nonexistent/c.pem\"\nkey = \"/nonexistent/k.pem\"\n[providers.x]\nbogus = 1\n",
    );
    let nine = "127.0.0.1:9".parse().unwrap();
    assert_eq!(listen(Some(&path)), nine);
    assert!(load(Some(&path), SignKey::Check).is_err());
    assert_eq!(listen(None), default_listen());
    // Edited into a syntax error, or unreadable, under a running server: still probed.
    for line in [
        "listen = '127.0.0.1:9'",
        "listen = \"127.0.0.1:9\"  # loopback",
    ] {
        let broken = s.file("broken.toml", format!("{line}\n[providers.x\n"));
        assert_eq!(listen(Some(&broken)), nine, "{line}");
    }
    assert_eq!(listen(Some(&s.path().join("gone.toml"))), default_listen());
    let mut big = String::from("listen = \"127.0.0.1:9\"\n");
    big.push_str(&"#".repeat(1 << 20));
    let big = s.file("big.toml", big);
    assert_eq!(listen(Some(&big)), default_listen());
}

fn ui_config(keys: &str) -> String {
    format!("{GOOD}\n[ui]\n{keys}\n")
}

#[test]
fn ui_file_errors_point_at_the_value() {
    let s = Scratch::new("ui-files");
    let gif = s.file("logo.gif", "GIF89a");
    let webp = s.file("favicon.webp", "RIFF");
    let big = s.file("big.css", vec![b' '; (1 << 20) + 1]);
    let e = errors(&ui_config(&format!(
        "logo = {gif:?}\nfavicon = {webp:?}\ncss = {big:?}"
    )));
    assert!(
        e.contains("t.toml:12: error: logo must be one of .svg, .png, .webp\n"),
        "{e}"
    );
    assert!(e.contains("favicon must be one of .svg, .png, .ico"), "{e}");
    assert!(e.contains("css: larger than 1 MiB"), "{e}");

    let latin1 = s.file("latin1.css", b"a { content: \"\xe9\"; }");
    let e = errors(&ui_config(&format!(
        "css = {latin1:?}\nlogo = \"/nonexistent/logo.png\""
    )));
    assert!(e.contains("css: not UTF-8"), "{e}");
    assert!(e.contains("reading logo: No such file"), "{e}");
    let key = s.file("brand.css", "-----BEGIN EC PRIVATE KEY-----\nMHc=\n");
    let e = errors(&ui_config(&format!("css = {key:?}")));
    assert!(e.contains("css: holds a private key"), "{e}");
    let pin = s.file("pin", "1234");
    let e = errors(&ui_config(&format!("css = {pin:?}")));
    assert!(e.contains("css must be a .css file"), "{e}");
    let e = errors(&ui_config("colour = \"red\""));
    assert!(
        e.contains("t.toml:12: error: unknown field, expected one of `css`"),
        "{e}"
    );
}

fn one_provider(id: &str, domains: &str, servers: &str) -> String {
    format!(
        "[providers.{id}]\nname = \"X\"\ndomains = {domains}\nservers = [{{ type = \"imap\", host = \"i.x.com\" }}, {{ type = \"smtp\", host = \"s.x.com\" }}, {servers}]\n"
    )
}

#[test]
fn provider_ids_cannot_forge_log_lines() {
    let jmap = "{ type = \"jmap\", url = \"https://j.x.com/\" }";
    let e = errors(&one_provider("\"a\\nb\"", "[\"x.com\"]", jmap));
    assert!(
        e.contains(
            r#"t.toml:1: error: provider id "a\nb": letters, digits, _ and - only, 1-64 bytes"#
        ),
        "{e}"
    );
    let long = "a".repeat(65);
    assert!(errors(&one_provider(&long, "[\"x.com\"]", jmap)).contains("provider id"));
    for good in ["x", "Acme_mail-2", &"a".repeat(64)] {
        let text = one_provider(good, "[\"x.com\"]", jmap);
        assert!(parse("t.toml", text).is_ok(), "{good}");
    }
}

#[test]
fn dav_url_back_to_disco_is_an_error() {
    let own = "error: url \"{}\" is disco's own bootstrap redirect";
    let maybe = "warning: url \"{}\" gets 404 if disco answers for its host";
    for (domains, url, want) in [
        ("[\"x.com\"]", "https://x.com/.well-known/caldav", maybe),
        (
            "[\"x.com\"]",
            "https://autoconfig.x.com/.well-known/carddav",
            own,
        ),
        (
            "[\"*.x.com\"]",
            "https://mail.x.com:443/.well-known/caldav?a=1",
            maybe,
        ),
        (
            "[\"autoconfig.x.com\"]",
            "https://autoconfig.x.com/.well-known/caldav",
            own,
        ),
    ] {
        let dav = format!("{{ type = \"caldav\", url = \"{url}\" }}");
        let text = one_provider("x", domains, &dav);
        let shown = match parse("t.toml", text) {
            Ok((_, r)) => r.to_string(),
            Err(e) => e.to_string(),
        };
        let want = format!("t.toml:4: {}", want.replace("{}", url));
        assert!(shown.contains(&want), "{url}: {shown}");
    }
    for (domains, url) in [
        ("[\"x.com\"]", "https://dav.x.com/.well-known/caldav"),
        ("[\"x.com\"]", "https://x.com/.well-known/caldav/"),
        ("[\"*\"]", "https://dav.x.com/.well-known/caldav"),
        ("[\"x.com\"]", "https://x.com/dav/"),
        (
            "[\"*.x.com\"]",
            "https://mail.x.com:8443/.well-known/caldav",
        ),
    ] {
        let dav = format!("{{ type = \"carddav\", url = \"{url}\" }}");
        let text = one_provider("x", domains, &dav);
        assert!(parse("t.toml", text).is_ok(), "{domains} {url}");
    }
}

#[test]
fn dav_loop_across_providers_is_an_error() {
    let a = one_provider(
        "a",
        "[\"a.test\"]",
        "{ type = \"caldav\", url = \"https://b.test/.well-known/caldav\" }",
    );
    let b = one_provider(
        "b",
        "[\"*.b.test\", \"b.test\"]",
        "{ type = \"carddav\", url = \"https://autoconfig.a.test/.well-known/carddav\" }",
    );
    let e = errors(&format!("{a}\n{b}"));
    assert!(
        e.contains("url \"https://b.test/.well-known/caldav\" gets 404 if disco answers"),
        "{e}"
    );
    assert!(
        e.contains(
            "url \"https://autoconfig.a.test/.well-known/carddav\" is disco's own bootstrap redirect"
        ),
        "{e}"
    );
    let below = one_provider(
        "a",
        "[\"a.test\"]",
        "{ type = \"caldav\", url = \"https://dav.b.test/.well-known/caldav\" }",
    );
    assert!(errors(&format!("{below}\n{b}")).contains("dav.b.test"));
    // Another port is another server; a catch-all says nothing about DNS.
    for (url, other) in [
        ("https://b.test:8443/.well-known/caldav", "[\"b.test\"]"),
        ("https://b.test/.well-known/caldav", "[\"*\"]"),
    ] {
        let a = one_provider(
            "a",
            "[\"a.test\"]",
            &format!("{{ type = \"caldav\", url = \"{url}\" }}"),
        );
        let b = one_provider(
            "b",
            other,
            "{ type = \"jmap\", url = \"https://j.x.com/\" }",
        );
        let text = format!("{a}\n{b}");
        assert!(parse("t.toml", text).is_ok(), "{url} {other}");
    }
}

#[test]
fn sign_paths_are_relative_to_the_config_file() {
    let p = crate::sign::tests::pair("config-relative", crate::sign::tests::Kind::P256Pkcs8);
    let dir = p.cert.parent().unwrap();
    let path = dir.join("disco.toml");
    let sign = "[sign]\ncert = \"fullchain.pem\"\nkey = \"privkey.pem\"\n";
    std::fs::write(&path, format!("{GOOD}{sign}")).unwrap();
    let (c, _) = load(Some(&path), SignKey::Check).unwrap();
    let files = c.sign.unwrap().files;
    assert_eq!(
        (files.cert, files.key),
        (p.cert.clone(), KeySource::File(p.key.clone()))
    );

    std::fs::write(
        &path,
        format!("{GOOD}[sign]\ncert = \"c.pem\"\nkey = \"k.pem\"\n"),
    )
    .unwrap();
    let Err(LoadError::Invalid(e)) = load(Some(&path), SignKey::Check) else {
        panic!("loaded without c.pem");
    };
    let e = e.to_string();
    assert!(
        e.contains("reading the certificate file (cert): No such file"),
        "{e}"
    );
}

#[test]
fn signature_limits_are_capped_and_zero_means_none() {
    let p = crate::sign::tests::pair("config-limit", crate::sign::tests::Kind::P256Pkcs8);
    let sign = |extra: &str| {
        format!(
            "{GOOD}[sign]\ncert = '{}'\nkey = '{}'\n{extra}",
            p.cert.display(),
            p.key.display()
        )
    };
    let Err(e) = parse("t.toml", sign("max_per_hour = 100001\n")) else {
        panic!("took 100001");
    };
    assert!(e.to_string().contains("at most 100000"), "{e}");
    let Err(e) = parse("t.toml", sign("max_per_day = 2400001\n")) else {
        panic!("took 2400001");
    };
    assert!(e.to_string().contains("at most 2400000"), "{e}");
    let n = NonZeroU32::new;
    for (extra, per_hour, per_day) in [
        ("", None, None),
        ("max_per_hour = 0\nmax_per_day = 0\n", None, None),
        ("max_per_hour = 7\n", n(7), None),
        ("max_per_day = 9\n", None, n(9)),
    ] {
        let (c, _) = parse("t.toml", sign(extra)).unwrap();
        let want = Limits { per_hour, per_day };
        assert_eq!(c.sign.unwrap().limits, want, "{extra}");
    }
    let (_, report) = parse("t.toml", sign("max_per_hour = 50\nmax_per_day = 40\n")).unwrap();
    assert!(
        report.to_string().contains("above max_per_day 40"),
        "{report}"
    );
}

#[test]
fn a_device_down_at_startup_stops_check_but_not_serve() {
    let p = crate::sign::tests::pair("config-down", crate::sign::tests::Kind::P256Pkcs8);
    // A file that is no library: it loads as a device that is down would.
    let cert = p.cert.display();
    let text =
        format!("{GOOD}[sign]\ncert = '{cert}'\nkey = 'pkcs11:object=k?module-path={cert}'\n");
    let Err(LoadError::Invalid(e)) = parse_in("t.toml", text.clone(), None, SignKey::Check) else {
        panic!("check passed with no module");
    };
    assert!(
        e.to_string()
            .contains("PKCS#11: cannot load the module (module-path)"),
        "{e}"
    );
    assert!(!e.to_string().contains(&cert.to_string()), "{e}");
    let (c, report) = parse_in("t.toml", text.clone(), None, SignKey::Serve).unwrap();
    assert!(
        report.to_string().contains("until a retry loads it"),
        "{report}"
    );
    let sign = c.sign.unwrap();
    assert!(sign.signer.is_err());
    assert_eq!(
        sign.limits,
        Limits {
            per_hour: NonZeroU32::new(600),
            per_day: NonZeroU32::new(2000),
        }
    );
    // `show` and `dns` never open the device.
    let (c, _) = parse_in("t.toml", text, None, SignKey::Skip).unwrap();
    assert!(c.sign.is_none());

    // A PIN file is not a key file: still a device.
    let pin = p.cert.with_file_name("pin");
    std::fs::write(&pin, "1234").unwrap();
    let text = format!(
        "{GOOD}[sign]\ncert = '{}'\nkey = 'pkcs11:object=k?module-path={}&pin-source=file://{}'\n",
        p.cert.display(),
        p.cert.display(),
        pin.display()
    );
    assert!(parse_in("t.toml", text.clone(), None, SignKey::Check).is_err());
    let (c, _) = parse_in("t.toml", text, None, SignKey::Serve).unwrap();
    assert!(c.sign.unwrap().signer.is_err());
}

#[test]
fn leave_on_server_is_pop3_only_and_days_need_leaving() {
    let x = "[providers.x]\nname = \"X\"\ndomains = [\"x.com\"]\n";
    let smtp = "{ type = \"smtp\", host = \"s.x.com\" }";
    for (pop3, want) in [
        (
            "leave_on_server = false, days_on_server = 3",
            "needs leave_on_server = true",
        ),
        ("days_on_server = 0", "must be 1-65535"),
        ("leave_on_server = true", "needs days_on_server"),
    ] {
        let text =
            format!("{x}servers = [{{ type = \"pop3\", host = \"p.x.com\", {pop3} }}, {smtp}]\n");
        let Err(LoadError::Invalid(e)) = parse("t.toml", text) else {
            panic!("took {pop3}");
        };
        assert!(e.to_string().contains(want), "{e}");
    }
    let text = format!(
        "{x}servers = [{{ type = \"imap\", host = \"i.x.com\", leave_on_server = true }}, {smtp}]\n"
    );
    let Err(LoadError::Invalid(e)) = parse("t.toml", text) else {
        panic!("took leave_on_server on imap");
    };
    assert!(e.to_string().contains("are for pop3"), "{e}");
}

#[test]
fn a_refused_pin_value_is_not_echoed() {
    let p = crate::sign::tests::pair("config-pin-value", crate::sign::tests::Kind::P256Pkcs8);
    let text = format!(
        "{GOOD}[sign]\ncert = '{}'\nkey = 'pkcs11:object=k?module-path=/m.so&pin-value=8642097531'\n",
        p.cert.display()
    );
    let Err(e) = parse("t.toml", text) else {
        panic!("took pin-value");
    };
    let shown = e.to_string();
    assert!(shown.contains("pin-source"), "{shown}");
    assert!(!shown.contains("8642097531"), "{shown}");
}

#[test]
fn no_config_value_reaches_an_error_message() {
    if crate::sign::running_as_root() {
        return;
    }
    let p = crate::sign::tests::pair("pasted-any", crate::sign::tests::Kind::P256Pkcs8);
    let (cert, key) = (p.cert.display(), p.key.display());
    let sign = |rest: &str| format!("{GOOD}[sign]\ncert = '{cert}'\n{rest}\n");
    let fake = |rest: &str| format!("{GOOD}[sign]\ncert = '/c.pem'\n{rest}\n");
    let mut texts = vec![
        format!("{GOOD}[sign]\ncert = 8642097531\nkey = '{key}'\n"),
        format!("{GOOD}[sign]\ncert = '/x/8642097531'\nkey = '{key}'\n"),
        format!(
            "{GOOD}[sign]\ncert = \"\"\"\n-----BEGIN PRIVATE KEY-----\nMIG8642097531\n-----END PRIVATE KEY-----\"\"\"\nkey = '{key}'\n"
        ),
        sign("key = 8642097531"),
        sign("key = \"8642097531\""),
        sign(
            "key = \"\"\"\n-----BEGIN PRIVATE KEY-----\nMIGH8642097531\n-----END PRIVATE KEY-----\"\"\"",
        ),
        sign(&format!(
            "key = '{key}'\npassword_file = \"correct horse 8642097531\""
        )),
        sign(&format!("key = '{key}'\npassword_file = 8642097531")),
        sign(&format!("key = '{key}'\nmax_per_hour = \"8642097531\"")),
        sign(&format!("key = '{key}'\nmax_per_hour = 8642097531")),
        sign(&format!("key = '{key}'\na8642097531 = 1")),
        sign(&format!(
            "key = '{key}'\nmax_per_hour = \"8642097531, expected zzz\""
        )),
        sign(&format!(
            "key = '{key}'\nmax_per_hour = 'a\", expected u32 8642097531'"
        )),
        sign(&format!("key = '{key}'\n\"x8642097531, expected\" = 1")),
        sign("key = 'pkcs11:object=k?module-path=/m/8642097531.so'"),
        sign("key = 'tpm:0x81000001?device=/dev/x8642097531'"),
        fake("key = '/k.pem'\npin = \"8642097531\""),
        fake("key = '/k.pem'\npassword = \"8642097531\""),
        fake("key = \"\\x70kcs11:object=k?module-path=/m.so&pin-\\x76alue=8642097531\""),
        fake("key = \"\"\"pkcs11:object=k?module-path=/m.so&pin-value=\\\n8642097531\"\"\" x"),
        format!("{GOOD}[sign]\nkey = 'pkcs11:object=k?pin-value=8642097531\n"),
        format!("sign = {{ cert = '/c.pem', key = '/k.pem', pin = \"8642097531\" }}\n{GOOD}"),
        format!("sign = \"8642097531\"\n{GOOD}"),
        format!("sign = ['/c', '/k', '/p', \"8642097531\"]\n{GOOD}"),
        format!("listen = 8642097531\n{GOOD}"),
        format!("log = \"x8642097531\"\n{GOOD}"),
        format!("{GOOD}[ui]\ncss = '/x/8642097531.css'\n"),
        format!("{GOOD}[ui]\nlogo = '/x/8642097531'\n"),
        format!("{GOOD}[ui]\ncss = '/x/8642097531'\n"),
    ];
    for pin in [
        r"'pkcs11:object=k?module-path=/m.so&PIN-VALUE=8642097531'",
        r"'PKCS11:object=k?module-path=/m.so&pin-value=8642097531'",
        r"'pkcs11:object=k?module-path=/m.so&pin%2Dvalue=8642097531'",
        r#""pkcs11:object=k?module-path=/m.so&pin\u002dvalue=8642097531""#,
        r#""\u0070kcs11:object=k?module-path=/m.so&pin\u002dvalue=8642097531""#,
        r"'pkcs11:object=k?module-path=/m.so&pin-valu=8642097531'",
    ] {
        texts.push(fake(&format!("key = {pin}")));
        texts.push(fake(&format!("key = {pin} x")));
    }
    for text in texts {
        let shown = match parse_in("t.toml", text.clone(), None, SignKey::Serve) {
            Ok((_, report)) => report.to_string(),
            Err(e) => e.to_string(),
        };
        assert!(shown.contains("t.toml:"), "{text}\n{shown}");
        assert!(!shown.contains("8642097531"), "{text}\n{shown}");
    }
}

#[test]
fn a_sign_file_is_not_served_as_ui() {
    if crate::sign::running_as_root() {
        return;
    }
    let p = crate::sign::tests::pair("ui-secret", crate::sign::tests::Kind::P256Pkcs8);
    let s = Scratch::new("ui-secret-files");
    let link = s.path().join("brand.css");
    std::os::unix::fs::symlink(&p.key, &link).unwrap();
    let (cert, key) = (p.cert.display(), p.key.display());
    let e = errors(&format!(
        "{GOOD}[sign]\ncert = '{cert}'\nkey = '{key}'\n[ui]\ncss = {link:?}\n"
    ));
    assert!(e.contains("css is a [sign] file"), "{e}");
    let pin = s.file("pin.css", "918273\n");
    let pin = pin.display();
    let e = errors(&format!(
        "{GOOD}[sign]\ncert = '{cert}'\nkey = 'pkcs11:object=k?module-path=/nonexistent.so&pin-source={pin}'\n[ui]\ncss = '{pin}'\n"
    ));
    assert!(e.contains("css is a [sign] file"), "{e}");
}

#[test]
fn threads_default_to_one_and_are_positive() {
    let (c, _) = parse("t.toml", GOOD.to_owned()).unwrap();
    assert_eq!(c.threads, 1);
    let (c, _) = parse("t.toml", format!("threads = 64\n{GOOD}")).unwrap();
    assert_eq!(c.threads, 64);
    for bad in ["0", "-1"] {
        let e = errors(&format!("threads = {bad}\n{GOOD}"));
        assert!(e.contains("t.toml:1:"), "{bad}: {e}");
        assert!(e.contains("threads must be at least 1"), "{bad}: {e}");
    }
}

#[test]
fn a_fifo_is_refused_without_hanging() {
    if crate::sign::running_as_root() {
        return;
    }
    let s = Scratch::new("fifo");
    let fifo = s.path().join("pipe.css");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("skipping: no mkfifo");
        return;
    }
    let p = crate::sign::tests::pair("fifo", crate::sign::tests::Kind::P256Pkcs8);
    let (cert, f) = (p.cert.display(), fifo.display());
    let (tx, rx) = std::sync::mpsc::channel();
    for text in [
        format!("{GOOD}[ui]\ncss = '{f}'\n"),
        format!("{GOOD}[sign]\ncert = '{cert}'\nkey = '{f}'\n"),
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || tx.send(errors(&text)));
        let e = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("hung on a FIFO");
        assert!(e.contains("not a regular file"), "{e}");
    }
}

#[test]
fn a_config_can_be_piped_in() {
    let s = Scratch::new("piped");
    let fifo = s.path().join("disco.toml");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("skipping: no mkfifo");
        return;
    }
    let writer = {
        let fifo = fifo.clone();
        std::thread::spawn(move || std::fs::write(fifo, GOOD))
    };
    let loaded = load(Some(&fifo), SignKey::Skip);
    if loaded.is_err() {
        // Refused unread: open it so the writer is not left waiting.
        drop(std::fs::File::open(&fifo));
    }
    writer.join().unwrap().unwrap();
    assert!(loaded.is_ok(), "{:?}", loaded.err().map(|e| e.to_string()));
    assert_eq!(super::base_dir(&fifo), None);
    let file = s.path().join("file.toml");
    std::fs::write(&file, GOOD).unwrap();
    assert_eq!(super::base_dir(&file), Some(s.path()));
    // As `-c /dev/stdin < file.toml` gets it: a regular file behind `/proc/self/fd`.
    let open = std::fs::File::open(&file).unwrap();
    let fd = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&open));
    assert!(Path::new(&fd).is_file());
    assert_eq!(super::base_dir(Path::new(&fd)), None);
    // A config kept on a tmpfs under /dev still resolves against its directory.
    let shm = std::path::PathBuf::from(format!("/dev/shm/disco-{}.toml", std::process::id()));
    if std::fs::write(&shm, GOOD).is_ok() {
        let base = super::base_dir(&shm).map(Path::to_owned);
        std::fs::remove_file(&shm).unwrap();
        assert_eq!(base.as_deref(), Some(Path::new("/dev/shm")));
    }
}

#[test]
fn an_endless_config_is_refused() {
    let e = load(Some(Path::new("/dev/zero")), SignKey::Skip).unwrap_err();
    assert!(e.to_string().contains("larger than 1 MiB"), "{e}");
}

#[test]
fn a_broken_config_does_not_load_the_key() {
    let e = errors(&format!(
        "threads = 0\n{GOOD}\n[sign]\ncert = '/nonexistent/c.pem'\nkey = '/nonexistent/k.pem'\n"
    ));
    assert!(e.contains("threads must be"), "{e}");
    assert!(!e.contains("certificate"), "{e}");
}

#[test]
fn a_secret_passed_as_the_config_does_not_show_its_length() {
    for secret in [
        "86429753\n",
        "correct horse battery staple\n",
        "p@ss=w0rd!\n",
    ] {
        let e = errors(secret);
        assert!(e.starts_with("t.toml:1: error:"), "{secret}: {e}");
    }
}

#[test]
fn listen_needs_a_port() {
    let e = errors(&format!("listen = '127.0.0.1:0'\n{GOOD}"));
    assert!(e.contains("port 0"), "{e}");
    assert!(e.starts_with("t.toml:1: error"), "{e}");
}

#[test]
fn no_providers_load_no_key() {
    let text = "[sign]\ncert = '/nonexistent/c.pem'\nkey = '/nonexistent/k.pem'\n";
    let (c, report) = parse("t.toml", text.to_owned()).unwrap();
    assert!(c.sign.is_none());
    assert!(report.to_string().contains("no providers"), "{report}");
}

#[test]
fn a_missing_module_stops_serve() {
    if crate::sign::running_as_root() {
        return;
    }
    let s = Scratch::new("module");
    let p = crate::sign::tests::pair("module", crate::sign::tests::Kind::P256Pkcs8);
    let cert = p.cert.display();
    let text = format!(
        "{GOOD}\n[sign]\ncert = '{cert}'\nkey = 'pkcs11:object=k?module-path=/nonexistent/mod.so'\n"
    );
    let path = s.file("d.toml", text);
    let e = load(Some(&path), SignKey::Serve).unwrap_err().to_string();
    assert!(e.contains("module-path"), "{e}");
}

#[test]
fn a_bad_server_entry_is_not_also_missing() {
    let text = "[providers.x]\nname = 'X'\ndomains = ['x.com']\nservers = [{ type = 'imap', host = 'imap.x.com', port = 0 }, { type = 'smtp', host = 'smtp.x.com' }]\n";
    let e = errors(text);
    assert!(e.contains("port"), "{e}");
    assert!(!e.contains("no incoming server"), "{e}");
}

#[test]
fn check_refuses_an_expired_certificate_before_the_device() {
    if crate::sign::running_as_root() {
        return;
    }
    let s = Scratch::new("expired-device");
    let p = crate::sign::tests::expired_pair("expired-device");
    let cert = p.cert.display();
    // Exists but is no library: opening it would fail with a device error.
    let text =
        format!("{GOOD}\n[sign]\ncert = '{cert}'\nkey = 'pkcs11:object=k?module-path={cert}'\n");
    let path = s.file("d.toml", text);
    let e = load(Some(&path), SignKey::Check).unwrap_err().to_string();
    assert!(e.contains(" expired on ") && !e.contains("PKCS#11"), "{e}");
}

#[test]
fn check_with_an_expired_certificate_still_reads_the_key_file() {
    if crate::sign::running_as_root() {
        return;
    }
    let s = Scratch::new("expired-file");
    let p = crate::sign::tests::expired_pair("expired-file");
    let cert = p.cert.display();
    let text = format!(
        "{GOOD}
[sign]
cert = '{cert}'
key = 'no-such-key.pem'
"
    );
    let path = s.file("d.toml", text);
    let e = load(Some(&path), SignKey::Check).unwrap_err().to_string();
    assert!(e.contains("reading the key file"), "{e}");
}

#[test]
fn pin_value_is_refused_with_no_providers() {
    let e = errors(
        "[sign]\ncert = 'c.pem'\nkey = 'pkcs11:object=k;pin-value=1234?module-path=/m.so'\n",
    );
    assert!(e.contains("pin-value"), "{e}");
}

#[test]
fn a_loose_pin_file_warns_even_when_the_load_fails() {
    use std::os::unix::fs::PermissionsExt as _;
    if crate::sign::running_as_root() {
        return;
    }
    let s = Scratch::new("loose-pin");
    let p = crate::sign::tests::expired_pair("loose-pin");
    let cert = p.cert.display();
    let pin = s.file("pin", "1234");
    std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
    let pin = pin.display();
    let text = format!(
        "{GOOD}\n[sign]\ncert = '{cert}'\nkey = 'pkcs11:object=k?module-path={cert}&pin-source={pin}'\n"
    );
    let path = s.file("d.toml", text);
    let e = load(Some(&path), SignKey::Check).unwrap_err().to_string();
    assert!(e.contains(" expired on ") && e.contains("mode 0644"), "{e}");
}

#[test]
fn a_duplicate_domain_is_reported_at_its_second_listing() {
    let p = |id: &str| {
        format!(
            "[providers.{id}]\nname = 'X'\ndomains = ['b.example']\nservers = [{{ type = 'imap', host = 'i.b.example' }}, {{ type = 'smtp', host = 's.b.example' }}]\n"
        )
    };
    let e = errors(&format!("{}{}", p("b"), p("a")));
    assert!(
        e.contains("t.toml:7: error: domain \"b.example\" is already served by provider \"b\""),
        "{e}"
    );
}

#[test]
fn a_day_limit_under_the_pkcs11_hour_default_does_not_warn() {
    let text = format!(
        "{GOOD}[sign]\ncert = 'c.pem'\nkey = 'pkcs11:object=k?module-path=/m.so'\nmax_per_day = 100\n"
    );
    let (_, report) = parse_in("t.toml", text, None, SignKey::Skip).unwrap();
    assert!(
        !report.to_string().contains("above max_per_day"),
        "{report}"
    );
}
