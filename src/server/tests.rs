use axum::body::{Body, to_bytes};
use axum::http::header::{
    ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LANGUAGE, CONTENT_SECURITY_POLICY,
    CONTENT_TYPE, HOST, LOCATION, REFERRER_POLICY, RETRY_AFTER, USER_AGENT, VARY,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, Request, StatusCode, Uri};
use axum::response::Response;
use tower::ServiceExt as _;

use super::middleware::{client_family, lowercase_path};
use super::profile::PROFILE_TYPE;
use super::reply::{JSON, XML};
use super::setup::HTML;
use super::*;
use crate::config;
use crate::format::autodiscover;
use crate::testing::{Scratch, well_formed};
use crate::ui;

pub(super) const CONFIG: &str = r#"
[providers.example]
name = "Example Mail"
domains = ["example.com", "*.example.net"]
servers = [
  { type = "imap", host = "imap.example.com" },
  { type = "smtp", host = "smtp.example.com" },
  { type = "caldav", url = "https://dav.example.com/cal/" },
]
"#;

const OTHER: &str = r#"
[providers.other]
name = "Other Mail"
domains = ["example.org"]
servers = [
  { type = "imap", host = "imap.example.org" },
  { type = "smtp", host = "smtp.example.org" },
]
"#;

async fn call(req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    call_with(CONFIG, req).await
}

async fn respond(config: String, req: Request<Body>) -> Response {
    let (c, _) = config::parse("t.toml", config).unwrap();
    app(state(c)).oneshot(req).await.unwrap()
}

async fn call_with(config: &str, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let (parts, body) = respond(config.to_owned(), req).await.into_parts();
    let body = to_bytes(body, usize::MAX).await.unwrap();
    (
        parts.status,
        parts.headers,
        String::from_utf8(body.to_vec()).unwrap(),
    )
}

fn get(uri: &str, host: &str) -> Request<Body> {
    Request::get(uri)
        .header(HOST, host)
        .body(Body::empty())
        .unwrap()
}

fn forwarded(uri: &str, host: &str, proto: &str) -> Request<Body> {
    Request::get(uri)
        .header(HOST, host)
        .header("x-forwarded-proto", proto)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn healthz_ok_with_headers() {
    let (status, headers, _) = call(get(HEALTHZ, "x")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[REFERRER_POLICY], "same-origin");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert!(!headers.contains_key("strict-transport-security"));
}

#[tokio::test]
async fn autoconfig_by_host_and_by_address() {
    for (uri, host) in [
        ("/mail/config-v1.1.xml", "autoconfig.example.com"),
        (
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            "example.com:443",
        ),
        (
            "/mail/config-v1.1.xml?emailaddress=a%40x.example.net",
            "autoconfig.other.org",
        ),
    ] {
        let (status, headers, body) = call(get(uri, host)).await;
        assert_eq!(status, StatusCode::OK, "{uri} {host}");
        assert_eq!(headers[CONTENT_TYPE], XML);
        assert!(
            body.contains("<hostname>imap.example.com</hostname>"),
            "{body}"
        );
        assert!(body.contains("version=\"1.1\""), "{body}");
    }
    let (_, _, body) = call(get(
        "/.well-known/client-autoconfig.xml",
        "autoconfig.example.com",
    ))
    .await;
    assert!(body.contains("version=\"1.2\""), "{body}");
}

#[tokio::test]
async fn address_is_never_echoed() {
    let uri = "/mail/config-v1.1.xml?emailaddress=secret.user%40example.com";
    let (status, _, body) = call(get(uri, "x")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("secret.user"), "{body}");
    assert!(body.contains("%EMAILADDRESS%"), "{body}");
}

#[tokio::test]
async fn unknown_domain_is_404() {
    for host in ["autoconfig.unknown.org", "192.0.2.1", ""] {
        let (status, _, body) = call(get("/mail/config-v1.1.xml", host)).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::NOT_FOUND, ""),
            "{host}"
        );
    }
}

#[tokio::test]
async fn bad_address_or_query_falls_back_to_host() {
    let unserved = "/mail/config-v1.1.xml?emailaddress=u%40hosted.org";
    for q in [
        "?emailaddress=%3Cx%3E",
        "?emailaddress=a@b@c",
        "?x=%ZZ",
        "?emailaddress=u%40hosted.org",
    ] {
        let uri = format!("/mail/config-v1.1.xml{q}");
        let (status, _, body) = call(get(&uri, "autoconfig.example.com")).await;
        assert_eq!(status, StatusCode::OK, "{q}");
        assert!(body.contains("<domain>example.com</domain>"), "{q}: {body}");
    }
    let (status, _, _) = call(get(unserved, "autoconfig.unknown.org")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn long_uri_is_414() {
    let uri = format!("/mail/config-v1.1.xml?q={}", "a".repeat(MAX_URI));
    let (status, _, _) = call(get(&uri, "example.com")).await;
    assert_eq!(status, StatusCode::URI_TOO_LONG);
}

#[tokio::test]
async fn ambiguous_host_is_400() {
    let mut two = get("/mail/config-v1.1.xml", "autoconfig.example.com");
    two.headers_mut()
        .append(HOST, axum::http::HeaderValue::from_static("evil.test"));
    let (status, _, _) = call(two).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let absolute = get(
        "http://evil.test/mail/config-v1.1.xml",
        "autoconfig.example.com",
    );
    let (status, _, _) = call(absolute).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // HTTP/1.1 must name a host; HTTP/1.0 may not, and falls back to the address.
    let mut none = get("/mail/config-v1.1.xml", "autoconfig.example.com");
    none.headers_mut().remove(HOST);
    let (status, _, _) = call(none).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut old = get("/mail/config-v1.1.xml", "autoconfig.example.com");
    old.headers_mut().remove(HOST);
    *old.version_mut() = axum::http::Version::HTTP_10;
    let (status, _, _) = call(old).await;
    assert_ne!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn forwarded_http_redirects_known_hosts_only() {
    let req = |host| {
        forwarded(
            "/mail/config-v1.1.xml?emailaddress=a%40example.com",
            host,
            "http",
        )
    };
    let (status, headers, _) = call(req("autoconfig.example.com")).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        headers[LOCATION],
        "https://autoconfig.example.com/mail/config-v1.1.xml?emailaddress=a%40example.com"
    );
    let (status, headers, _) = call(req("evil.org")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key(LOCATION));
    let post = Request::post("/Autodiscover/Autodiscover.xml")
        .header(HOST, "autodiscover.example.com")
        .header("x-forwarded-proto", "http")
        .body(Body::from("<Autodiscover/>"))
        .unwrap();
    let (status, headers, _) = call(post).await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        headers[LOCATION],
        "https://autodiscover.example.com/autodiscover/autodiscover.xml"
    );
}

#[tokio::test]
async fn forwarded_http_asterisk_form_redirects_to_root() {
    let req = Request::options(Uri::from_static("*"))
        .header(HOST, "autoconfig.example.com")
        .header("x-forwarded-proto", "http")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = call(req).await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(headers[LOCATION], "https://autoconfig.example.com/");
}

fn pox_body(email: &str, schema: &str) -> Request<Body> {
    let xml = format!(
        "<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\"><Request><EMailAddress>{email}</EMailAddress><AcceptableResponseSchema>{schema}</AcceptableResponseSchema></Request></Autodiscover>"
    );
    Request::post("/Autodiscover/Autodiscover.xml")
        .header(HOST, "autodiscover.other.org")
        .header(CONTENT_TYPE, "text/xml")
        .body(Body::from(xml))
        .unwrap()
}

#[tokio::test]
async fn pox_post_returns_settings_with_login_name() {
    let (status, headers, body) =
        call(pox_body("Jane.Doe@example.com", autodiscover::NS_OUTLOOK)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[CONTENT_TYPE], XML);
    assert!(
        body.contains("<LoginName>Jane.Doe@example.com</LoginName>"),
        "{body}"
    );
    assert!(body.contains("<Type>IMAP</Type>"), "{body}");
    assert!(body.contains("<UsePOPAuth>on</UsePOPAuth>"), "{body}");
}

#[tokio::test]
async fn pox_rejects_other_schemas_unknown_domains_and_bad_bodies() {
    let mobilesync =
        "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006";
    let (status, _, body) = call(pox_body("a@example.com", mobilesync)).await;
    assert_eq!(status, StatusCode::OK);
    let error = "<Error Time=\"00:00:00.0000000\" Id=\"0\">\n      <ErrorCode>600</ErrorCode>";
    assert!(body.contains(error), "{body}");
    let (status, _, _) = call(pox_body("a@unknown.org", autodiscover::NS_OUTLOOK)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(pox_body("not an address", autodiscover::NS_OUTLOOK)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(pox_body("<x>", autodiscover::NS_OUTLOOK)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let big = Request::post("/autodiscover/autodiscover.xml")
        .header(HOST, "example.com")
        .body(Body::from(vec![b' '; MAX_BODY + 1]))
        .unwrap();
    let (status, _, _) = call(big).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // Declared too big: refused before any body is read, so an empty one suffices.
    let declared = Request::post("/autodiscover/autodiscover.xml")
        .header(HOST, "example.com")
        .header("content-length", "999999999")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = call(declared).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn pox_get_uses_host_and_any_case() {
    let (status, _, lower) = call(get(
        "/autodiscover/autodiscover.xml",
        "autodiscover.example.com",
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!lower.contains("LoginName"), "{lower}");
    let (_, _, upper) = call(get(
        "/AutoDiscover/AUTODISCOVER.XML",
        "autodiscover.example.com",
    ))
    .await;
    assert_eq!(lower, upper);
}

#[tokio::test]
async fn v2_pointer_only_for_autodiscover_v1() {
    let host = "autodiscover.example.com";
    let pointer = r#"{"Protocol":"AutodiscoverV1","Url":"https://autodiscover.example.com/autodiscover/autodiscover.xml"}"#;
    for uri in [
        "/autodiscover/autodiscover.json?Email=a%40example.com&Protocol=AutodiscoverV1",
        "/autodiscover/autodiscover.json?Email=a%40example.com&Protocol=Autodiscoverv1&RedirectCount=1",
        "/Autodiscover/Autodiscover.json?Email=a%40example.com&Protocol=AUTODISCOVERV1",
        "/autodiscover/autodiscover.json/v1.0/a@example.com?Protocol=AutodiscoverV1",
    ] {
        let (status, headers, body) = call(get(uri, host)).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(headers[CONTENT_TYPE], JSON);
        assert_eq!(body, pointer, "{uri}");
    }
    for (uri, want) in [
        (
            "/autodiscover/autodiscover.json?Email=a%40example.com&Protocol=ActiveSync",
            StatusCode::NOT_FOUND,
        ),
        (
            "/autodiscover/autodiscover.json/v1.0/a@example.com?Protocol=Ews",
            StatusCode::NOT_FOUND,
        ),
        (
            "/autodiscover/autodiscover.json?Email=a%40example.com",
            StatusCode::NOT_FOUND,
        ),
        (
            "/autodiscover/autodiscover.json?Email=nope&Protocol=AutodiscoverV1",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, _, body) = call(get(uri, host)).await;
        assert_eq!((status, body.as_str()), (want, ""), "{uri}");
    }
    let uri = "/autodiscover/autodiscover.json?Email=a%40example.com&Protocol=AutodiscoverV1";
    let (status, _, _) = call(get(uri, "evil.org")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pacc_same_bytes_for_every_domain() {
    let (status, headers, body) = call(get(
        "/.well-known/user-agent-configuration.json",
        "ua-auto-config.example.com",
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CONTENT_TYPE], JSON);
    assert!(
        body.starts_with(r#"{"protocols":{"imap":{"host":"imap.example.com"}"#),
        "{body}"
    );
    let (_, _, other) = call(get(
        "/.well-known/user-agent-configuration.json",
        "ua-auto-config.sub.example.net",
    ))
    .await;
    assert_eq!(body, other);
    let (status, _, _) = call(get(
        "/.well-known/user-agent-configuration.json",
        "ua-auto-config.unknown.org",
    ))
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dav_bootstrap_redirects_every_method() {
    for method in ["PROPFIND", "GET", "OPTIONS"] {
        let req = Request::builder()
            .method(method)
            .uri(CALDAV)
            .header(HOST, "example.com")
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = call(req).await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY, "{method}");
        assert_eq!(headers[LOCATION], "https://dav.example.com/cal/");
    }
    let (status, _, _) = call(get(CARDDAV, "example.com")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(get(CALDAV, "unknown.org")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn profile_post(form: &str) -> Request<Body> {
    Request::post("/profile.mobileconfig")
        .header(HOST, "autoconfig.example.com")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.to_owned()))
        .unwrap()
}

#[tokio::test]
async fn profile_by_post() {
    let (status, headers, body) = call(profile_post("emailaddress=jane%40example.com")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CONTENT_TYPE], PROFILE_TYPE);
    assert_eq!(
        headers[CONTENT_DISPOSITION],
        "attachment; filename=\"example.com.mobileconfig\""
    );
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert!(body.contains("<string>jane@example.com</string>"), "{body}");
    assert!(
        body.contains("<string>com.apple.caldav.account</string>"),
        "{body}"
    );
    let (_, _, again) = call(profile_post("emailaddress=jane%40example.com")).await;
    assert_eq!(body, again);
}

#[tokio::test]
async fn profile_is_signed_with_sign_section() {
    if crate::sign::running_as_root() {
        eprintln!("skipping: disco refuses to read a signing key as root");
        return;
    }
    let p = crate::sign::tests::pair("server", crate::sign::tests::Kind::P256Pkcs8);
    let text = format!(
        "[sign]\ncert = '{}'\nkey = '{}'\n{CONFIG}",
        p.cert.display(),
        p.key.display()
    );
    let (c, _) = config::parse("t.toml", text).unwrap();
    let app = app(state(c));
    let get = async |form: &str| {
        let res = app.clone().oneshot(profile_post(form)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[CONTENT_TYPE], PROFILE_TYPE);
        to_bytes(res.into_body(), usize::MAX).await.unwrap()
    };
    let body = get("emailaddress=jane%40example.com").await;
    // DER SEQUENCE, then the plist inside it.
    assert_eq!(body.first(), Some(&0x30));
    let has = |needle: &[u8]| body.windows(needle.len()).any(|w| w == needle);
    assert!(has(b"<string>Example Mail</string>"));
    assert!(!has(b"jane"));
    assert_eq!(get("emailaddress=john%40a.example.net").await, body);
}

#[tokio::test]
async fn an_expired_pair_sends_the_profile_unsigned_and_prefilled() {
    if crate::sign::running_as_root() {
        eprintln!("skipping: disco refuses to read a signing key as root");
        return;
    }
    let p = crate::sign::tests::expired_pair("server-expired");
    let text = format!(
        "[sign]\ncert = '{}'\nkey = '{}'\n{CONFIG}",
        p.cert.display(),
        p.key.display()
    );
    let (c, _) = config::parse_as(text, config::SignKey::Serve).unwrap();
    let app = app(state(c));
    let res = app
        .oneshot(profile_post("emailaddress=jane%40example.com"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    assert!(body.starts_with(b"<?xml"));
    assert!(body.windows(16).any(|w| w == b"jane@example.com"));
}

#[tokio::test]
async fn profiles_are_signed_once_per_provider_and_past_the_limit_get_503() {
    if crate::sign::running_as_root() {
        eprintln!("skipping: disco refuses to read a signing key as root");
        return;
    }
    let p = crate::sign::tests::pair("server-limit", crate::sign::tests::Kind::P256Pkcs8);
    let text = format!(
        "[sign]\ncert = '{}'\nkey = '{}'\nmax_per_hour = 1\n{CONFIG}{OTHER}",
        p.cert.display(),
        p.key.display()
    );
    let (c, _) = config::parse("t.toml", text).unwrap();
    let app = app(state(c));
    for user in ["jane", "john", "a", "b", "c"] {
        let req = profile_post(&format!("emailaddress={user}%40example.com"));
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{user}");
    }
    // Another provider needs a signature of its own, past the limit of one.
    let post = || profile_post("emailaddress=jane%40example.org");
    let res = app.clone().oneshot(post()).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Taken just now: the next is due in an hour.
    let wait: u64 = res.headers()[RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((3590..=3600).contains(&wait), "{wait}");
    let mut req = profile_post("emailaddress=jane%40example.org&lang=de");
    req.headers_mut()
        .insert("sec-fetch-mode", "navigate".parse().unwrap());
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(res.headers().contains_key(RETRY_AFTER));
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("<html lang=\"de"), "{html}");
    // On a host with no page, still a 503, not the page's 404.
    let mut req = post();
    req.headers_mut()
        .insert("sec-fetch-mode", "navigate".parse().unwrap());
    req.headers_mut()
        .insert(HOST, "elsewhere.test".parse().unwrap());
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn per_address_profiles_are_signed_until_the_reserve_then_shared() {
    if crate::sign::running_as_root() {
        eprintln!("skipping: disco refuses to read a signing key as root");
        return;
    }
    let p = crate::sign::tests::pair("server-own", crate::sign::tests::Kind::P256Pkcs8);
    let text = format!(
        "[sign]\ncert = '{}'\nkey = '{}'\nmax_per_hour = 3\nper_address = true\n{CONFIG}",
        p.cert.display(),
        p.key.display()
    );
    let (c, _) = config::parse("t.toml", text).unwrap();
    let app = app(state(c));
    let get = async |user: &str| {
        let req = profile_post(&format!("emailaddress={user}%40example.com"));
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{user}");
        let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.first(), Some(&0x30), "{user}");
        body
    };
    let has =
        |body: &[u8], needle: &str| body.windows(needle.len()).any(|w| w == needle.as_bytes());
    let jane = get("jane").await;
    assert!(has(&jane, "<string>jane@example.com</string>"));
    // Cached: no second signature, so john still gets one of his own.
    assert_eq!(get("jane").await, jane);
    assert!(has(&get("john").await, "<string>john@example.com</string>"));
    // The last of three is the reserve: the shared profile, without the address.
    let shared = get("anna").await;
    assert!(has(&shared, "<string>Example Mail</string>"));
    assert!(!has(&shared, "anna"));
    assert_eq!(get("bob").await, shared);
}

#[tokio::test]
async fn profile_rejects_unknown_domains_bad_forms_and_get() {
    for (form, want) in [
        ("emailaddress=a%40unknown.org", StatusCode::NOT_FOUND),
        (
            "emailaddress=%3Cscript%3E%40example.com",
            StatusCode::BAD_REQUEST,
        ),
        ("other=1", StatusCode::BAD_REQUEST),
    ] {
        let (status, _, _) = call(profile_post(form)).await;
        assert_eq!(status, want, "{form}");
    }
    let (status, _, _) = call(get("/profile.mobileconfig", "example.com")).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

fn setup_post(form: &str, ua: &str) -> Request<Body> {
    setup_post_to("autoconfig.example.com", form, ua)
}

fn setup_post_to(host: &str, form: &str, ua: &str) -> Request<Body> {
    Request::post("/")
        .header(HOST, host)
        .header(USER_AGENT, ua)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.to_owned()))
        .unwrap()
}

const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X) AppleWebKit/605.1.15";

#[tokio::test]
async fn setup_page_is_a_locked_down_form_on_served_hosts_only() {
    let (status, headers, body) = call(get("/", "autoconfig.example.com")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CONTENT_TYPE], HTML);
    assert_eq!(headers[CONTENT_SECURITY_POLICY], ui::CSP);
    assert_eq!(headers[CONTENT_LANGUAGE], "en-US");
    let csp = headers[CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("; img-src 'self';"), "{csp}");
    // Varies by language, client and host: never stored, so no `Vary`.
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert!(!headers.contains_key(VARY), "{headers:?}");
    assert!(
        body.starts_with("<!DOCTYPE html><html lang=\"en-US\">"),
        "{body}"
    );
    assert!(body.contains(r#"value="@example.com""#), "{body}");
    assert!(body.contains("<header><h1>Example Mail</h1>"), "{body}");
    assert!(!body.contains("style="), "{body}");
    for absent in ["<img", "rel=\"icon\"", "brand.css", "fr-FR"] {
        assert!(!body.contains(absent), "{absent}: {body}");
    }
    well_formed(body.as_bytes());
    let (status, _, _) = call(get("/", "autoconfig.unknown.org")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn setup_language_follows_accept_language_or_lang_field() {
    let req = Request::get("/")
        .header(HOST, "example.com")
        .header(ACCEPT_LANGUAGE, "de-DE,de;q=0.9")
        .body(Body::empty())
        .unwrap();
    let (_, headers, body) = call(req).await;
    assert_eq!(headers[CONTENT_LANGUAGE], "de-DE");
    assert!(body.contains("E-Mail einrichten"), "{body}");
    let (_, headers, _) = call(get("/?lang=en", "example.com")).await;
    assert_eq!(headers[CONTENT_LANGUAGE], "en-US");
    let (_, headers, body) = call(setup_post("emailaddress=a%40example.com&lang=de", IPHONE)).await;
    assert_eq!(headers[CONTENT_LANGUAGE], "de-DE");
    let install = body.split("class=\"install\"").nth(1).unwrap();
    let install = install.split("</form>").next().unwrap();
    assert!(install.contains("name=\"lang\" value=\"de"), "{install}");
}

#[tokio::test]
async fn setup_result_orders_by_device() {
    let (status, _, desktop) =
        call(setup_post("emailaddress=Jane.Doe%40example.com", FIREFOX)).await;
    assert_eq!(status, StatusCode::OK);
    well_formed(desktop.as_bytes());
    assert!(
        desktop.contains(r#"<h2 id="result" tabindex="-1">Settings for Jane.Doe@example.com</h2>"#),
        "{desktop}"
    );
    assert!(
        desktop.contains("<code>imap.example.com</code>"),
        "{desktop}"
    );
    assert!(
        desktop.contains(r#"action="/profile.mobileconfig""#),
        "{desktop}"
    );
    assert!(desktop.contains("<svg"), "{desktop}");
    assert!(desktop.find("Thunderbird") < desktop.find("Apple Mail"));
    let (_, _, phone) = call(setup_post("emailaddress=Jane.Doe%40example.com", IPHONE)).await;
    assert!(!phone.contains("<svg"), "{phone}");
    assert!(phone.find("Apple Mail") < phone.find("Thunderbird"));
}

#[tokio::test]
async fn setup_errors_escape_input() {
    let (status, _, body) = call(setup_post(
        "emailaddress=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        FIREFOX,
    ))
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!body.contains("<script>alert"), "{body}");
    assert!(body.contains("&lt;script&gt;alert(1)"), "{body}");
    let (status, _, body) = call(setup_post("emailaddress=a%40unknown.org", FIREFOX)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("<code>unknown.org</code>"), "{body}");
    let (status, _, body) = call(setup_post("emailaddress=a%22b%27c%40example.com", FIREFOX)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains(r#" value="a&quot;b&apos;c@example.com" "#),
        "{body}"
    );
    let (status, _, body) = call(setup_post("emailaddress=o%27neil%40example.com", FIREFOX)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains(r#" data-copy="o&apos;neil@example.com" "#),
        "{body}"
    );
    assert!(!body.contains("o'neil"), "{body}");
}

#[tokio::test]
async fn forwarded_proto_uses_the_first_value() {
    let req = |proto, path| forwarded(path, "autoconfig.example.com", proto);
    let (status, _, _) = call(req("http, https", "/mail/config-v1.1.xml")).await;
    assert_eq!(status, StatusCode::FOUND);
    let (status, _, _) = call(req("https, http", "/mail/config-v1.1.xml")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, headers, _) = call(req("http", HEALTHZ)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
}

#[tokio::test]
async fn oversized_forms_are_413() {
    let big = format!("emailaddress={}", "a".repeat(MAX_BODY + 1));
    let (status, _, _) = call(profile_post(&big)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _, _) = call(setup_post(&big, FIREFOX)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let pox = pox_body(&"a".repeat(MAX_BODY), autodiscover::NS_OUTLOOK);
    let (status, _, body) = call(pox).await;
    assert_eq!((status, body.as_str()), (StatusCode::PAYLOAD_TOO_LARGE, ""));
}

#[tokio::test]
async fn qr_code_links_to_the_host_asked() {
    let post = |host| setup_post_to(host, "emailaddress=jane%40example.com", FIREFOX);
    let (_, _, served) = call(post("autoconfig.example.com")).await;
    let (_, _, apex) = call(post("example.com")).await;
    let qr = |page: &str| page[page.find("<svg").unwrap()..].to_owned();
    assert_ne!(qr(&served), qr(&apex));
}

const JMAP_ONLY: &str = r#"
[providers.j]
name = "JMAP Mail"
domains = ["example.com"]
servers = [
  { type = "jmap", url = "https://jmap.example.com/.well-known/jmap" },
  { type = "smtp", host = "smtp.example.com" },
]
"#;

#[tokio::test]
async fn jmap_only_has_no_profile_and_no_pox() {
    let (status, _, _) =
        call_with(JMAP_ONLY, profile_post("emailaddress=jane%40example.com")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call_with(
        JMAP_ONLY,
        get("/autodiscover/autodiscover.xml", "example.com"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let v2 = "/autodiscover/autodiscover.json?Email=jane%40example.com&Protocol=AutodiscoverV1";
    let (status, _, _) = call_with(JMAP_ONLY, get(v2, "autodiscover.example.com")).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "v2 pointed at a POX endpoint that is 404"
    );
    let (status, _, page) = call_with(
        JMAP_ONLY,
        setup_post("emailaddress=jane%40example.com", FIREFOX),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("/profile.mobileconfig"), "{page}");
}

#[test]
fn lowercase_path_keeps_the_tail() {
    let uri: Uri = "/AutoDiscover/AutoDiscover.json/v1.0/Jane@Example.com?Protocol=X"
        .parse()
        .unwrap();
    assert_eq!(
        lowercase_path(&uri).unwrap(),
        "/autodiscover/autodiscover.json/v1.0/Jane@Example.com?Protocol=X"
    );
    assert_eq!(
        lowercase_path(&"/autodiscover/autodiscover.xml".parse().unwrap()),
        None
    );
    assert_eq!(
        lowercase_path(&"/Mail/config-v1.1.xml".parse().unwrap()),
        None
    );
}

#[test]
fn user_agents_map_to_client_families() {
    for (ua, want) in [
        ("Mozilla/5.0 Thunderbird/140.0", "thunderbird"),
        (
            "OutlookMobileCloudService-Autodetect/1.0.0",
            "ms-autodetect",
        ),
        ("Microsoft Office/16.0 (Windows NT 10.0)", "outlook"),
        (
            "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15",
            "apple",
        ),
        ("curl/8", "other"),
    ] {
        assert_eq!(client_family(ua), want, "{ua}");
    }
}

/// `href` or `src` of the first element `marker` appears in.
fn asset_url<'a>(html: &'a str, marker: &str) -> &'a str {
    let at = html.find(marker).unwrap();
    let start = html[..at].rfind("/assets/").unwrap();
    &html[start..start + html[start..].find('"').unwrap()]
}

#[tokio::test]
async fn ui_config_adds_brand_css_logo_and_favicon() {
    let dir = Scratch::new("brand");
    let file = |name, body| dir.file(name, body).display().to_string();
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"/>";
    let css = file("brand.css", ":root { --accent: #c2410c; }");
    let logo = file("Logo.SVG", svg);
    let favicon = file("favicon.png", "\u{89}PNG");
    let config = format!("{CONFIG}\n[ui]\ncss = {css:?}\nlogo = {logo:?}\nfavicon = {favicon:?}\n");

    let (status, headers, body) = call_with(&config, get("/", "autoconfig.example.com")).await;
    assert_eq!(status, StatusCode::OK);
    well_formed(body.as_bytes());
    let csp = headers[CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("img-src 'self'"), "{csp}");
    let (core, brand) = (
        body.find("disco.css").unwrap(),
        body.find("brand.css").unwrap(),
    );
    assert!(core < brand, "{body}");
    assert!(
        body.contains(&format!(
            r#"<header><img src="{}" alt="Example Mail"/><h1>Example Mail</h1>"#,
            asset_url(&body, "logo.svg")
        )),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            r#"<link rel="icon" href="{}"/>"#,
            asset_url(&body, "favicon.png")
        )),
        "{body}"
    );

    for (name, content_type, want) in [
        (
            "disco.css",
            "text/css; charset=utf-8",
            include_str!("../../assets/disco.css"),
        ),
        (
            "brand.css",
            "text/css; charset=utf-8",
            ":root { --accent: #c2410c; }",
        ),
        ("logo.svg", "image/svg+xml", svg),
        ("favicon.png", "image/png", "\u{89}PNG"),
    ] {
        let url = asset_url(&body, name);
        let (status, headers, served) = call_with(&config, get(url, "example.com")).await;
        assert_eq!(status, StatusCode::OK, "{url}");
        assert_eq!(headers[CONTENT_TYPE], content_type, "{url}");
        assert_eq!(
            headers[CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        let csp = headers[CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap_or_default();
        assert!(csp.ends_with("; sandbox"), "{csp}");
        assert_eq!(served, want, "{url}");
        let dir = &url[..url.len() - name.len()];
        for bad in [
            format!("/assets/0000000000000000/{name}"),
            format!("{dir}..%2Fmain.rs"),
        ] {
            let (status, _, _) = call_with(&config, get(&bad, "example.com")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
        }
    }
}

const SERVICE_NAMED: &str = r#"
[providers.apex]
name = "Apex"
domains = ["example.org", "*.example.org"]
servers = [
  { type = "imap", host = "imap.example.org" },
  { type = "smtp", host = "smtp.example.org" },
]

[providers.auto]
name = "Auto"
domains = ["autoconfig.example.org"]
servers = [
  { type = "imap", host = "imap.auto.example" },
  { type = "smtp", host = "smtp.auto.example" },
]
"#;

#[tokio::test]
async fn host_is_looked_up_as_sent_before_the_service_label_goes() {
    for (host, name, domain) in [
        ("autoconfig.example.org", "Auto", "autoconfig.example.org"),
        ("autodiscover.example.org", "Apex", "example.org"),
        ("autoconfig.mail.example.org", "Apex", "mail.example.org"),
        ("mail.example.org", "Apex", "mail.example.org"),
    ] {
        let (status, _, body) = call_with(SERVICE_NAMED, get("/mail/config-v1.1.xml", host)).await;
        assert_eq!(status, StatusCode::OK, "{host}");
        assert!(
            body.contains(&format!("<displayName>{name}</displayName>")),
            "{host}: {body}"
        );
        assert!(
            body.contains(&format!("<domain>{domain}</domain>")),
            "{host}: {body}"
        );
    }
    let req = forwarded("/mail/config-v1.1.xml", "autoconfig.example.org", "http");
    let (status, headers, _) = call_with(SERVICE_NAMED, req).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        headers[LOCATION],
        "https://autoconfig.example.org/mail/config-v1.1.xml"
    );
}

#[tokio::test]
async fn logs_never_carry_the_address() {
    let logs = crate::testing::Logs::capture();
    let v2 = "/autodiscover/autodiscover.json/v1.0/secret.user@example.com?Protocol=AutodiscoverV1";
    for (req, want) in [
        (
            pox_body("secret.user@example.com", autodiscover::NS_OUTLOOK),
            StatusCode::OK,
        ),
        (
            profile_post("emailaddress=secret.user%40example.com"),
            StatusCode::OK,
        ),
        (get(v2, "autodiscover.example.com"), StatusCode::OK),
        (
            get(
                "/mail/config-v1.1.xml?emailaddress=secret.user%40example.com",
                "autoconfig.example.com",
            ),
            StatusCode::OK,
        ),
        (
            setup_post("emailaddress=secret.user%40example.com", FIREFOX),
            StatusCode::OK,
        ),
        (
            forwarded(
                "/mail/config-v1.1.xml?emailaddress=secret.user%40example.com",
                "autoconfig.example.com",
                "http",
            ),
            StatusCode::FOUND,
        ),
        // An unserved address falls back to the host: one domain in the line.
        (
            get(
                "/mail/config-v1.1.xml?emailaddress=bob%40unserved.test",
                "autoconfig.example.com",
            ),
            StatusCode::OK,
        ),
    ] {
        let (status, _, _) = call(req).await;
        assert_eq!(status, want);
    }
    let log = logs.text();
    assert_eq!(log.matches(" done ").count(), 7, "{log}");
    assert!(!log.contains("unserved.test"), "{log}");
    assert!(log.contains(r#"domain="example.com""#), "{log}");
    assert!(!log.contains("secret.user"), "{log}");
}

#[tokio::test]
async fn cross_site_profile_posts_are_refused() {
    let with = |name: &str, value: &str| {
        let mut req = profile_post("emailaddress=jane%40example.com");
        req.headers_mut()
            .insert(name.parse::<HeaderName>().unwrap(), value.parse().unwrap());
        req
    };
    for (name, value, want) in [
        ("sec-fetch-site", "cross-site", StatusCode::FORBIDDEN),
        ("sec-fetch-site", "same-origin", StatusCode::OK),
        ("sec-fetch-site", "none", StatusCode::OK),
        ("sec-fetch-site", "same-site", StatusCode::FORBIDDEN),
        ("origin", "https://evil.example", StatusCode::FORBIDDEN),
        ("origin", "null", StatusCode::FORBIDDEN),
        ("origin", "https://autoconfig.example.com", StatusCode::OK),
        // Behind a proxy that passes Host without the port.
        (
            "origin",
            "https://AutoConfig.example.com:8443",
            StatusCode::OK,
        ),
    ] {
        let (status, _, _) = call(with(name, value)).await;
        assert_eq!(status, want, "{name}: {value}");
    }
    // IPv6 literals compare whole, not cut at their first colon.
    let mut req = with("origin", "http://[2001:db8::66]:8080");
    req.headers_mut()
        .insert(HOST, "[2001:db8::1]".parse().unwrap());
    let (status, _, _) = call(req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cross_site_setup_posts_are_refused() {
    for (value, want) in [
        ("cross-site", StatusCode::FORBIDDEN),
        ("same-origin", StatusCode::OK),
    ] {
        let mut req = setup_post("emailaddress=jane%40example.com", FIREFOX);
        req.headers_mut()
            .insert("sec-fetch-site", value.parse().unwrap());
        let (status, _, _) = call(req).await;
        assert_eq!(status, want, "{value}");
    }
}

#[tokio::test]
async fn profile_with_a_query_is_refused() {
    let mut req = profile_post("emailaddress=jane%40example.com");
    *req.uri_mut() = "/profile.mobileconfig?x=1".parse().unwrap();
    let (status, _, _) = call(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn outlook_gets_the_host_provider_for_an_unnamed_domain() {
    let mut req = pox_body("jane@customer.org", autodiscover::NS_OUTLOOK);
    req.headers_mut()
        .insert(HOST, "autodiscover.example.com".parse().unwrap());
    let (status, _, body) = call(req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains("<LoginName>jane@customer.org</LoginName>"),
        "{body}"
    );
    let v2 = "/autodiscover/autodiscover.json?Email=jane%40customer.org&Protocol=AutodiscoverV1";
    let (status, _, _) = call(get(v2, "autodiscover.example.com")).await;
    assert_eq!(status, StatusCode::OK);

    // A local-part login would be the customer's name at the host's provider: left out.
    let config = CONFIG.replace(
        "domains = [\"example.com\"",
        "username = \"%EMAILLOCALPART%\"\ndomains = [\"example.com\"",
    );
    let mut req = pox_body("jane@customer.org", autodiscover::NS_OUTLOOK);
    req.headers_mut()
        .insert(HOST, "autodiscover.example.com".parse().unwrap());
    let (status, _, body) = call_with(&config, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("<LoginName>"), "{body}");
}

#[tokio::test]
async fn nine_path_and_robots() {
    let (status, _, body) = call(get("/v1.1/mail/config-v1.1.xml", "autoconfig.example.com")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<clientConfig"), "{body}");
    let (status, _, body) = call(get("/robots.txt", "autoconfig.example.com")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "User-agent: *\nDisallow: /\n");
    let (_, _, page) = call(get("/", "autoconfig.example.com")).await;
    assert!(
        page.contains("<meta name=\"robots\" content=\"noindex\"/>"),
        "{page}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_handler_past_the_timeout_gets_408() {
    let stuck = Router::new()
        .route("/", axum::routing::get(|| tokio::time::sleep(TIMEOUT * 2)))
        .layer(axum::middleware::from_fn(super::middleware::timeout));
    let req = Request::get("/").body(Body::empty()).unwrap();
    let res = stuck.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::REQUEST_TIMEOUT);
}

#[tokio::test]
async fn a_dav_url_on_another_port_of_this_host_is_redirected_to() {
    let text = "[providers.x]\nname = 'X'\ndomains = ['example.com']\nservers = [{ type = 'imap', host = 'imap.example.com' }, { type = 'smtp', host = 'smtp.example.com' }, { type = 'caldav', url = 'https://example.com:8443/.well-known/caldav' }]\n";
    let (c, _) = config::parse("t.toml", text.into()).unwrap();
    let res = app(state(c))
        .oneshot(get(CALDAV, "example.com"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
}
