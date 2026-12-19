//! HTTP: state, routes and request limits. `runtime` starts it, `conn` serves connections.

mod autoconfig;
mod autodiscover;
mod conn;
mod lookup;
mod middleware;
mod profile;
mod reply;
mod runtime;
mod setup;
#[cfg(test)]
mod tests;
mod well_known;
mod write_deadline;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use tower::{Layer as _, Service};

pub(crate) use self::runtime::run;
use crate::config::Config;
use crate::format::autoconfig::Version;
use crate::provider::{Catalog, WebProtocol};
use crate::sign::{self, Signing};
use crate::ui::Ui;

const MAX_BODY: usize = 16 * 1024;
const MAX_URI: usize = 2 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);
const _: () = assert!(
    sign::REQUEST_WAIT.as_secs() < TIMEOUT.as_secs(),
    "a profile must get its 503 before the request times out"
);

const HEALTHZ: &str = "/healthz";
/// RFC 6764 bootstrap: 301 for every method, clients start with PROPFIND.
pub(crate) const CALDAV: &str = "/.well-known/caldav";
pub(crate) const CARDDAV: &str = "/.well-known/carddav";

#[derive(Debug, thiserror::Error)]
pub(crate) enum ServeError {
    #[error("starting the runtime: {0}")]
    Runtime(#[source] std::io::Error),
    #[error("binding {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("logging: {0}")]
    Logging(String),
}

#[derive(Debug, Clone)]
struct AppState {
    catalog: Arc<Catalog>,
    ui: Arc<Ui>,
    signing: Option<Arc<Signing>>,
    per_address: bool,
}

fn state(config: Config) -> AppState {
    AppState {
        catalog: Arc::new(config.catalog),
        ui: Arc::new(config.ui),
        per_address: config.sign.as_ref().is_some_and(|s| s.per_address),
        signing: config.sign.map(|s| {
            let signing = Arc::new(Signing::new(s.files, s.signer, s.stamp, s.limits));
            if let Some(late) = s.late {
                signing.adopt(late);
            }
            signing
        }),
    }
}

/// The router behind the path normalization, which has to run before routing.
fn app(
    state: AppState,
) -> impl Service<Request, Response = Response, Error = Infallible, Future: Send> + Clone + Send + 'static
{
    axum::middleware::from_fn(middleware::lowercase_autodiscover).layer(router(state))
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/mail/config-v1.1.xml", autoconfig::route(Version::V1_1))
        .route(
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            autoconfig::route(Version::V1_1),
        )
        .route(
            "/.well-known/client-autoconfig.xml",
            autoconfig::route(Version::V1_2),
        )
        // Nine for Android puts its own `/v1.1` in front of the legacy path.
        .route(
            "/v1.1/mail/config-v1.1.xml",
            autoconfig::route(Version::V1_1),
        )
        // Matched case-insensitively: Outlook sends `/Autodiscover/Autodiscover.xml`.
        .route(
            "/autodiscover/autodiscover.xml",
            get(autodiscover::pox_get).post(autodiscover::pox_post),
        )
        .route(
            "/autodiscover/autodiscover.json",
            get(autodiscover::v2_query),
        )
        .route(
            "/autodiscover/autodiscover.json/v1.0/{address}",
            get(autodiscover::v2_path),
        )
        .route(
            "/.well-known/user-agent-configuration.json",
            get(well_known::pacc_document),
        )
        // POST keeps the address out of URLs and logs.
        .route("/profile.mobileconfig", post(profile::profile))
        .route("/", get(setup::setup_get).post(setup::setup_post))
        .route("/assets/{hash}/{name}", get(setup::asset))
        // The setup page is per person and has nothing to index.
        .route(
            "/robots.txt",
            get(|| async { "User-agent: *\nDisallow: /\n" }),
        )
        .route(CALDAV, well_known::dav_route(WebProtocol::CalDav, CALDAV))
        .route(
            CARDDAV,
            well_known::dav_route(WebProtocol::CardDav, CARDDAV),
        )
        .layer(axum::middleware::from_fn(middleware::timeout))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::forwarded_http,
        ))
        .layer(axum::middleware::from_fn(middleware::check_target))
        // Past the https redirect and target check: a probe is never redirected or refused.
        .route(HEALTHZ, get(|| async { StatusCode::OK }))
        .layer(axum::middleware::from_fn(middleware::security_headers))
        .layer(axum::middleware::from_fn(middleware::log_request))
        .with_state(state)
}
