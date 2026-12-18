//! The tokio runtime, logging, and the listener.

use std::sync::Arc;
use std::time::Duration;

use tracing::level_filters::LevelFilter;

use super::conn::{Caps, accept_loop, shutdown};
use super::{ServeError, app, state};
use crate::config::{Config, Log, Report};

/// Blocking threads, started on demand: file reads, signatures (at most `PERMITS`) and reloads.
const MAX_BLOCKING: usize = 8;
/// After the drain, blocking tasks (a signer stuck on its device) get this long before the exit.
const BLOCKING_GRACE: Duration = Duration::from_secs(1);

pub(crate) fn run(config: Config, report: &Report, crypto: &str) -> Result<(), ServeError> {
    init_tracing(config.log)?;
    tracing::info!(crypto, "crypto");
    for line in report.lines() {
        tracing::warn!("{line}");
    }
    for p in config.catalog.providers() {
        let domains: Vec<String> = p.domains.iter().map(ToString::to_string).collect();
        tracing::info!(provider = %p.id, domains = %domains.join(" "), "provider");
    }
    // Not one per core: a large host would spend threads and memory for nothing.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.threads)
        .max_blocking_threads(MAX_BLOCKING)
        .enable_all()
        .build()
        .map_err(ServeError::Runtime)?;
    let served = rt.block_on(serve(config));
    // Dropping the runtime would wait for every blocking task, however long.
    rt.shutdown_timeout(BLOCKING_GRACE);
    served
}

/// `RUST_LOG` may name one level (`debug`, `warn`, ...); anything else means `info`.
fn init_tracing(log: Log) -> Result<(), ServeError> {
    let level = log_level(std::env::var_os("RUST_LOG").as_deref());
    let builder = tracing_subscriber::fmt().with_max_level(level.unwrap_or(LevelFilter::INFO));
    match log {
        Log::Text => builder.try_init(),
        Log::Json => builder.json().try_init(),
    }
    .map_err(|e| ServeError::Logging(e.to_string()))?;
    // `disco=debug` is a common habit: say it was not taken.
    if level.is_none() {
        tracing::warn!(
            "RUST_LOG is not one level (error, warn, info, debug, trace, off); logging at info"
        );
    }
    Ok(())
}

/// The level `RUST_LOG` names, `info` if unset or empty (tracing reads an empty one as
/// `error`), `None` if it names no single level.
fn log_level(raw: Option<&std::ffi::OsStr>) -> Option<LevelFilter> {
    match raw.filter(|v| !v.is_empty()) {
        None => Some(LevelFilter::INFO),
        Some(v) => v.to_str()?.parse().ok(),
    }
}

async fn serve(config: Config) -> Result<(), ServeError> {
    let addr = config.listen;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|source| ServeError::Bind { addr, source })?;
    tracing::info!(%addr, version = env!("CARGO_PKG_VERSION"), "listening");
    let state = state(config);
    if let Some(signing) = &state.signing {
        signing.announce();
        tokio::spawn(Arc::clone(signing).watch());
    }
    accept_loop(listener, app(state), Caps::SERVE, shutdown()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use tracing::level_filters::LevelFilter;

    #[test]
    fn rust_log_names_one_level_and_empty_is_info() {
        let level = |v: Option<&str>| super::log_level(v.map(OsStr::new));
        assert_eq!(level(None), Some(LevelFilter::INFO));
        assert_eq!(level(Some("")), Some(LevelFilter::INFO));
        assert_eq!(level(Some("debug")), Some(LevelFilter::DEBUG));
        assert_eq!(level(Some("disco=debug")), None);
    }
}
