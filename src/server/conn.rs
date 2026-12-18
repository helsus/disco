//! The accept loop: per-connection limits, the connection cap, signals and the drain.

use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use tokio::sync::Semaphore;
use tower::{Service, ServiceExt as _};

use super::TIMEOUT;
use super::write_deadline::WriteDeadline;

/// After an accept error that is not the peer's, such as out of descriptors.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);
/// Hyper's read buffer cap per connection: a request head and a form fit well inside.
const MAX_BUF: usize = 64 * 1024;
/// A response a slow reader keeps blocked gets this many times the request timeout in all.
const WRITE_BUDGET: u32 = 6;

#[derive(Debug, Clone, Copy)]
pub(super) struct Caps {
    /// Bounds the request head and each stalled write; `WRITE_BUDGET` times it a whole response.
    pub(super) timeout: Duration,
    /// After the stop, open connections get this long to finish; then they are closed.
    pub(super) drain: Duration,
    /// Open connections at once; each holds a task and up to `MAX_BUF` of read buffer.
    pub(super) max_connections: usize,
    /// Connections from loopback past `max_connections`: room for the health probe.
    pub(super) reserved: usize,
}

impl Caps {
    pub(super) const SERVE: Self = Self {
        timeout: TIMEOUT,
        drain: Duration::from_secs(5),
        max_connections: 512,
        reserved: 4,
    };
}

// Under the common soft limit of 1024 open files, with room for the listener, stdio and
// the files and devices signing opens: past it, accept fails before the cap and reserve apply.
const _: () = assert!(
    Caps::SERVE.max_connections + Caps::SERVE.reserved + 64 <= 1024,
    "the cap must fit a soft open-file limit of 1024"
);

/// Made to a loopback address, as `disco health` connects. Not the peer: a port forwarder
/// such as Podman's may show any, even the server's own address. `[::]` shows IPv4 as
/// `::ffff:127.0.0.1`.
fn to_loopback(local: Option<IpAddr>) -> bool {
    local.is_some_and(|l| l.to_canonical().is_loopback())
}

/// Serves until `stop`, then drains for up to `caps.drain`.
pub(super) async fn accept_loop<S>(
    listener: tokio::net::TcpListener,
    app: S,
    caps: Caps,
    stop: impl Future<Output = ()>,
) where
    S: Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send,
{
    let Caps {
        timeout,
        drain,
        max_connections,
        reserved,
    } = caps;
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(timeout)
        // A client may shut its write side after the request and still read the response.
        .half_close(true)
        .max_buf_size(MAX_BUF);
    // Past the cap, a connection is closed at once, except to loopback: `disco health`
    // gets one of `reserved` permits, so a flood cannot fail the probe and restart disco.
    let permits = Arc::new(Semaphore::new(max_connections));
    let reserved = Arc::new(Semaphore::new(reserved));
    let graceful = GracefulShutdown::new();
    let mut stop = pin!(stop);
    loop {
        let (stream, _) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(next) => next,
                Err(e) => {
                    if accept_failed(&e) {
                        tokio::select! {
                            () = tokio::time::sleep(ACCEPT_PAUSE) => {}
                            () = &mut stop => break,
                        }
                    }
                    continue;
                }
            },
            () = &mut stop => break,
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned().or_else(|e| {
            if to_loopback(stream.local_addr().ok().map(|a| a.ip())) {
                Arc::clone(&reserved).try_acquire_owned()
            } else {
                Err(e)
            }
        }) else {
            continue;
        };
        let app = app.clone();
        // Hyper's body as axum's, so `app` keeps its `Request<Body>` signature.
        let service =
            service_fn(move |req: Request<Incoming>| app.clone().oneshot(req.map(Body::new)));
        let conn = builder.serve_connection(
            TokioIo::new(WriteDeadline::new(stream, timeout, timeout * WRITE_BUDGET)),
            service,
        );
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(error = %e, "connection closed");
            }
            drop(permit);
        });
    }
    drop(listener);
    // A peer that never finishes its request must not hold the process past `drain`.
    if tokio::time::timeout(drain, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(
            seconds = drain.as_secs_f32(),
            "closing connections still open after the drain"
        );
    }
}

/// Per-connection errors are the peer's; anything else (out of descriptors) earns a pause.
fn accept_failed(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    if matches!(
        e.kind(),
        ConnectionAborted | ConnectionRefused | ConnectionReset
    ) {
        return false;
    }
    tracing::warn!(error = %e, "accept failed");
    true
}

/// SIGTERM or Ctrl-C.
pub(super) async fn shutdown() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "no SIGTERM handler");
            let _ = ctrl_c.await;
            return;
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    //! The accept loop over real sockets: timeouts, half-close, the connection cap, the drain.

    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, SocketAddr, TcpStream};
    use std::time::Instant;

    use axum::Router;
    use axum::body::to_bytes;
    use axum::extract::State;
    use axum::routing::{get, post};
    use tokio::sync::{mpsc, oneshot};

    use super::*;
    use crate::config;
    use crate::server::{HEALTHZ, app, state, tests::CONFIG};

    const HEALTH: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
    const LONG: Duration = Duration::from_secs(30);
    const DRAIN: Duration = Caps::SERVE.drain;

    struct Running {
        addr: SocketAddr,
        stop: oneshot::Sender<()>,
        server: tokio::task::JoinHandle<()>,
    }

    async fn start<S>(
        app: S,
        header_timeout: Duration,
        drain: Duration,
        max: usize,
        reserved: usize,
    ) -> Running
    where
        S: Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
        S::Future: Send,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let caps = Caps {
            timeout: header_timeout,
            drain,
            max_connections: max,
            reserved,
        };
        let server = tokio::spawn(accept_loop(listener, app, caps, async {
            let _ = stopped.await;
        }));
        Running { addr, stop, server }
    }

    fn disco_app() -> impl Service<Request, Response = Response, Error = Infallible, Future: Send>
    + Clone
    + Send
    + 'static {
        let (c, _) = config::parse("t.toml", CONFIG.to_owned()).unwrap();
        app(state(c))
    }

    /// `POST /` answers with the body length once the body is in; each call is announced.
    fn body_len_app() -> (Router, mpsc::UnboundedReceiver<()>) {
        async fn body_len(State(seen): State<mpsc::UnboundedSender<()>>, req: Request) -> String {
            let _ = seen.send(());
            to_bytes(req.into_body(), usize::MAX)
                .await
                .map_or_else(|e| e.to_string(), |b| b.len().to_string())
        }
        let (seen, called) = mpsc::unbounded_channel();
        let app = Router::new().route("/", post(body_len)).with_state(seen);
        (app, called)
    }

    fn connect(addr: SocketAddr) -> TcpStream {
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    /// Reads to EOF: `false` if the server kept the connection open past the read timeout.
    fn read_to_close(mut s: TcpStream) -> (bool, String) {
        let mut got = Vec::new();
        let closed = s.read_to_end(&mut got).is_ok();
        (closed, String::from_utf8_lossy(&got).into_owned())
    }

    /// Reads one response head of a bodyless response, leaving the connection open.
    fn read_head(s: &mut TcpStream) -> String {
        let mut got = Vec::new();
        let mut byte = [0u8];
        while !got.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap() == 1 {
            got.push(byte[0]);
        }
        String::from_utf8_lossy(&got).into_owned()
    }

    async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    async fn finish(run: Running) {
        run.stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), run.server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_request_head_is_closed() {
        let run = start(disco_app(), Duration::from_millis(200), DRAIN, 8, 0).await;
        let addr = run.addr;
        let (closed, got) = blocking(move || {
            let mut s = connect(addr);
            s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .unwrap();
            read_to_close(s)
        })
        .await;
        assert!(closed && got.starts_with("HTTP/1.1 200"), "{got}");
        let (closed, got) = blocking(move || {
            let mut s = connect(addr);
            s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
                .unwrap();
            read_to_close(s)
        })
        .await;
        assert!(closed, "an incomplete head kept the connection open");
        assert!(!got.contains(" 200 "), "{got}");
        finish(run).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_keep_alive_is_closed_after_the_header_timeout() {
        let timeout = Duration::from_millis(300);
        let run = start(disco_app(), timeout, DRAIN, 8, 0).await;
        let addr = run.addr;
        let (closed, got, idle) = blocking(move || {
            let mut s = connect(addr);
            s.write_all(HEALTH).unwrap();
            let head = read_head(&mut s);
            let start = Instant::now();
            let (closed, rest) = read_to_close(s);
            (closed, format!("{head}{rest}"), start.elapsed())
        })
        .await;
        assert!(closed, "an idle keep-alive connection stayed open");
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert_eq!(got.matches("HTTP/1.1").count(), 1, "{got}");
        assert!(idle >= timeout / 2, "closed after {idle:?}, not idle");
        finish(run).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn half_closed_client_gets_its_response() {
        // Slow enough that hyper reads the EOF while the handler still runs.
        let slow = Router::new().route(
            "/",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                "ok"
            }),
        );
        let run = start(slow, LONG, DRAIN, 8, 0).await;
        let addr = run.addr;
        let (closed, got) = blocking(move || {
            let mut s = connect(addr);
            s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            read_to_close(s)
        })
        .await;
        assert!(closed, "the connection stayed open");
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert!(got.ends_with("\r\n\r\nok"), "{got}");
        finish(run).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_cap_holds() {
        let run = start(disco_app(), LONG, DRAIN, 1, 0).await;
        let addr = run.addr;
        let (first, second) = blocking(move || {
            let mut a = connect(addr);
            a.write_all(HEALTH).unwrap();
            let first = read_head(&mut a);
            let mut b = connect(addr);
            let _ = b.write_all(HEALTH);
            (first, read_to_close(b))
        })
        .await;
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");
        assert!(second.1.is_empty(), "served past the cap: {second:?}");
        finish(run).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_health_probe_is_served_past_the_cap() {
        let run = start(disco_app(), LONG, DRAIN, 1, 1).await;
        let addr = run.addr;
        let (first, probe, third) = blocking(move || {
            let mut a = connect(addr);
            a.write_all(HEALTH).unwrap();
            let first = read_head(&mut a);
            let mut b = connect(addr);
            b.write_all(HEALTH).unwrap();
            let probe = read_head(&mut b);
            let mut c = connect(addr);
            let _ = c.write_all(HEALTH);
            (first, probe, read_to_close(c))
        })
        .await;
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");
        assert!(probe.starts_with("HTTP/1.1 200"), "{probe}");
        assert!(third.1.is_empty(), "served past the reserve: {third:?}");
        finish(run).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_lets_a_request_in_flight_finish() {
        let (app, mut called) = body_len_app();
        let run = start(app, LONG, DRAIN, 8, 0).await;
        let addr = run.addr;
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let client = tokio::task::spawn_blocking(move || {
            let mut s = connect(addr);
            s.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhello")
                .unwrap();
            wait.recv().unwrap();
            s.write_all(b"world").unwrap();
            read_to_close(s)
        });
        called.recv().await.unwrap();
        run.stop.send(()).unwrap();
        // Let the connection see the stop before the body completes.
        tokio::time::sleep(Duration::from_millis(200)).await;
        go.send(()).unwrap();
        let (closed, got) = client.await.unwrap();
        assert!(closed, "the connection stayed open after the drain");
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert!(got.ends_with("\r\n\r\n10"), "{got}");
        tokio::time::timeout(DRAIN, run.server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_peer_does_not_outlast_the_drain() {
        let drain = Duration::from_millis(300);
        let (app, mut called) = body_len_app();
        let run = start(app, LONG, drain, 8, 0).await;
        let addr = run.addr;
        // The body never completes; the socket stays open until the end of the test.
        let stalled = blocking(move || {
            let mut s = connect(addr);
            s.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhello")
                .unwrap();
            s
        })
        .await;
        called.recv().await.unwrap();
        let start = Instant::now();
        finish(run).await;
        let took = start.elapsed();
        assert!(took >= drain, "returned after {took:?}, before the drain");
        assert!(took < drain * 5, "held for {took:?}");
        drop(stalled);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_that_stops_reading_frees_its_slot() {
        // Far past the loopback socket buffers, so the write stalls.
        let big = Router::new()
            .route("/", get(|| async { vec![b'x'; 64 << 20] }))
            .route(HEALTHZ, get(|| async {}));
        let run = start(big, Duration::from_millis(300), DRAIN, 1, 0).await;
        let addr = run.addr;
        let stalled = blocking(move || {
            let mut s = connect(addr);
            s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            s
        })
        .await;
        // Past the cap a connection is closed: try until the stalled one's slot is free.
        let got = blocking(move || {
            let start = Instant::now();
            loop {
                let mut s = connect(addr);
                let _ = s.write_all(HEALTH);
                let (_, got) = read_to_close(s);
                if got.starts_with("HTTP/1.1 200") || start.elapsed() > LONG {
                    return got;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })
        .await;
        assert!(
            got.starts_with("HTTP/1.1 200"),
            "the only slot stayed taken: {got}"
        );
        drop(stalled);
        finish(run).await;
    }

    #[test]
    fn the_reserve_is_for_connections_to_loopback() {
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        assert!(to_loopback(ip("127.0.0.1")));
        assert!(to_loopback(ip("::1")));
        assert!(to_loopback(ip("::ffff:127.0.0.1")));
        // Podman's pasta and rootlessport: the peer is the server's own address.
        assert!(!to_loopback(ip("10.0.0.5")));
        assert!(!to_loopback(ip("::ffff:10.0.0.5")));
        assert!(!to_loopback(None));
    }
}
