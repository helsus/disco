//! `disco health`: the container healthcheck, as a scratch image has no curl.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, thiserror::Error)]
pub(crate) enum HealthError {
    #[error("probing {addr}: {source}")]
    Io {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("unhealthy: {0}")]
    Status(String),
}

/// GET /healthz on the listen port over loopback.
pub(crate) fn probe(listen: SocketAddr) -> Result<(), HealthError> {
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, listen.port()));
    let (addr, fallback) = match listen {
        SocketAddr::V4(a) if a.ip().is_unspecified() => (v4, None),
        // `::1` is gone where IPv6 is off, yet `[::]` still serves IPv4.
        SocketAddr::V6(a) if a.ip().is_unspecified() => {
            (SocketAddr::from((Ipv6Addr::LOCALHOST, a.port())), Some(v4))
        }
        a => (a, None),
    };
    let (addr, stream) = match (TcpStream::connect_timeout(&addr, TIMEOUT), fallback) {
        (Err(_), Some(v4)) => (v4, TcpStream::connect_timeout(&v4, TIMEOUT)),
        (s, _) => (addr, s),
    };
    let head = stream
        .and_then(exchange)
        .map_err(|source| HealthError::Io { addr, source })?;
    if head.starts_with(b"HTTP/1.1 200") {
        Ok(())
    } else {
        Err(HealthError::Status(
            String::from_utf8_lossy(&head).into_owned(),
        ))
    }
}

fn exchange(mut s: TcpStream) -> std::io::Result<[u8; 12]> {
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head)?;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_listen_is_probed_over_ipv4_where_ipv6_is_off() {
        let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        let answer = std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            let mut req = [0u8; 16];
            s.read_exact(&mut req).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        });
        // Nothing on `::1`, as when IPv6 is off.
        probe(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).unwrap();
        answer.join().unwrap();
    }
}
