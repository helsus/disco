//! A peer that stops reading would park a response write, and its connection slot, forever;
//! one that reads a few bytes at a time would hold it for hours.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// Fails a write that makes no progress for `limit`, and a response the peer keeps blocked
/// for `budget` in all: from its first blocked write to the flush that ends it.
pub(super) struct WriteDeadline<T> {
    io: T,
    limit: Duration,
    budget: Duration,
    stall: Option<Pin<Box<Sleep>>>,
    blocked_since: Option<Instant>,
}

impl<T> WriteDeadline<T> {
    pub(super) fn new(io: T, limit: Duration, budget: Duration) -> Self {
        Self {
            io,
            limit,
            budget,
            stall: None,
            blocked_since: None,
        }
    }

    fn guard<R>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        if poll.is_ready() {
            self.stall = None;
            return poll;
        }
        let since = *self.blocked_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= self.budget {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let limit = self.limit;
        let stall = self
            .stall
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        match stall.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteDeadline<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteDeadline<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.io).poll_write(cx, buf);
        this.guard(cx, poll)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.io).poll_flush(cx);
        // A flushed response ends the blocked spell; the next one starts its own budget.
        if poll.is_ready() {
            this.blocked_since = None;
        }
        this.guard(cx, poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.io).poll_shutdown(cx);
        this.guard(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::time::Instant;

    use super::WriteDeadline;

    /// The reader never stalls for `limit`, yet the response ends at `budget`.
    #[tokio::test(start_paused = true)]
    async fn slow_reader_is_cut_off_after_the_budget() {
        let (near, mut far) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let mut byte = [0];
            while far.read(&mut byte).await.is_ok_and(|n| n == 1) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let mut w = WriteDeadline::new(near, Duration::from_millis(300), Duration::from_secs(1));
        let start = Instant::now();
        let body = vec![b'x'; 1 << 20];
        let done = tokio::time::timeout(Duration::from_secs(5), w.write_all(&body)).await;
        let err = done.expect("still writing at 5 s").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_millis(1200),
            "{:?}",
            start.elapsed()
        );
    }
}
