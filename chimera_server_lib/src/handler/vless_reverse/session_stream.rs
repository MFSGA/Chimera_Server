// Batch D uses an in-memory bounded duplex as the TCP-like logical stream
// surfaced by a Reverse Mux worker. The bounded buffer participates in
// backpressure; Batch E will hand this stream to the normal data plane.
#![allow(dead_code)]

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};

#[derive(Debug)]
pub(crate) struct ReverseSessionStream {
    inner: DuplexStream,
    cancel: Option<tokio_util::sync::DropGuard>,
    read_eof: bool,
    write_fin: bool,
}

impl ReverseSessionStream {
    fn allow_drain(&mut self) {
        // DuplexStream shutdown queues a FIN behind buffered application
        // data. Dropping after a normal two-way FIN must not cancel that
        // queued write. Forced revocation still wakes the owner directly.
        if self.read_eof
            && self.write_fin
            && let Some(guard) = self.cancel.take()
        {
            guard.disarm();
        }
    }
    pub(crate) fn new(inner: DuplexStream) -> Self {
        Self {
            inner,
            cancel: None,
            read_eof: false,
            write_fin: false,
        }
    }

    pub(super) fn routed(
        inner: DuplexStream,
        token: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self {
            inner,
            cancel: Some(token.drop_guard()),
            read_eof: false,
            write_fin: false,
        }
    }
}

impl AsyncRead for ReverseSessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.remaining();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && before > 0
            && before == buf.remaining()
        {
            self.read_eof = true;
            self.allow_drain();
        }
        result
    }
}

impl AsyncWrite for ReverseSessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.write_fin = true;
            self.allow_drain();
        }
        result
    }
}

impl AsyncPing for ReverseSessionStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for ReverseSessionStream {}
