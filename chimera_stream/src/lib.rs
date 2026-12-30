use std::{
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UdpSocket},
};

mod prefixed_stream;

pub use prefixed_stream::PrefixedStream;

#[cfg(feature = "tls")]
use tokio_rustls::{client::TlsStream as ClientTlsStream, server::TlsStream};

#[allow(dead_code)] // Optional transport heartbeat capability; not all builds use ping frames.
pub trait AsyncPing {
    fn supports_ping(&self) -> bool;

    fn poll_write_ping(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawTcpRelayState {
    Unavailable,
    #[allow(dead_code)] // Used by raw-relay tests and platform-specific adapters.
    Pending,
    Ready,
}

pub trait AsyncStream: AsyncRead + AsyncWrite + AsyncPing + Unpin + Send {
    fn raw_tcp_relay_state(&self) -> RawTcpRelayState {
        RawTcpRelayState::Unavailable
    }

    #[cfg(unix)]
    fn raw_tcp_fd(&self) -> Option<RawFd> {
        None
    }
}

impl AsyncPing for TcpStream {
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

impl AsyncStream for TcpStream {
    fn raw_tcp_relay_state(&self) -> RawTcpRelayState {
        RawTcpRelayState::Ready
    }

    #[cfg(unix)]
    fn raw_tcp_fd(&self) -> Option<RawFd> {
        Some(self.as_raw_fd())
    }
}

// Unix byte streams have no transport ping or raw TCP relay support.
#[cfg(unix)]
impl AsyncPing for tokio::net::UnixStream {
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

#[cfg(unix)]
impl AsyncStream for tokio::net::UnixStream {}

impl AsyncPing for UdpSocket {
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

impl<T: ?Sized + AsyncStream> AsyncPing for Box<T> {
    fn supports_ping(&self) -> bool {
        (**self).supports_ping()
    }

    fn poll_write_ping(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        // SAFETY: Pin<Box<T>> pins T, and this projection does not move the pointee.
        unsafe { self.map_unchecked_mut(|boxed| &mut **boxed) }.poll_write_ping(cx)
    }
}

impl<T: ?Sized + AsyncStream> AsyncStream for Box<T> {
    fn raw_tcp_relay_state(&self) -> RawTcpRelayState {
        (**self).raw_tcp_relay_state()
    }

    #[cfg(unix)]
    fn raw_tcp_fd(&self) -> Option<RawFd> {
        (**self).raw_tcp_fd()
    }
}

#[cfg(feature = "tls")]
impl<S> AsyncPing for TlsStream<S>
where
    S: AsyncPing + AsyncRead + AsyncWrite + Unpin + Send,
{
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

#[cfg(feature = "tls")]
impl<S> AsyncStream for TlsStream<S> where S: AsyncStream {}

#[cfg(feature = "tls")]
impl<S> AsyncPing for ClientTlsStream<S>
where
    S: AsyncPing + AsyncRead + AsyncWrite + Unpin + Send,
{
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

#[cfg(feature = "tls")]
impl<S> AsyncStream for ClientTlsStream<S> where S: AsyncStream {}
