//! VLESS Encryption is a protocol layer. Transports still own their own
//! TLS, REALITY, multiplexing, and socket policy. A Vision Direct change
//! bypasses only the protected records, never an outer transport or mask.
use std::{
    fmt,
    io::{self, Read, Write},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use async_trait::async_trait;
use chimera_vless_wire::encryption::{
    Accepted, Config, HeaderMask, Server, Session,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    CompiledVlessUsers, TcpServerConnectionContext, TcpServerHandler,
    TcpServerSetupResult, VlessUser, authorize_reverse_command, find_vless_user,
    parse_vless_users,
    protocol::read_request_header,
    reality_vision_stream::RealityVisionServerStream,
    vision::finish_secure,
    vision_session::{
        SyncReadAdapter, SyncWriteAdapter, VisionIoState, VisionSession,
    },
    vless_handshake_timeout_error,
};
use crate::async_stream::{AsyncPing, AsyncStream};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_PENDING_HANDSHAKES: usize = 256;

fn request_timeout(context: &TcpServerConnectionContext) -> Duration {
    context
        .inbound_handshake_runtime()
        .map(|rt| rt.xray_handshake_timeout_for_level(0))
        .unwrap_or(Duration::from_secs(60))
}

pub(crate) struct EncryptedVlessHandler {
    handshakes: tokio::sync::Semaphore,
    server: Server,
    users: Arc<CompiledVlessUsers>,
    inbound_tag: String,
}

impl fmt::Debug for EncryptedVlessHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedVlessHandler")
            .field("inbound_tag", &self.inbound_tag)
            .finish_non_exhaustive()
    }
}

impl EncryptedVlessHandler {
    pub(crate) fn new(
        users: &[VlessUser],
        inbound_tag: &str,
        config: Config,
    ) -> Self {
        Self {
            handshakes: tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES),
            server: Server::new(config),
            users: Arc::new(parse_vless_users(users)),
            inbound_tag: inbound_tag.to_owned(),
        }
    }

    async fn setup(
        &self,
        mut stream: Box<dyn AsyncStream>,
        context: Option<&TcpServerConnectionContext>,
    ) -> io::Result<TcpServerSetupResult> {
        // Acquire before either expensive exchange work or buffering.
        // No queue of accepted sockets waiting behind slow handshakes.
        let _permit = self.handshakes.try_acquire().map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "VLESS Encryption handshake limit reached",
            )
        })?;
        let Accepted {
            session,
            masks,
            resumed,
        } = tokio::time::timeout(
            EXCHANGE_TIMEOUT,
            Box::pin(self.server.accept(&mut *stream)),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "VLESS Encryption exchange timed out",
            )
        })??;
        tracing::debug!(inbound=%self.inbound_tag,resumed,"VLESS Encryption handshake completed");
        let stream = ProtectedStream {
            io: Transport {
                stream,
                masks,
                pending: Vec::new(),
                written: 0,
            },
            session,
        };
        // Xray inbound.Process starts the level-0 VLESS deadline *after*
        // the encrypted exchange. Transport setup has a separate ceiling.
        let limit = context
            .map(request_timeout)
            .unwrap_or(Duration::from_secs(60));
        tokio::time::timeout(limit, self.authenticate(stream, context))
            .await
            .map_err(|_| vless_handshake_timeout_error())?
    }

    async fn authenticate(
        &self,
        mut stream: ProtectedStream,
        context: Option<&TcpServerConnectionContext>,
    ) -> io::Result<TcpServerSetupResult> {
        let header = read_request_header(&mut stream).await?;
        // Ticket resumption never replaces fresh VLESS user authentication.
        let dynamic = context
            .and_then(TcpServerConnectionContext::inbound_handshake_runtime)
            .and_then(|runtime| runtime.vless_users_snapshot(&self.inbound_tag));
        let users = dynamic.as_deref().unwrap_or(&self.users);
        let user = find_vless_user(
            users,
            &header.user_id,
            &self.inbound_tag,
            "encryption",
        )?;
        authorize_reverse_command(user.reverse_tag.is_some(), header.command)?;
        finish_secure(
            stream,
            user,
            &self.inbound_tag,
            header,
            |stream, id, padding| {
                let ProtectedStream { io, mut session } = stream;
                type Vision = RealityVisionServerStream<Transport, Session>;
                let initial = Vision::drain_plaintext_from_session(&mut session)?;
                Ok(Box::new(
                    Vision::new(io, session, id, &initial)?.with_padding(padding),
                ))
            },
        )
        .await
    }
}

#[async_trait]
impl TcpServerHandler for EncryptedVlessHandler {
    fn manages_handshake_timeout(&self) -> bool {
        true
    }

    fn pre_transport_handshake_timeout(
        &self,
        context: &TcpServerConnectionContext,
    ) -> Option<Duration> {
        // TLS and REALITY wrap the outer handshake and the inner setup
        // in one deadline. Reserve a separate budget for each stage.
        Some(
            EXCHANGE_TIMEOUT
                .saturating_mul(2)
                .saturating_add(request_timeout(context)),
        )
    }

    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        self.setup(stream, None).await
    }

    async fn setup_server_stream_with_context(
        &self,
        stream: Box<dyn AsyncStream>,
        context: TcpServerConnectionContext,
    ) -> io::Result<TcpServerSetupResult> {
        self.setup(stream, Some(&context)).await
    }
}

// Header masking is stateful. Never run it twice on the same bytes after
// a short write or Pending. Keep at most one bounded masked chunk.
struct Transport {
    stream: Box<dyn AsyncStream>,
    masks: Option<Box<(HeaderMask, HeaderMask)>>,
    pending: Vec<u8>,
    written: usize,
}
impl Transport {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let n = ready!(
                Pin::new(&mut self.stream)
                    .poll_write(cx, &self.pending[self.written..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.pending.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.stream).poll_read(cx, buf))?;
        if let Some(masks) = &mut this.masks {
            masks.0.transform(&mut buf.filled_mut()[before..])?;
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let Some(masks) = &mut this.masks else {
            return Pin::new(&mut this.stream).poll_write(cx, buf);
        };
        let n = buf.len().min(16 * 1024);
        this.pending.extend_from_slice(&buf[..n]);
        masks.1.transform(&mut this.pending)?;
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}
impl AsyncPing for Transport {
    fn supports_ping(&self) -> bool {
        self.stream.supports_ping()
    }
    fn poll_write_ping(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.stream).poll_write_ping(cx)
    }
}
impl AsyncStream for Transport {}

impl VisionSession for Session {
    type Reader<'a> = &'a mut Self;
    type Writer<'a> = &'a mut Self;
    fn read_tls(&mut self, reader: &mut dyn Read) -> io::Result<usize> {
        self.read_wire(reader)
    }
    fn process_new_packets(&mut self) -> io::Result<VisionIoState> {
        Ok(VisionIoState::new(self.available()))
    }
    fn reader(&mut self) -> Self::Reader<'_> {
        self
    }
    fn writer(&mut self) -> Self::Writer<'_> {
        self
    }
    fn write_tls(&mut self, writer: &mut dyn Write) -> io::Result<usize> {
        self.write_wire(writer)
    }
    fn wants_write(&self) -> bool {
        Self::wants_write(self)
    }
}

// Before authentication, and for ordinary streams, directly drain the
// current record into the caller's ReadBuf without allocating per read.
struct ProtectedStream {
    io: Transport,
    session: Session,
}
impl ProtectedStream {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.session.wants_write() {
            match self.session.write_wire(&mut SyncWriteAdapter {
                io: &mut self.io,
                cx,
            }) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for ProtectedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.session.available() == 0 {
            match this.session.read_wire(&mut SyncReadAdapter {
                io: &mut this.io,
                cx,
            }) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        let n = buf.remaining().min(this.session.available());
        let n = this.session.read(buf.initialize_unfilled_to(n))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ProtectedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let n = this.session.write(buf)?;
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
impl AsyncPing for ProtectedStream {
    fn supports_ping(&self) -> bool {
        self.io.supports_ping()
    }
    fn poll_write_ping(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.io).poll_write_ping(cx)
    }
}
impl AsyncStream for ProtectedStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::async_stream::test_support::duplex;
    #[tokio::test]
    async fn admission_is_bounded_and_released_on_cancellation_or_failure() {
        let config = Config::from_wire(&"A".repeat(43), 0, 0, 0, "").unwrap();
        let handler = EncryptedVlessHandler::new(&[], "test", config);
        let _occupied = handler
            .handshakes
            .try_acquire_many((MAX_PENDING_HANDSHAKES - 1) as u32)
            .unwrap();
        let (_peer, io) = duplex(32);
        let mut stalled = handler.setup_server_stream(Box::new(io));
        tokio::select! {
            biased;
            _=&mut stalled=>panic!("handshake should have blocked"),
            _=std::future::ready(())=>{}
        }
        assert_eq!(handler.handshakes.available_permits(), 0);
        let (_, io) = duplex(32);
        let result = handler.setup_server_stream(Box::new(io)).await;
        assert!(matches!(result,Err(e) if e.kind()==io::ErrorKind::WouldBlock));
        drop(stalled);
        assert_eq!(handler.handshakes.available_permits(), 1);
        let (_, io) = duplex(32);
        let result = handler.setup_server_stream(Box::new(io)).await;
        assert!(matches!(result,Err(e) if e.kind()==io::ErrorKind::UnexpectedEof));
        assert_eq!(handler.handshakes.available_permits(), 1);
        assert!(
            handler
                .pre_transport_handshake_timeout(
                    &TcpServerConnectionContext::default()
                )
                .unwrap()
                > EXCHANGE_TIMEOUT
        );
    }
}
