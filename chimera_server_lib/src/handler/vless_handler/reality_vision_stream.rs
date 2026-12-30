use std::{
    io::{self, BufRead, Write},
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

use crate::async_stream::{AsyncPing, AsyncStream, RawTcpRelayState};

use super::{
    append_plaintext_to_read_buf, bounded_write_chunk, drain_pending_read,
    queue_padded_packet, take_vless_response_header, unpad_into_pending_read,
    vision_session::{
        SyncReadAdapter, SyncWriteAdapter, VisionIoState, VisionSession,
    },
    vision_tls::{VisionTlsState, is_complete_tls_application_data},
    vision_unpad::{UnpadCommand, VisionUnpadder},
};

const COMMAND_CONTINUE: u8 = 0x00;
const COMMAND_END: u8 = 0x01;
const COMMAND_DIRECT: u8 = 0x02;
const MAX_WRITE_CONTENT_LEN: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    Padding,
    Plain,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    Padding,
    Plain,
    PendingDirect,
    Direct,
}

pub struct RealityVisionServerStream<IO, S> {
    tcp: IO,
    session: S,
    user_uuid: [u8; 16],
    padding: super::Padding,
    unpadder: VisionUnpadder,
    tls_state: VisionTlsState,
    read_mode: ReadMode,
    write_mode: WriteMode,
    first_write: bool,
    vless_response_to_send: bool,
    pending_read: BytesMut,
    pending_write: BytesMut,
    is_read_eof: bool,
}

impl<IO, S> std::fmt::Debug for RealityVisionServerStream<IO, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityVisionServerStream")
            .field("read_mode", &self.read_mode)
            .field("write_mode", &self.write_mode)
            .field("first_write", &self.first_write)
            .field("pending_read_len", &self.pending_read.len())
            .field("pending_write_len", &self.pending_write.len())
            .finish()
    }
}

impl<IO, S> RealityVisionServerStream<IO, S>
where
    IO: AsyncStream,
    S: VisionSession + Unpin + Send,
{
    pub(super) fn with_padding(mut self, padding: super::Padding) -> Self {
        self.padding = padding;
        self
    }

    pub fn new(
        tcp: IO,
        mut session: S,
        user_uuid: [u8; 16],
        initial_plaintext: &[u8],
    ) -> io::Result<Self> {
        session.enable_vision_direct_transition();
        let mut stream = Self {
            tcp,
            session,
            user_uuid,
            padding: Default::default(),
            unpadder: VisionUnpadder::new(user_uuid),
            tls_state: VisionTlsState::default(),
            read_mode: ReadMode::Padding,
            write_mode: WriteMode::Padding,
            first_write: true,
            vless_response_to_send: true,
            pending_read: BytesMut::new(),
            pending_write: BytesMut::new(),
            is_read_eof: false,
        };

        if !initial_plaintext.is_empty() {
            stream.handle_padded_read(initial_plaintext)?;
        }

        Ok(stream)
    }

    pub fn drain_plaintext_from_session(session: &mut S) -> io::Result<Vec<u8>> {
        Self::drain_plaintext_from_session_with_capacity(session, 0)
    }

    fn process_new_packets(
        &mut self,
        io_state: VisionIoState,
    ) -> io::Result<Vec<u8>> {
        Self::drain_plaintext_from_session_with_capacity(
            &mut self.session,
            io_state.plaintext_bytes_to_read(),
        )
    }

    fn drain_plaintext_from_session_with_capacity(
        session: &mut S,
        capacity: usize,
    ) -> io::Result<Vec<u8>> {
        let mut plaintext = Vec::with_capacity(capacity);
        let mut reader = session.reader();
        loop {
            let chunk = match reader.fill_buf() {
                Ok(chunk) => chunk,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            };
            if chunk.is_empty() {
                break;
            }
            let len = chunk.len();
            plaintext.extend_from_slice(chunk);
            reader.consume(len);
        }
        Ok(plaintext)
    }

    fn flush_tls_ciphertext(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.session.wants_write() {
            let mut writer = SyncWriteAdapter {
                io: &mut self.tcp,
                cx,
            };
            match self.session.write_tls(&mut writer) {
                Ok(0) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(_) => {}
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Poll::Pending;
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Poll::Ready(Ok(()))
    }

    fn flush_pending_write_padding(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending_write.is_empty() {
            self.session.writer().write_all(&self.pending_write)?;
            self.pending_write.clear();
        }
        self.flush_tls_ciphertext(cx)
    }

    fn poll_complete_padded_write(
        &mut self,
        cx: &mut Context<'_>,
        written_len: usize,
        enter_direct: bool,
    ) -> Poll<io::Result<usize>> {
        match self.flush_pending_write_padding(cx) {
            Poll::Ready(Ok(())) => {
                if enter_direct {
                    self.write_mode = WriteMode::Direct;
                }
                Poll::Ready(Ok(written_len))
            }
            Poll::Pending => {
                if enter_direct {
                    self.write_mode = WriteMode::PendingDirect;
                }
                Poll::Ready(Ok(written_len))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_complete_pending_direct(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.flush_pending_write_padding(cx) {
            Poll::Ready(Ok(())) => {
                self.write_mode = WriteMode::Direct;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush_padding_mode(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.flush_pending_write_padding(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.tcp).poll_flush(cx),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn handle_padded_read(&mut self, padded: &[u8]) -> io::Result<()> {
        let previous_len = self.pending_read.len();
        let command = unpad_into_pending_read(
            &mut self.unpadder,
            &mut self.pending_read,
            padded,
        )?;
        match command {
            Some(UnpadCommand::Continue) | None => {}
            Some(UnpadCommand::End) => {
                debug!("VLESS Vision uplink padding ended; keeping REALITY");
                self.read_mode = ReadMode::Plain;
            }
            Some(UnpadCommand::Direct) => {
                // xray's VisionReader drains both decrypted input and rawInput
                // before unwrapping REALITY. These bytes precede future raw TCP
                // reads and must remain in this exact order for xray clients.
                let leftover =
                    Self::drain_plaintext_from_session(&mut self.session)?;
                if !leftover.is_empty() {
                    self.pending_read.extend_from_slice(&leftover);
                }
                let raw_leftover = self.session.take_remaining_ciphertext();
                if !raw_leftover.is_empty() {
                    self.pending_read.extend_from_slice(&raw_leftover);
                }
                debug!(
                    buffered_plaintext = leftover.len(),
                    buffered_raw = raw_leftover.len(),
                    "VLESS Vision uplink switched to direct TCP"
                );
                self.read_mode = ReadMode::Direct;
            }
        }
        self.tls_state
            .observe_uplink(&self.pending_read[previous_len..]);
        Ok(())
    }

    fn queue_vless_response_if_needed(&mut self) -> io::Result<()> {
        if let Some(response_header) =
            take_vless_response_header(&mut self.vless_response_to_send)
        {
            self.session.writer().write_all(response_header)?;
        }
        Ok(())
    }

    fn queue_padded_write(&mut self, content: &[u8], command: u8) -> io::Result<()> {
        queue_padded_packet(
            &mut self.pending_write,
            &mut self.first_write,
            &self.user_uuid,
            content,
            command,
            self.tls_state.is_tls,
            self.padding,
        )
    }

    fn read_from_session_or_tcp(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Vec<u8>>> {
        loop {
            let existing = Self::drain_plaintext_from_session(&mut self.session)?;
            if !existing.is_empty() {
                return Poll::Ready(Ok(existing));
            }

            if self.is_read_eof {
                return Poll::Ready(Ok(Vec::new()));
            }

            // In Vision mode REALITY intentionally decrypts one outer record at
            // a time. Process an already-buffered record before polling the
            // socket; this lets a Direct command claim all following bytes as
            // rawInput.
            let io_state = self.session.process_new_packets()?;
            let buffered = self.process_new_packets(io_state)?;
            if !buffered.is_empty() {
                return Poll::Ready(Ok(buffered));
            }

            let mut adapter = SyncReadAdapter {
                io: &mut self.tcp,
                cx,
            };
            match self.session.read_tls(&mut adapter) {
                Ok(0) => {
                    self.is_read_eof = true;
                    return Poll::Ready(Ok(Vec::new()));
                }
                Ok(_) => {
                    let io_state = self.session.process_new_packets()?;
                    let plaintext = self.process_new_packets(io_state)?;
                    if !plaintext.is_empty() {
                        return Poll::Ready(Ok(plaintext));
                    }
                    // TLS post-handshake and control records may produce no
                    // application plaintext. They are not EOF; continue until
                    // data, socket readiness, or the actual TCP end is seen.
                }
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Poll::Pending;
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }
}

impl<IO, S> AsyncRead for RealityVisionServerStream<IO, S>
where
    IO: AsyncStream,
    S: VisionSession + Unpin + Send,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            if drain_pending_read(&mut this.pending_read, buf) {
                return Poll::Ready(Ok(()));
            }

            match this.read_mode {
                ReadMode::Direct => {
                    return Pin::new(&mut this.tcp).poll_read(cx, buf);
                }
                ReadMode::Plain => {
                    let plaintext = match this.read_from_session_or_tcp(cx) {
                        Poll::Ready(Ok(v)) => v,
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => return Poll::Pending,
                    };
                    if plaintext.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    append_plaintext_to_read_buf(
                        &mut this.pending_read,
                        buf,
                        &plaintext,
                    );
                    return Poll::Ready(Ok(()));
                }
                ReadMode::Padding => {}
            }

            let plaintext = match this.read_from_session_or_tcp(cx) {
                Poll::Ready(Ok(v)) => v,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            if plaintext.is_empty() {
                return Poll::Ready(Ok(()));
            }

            this.handle_padded_read(&plaintext)?;
            // A REALITY plaintext chunk may contain only part of a Vision
            // frame. Returning Ready with an empty ReadBuf would signal EOF to
            // the relay and close a live TLS session. Keep polling until the
            // unpadder yields content, a mode transition exposes raw bytes,
            // the socket becomes pending, or a real TCP EOF is observed.
        }
    }
}

impl<IO, S> AsyncWrite for RealityVisionServerStream<IO, S>
where
    IO: AsyncStream,
    S: VisionSession + Unpin + Send,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        match this.write_mode {
            WriteMode::Direct => return Pin::new(&mut this.tcp).poll_write(cx, buf),
            WriteMode::Plain => {
                match this.flush_pending_write_padding(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
                let written = this.session.writer().write(buf)?;
                return this.poll_complete_padded_write(cx, written, false);
            }
            WriteMode::PendingDirect => {
                ready!(this.poll_complete_pending_direct(cx))?;
                return Pin::new(&mut this.tcp).poll_write(cx, buf);
            }
            WriteMode::Padding => {}
        }

        if let Err(err) = this.queue_vless_response_if_needed() {
            return Poll::Ready(Err(err));
        }
        match this.flush_pending_write_padding(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }

        let chunk = bounded_write_chunk(buf, MAX_WRITE_CONTENT_LEN);
        if chunk.is_empty() {
            return Poll::Ready(Ok(0));
        }

        this.tls_state.observe_downlink(chunk);
        if this.tls_state.is_tls && is_complete_tls_application_data(chunk) {
            // Match xray-core: only a supported inner TLS 1.3 session receives
            // Direct. TLS 1.2 and CCM_8 end padding but stay inside REALITY.
            if this.tls_state.enable_direct {
                debug!("VLESS Vision downlink queued Direct command");
                if let Err(error) = this.queue_padded_write(chunk, COMMAND_DIRECT) {
                    return Poll::Ready(Err(error));
                }
                this.poll_complete_padded_write(cx, chunk.len(), true)
            } else {
                debug!("VLESS Vision downlink queued End command");
                if let Err(error) = this.queue_padded_write(chunk, COMMAND_END) {
                    return Poll::Ready(Err(error));
                }
                this.write_mode = WriteMode::Plain;
                this.poll_complete_padded_write(cx, chunk.len(), false)
            }
        } else if this.tls_state.should_end_padding_for_compatibility() {
            debug!("VLESS Vision downlink ended padding by compatibility limit");
            if let Err(error) = this.queue_padded_write(chunk, COMMAND_END) {
                return Poll::Ready(Err(error));
            }
            this.write_mode = WriteMode::Plain;
            this.poll_complete_padded_write(cx, chunk.len(), false)
        } else {
            if let Err(error) = this.queue_padded_write(chunk, COMMAND_CONTINUE) {
                return Poll::Ready(Err(error));
            }
            this.poll_complete_padded_write(cx, chunk.len(), false)
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.write_mode {
            WriteMode::Direct => Pin::new(&mut this.tcp).poll_flush(cx),
            WriteMode::Plain => this.poll_flush_padding_mode(cx),
            WriteMode::PendingDirect => {
                ready!(this.poll_complete_pending_direct(cx))?;
                Pin::new(&mut this.tcp).poll_flush(cx)
            }
            WriteMode::Padding => this.poll_flush_padding_mode(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.write_mode {
            WriteMode::Padding | WriteMode::Plain => {
                ready!(this.flush_pending_write_padding(cx))?;
            }
            WriteMode::PendingDirect => {
                ready!(this.poll_complete_pending_direct(cx))?;
            }
            WriteMode::Direct => {}
        }
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

impl<IO, S> AsyncPing for RealityVisionServerStream<IO, S>
where
    IO: AsyncStream,
    S: VisionSession + Unpin + Send,
{
    fn supports_ping(&self) -> bool {
        self.tcp.supports_ping()
    }

    fn poll_write_ping(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().tcp).poll_write_ping(cx)
    }
}

impl<IO, S> AsyncStream for RealityVisionServerStream<IO, S>
where
    IO: AsyncStream,
    S: VisionSession + Unpin + Send,
{
    fn raw_tcp_relay_state(&self) -> RawTcpRelayState {
        match self.tcp.raw_tcp_relay_state() {
            RawTcpRelayState::Unavailable => RawTcpRelayState::Unavailable,
            RawTcpRelayState::Pending | RawTcpRelayState::Ready => {
                if self.read_mode == ReadMode::Direct
                    && self.write_mode == WriteMode::Direct
                    && self.pending_read.is_empty()
                    && self.pending_write.is_empty()
                    && !self.session.wants_write()
                {
                    RawTcpRelayState::Ready
                } else {
                    RawTcpRelayState::Pending
                }
            }
        }
    }

    #[cfg(unix)]
    fn raw_tcp_fd(&self) -> Option<std::os::fd::RawFd> {
        (self.raw_tcp_relay_state() == RawTcpRelayState::Ready)
            .then(|| self.tcp.raw_tcp_fd())
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FrameSink;
    impl VisionSession for FrameSink {
        type Reader<'a> = io::Empty;
        type Writer<'a> = io::Sink;
        fn read_tls(&mut self, _: &mut dyn io::Read) -> io::Result<usize> {
            unreachable!()
        }
        fn process_new_packets(&mut self) -> io::Result<VisionIoState> {
            unreachable!()
        }
        fn reader(&mut self) -> Self::Reader<'_> {
            io::empty()
        }
        fn writer(&mut self) -> Self::Writer<'_> {
            io::sink()
        }
        fn write_tls(&mut self, _: &mut dyn io::Write) -> io::Result<usize> {
            unreachable!()
        }
        fn wants_write(&self) -> bool {
            false
        }
    }

    #[test]
    fn fragmented_downlink_uses_uplink_tls_state_for_testseed() {
        use super::super::{Padding, vision_pad::pad_with_uuid_and_command};
        use crate::async_stream::test_support::duplex;
        let uuid = [11; 16];
        for (uplink, expected) in [(&[0x16, 3, 3, 0, 1, 1], 97u16), (b"abcdef", 0)] {
            let initial =
                pad_with_uuid_and_command(uplink, &uuid, COMMAND_CONTINUE, false)
                    .unwrap();
            let (_, server) = duplex(256);
            let mut stream =
                RealityVisionServerStream::new(server, FrameSink, uuid, &initial)
                    .unwrap()
                    .with_padding(Padding([100, 1, 100, 1]));
            for fragment in [&[0x16, 3, 3], &[0, 8, 2]] {
                stream.tls_state.observe_downlink(fragment);
                let start = if stream.first_write { 16 } else { 0 };
                stream
                    .queue_padded_write(fragment, COMMAND_CONTINUE)
                    .unwrap();
                let bytes = &stream.pending_write;
                assert_eq!(
                    u16::from_be_bytes([bytes[start + 3], bytes[start + 4]]),
                    expected
                );
                stream.pending_write.clear();
            }
        }
    }
}
