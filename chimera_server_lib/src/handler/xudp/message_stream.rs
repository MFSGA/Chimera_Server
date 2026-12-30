use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, WriteHalf, split},
    sync::mpsc,
    task::JoinHandle,
};

use crate::{
    address::NetLocation,
    async_stream::{
        AsyncFlushMessage, AsyncPing, AsyncReadSessionMessage,
        AsyncSessionMessageStream, AsyncShutdownMessage, AsyncStream,
        AsyncWriteSessionMessage, SessionMessage,
    },
};

use super::frame::{FrameMetadata, FrameOption, SessionStatus, TargetNetwork};

const READ_CHUNK_SIZE: usize = 8192;
const MAX_FRAME_SIZE: usize = 2 + 512 + 2 + u16::MAX as usize;
const CHANNEL_CAPACITY: usize = 16;
const MAX_CONSECUTIVE_CONTROL_FRAMES: usize = 1024;

type IncomingResult = std::io::Result<BytesMut>;

pub(crate) struct XudpMessageStream {
    receiver: mpsc::Receiver<IncomingResult>,
    // Decode only on delivery. A local END must invalidate even those
    // KEEP frames that were read ahead from the physical stream.
    buffer: BytesMut,
    sessions: HashMap<u16, XudpSessionState>,
    allow_tcp: bool,
    consecutive_control_frames: usize,
    writer: WriteHalf<Box<dyn AsyncStream>>,
    pending_write: BytesMut,
    pending_write_offset: usize,
    write_prefix: Option<Vec<u8>>,
    pending_end_reply: Option<(u16, bool)>,
    reader_task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for XudpMessageStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("XudpMessageStream")
            .field("pending_write_len", &self.pending_write.len())
            .field("pending_write_offset", &self.pending_write_offset)
            .field(
                "write_prefix_len",
                &self.write_prefix.as_ref().map_or(0, Vec::len),
            )
            .finish_non_exhaustive()
    }
}

impl XudpMessageStream {
    #[cfg(any(test, feature = "vmess"))]
    pub(crate) fn new(stream: Box<dyn AsyncStream>) -> Self {
        Self::with_write_prefix(stream, Vec::new())
    }

    pub(crate) fn with_write_prefix(
        stream: Box<dyn AsyncStream>,
        write_prefix: Vec<u8>,
    ) -> Self {
        let (reader, writer) = split(stream);
        let (sender, receiver) = mpsc::channel(CHANNEL_CAPACITY);
        let reader_task = tokio::spawn(run_reader(reader, sender));
        Self {
            receiver,
            buffer: BytesMut::new(),
            sessions: HashMap::new(),
            allow_tcp: false,
            consecutive_control_frames: 0,
            writer,
            pending_write: BytesMut::new(),
            pending_write_offset: 0,
            write_prefix: (!write_prefix.is_empty()).then_some(write_prefix),
            pending_end_reply: None,
            reader_task: Some(reader_task),
        }
    }

    /// Only a non-Vision VLESS account may negotiate TCP children.
    #[cfg(feature = "vless")]
    pub(crate) fn allow_tcp(mut self, allowed: bool) -> Self {
        self.allow_tcp = allowed;
        self
    }

    fn poll_reader_task_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let finished = match self.reader_task.as_mut() {
            Some(task) => {
                task.abort();
                std::future::Future::poll(Pin::new(task), cx).is_ready()
            }
            None => true,
        };
        if finished {
            self.reader_task = None;
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn poll_pending_write(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        while self.pending_write_offset < self.pending_write.len() {
            match Pin::new(&mut self.writer)
                .poll_write(cx, &self.pending_write[self.pending_write_offset..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "XUDP stream closed while writing a frame",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.pending_write_offset += written;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }

        self.pending_write.clear();
        self.pending_write_offset = 0;
        Poll::Ready(Ok(()))
    }

    // Reading an unknown KEEP may have partially written an END when another
    // child wins select!. Complete it before accepting that child's data.
    fn drain_read_reply(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pending_end_reply.is_some() {
            std::task::ready!(self.poll_pending_end_reply(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
        session_id: u16,
        payload: &[u8],
        source: Option<&SocketAddr>,
    ) -> Poll<std::io::Result<()>> {
        let this = self;
        std::task::ready!(this.drain_read_reply(cx))?;
        if this.pending_write.is_empty() {
            if payload.len() > u16::MAX as usize {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "XUDP payload exceeds 65535 bytes",
                )));
            }
            if let Some(prefix) = this.write_prefix.take() {
                this.pending_write.extend_from_slice(&prefix);
            }
            let metadata = FrameMetadata {
                session_id,
                status: SessionStatus::Keep,
                option: FrameOption::default().with_data(),
                target: source
                    .map(|addr| NetLocation::from_ip_addr(addr.ip(), addr.port())),
                network: source.map(|_| TargetNetwork::Udp),
                global_id: None,
            };
            metadata.encode(&mut this.pending_write)?;
            this.pending_write.put_u16(payload.len() as u16);
            this.pending_write.extend_from_slice(payload);
            this.pending_write_offset = 0;
        }
        this.poll_pending_write(cx)
    }

    fn poll_pending_end_reply(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<Option<SessionMessage>>> {
        let Some((session_id, queued)) = self.pending_end_reply else {
            return Poll::Ready(Ok(None));
        };

        if !queued {
            match self.poll_pending_write(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            if let Some(prefix) = self.write_prefix.take() {
                self.pending_write.extend_from_slice(&prefix);
            }
            FrameMetadata {
                session_id,
                status: SessionStatus::End,
                option: FrameOption::default(),
                target: None,
                network: None,
                global_id: None,
            }
            .encode(&mut self.pending_write)?;
            self.pending_write_offset = 0;
            self.pending_end_reply = Some((session_id, true));
        }

        match self.poll_pending_write(cx) {
            Poll::Ready(Ok(())) => {
                std::task::ready!(Pin::new(&mut self.writer).poll_flush(cx))?;
                self.pending_end_reply = None;
                Poll::Ready(Ok(Some(SessionMessage::End { session_id })))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for XudpMessageStream {
    fn drop(&mut self) {
        if let Some(task) = self.reader_task.as_ref() {
            task.abort();
        }
    }
}

impl AsyncReadSessionMessage for XudpMessageStream {
    fn poll_read_session_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<SessionMessage>> {
        let this = self.get_mut();
        match this.poll_pending_end_reply(cx) {
            Poll::Ready(Ok(Some(message))) => return Poll::Ready(Ok(message)),
            Poll::Ready(Ok(None)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        loop {
            match decode_carrier_frame(
                &mut this.buffer,
                &mut this.sessions,
                &mut this.consecutive_control_frames,
                this.allow_tcp,
            )? {
                #[cfg(feature = "vless")]
                Some(DecodedFrame::Tcp {
                    session_id,
                    target,
                    payload,
                }) => {
                    return Poll::Ready(Ok(SessionMessage::Tcp {
                        session_id,
                        target,
                        payload,
                    }));
                }
                Some(DecodedFrame::Data {
                    session_id,
                    payload,
                    target,
                    global_id,
                    is_new,
                }) => {
                    return Poll::Ready(Ok(SessionMessage::Data {
                        session_id,
                        payload: payload.to_vec(),
                        target,
                        global_id,
                        is_new,
                    }));
                }
                Some(DecodedFrame::End { session_id, reply }) => {
                    if reply {
                        this.pending_end_reply = Some((session_id, false));
                        return this.poll_pending_end_reply(cx).map(|result| result.map(|msg|
                            msg.expect("pending XUDP End reply disappeared before completion")
                        ));
                    }
                    return Poll::Ready(Ok(SessionMessage::End { session_id }));
                }
                None if this.buffer.len() >= MAX_FRAME_SIZE => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "XUDP frame exceeds maximum size",
                    )));
                }
                None => {}
            }
            match std::task::ready!(this.receiver.poll_recv(cx)) {
                Some(Ok(bytes)) if this.buffer.is_empty() => this.buffer = bytes,
                Some(Ok(bytes)) => this.buffer.extend_from_slice(&bytes),
                Some(Err(error)) => return Poll::Ready(Err(error)),
                None => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "XUDP reader stopped",
                    )));
                }
            }
        }
    }
}

impl AsyncWriteSessionMessage for XudpMessageStream {
    fn poll_write_session_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        session_id: u16,
        payload: &[u8],
        source: &SocketAddr,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut()
            .poll_data(cx, session_id, payload, Some(source))
    }

    #[cfg(feature = "vless")]
    fn poll_write_tcp_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        session_id: u16,
        payload: &[u8],
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().poll_data(cx, session_id, payload, None)
    }

    fn poll_write_session_end(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        session_id: u16,
        has_error: bool,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.drain_read_reply(cx))?;
        if this.pending_write.is_empty() {
            this.sessions.remove(&session_id);
            if let Some(prefix) = this.write_prefix.take() {
                this.pending_write.extend_from_slice(&prefix);
            }
            let option = if has_error {
                FrameOption::default().with_error()
            } else {
                FrameOption::default()
            };
            FrameMetadata {
                session_id,
                status: SessionStatus::End,
                option,
                target: None,
                network: None,
                global_id: None,
            }
            .encode(&mut this.pending_write)?;
            this.pending_write_offset = 0;
        }
        this.poll_pending_write(cx)
    }
}

impl AsyncFlushMessage for XudpMessageStream {
    fn poll_flush_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_pending_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.writer).poll_flush(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncShutdownMessage for XudpMessageStream {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.poll_reader_task_shutdown(cx).is_pending() {
            return Poll::Pending;
        }
        match this.poll_pending_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.writer).poll_shutdown(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncPing for XudpMessageStream {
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

impl AsyncSessionMessageStream for XudpMessageStream {}

async fn run_reader<R>(mut reader: R, sender: mpsc::Sender<IncomingResult>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        let mut buffer = BytesMut::with_capacity(READ_CHUNK_SIZE);
        let result = match reader.read_buf(&mut buffer).await {
            Ok(0) => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "XUDP stream closed",
            )),
            Ok(_) => Ok(buffer),
            Err(error) => Err(error),
        };
        let finished = result.is_err();
        if sender.send(result).await.is_err() || finished {
            return;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XudpSessionState {
    network: TargetNetwork,
    target: NetLocation,
    global_id: Option<[u8; 8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DecodedFrame {
    #[cfg(feature = "vless")]
    Tcp {
        session_id: u16,
        target: Option<NetLocation>,
        payload: bytes::Bytes,
    },
    Data {
        session_id: u16,
        payload: BytesMut,
        target: NetLocation,
        global_id: Option<[u8; 8]>,
        is_new: bool,
    },
    End {
        session_id: u16,
        reply: bool,
    },
}

#[cfg(test)]
fn decode_frame(
    input: &mut BytesMut,
    sessions: &mut HashMap<u16, XudpSessionState>,
) -> std::io::Result<Option<DecodedFrame>> {
    let mut consecutive_control_frames = 0usize;
    decode_frame_with_control_count(input, sessions, &mut consecutive_control_frames)
}

#[cfg(test)]
fn decode_frame_with_control_count(
    input: &mut BytesMut,
    sessions: &mut HashMap<u16, XudpSessionState>,
    consecutive_control_frames: &mut usize,
) -> std::io::Result<Option<DecodedFrame>> {
    decode_carrier_frame(input, sessions, consecutive_control_frames, false)
}

fn decode_carrier_frame(
    input: &mut BytesMut,
    sessions: &mut HashMap<u16, XudpSessionState>,
    consecutive_control_frames: &mut usize,
    allow_tcp: bool,
) -> std::io::Result<Option<DecodedFrame>> {
    loop {
        if input.len() < 2 {
            return Ok(None);
        }
        let metadata_length = u16::from_be_bytes([input[0], input[1]]) as usize;
        if metadata_length > 512 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("XUDP metadata exceeds 512 bytes: {metadata_length}"),
            ));
        }
        if metadata_length < 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("XUDP metadata is too short: {metadata_length}"),
            ));
        }
        let metadata_end = 2 + metadata_length;
        if input.len() < metadata_end {
            return Ok(None);
        }
        let option = FrameOption::from(input[5]);
        let frame_end = if option.has_data() {
            if input.len() < metadata_end + 2 {
                return Ok(None);
            }
            let payload_length =
                u16::from_be_bytes([input[metadata_end], input[metadata_end + 1]])
                    as usize;
            let frame_end = metadata_end + 2 + payload_length;
            if input.len() < frame_end {
                return Ok(None);
            }
            frame_end
        } else {
            metadata_end
        };

        let mut complete = input.split_to(frame_end);
        let metadata = FrameMetadata::decode(&mut complete)?.ok_or_else(|| {
            std::io::Error::other("complete XUDP metadata missing")
        })?;
        if metadata.option.has_error() {
            sessions.remove(&metadata.session_id);
            *consecutive_control_frames = 0;
            return Ok(Some(DecodedFrame::End {
                session_id: metadata.session_id,
                reply: false,
            }));
        }
        let id = metadata.session_id;
        if metadata.status == SessionStatus::New
            && allow_tcp
            && sessions.len() >= 1024
            && !sessions.contains_key(&id)
        {
            return Ok(Some(DecodedFrame::End {
                session_id: id,
                reply: true,
            }));
        }
        #[cfg(feature = "vless")]
        if allow_tcp {
            let was_tcp = sessions
                .get(&id)
                .is_some_and(|s| s.network == TargetNetwork::Tcp);
            let open_tcp = metadata.status == SessionStatus::New
                && metadata.network == Some(TargetNetwork::Tcp);
            let keep_tcp = metadata.status == SessionStatus::Keep && was_tcp;
            if open_tcp
                || (keep_tcp && metadata.option.has_data() && complete.len() > 2)
            {
                let target = if open_tcp {
                    let target = metadata.target.ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "missing Mux TCP target",
                        )
                    })?;
                    sessions.insert(
                        id,
                        XudpSessionState {
                            network: TargetNetwork::Tcp,
                            target: target.clone(),
                            global_id: None,
                        },
                    );
                    Some(target)
                } else {
                    None
                };
                let payload = if metadata.option.has_data() {
                    complete.advance(2);
                    complete.freeze()
                } else {
                    bytes::Bytes::new()
                };
                *consecutive_control_frames = 0;
                return Ok(Some(DecodedFrame::Tcp {
                    session_id: id,
                    target,
                    payload,
                }));
            }
            if metadata.status == SessionStatus::New && was_tcp {
                sessions.remove(&id);
                // A metadata-only UDP NEW also retires the previous TCP child.
                if !metadata.option.has_data() || complete.len() == 2 {
                    if let Some(target) = metadata.target {
                        sessions.insert(
                            id,
                            XudpSessionState {
                                network: TargetNetwork::Udp,
                                target,
                                global_id: normalize_global_id(metadata.global_id),
                            },
                        );
                    }
                    return Ok(Some(DecodedFrame::End {
                        session_id: id,
                        reply: false,
                    }));
                }
            }
        }
        if metadata.network == Some(TargetNetwork::Tcp) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "TCP destinations over XUDP are not supported",
            ));
        }

        let global_id = normalize_global_id(metadata.global_id);
        let existing_global_id = sessions
            .get(&metadata.session_id)
            .map(|session| session.global_id);
        let session_known = existing_global_id.is_some();
        match metadata.status {
            SessionStatus::New => {
                if let Some(existing_global_id) = existing_global_id
                    && (global_id.is_none() || existing_global_id != global_id)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "duplicate XUDP session ID: {}",
                            metadata.session_id
                        ),
                    ));
                }
                if let Some(target) = metadata.target.clone() {
                    sessions.insert(
                        metadata.session_id,
                        XudpSessionState {
                            target,
                            global_id,
                            network: TargetNetwork::Udp,
                        },
                    );
                }
            }
            SessionStatus::Keep if session_known => {
                if let Some(target) = metadata.target.as_ref()
                    && let Some(session) = sessions.get_mut(&metadata.session_id)
                    && session.target != *target
                {
                    session.target = target.clone();
                }
            }
            SessionStatus::Keep | SessionStatus::End | SessionStatus::KeepAlive => {}
        }

        if metadata.status == SessionStatus::End {
            sessions.remove(&metadata.session_id);
            *consecutive_control_frames = 0;
            return Ok(Some(DecodedFrame::End {
                session_id: metadata.session_id,
                reply: false,
            }));
        }
        if metadata.status == SessionStatus::KeepAlive || !metadata.option.has_data()
        {
            *consecutive_control_frames += 1;
        } else {
            let payload_length = complete.get_u16() as usize;
            let payload = complete.split_to(payload_length);
            if payload.is_empty() {
                *consecutive_control_frames += 1;
            } else if metadata.status == SessionStatus::Keep && !session_known {
                *consecutive_control_frames = 0;
                return Ok(Some(DecodedFrame::End {
                    session_id: metadata.session_id,
                    reply: true,
                }));
            } else {
                let session = sessions.get(&metadata.session_id);
                let target = metadata
                    .target
                    .or_else(|| session.map(|session| session.target.clone()))
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unknown XUDP session: {}", metadata.session_id),
                        )
                    })?;
                let global_id = session.and_then(|session| session.global_id);
                *consecutive_control_frames = 0;
                return Ok(Some(DecodedFrame::Data {
                    session_id: metadata.session_id,
                    payload,
                    target,
                    global_id,
                    is_new: metadata.status == SessionStatus::New,
                }));
            }
        }

        if *consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "XUDP contains more than {MAX_CONSECUTIVE_CONTROL_FRAMES} consecutive control frames"
                ),
            ));
        }
    }
}

fn normalize_global_id(global_id: Option<[u8; 8]>) -> Option<[u8; 8]> {
    global_id.filter(|global_id| *global_id != [0; 8])
}

#[cfg(test)]
mod tests;
