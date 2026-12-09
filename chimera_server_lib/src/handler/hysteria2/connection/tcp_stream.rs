use super::*;

const HY2_QUIC_TO_TCP_COPY_BUFFER_SIZE: usize = 128 * 1024;
const HY2_TCP_TO_QUIC_COPY_BUFFER_SIZE: usize = 32 * 1024;
const HY2_OWNED_CHUNK_BATCH_SIZE: usize = HY2_QUIC_TO_TCP_COPY_BUFFER_SIZE;
const HY2_OWNED_CHUNK_BATCH_COUNT: usize = 16;

pub(super) async fn drive_tcp_streams(
    h3_conn: &mut h3::server::Connection<h3_quinn::Connection, Bytes>,
    resolver: Arc<dyn Resolver>,
    auth_ctx: &AuthContext,
    inbound_tag: Arc<String>,
    peer_addr: SocketAddr,
    runtime: DataPlaneRuntime,
) -> std::io::Result<()> {
    let mut stream_tasks = JoinSet::new();
    let result = loop {
        let stream = tokio::select! {
            accepted = next_hysteria_stream(h3_conn) => {
                match accepted {
                    Ok(stream) => stream,
                    Err(err) if err.is_h3_no_error() => break Ok(()),
                    Err(err) => break Err(map_h3_error(err)),
                }
            }
            completed = stream_tasks.join_next(), if !stream_tasks.is_empty() => {
                if let Some(Err(err)) = completed {
                    warn!("hysteria2 tcp stream task ended unexpectedly: {err}");
                }
                continue;
            }
        };
        let resolver = resolver.clone();
        let auth_ctx = auth_ctx.clone();
        let inbound_tag = inbound_tag.clone();
        let runtime = runtime.clone();
        stream_tasks.spawn(async move {
            if let Err(err) = handle_tcp_stream(
                H3RawStream::new(stream),
                resolver,
                auth_ctx,
                inbound_tag,
                peer_addr,
                runtime,
            )
            .await
            {
                debug!("hysteria2 tcp stream ended with error: {}", err);
            }
        });
    };

    abort_and_drain_hysteria_stream_tasks(&mut stream_tasks).await;
    result
}

pub(super) async fn abort_and_drain_hysteria_stream_tasks(
    stream_tasks: &mut JoinSet<()>,
) {
    stream_tasks.abort_all();
    while let Some(result) = stream_tasks.join_next().await {
        if let Err(err) = result
            && !err.is_cancelled()
        {
            warn!("hysteria2 tcp stream task failed during cleanup: {err}");
        }
    }
}

pub(super) async fn next_hysteria_stream(
    h3_conn: &mut h3::server::Connection<h3_quinn::Connection, Bytes>,
) -> Result<BidiStream<Bytes>, h3::error::ConnectionError> {
    poll_fn(|cx| poll_hysteria_stream(h3_conn, cx)).await
}

pub(super) fn poll_hysteria_stream(
    h3_conn: &mut h3::server::Connection<h3_quinn::Connection, Bytes>,
    cx: &mut Context<'_>,
) -> Poll<Result<BidiStream<Bytes>, h3::error::ConnectionError>> {
    loop {
        match h3_conn.inner.poll_control(cx) {
            Poll::Ready(Ok(_)) => continue,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => break,
        }
    }
    h3_conn.inner.poll_accept_bi(cx)
}

pub(super) async fn handle_tcp_stream(
    mut stream: H3RawStream,
    resolver: Arc<dyn Resolver>,
    auth_ctx: AuthContext,
    inbound_tag: Arc<String>,
    peer_addr: SocketAddr,
    runtime: DataPlaneRuntime,
) -> std::io::Result<()> {
    let tcp_request_timeout = configured_tcp_request_timeout(
        auth_ctx.xray_compat,
        auth_ctx.client.level,
        &runtime.traffic_policy(),
    );
    let request = match read_tcp_request(
        &mut stream,
        tcp_request_timeout,
        auth_ctx.xray_compat,
    )
    .await
    {
        Ok(request) => request,
        Err(err) => {
            let _ = stream.shutdown().await;
            return Err(err);
        }
    };
    send_tcp_response(&mut stream, TCP_SUCCESS_STATUS, "", auth_ctx.xray_compat)
        .await?;

    let context_identity = auth_ctx
        .client
        .email
        .clone()
        .unwrap_or(auth_ctx.client.password.clone());
    let policy_identities = vec![auth_ctx.client.password.clone()];
    let connection = match tokio::time::timeout(
        TCP_CONNECT_TIMEOUT,
        connect_tcp_outbound_with_vless_route(
            &resolver,
            &request.target,
            &runtime,
            inbound_tag.as_str(),
            &context_identity,
            peer_addr,
            InboundRoutingMetadata {
                vless_route: auth_ctx.vless_route,
                inbound_protocol: Some("hysteria2".to_string()),
                policy_identities,
                ..InboundRoutingMetadata::default()
            },
        ),
    )
    .await
    {
        Ok(Ok(Some(connection))) => connection,
        Ok(Ok(None)) => {
            let _ = stream.shutdown().await;
            return Ok(());
        }
        Ok(Err(err)) => {
            warn!("failed to connect to {}: {}", request.target, err);
            let _ = stream.shutdown().await;
            return Err(err);
        }
        Err(_) => {
            let _ = stream.shutdown().await;
            return Err(Error::new(
                ErrorKind::TimedOut,
                format!("client setup to {} timed out", request.target),
            ));
        }
    };

    let mut context = hysteria2_traffic_context(
        &auth_ctx.client,
        inbound_tag.as_str(),
        peer_addr,
        &runtime.traffic_policy(),
    );
    if let Some(tag) = connection.outbound_tag {
        context = context.with_outbound_tag(tag);
    }

    proxy_tcp(stream, connection.stream, context).await
}

pub(super) struct TcpRequest {
    pub(super) target: NetLocation,
}

pub(super) fn configured_tcp_request_timeout(
    xray_compat: bool,
    level: u32,
    traffic_policy: &TrafficPolicyRuntime,
) -> Option<Duration> {
    xray_compat.then(|| traffic_policy.xray_handshake_timeout_for_level(level))
}

pub(super) async fn read_tcp_request<S>(
    stream: &mut S,
    timeout: Option<Duration>,
    xray_compat: bool,
) -> std::io::Result<TcpRequest>
where
    S: AsyncRead + Unpin,
{
    match timeout {
        Some(timeout) => {
            tokio::time::timeout(timeout, TcpRequest::read(stream, xray_compat))
                .await
                .map_err(|_| {
                    Error::new(
                        ErrorKind::TimedOut,
                        "hysteria2 TCP request header timed out",
                    )
                })?
        }
        None => TcpRequest::read(stream, xray_compat).await,
    }
}

impl TcpRequest {
    pub(super) async fn read<S>(
        stream: &mut S,
        xray_compat: bool,
    ) -> std::io::Result<Self>
    where
        S: AsyncRead + Unpin,
    {
        let request_id = read_varint(stream).await?;
        if request_id != TCP_REQUEST_ID {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("unexpected hysteria2 request type: {:#x}", request_id),
            ));
        }

        let address_len = read_varint(stream).await?;
        if address_len > MAX_ADDRESS_LEN as u64 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "request address too long",
            ));
        }
        let address_len = address_len as usize;
        let mut address_bytes = vec![0; address_len];
        stream
            .read_exact(&mut address_bytes)
            .await
            .map_err(Error::other)?;
        let target = if xray_compat {
            None
        } else {
            Some(parse_tcp_request_target(address_bytes.as_slice())?)
        };

        let padding_len =
            validate_tcp_request_padding_len(read_varint(stream).await?)?;
        skip_padding(stream, padding_len).await?;

        let target = match target {
            Some(target) => target,
            None => parse_tcp_request_target(address_bytes.as_slice())?,
        };
        Ok(Self { target })
    }
}

pub(super) async fn proxy_tcp(
    quic_stream: H3RawStream,
    tcp_stream: Box<dyn crate::async_stream::AsyncStream>,
    context: TrafficContext,
) -> std::io::Result<()> {
    let _connection_guard = register_connection(Some(&context));
    let (mut quic_reader, mut quic_writer) = quic_stream.into_relay_parts();
    let (tcp_reader, mut tcp_writer) = tokio::io::split(tcp_stream);
    let mut tcp_reader = MeteredStream::new(
        tcp_reader,
        Some(context.clone()),
        TrafficDirection::Download,
    );

    let result = tokio::try_join!(
        copy_owned_chunks(&mut quic_reader, &mut tcp_writer, Some(&context)),
        copy_tcp_to_h3(&mut tcp_reader, &mut quic_writer),
    );
    match result {
        Ok((client_to_server, server_to_client)) => {
            debug!(
                "hysteria2 tcp stream forwarded {} bytes client->server and {} bytes server->client",
                client_to_server, server_to_client
            );
            Ok(())
        }
        Err(err) => Err(err),
    }
}

trait OwnedChunkReader {
    fn poll_read_chunk(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<Option<Bytes>>>;
}

enum OwnedChunkPoll {
    Chunk(Bytes),
    Pending,
    Eof,
}

async fn copy_owned_chunks<R, W>(
    reader: &mut R,
    writer: &mut W,
    traffic_context: Option<&TrafficContext>,
) -> std::io::Result<u64>
where
    R: OwnedChunkReader + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut chunks =
        std::collections::VecDeque::with_capacity(HY2_OWNED_CHUNK_BATCH_COUNT);
    let mut batch_bytes = 0usize;
    let mut pending_chunk = None;
    let mut pending_error = None;
    let mut eof = false;
    let mut copied = 0u64;

    loop {
        while chunks.len() < HY2_OWNED_CHUNK_BATCH_COUNT
            && batch_bytes < HY2_OWNED_CHUNK_BATCH_SIZE
            && !eof
            && pending_error.is_none()
        {
            let next = if let Some(chunk) = pending_chunk.take() {
                Ok(OwnedChunkPoll::Chunk(chunk))
            } else {
                poll_fn(|cx| match reader.poll_read_chunk(cx) {
                    Poll::Ready(Ok(Some(chunk))) => {
                        Poll::Ready(Ok(OwnedChunkPoll::Chunk(chunk)))
                    }
                    Poll::Ready(Ok(None)) => Poll::Ready(Ok(OwnedChunkPoll::Eof)),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    Poll::Pending if chunks.is_empty() => Poll::Pending,
                    Poll::Pending => Poll::Ready(Ok(OwnedChunkPoll::Pending)),
                })
                .await
            };

            match next {
                Ok(OwnedChunkPoll::Chunk(chunk)) if chunk.is_empty() => continue,
                Ok(OwnedChunkPoll::Chunk(mut chunk)) => {
                    let chunk_len = chunk.len();
                    let available = HY2_OWNED_CHUNK_BATCH_SIZE - batch_bytes;
                    if chunk_len > available {
                        pending_chunk = Some(chunk.split_off(available));
                    }
                    let queued_len = chunk.len();
                    record_transfer_ref(traffic_context, queued_len as u64, 0);
                    batch_bytes += queued_len;
                    chunks.push_back(chunk);
                }
                Ok(OwnedChunkPoll::Pending) => break,
                Ok(OwnedChunkPoll::Eof) => {
                    eof = true;
                    break;
                }
                Err(err) => {
                    pending_error = Some(err);
                    break;
                }
            }
        }

        if !chunks.is_empty() {
            let written = {
                let mut slices = [IoSlice::new(&[]); HY2_OWNED_CHUNK_BATCH_COUNT];
                for (slice, chunk) in slices.iter_mut().zip(&chunks) {
                    *slice = IoSlice::new(chunk);
                }
                writer.write_vectored(&slices[..chunks.len()]).await?
            };
            if written == 0 {
                return Err(Error::new(
                    ErrorKind::WriteZero,
                    "failed to write Hysteria2 payload to outbound stream",
                ));
            }

            let mut remaining = written;
            while remaining > 0 {
                let front = chunks
                    .front_mut()
                    .expect("written bytes must belong to a queued chunk");
                if remaining >= front.len() {
                    remaining -= front.len();
                    chunks.pop_front();
                } else {
                    front.advance(remaining);
                    remaining = 0;
                }
            }
            batch_bytes -= written;
            copied += written as u64;
            continue;
        }

        if let Some(err) = pending_error.take() {
            return Err(err);
        }
        if eof {
            writer.shutdown().await?;
            return Ok(copied);
        }
    }
}

async fn copy_tcp_to_h3<R, W>(reader: &mut R, writer: &mut W) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; HY2_TCP_TO_QUIC_COPY_BUFFER_SIZE];
    let mut copied = 0u64;
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            writer.shutdown().await?;
            return Ok(copied);
        }
        writer.write_all(&buffer[..read]).await?;
        copied += read as u64;
    }
}

pub(super) struct H3RawStream {
    stream: BidiStream<Bytes>,
    read_buffer: Bytes,
    eof: bool,
    pending_read_error: Option<Error>,
}

impl H3RawStream {
    fn new(stream: BidiStream<Bytes>) -> Self {
        Self {
            stream,
            read_buffer: Bytes::new(),
            eof: false,
            pending_read_error: None,
        }
    }

    fn into_relay_parts(self) -> (H3OwnedChunkReader, H3SendStreamWriter) {
        let (send_stream, recv_stream) =
            <BidiStream<Bytes> as H3BidiStream<Bytes>>::split(self.stream);
        (
            H3OwnedChunkReader {
                stream: recv_stream,
                read_buffer: self.read_buffer,
                eof: self.eof,
                pending_read_error: self.pending_read_error,
            },
            H3SendStreamWriter {
                stream: send_stream,
            },
        )
    }
}

struct H3OwnedChunkReader {
    stream: h3_quinn::RecvStream,
    read_buffer: Bytes,
    eof: bool,
    pending_read_error: Option<Error>,
}

impl OwnedChunkReader for H3OwnedChunkReader {
    fn poll_read_chunk(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<Option<Bytes>>> {
        if let Some(err) = self.pending_read_error.take() {
            return Poll::Ready(Err(err));
        }
        if self.eof {
            return Poll::Ready(Ok(None));
        }
        if !self.read_buffer.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::replace(
                &mut self.read_buffer,
                Bytes::new(),
            ))));
        }

        match H3RecvStream::poll_data(&mut self.stream, cx) {
            Poll::Ready(Ok(Some(data))) => Poll::Ready(Ok(Some(data))),
            Poll::Ready(Ok(None)) => {
                self.eof = true;
                Poll::Ready(Ok(None))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(Error::other(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct H3SendStreamWriter {
    stream: h3_quinn::SendStream<Bytes>,
}

impl AsyncWrite for H3SendStreamWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let mut data = buf;
        match SendStreamUnframed::poll_send(&mut this.stream, cx, &mut data) {
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(Error::other(err))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match H3SendStream::poll_finish(&mut self.get_mut().stream, cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(Error::other(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for H3RawStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let H3RawStream {
            stream,
            read_buffer,
            eof,
            pending_read_error,
        } = this;
        poll_read_quic_chunks(read_buffer, eof, pending_read_error, cx, buf, |cx| {
            match H3RecvStream::poll_data(stream, cx) {
                Poll::Ready(Ok(data)) => Poll::Ready(Ok(data)),
                Poll::Ready(Err(err)) => Poll::Ready(Err(Error::other(err))),
                Poll::Pending => Poll::Pending,
            }
        })
    }
}

fn poll_read_quic_chunks<F>(
    read_buffer: &mut Bytes,
    eof: &mut bool,
    pending_read_error: &mut Option<Error>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
    mut poll_data: F,
) -> Poll<std::io::Result<()>>
where
    F: FnMut(&mut Context<'_>) -> Poll<std::io::Result<Option<Bytes>>>,
{
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    if let Some(err) = pending_read_error.take() {
        return Poll::Ready(Err(err));
    }
    if *eof {
        return Poll::Ready(Ok(()));
    }

    let filled_before = buf.filled().len();
    loop {
        if !read_buffer.is_empty() {
            let len = read_buffer.len().min(buf.remaining());
            // Copy directly from the current view. `split_to` creates a
            // temporary `Bytes` handle (and may touch its refcount) even
            // though Tokio's ReadBuf always copies these bytes immediately.
            buf.put_slice(&read_buffer[..len]);
            read_buffer.advance(len);
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        match poll_data(cx) {
            Poll::Ready(Ok(Some(data))) => *read_buffer = data,
            Poll::Ready(Ok(None)) => {
                *eof = true;
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(err)) => {
                if buf.filled().len() != filled_before {
                    *pending_read_error = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }
            Poll::Pending => {
                return if buf.filled().len() != filled_before {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                };
            }
        }
    }
}

impl AsyncWrite for H3RawStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let mut data = buf;
        match SendStreamUnframed::poll_send(&mut this.stream, cx, &mut data) {
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(Error::other(err))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match H3SendStream::poll_finish(&mut self.get_mut().stream, cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(Error::other(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(super) fn parse_tcp_request_target(
    address_bytes: &[u8],
) -> std::io::Result<NetLocation> {
    let address = std::str::from_utf8(address_bytes)
        .map_err(|err| Error::new(ErrorKind::InvalidData, err))?;
    NetLocation::from_str(address, None)
}

pub(super) async fn read_varint<S>(stream: &mut S) -> std::io::Result<u64>
where
    S: AsyncRead + Unpin,
{
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await.map_err(Error::other)?;
    let prefix = first[0] >> 6;
    let mut value = (first[0] & 0x3f) as u64;
    if prefix > 3 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("invalid hysteria2 varint prefix: {prefix}"),
        ));
    }
    let remaining: usize = match prefix {
        0 => 0,
        1 => 1,
        2 => 3,
        3 => 7,
        _ => unreachable!(),
    };

    if remaining > 0 {
        let mut buf = [0u8; 8];
        stream
            .read_exact(&mut buf[..remaining])
            .await
            .map_err(Error::other)?;
        for &byte in &buf[..remaining] {
            value = (value << 8) | u64::from(byte);
        }
    }

    Ok(value)
}

pub(super) fn validate_tcp_request_padding_len(
    padding_len: u64,
) -> std::io::Result<usize> {
    if padding_len > MAX_TCP_REQUEST_PADDING_LEN {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "padding length too large",
        ));
    }
    usize::try_from(padding_len)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "padding length too large"))
}

pub(super) async fn skip_padding<S>(
    stream: &mut S,
    mut len: usize,
) -> std::io::Result<()>
where
    S: AsyncRead + Unpin,
{
    if len == 0 {
        return Ok(());
    }
    let mut scratch = [0u8; PADDING_SCRATCH_LEN];
    while len > 0 {
        let take = scratch.len().min(len);
        stream
            .read_exact(&mut scratch[..take])
            .await
            .map_err(Error::other)?;
        len -= take;
    }
    Ok(())
}

pub(super) fn build_tcp_response(
    status: u8,
    message: &str,
    xray_compat: bool,
) -> std::io::Result<Vec<u8>> {
    let message_bytes = message.as_bytes();
    let mut rng = rand::rng();
    let padding_len = if xray_compat {
        rng.random_range(128..1024usize)
    } else {
        rng.random_range(0..=63usize)
    };
    let mut buf = Vec::with_capacity(1 + message_bytes.len() + padding_len + 16);
    buf.push(status);
    push_varint(&mut buf, message_bytes.len() as u64)?;
    buf.extend_from_slice(message_bytes);
    push_varint(&mut buf, padding_len as u64)?;
    let padding_start = buf.len();
    if xray_compat {
        buf.extend_from_slice(
            Alphanumeric.sample_string(&mut rng, padding_len).as_bytes(),
        );
    } else if padding_len > 0 {
        buf.resize(padding_start + padding_len, 0);
        rng.fill(&mut buf[padding_start..]);
    }
    Ok(buf)
}

pub(super) async fn send_tcp_response<S>(
    stream: &mut S,
    status: u8,
    message: &str,
    xray_compat: bool,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let buf = build_tcp_response(status, message, xray_compat)?;
    stream.write_all(&buf).await.map_err(Error::other)?;
    stream.flush().await.map_err(Error::other)
}

#[cfg(test)]
mod owned_chunk_relay_tests {
    use std::{collections::VecDeque, io::IoSlice};

    use super::*;

    struct TestReader(VecDeque<std::io::Result<Option<Bytes>>>);

    impl OwnedChunkReader for TestReader {
        fn poll_read_chunk(
            &mut self,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<Option<Bytes>>> {
            Poll::Ready(self.0.pop_front().unwrap_or(Ok(None)))
        }
    }

    #[derive(Default)]
    struct TestWriter {
        output: Vec<u8>,
        max_write: usize,
        write_zero: bool,
        shutdown: bool,
    }

    impl TestWriter {
        fn write_slices(&mut self, slices: &[IoSlice<'_>]) -> usize {
            if self.write_zero {
                return 0;
            }
            let mut written = 0;
            let mut remaining = self.max_write;
            for slice in slices {
                let take = remaining.min(slice.len());
                self.output.extend_from_slice(&slice[..take]);
                written += take;
                remaining -= take;
                if remaining == 0 {
                    break;
                }
            }
            written
        }
    }

    impl AsyncWrite for TestWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.as_mut().get_mut();
            Poll::Ready(Ok(this.write_slices(&[IoSlice::new(buf)])))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(self.as_mut().get_mut().write_slices(bufs)))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.as_mut().get_mut().shutdown = true;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn owned_chunk_copy_handles_vectored_partial_writes_and_eof() {
        let mut reader = TestReader(VecDeque::from([
            Ok(Some(Bytes::from_static(b"abcdefgh"))),
            Ok(Some(Bytes::from_static(b"ijklmnop"))),
            Ok(None),
        ]));
        let mut writer = TestWriter {
            max_write: 5,
            ..TestWriter::default()
        };

        let copied = copy_owned_chunks(&mut reader, &mut writer, None)
            .await
            .expect("owned H3 chunks should be forwarded");

        assert_eq!(copied, 16);
        assert_eq!(writer.output, b"abcdefghijklmnop");
        assert!(writer.shutdown, "EOF must half-close the outbound stream");
    }

    #[tokio::test]
    async fn owned_chunk_copy_flushes_data_before_a_receive_error() {
        let mut reader = TestReader(VecDeque::from([
            Ok(Some(Bytes::from_static(b"payload"))),
            Err(Error::new(ErrorKind::ConnectionReset, "receive reset")),
        ]));
        let mut writer = TestWriter {
            max_write: 3,
            ..TestWriter::default()
        };

        let err = copy_owned_chunks(&mut reader, &mut writer, None)
            .await
            .expect_err("the receive error must propagate after buffered data");

        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
        assert_eq!(writer.output, b"payload");
        assert!(!writer.shutdown);
    }

    #[tokio::test]
    async fn owned_chunk_copy_reports_write_zero() {
        let mut reader = TestReader(VecDeque::from([
            Ok(Some(Bytes::from_static(b"payload"))),
            Ok(None),
        ]));
        let mut writer = TestWriter {
            max_write: 0,
            write_zero: true,
            ..TestWriter::default()
        };

        let err = copy_owned_chunks(&mut reader, &mut writer, None)
            .await
            .expect_err("zero-byte writes must not spin");

        assert_eq!(err.kind(), ErrorKind::WriteZero);
        assert!(!writer.shutdown);
    }

    #[tokio::test]
    async fn tcp_to_h3_copy_finishes_the_send_half_on_reader_eof() {
        let (mut reader, mut peer) = tokio::io::duplex(64);
        let peer_task = tokio::spawn(async move {
            peer.write_all(b"server-to-client")
                .await
                .expect("test peer should write the payload");
            peer.shutdown()
                .await
                .expect("test peer should close its write half");
        });
        let mut writer = TestWriter {
            max_write: 4,
            ..TestWriter::default()
        };

        let copied = copy_tcp_to_h3(&mut reader, &mut writer)
            .await
            .expect("TCP EOF should finish the H3 send half");
        peer_task.await.expect("test peer task should complete");

        assert_eq!(copied, 16);
        assert_eq!(writer.output, b"server-to-client");
        assert!(writer.shutdown, "TCP EOF must finish the H3 send stream");
    }
}
