use std::{
    convert::Infallible,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf as _, Bytes};
use futures::StreamExt as _;
use http_body_util::{
    BodyExt as _, Empty, Full, StreamBody, combinators::UnsyncBoxBody,
};
use hyper::{
    Method, Request, Uri,
    body::Frame,
    client::conn::http2 as client_http2,
    header::{self, HeaderName, HeaderValue},
    rt::Executor,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngExt as _;
use tokio::{
    io::{
        AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf,
        duplex, split,
    },
    task::AbortHandle,
    time::{Duration, Instant, sleep},
};
use tokio_util::{io::ReaderStream, sync::CancellationToken};

use super::{
    OutboundXhttpClientSettings, OutboundXhttpDataPlacement, OutboundXhttpMode,
    OutboundXhttpSessionPlacement,
};
use crate::{
    address::{Address, NetLocation},
    async_stream::{AsyncPing, AsyncStream},
    config::server_config::XhttpPaddingPlacement,
    transport::xhttp::{generate_padding, random_xray_range},
};

const XHTTP_PIPE_CAPACITY: usize = 64 * 1024;
const XHTTP_PACKET_READ_CAPACITY: usize = 64 * 1024;
type XhttpBody = UnsyncBoxBody<Bytes, io::Error>;

pub(super) struct XhttpOutboundStream {
    _tasks: XhttpTasks,
    inner: tokio::io::DuplexStream,
    shared_error: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
}

enum XhttpTasks {
    StreamUpH2(CancellationToken),
    Separate {
        connection_abort: AbortHandle,
        downlink_abort: AbortHandle,
        uplink_abort: AbortHandle,
        uplink_response_abort: Option<AbortHandle>,
    },
}

impl Drop for XhttpTasks {
    fn drop(&mut self) {
        match self {
            Self::StreamUpH2(cancel) => cancel.cancel(),
            Self::Separate {
                connection_abort,
                downlink_abort,
                uplink_abort,
                uplink_response_abort,
            } => {
                uplink_abort.abort();
                if let Some(abort) = uplink_response_abort {
                    abort.abort();
                }
                downlink_abort.abort();
                connection_abort.abort();
            }
        }
    }
}

impl AsyncRead for XhttpOutboundStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buffer) {
            Poll::Ready(Ok(())) if buffer.filled().len() == before => {
                match take_xhttp_error(&self.shared_error) {
                    Some(error) => Poll::Ready(Err(error)),
                    None => Poll::Ready(Ok(())),
                }
            }
            other => other,
        }
    }
}

impl AsyncWrite for XhttpOutboundStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = clone_xhttp_error(&self.shared_error) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_write(cx, buffer)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = clone_xhttp_error(&self.shared_error) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for XhttpOutboundStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for XhttpOutboundStream {}

#[cfg(feature = "tls")]
pub(super) async fn connect_xhttp_h3(
    target_addr: SocketAddr,
    tls: &super::OutboundTlsClientSettings,
    settings: &OutboundXhttpClientSettings,
    server: &NetLocation,
) -> io::Result<XhttpOutboundStream> {
    if settings.xmux.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP xmux runtime reuse is not implemented yet",
        ));
    }

    let (tls_config, server_name) = super::build_tls_client_config(tls, server)?;
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid outbound XHTTP/3 TLS configuration: {error}"),
            )
        })?;
    let local_addr: SocketAddr = if target_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let mut endpoint = quinn::Endpoint::client(local_addr)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));
    let connecting =
        endpoint
            .connect(target_addr, &server_name)
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid XHTTP/3 QUIC destination: {error}"),
                )
            })?;
    let quic_connection = connecting.await.map_err(|error| {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("XHTTP/3 QUIC connection failed: {error}"),
        )
    })?;
    let (mut connection, sender) = h3::client::builder()
        .build(h3_quinn::Connection::new(quic_connection))
        .await
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP/3 connection setup failed: {error}"),
            )
        })?;
    let sender_for_requests = sender.clone();

    let shared_error = Arc::new(Mutex::new(None));
    let connection_error = Arc::clone(&shared_error);
    let connection_task = tokio::spawn(async move {
        // Keeping one sender alive prevents h3 from initiating graceful shutdown
        // while an XHTTP request is still carrying the VLESS byte stream.
        let _sender_keepalive = sender;
        let _endpoint_keepalive = endpoint;
        let error = connection.wait_idle().await;
        if !error.is_h3_no_error() {
            set_xhttp_error(
                &connection_error,
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP/3 connection failed: {error}"),
            );
        }
    });
    let connection_abort = connection_task.abort_handle();
    drop(connection_task);
    let mut connection_guard = AbortOnDrop::new(connection_abort.clone());

    let result = match settings.mode {
        OutboundXhttpMode::StreamUp => {
            connect_xhttp_stream_up_h3(
                sender_for_requests,
                settings,
                server,
                &tls.server_name,
                shared_error,
                connection_abort,
            )
            .await
        }
        OutboundXhttpMode::Auto | OutboundXhttpMode::PacketUp => {
            connect_xhttp_packet_up_h3(
                sender_for_requests,
                settings,
                server,
                &tls.server_name,
                shared_error,
                connection_abort,
            )
            .await
        }
    };

    match result {
        Ok(stream) => {
            let _ = connection_guard.disarm();
            Ok(stream)
        }
        Err(error) => Err(error),
    }
}

#[cfg(feature = "tls")]
async fn connect_xhttp_stream_up_h3(
    mut sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    settings: &OutboundXhttpClientSettings,
    server: &NetLocation,
    tls_server_name: &str,
    shared_error: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    connection_abort: AbortHandle,
) -> io::Result<XhttpOutboundStream> {
    let authority = xhttp_authority(settings, server, Some(tls_server_name));
    let session_id = xhttp_session_id();
    let downlink_padding = xhttp_padding_value(settings)?;
    let downlink_uri =
        xhttp_request_uri(settings, &authority, &session_id, &downlink_padding)?;
    let downlink_request = apply_xhttp_headers(
        Request::builder().method(Method::GET).uri(downlink_uri),
        settings,
        &authority,
        &downlink_padding,
        &session_id,
        false,
    )?
    .body(())
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to build XHTTP/3 downlink request: {error}"),
        )
    })?;
    let downlink_stream =
        sender
            .send_request(downlink_request)
            .await
            .map_err(|error| {
                h3_request_error("XHTTP/3 downlink request failed", error)
            })?;
    let (mut downlink_send, mut downlink_receive) = downlink_stream.split();
    downlink_send.finish().await.map_err(|error| {
        h3_request_error("XHTTP/3 downlink finish failed", error)
    })?;
    let downlink_response =
        downlink_receive.recv_response().await.map_err(|error| {
            h3_request_error("XHTTP/3 downlink response failed", error)
        })?;
    if downlink_response.status() != hyper::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "XHTTP/3 downlink returned HTTP status {}",
                downlink_response.status()
            ),
        ));
    }

    let uplink_method = Method::from_bytes(settings.uplink_http_method.as_bytes())
        .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid XHTTP uplinkHTTPMethod {}: {error}",
                settings.uplink_http_method
            ),
        )
    })?;
    let uplink_padding = xhttp_padding_value(settings)?;
    let uplink_uri =
        xhttp_request_uri(settings, &authority, &session_id, &uplink_padding)?;
    let uplink_request = apply_xhttp_headers(
        Request::builder().method(uplink_method).uri(uplink_uri),
        settings,
        &authority,
        &uplink_padding,
        &session_id,
        true,
    )?
    .body(())
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to build XHTTP/3 uplink request: {error}"),
        )
    })?;
    let uplink = sender
        .send_request(uplink_request)
        .await
        .map_err(|error| h3_request_error("XHTTP/3 uplink request failed", error))?;
    let (mut uplink_send, mut uplink_receive) = uplink.split();
    let (app_stream, transport_stream) = duplex(XHTTP_PIPE_CAPACITY);
    let (mut upload_read, mut download_write) = split(transport_stream);
    let uplink_error = Arc::clone(&shared_error);
    let uplink_task = tokio::spawn(async move {
        let mut buffer = vec![0u8; XHTTP_PACKET_READ_CAPACITY];
        loop {
            let length = match upload_read.read(&mut buffer).await {
                Ok(0) => {
                    if let Err(error) = uplink_send.finish().await {
                        set_xhttp_error(
                            &uplink_error,
                            io::ErrorKind::ConnectionAborted,
                            format!("XHTTP/3 uplink finish failed: {error}"),
                        );
                    }
                    break;
                }
                Ok(length) => length,
                Err(error) => {
                    set_xhttp_error(
                        &uplink_error,
                        error.kind(),
                        format!("XHTTP/3 uplink read failed: {error}"),
                    );
                    break;
                }
            };
            if let Err(error) = uplink_send
                .send_data(Bytes::copy_from_slice(&buffer[..length]))
                .await
            {
                set_xhttp_error(
                    &uplink_error,
                    io::ErrorKind::ConnectionAborted,
                    format!("XHTTP/3 uplink send failed: {error}"),
                );
                break;
            }
        }
    });
    let uplink_abort = uplink_task.abort_handle();
    drop(uplink_task);

    let uplink_error = Arc::clone(&shared_error);
    let uplink_response_task = tokio::spawn(async move {
        match uplink_receive.recv_response().await {
            Ok(response) if response.status() == hyper::StatusCode::OK => loop {
                match uplink_receive.recv_data().await {
                    Ok(Some(data)) => drop(data),
                    Ok(None) => break,
                    Err(error) => {
                        set_xhttp_error(
                            &uplink_error,
                            io::ErrorKind::ConnectionAborted,
                            format!("XHTTP/3 uplink response failed: {error}"),
                        );
                        break;
                    }
                }
            },
            Ok(response) => set_xhttp_error(
                &uplink_error,
                io::ErrorKind::ConnectionRefused,
                format!("XHTTP/3 uplink returned HTTP status {}", response.status()),
            ),
            Err(error) => set_xhttp_error(
                &uplink_error,
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP/3 uplink response failed: {error}"),
            ),
        }
    });
    let uplink_response_abort = uplink_response_task.abort_handle();
    drop(uplink_response_task);

    let downlink_error = Arc::clone(&shared_error);
    let downlink_task = tokio::spawn(async move {
        loop {
            match downlink_receive.recv_data().await {
                Ok(Some(mut data)) => {
                    let bytes = data.copy_to_bytes(data.remaining());
                    if let Err(error) = download_write.write_all(&bytes).await {
                        if error.kind() != io::ErrorKind::BrokenPipe {
                            set_xhttp_error(
                                &downlink_error,
                                error.kind(),
                                format!("XHTTP/3 downlink write failed: {error}"),
                            );
                        }
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    set_xhttp_error(
                        &downlink_error,
                        io::ErrorKind::ConnectionAborted,
                        format!("XHTTP/3 downlink response failed: {error}"),
                    );
                    break;
                }
            }
        }
        let _ = download_write.shutdown().await;
    });
    let downlink_abort = downlink_task.abort_handle();
    drop(downlink_task);

    Ok(XhttpOutboundStream {
        inner: app_stream,
        shared_error,
        _tasks: XhttpTasks::Separate {
            connection_abort,
            downlink_abort,
            uplink_abort,
            uplink_response_abort: Some(uplink_response_abort),
        },
    })
}

#[cfg(feature = "tls")]
async fn connect_xhttp_packet_up_h3(
    mut sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    settings: &OutboundXhttpClientSettings,
    server: &NetLocation,
    tls_server_name: &str,
    shared_error: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    connection_abort: AbortHandle,
) -> io::Result<XhttpOutboundStream> {
    let uplink_method = Method::from_bytes(settings.uplink_http_method.as_bytes())
        .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid XHTTP uplinkHTTPMethod {}: {error}",
                settings.uplink_http_method
            ),
        )
    })?;
    let authority = xhttp_authority(settings, server, Some(tls_server_name));
    let session_id = xhttp_session_id();
    let downlink_padding = xhttp_padding_value(settings)?;
    let downlink_uri =
        xhttp_request_uri(settings, &authority, &session_id, &downlink_padding)?;
    let downlink_request = apply_xhttp_headers(
        Request::builder().method(Method::GET).uri(downlink_uri),
        settings,
        &authority,
        &downlink_padding,
        &session_id,
        false,
    )?
    .body(())
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to build XHTTP/3 downlink request: {error}"),
        )
    })?;
    let downlink = sender
        .send_request(downlink_request)
        .await
        .map_err(|error| {
            h3_request_error("XHTTP/3 downlink request failed", error)
        })?;
    let (mut downlink_send, mut downlink_receive) = downlink.split();
    downlink_send.finish().await.map_err(|error| {
        h3_request_error("XHTTP/3 downlink request finish failed", error)
    })?;
    let downlink_response =
        downlink_receive.recv_response().await.map_err(|error| {
            h3_request_error("XHTTP/3 downlink response failed", error)
        })?;
    if downlink_response.status() != hyper::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "XHTTP/3 downlink returned HTTP status {}",
                downlink_response.status()
            ),
        ));
    }

    let (app_stream, transport_stream) = duplex(XHTTP_PIPE_CAPACITY);
    let (mut upload_read, mut download_write) = split(transport_stream);
    let downlink_error = Arc::clone(&shared_error);
    let downlink_task = tokio::spawn(async move {
        loop {
            match downlink_receive.recv_data().await {
                Ok(Some(mut data)) => {
                    let bytes = data.copy_to_bytes(data.remaining());
                    if let Err(error) = download_write.write_all(&bytes).await {
                        if error.kind() != io::ErrorKind::BrokenPipe {
                            set_xhttp_error(
                                &downlink_error,
                                error.kind(),
                                format!("XHTTP/3 downlink write failed: {error}"),
                            );
                        }
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    set_xhttp_error(
                        &downlink_error,
                        io::ErrorKind::ConnectionAborted,
                        format!("XHTTP/3 downlink response failed: {error}"),
                    );
                    break;
                }
            }
        }
        let _ = download_write.shutdown().await;
    });
    let downlink_abort = downlink_task.abort_handle();
    drop(downlink_task);

    let uplink_settings = settings.clone();
    let uplink_authority = authority.clone();
    let uplink_session_id = session_id;
    let uplink_error = Arc::clone(&shared_error);
    let uplink_task = tokio::spawn(async move {
        if let Err(error) = run_xhttp_packet_uplink_h3(
            &mut sender,
            &mut upload_read,
            &uplink_settings,
            uplink_method,
            &uplink_authority,
            &uplink_session_id,
        )
        .await
        {
            tracing::warn!(%error, "XHTTP/3 packet-up uplink stopped");
            set_xhttp_error(&uplink_error, error.kind(), error.to_string());
        }
    });
    let uplink_abort = uplink_task.abort_handle();
    drop(uplink_task);

    Ok(XhttpOutboundStream {
        inner: app_stream,
        shared_error,
        _tasks: XhttpTasks::Separate {
            connection_abort,
            downlink_abort,
            uplink_abort,
            uplink_response_abort: None,
        },
    })
}

#[cfg(feature = "tls")]
async fn run_xhttp_packet_uplink_h3(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    reader: &mut (impl AsyncRead + Unpin),
    settings: &OutboundXhttpClientSettings,
    method: Method,
    authority: &str,
    session_id: &str,
) -> io::Result<()> {
    let max_each_post_bytes = random_xray_range(
        settings.max_each_post_bytes.0,
        settings.max_each_post_bytes.1,
    );
    let read_capacity = max_each_post_bytes.clamp(1, XHTTP_PACKET_READ_CAPACITY);
    let mut buffer = vec![0u8; read_capacity];
    let mut seq = 0u64;
    let mut last_write: Option<Instant> = None;

    loop {
        let length = reader.read(&mut buffer).await?;
        if length == 0 {
            return Ok(());
        }

        if settings.min_posts_interval_ms.0 > 0 {
            let minimum = Duration::from_millis(random_xray_range(
                settings.min_posts_interval_ms.0,
                settings.min_posts_interval_ms.1,
            ) as u64);
            if let Some(last_write) = last_write {
                let elapsed = last_write.elapsed();
                if elapsed < minimum {
                    sleep(minimum - elapsed).await;
                }
            }
        }

        let padding = xhttp_padding_value(settings)?;
        let seq_text = seq.to_string();
        let uri = xhttp_request_uri_with_sequence(
            settings, authority, session_id, &padding, &seq_text,
        )?;
        let payload = Bytes::copy_from_slice(&buffer[..length]);
        let request = apply_xhttp_packet_headers(
            Request::builder().method(method.clone()).uri(uri),
            settings,
            authority,
            &padding,
            session_id,
            &seq_text,
            &payload,
        )?
        .body(())
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to build XHTTP/3 packet-up request: {error}"),
            )
        })?;
        let mut request_stream =
            sender.send_request(request).await.map_err(|error| {
                h3_request_error("XHTTP/3 packet-up request failed", error)
            })?;
        if matches!(
            settings.uplink_data_placement,
            OutboundXhttpDataPlacement::Auto | OutboundXhttpDataPlacement::Body
        ) {
            request_stream.send_data(payload).await.map_err(|error| {
                h3_request_error("XHTTP/3 packet-up send failed", error)
            })?;
        }
        request_stream.finish().await.map_err(|error| {
            h3_request_error("XHTTP/3 packet-up finish failed", error)
        })?;
        let response = request_stream.recv_response().await.map_err(|error| {
            h3_request_error("XHTTP/3 packet-up response failed", error)
        })?;
        tracing::trace!(sequence = seq, status = %response.status(), "received XHTTP/3 packet-up response");
        if response.status() != hyper::StatusCode::OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "XHTTP/3 packet-up returned HTTP status {}",
                    response.status()
                ),
            ));
        }
        while let Some(data) = request_stream.recv_data().await.map_err(|error| {
            h3_request_error("XHTTP/3 packet-up response failed", error)
        })? {
            drop(data);
        }
        last_write = Some(Instant::now());
        seq = seq.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP packet-up sequence exhausted",
            )
        })?;
    }
}

#[cfg(feature = "tls")]
fn h3_request_error(context: &str, error: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("{context}: {error}"),
    )
}

#[cfg(feature = "tls")]
pub(super) async fn connect_xhttp_h2(
    stream: Box<dyn AsyncStream>,
    settings: &OutboundXhttpClientSettings,
    server: &NetLocation,
    tls_server_name: Option<&str>,
) -> io::Result<XhttpOutboundStream> {
    match settings.mode {
        OutboundXhttpMode::StreamUp => {
            connect_xhttp_stream_up_h2(stream, settings, server, tls_server_name)
                .await
        }
        OutboundXhttpMode::Auto | OutboundXhttpMode::PacketUp => {
            connect_xhttp_packet_up_h2(stream, settings, server, tls_server_name)
                .await
        }
    }
}

async fn connect_xhttp_stream_up_h2(
    stream: Box<dyn AsyncStream>,
    settings: &OutboundXhttpClientSettings,
    server: &NetLocation,
    tls_server_name: Option<&str>,
) -> io::Result<XhttpOutboundStream> {
    if settings.xmux.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP xmux runtime reuse is not implemented yet",
        ));
    }
    let authority = xhttp_authority(settings, server, tls_server_name);
    let session_id = xhttp_session_id();
    let downlink_padding = xhttp_padding_value(settings)?;
    let downlink_uri =
        xhttp_request_uri(settings, &authority, &session_id, &downlink_padding)?;

    let cancel = CancellationToken::new();
    let tasks = XhttpTasks::StreamUpH2(cancel.clone());
    let executor = StreamUpExecutor(cancel.clone());
    let mut builder = client_http2::Builder::new(executor.clone());
    builder.initial_stream_window_size(1024 * 1024);
    builder.initial_connection_window_size(1024 * 1024);
    let (mut sender, connection) = builder
        .handshake::<_, XhttpBody>(TokioIo::new(stream))
        .await
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP outbound HTTP/2 handshake failed: {error}"),
            )
        })?;

    let shared_error = Arc::new(Mutex::new(None));
    let connection_error = Arc::clone(&shared_error);
    let connection_cancel = cancel.clone();
    executor.execute(async move {
        if let Err(error) = connection.await {
            set_xhttp_error(
                &connection_error,
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP outbound HTTP/2 connection failed: {error}"),
            );
            connection_cancel.cancel();
        }
    });

    let get_body = Empty::<Bytes>::new()
        .map_err(|never: Infallible| match never {})
        .boxed_unsync();
    let mut downlink_request =
        Request::builder().method(Method::GET).uri(downlink_uri);
    downlink_request = apply_xhttp_headers(
        downlink_request,
        settings,
        &authority,
        &downlink_padding,
        &session_id,
        false,
    )?;
    let downlink_request = downlink_request.body(get_body).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to build XHTTP downlink request: {error}"),
        )
    })?;
    let downlink_response =
        sender
            .send_request(downlink_request)
            .await
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("XHTTP downlink request failed: {error}"),
                )
            })?;
    if downlink_response.status() != hyper::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "XHTTP downlink returned HTTP status {}",
                downlink_response.status()
            ),
        ));
    }

    let (app_stream, transport_stream) = duplex(XHTTP_PIPE_CAPACITY);
    let (upload_read, mut download_write) = split(transport_stream);
    let body_stream =
        ReaderStream::new(upload_read).map(|chunk| chunk.map(Frame::data));
    let upload_body = StreamBody::new(body_stream).boxed_unsync();
    let method = Method::from_bytes(settings.uplink_http_method.as_bytes())
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid XHTTP uplinkHTTPMethod {}: {error}",
                    settings.uplink_http_method
                ),
            )
        })?;
    let uplink_padding = xhttp_padding_value(settings)?;
    let uplink_uri =
        xhttp_request_uri(settings, &authority, &session_id, &uplink_padding)?;
    let mut uplink_request = Request::builder().method(method).uri(uplink_uri);
    uplink_request = apply_xhttp_headers(
        uplink_request,
        settings,
        &authority,
        &uplink_padding,
        &session_id,
        true,
    )?;
    let uplink_request = uplink_request.body(upload_body).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to build XHTTP uplink request: {error}"),
        )
    })?;
    // Xray's OpenStream starts the upload without waiting for POST headers.
    // The Portal may not flush its 200 until the first periodic padding write.
    sender.ready().await.map_err(|error| {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("XHTTP uplink sender closed: {error}"),
        )
    })?;
    let uplink_response = sender.send_request(uplink_request);

    let downlink_error = Arc::clone(&shared_error);
    let downlink_cancel = cancel.clone();
    executor.execute(async move {
        let mut body = downlink_response.into_body();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref()
                        && download_write.write_all(data).await.is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    set_xhttp_error(
                        &downlink_error,
                        io::ErrorKind::ConnectionAborted,
                        format!("XHTTP downlink response failed: {error}"),
                    );
                    downlink_cancel.cancel();
                    break;
                }
            }
        }
        let _ = download_write.shutdown().await;
    });

    let uplink_error = Arc::clone(&shared_error);
    executor.execute(async move {
        if let Err(error) = drain_h2_upload_response(uplink_response.await).await {
            set_xhttp_error(&uplink_error, error.kind(), error.to_string());
            cancel.cancel();
        }
    });

    Ok(XhttpOutboundStream {
        inner: app_stream,
        shared_error,
        _tasks: tasks,
    })
}

// Hyper drives both the socket and the request body in executor tasks. On
// rejection, stop both halves of the duplex pipe, even if GET is still open
// and the peer has stopped granting POST send capacity.
#[derive(Clone)]
struct StreamUpExecutor(CancellationToken);

impl<F: Future<Output = ()> + Send + 'static> Executor<F> for StreamUpExecutor {
    fn execute(&self, future: F) {
        tokio::spawn(self.0.clone().run_until_cancelled_owned(future));
    }
}

async fn drain_h2_upload_response(
    response: hyper::Result<hyper::Response<hyper::body::Incoming>>,
) -> io::Result<()> {
    let response = response.map_err(|error| {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("XHTTP uplink request failed: {error}"),
        )
    })?;
    if response.status() != hyper::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("XHTTP uplink returned HTTP status {}", response.status()),
        ));
    }
    let mut body = response.into_body();
    while let Some(frame) = body.frame().await {
        frame.map_err(|error| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP uplink response failed: {error}"),
            )
        })?;
    }
    Ok(())
}

async fn connect_xhttp_packet_up_h2(
    stream: Box<dyn AsyncStream>,
    settings: &OutboundXhttpClientSettings,
    server: &NetLocation,
    tls_server_name: Option<&str>,
) -> io::Result<XhttpOutboundStream> {
    if settings.xmux.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP xmux runtime reuse is not implemented yet",
        ));
    }
    let uplink_method = Method::from_bytes(settings.uplink_http_method.as_bytes())
        .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid XHTTP uplinkHTTPMethod {}: {error}",
                settings.uplink_http_method
            ),
        )
    })?;
    let authority = xhttp_authority(settings, server, tls_server_name);
    let session_id = xhttp_session_id();
    let downlink_padding = xhttp_padding_value(settings)?;
    let downlink_uri =
        xhttp_request_uri(settings, &authority, &session_id, &downlink_padding)?;

    let mut builder = client_http2::Builder::new(TokioExecutor::new());
    builder.initial_stream_window_size(1024 * 1024);
    builder.initial_connection_window_size(1024 * 1024);
    let (mut sender, connection) = builder
        .handshake::<_, XhttpBody>(TokioIo::new(stream))
        .await
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP outbound HTTP/2 handshake failed: {error}"),
            )
        })?;

    let shared_error = Arc::new(Mutex::new(None));
    let connection_error = Arc::clone(&shared_error);
    let connection_task = tokio::spawn(async move {
        if let Err(error) = connection.await {
            set_xhttp_error(
                &connection_error,
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP outbound HTTP/2 connection failed: {error}"),
            );
        }
    });
    let connection_abort = connection_task.abort_handle();
    drop(connection_task);
    let mut connection_guard = AbortOnDrop::new(connection_abort);

    let get_body = Empty::<Bytes>::new()
        .map_err(|never: Infallible| match never {})
        .boxed_unsync();
    let downlink_request = Request::builder().method(Method::GET).uri(downlink_uri);
    let downlink_request = apply_xhttp_headers(
        downlink_request,
        settings,
        &authority,
        &downlink_padding,
        &session_id,
        false,
    )?
    .body(get_body)
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to build XHTTP downlink request: {error}"),
        )
    })?;
    let downlink_response =
        sender
            .send_request(downlink_request)
            .await
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("XHTTP downlink request failed: {error}"),
                )
            })?;
    if downlink_response.status() != hyper::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "XHTTP downlink returned HTTP status {}",
                downlink_response.status()
            ),
        ));
    }

    let (app_stream, transport_stream) = duplex(XHTTP_PIPE_CAPACITY);
    let (mut upload_read, mut download_write) = split(transport_stream);
    let downlink_error = Arc::clone(&shared_error);
    let downlink_task = tokio::spawn(async move {
        let mut body = downlink_response.into_body();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref()
                        && download_write.write_all(data).await.is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    set_xhttp_error(
                        &downlink_error,
                        io::ErrorKind::ConnectionAborted,
                        format!("XHTTP downlink response failed: {error}"),
                    );
                    break;
                }
            }
        }
        let _ = download_write.shutdown().await;
    });
    let downlink_abort = downlink_task.abort_handle();
    drop(downlink_task);

    let uplink_settings = settings.clone();
    let uplink_authority = authority.clone();
    let uplink_session_id = session_id;
    let uplink_method = uplink_method.clone();
    let uplink_error = Arc::clone(&shared_error);
    let uplink_task = tokio::spawn(async move {
        if let Err(error) = run_xhttp_packet_uplink(
            &mut sender,
            &mut upload_read,
            &uplink_settings,
            uplink_method,
            &uplink_authority,
            &uplink_session_id,
        )
        .await
        {
            set_xhttp_error(&uplink_error, error.kind(), error.to_string());
        }
    });
    let uplink_abort = uplink_task.abort_handle();
    drop(uplink_task);
    let connection_abort = connection_guard.disarm();

    Ok(XhttpOutboundStream {
        inner: app_stream,
        shared_error,
        _tasks: XhttpTasks::Separate {
            connection_abort,
            downlink_abort,
            uplink_abort,
            uplink_response_abort: None,
        },
    })
}

async fn run_xhttp_packet_uplink(
    sender: &mut client_http2::SendRequest<XhttpBody>,
    reader: &mut (impl AsyncRead + Unpin),
    settings: &OutboundXhttpClientSettings,
    method: Method,
    authority: &str,
    session_id: &str,
) -> io::Result<()> {
    let max_each_post_bytes = random_xray_range(
        settings.max_each_post_bytes.0,
        settings.max_each_post_bytes.1,
    );
    let read_capacity = max_each_post_bytes.clamp(1, XHTTP_PACKET_READ_CAPACITY);
    let mut buffer = vec![0u8; read_capacity];
    let mut seq = 0u64;
    let mut last_write: Option<Instant> = None;

    loop {
        let length = reader.read(&mut buffer).await?;
        if length == 0 {
            return Ok(());
        }

        if settings.min_posts_interval_ms.0 > 0 {
            let minimum = Duration::from_millis(random_xray_range(
                settings.min_posts_interval_ms.0,
                settings.min_posts_interval_ms.1,
            ) as u64);
            if let Some(last_write) = last_write {
                let elapsed = last_write.elapsed();
                if elapsed < minimum {
                    sleep(minimum - elapsed).await;
                }
            }
        }

        let padding = xhttp_padding_value(settings)?;
        let seq_text = seq.to_string();
        let uri = xhttp_request_uri_with_sequence(
            settings, authority, session_id, &padding, &seq_text,
        )?;
        let payload = Bytes::copy_from_slice(&buffer[..length]);
        let mut request = Request::builder().method(method.clone()).uri(uri);
        request = apply_xhttp_packet_headers(
            request, settings, authority, &padding, session_id, &seq_text, &payload,
        )?;
        let body = match settings.uplink_data_placement {
            OutboundXhttpDataPlacement::Auto | OutboundXhttpDataPlacement::Body => {
                Full::new(payload)
                    .map_err(|never: Infallible| match never {})
                    .boxed_unsync()
            }
            OutboundXhttpDataPlacement::Header
            | OutboundXhttpDataPlacement::Cookie => Empty::<Bytes>::new()
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
        };
        let request = request.body(body).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to build XHTTP packet-up request: {error}"),
            )
        })?;
        let response = sender.send_request(request).await.map_err(|error| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP packet-up request failed: {error}"),
            )
        })?;
        if response.status() != hyper::StatusCode::OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "XHTTP packet-up returned HTTP status {}",
                    response.status()
                ),
            ));
        }
        response.into_body().collect().await.map_err(|error| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("XHTTP packet-up response failed: {error}"),
            )
        })?;
        last_write = Some(Instant::now());
        seq = seq.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP packet-up sequence exhausted",
            )
        })?;
    }
}

struct AbortOnDrop {
    handle: AbortHandle,
    armed: bool,
}

impl AbortOnDrop {
    fn new(handle: AbortHandle) -> Self {
        Self {
            handle,
            armed: true,
        }
    }

    fn disarm(&mut self) -> AbortHandle {
        self.armed = false;
        self.handle.clone()
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.handle.abort();
        }
    }
}

fn apply_xhttp_headers(
    builder: http::request::Builder,
    settings: &OutboundXhttpClientSettings,
    authority: &str,
    padding: &str,
    session_id: &str,
    upload: bool,
) -> io::Result<http::request::Builder> {
    apply_xhttp_request_headers(
        builder,
        settings,
        authority,
        padding,
        session_id,
        XhttpRequestMetadata {
            upload,
            ..XhttpRequestMetadata::default()
        },
    )
}

fn apply_xhttp_packet_headers(
    builder: http::request::Builder,
    settings: &OutboundXhttpClientSettings,
    authority: &str,
    padding: &str,
    session_id: &str,
    sequence: &str,
    payload: &[u8],
) -> io::Result<http::request::Builder> {
    apply_xhttp_request_headers(
        builder,
        settings,
        authority,
        padding,
        session_id,
        XhttpRequestMetadata {
            sequence: Some(sequence),
            packet_payload: Some(payload),
            ..XhttpRequestMetadata::default()
        },
    )
}

#[derive(Clone, Copy, Default)]
struct XhttpRequestMetadata<'a> {
    upload: bool,
    sequence: Option<&'a str>,
    packet_payload: Option<&'a [u8]>,
}

fn apply_xhttp_request_headers(
    mut builder: http::request::Builder,
    settings: &OutboundXhttpClientSettings,
    authority: &str,
    padding: &str,
    session_id: &str,
    metadata: XhttpRequestMetadata<'_>,
) -> io::Result<http::request::Builder> {
    for (name, value) in &settings.headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid XHTTP outbound header name {name:?}: {error}"),
            )
        })?;
        let value = HeaderValue::from_str(value).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid XHTTP outbound header value: {error}"),
            )
        })?;
        builder = builder.header(name, value);
    }

    let headers = builder.headers_mut().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "XHTTP outbound request builder has no header map",
        )
    })?;

    if let Some(payload) = metadata.packet_payload {
        match settings.uplink_data_placement {
            OutboundXhttpDataPlacement::Header => {
                let encoded = URL_SAFE_NO_PAD.encode(payload);
                for (index, chunk) in
                    xhttp_payload_chunks(&encoded, settings.uplink_chunk_size)
                        .enumerate()
                {
                    let name = format!("{}-{index}", settings.uplink_data_key);
                    xhttp_set_header(headers, &name, chunk, "uplinkDataKey")?;
                }
            }
            OutboundXhttpDataPlacement::Cookie => {
                let encoded = URL_SAFE_NO_PAD.encode(payload);
                for (index, chunk) in
                    xhttp_payload_chunks(&encoded, settings.uplink_chunk_size)
                        .enumerate()
                {
                    let name = format!("{}_{index}", settings.uplink_data_key);
                    xhttp_append_cookie(headers, &name, chunk, "uplinkDataKey")?;
                }
            }
            OutboundXhttpDataPlacement::Auto | OutboundXhttpDataPlacement::Body => {}
        }
    }

    if settings.padding_obfs_mode {
        match settings.padding_placement {
            XhttpPaddingPlacement::Header => {
                xhttp_set_header(
                    headers,
                    &settings.padding_header,
                    padding,
                    "xPaddingHeader",
                )?;
            }
            XhttpPaddingPlacement::QueryInHeader => {
                let value = xhttp_padding_header_url(settings, authority, padding);
                xhttp_set_header(
                    headers,
                    &settings.padding_header,
                    &value,
                    "xPaddingHeader",
                )?;
            }
            XhttpPaddingPlacement::Cookie => {
                xhttp_append_cookie(
                    headers,
                    &settings.padding_key,
                    padding,
                    "padding",
                )?;
            }
            XhttpPaddingPlacement::Query => {}
        }
    } else {
        let referer = xhttp_legacy_padding_referer(settings, authority, padding);
        headers.insert(
            header::REFERER,
            HeaderValue::from_str(&referer).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid XHTTP Referer value: {error}"),
                )
            })?,
        );
    }

    match &settings.session_placement {
        OutboundXhttpSessionPlacement::Path
        | OutboundXhttpSessionPlacement::Query(_) => {}
        OutboundXhttpSessionPlacement::Header(key) => {
            xhttp_set_header(headers, key, session_id, "sessionIDKey")?;
        }
        OutboundXhttpSessionPlacement::Cookie(key) => {
            xhttp_append_cookie(headers, key, session_id, "session")?;
        }
    }

    if let Some(sequence) = metadata.sequence {
        match &settings.seq_placement {
            OutboundXhttpSessionPlacement::Path
            | OutboundXhttpSessionPlacement::Query(_) => {}
            OutboundXhttpSessionPlacement::Header(key) => {
                xhttp_set_header(headers, key, sequence, "seqKey")?;
            }
            OutboundXhttpSessionPlacement::Cookie(key) => {
                xhttp_append_cookie(headers, key, sequence, "seqKey")?;
            }
        }
    }

    if metadata.upload && !settings.no_grpc_header {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
    }

    Ok(builder)
}

fn xhttp_payload_chunks(
    encoded: &str,
    chunk_size: (usize, usize),
) -> impl Iterator<Item = &str> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        if offset >= encoded.len() {
            return None;
        }
        let size = random_xray_range(chunk_size.0, chunk_size.1).max(1);
        let end = (offset + size).min(encoded.len());
        let chunk = &encoded[offset..end];
        offset = end;
        Some(chunk)
    })
}

fn xhttp_set_header(
    headers: &mut hyper::HeaderMap,
    key: &str,
    value: &str,
    field: &str,
) -> io::Result<()> {
    let name = HeaderName::from_bytes(key.as_bytes()).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid XHTTP {field} header {key:?}: {error}"),
        )
    })?;
    headers.insert(
        name,
        HeaderValue::from_str(value).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid XHTTP {field} value: {error}"),
            )
        })?,
    );
    Ok(())
}

fn xhttp_append_cookie(
    headers: &mut hyper::HeaderMap,
    key: &str,
    value: &str,
    field: &str,
) -> io::Result<()> {
    let cookie = match headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
    {
        Some(existing) => format!("{existing}; {key}={value}"),
        None => format!("{key}={value}"),
    };
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&cookie).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid XHTTP {field} cookie {key:?}: {error}"),
            )
        })?,
    );
    Ok(())
}

fn xhttp_authority(
    settings: &OutboundXhttpClientSettings,
    server: &NetLocation,
    tls_server_name: Option<&str>,
) -> String {
    if !settings.host.trim().is_empty() {
        return settings.host.trim().to_string();
    }
    if let Some(server_name) = tls_server_name.filter(|value| !value.is_empty()) {
        return server_name.to_string();
    }
    match server.address() {
        Address::Hostname(host) => host.clone(),
        Address::Ipv4(ip) => ip.to_string(),
        Address::Ipv6(ip) => format!("[{ip}]"),
    }
}

fn xhttp_request_uri(
    settings: &OutboundXhttpClientSettings,
    authority: &str,
    session_id: &str,
    padding: &str,
) -> io::Result<Uri> {
    xhttp_request_uri_with_sequence(settings, authority, session_id, padding, "")
}

fn xhttp_request_uri_with_sequence(
    settings: &OutboundXhttpClientSettings,
    authority: &str,
    session_id: &str,
    padding: &str,
    sequence: &str,
) -> io::Result<Uri> {
    let raw_query = settings.path.split_once('?').map(|(_, query)| query);
    let base_path = xhttp_normalized_base_path(settings);
    let mut query = raw_query.map(str::to_string);

    if settings.padding_obfs_mode
        && settings.padding_placement == XhttpPaddingPlacement::Query
    {
        query = Some(xhttp_query_set(
            query.as_deref(),
            &settings.padding_key,
            padding,
        ));
    }

    let mut path = base_path;
    match &settings.session_placement {
        OutboundXhttpSessionPlacement::Path => {
            xhttp_append_path_segment(&mut path, session_id)
        }
        OutboundXhttpSessionPlacement::Query(key) => {
            query = Some(xhttp_query_set(query.as_deref(), key, session_id));
        }
        OutboundXhttpSessionPlacement::Header(_)
        | OutboundXhttpSessionPlacement::Cookie(_) => {}
    }
    if !sequence.is_empty() {
        match &settings.seq_placement {
            OutboundXhttpSessionPlacement::Path => {
                xhttp_append_path_segment(&mut path, sequence)
            }
            OutboundXhttpSessionPlacement::Query(key) => {
                query = Some(xhttp_query_set(query.as_deref(), key, sequence));
            }
            OutboundXhttpSessionPlacement::Header(_)
            | OutboundXhttpSessionPlacement::Cookie(_) => {}
        }
    }
    let uri = match query.filter(|query| !query.is_empty()) {
        Some(query) => format!("https://{authority}{path}?{query}"),
        None => format!("https://{authority}{path}"),
    };
    uri.parse::<Uri>().map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid XHTTP outbound URI: {error}"),
        )
    })
}

fn xhttp_append_path_segment(path: &mut String, segment: &str) {
    if !path.ends_with('/') {
        path.push('/');
    }
    path.push_str(segment);
}

fn xhttp_padding_value(
    settings: &OutboundXhttpClientSettings,
) -> io::Result<String> {
    let from = usize::try_from(settings.padding_from).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "XHTTP outbound padding lower bound is invalid",
        )
    })?;
    let to = usize::try_from(settings.padding_to).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "XHTTP outbound padding upper bound is invalid",
        )
    })?;
    let target_len = random_xray_range(from, to);
    Ok(generate_padding(settings.padding_method, target_len))
}

fn xhttp_legacy_padding_referer(
    settings: &OutboundXhttpClientSettings,
    authority: &str,
    padding: &str,
) -> String {
    let path = xhttp_normalized_base_path(settings);
    format!("https://{authority}{path}?x_padding={padding}")
}

fn xhttp_padding_header_url(
    settings: &OutboundXhttpClientSettings,
    authority: &str,
    padding: &str,
) -> String {
    let path = xhttp_normalized_base_path(settings);
    format!(
        "https://{authority}{path}?{}={padding}",
        settings.padding_key
    )
}

fn xhttp_normalized_base_path(settings: &OutboundXhttpClientSettings) -> String {
    let path = settings
        .path
        .split_once('?')
        .map_or(settings.path.as_str(), |(path, _)| path);
    let path_metadata =
        matches!(
            settings.session_placement,
            OutboundXhttpSessionPlacement::Path
        ) || matches!(settings.seq_placement, OutboundXhttpSessionPlacement::Path);
    if !path_metadata || path.ends_with('/') {
        path.to_string()
    } else {
        format!("{path}/")
    }
}

fn xhttp_query_set(raw_query: Option<&str>, key: &str, value: &str) -> String {
    use std::collections::BTreeMap;

    let mut values = BTreeMap::<String, Vec<String>>::new();
    if let Some(raw_query) = raw_query {
        for pair in raw_query.split('&') {
            if pair.is_empty() || pair.contains(';') {
                continue;
            }
            let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
            let Some(decoded_key) = xhttp_query_decode(raw_key) else {
                continue;
            };
            let Some(decoded_value) = xhttp_query_decode(raw_value) else {
                continue;
            };
            values.entry(decoded_key).or_default().push(decoded_value);
        }
    }
    values.insert(key.to_string(), vec![value.to_string()]);

    values
        .into_iter()
        .flat_map(|(key, values)| {
            values.into_iter().map(move |value| {
                format!(
                    "{}={}",
                    xhttp_query_escape(&key),
                    xhttp_query_escape(&value)
                )
            })
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn xhttp_query_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = xhttp_hex_value(bytes[index + 1])?;
                let low = xhttp_hex_value(bytes[index + 2])?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            b'%' => return None,
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

fn xhttp_query_escape(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte))
            }
            b' ' => encoded.push('+'),
            byte => {
                use std::fmt::Write as _;
                write!(&mut encoded, "%{byte:02X}")
                    .expect("writing to String cannot fail");
            }
        }
    }
    encoded
}

fn xhttp_hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn xhttp_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

fn set_xhttp_error(
    shared: &Mutex<Option<(io::ErrorKind, String)>>,
    kind: io::ErrorKind,
    message: String,
) {
    let mut guard = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.is_none() {
        *guard = Some((kind, message));
    }
}

fn clone_xhttp_error(
    shared: &Mutex<Option<(io::ErrorKind, String)>>,
) -> Option<io::Error> {
    let guard = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .as_ref()
        .map(|(kind, message)| io::Error::new(*kind, message.clone()))
}

fn take_xhttp_error(
    shared: &Mutex<Option<(io::ErrorKind, String)>>,
) -> Option<io::Error> {
    let mut guard = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .take()
        .map(|(kind, message)| io::Error::new(kind, message))
}

#[cfg(test)]
mod stream_up_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    pub(super) fn settings() -> OutboundXhttpClientSettings {
        OutboundXhttpClientSettings {
            mode: OutboundXhttpMode::StreamUp,
            host: "example.com".to_string(),
            path: "/reverse?existing=1".to_string(),
            headers: Default::default(),
            padding_from: 4,
            padding_to: 4,
            padding_obfs_mode: false,
            padding_key: "x_padding".to_string(),
            padding_header: "X-Padding".to_string(),
            padding_placement: XhttpPaddingPlacement::QueryInHeader,
            padding_method:
                crate::config::server_config::XhttpPaddingMethod::RepeatX,
            no_grpc_header: false,
            uplink_http_method: "POST".to_string(),
            session_placement: OutboundXhttpSessionPlacement::Path,
            seq_placement: OutboundXhttpSessionPlacement::Path,
            uplink_data_placement: OutboundXhttpDataPlacement::Body,
            uplink_data_key: String::new(),
            max_each_post_bytes: (1_000_000, 1_000_000),
            min_posts_interval_ms: (30, 30),
            uplink_chunk_size: (1_000_000, 1_000_000),
            xmux: None,
        }
    }

    #[test]
    fn path_session_and_legacy_padding_match_xray_shape() {
        let settings = settings();
        let uri =
            xhttp_request_uri(&settings, "example.com", "session", "XXXX").unwrap();
        assert_eq!(
            uri.to_string(),
            "https://example.com/reverse/session?existing=1"
        );
        assert_eq!(
            xhttp_legacy_padding_referer(&settings, "example.com", "XXXX"),
            "https://example.com/reverse/?x_padding=XXXX"
        );
    }

    #[test]
    fn host_override_and_custom_headers_match_xray_request_shape() {
        let mut settings = settings();
        settings.host = "cdn.reverse.test".to_string();
        settings
            .headers
            .insert("X-Reverse-Edge".to_string(), "chimera".to_string());
        settings
            .headers
            .insert("User-Agent".to_string(), "edge-probe".to_string());

        assert_eq!(
            xhttp_authority(
                &settings,
                &NetLocation::new(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), 443),
                Some("localhost"),
            ),
            "cdn.reverse.test"
        );

        let request = apply_xhttp_headers(
            Request::builder()
                .method(Method::GET)
                .uri("https://cdn.reverse.test/reverse/session"),
            &settings,
            "cdn.reverse.test",
            "XXXX",
            "session",
            false,
        )
        .unwrap()
        .body(())
        .unwrap();

        assert_eq!(request.headers().get("X-Reverse-Edge").unwrap(), "chimera");
        assert_eq!(
            request.headers().get(header::USER_AGENT).unwrap(),
            "edge-probe"
        );
        assert_eq!(
            request.headers().get(header::REFERER).unwrap(),
            "https://cdn.reverse.test/reverse/?x_padding=XXXX"
        );
    }

    #[test]
    fn session_metadata_placements_match_xray_shapes() {
        let mut settings = settings();

        settings.session_placement =
            OutboundXhttpSessionPlacement::Query("x_session".to_string());
        settings.path = "/reverse?z=2&a=1".to_string();
        assert_eq!(
            xhttp_request_uri(&settings, "example.com", "session", "XXXX")
                .unwrap()
                .to_string(),
            "https://example.com/reverse/?a=1&x_session=session&z=2"
        );

        settings.session_placement =
            OutboundXhttpSessionPlacement::Header("X-Session".to_string());
        let uri =
            xhttp_request_uri(&settings, "example.com", "session", "XXXX").unwrap();
        assert_eq!(uri.to_string(), "https://example.com/reverse/?z=2&a=1");
        let request = apply_xhttp_headers(
            Request::builder().method(Method::GET).uri(uri),
            &settings,
            "example.com",
            "XXXX",
            "session",
            false,
        )
        .unwrap()
        .body(())
        .unwrap();
        assert_eq!(request.headers().get("X-Session").unwrap(), "session");

        settings.session_placement =
            OutboundXhttpSessionPlacement::Cookie("x_session".to_string());
        settings
            .headers
            .insert("Cookie".to_string(), "existing=1".to_string());
        let uri =
            xhttp_request_uri(&settings, "example.com", "session", "XXXX").unwrap();
        let request = apply_xhttp_headers(
            Request::builder().method(Method::GET).uri(uri),
            &settings,
            "example.com",
            "XXXX",
            "session",
            false,
        )
        .unwrap()
        .body(())
        .unwrap();
        assert_eq!(
            request.headers().get(header::COOKIE).unwrap(),
            "existing=1; x_session=session"
        );
    }

    #[test]
    fn padding_obfs_placements_match_xray_request_order() {
        let mut settings = settings();
        settings.padding_obfs_mode = true;
        settings.padding_key = "x_pad".to_string();
        settings.padding_header = "X-Pad".to_string();
        settings.session_placement =
            OutboundXhttpSessionPlacement::Query("x_session".to_string());
        settings.path = "/reverse?z=2".to_string();

        settings.padding_placement = XhttpPaddingPlacement::Query;
        assert_eq!(
            xhttp_request_uri(&settings, "example.com", "session", "PP")
                .unwrap()
                .to_string(),
            "https://example.com/reverse/?x_pad=PP&x_session=session&z=2"
        );

        settings.padding_placement = XhttpPaddingPlacement::Header;
        settings.session_placement =
            OutboundXhttpSessionPlacement::Header("X-Session".to_string());
        let uri =
            xhttp_request_uri(&settings, "example.com", "session", "PP").unwrap();
        let request = apply_xhttp_headers(
            Request::builder().method(Method::GET).uri(uri),
            &settings,
            "example.com",
            "PP",
            "session",
            false,
        )
        .unwrap()
        .body(())
        .unwrap();
        assert_eq!(request.headers().get("X-Pad").unwrap(), "PP");
        assert_eq!(request.headers().get("X-Session").unwrap(), "session");
        assert!(request.headers().get(header::REFERER).is_none());

        settings.padding_placement = XhttpPaddingPlacement::QueryInHeader;
        let request = apply_xhttp_headers(
            Request::builder()
                .method(Method::GET)
                .uri("https://example.com/reverse/"),
            &settings,
            "example.com",
            "PP",
            "session",
            false,
        )
        .unwrap()
        .body(())
        .unwrap();
        assert_eq!(
            request.headers().get("X-Pad").unwrap(),
            "https://example.com/reverse/?x_pad=PP"
        );

        settings.padding_placement = XhttpPaddingPlacement::Cookie;
        settings.session_placement =
            OutboundXhttpSessionPlacement::Cookie("x_session".to_string());
        settings
            .headers
            .insert("Cookie".to_string(), "existing=1".to_string());
        let request = apply_xhttp_headers(
            Request::builder()
                .method(Method::GET)
                .uri("https://example.com/reverse/"),
            &settings,
            "example.com",
            "PP",
            "session",
            false,
        )
        .unwrap()
        .body(())
        .unwrap();
        assert_eq!(
            request.headers().get(header::COOKIE).unwrap(),
            "existing=1; x_pad=PP; x_session=session"
        );
    }

    #[test]
    fn tokenish_padding_reuses_xhttp_server_generator() {
        let mut settings = settings();
        settings.padding_method =
            crate::config::server_config::XhttpPaddingMethod::Tokenish;
        settings.padding_from = 64;
        settings.padding_to = 64;
        let padding = xhttp_padding_value(&settings).unwrap();
        assert!(!padding.is_empty());
        assert!(padding.bytes().all(|byte| byte.is_ascii_alphanumeric()
            || byte == b'X'
            || byte == b'Z'));
    }

    #[test]
    fn session_id_is_uuid_v4_shape() {
        let id = xhttp_session_id();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert_eq!(&id[8..9], "-");
        assert_eq!(&id[13..14], "-");
        assert_eq!(&id[18..19], "-");
        assert_eq!(&id[23..24], "-");
    }

    #[test]
    fn packet_up_places_sequence_and_header_payload_like_xray() {
        let mut settings = settings();
        settings.mode = OutboundXhttpMode::PacketUp;
        settings.session_placement =
            OutboundXhttpSessionPlacement::Query("x_session".to_string());
        settings.seq_placement =
            OutboundXhttpSessionPlacement::Header("X-Seq".to_string());
        settings.uplink_data_placement = OutboundXhttpDataPlacement::Header;
        settings.uplink_data_key = "X-Data".to_string();
        settings.uplink_chunk_size = (3, 3);

        let uri = xhttp_request_uri_with_sequence(
            &settings,
            "example.com",
            "session",
            "XXXX",
            "7",
        )
        .expect("packet-up request URI");
        assert_eq!(
            uri.to_string(),
            "https://example.com/reverse?existing=1&x_session=session"
        );

        let request = apply_xhttp_packet_headers(
            Request::builder().method(Method::POST).uri(uri),
            &settings,
            "example.com",
            "XXXX",
            "session",
            "7",
            b"hello",
        )
        .expect("packet-up headers")
        .body(())
        .expect("packet-up request");
        assert_eq!(request.headers().get("X-Seq").unwrap(), "7");
        assert_eq!(request.headers().get("X-Data-0").unwrap(), "aGV");
        assert_eq!(request.headers().get("X-Data-1").unwrap(), "sbG");
        assert_eq!(request.headers().get("X-Data-2").unwrap(), "8");
        assert!(request.headers().get(header::CONTENT_TYPE).is_none());
    }

    #[test]
    fn packet_up_cookie_payload_keeps_custom_cookies_and_sequence() {
        let mut settings = settings();
        settings.mode = OutboundXhttpMode::PacketUp;
        settings.session_placement =
            OutboundXhttpSessionPlacement::Cookie("x_session".to_string());
        settings.seq_placement =
            OutboundXhttpSessionPlacement::Cookie("x_seq".to_string());
        settings.uplink_data_placement = OutboundXhttpDataPlacement::Cookie;
        settings.uplink_data_key = "x_data".to_string();
        settings.uplink_chunk_size = (64, 64);
        settings
            .headers
            .insert("Cookie".to_string(), "existing=1".to_string());

        let request = apply_xhttp_packet_headers(
            Request::builder()
                .method(Method::POST)
                .uri("https://example.com/reverse/session"),
            &settings,
            "example.com",
            "XXXX",
            "session",
            "9",
            b"packet",
        )
        .expect("packet-up headers")
        .body(())
        .expect("packet-up request");
        assert_eq!(
            request.headers().get(header::COOKIE).unwrap(),
            "existing=1; x_data_0=cGFja2V0; x_session=session; x_seq=9"
        );
    }

    #[tokio::test]
    async fn packet_up_h2_round_trips_chunked_stream_with_ordered_sequences() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local HTTP/2 fixture");
        let server_addr = listener.local_addr().expect("fixture address");
        let received_sequences = Arc::new(Mutex::new(Vec::new()));
        let sequences_for_service = Arc::clone(&received_sequences);
        let (downlink_tx, downlink_rx) = tokio::sync::mpsc::unbounded_channel();
        let downlink_rx = Arc::new(tokio::sync::Mutex::new(downlink_rx));
        let tx_for_service = downlink_tx.clone();
        let rx_for_service = Arc::clone(&downlink_rx);

        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept H2 client");
            let service = hyper::service::service_fn(
                move |request: Request<hyper::body::Incoming>| {
                    let sequences = Arc::clone(&sequences_for_service);
                    let tx = tx_for_service.clone();
                    let rx = Arc::clone(&rx_for_service);
                    async move {
                        let response_body = if request.method() == Method::GET {
                            let stream =
                                futures::stream::unfold(rx, |rx| async move {
                                    let next = rx.lock().await.recv().await;
                                    next.map(|bytes| (Ok(Frame::data(bytes)), rx))
                                });
                            StreamBody::new(stream).boxed_unsync()
                        } else {
                            let sequence = request
                                .uri()
                                .path()
                                .rsplit('/')
                                .next()
                                .expect("packet sequence path segment")
                                .parse::<u64>()
                                .expect("numeric packet sequence");
                            sequences
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(sequence);
                            let payload = request
                                .into_body()
                                .collect()
                                .await
                                .expect("collect packet payload")
                                .to_bytes();
                            tx.send(payload).expect("forward packet to downlink");
                            Empty::<Bytes>::new()
                                .map_err(|never: Infallible| match never {})
                                .boxed_unsync()
                        };
                        Ok::<_, Infallible>(
                            hyper::Response::builder()
                                .status(hyper::StatusCode::OK)
                                .body(response_body)
                                .expect("build packet-up fixture response"),
                        )
                    }
                },
            );
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(socket), service)
                .await
                .expect("serve packet-up H2 connection");
        });

        let raw = tokio::net::TcpStream::connect(server_addr)
            .await
            .expect("connect packet-up client");
        let server = NetLocation::from_ip_addr(server_addr.ip(), server_addr.port());
        let mut packet_settings = settings();
        packet_settings.mode = OutboundXhttpMode::PacketUp;
        packet_settings.padding_from = 1;
        packet_settings.padding_to = 1;
        packet_settings.max_each_post_bytes = (4, 4);
        packet_settings.min_posts_interval_ms = (0, 0);
        packet_settings.uplink_chunk_size = (64, 64);
        let mut stream =
            connect_xhttp_h2(Box::new(raw), &packet_settings, &server, None)
                .await
                .expect("connect XHTTP packet-up over HTTP/2");

        let payload = b"abcdefghijklmnop";
        stream
            .write_all(payload)
            .await
            .expect("write uplink payload");
        let mut echoed = vec![0; payload.len()];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut echoed))
            .await
            .expect("packet-up downlink timeout")
            .expect("read packet-up echo");
        assert_eq!(echoed, payload);
        assert_eq!(
            *received_sequences
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![0, 1, 2, 3]
        );

        drop(stream);
        drop(downlink_tx);
        server_task.abort();
    }
}
