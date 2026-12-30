use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use socket2::SockRef;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use tokio::task::JoinHandle;

use crate::{
    address::{BindLocation, NetLocation},
    config::server_config::{InboundSniffingConfig, ServerConfig, TcpSocketPolicy},
    handler::tcp::{
        tcp_handler::{TcpServerConnectionContext, TcpServerHandler},
        tcp_handler_util::create_tcp_server_handler,
    },
    runtime::DataPlaneRuntime,
    session::dispatcher::process_stream_with_context,
};

use tracing::error;

pub(crate) use chimera_proxy_protocol::build_proxy_protocol_header;

pub(crate) const ACCEPT_ERROR_UNHEALTHY_AFTER: Duration = Duration::from_secs(5);
pub(crate) const ACCEPT_ERROR_MIN_FAILURES: u32 = 8;
pub(crate) const ACCEPT_ERROR_INITIAL_BACKOFF: Duration = Duration::from_millis(25);
pub(crate) const ACCEPT_ERROR_MAX_BACKOFF: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptErrorDisposition {
    Retry(Duration),
    Fatal,
}

#[derive(Debug)]
pub(crate) struct TcpAcceptHealth {
    first_failure: Option<Instant>,
    retry_backoff: Duration,
    consecutive_failures: u32,
}

impl Default for TcpAcceptHealth {
    fn default() -> Self {
        Self {
            first_failure: None,
            retry_backoff: ACCEPT_ERROR_INITIAL_BACKOFF,
            consecutive_failures: 0,
        }
    }
}

impl TcpAcceptHealth {
    fn reset(&mut self) {
        self.first_failure = None;
        self.retry_backoff = ACCEPT_ERROR_INITIAL_BACKOFF;
        self.consecutive_failures = 0;
    }

    pub(crate) fn record_success(&mut self) {
        self.reset();
    }

    fn classify_error(&mut self, error: &std::io::Error) -> AcceptErrorDisposition {
        self.classify_error_at(error, Instant::now())
    }

    pub(crate) fn classify_error_at(
        &mut self,
        error: &std::io::Error,
        now: Instant,
    ) -> AcceptErrorDisposition {
        use std::io::ErrorKind;

        match error.kind() {
            // These can describe one failed connection attempt rather than a
            // broken listening socket. Do not let a client-side abort poison
            // listener health.
            ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted => {
                self.reset();
                return AcceptErrorDisposition::Retry(Duration::ZERO);
            }
            ErrorKind::WouldBlock => {
                self.reset();
                return AcceptErrorDisposition::Retry(ACCEPT_ERROR_INITIAL_BACKOFF);
            }
            // A listening socket returning these states cannot meaningfully
            // recover by spinning in accept(). Normal shutdown aborts the task
            // before this path, so these indicate an unexpected listener fault.
            ErrorKind::BrokenPipe
            | ErrorKind::InvalidInput
            | ErrorKind::NotConnected
            | ErrorKind::Unsupported => {
                self.consecutive_failures =
                    self.consecutive_failures.saturating_add(1);
                return AcceptErrorDisposition::Fatal;
            }
            _ => {}
        }

        let first_failure = *self.first_failure.get_or_insert(now);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= ACCEPT_ERROR_MIN_FAILURES
            && now.saturating_duration_since(first_failure)
                >= ACCEPT_ERROR_UNHEALTHY_AFTER
        {
            return AcceptErrorDisposition::Fatal;
        }

        let backoff = self.retry_backoff;
        self.retry_backoff = self
            .retry_backoff
            .saturating_mul(2)
            .min(ACCEPT_ERROR_MAX_BACKOFF);
        AcceptErrorDisposition::Retry(backoff)
    }
}

pub(crate) async fn accept_tcp_with_health(
    listener: &tokio::net::TcpListener,
    health: &mut TcpAcceptHealth,
    listener_kind: &'static str,
) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(accepted) => {
                health.record_success();
                return Ok(accepted);
            }
            Err(error) => match health.classify_error(&error) {
                AcceptErrorDisposition::Retry(backoff) => {
                    error!(
                        listener_kind,
                        consecutive_failures = health.consecutive_failures,
                        retry_after_ms = backoff.as_millis(),
                        %error,
                        "listener accept failed; retrying"
                    );
                    if !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                    }
                }
                AcceptErrorDisposition::Fatal => {
                    error!(
                        listener_kind,
                        consecutive_failures = health.consecutive_failures,
                        %error,
                        "listener accept remained unhealthy; stopping listener task"
                    );
                    return Err(error);
                }
            },
        }
    }
}

/// Xray wraps the system listener with go-proxyproto (v0.16.0). Its
/// default ten-second deadline is independent of the HTTP request deadline.
/// Always run inside the accepted connection's owner, never in the accept loop.
pub(super) async fn proxy_endpoints(
    stream: &mut tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Option<(SocketAddr, SocketAddr)> {
    match tokio::time::timeout(
        Duration::from_secs(10),
        crate::handler::proxy_protocol::read_proxy_endpoints(stream),
    )
    .await
    {
        Ok(Ok(reported)) => {
            Some(reported.map_or((peer, local), |e| (e.source, e.destination)))
        }
        Ok(Err(error)) => {
            tracing::debug!(%peer,kind=?error.kind(),"rejected missing or invalid PROXY header");
            None
        }
        Err(_) => {
            tracing::debug!(%peer,"PROXY header deadline exceeded");
            None
        }
    }
}

/// Move the legacy per-transport flag into the physical listener. Keep the
/// original compiled config intact for queries. Clearing the handler copy
/// prevents a second read from the decrypted stream.
fn take_proxy_requirement(
    protocol: &mut crate::config::server_config::ServerProxyConfig,
) -> bool {
    #[cfg(any(feature = "tls", feature = "httpupgrade", feature = "ws"))]
    use crate::config::server_config::ServerProxyConfig;
    match protocol {
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => take_proxy_requirement(&mut config.inner),
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            std::mem::take(&mut config.accept_proxy_protocol)
        }
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => {
            use crate::util::option::OneOrSome;
            let targets = match targets.as_mut() {
                OneOrSome::One(target) => std::slice::from_mut(target),
                OneOrSome::Some(targets) => targets.as_mut_slice(),
            };
            let mut required = false;
            for target in targets {
                required |= std::mem::take(&mut target.accept_proxy_protocol);
            }
            required
        }
        _ => false,
    }
}

pub(crate) async fn start_tcp_server(
    config: ServerConfig,
    runtime: DataPlaneRuntime,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    Ok(prepare_tcp_server(config, runtime)
        .await?
        .into_iter()
        .map(tokio::spawn)
        .collect())
}

/// Return owned accept loops. The managed path supervises each loop. A
/// standalone handle instead owns their futures directly so joining it after
/// abort also guarantees every listener socket has been dropped.
pub(crate) async fn prepare_tcp_server(
    config: ServerConfig,
    runtime: DataPlaneRuntime,
) -> std::io::Result<Vec<impl std::future::Future<Output = ()> + Send + 'static>> {
    let ServerConfig {
        tag,
        bind_location,
        mut protocol,
        sniffing,
        mut tcp_socket_policy,
        ..
    } = config;

    tracing::info!("Starting {} TCP server at {}", &protocol, &bind_location);

    if take_proxy_requirement(&mut protocol) {
        tcp_socket_policy
            .get_or_insert_default()
            .accept_proxy_protocol = true;
    }
    let mut rules_stack = vec![];

    let tcp_handler: Arc<Box<dyn TcpServerHandler>> =
        Arc::new(create_tcp_server_handler(protocol, &tag, &mut rules_stack)?);
    tracing::debug!("TCP handler: {:?}", tcp_handler);

    let listeners =
        create_tcp_listeners(&bind_location, tcp_socket_policy.as_ref()).await?;
    let mut tasks = Vec::with_capacity(listeners.len());
    for (_, listener) in listeners {
        let tcp_handler = tcp_handler.clone();
        let runtime = runtime.clone();
        let sniffing = sniffing.clone();
        let tcp_socket_policy = tcp_socket_policy.clone();
        tasks.push(async move {
            if let Err(err) = run_tcp_server(
                listener,
                tcp_handler,
                runtime,
                sniffing,
                tcp_socket_policy,
            )
            .await
            {
                error!("TCP server stopped with error: {}", err);
            }
        });
    }
    Ok(tasks)
}

async fn run_tcp_server(
    listener: tokio::net::TcpListener,
    server_handler: Arc<Box<dyn TcpServerHandler>>,
    runtime: DataPlaneRuntime,
    sniffing: Option<InboundSniffingConfig>,
    tcp_socket_policy: Option<TcpSocketPolicy>,
) -> std::io::Result<()> {
    let resolver = runtime.resolver();
    let listener_addr = listener.local_addr()?;
    let require_proxy = tcp_socket_policy
        .as_ref()
        .is_some_and(|p| p.accept_proxy_protocol);

    let mut accept_health = TcpAcceptHealth::default();
    loop {
        let (mut stream, addr) =
            accept_tcp_with_health(&listener, &mut accept_health, "tcp").await?;
        if let Err(e) = stream.set_nodelay(true) {
            error!("Failed to set TCP nodelay: {}", e);
        }
        if let Some(policy) = tcp_socket_policy.as_ref()
            && let Err(error) =
                apply_tcp_socket_policy(&stream, listener_addr, addr, policy)
        {
            error!(
                peer = %addr,
                listener = %listener_addr,
                congestion = %policy.congestion,
                %error,
                "failed to apply inbound TCP socket policy"
            );
            continue;
        }
        let cloned_cache = resolver.clone();
        let cloned_handler = server_handler.clone();
        let connection_runtime = runtime.clone();
        let sniffing = sniffing.clone();

        runtime.spawn_inbound_connection(async move {
            let mut connection_context = match tcp_server_connection_context(
                &stream,
                cloned_handler.as_ref().as_ref(),
            ) {
                Ok(mut context) => {
                    context.peer_addr = Some(addr);
                    context.listener_addr = Some(listener_addr);
                    context.handshake_runtime =
                        Some(connection_runtime.inbound_handshake_runtime());
                    context
                }
                Err(error) => {
                    error!(
                        "{}:{} failed to read original destination: {}",
                        addr.ip(),
                        addr.port(),
                        error
                    );
                    return;
                }
            };
            let addr = if require_proxy {
                let local = connection_context.local_addr.unwrap_or(listener_addr);
                let Some((peer, local)) =
                    proxy_endpoints(&mut stream, addr, local).await
                else {
                    return;
                };
                connection_context.peer_addr = Some(peer);
                connection_context.local_addr = Some(local);
                peer
            } else {
                addr
            };
            if let Err(e) = process_stream_with_context(
                stream,
                cloned_handler,
                cloned_cache,
                addr,
                connection_runtime,
                connection_context,
                sniffing,
            )
            .await
            {
                error!("{}:{} finished with error: {:?}", addr.ip(), addr.port(), e);
            } else {
                tracing::debug!(
                    "{}:{} finished successfully",
                    addr.ip(),
                    addr.port()
                );
            }
        });
    }
}

/// Bind the entire group before any socket starts listening. A failure in
/// either phase drops all prepared sockets before a task can accept traffic.
pub(crate) async fn create_tcp_listeners(
    location: &BindLocation,
    policy: Option<&TcpSocketPolicy>,
) -> std::io::Result<Vec<(SocketAddr, tokio::net::TcpListener)>> {
    let sockets = super::listen_addresses(location)
        .await?
        .map(|addr| {
            bind_tcp_socket(addr, policy).inspect_err(|error| {
                error!(listener = %addr, %error, "failed to bind inbound TCP listener");
            })
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    sockets
        .into_iter()
        .map(|socket| {
            let listener = socket.listen(1024)?;
            Ok((listener.local_addr()?, listener))
        })
        .collect()
}

fn bind_tcp_socket(
    bind_addr: SocketAddr,
    policy: Option<&TcpSocketPolicy>,
) -> std::io::Result<tokio::net::TcpSocket> {
    let bind_interface = policy.and_then(|policy| policy.bind_interface.clone());
    let multipath = policy.is_some_and(|policy| policy.multipath);
    let socket = crate::util::socket::new_xray_tcp_listener_socket(
        bind_interface,
        bind_addr.is_ipv6(),
        multipath,
    )?;

    #[cfg(target_os = "linux")]
    if let Some(policy) = policy {
        let fd = socket.as_raw_fd();
        if policy.ipv6_only {
            if !bind_addr.is_ipv6() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "sockopt.v6only requires an IPv6 listener",
                ));
            }
            crate::util::socket::configure_ipv6_only(fd)?;
        }
        if let Some(mark) = policy.mark {
            crate::util::socket::configure_socket_mark(fd, mark)?;
        }
        if policy.tproxy.enabled() {
            crate::util::socket::configure_ip_transparent(fd)?;
        }
        if let Some(value) = policy.fast_open {
            crate::util::socket::configure_tcp_fast_open(fd, value)?;
        }
        if let Some(value) = policy.max_seg {
            crate::util::socket::configure_tcp_max_seg(fd, value)?;
        }
        crate::util::socket::configure_custom_sockopt(
            fd,
            if bind_addr.is_ipv6() { "tcp6" } else { "tcp4" },
            &policy.custom_sockopt,
        )?;
    }

    #[cfg(not(target_os = "linux"))]
    if policy.is_some_and(|policy| {
        policy.ipv6_only
            || policy.mark.is_some()
            || policy.tproxy.enabled()
            || policy.fast_open.is_some()
            || policy.max_seg.is_some()
            || !policy.custom_sockopt.is_empty()
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "configured inbound TCP listener socket options are unsupported on this platform",
        ));
    }

    socket.bind(bind_addr)?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_tcp_socket_policy(
    stream: &tokio::net::TcpStream,
    listener_addr: SocketAddr,
    peer_addr: SocketAddr,
    policy: &TcpSocketPolicy,
) -> std::io::Result<()> {
    let fd = stream.as_raw_fd();
    if !policy.congestion.is_empty() {
        crate::util::socket::set_tcp_congestion(fd, &policy.congestion)?;
    }
    if policy.keep_alive_idle != 0 || policy.keep_alive_interval != 0 {
        crate::util::socket::configure_tcp_keepalive(
            fd,
            policy.keep_alive_idle,
            policy.keep_alive_interval,
        )?;
    }
    if let Some(timeout_ms) = policy.user_timeout_ms {
        crate::util::socket::configure_tcp_user_timeout(fd, timeout_ms)?;
    }
    if let Some(value) = policy.window_clamp {
        crate::util::socket::configure_tcp_window_clamp(fd, value)?;
    }
    if let Some(brutal) = policy.brutal.as_ref() {
        let group_id =
            crate::util::socket::tcp_brutal_group_id(listener_addr, peer_addr);
        crate::util::socket::set_tcp_brutal_params(
            fd,
            brutal.rate_bytes_per_sec,
            brutal.cwnd_gain,
            group_id,
        )?;
        tracing::debug!(
            peer = %peer_addr,
            listener = %listener_addr,
            rate_bytes_per_sec = brutal.rate_bytes_per_sec,
            cwnd_gain = brutal.cwnd_gain,
            group_id,
            "configured TCP Brutal v2 inbound socket"
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_tcp_socket_policy(
    _stream: &tokio::net::TcpStream,
    _listener_addr: SocketAddr,
    _peer_addr: SocketAddr,
    policy: &TcpSocketPolicy,
) -> std::io::Result<()> {
    if policy.has_connection_options() {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "configured inbound TCP connection socket options are unsupported on this platform",
        ))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn tcp_server_connection_context(
    stream: &tokio::net::TcpStream,
    server_handler: &dyn TcpServerHandler,
) -> std::io::Result<TcpServerConnectionContext> {
    let local_addr = stream.local_addr()?;
    if !server_handler.requires_original_destination() {
        return Ok(TcpServerConnectionContext {
            original_destination: None,
            local_addr: Some(local_addr),
            ..TcpServerConnectionContext::default()
        });
    }

    let socket = SockRef::from(stream);
    let original_destination = if stream.local_addr()?.is_ipv6() {
        socket.original_dst_v6()?
    } else {
        socket.original_dst_v4()?
    };
    let original_destination =
        original_destination.as_socket().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SO_ORIGINAL_DST returned a non-IP socket address",
            )
        })?;

    Ok(TcpServerConnectionContext {
        original_destination: Some(NetLocation::from_ip_addr(
            original_destination.ip(),
            original_destination.port(),
        )),
        local_addr: Some(local_addr),
        ..TcpServerConnectionContext::default()
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn tcp_server_connection_context(
    stream: &tokio::net::TcpStream,
    server_handler: &dyn TcpServerHandler,
) -> std::io::Result<TcpServerConnectionContext> {
    if server_handler.requires_original_destination() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "dokodemo-door followRedirect is supported only on Linux",
        ));
    }

    Ok(TcpServerConnectionContext {
        original_destination: None,
        local_addr: Some(stream.local_addr()?),
        ..TcpServerConnectionContext::default()
    })
}
