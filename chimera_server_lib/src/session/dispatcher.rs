use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{io::AsyncWriteExt, time::timeout};

use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    config::server_config::InboundSniffingConfig,
    handler::{
        http::relay_plain_http_response,
        socks::run_udp_relay_with_expected_client,
        tcp::tcp_handler::{
            TcpServerConnectionContext, TcpServerHandler, TcpServerSetupOutcome,
            TcpServerSetupResult,
        },
    },
    outbound::{
        InboundRoutingMetadata, TcpOutboundConnection,
        connect_tcp_outbound_with_routing_metadata,
    },
    resolver::Resolver,
    runtime::DataPlaneRuntime,
    session::{
        policy_stream::{
            RelayShutdown, copy_bidirectional_with_timeouts_and_accounting,
        },
        sniff::{SniffedRoutePlan, build_sniffed_route_plan, sniff_stream_protocol},
        tcp_relay::{self, RelayProgressReporter},
        udp::{run_bidirectional_udp, run_multi_directional_udp, run_mux_carrier},
    },
    traffic::{MeteredConnection, TrafficContext},
    transport::tcp::build_proxy_protocol_header,
    util::prefixed_stream::PrefixedStream,
};

use tracing::{info, warn};

fn normalize_tcp_fallback(
    setup_outcome: TcpServerSetupOutcome,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
) -> std::io::Result<TcpServerSetupOutcome> {
    match setup_outcome {
        TcpServerSetupOutcome::TcpFallback {
            remote_location,
            stream,
            proxy_protocol_version,
            traffic_context,
        } => {
            let stream: Box<dyn AsyncStream> = if proxy_protocol_version == 0 {
                stream
            } else {
                let prefix = build_proxy_protocol_header(
                    proxy_protocol_version,
                    peer_addr,
                    local_addr,
                )?;
                Box::new(PrefixedStream::new(prefix, stream))
            };
            Ok(TcpServerSetupOutcome::TcpForward {
                fixed_destination: true,
                remote_location,
                stream,
                need_initial_flush: false,
                connection_success_response: None,
                traffic_context,
            })
        }
        outcome => Ok(outcome),
    }
}

pub(crate) fn normalize_setup_result(
    setup_result: TcpServerSetupResult,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
) -> std::io::Result<(
    SocketAddr,
    TcpServerSetupOutcome,
    super::user::SessionIdentity,
)> {
    let normalized = setup_result.into_normalized();
    let peer_addr = normalized.peer_addr_override.unwrap_or(peer_addr);
    normalize_tcp_fallback(normalized.outcome, peer_addr, local_addr)
        .map(|setup_outcome| (peer_addr, setup_outcome, normalized.session_identity))
}

pub(crate) fn routing_identity(
    traffic_context: Option<&TrafficContext>,
) -> (&str, &str) {
    let inbound_tag = traffic_context
        .and_then(|context| context.inbound_tag.as_deref())
        .unwrap_or_default();
    let user = traffic_context
        .and_then(|context| context.identity.as_deref())
        .unwrap_or_default();
    (inbound_tag, user)
}

pub(crate) fn stream_connection_context(
    runtime: &DataPlaneRuntime,
    local_addr: Option<SocketAddr>,
) -> TcpServerConnectionContext {
    TcpServerConnectionContext {
        local_addr,
        handshake_runtime: Some(runtime.inbound_handshake_runtime()),
        ..TcpServerConnectionContext::default()
    }
}

async fn setup_server_stream<AS>(
    stream: AS,
    server_handler: Arc<Box<dyn TcpServerHandler>>,
    connection_context: TcpServerConnectionContext,
) -> std::io::Result<TcpServerSetupResult>
where
    AS: AsyncStream + 'static,
{
    server_handler
        .setup_server_stream_with_context(Box::new(stream), connection_context)
        .await
}

async fn setup_routed_client_stream(
    resolver: &Arc<dyn Resolver>,
    remote_location: &NetLocation,
    runtime: &DataPlaneRuntime,
    traffic: &mut Option<TrafficContext>,
    peer_addr: SocketAddr,
    mut metadata: InboundRoutingMetadata,
) -> std::io::Result<Option<TcpOutboundConnection>> {
    if let Some(context) = traffic.as_mut() {
        metadata.inbound_protocol = Some(context.protocol.to_string());
        // Policy aliases are consumed by routing. Counters retain the primary identity.
        metadata.policy_identities = std::mem::take(&mut context.policy_identities);
    }
    let (inbound_tag, user) = routing_identity(traffic.as_ref());
    connect_tcp_outbound_with_routing_metadata(
        resolver,
        remote_location,
        runtime,
        inbound_tag,
        user,
        peer_addr,
        metadata,
    )
    .await
}

#[cfg(all(test, feature = "vless-reverse"))]
pub(crate) async fn process_stream_with_sniffing_and_local_addr<AS>(
    stream: AS,
    server_handler: Arc<Box<dyn TcpServerHandler>>,
    resolver: Arc<dyn Resolver>,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    runtime: DataPlaneRuntime,
    sniffing: Option<InboundSniffingConfig>,
) -> std::io::Result<()>
where
    AS: AsyncStream + 'static,
{
    let connection_context = stream_connection_context(&runtime, local_addr);
    process_stream_with_context(
        stream,
        server_handler,
        resolver,
        peer_addr,
        runtime,
        connection_context,
        sniffing,
    )
    .await
}

pub(crate) async fn process_stream_with_context<AS>(
    stream: AS,
    server_handler: Arc<Box<dyn TcpServerHandler>>,
    resolver: Arc<dyn Resolver>,
    peer_addr: SocketAddr,
    runtime: DataPlaneRuntime,
    connection_context: TcpServerConnectionContext,
    sniffing: Option<InboundSniffingConfig>,
) -> std::io::Result<()>
where
    AS: AsyncStream + 'static,
{
    process_stream_with_options(
        stream,
        server_handler,
        resolver,
        peer_addr,
        runtime,
        connection_context,
        TcpRelayOptions {
            sniffing,
            shutdown_policy: RelayShutdown::Propagate,
            on_interrupt: None,
        },
    )
    .await
}

/// Keep the optional panel lease alive until the transport has dropped
/// both halves of the interrupted logical stream.
pub(crate) struct InterruptedStream {
    #[cfg(feature = "api")]
    _lease: Option<Arc<super::control::Lease>>,
}
pub(crate) type InterruptStream = Box<dyn FnOnce(InterruptedStream) + Send>;

pub(crate) struct TcpRelayOptions {
    pub(crate) sniffing: Option<InboundSniffingConfig>,
    pub(crate) shutdown_policy: RelayShutdown,
    pub(crate) on_interrupt: Option<InterruptStream>,
}

pub(crate) async fn process_stream_with_options<AS>(
    stream: AS,
    server_handler: Arc<Box<dyn TcpServerHandler>>,
    resolver: Arc<dyn Resolver>,
    peer_addr: SocketAddr,
    runtime: DataPlaneRuntime,
    connection_context: TcpServerConnectionContext,
    mut options: TcpRelayOptions,
) -> std::io::Result<()>
where
    AS: AsyncStream + 'static,
{
    // Take the fence before the handler obtains its credential snapshot.
    #[cfg(feature = "api")]
    let ticket = runtime.session_scope().map(|scope| scope.handshake());
    let local_addr = connection_context.local_addr;
    let handler_manages_handshake_timeout =
        server_handler.manages_handshake_timeout();
    tracing::info!("prepare to setup server stream");
    let setup_result = if handler_manages_handshake_timeout {
        setup_server_stream(stream, server_handler, connection_context.clone())
            .await
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("failed to setup server stream: {}", e),
                )
            })?
    } else {
        match timeout(
            Duration::from_secs(60),
            setup_server_stream(stream, server_handler, connection_context.clone()),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("failed to setup server stream: {}", e),
                ));
            }
            Err(elapsed) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("server setup timed out: {}", elapsed),
                ));
            }
        }
    };
    let (peer_addr, outcome, identity) =
        normalize_setup_result(setup_result, peer_addr, local_addr)?;
    #[cfg(feature = "api")]
    let lease = if let Some(ticket) = ticket {
        // These values come from a successful account lookup, before policy
        // or statistics transformation. Fallbacks carry no user context.
        match &outcome {
            TcpServerSetupOutcome::TcpForward {
                traffic_context: Some(ctx),
                ..
            }
            | TcpServerSetupOutcome::BidirectionalUdp {
                traffic_context: Some(ctx),
                ..
            }
            | TcpServerSetupOutcome::MultiDirectionalUdp {
                traffic_context: Some(ctx),
                ..
            }
            | TcpServerSetupOutcome::SessionBasedUdp {
                traffic_context: Some(ctx),
                ..
            } => {
                let (tag, identity) = routing_identity(Some(ctx));
                Some(ticket.register(tag, ctx.protocol, identity)?)
            }
            _ => None,
        }
    } else {
        None
    };
    let on_interrupt = options.on_interrupt.take();
    let relay = forward(
        outcome,
        resolver,
        peer_addr,
        runtime,
        connection_context,
        options,
        &identity,
    );
    // Pin the large relay once. Moving it into a second future would
    // reserve a second copy of its state on every accepted connection.
    #[cfg(feature = "api")]
    let lease = lease.map(Arc::new);
    let interrupted = {
        let relay = std::pin::pin!(relay);
        #[cfg(feature = "api")]
        if let Some(lease) = lease.as_ref() {
            // The panel snapshots its targets after account publication.
            // A second cancellation signal here could release this lease
            // before that snapshot and silently undercount the receipt.
            let owned = super::udp::OWNER.scope(Arc::clone(lease), relay);
            tokio::select! {
                biased;
                _ = lease.interrupted() => None,
                result = owned => Some(result),
            }
        } else {
            identity.lifetime.until_revoked(relay).await
        }
        #[cfg(not(feature = "api"))]
        identity.lifetime.until_revoked(relay).await
    };
    if let Some(result) = interrupted {
        return result;
    }
    // Forwarding resources and accounting guards have gone away before
    // the managed lease can acknowledge a transport-level interruption.
    if let Some(interrupt) = on_interrupt {
        interrupt(InterruptedStream {
            #[cfg(feature = "api")]
            _lease: lease,
        });
    }
    tracing::debug!(
        event = "user_session_interrupted",
        "closing interrupted logical session"
    );
    Ok(())
}

async fn forward(
    mut setup_outcome: TcpServerSetupOutcome,
    resolver: Arc<dyn Resolver>,
    mut peer_addr: SocketAddr,
    runtime: DataPlaneRuntime,
    connection_context: TcpServerConnectionContext,
    options: TcpRelayOptions,
    identity: &super::user::SessionIdentity,
) -> std::io::Result<()> {
    let TcpRelayOptions {
        sniffing,
        shutdown_policy,
        ..
    } = options;
    let traffic_policy = runtime.traffic_policy();
    let local_addr = connection_context.local_addr;
    while matches!(
        &setup_outcome,
        TcpServerSetupOutcome::HttpPlainForward { .. }
    ) {
        let TcpServerSetupOutcome::HttpPlainForward {
            remote_location,
            stream: mut server_stream,
            request_head,
            request_method,
            keep_alive,
            next_handler,
            traffic_context,
        } = setup_outcome
        else {
            unreachable!("HTTP plain-forward loop only accepts HTTP results");
        };
        let mut traffic_context =
            traffic_context.map(|context| context.with_client_ip(peer_addr.ip()));
        if let Some(context) = traffic_context.as_mut() {
            traffic_policy.apply_traffic_stats_policy(context);
        }
        let connection = match timeout(
            Duration::from_secs(60),
            setup_routed_client_stream(
                &resolver,
                &remote_location,
                &runtime,
                &mut traffic_context,
                peer_addr,
                InboundRoutingMetadata {
                    local_addr,
                    ..InboundRoutingMetadata::default()
                },
            ),
        )
        .await
        {
            Ok(Ok(Some(result))) => result,
            Ok(Ok(None)) => {
                let _ = server_stream.shutdown().await;
                return Ok(());
            }
            Ok(Err(error)) => {
                let _ = server_stream.shutdown().await;
                return Err(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to setup HTTP client stream to {}: {}",
                        remote_location, error
                    ),
                ));
            }
            Err(elapsed) => {
                let _ = server_stream.shutdown().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "HTTP client setup to {} timed out: {}",
                        remote_location, elapsed
                    ),
                ));
            }
        };
        let session =
            MeteredConnection::new(traffic_context, connection.outbound_tag);
        let mut client_stream = session.download(connection.stream);
        client_stream.write_all(&request_head).await?;
        client_stream.flush().await?;
        session.record(request_head.len() as u64, 0);

        let response_reusable = relay_plain_http_response(
            &mut client_stream,
            &mut server_stream,
            &request_method,
        )
        .await?;
        let _ = client_stream.shutdown().await;
        if !keep_alive || !response_reusable {
            let _ = server_stream.shutdown().await;
            return Ok(());
        }

        let next_result = if next_handler.manages_handshake_timeout() {
            match next_handler
                .setup_server_stream_with_context(
                    server_stream,
                    connection_context.clone(),
                )
                .await
            {
                Ok(result) => result,
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        } else {
            match timeout(
                Duration::from_secs(60),
                next_handler.setup_server_stream_with_context(
                    server_stream,
                    connection_context.clone(),
                ),
            )
            .await
            {
                Ok(Ok(result)) => result,
                Ok(Err(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    return Ok(());
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => return Ok(()),
            }
        };
        (peer_addr, setup_outcome, _) =
            normalize_setup_result(next_result, peer_addr, local_addr)?;
    }

    match setup_outcome {
        TcpServerSetupOutcome::TcpForward {
            remote_location,
            fixed_destination,
            stream,
            need_initial_flush: _need_initial_flush,
            connection_success_response,
            traffic_context,
        } => {
            TcpForward {
                vless_route: identity.vless_route,
                remote_location,
                stream,
                connection_success_response,
                traffic_context,
                resolver,
                peer_addr,
                local_addr,
                runtime,
                sniffing: if fixed_destination { None } else { sniffing },
                shutdown_policy,
            }
            .run()
            .await
        }
        TcpServerSetupOutcome::HttpPlainForward { .. } => {
            unreachable!(
                "HTTP plain-forward results must be handled before generic forwarding"
            )
        }
        #[cfg(all(unix, feature = "vless"))]
        TcpServerSetupOutcome::UnixFallback {
            address,
            mut stream,
            proxy_protocol_version,
        } => {
            if proxy_protocol_version != 0 {
                let header = build_proxy_protocol_header(
                    proxy_protocol_version,
                    peer_addr,
                    local_addr,
                )?;
                stream = Box::new(PrefixedStream::new(header, stream));
            }
            // Local sockets have no routable IP destination. Only an explicit
            // operator-configured endpoint is eligible for this path.
            let target = tokio::net::unix::SocketAddr::from((*address).clone());
            let mut peer = timeout(
                Duration::from_secs(60),
                tokio::net::UnixStream::connect_addr(&target),
            )
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "VLESS Unix fallback timed out",
                )
            })?
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("VLESS Unix fallback connect failed: {e}"),
                )
            })?;
            let progress =
                RelayProgressReporter::new(MeteredConnection::new(None, None));
            copy_bidirectional_with_timeouts_and_accounting(
                &mut stream,
                &mut peer,
                traffic_policy.policy_relay_timeouts(0),
                &progress,
                shutdown_policy,
            )
            .await?;
            Ok(())
        }
        TcpServerSetupOutcome::TcpFallback { .. } => {
            unreachable!("fallback result must be normalized before forwarding")
        }
        TcpServerSetupOutcome::UdpAssociate {
            stream,
            udp_socket,
            expected_client,
            user_level,
            traffic_context,
        } => {
            let mut traffic_context = traffic_context
                .map(|context| context.with_client_ip(peer_addr.ip()));
            if let Some(context) = traffic_context.as_mut() {
                traffic_policy.apply_traffic_stats_policy(context);
            }
            let resolver = runtime.resolver();
            run_udp_relay_with_expected_client(
                udp_socket,
                stream,
                resolver,
                runtime,
                Some(expected_client),
                user_level,
                traffic_context,
            )
            .await
        }
        TcpServerSetupOutcome::BidirectionalUdp {
            remote_location,
            stream,
            mut traffic_context,
        } => {
            if let Some(context) = traffic_context.as_mut() {
                traffic_policy.apply_traffic_stats_policy(context);
            }
            run_bidirectional_udp(
                stream,
                remote_location,
                resolver,
                runtime,
                peer_addr,
                InboundRoutingMetadata {
                    local_addr,
                    vless_route: identity.vless_route,
                    ..Default::default()
                },
                traffic_context,
            )
            .await
        }
        TcpServerSetupOutcome::MultiDirectionalUdp {
            stream,
            mut traffic_context,
        } => {
            if let Some(context) = traffic_context.as_mut() {
                traffic_policy.apply_traffic_stats_policy(context);
            }
            run_multi_directional_udp(
                stream,
                resolver,
                runtime,
                peer_addr,
                local_addr,
                traffic_context,
            )
            .await
        }
        TcpServerSetupOutcome::SessionBasedUdp {
            stream,
            mut traffic_context,
        } => {
            if let Some(context) = traffic_context.as_mut() {
                traffic_policy.apply_traffic_stats_policy(context);
            }
            run_mux_carrier(
                stream,
                runtime,
                peer_addr,
                local_addr,
                traffic_context,
                sniffing,
                identity.clone(),
            )
            .await
        }
        #[cfg(feature = "vless-reverse")]
        TcpServerSetupOutcome::ReversePortal {
            reverse_tag,
            stream,
            connection_success_response,
            mut traffic_context,
        } => {
            if let Some(context) = traffic_context.as_mut() {
                context.client_ip = Some(peer_addr.ip());
                traffic_policy.apply_traffic_stats_policy(context);
            }
            let deadline = traffic_policy.xray_handshake_timeout_for_level(
                traffic_context.as_ref().map_or(0, |ctx| ctx.user_level),
            );
            let (endpoint, mut stream) = runtime
                .acquire_reverse_link(
                    &reverse_tag,
                    &identity.lifetime,
                    stream,
                    deadline,
                )
                .await?;
            if let Some(data) = connection_success_response {
                stream.write_all(&data).await?;
                stream.flush().await?;
            }
            let lease = runtime
                .attach_reverse_worker(&reverse_tag, &endpoint, stream, traffic_context)
                .await
                .map_err(|error| {
                    std::io::Error::new(
                        error.kind(),
                        format!(
                            "failed to register VLESS Reverse portal {reverse_tag}: {error}"
                        ),
                    )
                })?;
            info!(
                reverse_tag = %reverse_tag,
                worker_id = lease.worker_id(),
                "registered VLESS Reverse Portal worker"
            );
            lease.run().await
        }
        TcpServerSetupOutcome::Completed => Ok(()),
    }
}

/// A logical TCP flow, regardless of whether it owns a physical connection
/// or shares a Multiplex carrier. Routing and accounting run once per target.
pub(super) struct TcpForward {
    pub vless_route: u32,
    pub stream: Box<dyn AsyncStream>,
    pub remote_location: NetLocation,
    pub connection_success_response: Option<Box<[u8]>>,
    pub traffic_context: Option<TrafficContext>,
    pub resolver: Arc<dyn Resolver>,
    pub peer_addr: SocketAddr,
    pub local_addr: Option<SocketAddr>,
    pub runtime: DataPlaneRuntime,
    pub sniffing: Option<InboundSniffingConfig>,
    pub shutdown_policy: RelayShutdown,
}

impl TcpForward {
    pub(super) async fn run(self) -> std::io::Result<()> {
        let Self {
            vless_route,
            stream: mut server_stream,
            remote_location,
            connection_success_response,
            traffic_context,
            resolver,
            peer_addr,
            local_addr,
            runtime,
            sniffing,
            shutdown_policy,
        } = self;
        let traffic_policy = runtime.traffic_policy();
        let mut traffic_context =
            traffic_context.map(|context| context.with_client_ip(peer_addr.ip()));
        if let Some(context) = traffic_context.as_mut() {
            traffic_policy.apply_traffic_stats_policy(context);
        }
        let (sniffed_stream, sniffed_metadata) =
            sniff_stream_protocol(server_stream, sniffing.as_ref()).await?;
        server_stream = sniffed_stream;
        let SniffedRoutePlan {
            outbound_target: outbound_remote_location,
            mut routing_metadata,
        } = build_sniffed_route_plan(
            sniffing.as_ref(),
            sniffed_metadata,
            &remote_location,
            local_addr,
        );
        routing_metadata.vless_route = vless_route;
        let setup_client_stream_future = timeout(
            Duration::from_secs(60),
            setup_routed_client_stream(
                &resolver,
                &outbound_remote_location,
                &runtime,
                &mut traffic_context,
                peer_addr,
                routing_metadata,
            ),
        );

        let connection = match setup_client_stream_future.await {
            Ok(Ok(Some(result))) => result,
            Ok(Ok(None)) => {
                let _ = server_stream.shutdown().await;
                return Ok(());
            }
            Ok(Err(e)) => {
                let _ = server_stream.shutdown().await;
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to setup client stream to {}: {}",
                        outbound_remote_location, e
                    ),
                ));
            }
            Err(elapsed) => {
                let _ = server_stream.shutdown().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "client setup to {} timed out: {}",
                        outbound_remote_location, elapsed
                    ),
                ));
            }
        };
        let user_level = traffic_context
            .as_ref()
            .map_or(0, |context| context.user_level);
        let session =
            MeteredConnection::new(traffic_context, connection.outbound_tag);
        let progress = RelayProgressReporter::new(session);
        let mut client_stream = connection.stream;

        if let Some(data) = connection_success_response {
            server_stream.write_all(&data).await?;
        }

        let relay_timeouts = traffic_policy.policy_relay_timeouts(user_level);
        let copy_result = copy_bidirectional_with_timeouts_and_accounting(
            &mut server_stream,
            &mut client_stream,
            relay_timeouts,
            &progress,
            shutdown_policy,
        )
        .await;

        let (_, _) =
            futures::join!(server_stream.shutdown(), client_stream.shutdown());
        let copy_result = match copy_result {
            Ok(result) => result,
            Err(error) => {
                if let Some(partial) = tcp_relay::partial_result_from_error(&error) {
                    warn!(
                        relay_backend = partial.configured_backend(),
                        relay_path = partial.effective_path(),
                        relay_fallback = partial
                            .fallback_reason()
                            .unwrap_or("none"),
                        bypassed_upload = partial.bypassed_left_to_right,
                        bypassed_download = partial.bypassed_right_to_left,
                        %error,
                        "tcp forward stopped after relay error: client->remote {} bytes, remote->client {} bytes",
                        partial.left_to_right,
                        partial.right_to_left,
                    );
                }
                return Err(error);
            }
        };

        info!(
            relay_backend = copy_result.configured_backend(),
            relay_path = copy_result.effective_path(),
            relay_fallback = copy_result.fallback_reason().unwrap_or("none"),
            bypassed_upload = copy_result.bypassed_left_to_right,
            bypassed_download = copy_result.bypassed_right_to_left,
            "tcp forward to {} completed: client->remote {} bytes, remote->client {} bytes",
            outbound_remote_location,
            copy_result.left_to_right,
            copy_result.right_to_left,
        );
        Ok(())
    }
}
