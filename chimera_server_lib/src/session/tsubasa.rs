//! File-configured Tsubasa inbound. The wire driver authenticates and
//! multiplexes flows, while Chimera owns target selection and accounting.
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use tsubasa_wire::{
    profiles::ServerSettings,
    transport::{Datagram, Flow, Incoming, Listener, Stream},
};

use super::{dispatcher::TcpForward, policy_stream::RelayShutdown};
use crate::{
    address::NetLocation,
    async_stream::{AsyncPing, AsyncStream},
    config::{Transport, server_config::ServerConfig},
    outbound::{ResolvedUdpTarget, UdpRoutingContext},
    runtime::DataPlaneRuntime,
    traffic::{TrafficContext, register_connection},
    util::socket::new_socket2_udp_socket,
};

// Bound tasks as well as authenticated sessions. Never stall the listener
// waiting for a busy account to release a slot.
const MAX_FLOWS: usize = 1024;

pub(crate) async fn start(
    config: &ServerConfig,
    settings: &ServerSettings,
    runtime: DataPlaneRuntime,
) -> io::Result<JoinHandle<()>> {
    let bind = config
        .bind_location
        .single()?
        .to_socket_addr_nonblocking()
        .filter(|addr| addr.port() != 0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid Tsubasa bind")
        })?;
    if config.transport != Transport::Udp
        || config.quic_settings.is_some()
        || config.sniffing.is_some()
        || config.tcp_socket_policy.is_some()
        || config.tag.trim().is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid native Tsubasa listener",
        ));
    }
    let link = settings.validate()?;
    let users = settings.derive_users().await?;
    let socket = new_socket2_udp_socket(bind.is_ipv6(), None, Some(bind), false)?;
    let (mut incoming_flows, driver) =
        Listener::prepare(socket.into(), users, link)?;
    let tag: Arc<str> = config.tag.as_str().into();
    Ok(tokio::spawn(async move {
        let probes = udp::Batch::default();
        let permits = Arc::new(Semaphore::new(MAX_FLOWS));
        let cancel = CancellationToken::new();
        let _owner = cancel.clone().drop_guard();
        // Poll the socket driver inside the registered listener task.
        // Waiting for this task also waits for both socket handles to drop.
        tokio::pin!(driver);
        // The driver is the only producer. Drain queued handoffs before
        // polling it again so an OPEN burst cannot outrun its own consumer.
        // recv_many takes whatever is ready, without waiting to fill a batch.
        const ACCEPT_BATCH: usize = 32;
        let mut pending = Vec::with_capacity(ACCEPT_BATCH);
        loop {
            tokio::select! {
                biased;
                count = incoming_flows.recv_many(&mut pending, ACCEPT_BATCH) => {
                    if count == 0 {
                        return;
                    }
                }
                result = &mut driver => {
                    if let Err(e) = result {
                        tracing::error!(inbound = %tag, kind = ?e.kind(), "Tsubasa listener stopped");
                    }
                    return;
                }
            }
            for incoming in pending.drain(..) {
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    reject(&incoming.flow);
                    continue;
                };
                let child = cancel.clone();
                let probes = probes.clone();
                let rt = runtime.clone();
                let tag = tag.clone();
                if !runtime.spawn_inbound_connection(async move {
                    let _slot = permit;
                    tokio::select! {
                        biased;
                        _ = child.cancelled() => {}
                        result = forward(incoming, &tag, rt, bind, probes) => {
                            if let Err(e) = result {
                                tracing::debug!(inbound = %tag, kind = ?e.kind(), "Tsubasa flow stopped");
                            }
                        }
                    }
                }) {
                    return;
                }
            }
        }
    }))
}

fn reject(flow: &Flow) {
    match flow {
        Flow::Tcp(stream) => stream.reset(),
        Flow::Udp(packets) => packets.reset(),
    }
}

fn destination(raw: &str) -> io::Result<NetLocation> {
    let invalid =
        || io::Error::new(io::ErrorKind::InvalidData, "invalid Tsubasa target");
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err(invalid());
        }
        return Ok(NetLocation::from_ip_addr(addr.ip(), addr.port()));
    }
    let (host, port) = raw.split_once(':').ok_or_else(invalid)?;
    if host.is_empty()
        || host.len() > 253
        || host.contains(['[', ']', '/', '\\', '@', '#', '?'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
        || !port.bytes().all(|c| c.is_ascii_digit())
        || port.parse::<u16>().ok().is_none_or(|port| port == 0)
    {
        return Err(invalid());
    }
    NetLocation::from_str(raw, None).map_err(|_| invalid())
}

async fn forward(
    incoming: Incoming,
    tag: &str,
    runtime: DataPlaneRuntime,
    bind: SocketAddr,
    probes: udp::Batch,
) -> io::Result<()> {
    let target =
        destination(&incoming.target).inspect_err(|_| reject(&incoming.flow))?;
    let mut context = TrafficContext::new("tsubasa")
        .with_client_ip(incoming.source.ip())
        .with_inbound_tag(tag);
    // The optional shared password has no named identity. Never use a
    // credential or a client-supplied target as the routing label.
    if !incoming.user.is_empty() {
        context = context.with_identity(incoming.user.as_ref());
    }
    match incoming.flow {
        Flow::Tcp(stream) => {
            // Keep the TCP relay state out of every UDP task's future.
            Box::pin(
                TcpForward {
                    stream: Box::new(Relay(stream)),
                    remote_location: target,
                    resolver: runtime.resolver(),
                    runtime,
                    peer_addr: incoming.source,
                    local_addr: Some(bind),
                    traffic_context: Some(context),
                    connection_success_response: None,
                    vless_route: 0,
                    sniffing: None,
                    shutdown_policy: RelayShutdown::Propagate,
                }
                .run(),
            )
            .await
        }
        Flow::Udp(mut packets) => {
            runtime
                .traffic_policy()
                .apply_traffic_stats_policy(&mut context);
            let result = relay_udp(
                &mut packets,
                target,
                UdpRoutingContext {
                    inbound_tag: tag,
                    user: &incoming.user,
                    source_addr: incoming.source,
                    protocol: "tsubasa",
                    policy_identities: &[],
                    vless_route: 0,
                },
                bind,
                runtime,
                context,
                probes,
            )
            .await;
            if result.is_err() {
                packets.reset();
            }
            result
        }
    }
}

// A Streams datagram flow has exactly one destination. Keep the DNS answer,
// but check the active rules for every send and every reply. A connected
// socket also rejects responses from an unrelated sender.
async fn relay_udp(
    packets: &mut Datagram,
    target: NetLocation,
    flow: UdpRoutingContext<'_>,
    bind: SocketAddr,
    runtime: DataPlaneRuntime,
    mut traffic: TrafficContext,
    probes: udp::Batch,
) -> io::Result<()> {
    let idle = runtime.xray_connection_idle_timeout_for_level(0);
    let first = timeout(idle, packets.recv()).await??;
    let target = timeout(
        Duration::from_secs(60),
        ResolvedUdpTarget::resolve(
            &runtime.resolver(),
            target,
            &runtime.outbound_routing(),
        ),
    )
    .await??;
    let routing = runtime.outbound_routing();
    let route = target.prepare_route(&routing, flow, Some(bind));
    let _guard = register_connection(Some(&traffic));
    let mut upstream = None;
    let mut uploads = Vec::with_capacity(udp::BURST);
    uploads.push(first);
    let mut response = Vec::with_capacity(udp::RESPONSE_CAPACITY);
    // Rearm only if activity extended the idle window.
    let idle_check = tokio::time::sleep(idle);
    tokio::pin!(idle_check);
    let mut last_activity = Instant::now();
    let mut reader = udp::Reader::new(probes);
    let mut turns = udp::Turns::after_upload();
    loop {
        if !uploads.is_empty() {
            udp::upload(&mut upstream, &uploads, &route, &mut traffic).await?;
            #[cfg(target_os = "linux")]
            if uploads.len() > 1 {
                reader.expect_burst();
            }
            uploads.clear();
            last_activity = Instant::now();
        }
        let next = turns
            .wait(
                idle_check.as_mut(),
                packets.recv_many(&mut uploads, udp::BURST),
                async {
                    match &upstream {
                        Some(s) => udp::Reader::receive(s, &mut response).await,
                        None => std::future::pending().await,
                    }
                },
            )
            .await?;
        match next {
            udp::Event::Upload => {}
            udp::Event::Reply(read) => {
                if let Some(s) = &upstream {
                    reader
                        .reply(s, read, &mut response, packets, &route, &mut traffic)
                        .await?;
                }
                last_activity = Instant::now();
            }
            udp::Event::Idle => {
                let deadline = last_activity + idle;
                if Instant::now() >= deadline {
                    return Ok(());
                }
                idle_check.as_mut().reset(deadline);
            }
        }
        // Ready UDP bursts may complete without Tokio socket awaits.
        tokio::task::consume_budget().await;
    }
}

// The transport has its own heartbeat and no raw TCP descriptor.
struct Relay(Stream);
impl AsyncPing for Relay {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for Relay {}
impl AsyncRead for Relay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Relay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

mod udp;

#[cfg(test)]
mod tests;
