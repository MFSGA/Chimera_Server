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
    net::UdpSocket,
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
    outbound::{ResolvedUdpTarget, UdpRoute, UdpRoutingContext},
    runtime::DataPlaneRuntime,
    traffic::{TrafficContext, record_transfer_ref, register_connection},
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
        let permits = Arc::new(Semaphore::new(MAX_FLOWS));
        let cancel = CancellationToken::new();
        let _owner = cancel.clone().drop_guard();
        // Poll the socket driver inside the registered listener task.
        // Waiting for this task also waits for both socket handles to drop.
        tokio::pin!(driver);
        loop {
            let incoming = tokio::select! {
                result = &mut driver => {
                    if let Err(e) = result {
                        tracing::error!(inbound = %tag, kind = ?e.kind(), "Tsubasa listener stopped");
                    }
                    return;
                }
                flow = incoming_flows.recv() => {
                    let Some(flow) = flow else { return };
                    flow
                }
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                reject(&incoming.flow);
                continue;
            };
            let child = cancel.clone();
            let rt = runtime.clone();
            let tag = tag.clone();
            if !runtime.spawn_inbound_connection(async move {
                let _slot = permit;
                tokio::select! {
                    biased;
                    _ = child.cancelled() => {}
                    result = forward(incoming, &tag, rt, bind) => {
                        if let Err(e) = result {
                            tracing::debug!(inbound = %tag, kind = ?e.kind(), "Tsubasa flow stopped");
                        }
                    }
                }
            }) {
                return;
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
            .run()
            .await
        }
        Flow::Udp(mut packets) => {
            runtime
                .traffic_policy()
                .apply_traffic_stats_policy(&mut context);
            let result = relay_udp(
                &mut packets,
                target,
                incoming.source,
                bind,
                runtime,
                context,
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
    source: SocketAddr,
    bind: SocketAddr,
    runtime: DataPlaneRuntime,
    mut traffic: TrafficContext,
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
    let route = target.prepare_route(
        &routing,
        UdpRoutingContext {
            inbound_tag: traffic.inbound_tag.as_deref().unwrap_or_default(),
            user: traffic.identity.as_deref().unwrap_or_default(),
            source_addr: source,
            protocol: "tsubasa",
            policy_identities: &[],
            vless_route: 0,
        },
        Some(bind),
    );
    let _guard = register_connection(Some(&traffic));
    let mut socket: Option<UdpSocket> = None;
    let mut response = vec![0; 65536];
    // One timer for the flow. Let the original deadline wake us and
    // rearm only when activity has extended the idle window.
    let idle_check = tokio::time::sleep(idle);
    tokio::pin!(idle_check);
    let mut last_activity = Instant::now();
    let mut pending = Some(first);
    loop {
        let data = if let Some(first) = pending.take() {
            Some(first)
        } else {
            tokio::select! {
                message = packets.recv() => Some(message?),
                received = async {
                    match &socket {
                        Some(s) => s.recv(&mut response).await,
                        None => std::future::pending().await,
                    }
                } => {
                    // Drain a short burst without rebuilding the select for
                    // every response. A routing update can take effect between
                    // packets, and only accepted payloads count as traffic.
                    let mut len = received?;
                    const BURST: usize = 8;
                    for slot in 0..BURST {
                        if let UdpRoute::Forward { tag, .. } = route()? {
                            traffic.outbound_tag = tag;
                            if packets.send_if_fits(&response[..len])? {
                                record_transfer_ref(Some(&traffic), 0, len as u64);
                            }
                        }
                        if slot + 1 == BURST {
                            break;
                        }
                        let Some(s) = &socket else { break };
                        match s.try_recv(&mut response) {
                            Ok(n) => len = n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                    last_activity = Instant::now();
                    None
                }
                _ = &mut idle_check => {
                    let deadline = last_activity + idle;
                    if Instant::now() >= deadline {
                        return Ok(());
                    }
                    idle_check.as_mut().reset(deadline);
                    continue;
                }
            }
        };
        let Some(data) = data else { continue };
        match route()? {
            UdpRoute::Blackhole { tag } => {
                traffic.outbound_tag = Some(tag);
                record_transfer_ref(Some(&traffic), data.len() as u64, 0);
            }
            UdpRoute::Forward { address, tag } => {
                traffic.outbound_tag = tag;
                let outbound = match &socket {
                    Some(s) => s,
                    None => {
                        let local = if address.is_ipv6() {
                            SocketAddr::from(([0u16; 8], 0))
                        } else {
                            SocketAddr::from(([0u8; 4], 0))
                        };
                        let s = UdpSocket::bind(local).await?;
                        s.connect(address).await?;
                        socket.insert(s)
                    }
                };
                let len = outbound.send(&data).await?;
                record_transfer_ref(Some(&traffic), len as u64, 0);
            }
        }
        last_activity = Instant::now();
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

#[cfg(test)]
mod tests;
