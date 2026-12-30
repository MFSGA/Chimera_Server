use std::{io, net::SocketAddr};

use crate::address::{Address, BindLocation};

#[cfg(feature = "grpc_transport")]
pub(crate) mod grpc;
mod listener_plan;
#[cfg(feature = "mkcp")]
#[allow(dead_code)]
pub(crate) mod mkcp;
pub(crate) mod quic;
pub(crate) mod tcp;
pub(crate) mod udp;
pub(crate) mod xhttp;

/// Wait for the next QUIC connection attempt and surface endpoint-driver loss as
/// a listener failure. Quinn reports UDP socket I/O failure by terminating its
/// internal endpoint driver; a naturally completed accept is unexpected for
/// these server-owned endpoints and must reach generation-aware health.
#[cfg(any(feature = "hysteria", feature = "tuic", feature = "tls", test))]
#[allow(dead_code)] // Used by QUIC-based transports when their features are enabled.
pub(crate) async fn accept_quic_with_health(
    endpoint: &quinn::Endpoint,
    listener_kind: &'static str,
) -> std::io::Result<quinn::Incoming> {
    match endpoint.accept().await {
        Some(incoming) => Ok(incoming),
        None => {
            let error = std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                format!("{listener_kind} QUIC endpoint stopped accepting"),
            );
            tracing::error!(
                listener_kind,
                %error,
                "QUIC endpoint stopped unexpectedly; stopping listener task"
            );
            Err(error)
        }
    }
}

#[cfg(feature = "grpc_transport")]
pub(crate) use listener_plan::GrpcListenerPlan;
pub(crate) use listener_plan::{
    InboundListenerPlan, ListenerSecurityPlan, XhttpListenerPlan,
    compile_listener_plan,
};

/// Resolve once per receiver and expand only while preparing sockets. Every
/// port in a receiver shares the same address and authentication owner.
async fn listen_addresses(
    location: &BindLocation,
) -> io::Result<impl Iterator<Item = SocketAddr> + '_> {
    let ip = match location.address() {
        Address::Ipv4(ip) => (*ip).into(),
        Address::Ipv6(ip) => (*ip).into(),
        Address::Hostname(name) if name == "localhost" => {
            std::net::Ipv4Addr::LOCALHOST.into()
        }
        Address::Hostname(name) => tokio::net::lookup_host((name.as_str(), 0))
            .await?
            .next()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "listener address has no IP",
                )
            })?
            .ip(),
    };
    Ok(location
        .port_ranges()
        .flat_map(|(from, to)| from..=to)
        .map(move |port| SocketAddr::new(ip, port)))
}
