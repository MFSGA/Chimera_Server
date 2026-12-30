use std::{fmt::Debug, time::Duration};

use async_trait::async_trait;

use crate::{
    address::NetLocation,
    async_stream::{AsyncMessageStream, AsyncStream, AsyncTargetedMessageStream},
    runtime::InboundHandshakeRuntime,
    session::user::SessionIdentity,
    traffic::TrafficContext,
};

#[derive(Debug, Clone, Default)]
pub struct TcpServerConnectionContext {
    pub original_destination: Option<NetLocation>,
    pub peer_addr: Option<std::net::SocketAddr>,
    pub local_addr: Option<std::net::SocketAddr>,
    pub listener_addr: Option<std::net::SocketAddr>,
    pub server_name: Option<String>,
    pub alpn_protocol: Option<String>,
    /// Narrow capability used by built-in protocol handlers for handshake
    /// policy and dynamic inbound identity snapshots.
    pub handshake_runtime: Option<InboundHandshakeRuntime>,
}

impl TcpServerConnectionContext {
    pub fn inbound_handshake_runtime(&self) -> Option<InboundHandshakeRuntime> {
        self.handshake_runtime.clone()
    }
}

#[async_trait]
pub trait TcpServerHandler: Send + Sync + Debug {
    fn requires_original_destination(&self) -> bool {
        false
    }

    fn manages_handshake_timeout(&self) -> bool {
        false
    }

    #[allow(dead_code)] // Used by transports that own the pre-protocol handshake.
    fn pre_transport_handshake_timeout(
        &self,
        _context: &TcpServerConnectionContext,
    ) -> Option<Duration> {
        None
    }

    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult>;

    async fn setup_server_stream_with_context(
        &self,
        server_stream: Box<dyn AsyncStream>,
        _context: TcpServerConnectionContext,
    ) -> std::io::Result<TcpServerSetupResult> {
        self.setup_server_stream(server_stream).await
    }
}

pub enum TcpServerSetupResult {
    /// Transport wrappers may override the effective peer address while
    /// preserving the inner protocol/session outcome. This compatibility
    /// wrapper is normalized before the session dispatcher sees the result.
    #[allow(dead_code)]
    // Constructed by HTTP Upgrade and related transport wrappers.
    PeerAddrOverride {
        peer_addr: std::net::SocketAddr,
        inner: Box<TcpServerSetupResult>,
    },
    TcpForward {
        session_identity: SessionIdentity,
        remote_location: NetLocation,
        stream: Box<dyn AsyncStream>,
        need_initial_flush: bool,

        connection_success_response: Option<Box<[u8]>>,
        traffic_context: Option<TrafficContext>,
    },
    HttpPlainForward {
        remote_location: NetLocation,
        stream: Box<dyn AsyncStream>,
        request_head: Box<[u8]>,
        request_method: String,
        keep_alive: bool,
        next_handler: Box<dyn TcpServerHandler>,
        traffic_context: Option<TrafficContext>,
    },
    #[cfg(all(unix, feature = "vless"))]
    UnixFallback {
        address: std::sync::Arc<std::os::unix::net::SocketAddr>,
        stream: Box<dyn AsyncStream>,
        proxy_protocol_version: u8,
    },
    TcpFallback {
        remote_location: NetLocation,
        stream: Box<dyn AsyncStream>,
        proxy_protocol_version: u8,
        traffic_context: Option<TrafficContext>,
    },
    UdpAssociate {
        stream: Box<dyn AsyncStream>,
        udp_socket: std::sync::Arc<tokio::net::UdpSocket>,
        expected_client: std::net::SocketAddr,
        user_level: u32,
        traffic_context: Option<TrafficContext>,
    },
    BidirectionalUdp {
        session_identity: SessionIdentity,
        remote_location: NetLocation,
        stream: Box<dyn AsyncMessageStream>,
        traffic_context: Option<TrafficContext>,
    },
    #[allow(dead_code)] // Constructed by Trojan multi-target UDP handlers.
    MultiDirectionalUdp {
        stream: Box<dyn AsyncTargetedMessageStream>,
        traffic_context: Option<TrafficContext>,
    },
    SessionBasedUdp {
        session_identity: SessionIdentity,
        stream: Box<dyn crate::async_stream::AsyncSessionMessageStream>,
        traffic_context: Option<TrafficContext>,
    },
    #[cfg(feature = "vless-reverse")]
    ReversePortal {
        session_identity: SessionIdentity,
        reverse_tag: String,
        stream: Box<dyn AsyncStream>,
        connection_success_response: Option<Box<[u8]>>,
        traffic_context: Option<TrafficContext>,
    },
    /// The handler has synchronously completed processing this connection.
    /// This does not transfer ownership of detached/background tasks: any
    /// spawned work must already be registered with an existing lifecycle
    /// owner before this result is returned.
    #[allow(dead_code)]
    // Used by transport-handler tests and completion adapters.
    Completed,
}

/// Handler result after transport-only compatibility wrappers have been
/// removed. Session dispatch should match this type rather than depending on
/// wrapper-specific metadata such as a forwarded peer-address override.
pub(crate) enum TcpServerSetupOutcome {
    TcpForward {
        /// Unauthenticated fallback traffic cannot select a different target.
        fixed_destination: bool,
        remote_location: NetLocation,
        stream: Box<dyn AsyncStream>,
        need_initial_flush: bool,
        connection_success_response: Option<Box<[u8]>>,
        traffic_context: Option<TrafficContext>,
    },
    HttpPlainForward {
        remote_location: NetLocation,
        stream: Box<dyn AsyncStream>,
        request_head: Box<[u8]>,
        request_method: String,
        keep_alive: bool,
        next_handler: Box<dyn TcpServerHandler>,
        traffic_context: Option<TrafficContext>,
    },
    #[cfg(all(unix, feature = "vless"))]
    UnixFallback {
        address: std::sync::Arc<std::os::unix::net::SocketAddr>,
        stream: Box<dyn AsyncStream>,
        proxy_protocol_version: u8,
    },
    TcpFallback {
        remote_location: NetLocation,
        stream: Box<dyn AsyncStream>,
        proxy_protocol_version: u8,
        traffic_context: Option<TrafficContext>,
    },
    UdpAssociate {
        stream: Box<dyn AsyncStream>,
        udp_socket: std::sync::Arc<tokio::net::UdpSocket>,
        expected_client: std::net::SocketAddr,
        user_level: u32,
        traffic_context: Option<TrafficContext>,
    },
    BidirectionalUdp {
        remote_location: NetLocation,
        stream: Box<dyn AsyncMessageStream>,
        traffic_context: Option<TrafficContext>,
    },
    MultiDirectionalUdp {
        stream: Box<dyn AsyncTargetedMessageStream>,
        traffic_context: Option<TrafficContext>,
    },
    SessionBasedUdp {
        stream: Box<dyn crate::async_stream::AsyncSessionMessageStream>,
        traffic_context: Option<TrafficContext>,
    },
    #[cfg(feature = "vless-reverse")]
    ReversePortal {
        reverse_tag: String,
        stream: Box<dyn AsyncStream>,
        connection_success_response: Option<Box<[u8]>>,
        traffic_context: Option<TrafficContext>,
    },
    /// Connection processing is complete. No task ownership is transferred
    /// through this outcome.
    Completed,
}

pub(crate) struct NormalizedTcpServerSetup {
    pub session_identity: SessionIdentity,
    pub peer_addr_override: Option<std::net::SocketAddr>,
    pub outcome: TcpServerSetupOutcome,
}

impl TcpServerSetupResult {
    #[allow(dead_code)] // Used by transport wrappers that adjust response flushing.
    pub fn set_need_initial_flush(&mut self, need_initial_flush: bool) {
        if let TcpServerSetupResult::TcpForward {
            need_initial_flush: flush,
            ..
        } = self
        {
            *flush = need_initial_flush;
        }
    }

    pub(crate) fn into_normalized(self) -> NormalizedTcpServerSetup {
        let mut peer_addr_override = None;
        let mut result = self;
        loop {
            match result {
                TcpServerSetupResult::PeerAddrOverride { peer_addr, inner } => {
                    // Nested wrappers are applied from outer to inner, so the
                    // innermost transport is the effective peer source.
                    peer_addr_override = Some(peer_addr);
                    result = *inner;
                }
                TcpServerSetupResult::TcpForward {
                    session_identity,
                    remote_location,
                    stream,
                    need_initial_flush,
                    connection_success_response,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity,
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::TcpForward {
                            fixed_destination: false,
                            remote_location,
                            stream,
                            need_initial_flush,
                            connection_success_response,
                            traffic_context,
                        },
                    };
                }
                TcpServerSetupResult::HttpPlainForward {
                    remote_location,
                    stream,
                    request_head,
                    request_method,
                    keep_alive,
                    next_handler,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity: Default::default(),
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::HttpPlainForward {
                            remote_location,
                            stream,
                            request_head,
                            request_method,
                            keep_alive,
                            next_handler,
                            traffic_context,
                        },
                    };
                }
                #[cfg(all(unix, feature = "vless"))]
                TcpServerSetupResult::UnixFallback {
                    address,
                    stream,
                    proxy_protocol_version,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity: Default::default(),
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::UnixFallback {
                            address,
                            stream,
                            proxy_protocol_version,
                        },
                    };
                }
                TcpServerSetupResult::TcpFallback {
                    remote_location,
                    stream,
                    proxy_protocol_version,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity: Default::default(),
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::TcpFallback {
                            remote_location,
                            stream,
                            proxy_protocol_version,
                            traffic_context,
                        },
                    };
                }
                TcpServerSetupResult::UdpAssociate {
                    stream,
                    udp_socket,
                    expected_client,
                    user_level,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity: Default::default(),
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::UdpAssociate {
                            stream,
                            udp_socket,
                            expected_client,
                            user_level,
                            traffic_context,
                        },
                    };
                }
                TcpServerSetupResult::BidirectionalUdp {
                    session_identity,
                    remote_location,
                    stream,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity,
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::BidirectionalUdp {
                            remote_location,
                            stream,
                            traffic_context,
                        },
                    };
                }
                TcpServerSetupResult::MultiDirectionalUdp {
                    stream,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity: Default::default(),
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::MultiDirectionalUdp {
                            stream,
                            traffic_context,
                        },
                    };
                }
                TcpServerSetupResult::SessionBasedUdp {
                    session_identity,
                    stream,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity,
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::SessionBasedUdp {
                            stream,
                            traffic_context,
                        },
                    };
                }
                #[cfg(feature = "vless-reverse")]
                TcpServerSetupResult::ReversePortal {
                    session_identity,
                    reverse_tag,
                    stream,
                    connection_success_response,
                    traffic_context,
                } => {
                    return NormalizedTcpServerSetup {
                        session_identity,
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::ReversePortal {
                            reverse_tag,
                            stream,
                            connection_success_response,
                            traffic_context,
                        },
                    };
                }
                TcpServerSetupResult::Completed => {
                    return NormalizedTcpServerSetup {
                        session_identity: Default::default(),
                        peer_addr_override,
                        outcome: TcpServerSetupOutcome::Completed,
                    };
                }
            }
        }
    }
}
