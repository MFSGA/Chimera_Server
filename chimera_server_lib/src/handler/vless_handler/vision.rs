use std::{io, sync::Arc};

use async_trait::async_trait;
use tokio::io::AsyncReadExt;

#[cfg(any(feature = "tls", feature = "reality"))]
use crate::config::server_config::VlessFallback;
#[cfg(feature = "reality")]
use crate::reality::{RealityServerConnection, RealityTlsStream};
use crate::{
    async_stream::AsyncStream,
    config::server_config::VlessUser,
    handler::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult},
    util::prefixed_stream::PrefixedStream,
};

#[cfg(feature = "tls")]
use super::tls_vision::{RustlsVisionSession, VisionRecordIo};
use super::{
    CompiledVlessUsers, ParsedVlessUser, authorize_reverse_command, finish_request,
    parse_vless_users,
    protocol::{
        COMMAND_MUX, COMMAND_RVS, COMMAND_TCP, ParsedVlessHeader, XTLS_VISION_FLOW,
        read_request_header,
    },
    vision_stream::VisionServerStream,
};
#[cfg(any(feature = "tls", feature = "reality"))]
use super::{
    fallback::{Entry, matched, read_entry, vless_fallback_result},
    reality_vision_stream::RealityVisionServerStream,
};

#[derive(Debug)]
pub struct VisionVlessTcpHandler {
    users: Arc<CompiledVlessUsers>,
    inbound_tag: String,
}

#[cfg(feature = "reality")]
pub async fn setup_reality_mixed_vless_server_stream(
    tls_stream: RealityTlsStream<Box<dyn AsyncStream>, RealityServerConnection>,
    users: &CompiledVlessUsers,
    fallbacks: &[VlessFallback],
    server_name: &str,
    inbound_tag: &str,
) -> io::Result<TcpServerSetupResult> {
    setup_secure(
        tls_stream,
        users,
        fallbacks,
        inbound_tag,
        true,
        // REALITY does not select ALPN on this path. Never substitute
        // client-offered protocol names for a negotiated protocol.
        |_, prefix| matched(fallbacks, server_name, "", prefix),
        |stream, user_id, padding| {
            // Bytes coalesced with the VLESS header still belong to the Vision body.
            let (tcp, mut session) = stream.into_inner();
            let initial = RealityVisionServerStream::<
                Box<dyn AsyncStream>,
                RealityServerConnection,
            >::drain_plaintext_from_session(&mut session)?;
            Ok(Box::new(
                RealityVisionServerStream::new(tcp, session, user_id, &initial)?
                    .with_padding(padding),
            ))
        },
    )
    .await
}

#[cfg(feature = "tls")]
pub async fn setup_tls_mixed_vless_server_stream(
    tls_stream: tokio_rustls::server::TlsStream<
        VisionRecordIo<Box<dyn AsyncStream>>,
    >,
    users: &CompiledVlessUsers,
    fallbacks: &[VlessFallback],
    inbound_tag: &str,
) -> io::Result<TcpServerSetupResult> {
    let vision_supported = tls_stream.get_ref().1.protocol_version()
        == Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_3);
    setup_secure(
        tls_stream,
        users,
        fallbacks,
        inbound_tag,
        vision_supported,
        |stream, prefix| {
            let connection = stream.get_ref().1;
            matched(
                fallbacks,
                connection.server_name().unwrap_or_default(),
                connection
                    .alpn_protocol()
                    .and_then(|v| std::str::from_utf8(v).ok())
                    .unwrap_or_default(),
                prefix,
            )
        },
        |stream, user_id, padding| {
            let (io, connection) = stream.into_inner();
            let mut session = io.session(connection);
            let initial = RealityVisionServerStream::<
                VisionRecordIo<Box<dyn AsyncStream>>,
                RustlsVisionSession,
            >::drain_plaintext_from_session(&mut session)?;
            Ok(Box::new(
                RealityVisionServerStream::new(io, session, user_id, &initial)?
                    .with_padding(padding),
            ))
        },
    )
    .await
}

#[cfg(any(feature = "tls", feature = "reality"))]
async fn setup_secure<'a, S: AsyncStream + 'static>(
    mut stream: S,
    users: &CompiledVlessUsers,
    fallbacks: &[VlessFallback],
    inbound_tag: &str,
    vision_supported: bool,
    choose: impl FnOnce(&S, &[u8]) -> io::Result<&'a VlessFallback>,
    vision_tcp: impl FnOnce(
        S,
        [u8; 16],
        super::Padding,
    ) -> io::Result<Box<dyn AsyncStream>>,
) -> io::Result<TcpServerSetupResult> {
    let header = match read_entry(&mut stream, users, fallbacks).await? {
        Entry::Request(header) => header,
        Entry::Unauthenticated(prefix) => {
            let fallback = choose(&stream, &prefix)?;
            return Ok(vless_fallback_result(fallback, prefix, Box::new(stream)));
        }
    };
    let user =
        super::find_vless_user(users, &header.user_id, inbound_tag, "vision")?;
    authorize_reverse_command(user.reverse_tag.is_some(), header.command)?;
    if header.flow == XTLS_VISION_FLOW && !vision_supported {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Vision requires outer TLS 1.3",
        ));
    }
    finish_secure(stream, user, inbound_tag, header, vision_tcp).await
}

/// Vision protects the Mux carrier. Its logical destinations must all be UDP.
/// Keep the outer security layer for the whole carrier; only a TCP flow may
/// transition to Direct. An empty flow uses the ordinary VLESS response header.
pub(super) async fn finish_secure<S: AsyncStream + 'static>(
    stream: S,
    user: &ParsedVlessUser,
    inbound_tag: &str,
    header: ParsedVlessHeader,
    vision_tcp: impl FnOnce(
        S,
        [u8; 16],
        super::Padding,
    ) -> io::Result<Box<dyn AsyncStream>>,
) -> io::Result<TcpServerSetupResult> {
    let stream: Box<dyn AsyncStream> = match header.flow.as_str() {
        "" if user.flow == XTLS_VISION_FLOW && header.command == COMMAND_MUX => {
            // Xray isMuxAndNotXUDP recognizes the first single-XUDP session
            // (ID 0, network UDP). Preserve all bytes for full frame validation.
            let mut stream = stream;
            let mut prefix = [0; 7];
            stream.read_exact(&mut prefix).await?;
            if prefix[2..4] != [0, 0] || prefix[6] != 2 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "empty Vision flow requires single XUDP",
                ));
            }
            Box::new(PrefixedStream::new(
                prefix.to_vec(),
                Box::new(stream) as Box<dyn AsyncStream>,
            ))
        }
        "" if user.flow == XTLS_VISION_FLOW && header.command == COMMAND_TCP => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "client flow is empty but account requires xtls-rprx-vision",
            ));
        }
        "" => Box::new(stream),
        XTLS_VISION_FLOW => {
            if user.flow != XTLS_VISION_FLOW {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "account is not allowed to use flow xtls-rprx-vision",
                ));
            }
            validate_vision_request_flow(&header.flow, header.command)?;
            if matches!(header.command, COMMAND_MUX | COMMAND_RVS) {
                Box::new(
                    VisionServerStream::new(Box::new(stream), header.user_id)
                        .with_padding(user.padding),
                )
            } else {
                vision_tcp(stream, header.user_id, user.padding)?
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown request flow",
            ));
        }
    };
    finish_request(stream, user, inbound_tag, header)
}

impl VisionVlessTcpHandler {
    pub fn new(users: &[VlessUser], inbound_tag: &str) -> Self {
        Self {
            users: Arc::new(parse_vless_users(users)),
            inbound_tag: inbound_tag.to_owned(),
        }
    }

    async fn setup_server_stream_with_users(
        &self,
        users: &CompiledVlessUsers,
        mut stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let header = read_request_header(&mut stream).await?;
        let user = super::find_vless_user(
            users,
            &header.user_id,
            &self.inbound_tag,
            "vision",
        )?;
        authorize_reverse_command(user.reverse_tag.is_some(), header.command)?;
        if header.command != COMMAND_RVS {
            validate_vision_request_flow(&header.flow, header.command)?;
        }
        finish_secure(
            stream,
            user,
            &self.inbound_tag,
            header,
            |stream, id, padding| {
                Ok(Box::new(
                    VisionServerStream::new(stream, id).with_padding(padding),
                ))
            },
        )
        .await
    }
}

#[async_trait]
impl TcpServerHandler for VisionVlessTcpHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        self.setup_server_stream_with_users(&self.users, server_stream)
            .await
    }

    async fn setup_server_stream_with_context(
        &self,
        server_stream: Box<dyn AsyncStream>,
        context: crate::handler::tcp::tcp_handler::TcpServerConnectionContext,
    ) -> std::io::Result<TcpServerSetupResult> {
        let dynamic_users = context
            .inbound_handshake_runtime()
            .as_ref()
            .and_then(|runtime| runtime.vless_users_snapshot(&self.inbound_tag));
        let users = dynamic_users.as_deref().unwrap_or(self.users.as_ref());
        self.setup_server_stream_with_users(users, server_stream)
            .await
    }
}

fn validate_vision_request_flow(
    request_flow: &str,
    command: u8,
) -> std::io::Result<()> {
    if request_flow != XTLS_VISION_FLOW {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("vision inbound requires flow {XTLS_VISION_FLOW}"),
        ));
    }

    if !matches!(command, COMMAND_TCP | COMMAND_MUX | COMMAND_RVS) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Vision requires TCP, a UDP-only Mux carrier or Reverse",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_vision_request_flow;
    use crate::handler::vless_handler::CompiledVlessUsers;
    use crate::handler::vless_handler::protocol::XTLS_VISION_FLOW;

    #[tokio::test]
    async fn vision_carrier_authorizes_only_xudp_and_preserves_authenticated_identity()
     {
        use super::*;
        use crate::{
            address::NetLocation,
            async_stream::{SessionMessage, test_support::duplex},
            handler::vless_handler::vision_pad::pad_with_uuid_and_command,
        };
        use std::{future::poll_fn, pin::Pin};
        use tokio::io::AsyncWriteExt;

        let users = parse_vless_users(&[VlessUser {
            testseed: Vec::new(),
            user_id: "3ac9b383-75a1-431c-8184-106c80eb2273".into(),
            user_label: "carrier-owner".into(),
            user_level: 2,
            flow: XTLS_VISION_FLOW.into(),
            reverse: None,
        }]);
        let user = users.iter().next().unwrap();
        let user_id = user.user_id_bytes.as_ref().try_into().unwrap();
        // Metadata length, ID 0, New + Data, network, port, IPv4 and payload.
        let packet = [0, 12, 0, 0, 1, 1, 2, 0, 53, 1, 127, 0, 0, 1, 0, 1, 42];
        for (explicit, network, id) in [
            (true, 2, 0),
            (true, 1, 0),
            (false, 2, 0),
            (false, 1, 0),
            (false, 2, 1),
        ] {
            let (mut tx, rx) = duplex(2048);
            let mut body = packet;
            body[6] = network;
            body[3] = id;
            if explicit {
                let padded =
                    pad_with_uuid_and_command(&body, &user_id, 1, false).unwrap();
                tx.write_all(&padded).await.unwrap();
            } else {
                tx.write_all(&body).await.unwrap();
            }
            let header = ParsedVlessHeader {
                user_id,
                flow: if explicit {
                    XTLS_VISION_FLOW.into()
                } else {
                    String::new()
                },
                command: COMMAND_MUX,
                remote_location: NetLocation::from_str("v1.mux.cool:0", None)
                    .unwrap(),
            };
            let result = finish_secure(rx, user, "vision", header, |_, _, _| {
                panic!("carrier must not transition to Direct")
            })
            .await;
            if !explicit && (network != 2 || id != 0) {
                assert!(
                    matches!(result, Err(e) if e.kind()==io::ErrorKind::PermissionDenied)
                );
                continue;
            }
            let TcpServerSetupResult::SessionBasedUdp {
                mut stream,
                traffic_context,
                ..
            } = result.unwrap()
            else {
                panic!("expected mux")
            };
            assert_eq!(
                traffic_context.unwrap().identity.as_deref(),
                Some("carrier-owner")
            );
            let data =
                poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx))
                    .await;
            if network == 2 {
                assert!(
                    matches!(data,Ok(SessionMessage::Data{payload,..}) if payload==[42])
                );
            } else {
                assert!(
                    matches!(data,Err(e) if e.kind()==io::ErrorKind::Unsupported)
                );
            }
        }
    }

    #[test]
    fn unmatched_vision_user_errors_do_not_echo_the_user_id() {
        let users = CompiledVlessUsers::default();
        let user_id = [0x42; 16];
        let user_id_hex: String =
            user_id.iter().map(|byte| format!("{byte:02x}")).collect();

        let error =
            super::super::find_vless_user(&users, &user_id, "vision-test", "vision")
                .expect_err("unknown user must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "invalid VLESS user id");
        assert!(!error.to_string().contains(&user_id_hex));
    }

    #[test]
    fn vision_accepts_mux_but_rejects_unknown_commands() {
        validate_vision_request_flow(XTLS_VISION_FLOW, super::COMMAND_MUX).unwrap();
        assert!(validate_vision_request_flow(XTLS_VISION_FLOW, 0xfe).is_err());
    }

    #[cfg(feature = "vless-reverse")]
    use tokio::io::AsyncWriteExt;

    #[cfg(feature = "vless-reverse")]
    use crate::async_stream::test_support::duplex;

    #[cfg(feature = "vless-reverse")]
    use super::VisionVlessTcpHandler;
    #[cfg(feature = "vless-reverse")]
    use crate::{
        config::server_config::{VlessReverseConfig, VlessUser},
        handler::{
            tcp::tcp_handler::TcpServerHandler,
            vless_handler::{parse_hex, protocol::COMMAND_RVS},
        },
    };

    #[test]
    fn validate_vision_request_flow_requires_vision_marker() {
        let err = validate_vision_request_flow("", 1)
            .expect_err("vision handler should require vision flow");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn validate_vision_request_flow_rejects_native_udp() {
        let err = validate_vision_request_flow(XTLS_VISION_FLOW, 2)
            .expect_err("vision handler should reject udp");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn validate_vision_request_flow_accepts_tcp() {
        validate_vision_request_flow(XTLS_VISION_FLOW, 1)
            .expect("vision handler should accept tcp header shape");
    }

    #[cfg(feature = "vless-reverse")]
    #[tokio::test]
    async fn vision_user_snapshot_preserves_reverse_command_boundary() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = VisionVlessTcpHandler::new(
            &[VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "reverse-user".into(),
                user_level: 0,
                flow: String::new(),
                reverse: Some(VlessReverseConfig {
                    tag: "reverse-out".into(),
                }),
            }],
            "vision-reverse-test",
        );
        let (mut client, server) = duplex(128);
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(user_id));
        request.push(0);
        request.push(COMMAND_RVS);
        client
            .write_all(&request)
            .await
            .expect("write reverse VLESS request");

        let result = handler.setup_server_stream(Box::new(server)).await.unwrap();
        assert!(
            matches!(result, super::TcpServerSetupResult::ReversePortal { reverse_tag, .. } if reverse_tag == "reverse-out")
        );
    }
}
