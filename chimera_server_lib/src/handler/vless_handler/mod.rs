#![cfg(feature = "vless")]

use std::{collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use tokio::io::ReadBuf;
use tracing::warn;

use crate::{
    async_stream::AsyncStream,
    config::server_config::{VlessFallback, VlessUser},
    traffic::TrafficContext,
};

#[cfg(feature = "vless-encryption")]
mod encryption;
#[cfg(feature = "vless-encryption")]
pub(crate) use encryption::EncryptedVlessHandler;
mod fallback;
pub(crate) mod protocol;
#[cfg(any(feature = "tls", feature = "reality", feature = "vless-encryption"))]
mod reality_vision_stream;
#[cfg(feature = "tls")]
mod tls_vision;
mod udp_stream;
mod vision;
mod vision_pad;
#[cfg(any(feature = "tls", feature = "reality", feature = "vless-encryption"))]
mod vision_session;
mod vision_stream;
#[cfg(any(feature = "tls", feature = "reality", feature = "vless-encryption"))]
mod vision_tls;
mod vision_unpad;

use self::{
    fallback::{Entry, matched, read_entry, vless_fallback_result},
    protocol::{
        COMMAND_MUX, COMMAND_RVS, COMMAND_TCP, ParsedVlessHeader, XTLS_VISION_FLOW,
    },
    udp_stream::VlessUdpStream,
};
use super::{
    tcp::tcp_handler::{
        TcpServerConnectionContext, TcpServerHandler, TcpServerSetupResult,
    },
    xudp::message_stream::XudpMessageStream,
};
use vision_pad::Padding;
use vision_unpad::{UnpadCommand, VisionUnpadder};

#[cfg(feature = "tls")]
pub(crate) use tls_vision::VisionRecordIo;
pub use vision::VisionVlessTcpHandler;
#[cfg(feature = "reality")]
pub use vision::setup_reality_mixed_vless_server_stream;
#[cfg(feature = "tls")]
pub(crate) use vision::setup_tls_mixed_vless_server_stream;

const SERVER_RESPONSE_HEADER: &[u8] = &[0u8, 0u8];

#[derive(Debug, Clone)]
pub(crate) struct ParsedVlessUser {
    pub user_id_bytes: Box<[u8]>,
    pub user_id: String,
    pub user_label: String,
    pub flow: String,
    pub user_level: u32,
    pub reverse_tag: Option<String>,
    padding: Padding,
    pub(crate) lifetime: crate::session::user::UserLifetime,
}

#[derive(Debug, Default)]
pub(crate) struct CompiledVlessUsers {
    users: Vec<ParsedVlessUser>,
    by_id: HashMap<[u8; 16], usize>,
}

impl CompiledVlessUsers {
    /// Only the first entry for a wire ID can authenticate. Preserve that
    /// account's lifetime across unrelated edits, never across a replacement.
    pub(crate) fn managed(users: &[VlessUser], previous: Option<&Self>) -> Self {
        let mut next = parse_vless_users(users);
        for (id, index) in &next.by_id {
            let user = &mut next.users[*index];
            user.lifetime = previous
                .and_then(|old| old.find(id))
                .filter(|old| {
                    old.user_label == user.user_label
                        && old.user_id == user.user_id
                        && old.user_level == user.user_level
                        && old.flow == user.flow
                        && old.padding == user.padding
                        && old.reverse_tag == user.reverse_tag
                })
                .map(|old| old.lifetime.clone())
                .unwrap_or_else(|| {
                    #[cfg(feature = "vless-reverse")]
                    if let Some(tag) = &user.reverse_tag {
                        return crate::session::user::UserLifetime::managed_reverse(
                            tag,
                        );
                    }
                    crate::session::user::UserLifetime::managed()
                });
        }
        next
    }

    pub(crate) fn revoke_replaced_by(&self, next: &Self) {
        for (id, index) in &self.by_id {
            let lifetime = &self.users[*index].lifetime;
            if !next
                .find(id)
                .is_some_and(|user| lifetime.same_instance(&user.lifetime))
            {
                lifetime.revoke();
            }
        }
    }

    pub(crate) fn find(&self, user_id: &[u8]) -> Option<&ParsedVlessUser> {
        let user_id: &[u8; 16] = user_id.try_into().ok()?;
        self.by_id
            .get(&chimera_vless_wire::split_id(*user_id).0)
            .and_then(|index| self.users.get(*index))
    }

    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &ParsedVlessUser> {
        self.users.iter()
    }
}

#[derive(Debug)]
pub struct VlessTcpHandler {
    users: Arc<CompiledVlessUsers>,
    fallbacks: Vec<VlessFallback>,
    inbound_tag: String,
}

impl VlessTcpHandler {
    #[cfg(test)]
    pub fn new(users: &[VlessUser], inbound_tag: &str) -> Self {
        Self::new_with_fallbacks(users, &[], inbound_tag)
    }

    pub fn new_with_fallbacks(
        users: &[VlessUser],
        fallbacks: &[VlessFallback],
        inbound_tag: &str,
    ) -> Self {
        Self {
            users: Arc::new(parse_vless_users(users)),
            fallbacks: fallbacks.to_vec(),
            inbound_tag: inbound_tag.to_string(),
        }
    }
}

pub(crate) fn parse_vless_users(users: &[VlessUser]) -> CompiledVlessUsers {
    let parsed_users = users
        .iter()
        .map(|user| ParsedVlessUser {
            // Use the same UUID and short-ID rules as config validation.
            // Invalid programmatic entries must not enter the 16-byte index.
            user_id_bytes: crate::outbound::parse_xray_uuid(&user.user_id)
                .map(Box::<[u8]>::from)
                .unwrap_or_default(),
            user_id: user.user_id.clone(),
            user_label: user.user_label.clone(),
            flow: user.flow.clone(),
            user_level: user.user_level,
            padding: Padding::from_seed(&user.testseed),
            lifetime: Default::default(),
            reverse_tag: user.reverse.as_ref().map(|reverse| reverse.tag.clone()),
        })
        .collect::<Vec<_>>();
    let mut by_id = HashMap::with_capacity(parsed_users.len());
    let mut conflicts = std::collections::HashSet::new();
    for (index, user) in parsed_users.iter().enumerate() {
        if let Ok(user_id) = <[u8; 16]>::try_from(user.user_id_bytes.as_ref()) {
            // File and management inputs reject ambiguous keys before
            // publication. Keep first-match behavior for identical raw
            // programmatic entries constructed outside the compiler.
            let key = chimera_vless_wire::split_id(user_id).0;
            let first = *by_id.entry(key).or_insert(index);
            if parsed_users[first].user_id_bytes != user.user_id_bytes {
                conflicts.insert(key);
            }
        }
    }
    // A direct Rust caller may have bypassed the file/API compiler.
    // Fail closed only for the conflicting route aliases.
    for key in conflicts {
        by_id.remove(&key);
    }
    CompiledVlessUsers {
        users: parsed_users,
        by_id,
    }
}

pub fn users_require_vision(users: &[VlessUser]) -> bool {
    users.iter().any(|user| user.flow == XTLS_VISION_FLOW)
}

impl VlessTcpHandler {
    async fn setup_server_stream_with_metadata(
        &self,
        users: &CompiledVlessUsers,
        mut server_stream: Box<dyn AsyncStream>,
        server_name: &str,
        alpn: &str,
        handshake_timeout: Option<Duration>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let handshake_deadline =
            handshake_timeout.map(|timeout| tokio::time::Instant::now() + timeout);

        let authentication = read_entry(&mut server_stream, users, &self.fallbacks);
        let header = match handshake_deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, authentication)
                .await
                .map_err(|_| vless_handshake_timeout_error())??,
            None => authentication.await?,
        };
        let header = match header {
            Entry::Request(header) => header,
            Entry::Unauthenticated(prefix) => {
                let fallback = matched(&self.fallbacks, server_name, alpn, &prefix)?;
                return Ok(vless_fallback_result(fallback, prefix, server_stream));
            }
        };
        let user =
            find_vless_user(users, &header.user_id, &self.inbound_tag, "standard")?;
        authorize_reverse_command(user.reverse_tag.is_some(), header.command)?;
        validate_request_flow(&user.flow, &header.flow, header.command)?;
        finish_request(server_stream, user, &self.inbound_tag, header)
    }
}

/// The protocol owns admission and reply framing. A Vision body adapter writes
/// the VLESS response itself, before the first padded response frame.
fn finish_request(
    server_stream: Box<dyn AsyncStream>,
    user: &ParsedVlessUser,
    inbound_tag: &str,
    header: ParsedVlessHeader,
) -> std::io::Result<TcpServerSetupResult> {
    let session_identity = crate::session::user::SessionIdentity {
        lifetime: user.lifetime.clone(),
        vless_route: u32::from(chimera_vless_wire::split_id(header.user_id).1),
    };
    let ParsedVlessHeader {
        command,
        remote_location,
        flow,
        ..
    } = header;
    let vision = flow == XTLS_VISION_FLOW;
    let traffic_context = Some(
        TrafficContext::new("vless")
            .with_identity(user.user_label.clone())
            .with_policy_identity(user.user_id.clone())
            .with_inbound_tag(inbound_tag.to_owned())
            .with_user_level(user.user_level),
    );

    match command {
        COMMAND_TCP => Ok(TcpServerSetupResult::TcpForward {
            remote_location,
            stream: server_stream,
            need_initial_flush: !vision,
            connection_success_response: (!vision)
                .then(|| SERVER_RESPONSE_HEADER.to_vec().into_boxed_slice()),
            session_identity,
            traffic_context,
        }),
        protocol::COMMAND_UDP => Ok(TcpServerSetupResult::BidirectionalUdp {
            remote_location,
            stream: Box::new(VlessUdpStream::new(server_stream)),
            session_identity,
            traffic_context,
        }),
        COMMAND_MUX => Ok(TcpServerSetupResult::SessionBasedUdp {
            stream: Box::new(
                XudpMessageStream::with_write_prefix(
                    server_stream,
                    if vision {
                        Vec::new()
                    } else {
                        SERVER_RESPONSE_HEADER.to_vec()
                    },
                )
                .allow_tcp(user.flow != XTLS_VISION_FLOW),
            ),
            session_identity,
            traffic_context,
        }),
        #[cfg(feature = "vless-reverse")]
        COMMAND_RVS => Ok(TcpServerSetupResult::ReversePortal {
            reverse_tag: user
                .reverse_tag
                .clone()
                .expect("authorized Reverse command requires a reverse tag"),
            stream: server_stream,
            connection_success_response: (!vision)
                .then(|| SERVER_RESPONSE_HEADER.to_vec().into_boxed_slice()),
            session_identity,
            traffic_context,
        }),
        unknown_protocol_type => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Unknown requested protocol: {unknown_protocol_type}"),
        )),
    }
}

#[async_trait]
impl TcpServerHandler for VlessTcpHandler {
    fn manages_handshake_timeout(&self) -> bool {
        true
    }

    fn pre_transport_handshake_timeout(
        &self,
        context: &TcpServerConnectionContext,
    ) -> Option<Duration> {
        context
            .inbound_handshake_runtime()
            .map(|runtime| runtime.xray_handshake_timeout_for_level(0))
    }

    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        self.setup_server_stream_with_metadata(
            &self.users,
            server_stream,
            "",
            "",
            None,
        )
        .await
    }

    async fn setup_server_stream_with_context(
        &self,
        server_stream: Box<dyn AsyncStream>,
        context: TcpServerConnectionContext,
    ) -> std::io::Result<TcpServerSetupResult> {
        let handshake_runtime = context.inbound_handshake_runtime();
        let handshake_timeout = handshake_runtime
            .as_ref()
            .map(|runtime| runtime.xray_handshake_timeout_for_level(0));
        let dynamic_users = handshake_runtime
            .as_ref()
            .and_then(|runtime| runtime.vless_users_snapshot(&self.inbound_tag));
        let users = dynamic_users.as_deref().unwrap_or(self.users.as_ref());
        self.setup_server_stream_with_metadata(
            users,
            server_stream,
            context.server_name.as_deref().unwrap_or(""),
            context.alpn_protocol.as_deref().unwrap_or(""),
            handshake_timeout,
        )
        .await
    }
}

fn vless_handshake_timeout_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "VLESS handshake timed out")
}

pub(crate) fn authorize_reverse_command(
    reverse_only: bool,
    command: u8,
) -> std::io::Result<()> {
    match (reverse_only, command == COMMAND_RVS) {
        (true, false) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "VLESS reverse-only user cannot establish a forward proxy session",
        )),
        (false, true) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "VLESS user is not allowed to establish a reverse proxy session",
        )),
        _ => Ok(()),
    }
}

fn validate_request_flow(
    configured_flow: &str,
    request_flow: &str,
    command: u8,
) -> std::io::Result<()> {
    match request_flow {
        "" => {
            if configured_flow == XTLS_VISION_FLOW {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "client flow is empty but account requires xtls-rprx-vision",
                ));
            }
        }
        XTLS_VISION_FLOW => {
            if configured_flow != XTLS_VISION_FLOW {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("account is not allowed to use flow {XTLS_VISION_FLOW}"),
                ));
            }
            if command != 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "xtls-rprx-vision currently supports only TCP requests",
                ));
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "xtls-rprx-vision requires a dedicated Vision handler",
            ));
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown request flow {other}"),
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
fn parse_hex(hex_asm: &str) -> Box<[u8]> {
    let mut hex_bytes = hex_asm
        .as_bytes()
        .iter()
        .filter_map(|b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        })
        .fuse();

    let mut bytes = Vec::new();
    while let (Some(h), Some(l)) = (hex_bytes.next(), hex_bytes.next()) {
        bytes.push(h << 4 | l)
    }
    bytes.into_boxed_slice()
}

fn warn_unconfigured_vless_user(
    inbound_tag: &str,
    mode: &'static str,
    users: &CompiledVlessUsers,
) {
    warn!(
        inbound_tag,
        protocol = "vless",
        mode,
        rejection_reason = "unknown_user_id",
        configured_users = users.users.len(),
        "VLESS authentication rejected request"
    );
}

fn find_vless_user<'a>(
    users: &'a CompiledVlessUsers,
    user_id: &[u8],
    inbound_tag: &str,
    mode: &'static str,
) -> std::io::Result<&'a ParsedVlessUser> {
    users.find(user_id).ok_or_else(|| {
        warn_unconfigured_vless_user(inbound_tag, mode, users);
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "invalid VLESS user id",
        )
    })
}

pub(crate) fn looks_like_tls_record(data: &[u8]) -> bool {
    data.len() >= 5
        && matches!(data[0], 0x14..=0x17)
        && data[1] == 0x03
        && matches!(data[2], 0x01..=0x03)
}

pub(crate) fn drain_pending_read(
    pending_read: &mut BytesMut,
    buf: &mut ReadBuf<'_>,
) -> bool {
    if pending_read.is_empty() {
        return false;
    }

    let len = buf.remaining().min(pending_read.len());
    buf.put_slice(&pending_read[..len]);
    pending_read.advance(len);
    true
}

#[cfg(any(
    test,
    feature = "tls",
    feature = "reality",
    feature = "vless-encryption"
))]
pub(crate) fn append_plaintext_to_read_buf(
    pending_read: &mut BytesMut,
    buf: &mut ReadBuf<'_>,
    plaintext: &[u8],
) {
    let len = buf.remaining().min(plaintext.len());
    buf.put_slice(&plaintext[..len]);
    if len < plaintext.len() {
        pending_read.extend_from_slice(&plaintext[len..]);
    }
}

pub(crate) fn take_vless_response_header(
    vless_response_to_send: &mut bool,
) -> Option<&'static [u8]> {
    if *vless_response_to_send {
        *vless_response_to_send = false;
        Some(SERVER_RESPONSE_HEADER)
    } else {
        None
    }
}

pub(crate) fn bounded_write_chunk(buf: &[u8], max_content_len: usize) -> &[u8] {
    &buf[..buf.len().min(max_content_len)]
}

fn queue_padded_packet(
    pending_write: &mut BytesMut,
    first_write: &mut bool,
    user_uuid: &[u8; 16],
    content: &[u8],
    command: u8,
    long_padding: bool,
    padding: Padding,
) -> std::io::Result<()> {
    vision_pad::append(
        pending_write,
        content,
        (*first_write).then_some(user_uuid),
        command,
        long_padding,
        padding,
    )?;
    *first_write = false;
    Ok(())
}

pub(crate) fn unpad_into_pending_read(
    unpadder: &mut VisionUnpadder,
    pending_read: &mut BytesMut,
    padded: &[u8],
) -> std::io::Result<Option<UnpadCommand>> {
    let result = unpadder.unpad(padded)?;
    if !result.content.is_empty() {
        pending_read.extend_from_slice(&result.content);
    }
    Ok(result.command)
}

#[cfg(test)]
mod tests {
    use std::{
        future::poll_fn,
        net::{Ipv4Addr, SocketAddr},
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
        time::Duration,
    };

    use bytes::{Buf, BufMut, BytesMut};
    use tokio::{
        io::{
            AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream,
            ReadBuf, duplex,
        },
        net::UdpSocket,
        time::timeout,
    };

    use crate::{
        address::{Address, BindLocation, NetLocation},
        async_stream::{AsyncPing, AsyncStream},
        config::{
            Transport,
            def::{PolicyConfig, PolicyLevelConfig},
            server_config::{
                ServerConfig, ServerProxyConfig, VlessFallback, VlessUser,
            },
        },
        handler::{
            tcp::tcp_handler::{TcpServerConnectionContext, TcpServerSetupResult},
            vless_handler::vision_unpad::{UnpadCommand, VisionUnpadder},
            xudp::frame::{
                FrameMetadata, FrameOption, SessionStatus, TargetNetwork,
            },
        },
        resolver::NativeResolver,
        runtime::RuntimeState,
        session::udp::{run_bidirectional_udp, run_session_based_udp},
    };

    #[cfg(feature = "vless-reverse")]
    use crate::config::server_config::VlessReverseConfig;

    use super::*;

    struct TestStream(DuplexStream);

    impl AsyncRead for TestStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buffer)
        }
    }

    impl AsyncWrite for TestStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buffer)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl AsyncPing for TestStream {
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

    impl AsyncStream for TestStream {}

    fn plain_vless_handler(user_id: &str, user_label: &str) -> VlessTcpHandler {
        plain_vless_handler_with_level(user_id, user_label, 0)
    }

    #[test]
    fn compiled_user_index_matches_xray_short_id_and_rejects_malformed_uuid() {
        let users = ["chimera-test-user", "+ac9b383-75a1-431c-8184-106c80eb2273"]
            .map(|id| VlessUser {
                testseed: Vec::new(),
                user_id: id.into(),
                user_label: "test".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            });
        let compiled = parse_vless_users(&users);
        let short_id = parse_hex("eadb2bd0-5967-597a-847e-7f79a437ac35");
        assert_eq!(
            compiled.find(&short_id).unwrap().user_id,
            "chimera-test-user"
        );
        let invalid_alias = parse_hex("0ac9b383-75a1-431c-8184-106c80eb2273");
        assert!(compiled.find(&invalid_alias).is_none());
    }

    #[test]
    fn route_selects_the_same_account_without_changing_policy_or_lifetime() {
        let id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let original = crate::outbound::parse_xray_uuid(id).unwrap();
        let mut wire = original;
        wire[6..8].copy_from_slice(&0xabcd_u16.to_be_bytes());
        let users = CompiledVlessUsers::managed(
            &[VlessUser {
                user_id: id.into(),
                user_label: "label".into(),
                user_level: 5,
                flow: String::new(),
                reverse: None,
                testseed: vec![],
            }],
            None,
        );
        let account = users.find(&wire).unwrap();
        assert_eq!(account.user_id, id);
        assert_eq!(account.user_level, 5);
        assert_eq!(account.user_label, "label");
        assert_eq!(account.user_id_bytes.as_ref(), original.as_slice());
        assert!(
            account
                .lifetime
                .same_instance(&users.find(&original).unwrap().lifetime)
        );
        for i in 0..16 {
            let mut changed = wire;
            changed[i] ^= 0x80;
            assert_eq!(users.find(&changed).is_some(), (6..8).contains(&i));
        }
        users.revoke_replaced_by(&Default::default());
        assert!(account.lifetime.is_revoked());
    }

    #[test]
    fn compiled_user_index_preserves_first_duplicate_id_match() {
        let user_id = "e041e73e-a0a0-49f5-9754-6401aa621fb7";
        let users = [
            VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "first".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            },
            VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "second".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            },
        ];
        let compiled = parse_vless_users(&users);
        let parsed_id = parse_hex(user_id);

        assert_eq!(
            compiled
                .find(&parsed_id)
                .map(|user| user.user_label.as_str()),
            Some("first")
        );
        assert!(compiled.find(&[0u8; 15]).is_none());
        let mut ambiguous = users;
        ambiguous[1].user_id = "e041e73e-a0a0-abcd-9754-6401aa621fb7".into();
        let compiled = parse_vless_users(&ambiguous);
        assert!(compiled.find(&parsed_id).is_none());
    }

    // A focused probe for the repeated parse-and-scan work removed from each
    // authentication attempt. Run explicitly in release mode; this does not
    // represent end-to-end connection throughput.
    #[test]
    #[ignore = "manual release-mode authentication lookup probe"]
    fn vless_user_resolution_probe() {
        use std::{hint::black_box, time::Instant};

        for (user_count, iterations) in [
            (1usize, 20_000usize),
            (16, 8_000),
            (256, 1_000),
            (4096, 100),
        ] {
            let users = (0..user_count)
                .map(|index| VlessUser {
                    testseed: Vec::new(),
                    user_id: format!(
                        "00000000-0000-4000-8000-{value:012x}",
                        value = index + 1
                    ),
                    user_label: format!("user-{index}"),
                    user_level: 0,
                    flow: String::new(),
                    reverse: None,
                })
                .collect::<Vec<_>>();
            let target_id =
                parse_hex(&users.last().expect("at least one test user").user_id);
            let compiled = Arc::new(parse_vless_users(&users));

            let started = Instant::now();
            for _ in 0..iterations {
                let snapshot = users.clone();
                let parsed = snapshot
                    .iter()
                    .map(|user| ParsedVlessUser {
                        padding: Default::default(),
                        lifetime: Default::default(),
                        user_id_bytes: parse_hex(&user.user_id),
                        user_id: user.user_id.clone(),
                        user_label: user.user_label.clone(),
                        flow: user.flow.clone(),
                        user_level: user.user_level,
                        reverse_tag: user
                            .reverse
                            .as_ref()
                            .map(|reverse| reverse.tag.clone()),
                    })
                    .collect::<Vec<_>>();
                black_box(
                    parsed
                        .iter()
                        .find(|user| {
                            user.user_id_bytes.as_ref() == target_id.as_ref()
                        })
                        .map(|user| &user.user_label),
                );
            }
            let legacy_elapsed = started.elapsed();

            let started = Instant::now();
            for _ in 0..iterations {
                let snapshot = Arc::clone(&compiled);
                black_box(
                    snapshot
                        .find(black_box(&target_id))
                        .map(|user| &user.user_label),
                );
            }
            let indexed_elapsed = started.elapsed();
            let speedup = legacy_elapsed.as_secs_f64()
                / indexed_elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
            eprintln!(
                "users={user_count} iterations={iterations} legacy={legacy_elapsed:?} indexed={indexed_elapsed:?} ratio={speedup:.2}x"
            );
        }
    }

    fn plain_vless_handler_with_level(
        user_id: &str,
        user_label: &str,
        user_level: u32,
    ) -> VlessTcpHandler {
        VlessTcpHandler::new(
            &[VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: user_label.into(),
                user_level,
                flow: String::new(),
                reverse: None,
            }],
            "vless-test",
        )
    }

    fn fallback_vless_handler(user_id: &str, fallback_port: u16) -> VlessTcpHandler {
        VlessTcpHandler::new_with_fallbacks(
            &[VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "fallback-user".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            }],
            &[VlessFallback {
                name: String::new(),
                alpn: String::new(),
                path: String::new(),
                dest: NetLocation::new(
                    Address::Ipv4(Ipv4Addr::LOCALHOST),
                    fallback_port,
                )
                .into(),
                xver: 0,
            }],
            "vless-fallback-test",
        )
    }

    fn build_plain_vless_request(user_id: &str, command: u8) -> Vec<u8> {
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(user_id));
        request.push(0);
        request.push(command);
        if !matches!(command, COMMAND_MUX | COMMAND_RVS) {
            request.extend_from_slice(&443u16.to_be_bytes());
            request.push(1);
            request.extend_from_slice(&[127, 0, 0, 1]);
        }
        request
    }

    #[tokio::test]
    async fn authenticated_user_level_reaches_traffic_context() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = plain_vless_handler_with_level(user_id, "vless-level-user", 7);
        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(user_id, COMMAND_TCP))
            .await
            .expect("write VLESS request");

        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("VLESS request should authenticate");
        let TcpServerSetupResult::TcpForward {
            traffic_context, ..
        } = result
        else {
            panic!("VLESS TCP request should produce a TCP forward");
        };
        let context = traffic_context.expect("VLESS traffic context");
        assert_eq!(context.user_level, 7);
    }

    #[cfg(feature = "vless-reverse")]
    #[tokio::test]
    async fn reverse_only_user_cannot_fall_back_to_forward_proxy() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = VlessTcpHandler::new(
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
            "vless-reverse-test",
        );
        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(user_id, COMMAND_TCP))
            .await
            .expect("write forward VLESS request");

        let error = match handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
        {
            Ok(_) => {
                panic!("reverse-only user must not become a forward proxy user")
            }
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            error.to_string().contains(
                "reverse-only user cannot establish a forward proxy session"
            )
        );
    }

    #[cfg(feature = "vless-reverse")]
    #[tokio::test]
    async fn reverse_only_user_can_reach_reverse_command_boundary() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = VlessTcpHandler::new(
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
            "vless-reverse-test",
        );
        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(user_id, COMMAND_RVS))
            .await
            .expect("write reverse VLESS request");

        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect(
                "Reverse command should hand the physical stream to Portal runtime",
            );
        let TcpServerSetupResult::ReversePortal {
            reverse_tag,
            connection_success_response,
            traffic_context,
            ..
        } = result
        else {
            panic!("Reverse command must produce a ReversePortal outcome");
        };
        assert_eq!(reverse_tag, "reverse-out");
        assert_eq!(
            connection_success_response.as_deref(),
            Some(SERVER_RESPONSE_HEADER)
        );
        assert_eq!(
            traffic_context
                .expect("Reverse VLESS traffic context")
                .identity
                .as_deref(),
            Some("reverse-user")
        );
    }

    #[cfg(feature = "vless-reverse")]
    #[tokio::test]
    async fn ordinary_user_cannot_use_reverse_command() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = plain_vless_handler(user_id, "ordinary-user");
        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(user_id, COMMAND_RVS))
            .await
            .expect("write reverse VLESS request");

        let error = match handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
        {
            Ok(_) => panic!("ordinary VLESS user must not create reverse proxy"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            error
                .to_string()
                .contains("not allowed to establish a reverse proxy session")
        );
    }

    #[tokio::test]
    async fn runtime_vless_user_update_changes_authentication_without_rebuilding_handler()
     {
        let original_user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let added_user_id = "e041e73e-a0a0-49f5-9754-6401aa621fb7";
        let handler = plain_vless_handler(original_user_id, "original-user");
        let runtime = RuntimeState::new(
            vec![ServerConfig {
                tag: "vless-test".into(),
                bind_location: BindLocation::Address(NetLocation::new(
                    Address::Ipv4(Ipv4Addr::LOCALHOST),
                    0,
                )),
                protocol: ServerProxyConfig::Vless {
                    decryption: Default::default(),
                    users: vec![VlessUser {
                        testseed: Vec::new(),
                        user_id: original_user_id.into(),
                        user_label: "original-user".into(),
                        user_level: 0,
                        flow: String::new(),
                        reverse: None,
                    }],
                    fallbacks: Vec::new(),
                },
                transport: Transport::Tcp,
                quic_settings: None,
                sniffing: None,
                tcp_socket_policy: None,
            }],
            Vec::new(),
        );

        runtime
            .alter_inbound_users(
                "vless-test",
                |_| -> Result<ServerConfig, ()> {
                    panic!("managed VLESS update must not rebuild the config")
                },
                |users, _| {
                    users.push(VlessUser {
                        testseed: Vec::new(),
                        user_id: added_user_id.into(),
                        user_label: "added-user".into(),
                        user_level: 7,
                        flow: String::new(),
                        reverse: None,
                    });
                    Ok(true)
                },
            )
            .await
            .expect("update managed VLESS users");

        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(added_user_id, COMMAND_TCP))
            .await
            .expect("write dynamically added VLESS request");
        let result = handler
            .setup_server_stream_with_context(
                Box::new(TestStream(server)),
                TcpServerConnectionContext {
                    handshake_runtime: Some(
                        runtime.data_plane().inbound_handshake_runtime(),
                    ),
                    ..TcpServerConnectionContext::default()
                },
            )
            .await
            .expect("dynamically added user must authenticate");
        let TcpServerSetupResult::TcpForward {
            traffic_context, ..
        } = result
        else {
            panic!("VLESS TCP request should produce a TCP forward");
        };
        let context = traffic_context.expect("VLESS traffic context");
        assert_eq!(context.identity.as_deref(), Some("added-user"));
        assert_eq!(context.user_level, 7);

        runtime
            .alter_inbound_users(
                "vless-test",
                |_| -> Result<ServerConfig, ()> {
                    panic!("managed VLESS update must not rebuild the config")
                },
                |users, _| {
                    users.retain(|user| user.user_id != original_user_id);
                    Ok(true)
                },
            )
            .await
            .expect("remove original managed VLESS user");

        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(original_user_id, COMMAND_TCP))
            .await
            .expect("write removed-user VLESS request");
        let error = match handler
            .setup_server_stream_with_context(
                Box::new(TestStream(server)),
                TcpServerConnectionContext {
                    handshake_runtime: Some(
                        runtime.data_plane().inbound_handshake_runtime(),
                    ),
                    ..TcpServerConnectionContext::default()
                },
            )
            .await
        {
            Ok(_) => panic!("removed VLESS user must stop authenticating"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[cfg(feature = "vless-reverse")]
    #[tokio::test]
    async fn runtime_vless_reverse_user_update_changes_command_authorization() {
        let user_id = "e041e73e-a0a0-49f5-9754-6401aa621fb7";
        let handler = plain_vless_handler(
            "3ac9b383-75a1-431c-8184-106c80eb2273",
            "original-user",
        );
        let runtime = RuntimeState::new(
            vec![ServerConfig {
                tag: "vless-test".into(),
                bind_location: BindLocation::Address(NetLocation::new(
                    Address::Ipv4(Ipv4Addr::LOCALHOST),
                    0,
                )),
                protocol: ServerProxyConfig::Vless {
                    decryption: Default::default(),
                    users: Vec::new(),
                    fallbacks: Vec::new(),
                },
                transport: Transport::Tcp,
                quic_settings: None,
                sniffing: None,
                tcp_socket_policy: None,
            }],
            Vec::new(),
        );

        runtime
            .alter_inbound_users(
                "vless-test",
                |_| -> Result<ServerConfig, ()> {
                    panic!("managed VLESS update must not rebuild the config")
                },
                |users, _| {
                    users.push(VlessUser {
                        testseed: Vec::new(),
                        user_id: user_id.into(),
                        user_label: "dynamic-reverse-user".into(),
                        user_level: 7,
                        flow: String::new(),
                        reverse: Some(VlessReverseConfig {
                            tag: "dynamic-reverse-out".into(),
                        }),
                    });
                    Ok(true)
                },
            )
            .await
            .expect("add dynamic Reverse user");

        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(user_id, COMMAND_RVS))
            .await
            .expect("write dynamic Reverse request");
        let result = handler
            .setup_server_stream_with_context(
                Box::new(TestStream(server)),
                TcpServerConnectionContext {
                    handshake_runtime: Some(
                        runtime.data_plane().inbound_handshake_runtime(),
                    ),
                    ..TcpServerConnectionContext::default()
                },
            )
            .await
            .expect("dynamically added Reverse user must authorize command 0x04");
        let TcpServerSetupResult::ReversePortal {
            reverse_tag,
            traffic_context,
            ..
        } = result
        else {
            panic!("dynamic Reverse user must produce ReversePortal");
        };
        assert_eq!(reverse_tag, "dynamic-reverse-out");
        let context = traffic_context.expect("dynamic Reverse traffic context");
        assert_eq!(context.identity.as_deref(), Some("dynamic-reverse-user"));
        assert_eq!(context.user_level, 7);

        runtime
            .alter_inbound_users(
                "vless-test",
                |_| -> Result<ServerConfig, ()> {
                    panic!("managed VLESS update must not rebuild the config")
                },
                |users, _| {
                    users.retain(|user| user.user_id != user_id);
                    Ok(true)
                },
            )
            .await
            .expect("remove dynamic Reverse user");

        let (mut client, server) = duplex(1024);
        client
            .write_all(&build_plain_vless_request(user_id, COMMAND_RVS))
            .await
            .expect("write removed Reverse request");
        let error = match handler
            .setup_server_stream_with_context(
                Box::new(TestStream(server)),
                TcpServerConnectionContext {
                    handshake_runtime: Some(
                        runtime.data_plane().inbound_handshake_runtime(),
                    ),
                    ..TcpServerConnectionContext::default()
                },
            )
            .await
        {
            Ok(_) => panic!("removed Reverse user must stop authenticating"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn handshake_uses_xray_level_zero_policy() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = plain_vless_handler(user_id, "vless-policy-user");
        let runtime = RuntimeState::new(Vec::new(), Vec::new());
        let mut policy = PolicyConfig::default();
        policy.levels.insert(
            0,
            Some(PolicyLevelConfig {
                handshake: Some(0),
                ..PolicyLevelConfig::default()
            }),
        );
        runtime.replace_policy(Some(&policy));
        let context = TcpServerConnectionContext {
            handshake_runtime: Some(
                runtime.data_plane().inbound_handshake_runtime(),
            ),
            ..TcpServerConnectionContext::default()
        };
        assert_eq!(
            handler.pre_transport_handshake_timeout(&context),
            Some(Duration::ZERO)
        );

        let (_client, server) = duplex(1024);
        let error = match handler
            .setup_server_stream_with_context(Box::new(TestStream(server)), context)
            .await
        {
            Ok(_) => panic!(
                "level-zero handshake=0 must time out before VLESS bytes arrive"
            ),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "VLESS handshake timed out");
    }

    #[tokio::test]
    async fn tcp_request_returns_success_response_and_traffic_context() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = plain_vless_handler(user_id, "vless-tcp-user");
        let request = build_plain_vless_request(user_id, COMMAND_TCP);
        let (mut client, server) = duplex(1024);
        client
            .write_all(&request)
            .await
            .expect("write VLESS TCP request");

        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("VLESS TCP handshake must succeed");

        let TcpServerSetupResult::TcpForward {
            remote_location,
            need_initial_flush,
            connection_success_response,
            traffic_context,
            ..
        } = result
        else {
            panic!("VLESS TCP handshake returned a non-TCP result");
        };
        assert_eq!(
            remote_location,
            NetLocation::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 443)
        );
        assert!(need_initial_flush);
        assert_eq!(
            connection_success_response.as_deref(),
            Some(SERVER_RESPONSE_HEADER)
        );
        let context = traffic_context.expect("VLESS TCP context must exist");
        assert_eq!(context.identity.as_deref(), Some("vless-tcp-user"));
        assert_eq!(context.policy_identities, vec![user_id.to_string()]);
        assert_eq!(context.inbound_tag.as_deref(), Some("vless-test"));
    }

    #[tokio::test]
    async fn unknown_user_is_rejected_with_permission_denied() {
        let configured_user = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let request_user = "e041e73e-a0a0-49f5-9754-6401aa621fb7";
        let handler = plain_vless_handler(configured_user, "configured-user");
        let request = build_plain_vless_request(request_user, COMMAND_TCP);
        let (mut client, server) = duplex(1024);
        client
            .write_all(&request)
            .await
            .expect("write unknown-user VLESS request");

        let error = match handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
        {
            Ok(_) => panic!("unknown VLESS user must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("invalid VLESS user id"));
        assert!(!error.to_string().contains(configured_user));
        assert!(!error.to_string().contains(request_user));
    }

    #[derive(Clone)]
    struct CapturedLogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut output = self.0.lock().map_err(|_| {
                std::io::Error::other("captured log buffer was poisoned")
            })?;
            output.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogWriter {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn unknown_user_log_keeps_safe_diagnostic_context() {
        let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = CapturedLogWriter(Arc::clone(&buffer));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(writer)
            .finish();
        let configured_user = VlessUser {
            testseed: Vec::new(),
            user_id: "3ac9b383-75a1-431c-8184-106c80eb2273".into(),
            user_label: "configured-user".into(),
            user_level: 0,
            flow: String::new(),
            reverse: None,
        };
        let users = parse_vless_users(&[configured_user]);

        let request_user = "e041e73e-a0a0-49f5-9754-6401aa621fb7";
        let error = tracing::subscriber::with_default(subscriber, || {
            find_vless_user(
                &users,
                &parse_hex(request_user),
                "vless-test",
                "standard",
            )
        });
        let error = error.expect_err("unknown user must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!error.to_string().contains(request_user));
        assert!(
            !error
                .to_string()
                .contains("3ac9b383-75a1-431c-8184-106c80eb2273")
        );

        let log =
            String::from_utf8(buffer.lock().expect("capture log output").clone())
                .expect("log output is UTF-8");
        assert!(log.contains("inbound_tag=\"vless-test\""), "{log}");
        assert!(log.contains("protocol=\"vless\""), "{log}");
        assert!(log.contains("mode=\"standard\""), "{log}");
        assert!(
            log.contains("rejection_reason=\"unknown_user_id\""),
            "{log}"
        );
        assert!(log.contains("configured_users=1"), "{log}");
        assert!(!log.contains("3ac9b383-75a1-431c-8184-106c80eb2273"));
        assert!(!log.contains("e041e73e-a0a0-49f5-9754-6401aa621fb7"));
    }

    #[tokio::test]
    async fn unknown_user_falls_back_and_replays_complete_prefix() {
        let configured_user = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let request_user = "e041e73e-a0a0-49f5-9754-6401aa621fb7";
        let handler = fallback_vless_handler(configured_user, 8080);
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(request_user));
        request.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        let (mut client, server) = duplex(1024);
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();

        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("unknown user should select fallback");
        let TcpServerSetupResult::TcpFallback {
            remote_location,
            mut stream,
            traffic_context,
            ..
        } = result
        else {
            panic!("fallback returned a non-TCP result");
        };
        assert_eq!(remote_location.port(), 8080);
        assert!(traffic_context.is_none());
        let mut replayed = Vec::new();
        stream.read_to_end(&mut replayed).await.unwrap();
        assert_eq!(replayed, request);
    }

    #[tokio::test]
    async fn truncated_unauthenticated_prefix_is_replayed_to_fallback() {
        let handler =
            fallback_vless_handler("3ac9b383-75a1-431c-8184-106c80eb2273", 8081);
        let request = b"GET /";
        let (mut client, server) = duplex(1024);
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();

        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("truncated unauthenticated prefix should fallback");
        let TcpServerSetupResult::TcpFallback { mut stream, .. } = result else {
            panic!("fallback returned a non-TCP result");
        };
        let mut replayed = Vec::new();
        stream.read_to_end(&mut replayed).await.unwrap();
        assert_eq!(replayed, request);
    }

    #[tokio::test]
    async fn authenticated_truncation_does_not_fallback() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = fallback_vless_handler(user_id, 8082);
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(user_id));
        let (mut client, server) = duplex(1024);
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();

        let error = match handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
        {
            Ok(_) => panic!("authenticated truncation must not fallback"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn authenticated_unknown_command_is_rejected() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = plain_vless_handler(user_id, "unknown-command-user");
        let request = build_plain_vless_request(user_id, 0xff);
        let (mut client, server) = duplex(1024);
        client
            .write_all(&request)
            .await
            .expect("write unknown-command VLESS request");

        let error = match handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
        {
            Ok(_) => panic!("unknown VLESS command must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("Unknown requested protocol"));
    }

    #[tokio::test]
    async fn udp_request_returns_framed_bidirectional_stream() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = VlessTcpHandler::new(
            &[VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "vless-udp-user".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            }],
            "vless-udp",
        );
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(user_id));
        request.push(0);
        request.push(protocol::COMMAND_UDP);
        request.extend_from_slice(&53u16.to_be_bytes());
        request.push(1);
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(&[0, 4]);
        request.extend_from_slice(b"ping");

        let (mut client, server) = duplex(1024);
        client
            .write_all(&request)
            .await
            .expect("write VLESS UDP request");
        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("VLESS UDP handshake should succeed");

        let TcpServerSetupResult::BidirectionalUdp {
            remote_location,
            mut stream,
            traffic_context,
            ..
        } = result
        else {
            panic!("VLESS UDP handshake returned a non-UDP result");
        };
        assert_eq!(
            remote_location,
            NetLocation::new(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), 53)
        );
        let context = traffic_context.expect("VLESS traffic context should exist");
        assert_eq!(context.identity.as_deref(), Some("vless-udp-user"));
        assert_eq!(context.inbound_tag.as_deref(), Some("vless-udp"));

        let mut payload = [0u8; 16];
        let payload_length = poll_fn(|cx| {
            let mut read_buffer = ReadBuf::new(&mut payload);
            match Pin::new(&mut *stream).poll_read_message(cx, &mut read_buffer) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buffer.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .expect("read VLESS UDP payload");
        assert_eq!(&payload[..payload_length], b"ping");

        poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, b"pong"))
            .await
            .expect("write VLESS UDP response");
        let mut response = [0u8; 8];
        client
            .read_exact(&mut response)
            .await
            .expect("read VLESS UDP response");
        assert_eq!(&response, &[0, 0, 0, 4, b'p', b'o', b'n', b'g']);
    }

    #[tokio::test]
    #[cfg_attr(
        all(feature = "freedom-default-policy", not(feature = "freedom-firewall")),
        ignore = "loopback success requires an explicit Freedom allow rule in this build"
    )]
    async fn udp_request_roundtrips_through_runtime() {
        let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP echo socket");
        let echo_address = echo_socket.local_addr().expect("UDP echo address");
        let echo_task = tokio::spawn(async move {
            let mut buffer = [0u8; 128];
            let (length, peer) = echo_socket
                .recv_from(&mut buffer)
                .await
                .expect("receive UDP echo request");
            echo_socket
                .send_to(&buffer[..length], peer)
                .await
                .expect("send UDP echo response");
        });

        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = VlessTcpHandler::new(
            &[VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "vless-runtime-user".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            }],
            "vless-runtime-udp",
        );
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(user_id));
        request.push(0);
        request.push(protocol::COMMAND_UDP);
        request.extend_from_slice(&echo_address.port().to_be_bytes());
        request.push(1);
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(&[0, 4]);
        request.extend_from_slice(b"ping");

        let (mut client, server) = duplex(1024);
        client
            .write_all(&request)
            .await
            .expect("write VLESS UDP request");
        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("VLESS UDP handshake should succeed");
        let TcpServerSetupResult::BidirectionalUdp {
            remote_location,
            stream,
            traffic_context,
            ..
        } = result
        else {
            panic!("VLESS UDP handshake returned a non-UDP result");
        };

        let relay_task = tokio::spawn(run_bidirectional_udp(
            stream,
            remote_location,
            Arc::new(NativeResolver::new()),
            RuntimeState::new(
                Vec::new(),
                vec![crate::outbound::freedom_outbound_allow_loopback("direct")],
            )
            .data_plane(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 43123)),
            Default::default(),
            traffic_context,
        ));

        let mut response = [0u8; 8];
        timeout(Duration::from_secs(5), client.read_exact(&mut response))
            .await
            .expect("VLESS UDP runtime response timeout")
            .expect("read VLESS UDP runtime response");
        assert_eq!(&response, &[0, 0, 0, 4, b'p', b'i', b'n', b'g']);

        echo_task.await.expect("UDP echo task should finish");
        relay_task.abort();
    }

    #[tokio::test]
    async fn fragmented_mux_header_preserves_first_xudp_frame() {
        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = VlessTcpHandler::new(
            &[VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "fragmented-xudp-user".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            }],
            "vless-fragmented-xudp",
        );
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 5353));
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(user_id));
        request.push(0);
        request.push(COMMAND_MUX);
        let mut frame = BytesMut::new();
        FrameMetadata {
            session_id: 42,
            status: SessionStatus::New,
            option: FrameOption::default().with_data(),
            target: Some(NetLocation::from_ip_addr(target.ip(), target.port())),
            network: Some(TargetNetwork::Udp),
            global_id: None,
        }
        .encode(&mut frame)
        .expect("encode fragmented VLESS XUDP frame");
        frame.put_u16(4);
        frame.extend_from_slice(b"ping");
        request.extend_from_slice(&frame);

        let (mut client, server) = duplex(1);
        let writer = tokio::spawn(async move {
            for byte in request {
                client
                    .write_all(&[byte])
                    .await
                    .expect("write fragmented VLESS MUX byte");
                tokio::task::yield_now().await;
            }
        });
        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("fragmented VLESS MUX handshake must succeed");
        let TcpServerSetupResult::SessionBasedUdp {
            mut stream,
            traffic_context,
            ..
        } = result
        else {
            panic!("fragmented VLESS MUX returned a non-session result");
        };
        let message =
            poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx))
                .await
                .expect("read first fragmented VLESS XUDP message");

        let crate::async_stream::SessionMessage::Data {
            session_id,
            target: actual_target,
            payload,
            global_id,
            is_new,
        } = message
        else {
            panic!("fragmented VLESS XUDP first frame decoded as End");
        };
        assert_eq!(session_id, 42);
        assert_eq!(
            actual_target,
            NetLocation::from_ip_addr(target.ip(), target.port())
        );
        assert_eq!(global_id, None);
        assert!(is_new);
        assert_eq!(payload.as_slice(), b"ping");
        let context = traffic_context.expect("fragmented VLESS XUDP context");
        assert_eq!(context.identity.as_deref(), Some("fragmented-xudp-user"));
        writer.await.expect("fragmented VLESS MUX writer task");
    }

    #[tokio::test]
    #[cfg_attr(
        all(feature = "freedom-default-policy", not(feature = "freedom-firewall")),
        ignore = "loopback success requires an explicit Freedom allow rule in this build"
    )]
    async fn mux_request_roundtrips_xudp_through_runtime() {
        let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind VLESS XUDP echo socket");
        let echo_address =
            echo_socket.local_addr().expect("VLESS XUDP echo address");
        let echo_task = tokio::spawn(async move {
            let mut buffer = [0u8; 128];
            let (length, peer) = echo_socket
                .recv_from(&mut buffer)
                .await
                .expect("receive VLESS XUDP echo request");
            echo_socket
                .send_to(&buffer[..length], peer)
                .await
                .expect("send VLESS XUDP echo response");
        });

        let user_id = "3ac9b383-75a1-431c-8184-106c80eb2273";
        let handler = VlessTcpHandler::new(
            &[VlessUser {
                testseed: Vec::new(),
                user_id: user_id.into(),
                user_label: "vless-xudp-user".into(),
                user_level: 0,
                flow: String::new(),
                reverse: None,
            }],
            "vless-xudp",
        );
        let mut request = vec![0];
        request.extend_from_slice(&parse_hex(user_id));
        request.push(0);
        request.push(COMMAND_MUX);
        let mut xudp_frame = BytesMut::new();
        FrameMetadata {
            session_id: 41,
            status: SessionStatus::New,
            option: FrameOption::default().with_data(),
            target: Some(NetLocation::from_ip_addr(
                echo_address.ip(),
                echo_address.port(),
            )),
            network: Some(TargetNetwork::Udp),
            global_id: None,
        }
        .encode(&mut xudp_frame)
        .expect("encode VLESS XUDP request metadata");
        xudp_frame.put_u16(4);
        xudp_frame.extend_from_slice(b"ping");
        request.extend_from_slice(&xudp_frame);

        let (mut client, server) = duplex(4096);
        client
            .write_all(&request)
            .await
            .expect("write VLESS XUDP request");
        let result = handler
            .setup_server_stream(Box::new(TestStream(server)))
            .await
            .expect("VLESS MUX handshake should succeed");
        let TcpServerSetupResult::SessionBasedUdp {
            stream,
            traffic_context,
            ..
        } = result
        else {
            panic!("VLESS MUX handshake returned a non-session result");
        };
        let context = traffic_context
            .as_ref()
            .expect("VLESS XUDP traffic context should exist");
        assert_eq!(context.identity.as_deref(), Some("vless-xudp-user"));
        assert_eq!(context.inbound_tag.as_deref(), Some("vless-xudp"));

        let relay_task = tokio::spawn(run_session_based_udp(
            stream,
            RuntimeState::new(
                Vec::new(),
                vec![crate::outbound::freedom_outbound_allow_loopback("direct")],
            )
            .data_plane(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 43141)),
            None,
            traffic_context,
        ));

        let mut response_header = [0u8; 2];
        timeout(
            Duration::from_secs(5),
            client.read_exact(&mut response_header),
        )
        .await
        .expect("VLESS response header timeout")
        .expect("read VLESS response header");
        assert_eq!(response_header, [0, 0]);

        let mut metadata_length = [0u8; 2];
        client
            .read_exact(&mut metadata_length)
            .await
            .expect("read XUDP response metadata length");
        let metadata_size = u16::from_be_bytes(metadata_length) as usize;
        let mut response = BytesMut::from(&metadata_length[..]);
        response.resize(2 + metadata_size + 2 + 4, 0);
        client
            .read_exact(&mut response[2..])
            .await
            .expect("read XUDP response frame");
        let metadata = FrameMetadata::decode(&mut response)
            .expect("decode VLESS XUDP response")
            .expect("complete VLESS XUDP response");
        assert_eq!(metadata.session_id, 41);
        assert_eq!(metadata.status, SessionStatus::Keep);
        assert_eq!(metadata.network, Some(TargetNetwork::Udp));
        assert_eq!(response.get_u16(), 4);
        assert_eq!(&response[..], b"ping");

        echo_task.await.expect("VLESS XUDP echo task should finish");
        relay_task.abort();
    }

    #[test]
    fn validate_request_flow_allows_plain_vless() {
        validate_request_flow("", "", 1).expect("plain vless should be allowed");
    }

    #[test]
    fn validate_request_flow_rejects_vision_on_plain_account() {
        let err = validate_request_flow("", XTLS_VISION_FLOW, 1)
            .expect_err("plain account should reject vision");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn validate_request_flow_rejects_missing_vision_flow() {
        let err = validate_request_flow(XTLS_VISION_FLOW, "", 1)
            .expect_err("vision account should require client flow");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn validate_request_flow_rejects_unknown_flow() {
        let error = validate_request_flow("", "unknown-flow", COMMAND_TCP)
            .expect_err("unknown VLESS flow must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("unknown request flow"));
    }

    #[test]
    fn validate_request_flow_rejects_vision_for_udp_before_handler_selection() {
        let error = validate_request_flow(
            XTLS_VISION_FLOW,
            XTLS_VISION_FLOW,
            protocol::COMMAND_UDP,
        )
        .expect_err("Vision VLESS UDP must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("only TCP"));
    }

    #[test]
    fn validate_request_flow_marks_vision_as_unimplemented() {
        let err = validate_request_flow(XTLS_VISION_FLOW, XTLS_VISION_FLOW, 1)
            .expect_err("vision should require dedicated handler");
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn looks_like_tls_record_accepts_tls_header() {
        assert!(looks_like_tls_record(&[0x16, 0x03, 0x03, 0x00, 0x10]));
    }

    #[test]
    fn drain_pending_read_moves_data_into_readbuf() {
        let mut pending = BytesMut::from(&b"hello"[..]);
        let mut storage = [0u8; 3];
        let mut read_buf = ReadBuf::new(&mut storage);

        assert!(drain_pending_read(&mut pending, &mut read_buf));
        assert_eq!(read_buf.filled(), b"hel");
        assert_eq!(&pending[..], b"lo");
    }

    #[test]
    fn append_plaintext_to_read_buf_spills_remainder() {
        let mut pending = BytesMut::new();
        let mut storage = [0u8; 2];
        let mut read_buf = ReadBuf::new(&mut storage);

        append_plaintext_to_read_buf(&mut pending, &mut read_buf, b"abcd");

        assert_eq!(read_buf.filled(), b"ab");
        assert_eq!(&pending[..], b"cd");
    }

    #[test]
    fn unpad_into_pending_read_returns_command_and_content() {
        let uuid = [9u8; 16];
        let mut padded = BytesMut::new();
        let mut first_write = true;
        queue_padded_packet(
            &mut padded,
            &mut first_write,
            &uuid,
            b"ping",
            0,
            false,
            Default::default(),
        )
        .unwrap();

        let mut pending = BytesMut::new();
        let mut unpadder = VisionUnpadder::new(uuid);
        let command = unpad_into_pending_read(&mut unpadder, &mut pending, &padded)
            .expect("unpad should succeed");

        assert_eq!(command, Some(UnpadCommand::Continue));
        assert_eq!(&pending[..], b"ping");
    }

    #[test]
    fn take_vless_response_header_only_returns_once() {
        let mut should_send = true;
        assert_eq!(
            take_vless_response_header(&mut should_send),
            Some(&[0, 0][..])
        );
        assert_eq!(take_vless_response_header(&mut should_send), None);
    }

    #[test]
    fn bounded_write_chunk_limits_to_max_content_len() {
        assert_eq!(bounded_write_chunk(b"abcdef", 4), b"abcd");
        assert_eq!(bounded_write_chunk(b"ab", 4), b"ab");
    }
}
