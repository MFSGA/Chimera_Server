use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{Arc, RwLock},
};

use serde::Deserialize;

use crate::{
    address::{BindLocation, NetLocation},
    config::Transport,
    routing_matcher::SniffExclusionMatcher,
};

#[cfg(feature = "ws")]
use crate::util::option::OneOrSome;
#[cfg(feature = "reality")]
use chimera_reality::reality::CipherSuite;

use super::quic::ServerQuicConfig;
#[cfg(feature = "ws")]
use super::ws::WebsocketServerConfig;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub tag: String,
    #[serde(flatten)]
    pub bind_location: BindLocation,
    pub protocol: ServerProxyConfig,
    #[serde(alias = "transport")]
    pub transport: Transport,
    #[serde(default)]
    pub quic_settings: Option<ServerQuicConfig>,
    #[serde(default)]
    pub sniffing: Option<InboundSniffingConfig>,
    #[serde(default)]
    pub tcp_socket_policy: Option<TcpSocketPolicy>,
}

/// Both transparent modes select the same native listener option. Preserve
/// the selected Xray mode for HandlerService inspection and resubmission.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TProxyMode {
    #[default]
    Off,
    TProxy,
    Redirect,
}

impl TProxyMode {
    pub fn enabled(self) -> bool {
        self != Self::Off
    }

    // Older serialized TcpSocketPolicy values used a transparent boolean.
    fn deserialize_compat<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Mode {
            Name(TProxyMode),
            Legacy(bool),
        }
        Ok(match Mode::deserialize(d)? {
            Mode::Name(mode) => mode,
            Mode::Legacy(true) => Self::TProxy,
            Mode::Legacy(false) => Self::Off,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TcpSocketPolicy {
    pub congestion: String,
    #[serde(default)]
    pub brutal: Option<TcpBrutalConfig>,
    #[serde(default)]
    pub fast_open: Option<i32>,
    #[serde(default)]
    pub keep_alive_idle: i32,
    #[serde(default)]
    pub keep_alive_interval: i32,
    #[serde(default)]
    pub user_timeout_ms: Option<i32>,
    #[serde(default)]
    pub window_clamp: Option<i32>,
    #[serde(default)]
    pub max_seg: Option<i32>,
    #[serde(default)]
    pub multipath: bool,
    #[serde(default)]
    pub ipv6_only: bool,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub mark: Option<i32>,
    #[serde(
        default,
        alias = "transparent",
        deserialize_with = "TProxyMode::deserialize_compat"
    )]
    pub tproxy: TProxyMode,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    #[serde(default)]
    pub receive_original_destination: bool,
    #[serde(default)]
    pub custom_sockopt: Vec<CustomSocketOption>,
}

impl TcpSocketPolicy {
    #[allow(dead_code)] // Socket-policy consumers are selected by transport feature.
    pub(crate) fn has_connection_options(&self) -> bool {
        !self.congestion.is_empty()
            || self.brutal.is_some()
            || self.keep_alive_idle != 0
            || self.keep_alive_interval != 0
            || self.user_timeout_ms.is_some()
            || self.window_clamp.is_some()
    }

    #[allow(dead_code)] // Socket-policy consumers are selected by transport feature.
    pub(crate) fn has_tcp_only_options(&self) -> bool {
        self.has_connection_options()
            || self.accept_proxy_protocol
            || self.fast_open.is_some()
            || self.max_seg.is_some()
            || self.multipath
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CustomSocketOption {
    pub system: String,
    pub network: String,
    pub level: String,
    pub opt: String,
    pub value: String,
    pub value_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TcpBrutalConfig {
    pub rate_bytes_per_sec: u64,
    pub cwnd_gain: u32,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct InboundSniffingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub dest_override_http: bool,
    #[serde(default)]
    pub dest_override_tls: bool,
    #[serde(default)]
    pub route_only: bool,
    #[serde(skip)]
    pub(crate) exclusions: Arc<SniffExclusionMatcher>,
}

impl InboundSniffingConfig {
    pub fn overrides_protocol(&self, protocol: &str) -> bool {
        (self.dest_override_http && protocol.starts_with("http"))
            || (self.dest_override_tls && protocol.starts_with("tls"))
    }

    pub(crate) fn excludes_domain(&self, domain: &str) -> bool {
        self.exclusions.excludes_domain(domain)
    }

    pub(crate) fn excludes_ip(&self, ip: IpAddr) -> bool {
        self.exclusions.excludes_ip(ip)
    }
}

#[cfg(feature = "hysteria")]
#[derive(Debug, Clone, Deserialize)]
pub struct Hysteria2Client {
    pub password: String,
    pub email: Option<String>,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub xray_uuid_route: bool,
    #[serde(default)]
    pub xray_transport_auth_fallback: bool,
}

#[cfg(feature = "hysteria")]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Hysteria2BandwidthConfig {
    #[serde(default, alias = "up")]
    pub max_tx: u64,
    #[serde(default, alias = "down")]
    pub max_rx: u64,
}

#[cfg(feature = "hysteria")]
fn default_hysteria2_udp_enabled() -> bool {
    true
}

#[cfg(feature = "hysteria")]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Hysteria2MasqueradeStringConfig {
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub status_code: i32,
}

#[cfg(feature = "hysteria")]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Hysteria2MasqueradeFileConfig {
    #[serde(default)]
    pub dir: String,
}

#[cfg(feature = "hysteria")]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Hysteria2MasqueradeProxyConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub rewrite_host: bool,
    #[serde(default)]
    pub insecure: bool,
}

#[cfg(feature = "hysteria")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hysteria2UdpFinalMask {
    Salamander {
        password: String,
    },
    Gecko {
        password: String,
        min_packet_size: usize,
        max_packet_size: usize,
    },
}

#[cfg(feature = "hysteria")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hysteria2ServerConfig {
    pub clients: Vec<Hysteria2Client>,
    #[serde(default)]
    pub bandwidth: Hysteria2BandwidthConfig,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    #[serde(default = "default_hysteria2_udp_enabled")]
    pub udp_enabled: bool,
    #[serde(default)]
    pub xray_compat: bool,
    #[serde(default)]
    pub xray_masquerade_string: Option<Hysteria2MasqueradeStringConfig>,
    #[serde(default)]
    pub xray_masquerade_file: Option<Hysteria2MasqueradeFileConfig>,
    #[serde(default)]
    pub xray_masquerade_proxy: Option<Hysteria2MasqueradeProxyConfig>,
    #[serde(default)]
    pub xray_congestion: Option<String>,
    #[serde(default)]
    pub xray_bbr_profile: Option<String>,
    #[serde(default)]
    pub xray_brutal_up: Option<u64>,
    #[serde(default)]
    pub xray_brutal_down: Option<u64>,
    #[serde(default)]
    pub xray_max_idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub xray_keep_alive_period_secs: Option<u64>,
    #[serde(default)]
    pub xray_udp_idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub xray_max_incoming_streams: Option<u64>,
    // quic-go exposes distinct initial/max receive windows. Quinn exposes one
    // static receive window, so retain the initial values for Xray config parity
    // while the Hysteria2 runtime applies the corresponding max values.
    #[serde(default)]
    pub xray_init_stream_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_max_stream_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_init_connection_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_max_connection_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_disable_path_mtu_discovery: Option<bool>,
    #[serde(default)]
    pub udp_finalmask: Option<Hysteria2UdpFinalMask>,
}

#[cfg(feature = "tuic")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
/// TUIC v5 inbound settings after config parsing and validation.
pub struct TuicServerConfig {
    pub uuid: String,
    pub password: String,
    #[serde(default, alias = "zero_rtt_handshake")]
    pub zero_rtt_handshake: bool,
}

#[cfg(feature = "trojan")]
#[derive(Debug, Clone, Deserialize)]
pub struct TrojanUser {
    pub password: String,
    pub email: Option<String>,
    #[serde(default)]
    pub user_level: u32,
}

#[cfg(feature = "trojan")]
#[derive(Debug, Clone, Deserialize)]
pub struct TrojanFallback {
    pub name: String,
    pub alpn: String,
    pub path: String,
    pub dest: NetLocation,
    pub xver: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpUser {
    pub username: String,
    pub password: String,
}

#[cfg(feature = "shadowsocks")]
#[derive(Debug, Clone, Deserialize)]
pub struct ShadowsocksUser {
    pub method: String,
    pub password: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub user_level: u32,
}

#[cfg(feature = "shadowsocks")]
#[derive(Debug, Clone, Deserialize)]
pub struct ShadowsocksServerIdentity {
    pub method: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SocksUser {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct SocksUserStore {
    users: Arc<RwLock<Vec<SocksUser>>>,
    auth_required: Arc<RwLock<bool>>,
    udp_authorized_ips: Arc<RwLock<HashSet<IpAddr>>>,
}

impl SocksUserStore {
    pub fn new(users: Vec<SocksUser>) -> Self {
        let auth_required = !users.is_empty();
        Self::with_auth_required(users, auth_required)
    }

    pub fn with_auth_required(users: Vec<SocksUser>, auth_required: bool) -> Self {
        Self {
            users: Arc::new(RwLock::new(users)),
            auth_required: Arc::new(RwLock::new(auth_required)),
            udp_authorized_ips: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    pub fn snapshot(&self) -> Vec<SocksUser> {
        self.users
            .read()
            .expect("socks users lock poisoned")
            .clone()
    }

    pub fn auth_required(&self) -> bool {
        *self
            .auth_required
            .read()
            .expect("socks auth mode lock poisoned")
    }

    pub fn authorize_udp_ip(&self, ip: IpAddr) {
        self.udp_authorized_ips
            .write()
            .expect("socks UDP authorization lock poisoned")
            .insert(ip);
    }

    pub fn is_udp_ip_authorized(&self, ip: IpAddr) -> bool {
        self.udp_authorized_ips
            .read()
            .expect("socks UDP authorization lock poisoned")
            .contains(&ip)
    }

    pub fn upsert(&self, user: SocksUser) {
        *self
            .auth_required
            .write()
            .expect("socks auth mode lock poisoned") = true;
        let mut users = self.users.write().expect("socks users lock poisoned");
        if let Some(existing) = users
            .iter_mut()
            .find(|existing| existing.username == user.username)
        {
            existing.password = user.password;
        } else {
            users.push(user);
        }
    }

    pub fn remove(&self, username: &str) -> bool {
        let mut users = self.users.write().expect("socks users lock poisoned");
        let before = users.len();
        users.retain(|user| user.username != username);
        before != users.len()
    }
}

impl From<Vec<SocksUser>> for SocksUserStore {
    fn from(users: Vec<SocksUser>) -> Self {
        Self::new(users)
    }
}

impl<'de> Deserialize<'de> for SocksUserStore {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Vec::<SocksUser>::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(feature = "vless")]
use super::VlessFallback;

#[cfg(feature = "vless")]
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct VlessReverseConfig {
    pub tag: String,
}

/// Validated inbound decryption state. Secret key material is never formatted.
#[cfg(feature = "vless")]
#[derive(Default, Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
pub enum VlessDecryption {
    #[default]
    None,
    #[cfg(feature = "vless-encryption")]
    Encrypted(chimera_vless_wire::encryption::Config),
}

#[cfg(feature = "vless")]
impl VlessDecryption {
    pub(crate) fn is_encrypted(&self) -> bool {
        !matches!(self, Self::None)
    }
}

#[cfg(feature = "vless")]
impl TryFrom<String> for VlessDecryption {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        super::vless_inbound::compile_decryption(Some(&text), 0, 0, 0, "", false)
    }
}

#[cfg(feature = "vless")]
#[derive(Debug, Clone, Deserialize)]
pub struct VlessUser {
    pub user_id: String,
    pub user_label: String,
    #[serde(default)]
    pub user_level: u32,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub testseed: Vec<u32>,
    #[serde(default)]
    pub reverse: Option<VlessReverseConfig>,
}

#[cfg(feature = "vmess")]
#[derive(Debug, Clone, Deserialize)]
pub struct VmessUser {
    pub user_id: String,
    #[serde(default)]
    pub user_label: String,
    #[serde(default)]
    pub user_level: u32,
    #[serde(default)]
    pub cipher: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RangeConfig {
    #[serde(default)]
    pub from: i32,
    #[serde(default)]
    pub to: i32,
}

impl RangeConfig {
    pub fn clamp_with_defaults(
        &self,
        default_from: i32,
        default_to: i32,
    ) -> (usize, usize) {
        let mut from = if self.from <= 0 {
            default_from
        } else {
            self.from
        };
        let mut to = if self.to <= 0 { default_to } else { self.to };
        if from > to {
            std::mem::swap(&mut from, &mut to);
        }
        (from.max(0) as usize, to.max(0) as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum XhttpMode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum XhttpPlacement {
    Path,
    Query,
    Header,
    Cookie,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum XhttpDataPlacement {
    Auto,
    Body,
    Header,
    Cookie,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum XhttpPaddingPlacement {
    Cookie,
    Header,
    Query,
    QueryInHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum XhttpPaddingMethod {
    RepeatX,
    Tokenish,
}

#[cfg(feature = "grpc_transport")]
#[derive(Debug, Clone, Deserialize)]
pub struct GrpcServerConfig {
    pub service_name: String,
    pub multi_mode: bool,
    pub idle_timeout: u32,
    pub health_check_timeout: u32,
    #[serde(default)]
    pub trusted_x_forwarded_for: Vec<String>,
    pub inner: Box<ServerProxyConfig>,
}

#[cfg(feature = "httpupgrade")]
#[derive(Debug, Clone, Deserialize)]
pub struct HttpUpgradeServerConfig {
    pub host: Option<String>,
    pub path: String,
    pub accept_proxy_protocol: bool,
    pub trusted_x_forwarded_for: Vec<String>,
    pub inner: Box<ServerProxyConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct XhttpServerConfig {
    pub mode: XhttpMode,
    pub host: Option<String>,
    pub path: String,
    #[serde(default)]
    pub trusted_x_forwarded_for: Vec<String>,
    pub min_padding: usize,
    pub max_padding: usize,
    pub max_each_post_bytes: i64,
    pub max_buffered_posts: usize,
    pub session_ttl_secs: u64,
    pub stream_up_server_secs: (usize, usize),
    pub server_max_header_bytes: usize,
    pub padding_obfs_mode: bool,
    pub padding_key: String,
    pub padding_header: String,
    pub padding_placement: XhttpPaddingPlacement,
    pub padding_method: XhttpPaddingMethod,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub uplink_http_method: String,
    pub min_posts_interval_ms: (usize, usize),
    pub session_placement: XhttpPlacement,
    pub session_key: String,
    pub seq_placement: XhttpPlacement,
    pub seq_key: String,
    pub uplink_data_placement: XhttpDataPlacement,
    pub uplink_data_key: String,
    #[serde(default)]
    pub xray_congestion: Option<String>,
    #[serde(default)]
    pub xray_brutal_up: Option<u64>,
    #[serde(default)]
    pub xray_max_idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub xray_max_incoming_streams: Option<u64>,
    // quic-go exposes distinct initial/max receive windows. Quinn exposes one
    // static receive window, so retain the initial values for Xray config parity
    // and apply explicit max values as the closest runtime equivalent.
    #[serde(default)]
    pub xray_init_stream_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_max_stream_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_init_connection_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_max_connection_receive_window: Option<u64>,
    #[serde(default)]
    pub xray_disable_path_mtu_discovery: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DokodemoDoorConfig {
    pub target: NetLocation,
    #[serde(default)]
    pub follow_redirect: bool,
    #[serde(default)]
    pub user_level: u32,
}

#[cfg(feature = "wireguard")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireGuardAddress {
    pub address: IpAddr,
    pub prefix_len: u8,
}

#[cfg(feature = "wireguard")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireGuardAllowedIp {
    pub address: IpAddr,
    pub prefix_len: u8,
}

#[cfg(feature = "wireguard")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireGuardPeerConfig {
    pub public_key: [u8; 32],
    pub pre_shared_key: Option<[u8; 32]>,
    pub endpoint: Option<String>,
    pub keep_alive: u16,
    pub allowed_ips: Vec<WireGuardAllowedIp>,
    pub level: u32,
    pub email: String,
}

#[cfg(feature = "wireguard")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub enum WireGuardDomainStrategy {
    ForceIp,
    ForceIpv4,
    ForceIpv6,
    ForceIpv4v6,
    ForceIpv6v4,
}

#[cfg(feature = "wireguard")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireGuardServerConfig {
    pub secret_key: [u8; 32],
    pub addresses: Vec<WireGuardAddress>,
    pub peers: Vec<WireGuardPeerConfig>,
    pub mtu: u16,
    pub reserved: [u8; 3],
    pub domain_strategy: WireGuardDomainStrategy,
    pub dns: Vec<String>,
    pub no_kernel_tun: bool,
}

#[cfg(feature = "tls")]
#[derive(Debug, Clone, Deserialize)]
pub enum TlsCertificateUsage {
    Encipherment,
    Verify,
    Issue,
}

#[cfg(feature = "tls")]
#[derive(Debug, Clone, Deserialize)]
pub struct TlsCertificateConfig {
    pub certificate_path: Option<String>,
    pub certificate_pem: Vec<u8>,
    pub key_path: Option<String>,
    pub key_pem: Option<Vec<u8>>,
    pub usage: TlsCertificateUsage,
}

#[cfg(feature = "tls")]
#[derive(Debug, Clone, Deserialize)]
pub struct TlsServerConfig {
    pub certificates: Vec<TlsCertificateConfig>,
    pub alpn_protocols: Vec<String>,
    pub enable_session_resumption: bool,
    pub reject_unknown_sni: bool,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub server_name: Option<String>,
    pub inner: Box<ServerProxyConfig>,
}

#[cfg(feature = "reality")]
#[derive(Debug, Clone, Deserialize)]
pub struct RealityTransportConfig {
    pub dest: NetLocation,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    #[serde(default, alias = "cipher_suite")]
    pub cipher_suites: Vec<CipherSuite>,
    #[serde(default)]
    pub max_time_diff: Option<u64>,
    #[serde(default)]
    pub min_client_version: Option<[u8; 3]>,
    #[serde(default)]
    pub max_client_version: Option<[u8; 3]>,
    #[serde(default)]
    pub server_names: Vec<String>,
    pub inner: Box<ServerProxyConfig>,
}

#[cfg(feature = "reality")]
impl RealityTransportConfig {
    pub fn to_reality_server_config(
        &self,
    ) -> chimera_reality::reality::RealityServerConfig {
        chimera_reality::reality::RealityServerConfig {
            private_key: self.private_key,
            short_ids: self.short_ids.clone(),
            dest: self.dest.clone(),
            server_names: self.server_names.clone(),
            max_time_diff: self.max_time_diff,
            min_client_version: self.min_client_version,
            max_client_version: self.max_client_version,
            cipher_suites: self.cipher_suites.clone(),
        }
    }
}

// In reduced feature builds XHTTP can dominate the enum layout. Boxing that
// public variant only for those builds would change the exported API shape, so
// keep one stable representation and tolerate the size skew outside `full`.
#[cfg_attr(not(feature = "full"), allow(clippy::large_enum_variant))]
#[derive(Debug, Clone, Deserialize)]
pub enum ServerProxyConfig {
    #[cfg(feature = "vless")]
    Vless {
        users: Vec<VlessUser>,
        #[serde(default)]
        decryption: VlessDecryption,
        #[serde(default)]
        fallbacks: Vec<VlessFallback>,
    },
    #[cfg(feature = "vmess")]
    Vmess {
        users: Vec<VmessUser>,
    },
    #[cfg(feature = "ws")]
    #[serde(alias = "ws")]
    Websocket {
        #[serde(alias = "target")]
        targets: Box<OneOrSome<WebsocketServerConfig>>,
    },
    #[cfg(feature = "hysteria")]
    Hysteria2 {
        config: Hysteria2ServerConfig,
    },
    #[cfg(feature = "tuic")]
    TuicV5 {
        config: TuicServerConfig,
    },
    #[cfg(feature = "tsubasa")]
    Tsubasa {
        config: tsubasa_wire::profiles::ServerSettings,
    },
    #[cfg(feature = "wireguard")]
    WireGuard {
        config: WireGuardServerConfig,
    },
    #[cfg(feature = "trojan")]
    Trojan {
        users: Vec<TrojanUser>,
        #[serde(default)]
        fallbacks: Vec<TrojanFallback>,
    },
    #[cfg(feature = "tls")]
    Tls(TlsServerConfig),
    #[cfg(feature = "reality")]
    Reality(RealityTransportConfig),
    Xhttp {
        config: XhttpServerConfig,
        inner: Box<ServerProxyConfig>,
    },
    #[cfg(feature = "httpupgrade")]
    HttpUpgrade(HttpUpgradeServerConfig),
    #[cfg(feature = "grpc_transport")]
    Grpc(GrpcServerConfig),
    #[cfg(feature = "http")]
    Http {
        accounts: Vec<HttpUser>,
        #[serde(default)]
        allow_transparent: bool,
        #[serde(default)]
        user_level: u32,
    },
    #[cfg(feature = "mixed")]
    Mixed {
        accounts: SocksUserStore,
        #[serde(default)]
        udp_enabled: bool,
    },
    #[cfg(feature = "shadowsocks")]
    Shadowsocks {
        users: Vec<ShadowsocksUser>,
        identity: Option<ShadowsocksServerIdentity>,
    },
    Socks {
        accounts: SocksUserStore,
        #[serde(default)]
        udp_enabled: bool,
        #[serde(default)]
        udp_response_ip: Option<String>,
        #[serde(default)]
        user_level: u32,
    },
    DokodemoDoor {
        config: DokodemoDoorConfig,
    },
    /// Internal control-plane tunnel. It is resolved into the management API
    /// listener and must never be started as a user-facing proxy inbound.
    Tunnel,
}

impl std::fmt::Display for ServerProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                #[cfg(feature = "vless")]
                Self::Vless { .. } => "Vless",
                #[cfg(feature = "vmess")]
                Self::Vmess { .. } => "Vmess",
                #[cfg(feature = "ws")]
                Self::Websocket { .. } => "Websocket",
                #[cfg(feature = "hysteria")]
                Self::Hysteria2 { .. } => "Hysteria2",
                #[cfg(feature = "tuic")]
                Self::TuicV5 { .. } => "TuicV5",
                #[cfg(feature = "tsubasa")]
                Self::Tsubasa { .. } => "Tsubasa",
                #[cfg(feature = "wireguard")]
                Self::WireGuard { .. } => "WireGuard",
                #[cfg(feature = "trojan")]
                Self::Trojan { .. } => "Trojan",
                #[cfg(feature = "reality")]
                Self::Reality(_) => "Reality",
                #[cfg(feature = "tls")]
                Self::Tls(_) => "Tls",
                Self::Xhttp { .. } => "Xhttp",
                #[cfg(feature = "httpupgrade")]
                Self::HttpUpgrade(_) => "HttpUpgrade",
                #[cfg(feature = "grpc_transport")]
                Self::Grpc(_) => "Grpc",
                #[cfg(feature = "http")]
                Self::Http { .. } => "Http",
                #[cfg(feature = "mixed")]
                Self::Mixed { .. } => "Mixed",
                #[cfg(feature = "shadowsocks")]
                Self::Shadowsocks { .. } => "Shadowsocks",
                Self::Socks { .. } => "Socks",
                Self::DokodemoDoor { .. } => "DokodemoDoor",
                Self::Tunnel => "Tunnel",
            }
        )
    }
}
