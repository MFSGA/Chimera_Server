use serde::{Deserialize, Serialize};

use crate::BandwidthValue;

pub use chimera_mkcp::MkcpTransportConfig;

pub mod log;

pub use log::{LogConfig, LogLevel};

pub mod def;

mod error;
pub use error::{ConfigError, Error};

pub(crate) mod parse_error;

pub mod rule;

#[cfg(feature = "reality")]
use chimera_reality::reality::CipherSuite;

#[allow(dead_code)] // Public format marker retained for configuration adapters.
pub enum SupportedFileType {
    Yaml,
    Json,
    Json5,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    TcpAndUdp,
    Quic,
    Udp,
    Mkcp(MkcpTransportConfig),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Protocol {
    #[cfg(feature = "vless")]
    Vless,
    #[cfg(feature = "vmess")]
    Vmess,
    #[cfg(feature = "hysteria")]
    #[serde(alias = "hysteria")]
    Hysteria2,
    #[serde(alias = "dokodemo-door")]
    DokodemoDoor,
    /// Native Streams over UDP. Kept recognizable in feature-reduced builds.
    Tsubasa,
    /// Xray's device-backed TUN inbound. It does not bind a socket port.
    Tun,
    /// Xray's internal API tunnel inbound. It is consumed by the control
    /// plane and must never be started as a user-facing proxy listener.
    Tunnel,
    #[cfg(feature = "trojan")]
    Trojan,
    #[cfg(feature = "tuic")]
    #[serde(alias = "tuic")]
    TuicV5,
    #[cfg(feature = "wireguard")]
    #[serde(alias = "wireguard")]
    WireGuard,
    Xhttp,
    Socks,
    Http,
    Mixed,
    Shadowsocks,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamSettings {
    #[serde(default)]
    pub network: String,
    /// Xray resolves method before network when both are supplied.
    #[serde(default)]
    pub method: Option<String>,
    pub raw_settings: Option<RawSettings>,
    pub tcp_settings: Option<RawSettings>,
    pub security: Option<String>,
    pub tls_settings: Option<TlsSettings>,
    #[serde(alias = "xhttpSettings")]
    pub xhttp_settings: Option<XhttpSettings>,
    #[cfg(feature = "ws")]
    pub ws_settings: Option<WsSettings>,
    #[cfg(feature = "httpupgrade")]
    #[serde(alias = "httpupgradeSettings")]
    pub httpupgrade_settings: Option<HttpUpgradeSettings>,
    #[cfg(feature = "grpc_transport")]
    #[serde(alias = "grpcSettings")]
    pub grpc_settings: Option<GrpcSettings>,
    #[serde(alias = "kcpSettings")]
    pub kcp_settings: Option<KcpSettings>,
    #[serde(alias = "hysteriaSettings")]
    pub hysteria_settings: Option<HysteriaSettings>,
    #[serde(default, rename = "finalmask", alias = "finalMask")]
    pub final_mask: Option<FinalMaskSettings>,
    #[cfg(feature = "reality")]
    #[serde(alias = "realitySettings")]
    pub reality_settings: Option<RealitySettings>,
    #[serde(default)]
    pub sockopt: Option<SocketSettings>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSettings {
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    pub header: Option<RawHeader>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawHeader {
    #[serde(rename = "type", default)]
    pub kind: String,
}

fn deserialize_present_json<'de, D>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KcpSettings {
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub tti: Option<u32>,
    #[serde(default)]
    pub uplink_capacity: Option<u32>,
    #[serde(default)]
    pub downlink_capacity: Option<u32>,
    #[serde(default)]
    pub cwnd_multiplier: Option<u32>,
    #[serde(default)]
    pub max_sending_window: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_present_json")]
    pub header: Option<serde_json::Value>,
    #[serde(default)]
    pub seed: Option<String>,
}

pub fn mkcp_transport_config_from_kcp_settings(
    settings: Option<&KcpSettings>,
) -> MkcpTransportConfig {
    let defaults = MkcpTransportConfig::default();
    let Some(settings) = settings else {
        return defaults;
    };
    MkcpTransportConfig {
        mtu: settings.mtu.unwrap_or(defaults.mtu),
        tti: settings.tti.unwrap_or(defaults.tti),
        uplink_capacity: settings
            .uplink_capacity
            .unwrap_or(defaults.uplink_capacity),
        downlink_capacity: settings
            .downlink_capacity
            .unwrap_or(defaults.downlink_capacity),
        cwnd_multiplier: settings
            .cwnd_multiplier
            .unwrap_or(defaults.cwnd_multiplier),
        max_sending_window: settings
            .max_sending_window
            .unwrap_or(defaults.max_sending_window),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum TcpFastOpenValue {
    Bool(bool),
    Number(f64),
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomSockoptConfig {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub opt: String,
    #[serde(default)]
    pub value: String,
    #[serde(default, rename = "type")]
    pub value_type: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketSettings {
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    #[serde(default)]
    pub trusted_x_forwarded_for: Vec<String>,
    #[serde(default)]
    pub tcp_fast_open: Option<TcpFastOpenValue>,
    #[serde(default)]
    pub tproxy: String,
    #[serde(default)]
    pub receive_original_dest_address: bool,
    #[serde(default)]
    pub tcp_keep_alive_interval: i32,
    #[serde(default)]
    pub tcp_keep_alive_idle: i32,
    #[serde(default)]
    pub tcp_user_timeout: i32,
    #[serde(default)]
    pub tcp_congestion: Option<String>,
    #[serde(default)]
    pub tcp_brutal_rate: Option<BandwidthValue>,
    #[serde(default)]
    pub tcp_brutal_cwnd_gain: Option<u32>,
    #[serde(default)]
    pub tcp_window_clamp: i32,
    #[serde(default)]
    pub tcp_max_seg: i32,
    #[serde(default)]
    pub tcp_mptcp: bool,
    #[serde(default)]
    pub v6only: bool,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub mark: i32,
    #[serde(default)]
    pub custom_sockopt: Vec<CustomSockoptConfig>,
}

#[cfg(feature = "grpc_transport")]
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcSettings {
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub multi_mode: bool,
    #[serde(default)]
    pub authority: Option<String>,
    #[serde(default, alias = "idle_timeout")]
    pub idle_timeout: u32,
    #[serde(default, alias = "health_check_timeout")]
    pub health_check_timeout: u32,
    #[serde(default, alias = "permit_without_stream")]
    pub permit_without_stream: bool,
    #[serde(default, alias = "initial_windows_size")]
    pub initial_windows_size: u32,
}

#[cfg(feature = "httpupgrade")]
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpUpgradeSettings {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub header: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    #[serde(default)]
    pub ed: u32,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XhttpSettings {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub x_padding_bytes: Option<XhttpRange>,
    #[serde(default)]
    pub sc_max_each_post_bytes: Option<XhttpRange>,
    #[serde(default)]
    pub sc_max_buffered_posts: Option<i64>,
    #[serde(default)]
    pub sc_stream_up_server_secs: Option<XhttpRange>,
    #[serde(default)]
    pub extra: Option<serde_json::Value>,
    #[serde(default)]
    pub download_settings: Option<serde_json::Value>,
    #[serde(default)]
    pub xmux: Option<serde_json::Value>,
    #[serde(default, rename = "noGRPCHeader")]
    pub no_grpc_header: Option<bool>,
    #[serde(default, rename = "noSSEHeader")]
    pub no_sse_header: Option<bool>,
    #[serde(default)]
    pub server_max_header_bytes: Option<i32>,
    #[serde(default, rename = "uplinkHTTPMethod")]
    pub uplink_http_method: Option<String>,
    #[serde(default, rename = "sessionIDPlacement", alias = "sessionPlacement")]
    pub session_placement: Option<String>,
    #[serde(default, rename = "sessionIDKey", alias = "sessionKey")]
    pub session_key: Option<String>,
    #[serde(default, rename = "sessionIDTable")]
    pub session_id_table: Option<String>,
    #[serde(default, rename = "sessionIDLength")]
    pub session_id_length: Option<XhttpRange>,
    #[serde(default)]
    pub seq_placement: Option<String>,
    #[serde(default)]
    pub seq_key: Option<String>,
    #[serde(default)]
    pub uplink_data_placement: Option<String>,
    #[serde(default)]
    pub uplink_data_key: Option<String>,
    #[serde(default)]
    pub uplink_chunk_size: Option<XhttpRange>,
    #[serde(default)]
    pub sc_min_posts_interval_ms: Option<XhttpRange>,
    #[serde(default)]
    pub x_padding_key: Option<String>,
    #[serde(default)]
    pub x_padding_header: Option<String>,
    #[serde(default)]
    pub x_padding_placement: Option<String>,
    #[serde(default)]
    pub x_padding_method: Option<String>,
    #[serde(default)]
    pub x_padding_obfs_mode: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct XhttpRange {
    #[serde(default)]
    pub from: i32,
    #[serde(default)]
    pub to: i32,
}

impl<'de> Deserialize<'de> for XhttpRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Integer(i32),
            String(String),
            Object {
                #[serde(default)]
                from: i32,
                #[serde(default)]
                to: i32,
            },
        }

        let (mut from, mut to) = match Repr::deserialize(deserializer)? {
            Repr::Integer(value) => (value, value),
            Repr::String(value) => parse_xray_range_string(&value)
                .ok_or_else(|| serde::de::Error::custom("invalid integer range"))?,
            Repr::Object { from, to } => (from, to),
        };
        if from > to {
            std::mem::swap(&mut from, &mut to);
        }
        Ok(Self { from, to })
    }
}

fn parse_xray_range_string(value: &str) -> Option<(i32, i32)> {
    if let Ok(value) = value.parse::<i32>() {
        return Some((value, value));
    }
    if value.is_empty() {
        return Some((0, 0));
    }

    let search_from = usize::from(value.starts_with('-'));
    let separator = value[search_from..].find('-')? + search_from;
    let left = value[..separator].parse::<i32>().ok()?;
    let right = value[separator + 1..].parse::<i32>().ok()?;
    Some((left, right))
}

#[cfg(feature = "ws")]
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct WsSettings {
    #[serde(default)]
    pub host: Option<String>,
    pub path: Option<String>,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default, rename = "acceptProxyProtocol")]
    pub accept_proxy_protocol: bool,
    #[serde(default, rename = "heartbeatPeriod")]
    pub heartbeat_period: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FinalMaskSettings {
    #[serde(default)]
    pub tcp: Vec<serde_json::Value>,
    #[serde(default)]
    pub udp: Vec<serde_json::Value>,
    #[serde(default)]
    pub quic_params: Option<FinalMaskQuicParams>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FinalMaskUdpHop {
    #[serde(default)]
    pub ports: serde_json::Value,
    #[serde(default)]
    pub interval: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FinalMaskQuicParams {
    #[serde(default)]
    pub congestion: String,
    #[serde(default)]
    pub bbr_profile: String,
    #[serde(default)]
    pub brutal_up: String,
    #[serde(default)]
    pub brutal_down: String,
    #[serde(default)]
    pub udp_hop: Option<FinalMaskUdpHop>,
    #[serde(default)]
    pub init_stream_receive_window: u64,
    #[serde(default)]
    pub max_stream_receive_window: u64,
    #[serde(default)]
    pub init_connection_receive_window: u64,
    #[serde(default)]
    pub max_connection_receive_window: u64,
    #[serde(default)]
    pub max_idle_timeout: i64,
    #[serde(default)]
    pub keep_alive_period: i64,
    #[serde(default)]
    pub max_incoming_streams: i64,
    #[serde(default, rename = "disablePathMTUDiscovery")]
    pub disable_path_mtu_discovery: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HysteriaMasqueradeSettings {
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub status_code: i32,
    #[serde(default)]
    pub dir: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub rewrite_host: bool,
    #[serde(default)]
    pub insecure: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HysteriaSettings {
    #[serde(default)]
    pub version: Option<u8>,
    #[serde(default)]
    pub auth: String,
    #[serde(default)]
    pub congestion: Option<String>,
    #[serde(default)]
    pub up: Option<BandwidthValue>,
    #[serde(default)]
    pub down: Option<BandwidthValue>,
    #[serde(default)]
    pub ignore_client_bandwidth: Option<bool>,
    #[serde(default)]
    pub udp_idle_timeout: i64,
    #[serde(default)]
    pub masquerade: Option<HysteriaMasqueradeSettings>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct SettingObject(pub serde_json::Value);

impl SettingObject {
    pub fn clients(&self) -> Option<Vec<ClientSetting>> {
        self.0
            .get("clients")
            .map(|value| serde_json::from_value::<Vec<ClientSetting>>(value.clone()))
            .transpose()
            .unwrap_or(None)
    }

    #[cfg(feature = "trojan")]
    pub fn trojan_clients(&self) -> Option<Vec<TrojanClientSetting>> {
        self.0
            .get("clients")
            .map(|value| {
                serde_json::from_value::<Vec<TrojanClientSetting>>(value.clone())
            })
            .transpose()
            .unwrap_or(None)
    }

    pub fn deserialize<T>(&self) -> Result<T, serde_json::Error>
    where
        T: serde::de::DeserializeOwned,
    {
        serde_json::from_value(self.0.clone())
    }
}

impl Default for SettingObject {
    fn default() -> Self {
        SettingObject(serde_json::Value::Null)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientSetting {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub flow: String,
    pub id: String,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub security: Option<String>,
}

#[cfg(feature = "trojan")]
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TrojanClientSetting {
    #[serde(default)]
    pub email: Option<String>,
    pub password: String,
    #[serde(default)]
    pub level: u32,
}

#[derive(Default, Deserialize, Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsSettings {
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub curve_preferences: Vec<String>,
    #[serde(default)]
    pub master_key_log: String,
    #[serde(default)]
    pub ech_server_keys: String,
    #[serde(default)]
    pub pinned_peer_cert_sha256: String,
    #[serde(default)]
    pub verify_peer_cert_by_name: String,
    #[serde(default, rename = "useSystemCA")]
    pub use_system_ca: bool,
    #[serde(default)]
    pub alpn: Vec<String>,
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    pub cipher_suites: Option<String>,
    #[serde(default)]
    pub disable_system_root: Option<bool>,
    #[serde(default)]
    pub enable_session_resumption: Option<bool>,
    #[serde(default)]
    pub max_version: Option<String>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default, alias = "rejectUnknownSNI")]
    pub reject_unknown_sni: Option<bool>,
    #[serde(default)]
    pub server_name: Option<String>,
}

#[derive(Deserialize, Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    #[serde(default)]
    pub build_chain: Option<bool>,
    #[serde(default)]
    pub certificate: Vec<String>,
    #[serde(default)]
    pub certificate_file: Option<String>,
    #[serde(default)]
    pub key: Vec<String>,
    #[serde(default)]
    pub key_file: Option<String>,
    // reload the certificate every n seconds
    #[serde(default)]
    pub ocsp_stapling: Option<u64>,
    #[serde(default)]
    pub one_time_loading: Option<bool>,
    // set Certificate type
    #[serde(default)]
    pub usage: Option<String>,
}

#[cfg(feature = "reality")]
#[derive(Default, PartialEq, Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RealityFallbackLimit {
    #[serde(alias = "AfterBytes")]
    pub after_bytes: u64,
    #[serde(alias = "BytesPerSec")]
    pub bytes_per_sec: u64,
    #[serde(alias = "BurstBytesPerSec")]
    pub burst_bytes_per_sec: u64,
}

#[cfg(feature = "reality")]
#[derive(Default, Deserialize, Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RealitySettings {
    #[serde(default)]
    pub master_key_log: String,
    #[serde(default)]
    pub mldsa65_seed: String,
    #[serde(default)]
    pub limit_fallback_download: Option<RealityFallbackLimit>,
    #[serde(default)]
    pub limit_fallback_upload: Option<RealityFallbackLimit>,
    #[serde(default)]
    pub server_names: Vec<String>,
    pub private_key: String,
    #[serde(default)]
    pub short_ids: Vec<String>,
    #[serde(alias = "target")]
    pub dest: String,
    #[serde(default, alias = "cipher_suite")]
    pub cipher_suites: Vec<CipherSuite>,
    #[serde(default, alias = "maxTimediff", alias = "maxTimeDiff")]
    pub max_time_diff: Option<u64>,
    #[serde(default, alias = "minClient", alias = "minClientVer")]
    pub min_client_ver: Option<String>,
    #[serde(default, alias = "maxClient", alias = "maxClientVer")]
    pub max_client_ver: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub spider_x: Option<String>,
    #[serde(default)]
    pub show: Option<bool>,
    #[serde(default)]
    pub xver: Option<i64>,
}

#[cfg(test)]
mod xhttp_range_tests {
    use super::XhttpRange;

    #[test]
    fn xhttp_range_accepts_xray_integer_and_string_forms() {
        let integer: XhttpRange =
            serde_json::from_str("128").expect("plain integer range");
        assert_eq!((integer.from, integer.to), (128, 128));

        let range: XhttpRange =
            serde_json::from_str("\"256-128\"").expect("string range");
        assert_eq!((range.from, range.to), (128, 256));

        let negative: XhttpRange =
            serde_json::from_str("\"-1919--810\"").expect("negative string range");
        assert_eq!((negative.from, negative.to), (-1919, -810));
    }

    #[test]
    fn xhttp_range_keeps_legacy_object_form() {
        let range: XhttpRange =
            serde_json::from_str(r#"{"from": 20, "to": 80}"#).expect("object range");
        assert_eq!((range.from, range.to), (20, 80));
    }
}
