use std::collections::HashMap;

use prost::Message;

pub(super) const TYPE_PROXY_FREEDOM_CONFIG: &str = "xray.proxy.freedom.Config";
pub(super) const TYPE_PROXY_FREEDOM_CONFIG_V2RAY: &str =
    "v2ray.core.proxy.freedom.Config";
pub(super) const TYPE_PROXY_SOCKS_CLIENT_CONFIG: &str =
    "xray.proxy.socks.ClientConfig";
pub(super) const TYPE_PROXY_SOCKS_CLIENT_CONFIG_V2RAY: &str =
    "v2ray.core.proxy.socks.ClientConfig";
pub(super) const TYPE_PROXY_SOCKS_ACCOUNT: &str = "xray.proxy.socks.Account";
pub(super) const TYPE_PROXY_VLESS_CLIENT_CONFIG: &str =
    "xray.proxy.vless.outbound.Config";
pub(super) const TYPE_PROXY_VLESS_CLIENT_CONFIG_V2RAY: &str =
    "v2ray.core.proxy.vless.outbound.Config";
pub(super) const TYPE_PROXY_VLESS_ACCOUNT: &str = "xray.proxy.vless.Account";
pub(super) const TYPE_PROXY_VLESS_ACCOUNT_V2RAY: &str =
    "v2ray.core.proxy.vless.Account";
pub(super) const TYPE_PROXY_TROJAN_CLIENT_CONFIG: &str =
    "xray.proxy.trojan.ClientConfig";
pub(super) const TYPE_PROXY_TROJAN_CLIENT_CONFIG_V2RAY: &str =
    "v2ray.core.proxy.trojan.ClientConfig";
pub(super) const TYPE_PROXY_TROJAN_ACCOUNT: &str = "xray.proxy.trojan.Account";
pub(super) const TYPE_PROXY_TROJAN_ACCOUNT_V2RAY: &str =
    "v2ray.core.proxy.trojan.Account";
pub(super) const TYPE_APP_SENDER_CONFIG: &str = "xray.app.proxyman.SenderConfig";
pub(super) const TYPE_APP_SENDER_CONFIG_V2RAY: &str =
    "v2ray.core.app.proxyman.SenderConfig";
pub(super) const TYPE_TRANSPORT_TLS_CONFIG: &str =
    "xray.transport.internet.tls.Config";
pub(super) const TYPE_TRANSPORT_TLS_CONFIG_V2RAY: &str =
    "v2ray.core.transport.internet.tls.Config";
pub(super) const TYPE_TRANSPORT_REALITY_CONFIG: &str =
    "xray.transport.internet.reality.Config";
pub(super) const TYPE_TRANSPORT_WEBSOCKET_CONFIG: &str =
    "xray.transport.internet.websocket.Config";
pub(super) const TYPE_TRANSPORT_WEBSOCKET_CONFIG_V2RAY: &str =
    "v2ray.core.transport.internet.websocket.Config";
pub(super) const TYPE_TRANSPORT_HTTPUPGRADE_CONFIG: &str =
    "xray.transport.internet.httpupgrade.Config";
pub(super) const TYPE_TRANSPORT_HTTPUPGRADE_CONFIG_V2RAY: &str =
    "v2ray.core.transport.internet.httpupgrade.Config";
#[cfg(feature = "grpc_transport")]
pub(super) const TYPE_TRANSPORT_GRPC_CONFIG: &str =
    "xray.transport.internet.grpc.encoding.Config";
#[cfg(feature = "grpc_transport")]
pub(super) const TYPE_TRANSPORT_GRPC_CONFIG_V2RAY: &str =
    "v2ray.core.transport.internet.grpc.encoding.Config";

#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomConfigPayload {
    #[prost(int32, tag = "1")]
    pub(super) domain_strategy: i32,
    #[prost(message, optional, tag = "3")]
    pub(super) destination_override: Option<FreedomDestinationOverridePayload>,
    #[prost(uint32, tag = "4")]
    pub(super) user_level: u32,
    #[prost(message, optional, tag = "5")]
    pub(super) fragment: Option<FreedomFragmentPayload>,
    #[prost(uint32, tag = "6")]
    pub(super) proxy_protocol: u32,
    #[prost(message, repeated, tag = "7")]
    pub(super) noises: Vec<FreedomNoisePayload>,
    #[prost(message, repeated, tag = "8")]
    pub(super) final_rules: Vec<FreedomFinalRulePayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomDestinationOverridePayload {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub(super) address: Option<Vec<u8>>,
    #[prost(uint32, tag = "2")]
    pub(super) port: u32,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub(super) user: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomFragmentPayload {
    #[prost(uint64, tag = "1")]
    pub(super) packets_from: u64,
    #[prost(uint64, tag = "2")]
    pub(super) packets_to: u64,
    #[prost(uint64, tag = "3")]
    pub(super) length_min: u64,
    #[prost(uint64, tag = "4")]
    pub(super) length_max: u64,
    #[prost(uint64, tag = "5")]
    pub(super) interval_min: u64,
    #[prost(uint64, tag = "6")]
    pub(super) interval_max: u64,
    #[prost(uint64, tag = "7")]
    pub(super) max_split_min: u64,
    #[prost(uint64, tag = "8")]
    pub(super) max_split_max: u64,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomNoisePayload {
    #[prost(uint64, tag = "1")]
    pub(super) length_min: u64,
    #[prost(uint64, tag = "2")]
    pub(super) length_max: u64,
    #[prost(uint64, tag = "3")]
    pub(super) delay_min: u64,
    #[prost(uint64, tag = "4")]
    pub(super) delay_max: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub(super) packet: Vec<u8>,
    #[prost(string, tag = "6")]
    pub(super) apply_to: String,
}

// Decode presence of field 8 even without the engine. Dropping the
// protobuf field would silently accept a management rule as unrestricted.
#[cfg(not(feature = "freedom-firewall"))]
#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomFinalRulePayload {}

#[cfg(feature = "freedom-firewall")]
#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomFinalRulePayload {
    #[prost(int32, tag = "1")]
    pub(super) action: i32,
    #[prost(int32, repeated, tag = "2")]
    pub(super) networks: Vec<i32>,
    #[prost(message, optional, tag = "3")]
    pub(super) port_list: Option<FreedomPortListPayload>,
    #[prost(message, repeated, tag = "4")]
    pub(super) ip: Vec<crate::geodata::proto::IpRule>,
    #[prost(message, optional, tag = "5")]
    pub(super) block_delay: Option<FreedomRangePayload>,
}

#[cfg(feature = "freedom-firewall")]
#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomPortListPayload {
    #[prost(message, repeated, tag = "1")]
    pub(super) range: Vec<FreedomPortRangePayload>,
}

#[cfg(feature = "freedom-firewall")]
#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomPortRangePayload {
    #[prost(uint32, tag = "1")]
    pub(super) from: u32,
    #[prost(uint32, tag = "2")]
    pub(super) to: u32,
}

#[cfg(feature = "freedom-firewall")]
#[derive(Clone, PartialEq, Message)]
pub(super) struct FreedomRangePayload {
    #[prost(uint64, tag = "1")]
    pub(super) min: u64,
    #[prost(uint64, tag = "2")]
    pub(super) max: u64,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct SocksClientConfigPayload {
    #[prost(message, optional, tag = "1")]
    pub(super) server: Option<SocksServerEndpointPayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct SocksServerEndpointPayload {
    #[prost(message, optional, tag = "1")]
    pub(super) address: Option<IpOrDomainPayload>,
    #[prost(uint32, tag = "2")]
    pub(super) port: u32,
    #[prost(message, optional, tag = "3")]
    pub(super) user: Option<OutboundUserPayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct IpOrDomainPayload {
    #[prost(oneof = "ip_or_domain_payload::Address", tags = "1, 2")]
    pub(super) address: Option<ip_or_domain_payload::Address>,
}

pub(super) mod ip_or_domain_payload {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub(in crate::outbound) enum Address {
        #[prost(bytes, tag = "1")]
        Ip(Vec<u8>),
        #[prost(string, tag = "2")]
        Domain(String),
    }
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct OutboundUserPayload {
    #[prost(uint32, tag = "1")]
    pub(super) level: u32,
    #[prost(string, tag = "2")]
    pub(super) email: String,
    #[prost(message, optional, tag = "3")]
    pub(super) account: Option<TypedMessagePayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct TypedMessagePayload {
    #[prost(string, tag = "1")]
    pub(super) r#type: String,
    #[prost(bytes, tag = "2")]
    pub(super) value: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct SocksAccountPayload {
    #[prost(string, tag = "1")]
    pub(super) username: String,
    #[prost(string, tag = "2")]
    pub(super) password: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct VlessClientConfigPayload {
    #[prost(message, optional, tag = "1")]
    pub(super) vnext: Option<SocksServerEndpointPayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct VlessReverseSniffingPayload {
    #[prost(bool, tag = "1")]
    pub(super) enabled: bool,
    #[prost(string, repeated, tag = "2")]
    pub(super) destination_override: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    pub(super) domains_excluded: Vec<crate::geodata::proto::DomainRule>,
    #[prost(bool, tag = "4")]
    pub(super) metadata_only: bool,
    #[prost(bool, tag = "5")]
    pub(super) route_only: bool,
    #[prost(message, repeated, tag = "6")]
    pub(super) ips_excluded: Vec<crate::geodata::proto::IpRule>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct VlessReversePayload {
    #[prost(string, tag = "1")]
    pub(super) tag: String,
    #[prost(message, optional, tag = "2")]
    pub(super) sniffing: Option<VlessReverseSniffingPayload>,
    // Chimera's site-to-site policy is local Bridge configuration. It is
    // carried only inside the in-memory compiled outbound snapshot and is
    // never written to the VLESS wire protocol.
    #[prost(string, tag = "100")]
    pub(super) site_to_site_json: String,
    // Chimera's optional Bridge admission cap is local runtime configuration;
    // it is carried only in the compiled outbound snapshot, never on the wire.
    #[prost(uint64, optional, tag = "101")]
    pub(super) max_active_sessions: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct VlessAccountPayload {
    #[prost(string, tag = "1")]
    pub(super) id: String,
    #[prost(string, tag = "2")]
    pub(super) flow: String,
    #[prost(string, tag = "3")]
    pub(super) encryption: String,
    #[prost(message, optional, tag = "7")]
    pub(super) reverse: Option<VlessReversePayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct TrojanClientConfigPayload {
    #[prost(message, optional, tag = "1")]
    pub(super) server: Option<SocksServerEndpointPayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct TrojanAccountPayload {
    #[prost(string, tag = "1")]
    pub(super) password: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct SenderConfigPayload {
    #[prost(message, optional, tag = "2")]
    pub(super) stream_settings: Option<OutboundStreamConfigPayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct OutboundStreamConfigPayload {
    #[prost(message, repeated, tag = "2")]
    pub(super) transport_settings: Vec<OutboundTransportConfigPayload>,
    #[prost(string, tag = "5")]
    pub(super) protocol_name: String,
    #[prost(string, tag = "3")]
    pub(super) security_type: String,
    #[prost(message, repeated, tag = "4")]
    pub(super) security_settings: Vec<TypedMessagePayload>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct OutboundTransportConfigPayload {
    #[prost(message, optional, tag = "2")]
    pub(super) settings: Option<TypedMessagePayload>,
    #[prost(string, tag = "3")]
    pub(super) protocol_name: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct WebsocketConfigPayload {
    #[prost(string, tag = "1")]
    pub(super) host: String,
    #[prost(string, tag = "2")]
    pub(super) path: String,
    #[prost(map = "string, string", tag = "3")]
    pub(super) header: HashMap<String, String>,
    #[prost(bool, tag = "4")]
    pub(super) accept_proxy_protocol: bool,
    #[prost(uint32, tag = "5")]
    pub(super) ed: u32,
    #[prost(uint32, tag = "6")]
    pub(super) heartbeat_period: u32,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct HttpUpgradeConfigPayload {
    #[prost(string, tag = "1")]
    pub(super) host: String,
    #[prost(string, tag = "2")]
    pub(super) path: String,
    #[prost(map = "string, string", tag = "3")]
    pub(super) header: HashMap<String, String>,
    #[prost(bool, tag = "4")]
    pub(super) accept_proxy_protocol: bool,
    #[prost(uint32, tag = "5")]
    pub(super) ed: u32,
}

pub(super) const TYPE_TRANSPORT_XHTTP_CONFIG: &str =
    "xray.transport.internet.splithttp.Config";
pub(super) const TYPE_TRANSPORT_XHTTP_CONFIG_V2RAY: &str =
    "v2ray.core.transport.internet.splithttp.Config";

#[derive(Clone, PartialEq, Message)]
pub(super) struct XhttpRangePayload {
    #[prost(int32, tag = "1")]
    pub(super) from: i32,
    #[prost(int32, tag = "2")]
    pub(super) to: i32,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct XhttpXmuxPayload {
    #[prost(message, optional, tag = "1")]
    pub(super) max_concurrency: Option<XhttpRangePayload>,
    #[prost(message, optional, tag = "2")]
    pub(super) max_connections: Option<XhttpRangePayload>,
    #[prost(message, optional, tag = "3")]
    pub(super) c_max_reuse_times: Option<XhttpRangePayload>,
    #[prost(message, optional, tag = "4")]
    pub(super) h_max_request_times: Option<XhttpRangePayload>,
    #[prost(message, optional, tag = "5")]
    pub(super) h_max_reusable_secs: Option<XhttpRangePayload>,
    #[prost(int64, tag = "6")]
    pub(super) h_keep_alive_period: i64,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct XhttpConfigPayload {
    #[prost(string, tag = "1")]
    pub(super) host: String,
    #[prost(string, tag = "2")]
    pub(super) path: String,
    #[prost(string, tag = "3")]
    pub(super) mode: String,
    #[prost(map = "string, string", tag = "4")]
    pub(super) headers: HashMap<String, String>,
    #[prost(message, optional, tag = "5")]
    pub(super) x_padding_bytes: Option<XhttpRangePayload>,
    #[prost(bool, tag = "6")]
    pub(super) no_grpc_header: bool,
    #[prost(bool, tag = "7")]
    pub(super) no_sse_header: bool,
    #[prost(message, optional, tag = "8")]
    pub(super) sc_max_each_post_bytes: Option<XhttpRangePayload>,
    #[prost(message, optional, tag = "9")]
    pub(super) sc_min_posts_interval_ms: Option<XhttpRangePayload>,
    #[prost(int64, tag = "10")]
    pub(super) sc_max_buffered_posts: i64,
    #[prost(message, optional, tag = "11")]
    pub(super) sc_stream_up_server_secs: Option<XhttpRangePayload>,
    #[prost(message, optional, tag = "12")]
    pub(super) xmux: Option<XhttpXmuxPayload>,
    #[prost(message, optional, boxed, tag = "13")]
    pub(super) download_settings: Option<Box<OutboundStreamConfigPayload>>,
    #[prost(bool, tag = "14")]
    pub(super) x_padding_obfs_mode: bool,
    #[prost(string, tag = "15")]
    pub(super) x_padding_key: String,
    #[prost(string, tag = "16")]
    pub(super) x_padding_header: String,
    #[prost(string, tag = "17")]
    pub(super) x_padding_placement: String,
    #[prost(string, tag = "18")]
    pub(super) x_padding_method: String,
    #[prost(string, tag = "19")]
    pub(super) uplink_http_method: String,
    #[prost(string, tag = "20")]
    pub(super) session_id_placement: String,
    #[prost(string, tag = "21")]
    pub(super) session_id_key: String,
    #[prost(string, tag = "22")]
    pub(super) seq_placement: String,
    #[prost(string, tag = "23")]
    pub(super) seq_key: String,
    #[prost(string, tag = "24")]
    pub(super) uplink_data_placement: String,
    #[prost(string, tag = "25")]
    pub(super) uplink_data_key: String,
    #[prost(message, optional, tag = "26")]
    pub(super) uplink_chunk_size: Option<XhttpRangePayload>,
    #[prost(int32, tag = "27")]
    pub(super) server_max_header_bytes: i32,
    #[prost(string, tag = "28")]
    pub(super) session_id_table: String,
    #[prost(message, optional, tag = "29")]
    pub(super) session_id_length: Option<XhttpRangePayload>,
}

#[cfg(feature = "grpc_transport")]
#[derive(Clone, PartialEq, Message)]
pub(super) struct GrpcConfigPayload {
    #[prost(string, tag = "1")]
    pub(super) authority: String,
    #[prost(string, tag = "2")]
    pub(super) service_name: String,
    #[prost(bool, tag = "3")]
    pub(super) multi_mode: bool,
    #[prost(int32, tag = "4")]
    pub(super) idle_timeout: i32,
    #[prost(int32, tag = "5")]
    pub(super) health_check_timeout: i32,
    #[prost(bool, tag = "6")]
    pub(super) permit_without_stream: bool,
    #[prost(int32, tag = "7")]
    pub(super) initial_windows_size: i32,
    #[prost(string, tag = "8")]
    pub(super) user_agent: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct RealityConfigPayload {
    #[prost(bool, tag = "1")]
    pub(super) show: bool,
    #[prost(string, tag = "2")]
    pub(super) dest: String,
    #[prost(string, tag = "3")]
    pub(super) r#type: String,
    #[prost(uint64, tag = "4")]
    pub(super) xver: u64,
    #[prost(string, repeated, tag = "5")]
    pub(super) server_names: Vec<String>,
    #[prost(bytes, tag = "6")]
    pub(super) private_key: Vec<u8>,
    #[prost(bytes, tag = "7")]
    pub(super) min_client_ver: Vec<u8>,
    #[prost(bytes, tag = "8")]
    pub(super) max_client_ver: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub(super) max_time_diff: u64,
    #[prost(bytes, repeated, tag = "10")]
    pub(super) short_ids: Vec<Vec<u8>>,
    #[prost(bytes, tag = "11")]
    pub(super) mldsa65_seed: Vec<u8>,
    #[prost(string, tag = "21")]
    pub(super) fingerprint: String,
    #[prost(string, tag = "22")]
    pub(super) server_name: String,
    #[prost(bytes, tag = "23")]
    pub(super) public_key: Vec<u8>,
    #[prost(bytes, tag = "24")]
    pub(super) short_id: Vec<u8>,
    #[prost(bytes, tag = "25")]
    pub(super) mldsa65_verify: Vec<u8>,
    #[prost(string, tag = "26")]
    pub(super) spider_x: String,
    #[prost(int64, repeated, tag = "27")]
    pub(super) spider_y: Vec<i64>,
    #[prost(string, tag = "31")]
    pub(super) master_key_log: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct TlsConfigPayload {
    #[prost(message, repeated, tag = "2")]
    pub(super) certificate: Vec<TlsCertificatePayload>,
    #[prost(string, tag = "3")]
    pub(super) server_name: String,
    #[prost(string, repeated, tag = "4")]
    pub(super) next_protocol: Vec<String>,
    #[prost(bool, tag = "5")]
    pub(super) enable_session_resumption: bool,
    #[prost(bool, tag = "6")]
    pub(super) disable_system_root: bool,
    #[prost(string, tag = "7")]
    pub(super) min_version: String,
    #[prost(string, tag = "8")]
    pub(super) max_version: String,
    #[prost(string, tag = "9")]
    pub(super) cipher_suites: String,
    #[prost(string, tag = "11")]
    pub(super) fingerprint: String,
    #[prost(bool, tag = "12")]
    pub(super) reject_unknown_sni: bool,
    #[prost(string, tag = "15")]
    pub(super) master_key_log: String,
    #[prost(string, repeated, tag = "16")]
    pub(super) curve_preferences: Vec<String>,
    #[prost(string, repeated, tag = "17")]
    pub(super) verify_peer_cert_by_name: Vec<String>,
    #[prost(bytes, tag = "18")]
    pub(super) ech_server_keys: Vec<u8>,
    #[prost(string, tag = "19")]
    pub(super) ech_config_list: String,
    #[prost(bytes, repeated, tag = "22")]
    pub(super) pinned_peer_cert_sha256: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct TlsCertificatePayload {
    #[prost(bytes, tag = "1")]
    pub(super) certificate: Vec<u8>,
    #[prost(bytes, tag = "2")]
    pub(super) key: Vec<u8>,
    #[prost(int32, tag = "3")]
    pub(super) usage: i32,
    #[prost(string, tag = "5")]
    pub(super) certificate_path: String,
    #[prost(string, tag = "6")]
    pub(super) key_path: String,
}
