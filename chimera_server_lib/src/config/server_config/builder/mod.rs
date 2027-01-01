mod collectors;
mod finalmask;
#[cfg(feature = "hysteria")]
mod hysteria2;
mod stream;
mod tls;
#[cfg(feature = "vless")]
mod vless;

use serde::Deserialize;
#[cfg(feature = "wireguard")]
use std::net::IpAddr;

#[cfg(feature = "wireguard")]
use base64::{Engine, engine::general_purpose};

use crate::{
    Error,
    address::{Address, BindLocation, NetLocation},
    config::{Protocol, Transport, def::InboudItem},
};

#[cfg(any(feature = "hysteria", feature = "tuic"))]
use crate::util::option::NoneOrSome;

use finalmask::validate_xray_finalmask_quic_params;
#[cfg(feature = "hysteria")]
use hysteria2::build_hysteria2_server;
use stream::*;
use tls::apply_security_layers;

struct InboundBuildContext {
    tag: String,
    bind_location: BindLocation,
    stream_settings: Option<crate::config::StreamSettings>,
    mkcp_transport: Option<crate::config::MkcpTransportConfig>,
    sniffing: Option<InboundSniffingConfig>,
    tcp_socket_policy: Option<TcpSocketPolicy>,
}

impl InboundBuildContext {
    fn new(
        tag: String,
        bind_location: BindLocation,
        stream_settings: Option<crate::config::StreamSettings>,
        sniffing: Option<InboundSniffingConfig>,
    ) -> Result<Self, Error> {
        let mut stream_settings = stream_settings;
        if let Some(settings) = &mut stream_settings {
            normalize_listener_settings(settings)?;
        }
        let tcp_socket_policy = collect_tcp_socket_policy(stream_settings.as_ref())?;
        let mkcp_transport = stream_settings
            .as_ref()
            .map(plan_mkcp_transport)
            .transpose()?
            .flatten();

        Ok(Self {
            tag,
            bind_location,
            stream_settings,
            mkcp_transport,
            sniffing,
            tcp_socket_policy,
        })
    }

    fn stream_settings(&self) -> Option<&crate::config::StreamSettings> {
        self.stream_settings.as_ref()
    }

    fn finish(
        self,
        protocol: ServerProxyConfig,
        transport: Transport,
        quic_settings: Option<super::quic::ServerQuicConfig>,
    ) -> ServerConfig {
        ServerConfig {
            tag: self.tag,
            bind_location: self.bind_location,
            protocol,
            transport,
            quic_settings,
            sniffing: self.sniffing,
            tcp_socket_policy: self.tcp_socket_policy,
        }
    }

    fn finish_tcp(self, protocol: ServerProxyConfig) -> ServerConfig {
        let transport = self
            .mkcp_transport
            .map(Transport::Mkcp)
            .unwrap_or(Transport::Tcp);
        self.finish(protocol, transport, None)
    }
}

#[cfg(any(feature = "hysteria", feature = "tuic"))]
use super::quic::ServerQuicConfig;
use super::types::{
    InboundSniffingConfig, ServerConfig, ServerProxyConfig, TcpSocketPolicy,
};
use crate::routing_matcher::SniffExclusionMatcher;

/// HandlerService provides a compiled proxy plus literal transport options.
/// Keep transport validation, defaults, and feature checks in the same
/// compiler that owns file inputs.
#[cfg(feature = "api")]
pub(crate) fn build_received_inbound(
    tag: String,
    bind_location: BindLocation,
    protocol: ServerProxyConfig,
    stream_settings: Option<crate::config::StreamSettings>,
    sniffing: Option<InboundSniffingConfig>,
) -> Result<ServerConfig, Error> {
    let context =
        InboundBuildContext::new(tag, bind_location, stream_settings, sniffing)?;
    #[cfg(feature = "vless")]
    if matches!(&protocol, ServerProxyConfig::Vless { .. }) {
        return vless::build_vless_layers(context, protocol);
    }
    require_single_port(&context.bind_location)?;
    let protocol = match context.stream_settings() {
        Some(stream) if stream.network == "xhttp" => apply_xhttp_transport(
            protocol,
            stream,
            stream.security.as_deref().unwrap_or("none"),
        )?,
        settings => {
            validate_standard_tcp_network(settings, "dynamic")?;
            apply_standard_stream_layers(protocol, settings)?
        }
    };
    Ok(context.finish_tcp(protocol))
}

#[cfg(feature = "hysteria")]
use collectors::collect_hysteria2_settings;
use collectors::collect_socks_settings;
#[cfg(feature = "vless")]
use vless::build_vless_server;

#[cfg(feature = "tuic")]
use collectors::collect_tuic_settings;
#[cfg(feature = "trojan")]
use collectors::{collect_trojan_clients, collect_trojan_fallbacks};

#[cfg(feature = "shadowsocks")]
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShadowsocksInboundSettings {
    #[serde(default)]
    method: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    users: Option<Vec<ShadowsocksAccountSetting>>,
    #[serde(default)]
    clients: Option<Vec<ShadowsocksAccountSetting>>,
    #[serde(default)]
    network: Option<serde_json::Value>,
}

#[cfg(feature = "shadowsocks")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShadowsocksAccountSetting {
    #[serde(default)]
    method: String,
    password: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    level: u32,
}

#[cfg(feature = "http")]
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpInboundSettings {
    #[serde(default)]
    users: Option<Vec<HttpAccountSetting>>,
    #[serde(default)]
    accounts: Option<Vec<HttpAccountSetting>>,
    #[serde(default)]
    allow_transparent: bool,
    #[serde(default)]
    user_level: u32,
}

#[cfg(feature = "http")]
#[derive(Debug, Deserialize)]
struct HttpAccountSetting {
    user: String,
    pass: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DokodemoDoorSettings {
    #[serde(default, alias = "rewriteAddress")]
    address: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    follow_redirect: bool,
    #[serde(default)]
    user_level: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApiTunnelSettings {
    #[serde(default)]
    rewrite_address: Option<String>,
}

#[cfg(feature = "wireguard")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGuardPeerSettings {
    public_key: String,
    #[serde(default)]
    pre_shared_key: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    keep_alive: u32,
    #[serde(default, rename = "allowedIPs", alias = "allowedIps")]
    allowed_ips: Option<Vec<String>>,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    email: String,
}

#[cfg(feature = "wireguard")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGuardInboundSettings {
    secret_key: String,
    #[serde(default)]
    address: Option<Vec<String>>,
    #[serde(default)]
    peers: Vec<WireGuardPeerSettings>,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    reserved: Vec<u8>,
    #[serde(default)]
    domain_strategy: Option<String>,
    #[serde(default, rename = "remoteDNS")]
    dns: Vec<String>,
    #[serde(default)]
    no_kernel_tun: bool,
}

#[cfg(feature = "wireguard")]
pub(crate) fn decode_wireguard_key(
    value: &str,
    field: &str,
) -> Result<[u8; 32], Error> {
    let value = value.trim();
    let bytes = if value.len() == 64 {
        let mut bytes = [0u8; 32];
        for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate()
        {
            let high = hex_nibble(chunk[0]).ok_or_else(|| {
                Error::InvalidConfig(format!("wireguard {field} is not valid hex"))
            })?;
            let low = hex_nibble(chunk[1]).ok_or_else(|| {
                Error::InvalidConfig(format!("wireguard {field} is not valid hex"))
            })?;
            bytes[index] = (high << 4) | low;
        }
        bytes
    } else {
        let decoded = [
            general_purpose::STANDARD.decode(value),
            general_purpose::STANDARD_NO_PAD.decode(value),
            general_purpose::URL_SAFE.decode(value),
            general_purpose::URL_SAFE_NO_PAD.decode(value),
        ]
        .into_iter()
        .find_map(Result::ok)
        .ok_or_else(|| {
            Error::InvalidConfig(format!("wireguard {field} is not valid base64"))
        })?;
        decoded.try_into().map_err(|_| {
            Error::InvalidConfig(format!(
                "wireguard {field} must decode to exactly 32 bytes"
            ))
        })?
    };
    Ok(bytes)
}

#[cfg(feature = "wireguard")]
fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(feature = "wireguard")]
fn parse_wireguard_cidr(
    value: &str,
    field: &str,
) -> Result<crate::config::server_config::WireGuardAllowedIp, Error> {
    let (address, prefix_len) = value.split_once('/').ok_or_else(|| {
        Error::InvalidConfig(format!("wireguard {field} must be an IP/prefix"))
    })?;
    let address = address.parse::<IpAddr>().map_err(|_| {
        Error::InvalidConfig(format!("wireguard {field} has invalid IP {address:?}"))
    })?;
    let prefix_len = prefix_len.parse::<u8>().map_err(|_| {
        Error::InvalidConfig(format!("wireguard {field} has invalid prefix length"))
    })?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix_len > max_prefix {
        return Err(Error::InvalidConfig(format!(
            "wireguard {field} prefix length exceeds {max_prefix}"
        )));
    }
    Ok(crate::config::server_config::WireGuardAllowedIp {
        address: normalize_cidr_address(address, prefix_len),
        prefix_len,
    })
}

#[cfg(feature = "wireguard")]
fn normalize_cidr_address(address: IpAddr, prefix_len: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let value = u32::from(address);
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_len)
            };
            IpAddr::V4(std::net::Ipv4Addr::from(value & mask))
        }
        IpAddr::V6(address) => {
            let value = u128::from(address);
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix_len)
            };
            IpAddr::V6(std::net::Ipv6Addr::from(value & mask))
        }
    }
}

#[cfg(feature = "wireguard")]
fn parse_wireguard_address(
    value: &str,
) -> Result<crate::config::server_config::WireGuardAddress, Error> {
    let (address, prefix_len) = value
        .split_once('/')
        .map_or((value, None), |(a, p)| (a, Some(p)));
    let address = address.parse::<IpAddr>().map_err(|_| {
        Error::InvalidConfig(format!("wireguard address has invalid IP {address:?}"))
    })?;
    let prefix_len = prefix_len
        .map(|value| value.parse::<u8>())
        .transpose()
        .map_err(|_| {
            Error::InvalidConfig(
                "wireguard address has invalid prefix length".into(),
            )
        })?
        .unwrap_or(if address.is_ipv4() { 32 } else { 128 });
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix_len > max_prefix {
        return Err(Error::InvalidConfig(
            "wireguard address prefix is too large".into(),
        ));
    }
    Ok(crate::config::server_config::WireGuardAddress {
        address,
        prefix_len,
    })
}

#[cfg(feature = "wireguard")]
fn collect_wireguard_settings(
    settings: Option<crate::config::SettingObject>,
) -> Result<crate::config::server_config::WireGuardServerConfig, Error> {
    let settings = settings.ok_or_else(|| {
        Error::InvalidConfig("wireguard inbound requires settings".into())
    })?;
    let raw =
        settings
            .deserialize::<WireGuardInboundSettings>()
            .map_err(|error| {
                Error::InvalidConfig(format!("invalid wireguard settings: {error}"))
            })?;
    let secret_key = decode_wireguard_key(&raw.secret_key, "secretKey")?;
    if !raw.reserved.is_empty() && raw.reserved.len() != 3 {
        return Err(Error::InvalidConfig(
            "wireguard reserved must contain exactly 3 bytes".into(),
        ));
    }
    let reserved = raw.reserved.as_slice().try_into().unwrap_or([0, 0, 0]);
    let addresses = raw
        .address
        .unwrap_or_else(|| vec!["10.0.0.1/32".into()])
        .into_iter()
        .map(|value| parse_wireguard_address(&value))
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(Error::InvalidConfig("wireguard requires address".into()));
    }
    let domain_strategy = match raw
        .domain_strategy
        .as_deref()
        .unwrap_or("forceip")
        .to_ascii_lowercase()
        .as_str()
    {
        "forceip" => crate::config::server_config::WireGuardDomainStrategy::ForceIp,
        "forceipv4" => {
            crate::config::server_config::WireGuardDomainStrategy::ForceIpv4
        }
        "forceipv6" => {
            crate::config::server_config::WireGuardDomainStrategy::ForceIpv6
        }
        "forceipv4v6" => {
            crate::config::server_config::WireGuardDomainStrategy::ForceIpv4v6
        }
        "forceipv6v4" => {
            crate::config::server_config::WireGuardDomainStrategy::ForceIpv6v4
        }
        value => {
            return Err(Error::InvalidConfig(format!(
                "unsupported wireguard domainStrategy {value:?}"
            )));
        }
    };
    let mut peers = Vec::with_capacity(raw.peers.len());
    for peer in raw.peers {
        let public_key = decode_wireguard_key(&peer.public_key, "peer.publicKey")?;
        if peers.iter().any(
            |current: &crate::config::server_config::WireGuardPeerConfig| {
                current.public_key == public_key
            },
        ) {
            return Err(Error::InvalidConfig(
                "wireguard peers must have unique public keys".into(),
            ));
        }
        let pre_shared_key = peer
            .pre_shared_key
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| decode_wireguard_key(value, "peer.preSharedKey"))
            .transpose()?;
        let keep_alive = u16::try_from(peer.keep_alive).map_err(|_| {
            Error::InvalidConfig("wireguard peer.keepAlive exceeds u16".into())
        })?;
        let allowed_ips = peer
            .allowed_ips
            .unwrap_or_default()
            .into_iter()
            .map(|value| parse_wireguard_cidr(&value, "peer.allowedIPs"))
            .collect::<Result<Vec<_>, _>>()?;
        peers.push(crate::config::server_config::WireGuardPeerConfig {
            public_key,
            pre_shared_key,
            endpoint: peer.endpoint,
            keep_alive,
            allowed_ips,
            level: peer.level,
            email: peer.email,
        });
    }
    let mtu = raw.mtu.unwrap_or(1420);
    let mtu = u16::try_from(mtu)
        .ok()
        .filter(|mtu| (576..=65535).contains(mtu))
        .ok_or_else(|| {
            Error::InvalidConfig("wireguard mtu must be 576..=65535".into())
        })?;
    Ok(crate::config::server_config::WireGuardServerConfig {
        secret_key,
        addresses,
        peers,
        mtu,
        reserved,
        domain_strategy,
        dns: raw.dns,
        no_kernel_tun: raw.no_kernel_tun,
    })
}

#[cfg(feature = "shadowsocks")]
fn collect_shadowsocks_users(
    settings: Option<crate::config::SettingObject>,
) -> Result<
    (
        Vec<crate::config::server_config::ShadowsocksUser>,
        Option<crate::config::server_config::ShadowsocksServerIdentity>,
        Transport,
    ),
    Error,
> {
    let settings = settings.ok_or_else(|| {
        Error::InvalidConfig("shadowsocks inbound requires settings".into())
    })?;
    let raw = settings
        .deserialize::<ShadowsocksInboundSettings>()
        .map_err(|error| {
            Error::InvalidConfig(format!(
                "invalid shadowsocks inbound settings: {error}"
            ))
        })?;
    let transport = shadowsocks_transport(raw.network.as_ref())?;
    let accounts = raw.clients.or(raw.users);
    let is_aead2022_multi =
        accounts.is_some() && raw.method.starts_with("2022-blake3-");

    let (users, identity) = if let Some(accounts) = accounts {
        if accounts.is_empty() {
            return Err(Error::InvalidConfig(
                "shadowsocks users cannot be empty".into(),
            ));
        }
        if is_aead2022_multi {
            if !matches!(
                raw.method.as_str(),
                "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm"
            ) {
                return Err(Error::InvalidConfig(
                    "Shadowsocks 2022 multi-user EIH supports only AES-128-GCM and AES-256-GCM"
                        .into(),
                ));
            }
            let identity = crate::config::server_config::ShadowsocksServerIdentity {
                method: raw.method.clone(),
                password: raw.password.clone(),
            };
            crate::shadowsocks_credentials::validate_user(
                &identity.method,
                &identity.password,
            )
            .map_err(|error| Error::InvalidConfig(error.to_string()))?;
            let users = accounts
                .into_iter()
                .map(|user| {
                    if !user.method.trim().is_empty() {
                        return Err(Error::InvalidConfig(
                            "Shadowsocks 2022 EIH users must omit method".into(),
                        ));
                    }
                    Ok(crate::config::server_config::ShadowsocksUser {
                        method: raw.method.clone(),
                        password: user.password,
                        email: user.email,
                        user_level: user.level,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            (users, Some(identity))
        } else {
            let users = accounts
                .into_iter()
                .map(|user| {
                    Ok(crate::config::server_config::ShadowsocksUser {
                        method: user.method,
                        password: user.password,
                        email: user.email,
                        user_level: user.level,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            (users, None)
        }
    } else {
        (
            vec![crate::config::server_config::ShadowsocksUser {
                method: raw.method,
                password: raw.password,
                email: raw.email,
                user_level: raw.level,
            }],
            None,
        )
    };

    for user in &users {
        crate::shadowsocks_credentials::validate_user(&user.method, &user.password)
            .map_err(|error| Error::InvalidConfig(error.to_string()))?;
    }
    Ok((users, identity, transport))
}

#[cfg(feature = "shadowsocks")]
fn shadowsocks_transport(
    network: Option<&serde_json::Value>,
) -> Result<Transport, Error> {
    let Some(network) = network else {
        return Ok(Transport::Tcp);
    };
    let values = match network {
        serde_json::Value::String(value) => value
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>(),
        serde_json::Value::Array(values) => values
            .iter()
            .map(|value| {
                value.as_str().map(str::to_string).ok_or_else(|| {
                    Error::InvalidConfig(
                        "shadowsocks settings.network must contain strings".into(),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => {
            return Err(Error::InvalidConfig(
                "shadowsocks settings.network must be a string or string array"
                    .into(),
            ));
        }
    };
    let tcp = values.iter().any(|value| value.eq_ignore_ascii_case("tcp"));
    let udp = values.iter().any(|value| value.eq_ignore_ascii_case("udp"));
    if values.is_empty() || (tcp && !udp && values.len() == 1) {
        return Ok(Transport::Tcp);
    }
    if udp && !tcp && values.len() == 1 {
        return Ok(Transport::Udp);
    }
    if tcp && udp && values.len() == 2 {
        return Ok(Transport::TcpAndUdp);
    }
    Err(Error::InvalidConfig(format!(
        "unsupported shadowsocks network list: {}",
        values.join(",")
    )))
}

#[cfg(feature = "http")]
fn collect_http_settings(
    settings: Option<crate::config::SettingObject>,
) -> Result<(Vec<crate::config::server_config::HttpUser>, bool, u32), Error> {
    let raw = settings
        .map(|settings| settings.deserialize::<HttpInboundSettings>())
        .transpose()
        .map_err(|error| {
            Error::InvalidConfig(format!("invalid http inbound settings: {error}"))
        })?
        .unwrap_or_default();

    let accounts = raw.accounts.or(raw.users).unwrap_or_default();
    Ok((
        accounts
            .into_iter()
            .map(|account| crate::config::server_config::HttpUser {
                username: account.user,
                password: account.pass,
            })
            .collect(),
        raw.allow_transparent,
        raw.user_level,
    ))
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawSniffingConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    dest_override: Vec<String>,
    #[serde(default)]
    domains_excluded: Vec<String>,
    #[serde(default)]
    ips_excluded: Vec<String>,
    #[serde(default)]
    metadata_only: bool,
    #[serde(default)]
    route_only: bool,
}

pub(crate) fn collect_sniffing_config(
    tag: &str,
    value: Option<serde_json::Value>,
) -> Result<Option<InboundSniffingConfig>, Error> {
    let Some(value) = value else {
        return Ok(None);
    };
    let raw =
        serde_json::from_value::<RawSniffingConfig>(value).map_err(|error| {
            Error::InvalidConfig(format!(
                "invalid inbound {tag} sniffing settings: {error}"
            ))
        })?;
    compile_sniffing(tag, raw)
}

#[cfg(feature = "api")]
pub(crate) fn compile_received_sniffing(
    tag: &str,
    wire: Option<super::sniffing_wire::SniffingPayload>,
) -> Result<Option<InboundSniffingConfig>, Error> {
    let Some(wire) = wire else {
        return Ok(None);
    };
    let (domains_excluded, ips_excluded) =
        wire.exclusion_patterns().map_err(|e| {
            Error::InvalidConfig(format!(
                "inbound {tag} invalid sniffing exclusions: {e}"
            ))
        })?;
    compile_sniffing(
        tag,
        RawSniffingConfig {
            enabled: wire.enabled,
            dest_override: wire.destination_override,
            domains_excluded,
            ips_excluded,
            metadata_only: wire.metadata_only,
            route_only: wire.route_only,
        },
    )
}

fn compile_sniffing(
    tag: &str,
    raw: RawSniffingConfig,
) -> Result<Option<InboundSniffingConfig>, Error> {
    if raw.metadata_only {
        return Err(Error::InvalidConfig(format!(
            "inbound {tag} sniffing metadataOnly is not implemented yet"
        )));
    }

    let mut dest_override_http = false;
    let mut dest_override_tls = false;
    for protocol in &raw.dest_override {
        match protocol.trim().to_ascii_lowercase().as_str() {
            "http" => dest_override_http = true,
            "tls" | "https" | "ssl" => dest_override_tls = true,
            // Xray accepts QUIC as a sniffing destination override, but this
            // server does not implement QUIC destination replacement. Keep
            // the option as a compatibility no-op so existing Xray-shaped
            // configs remain loadable while HTTP/TLS overrides still work.
            "quic" => {}
            "fakedns" | "fakedns+others" => {
                return Err(Error::InvalidConfig(format!(
                    "inbound {tag} sniffing destOverride={protocol:?} is recognized by Xray but not implemented yet"
                )));
            }
            _ => {
                return Err(Error::InvalidConfig(format!(
                    "inbound {tag} sniffing has unknown destOverride protocol {protocol:?}"
                )));
            }
        }
    }

    let has_exclusions =
        !raw.domains_excluded.is_empty() || !raw.ips_excluded.is_empty();
    let exclusions =
        SniffExclusionMatcher::compile(raw.domains_excluded, raw.ips_excluded)
            .map_err(|error| {
                Error::InvalidConfig(format!(
                    "invalid inbound {tag} sniffing exclusions: {error}"
                ))
            })?;
    let config = InboundSniffingConfig {
        enabled: raw.enabled,
        dest_override_http,
        dest_override_tls,
        route_only: raw.route_only,
        exclusions: std::sync::Arc::new(exclusions),
    };
    Ok((raw.enabled
        || raw.route_only
        || !raw.dest_override.is_empty()
        || has_exclusions)
        .then_some(config))
}

fn build_api_tunnel_server(
    tag: String,
    listen: Option<String>,
    port: Option<u16>,
    settings: Option<crate::config::SettingObject>,
    stream_settings: Option<crate::config::StreamSettings>,
    sniffing: Option<serde_json::Value>,
) -> Result<ServerConfig, Error> {
    if let Some(settings) = settings {
        let settings =
            settings
                .deserialize::<ApiTunnelSettings>()
                .map_err(|error| {
                    Error::InvalidConfig(format!(
                        "invalid API tunnel settings for inbound {tag}: {error}"
                    ))
                })?;
        if let Some(address) = settings.rewrite_address {
            Address::from(&address).map_err(|error| {
                Error::InvalidConfig(format!(
                    "invalid API tunnel rewriteAddress for inbound {tag}: {error}"
                ))
            })?;
        }
        // Xray accepts Dokodemo settings for protocol="tunnel". Once routed
        // to Xray's API outbound, rewriteAddress does not select a proxy
        // destination. Chimera's control-only tunnel likewise consumes the
        // API route and binds gRPC directly, so validate and preserve input
        // compatibility without applying it to a data-plane destination.
    }
    if stream_settings.is_some() || sniffing.is_some() {
        return Err(Error::InvalidConfig(format!(
            "api tunnel inbound {tag} must not configure proxy or stream settings"
        )));
    }
    let listen = listen.ok_or_else(|| {
        Error::InvalidConfig(format!(
            "api tunnel inbound {tag} requires a listen address"
        ))
    })?;
    let bind_port = match port {
        Some(port) => port,
        None if listen.starts_with('@') => 0,
        None => {
            return Err(Error::InvalidConfig(format!(
                "api tunnel inbound {tag} requires port unless listen is an abstract Unix name"
            )));
        }
    };
    Ok(ServerConfig {
        tag,
        bind_location: BindLocation::Address(NetLocation::new(
            Address::Hostname(listen),
            bind_port,
        )),
        protocol: ServerProxyConfig::Tunnel,
        transport: Transport::Tcp,
        quic_settings: None,
        sniffing: None,
        tcp_socket_policy: None,
    })
}

fn build_dokodemo_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let settings = settings
        .map(|value| value.deserialize::<DokodemoDoorSettings>())
        .transpose()
        .map_err(|err| {
            Error::InvalidConfig(format!("invalid dokodemo-door settings: {err}"))
        })?
        .unwrap_or_default();

    let address = match settings.address.as_deref() {
        Some(value) => Address::from(value)?,
        None => context.bind_location.address().clone(),
    };
    let remote_location = NetLocation::new(
        address,
        settings
            .port
            .unwrap_or(context.bind_location.single()?.port()),
    );
    let protocol = ServerProxyConfig::DokodemoDoor {
        config: super::types::DokodemoDoorConfig {
            target: remote_location,
            follow_redirect: settings.follow_redirect,
            user_level: settings.user_level,
        },
    };

    let (protocol, transport) = match context.stream_settings() {
        Some(stream_settings)
            if stream_settings.network.trim().eq_ignore_ascii_case("udp") =>
        {
            if stream_settings.security.as_deref().unwrap_or("none") != "none" {
                return Err(Error::InvalidConfig(
                    "dokodemo-door udp transport does not support streamSettings.security"
                        .into(),
                ));
            }
            (protocol, Transport::Udp)
        }
        Some(stream_settings)
            if matches!(
                stream_settings.network.trim().to_ascii_lowercase().as_str(),
                "" | "tcp" | "httpupgrade" | "grpc"
            ) =>
        {
            let protocol = apply_httpupgrade_layer(protocol, stream_settings)?;
            let protocol = apply_grpc_layer(protocol, stream_settings)?;
            (
                apply_security_layers(protocol, stream_settings)?,
                Transport::Tcp,
            )
        }
        Some(stream_settings) => {
            let network = stream_settings.network.trim().to_ascii_lowercase();
            return Err(Error::InvalidConfig(format!(
                "dokodemo-door streamSettings.network={network} is not supported"
            )));
        }
        None => (protocol, Transport::Tcp),
    };

    Ok(context.finish(protocol, transport, None))
}

#[cfg(feature = "vmess")]
fn build_vmess_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let settings = settings.ok_or_else(|| {
        Error::InvalidConfig("vmess inbound requires clients".into())
    })?;
    let clients = settings.clients().ok_or_else(|| {
        Error::InvalidConfig("vmess inbound settings.clients is required".into())
    })?;
    let users = clients
        .into_iter()
        .map(|client| {
            let user_id = super::normalize_vmess_user_id(&client.id)
                .map_err(Error::InvalidConfig)?;
            let user_label = if client.email.is_empty() {
                user_id.clone()
            } else {
                client.email
            };
            Ok(crate::config::server_config::VmessUser {
                user_id,
                user_label,
                user_level: client.level,
                cipher: client
                    .security
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| "auto".to_string()),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    validate_standard_tcp_network(context.stream_settings(), "vmess")?;
    let protocol = apply_standard_stream_layers(
        ServerProxyConfig::Vmess { users },
        context.stream_settings(),
    )?;
    Ok(context.finish_tcp(protocol))
}

#[cfg(feature = "trojan")]
fn build_trojan_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let settings = settings.ok_or_else(|| {
        Error::InvalidConfig("trojan inbound requires clients".into())
    })?;
    let fallbacks = collect_trojan_fallbacks(&settings)?;
    let users = collect_trojan_clients(settings)?;
    validate_standard_tcp_network(context.stream_settings(), "trojan")?;
    let protocol = apply_standard_stream_layers(
        ServerProxyConfig::Trojan { users, fallbacks },
        context.stream_settings(),
    )?;
    Ok(context.finish_tcp(protocol))
}

#[cfg(feature = "http")]
fn build_http_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let (accounts, allow_transparent, user_level) = collect_http_settings(settings)?;
    validate_standard_tcp_network(context.stream_settings(), "http")?;
    let protocol = apply_standard_stream_layers(
        ServerProxyConfig::Http {
            accounts,
            allow_transparent,
            user_level,
        },
        context.stream_settings(),
    )?;
    Ok(context.finish_tcp(protocol))
}

#[cfg(feature = "mixed")]
fn build_mixed_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let settings = settings
        .unwrap_or_else(|| crate::config::SettingObject(serde_json::json!({})));
    let (accounts, udp_enabled, udp_response_ip, user_level) =
        collect_socks_settings(settings)?;
    if udp_response_ip.is_some() {
        return Err(Error::InvalidConfig(
            "mixed settings.ip is not supported".into(),
        ));
    }
    if user_level != 0 {
        return Err(Error::InvalidConfig(
            "mixed settings.userLevel is not supported".into(),
        ));
    }
    validate_standard_tcp_network(context.stream_settings(), "mixed")?;
    let protocol = apply_standard_stream_layers(
        ServerProxyConfig::Mixed {
            accounts,
            udp_enabled,
        },
        context.stream_settings(),
    )?;
    Ok(context.finish_tcp(protocol))
}

#[cfg(feature = "shadowsocks")]
fn build_shadowsocks_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let (users, identity, transport) = collect_shadowsocks_users(settings)?;
    if !matches!(transport, Transport::Tcp) && context.stream_settings.is_some() {
        return Err(Error::InvalidConfig(
            "shadowsocks UDP listeners do not support streamSettings".into(),
        ));
    }
    validate_standard_tcp_network(context.stream_settings(), "shadowsocks")?;
    let protocol = apply_standard_stream_layers(
        ServerProxyConfig::Shadowsocks { users, identity },
        context.stream_settings(),
    )?;
    if matches!(transport, Transport::Tcp) {
        Ok(context.finish_tcp(protocol))
    } else {
        Ok(context.finish(protocol, transport, None))
    }
}

fn build_socks_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let settings = settings.ok_or_else(|| {
        Error::InvalidConfig("socks inbound requires settings".into())
    })?;
    let (accounts, udp_enabled, udp_response_ip, user_level) =
        collect_socks_settings(settings)?;
    validate_standard_tcp_network(context.stream_settings(), "socks")?;
    let protocol = apply_standard_stream_layers(
        ServerProxyConfig::Socks {
            accounts,
            udp_enabled,
            udp_response_ip,
            user_level,
        },
        context.stream_settings(),
    )?;
    Ok(context.finish_tcp(protocol))
}

#[cfg(feature = "tuic")]
fn build_tuic_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    let InboundBuildContext {
        tag,
        bind_location,
        stream_settings,
        sniffing,
        ..
    } = context;
    let stream_settings = stream_settings.ok_or_else(|| {
        Error::InvalidConfig("tuic inbound missing streamSettings".into())
    })?;
    let tls_settings = stream_settings.tls_settings.ok_or_else(|| {
        Error::InvalidConfig("tuic inbound requires tlsSettings".into())
    })?;
    let certificate = tls_settings
        .certificates
        .first()
        .ok_or_else(|| {
            Error::InvalidConfig(
                "tuic inbound requires at least one certificate".into(),
            )
        })?
        .clone();
    let settings = settings.ok_or_else(|| {
        Error::InvalidConfig("tuic inbound requires settings".into())
    })?;
    let config = collect_tuic_settings(settings)?;
    let quic_settings = Some(ServerQuicConfig {
        cert: certificate.certificate_file.ok_or_else(|| {
            Error::InvalidConfig("tuic inbound requires certificateFile".into())
        })?,
        key: certificate.key_file.ok_or_else(|| {
            Error::InvalidConfig("tuic inbound requires keyFile".into())
        })?,
        alpn_protocols: NoneOrSome::Some(tls_settings.alpn),
        client_fingerprints: NoneOrSome::None,
    });

    Ok(ServerConfig {
        tag,
        bind_location,
        protocol: ServerProxyConfig::TuicV5 { config },
        transport: Transport::Quic,
        quic_settings,
        sniffing,
        tcp_socket_policy: None,
    })
}

#[cfg(feature = "tsubasa")]
fn build_tsubasa_server(
    context: InboundBuildContext,
    settings: Option<crate::config::SettingObject>,
) -> Result<ServerConfig, Error> {
    if context.tag.trim().is_empty()
        || context
            .bind_location
            .single()
            .ok()
            .and_then(|loc| loc.to_socket_addr_nonblocking())
            .is_none_or(|addr| addr.port() == 0)
    {
        return Err(Error::InvalidConfig(
            "tsubasa requires a tag, IP listen address and one nonzero port".into(),
        ));
    }
    let settings = settings.ok_or_else(|| {
        Error::InvalidConfig("tsubasa inbound requires settings".into())
    })?;
    // Deserializer errors can contain literal authentication material.
    let config =
        serde_json::from_value::<tsubasa_wire::profiles::ServerSettings>(settings.0)
            .map_err(|_| {
                Error::InvalidConfig(
                    "invalid tsubasa settings, check the settings schema".into(),
                )
            })?;
    config
        .validate()
        .map_err(|e| Error::InvalidConfig(e.to_string()))?;
    Ok(context.finish(ServerProxyConfig::Tsubasa { config }, Transport::Udp, None))
}

fn require_single_port(location: &BindLocation) -> Result<(), Error> {
    location.single().map(|_| ()).map_err(|_| {
        Error::InvalidConfig(
            "multiple listener ports are currently supported only for VLESS".into(),
        )
    })
}

impl TryFrom<InboudItem> for ServerConfig {
    type Error = Error;

    fn try_from(value: InboudItem) -> Result<Self, Self::Error> {
        tracing::debug!(tag = %value.tag, protocol = ?value.protocol, "compiling inbound configuration");

        #[cfg(feature = "tsubasa")]
        if matches!(value.protocol, Protocol::Tsubasa) {
            if value.listen.is_none() {
                return Err(Error::InvalidConfig(
                    "tsubasa requires an explicit listen IP".into(),
                ));
            }
            if value.stream_settings.is_some()
                || value.sniffing.is_some()
                || value.allocate.is_some()
            {
                return Err(Error::InvalidConfig(
                    "tsubasa uses native UDP and does not support streamSettings, sniffing or allocate".into(),
                ));
            }
        }
        let InboudItem {
            listen,
            port,
            protocol,
            settings,
            stream_settings,
            tag,
            sniffing,
            ..
        } = value;
        let ranges = port
            .as_ref()
            .map(|port| port.ranges())
            .transpose()
            .map_err(|reason| {
                Error::InvalidConfig(format!("inbound {tag}: {reason}"))
            })?;
        if matches!(&protocol, Protocol::Tunnel) {
            let port = match ranges.as_deref() {
                None => None,
                Some(&[(from, to)]) if from == to => Some(from),
                _ => {
                    return Err(Error::InvalidConfig(format!(
                        "api tunnel {tag} requires a single port"
                    )));
                }
            };
            return build_api_tunnel_server(
                tag,
                listen,
                port,
                settings,
                stream_settings,
                sniffing,
            );
        }

        let ranges = ranges.ok_or_else(|| {
            Error::InvalidConfig(format!("inbound {tag} requires port"))
        })?;
        let sniffing = collect_sniffing_config(&tag, sniffing)?;
        let listen = listen.unwrap_or_else(|| "0.0.0.0".to_string());
        let address = match &protocol {
            #[cfg(feature = "vless")]
            Protocol::Vless => vless::file_listen(&listen)?,
            _ => Address::from(&listen).map_err(|err| {
                Error::InvalidConfig(format!(
                    "invalid inbound listen for tag {tag}: {err}"
                ))
            })?,
        };
        let bind_location = match ranges.as_slice() {
            // Retain ephemeral single-port support for existing non-VLESS listeners.
            &[(0, 0)] => BindLocation::Address(NetLocation::new(address, 0)),
            _ => BindLocation::from_port_ranges(address, ranges).map_err(
                |reason| Error::InvalidConfig(format!("inbound {tag}: {reason}")),
            )?,
        };
        match &protocol {
            #[cfg(feature = "vless")]
            Protocol::Vless => (),
            _ => require_single_port(&bind_location)?,
        }
        let context =
            InboundBuildContext::new(tag, bind_location, stream_settings, sniffing)?;

        match protocol {
            Protocol::DokodemoDoor => build_dokodemo_server(context, settings),
            #[cfg(not(feature = "tsubasa"))]
            Protocol::Tsubasa => Err(Error::InvalidConfig(
                "tsubasa inbound requires the tsubasa feature".into(),
            )),
            #[cfg(feature = "tsubasa")]
            Protocol::Tsubasa => build_tsubasa_server(context, settings),
            Protocol::Tun => Err(Error::InvalidConfig(
                "protocol tun must be compiled as a device inbound".into(),
            )),
            Protocol::Tunnel => unreachable!("tunnel returned before proxy build"),
            #[cfg(feature = "hysteria")]
            Protocol::Hysteria2 => build_hysteria2_server(context, settings),
            #[cfg(feature = "vless")]
            Protocol::Vless => build_vless_server(context, settings),
            #[cfg(feature = "vmess")]
            Protocol::Vmess => build_vmess_server(context, settings),

            #[cfg(feature = "trojan")]
            Protocol::Trojan => build_trojan_server(context, settings),

            #[cfg(feature = "tuic")]
            Protocol::TuicV5 => build_tuic_server(context, settings),

            #[cfg(feature = "wireguard")]
            Protocol::WireGuard => {
                if context.stream_settings().is_some() {
                    return Err(Error::InvalidConfig(
                        "wireguard inbound only supports UDP without stream security".into(),
                    ));
                }
                let config = collect_wireguard_settings(settings)?;
                Ok(context.finish(
                    ServerProxyConfig::WireGuard { config },
                    Transport::Udp,
                    None,
                ))
            }

            Protocol::Xhttp => {
                Err(Error::InvalidConfig(
                    "protocol=xhttp is no longer supported; use protocol=vless with streamSettings.network=xhttp"
                        .into(),
                ))
            }

            #[cfg(feature = "http")]
            Protocol::Http => build_http_server(context, settings),
            #[cfg(not(feature = "http"))]
            Protocol::Http => Err(Error::InvalidConfig(
                "http inbound requires the http feature".into(),
            )),
            #[cfg(feature = "mixed")]
            Protocol::Mixed => build_mixed_server(context, settings),
            #[cfg(not(feature = "mixed"))]
            Protocol::Mixed => Err(Error::InvalidConfig(
                "mixed inbound requires the mixed feature".into(),
            )),
            #[cfg(feature = "shadowsocks")]
            Protocol::Shadowsocks => build_shadowsocks_server(context, settings),
            #[cfg(not(feature = "shadowsocks"))]
            Protocol::Shadowsocks => Err(Error::InvalidConfig(
                "shadowsocks inbound requires the shadowsocks feature".into(),
            )),

            Protocol::Socks => build_socks_server(context, settings),
        }
    }
}

#[cfg(test)]
mod tests;
