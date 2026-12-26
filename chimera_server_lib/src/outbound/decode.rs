use prost::Message;

use super::freedom_rules::{CompiledRules, compile_rules};
use super::*;
#[cfg(feature = "vless-reverse")]
use crate::handler::vless_reverse::site_policy::{
    SiteToSiteConfig, SiteToSitePolicy,
};

fn normalize_xhttp_positive_range(
    range: Option<XhttpRangePayload>,
    default: (usize, usize),
    field: &str,
) -> std::io::Result<(usize, usize)> {
    let Some(range) = range.filter(|range| range.to != 0) else {
        return Ok(default);
    };
    if range.from <= 0 || range.to <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("XHTTP outbound {field} values must be positive"),
        ));
    }
    let from = usize::try_from(range.from).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("XHTTP outbound {field} lower bound is invalid"),
        )
    })?;
    let to = usize::try_from(range.to).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("XHTTP outbound {field} upper bound is invalid"),
        )
    })?;
    Ok((from.min(to), from.max(to)))
}

fn normalize_xhttp_min_posts_interval(
    range: Option<XhttpRangePayload>,
) -> (usize, usize) {
    let Some(range) = range.filter(|range| range.to != 0) else {
        return (30, 30);
    };
    // Xray's packet sender only sleeps when the configured lower bound is
    // positive. Negative ranges therefore disable the pacing delay.
    if range.from <= 0 || range.to < 0 {
        return (0, 0);
    }
    let from = range.from as usize;
    let to = range.to as usize;
    (from.min(to), from.max(to))
}

fn normalize_xhttp_uplink_chunk_size(
    range: Option<XhttpRangePayload>,
    placement: OutboundXhttpDataPlacement,
    max_each_post_bytes: (usize, usize),
) -> std::io::Result<(usize, usize)> {
    let default = match placement {
        OutboundXhttpDataPlacement::Header => (3_000, 4_000),
        OutboundXhttpDataPlacement::Cookie => (2_048, 3_072),
        OutboundXhttpDataPlacement::Auto | OutboundXhttpDataPlacement::Body => {
            max_each_post_bytes
        }
    };
    let Some(range) = range.filter(|range| range.to != 0) else {
        return Ok(default);
    };
    if range.from < 64 {
        return Ok((64, usize::try_from(range.to.max(64)).unwrap_or(64)));
    }
    if range.to <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "XHTTP outbound uplinkChunkSize upper bound must be positive",
        ));
    }
    let from = usize::try_from(range.from).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "XHTTP outbound uplinkChunkSize lower bound is invalid",
        )
    })?;
    let to = usize::try_from(range.to).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "XHTTP outbound uplinkChunkSize upper bound is invalid",
        )
    })?;
    Ok((from.min(to), from.max(to)))
}

#[cfg(any(test, feature = "monitoring"))]
pub(super) fn decode_freedom_proxy_protocol(
    outbound: &OutboundSummary,
) -> std::io::Result<u32> {
    decode_freedom_settings(outbound).map(|(proxy_protocol, _)| proxy_protocol)
}

pub(super) fn decode_freedom_settings(
    outbound: &OutboundSummary,
) -> std::io::Result<(u32, CompiledRules)> {
    let Some(message_type) = outbound.proxy_settings_type.as_deref() else {
        return Ok((0, CompiledRules::default()));
    };
    let message_type = message_type.trim_start_matches('.');
    if message_type != TYPE_PROXY_FREEDOM_CONFIG
        && message_type != TYPE_PROXY_FREEDOM_CONFIG_V2RAY
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {} has unexpected settings type {}",
                outbound.tag, message_type
            ),
        ));
    }
    let Some(value) = outbound.proxy_settings_value.as_deref() else {
        return Ok((0, CompiledRules::default()));
    };
    let config = FreedomConfigPayload::decode(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "invalid freedom outbound {} settings: {error}",
                outbound.tag
            ),
        )
    })?;
    if config.proxy_protocol > 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {} proxyProtocol must be 0, 1, or 2",
                outbound.tag
            ),
        ));
    }
    if config.domain_strategy != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {} domainStrategy is not implemented",
                outbound.tag
            ),
        ));
    }
    if config.destination_override.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {} destinationOverride is not implemented",
                outbound.tag
            ),
        ));
    }
    if config.user_level != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {} userLevel is not implemented",
                outbound.tag
            ),
        ));
    }
    if config.fragment.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {} fragment is not implemented",
                outbound.tag
            ),
        ));
    }
    if !config.noises.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {} noises are not implemented",
                outbound.tag
            ),
        ));
    }
    let final_rules = compile_rules(&config.final_rules, &outbound.tag)?;
    Ok((config.proxy_protocol, final_rules))
}

pub(super) fn decode_socks_outbound(
    outbound: &OutboundSummary,
) -> std::io::Result<SocksOutboundEndpoint> {
    let message_type = outbound
        .proxy_settings_type
        .as_deref()
        .unwrap_or_default()
        .trim_start_matches('.');
    if message_type != TYPE_PROXY_SOCKS_CLIENT_CONFIG
        && message_type != TYPE_PROXY_SOCKS_CLIENT_CONFIG_V2RAY
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "SOCKS outbound {} is missing Xray client settings",
                outbound.tag
            ),
        ));
    }
    let value = outbound.proxy_settings_value.as_deref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SOCKS outbound {} settings are empty", outbound.tag),
        )
    })?;
    let config = SocksClientConfigPayload::decode(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid SOCKS outbound {} settings: {error}", outbound.tag),
        )
    })?;
    let server = config.server.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SOCKS outbound {} requires a server endpoint", outbound.tag),
        )
    })?;
    let port = u16::try_from(server.port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("SOCKS outbound {} has invalid server port", outbound.tag),
            )
        })?;
    let address = decode_ip_or_domain(server.address.as_ref()).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("SOCKS outbound {} has invalid server address", outbound.tag),
        )
    })?;
    let (username, password) = match server.user.and_then(|user| user.account) {
        Some(account) => {
            let account_type = account.r#type.trim_start_matches('.');
            if account_type != TYPE_PROXY_SOCKS_ACCOUNT
                && account_type != "v2ray.core.proxy.socks.Account"
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "SOCKS outbound {} has unsupported account type {}",
                        outbound.tag, account.r#type
                    ),
                ));
            }
            let account = SocksAccountPayload::decode(account.value.as_slice())
                .map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "invalid SOCKS outbound {} account: {error}",
                            outbound.tag
                        ),
                    )
                })?;
            (Some(account.username), Some(account.password))
        }
        None => (None, None),
    };
    Ok(SocksOutboundEndpoint {
        server: NetLocation::new(address, port),
        username,
        password,
    })
}

pub(super) fn decode_vless_outbound(
    outbound: &OutboundSummary,
) -> std::io::Result<VlessOutboundEndpoint> {
    let (server, _user_level, _routing_user, account) =
        decode_vless_server_and_account(outbound)?;

    if let Some(reverse) = account.reverse.as_ref() {
        #[cfg(not(feature = "vless-reverse"))]
        {
            let _ = (
                &reverse.tag,
                &reverse.sniffing,
                &reverse.site_to_site_json,
                &reverse.max_active_sessions,
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "VLESS outbound reverse requires the vless-reverse feature",
            ));
        }

        #[cfg(feature = "vless-reverse")]
        {
            let _ = (
                &reverse.tag,
                &reverse.sniffing,
                &reverse.site_to_site_json,
                &reverse.max_active_sessions,
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "VLESS Reverse Bridge account cannot be used as a normal forward outbound",
            ));
        }
    }

    validate_vless_outbound_account(outbound, &account)?;
    let user_id = parse_xray_uuid(&account.id).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
    })?;
    Ok(VlessOutboundEndpoint {
        server,
        user_id,
        flow: account.flow,
    })
}

#[cfg(feature = "vless-reverse")]
pub(crate) fn maybe_decode_vless_reverse_bridge(
    outbound: &OutboundSummary,
) -> std::io::Result<Option<VlessReverseBridgeEndpoint>> {
    let (server, user_level, routing_user, account) =
        decode_vless_server_and_account(outbound)?;
    let Some(reverse) = account.reverse.as_ref() else {
        return Ok(None);
    };
    if reverse.tag.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS outbound reverse tag cannot be empty",
        ));
    }
    let sniffing = decode_reverse_sniffing(reverse.sniffing.as_ref())?;
    let site_to_site = decode_reverse_site_to_site(&reverse.site_to_site_json)?;
    let max_active_sessions =
        decode_reverse_max_active_sessions(reverse.max_active_sessions)?;
    if site_to_site.is_some()
        && sniffing.as_ref().is_some_and(|sniffing| {
            !sniffing.route_only
                && (sniffing.dest_override_http || sniffing.dest_override_tls)
        })
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS Reverse siteToSite cannot use sniffing destOverride unless routeOnly is true",
        ));
    }
    validate_vless_outbound_account(outbound, &account)?;
    let user_id = parse_xray_uuid(&account.id).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
    })?;
    Ok(Some(VlessReverseBridgeEndpoint {
        server,
        user_id,
        flow: account.flow,
        reverse_tag: reverse.tag.clone(),
        routing_user,
        policy_identity: account.id.clone(),
        user_level,
        sniffing,
        site_to_site,
        max_active_sessions,
    }))
}

#[cfg(feature = "vless-reverse")]
fn decode_reverse_max_active_sessions(
    limit: Option<u64>,
) -> std::io::Result<Option<usize>> {
    let Some(limit) = limit else {
        return Ok(None);
    };
    if limit == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS Reverse maxActiveSessions must be greater than zero",
        ));
    }
    let limit = usize::try_from(limit).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS Reverse maxActiveSessions is out of range",
        )
    })?;
    if limit > tokio::sync::Semaphore::MAX_PERMITS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VLESS Reverse maxActiveSessions exceeds the runtime permit limit",
        ));
    }
    Ok(Some(limit))
}

#[cfg(feature = "vless-reverse")]
fn decode_reverse_site_to_site(
    site_to_site_json: &str,
) -> std::io::Result<Option<SiteToSitePolicy>> {
    if site_to_site_json.is_empty() {
        return Ok(None);
    }
    let config: SiteToSiteConfig =
        serde_json::from_str(site_to_site_json).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid VLESS Reverse siteToSite config: {error}"),
            )
        })?;
    SiteToSitePolicy::compile(&config)
        .map(Some)
        .map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid VLESS Reverse siteToSite config: {error}"),
            )
        })
}

#[cfg(feature = "vless-reverse")]
fn decode_reverse_sniffing(
    sniffing: Option<&VlessReverseSniffingPayload>,
) -> std::io::Result<Option<crate::config::server_config::InboundSniffingConfig>> {
    use crate::{
        config::server_config::InboundSniffingConfig,
        geodata::proto::{domain, domain_rule, ip_rule},
        routing_matcher::SniffExclusionMatcher,
    };

    let Some(sniffing) = sniffing else {
        return Ok(None);
    };
    if sniffing.metadata_only {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "VLESS outbound reverse sniffing metadataOnly is not implemented yet",
        ));
    }

    let mut dest_override_http = false;
    let mut dest_override_tls = false;
    for protocol in &sniffing.destination_override {
        match protocol.trim().to_ascii_lowercase().as_str() {
            "http" => dest_override_http = true,
            "tls" | "https" | "ssl" => dest_override_tls = true,
            "quic" => {}
            "fakedns" | "fakedns+others" => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "VLESS outbound reverse sniffing FakeDNS override is not implemented yet",
                ));
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "VLESS outbound reverse sniffing has unknown destOverride protocol {protocol:?}"
                    ),
                ));
            }
        }
    }

    let domains = sniffing
        .domains_excluded
        .iter()
        .map(|rule| match rule.value.as_ref() {
            Some(domain_rule::Value::Geosite(rule)) => {
                if rule.file.is_empty() || rule.code.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "VLESS reverse sniffing geosite exclusion requires file and code",
                    ));
                }
                let attrs = if rule.attrs.is_empty() {
                    String::new()
                } else {
                    format!("@{}", rule.attrs.to_ascii_lowercase())
                };
                if rule.file == "geosite.dat" {
                    Ok(format!(
                        "geosite:{}{}",
                        rule.code.to_ascii_uppercase(),
                        attrs
                    ))
                } else {
                    Ok(format!(
                        "ext:{}:{}{}",
                        rule.file,
                        rule.code.to_ascii_uppercase(),
                        attrs
                    ))
                }
            }
            Some(domain_rule::Value::Custom(rule)) => {
                let rule_type = domain::Type::try_from(rule.r#type).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "VLESS reverse sniffing domain exclusion has unknown type {}",
                            rule.r#type
                        ),
                    )
                })?;
                let prefix = match rule_type {
                    domain::Type::Substr => "keyword:",
                    domain::Type::Regex => "regexp:",
                    domain::Type::Domain => "domain:",
                    domain::Type::Full => "full:",
                };
                Ok(format!("{prefix}{}", rule.value))
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VLESS reverse sniffing domain exclusion is empty",
            )),
        })
        .collect::<std::io::Result<Vec<_>>>()?;

    let ips = sniffing
        .ips_excluded
        .iter()
        .map(|rule| match rule.value.as_ref() {
            Some(ip_rule::Value::Geoip(rule)) => {
                if rule.file.is_empty() || rule.code.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "VLESS reverse sniffing geoip exclusion requires file and code",
                    ));
                }
                let reverse = if rule.reverse_match { "!" } else { "" };
                if rule.file == "geoip.dat" {
                    Ok(format!(
                        "{reverse}geoip:{}",
                        rule.code.to_ascii_uppercase()
                    ))
                } else {
                    Ok(format!(
                        "{reverse}ext:{}:{}",
                        rule.file,
                        rule.code.to_ascii_uppercase()
                    ))
                }
            }
            Some(ip_rule::Value::Custom(rule)) => {
                let cidr = rule.cidr.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "VLESS reverse sniffing custom IP exclusion is missing CIDR",
                    )
                })?;
                let address = match cidr.ip.as_slice() {
                    [a, b, c, d] => std::net::IpAddr::V4(
                        std::net::Ipv4Addr::new(*a, *b, *c, *d),
                    ),
                    bytes if bytes.len() == 16 => std::net::IpAddr::V6(
                        std::net::Ipv6Addr::from(
                            <[u8; 16]>::try_from(bytes).expect("length checked"),
                        ),
                    ),
                    _ => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "VLESS reverse sniffing CIDR has invalid IP length",
                        ));
                    }
                };
                let max_prefix = if address.is_ipv4() { 32 } else { 128 };
                if cidr.prefix > max_prefix {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "VLESS reverse sniffing CIDR prefix {} exceeds {}",
                            cidr.prefix, max_prefix
                        ),
                    ));
                }
                Ok(format!(
                    "{}{address}/{}",
                    if rule.reverse_match { "!" } else { "" },
                    cidr.prefix
                ))
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VLESS reverse sniffing IP exclusion is empty",
            )),
        })
        .collect::<std::io::Result<Vec<_>>>()?;

    let exclusions =
        SniffExclusionMatcher::compile(domains, ips).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid VLESS reverse sniffing exclusions: {error}"),
            )
        })?;
    if !sniffing.enabled {
        return Ok(None);
    }
    Ok(Some(InboundSniffingConfig {
        enabled: true,
        dest_override_http,
        dest_override_tls,
        route_only: sniffing.route_only,
        exclusions: std::sync::Arc::new(exclusions),
    }))
}

#[cfg(all(test, feature = "vless-reverse"))]
pub(crate) fn decode_vless_reverse_bridge(
    outbound: &OutboundSummary,
) -> std::io::Result<VlessReverseBridgeEndpoint> {
    maybe_decode_vless_reverse_bridge(outbound)?.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "VLESS outbound {} does not configure a Reverse Bridge account",
                outbound.tag
            ),
        )
    })
}

fn decode_vless_server_and_account(
    outbound: &OutboundSummary,
) -> std::io::Result<(NetLocation, u32, String, VlessAccountPayload)> {
    let message_type = outbound
        .proxy_settings_type
        .as_deref()
        .unwrap_or_default()
        .trim_start_matches('.');
    if message_type != TYPE_PROXY_VLESS_CLIENT_CONFIG
        && message_type != TYPE_PROXY_VLESS_CLIENT_CONFIG_V2RAY
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "VLESS outbound {} is missing Xray client settings",
                outbound.tag
            ),
        ));
    }
    let value = outbound.proxy_settings_value.as_deref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("VLESS outbound {} settings are empty", outbound.tag),
        )
    })?;
    let config = VlessClientConfigPayload::decode(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid VLESS outbound {} settings: {error}", outbound.tag),
        )
    })?;
    let server = config.vnext.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("VLESS outbound {} requires a vnext endpoint", outbound.tag),
        )
    })?;
    let port = u16::try_from(server.port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("VLESS outbound {} has invalid server port", outbound.tag),
            )
        })?;
    let address = decode_ip_or_domain(server.address.as_ref()).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("VLESS outbound {} has invalid server address", outbound.tag),
        )
    })?;
    let user = server.user.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("VLESS outbound {} requires exactly one user", outbound.tag),
        )
    })?;
    let user_level = user.level;
    let routing_user = user.email;
    let account = user.account.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "VLESS outbound {} user is missing its account",
                outbound.tag
            ),
        )
    })?;
    let account_type = account.r#type.trim_start_matches('.');
    if account_type != TYPE_PROXY_VLESS_ACCOUNT
        && account_type != TYPE_PROXY_VLESS_ACCOUNT_V2RAY
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "VLESS outbound {} has unsupported account type {}",
                outbound.tag, account.r#type
            ),
        ));
    }
    let account =
        VlessAccountPayload::decode(account.value.as_slice()).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid VLESS outbound {} account: {error}", outbound.tag),
            )
        })?;
    Ok((
        NetLocation::new(address, port),
        user_level,
        routing_user,
        account,
    ))
}

fn validate_vless_outbound_account(
    outbound: &OutboundSummary,
    account: &VlessAccountPayload,
) -> std::io::Result<()> {
    if !account.flow.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "VLESS outbound {} flow {} is not implemented yet",
                outbound.tag, account.flow
            ),
        ));
    }
    if !account.encryption.trim().eq_ignore_ascii_case("none") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "VLESS outbound {} encryption {} is not implemented",
                outbound.tag, account.encryption
            ),
        ));
    }
    Ok(())
}

pub(super) fn decode_trojan_outbound(
    outbound: &OutboundSummary,
) -> std::io::Result<TrojanOutboundEndpoint> {
    let message_type = outbound
        .proxy_settings_type
        .as_deref()
        .unwrap_or_default()
        .trim_start_matches('.');
    if message_type != TYPE_PROXY_TROJAN_CLIENT_CONFIG
        && message_type != TYPE_PROXY_TROJAN_CLIENT_CONFIG_V2RAY
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Trojan outbound {} is missing Xray client settings",
                outbound.tag
            ),
        ));
    }
    let value = outbound.proxy_settings_value.as_deref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Trojan outbound {} settings are empty", outbound.tag),
        )
    })?;
    let config = TrojanClientConfigPayload::decode(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid Trojan outbound {} settings: {error}", outbound.tag),
        )
    })?;
    let server = config.server.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Trojan outbound {} requires a server endpoint",
                outbound.tag
            ),
        )
    })?;
    let port = u16::try_from(server.port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Trojan outbound {} has invalid server port", outbound.tag),
            )
        })?;
    let address = decode_ip_or_domain(server.address.as_ref()).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Trojan outbound {} has invalid server address",
                outbound.tag
            ),
        )
    })?;
    let account = server.user.and_then(|user| user.account).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Trojan outbound {} requires exactly one user", outbound.tag),
        )
    })?;
    let account_type = account.r#type.trim_start_matches('.');
    if account_type != TYPE_PROXY_TROJAN_ACCOUNT
        && account_type != TYPE_PROXY_TROJAN_ACCOUNT_V2RAY
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Trojan outbound {} has unsupported account type {}",
                outbound.tag, account.r#type
            ),
        ));
    }
    let account =
        TrojanAccountPayload::decode(account.value.as_slice()).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid Trojan outbound {} account: {error}", outbound.tag),
            )
        })?;
    if account.password.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Trojan outbound {} password is empty", outbound.tag),
        ));
    }
    Ok(TrojanOutboundEndpoint {
        server: NetLocation::new(address, port),
        password: account.password,
    })
}

pub(super) fn decode_outbound_transport(
    outbound: &OutboundSummary,
) -> std::io::Result<OutboundTransport> {
    decode_sender_transport(
        outbound.sender_settings_type.as_deref(),
        outbound.sender_settings_value.as_deref(),
    )
}

#[cfg(feature = "api")]
pub(crate) fn validate_outbound_sender_settings(
    message_type: Option<&str>,
    value: Option<&[u8]>,
) -> std::io::Result<()> {
    decode_sender_transport(message_type, value).map(|_| ())
}

pub(super) fn decode_sender_transport(
    message_type: Option<&str>,
    value: Option<&[u8]>,
) -> std::io::Result<OutboundTransport> {
    let Some(message_type) = message_type else {
        return Ok(OutboundTransport::Raw);
    };
    let message_type = message_type.trim_start_matches('.');
    if message_type != TYPE_APP_SENDER_CONFIG
        && message_type != TYPE_APP_SENDER_CONFIG_V2RAY
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unsupported outbound sender settings type {message_type}"),
        ));
    }
    let value = value.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "outbound sender settings payload is empty",
        )
    })?;
    let sender = SenderConfigPayload::decode(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid outbound sender settings: {error}"),
        )
    })?;
    let Some(stream) = sender.stream_settings else {
        return Ok(OutboundTransport::Raw);
    };
    let reality = decode_reality_security(&stream)?;
    let tls = if reality.is_none() {
        decode_tls_security(&stream)?
    } else {
        None
    };
    match stream.protocol_name.trim().to_ascii_lowercase().as_str() {
        "" | "raw" | "tcp" => Ok(match (tls, reality) {
            (Some(settings), None) => OutboundTransport::Tls(settings),
            (None, Some(settings)) => OutboundTransport::Reality(settings),
            (None, None) => OutboundTransport::Raw,
            (Some(_), Some(_)) => {
                unreachable!("one Xray stream has one security type")
            }
        }),
        "ws" | "websocket" => {
            if reality.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "REALITY outbound with WebSocket transport is not implemented yet",
                ));
            }
            let tls = tls.map(|mut settings| {
                if settings.alpn.is_empty() {
                    settings.alpn.push("http/1.1".to_string());
                }
                settings
            });
            let transport = stream
                .transport_settings
                .iter()
                .find(|transport| {
                    matches!(
                        transport.protocol_name.trim().to_ascii_lowercase().as_str(),
                        "ws" | "websocket"
                    )
                })
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "WebSocket outbound is missing transport settings",
                    )
                })?;
            let settings = transport.settings.as_ref().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "WebSocket outbound transport settings are empty",
                )
            })?;
            let settings_type = settings.r#type.trim_start_matches('.');
            if settings_type != TYPE_TRANSPORT_WEBSOCKET_CONFIG
                && settings_type != TYPE_TRANSPORT_WEBSOCKET_CONFIG_V2RAY
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "unsupported WebSocket outbound settings type {}",
                        settings.r#type
                    ),
                ));
            }
            let settings = WebsocketConfigPayload::decode(settings.value.as_slice())
                .map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid outbound WebSocket settings: {error}"),
                    )
                })?;
            Ok(OutboundTransport::Websocket {
                tls,
                settings: OutboundWebsocketClientSettings {
                    host: settings.host,
                    path: if settings.path.is_empty() {
                        "/".to_string()
                    } else {
                        settings.path
                    },
                    headers: settings.header,
                    ed: settings.ed,
                    heartbeat_period: settings.heartbeat_period,
                },
            })
        }
        "xhttp" | "splithttp" => {
            if reality.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "REALITY outbound with XHTTP transport is not implemented yet",
                ));
            }
            let mut tls = tls.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "XHTTP outbound currently requires TLS",
                )
            })?;
            if tls.alpn.is_empty() {
                tls.alpn.push("h2".to_string());
            } else if tls.alpn.as_slice() != ["h2"] && tls.alpn.as_slice() != ["h3"]
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!(
                        "XHTTP outbound supports only a single TLS ALPN h2 or h3; configured ALPN {:?} selects an unimplemented HTTP version",
                        tls.alpn
                    ),
                ));
            }
            let transport = stream
                .transport_settings
                .iter()
                .find(|transport| {
                    matches!(
                        transport.protocol_name.trim().to_ascii_lowercase().as_str(),
                        "xhttp" | "splithttp"
                    )
                })
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "XHTTP outbound is missing transport settings",
                    )
                })?;
            let settings = transport.settings.as_ref().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "XHTTP outbound transport settings are empty",
                )
            })?;
            let settings_type = settings.r#type.trim_start_matches('.');
            if settings_type != TYPE_TRANSPORT_XHTTP_CONFIG
                && settings_type != TYPE_TRANSPORT_XHTTP_CONFIG_V2RAY
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "unsupported XHTTP outbound settings type {}",
                        settings.r#type
                    ),
                ));
            }
            let settings = XhttpConfigPayload::decode(settings.value.as_slice())
                .map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid outbound XHTTP settings: {error}"),
                    )
                })?;
            let mode = match settings.mode.trim().to_ascii_lowercase().as_str() {
                "" | "auto" => OutboundXhttpMode::Auto,
                "packet-up" => OutboundXhttpMode::PacketUp,
                "stream-up" => OutboundXhttpMode::StreamUp,
                mode => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        format!(
                            "XHTTP outbound mode {mode:?} is not implemented yet; supported modes are auto, packet-up, and stream-up"
                        ),
                    ));
                }
            };
            let packet_up = mode != OutboundXhttpMode::StreamUp;
            let packet_up_explicit = mode == OutboundXhttpMode::PacketUp;
            if settings.download_settings.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "XHTTP outbound downloadSettings is not implemented yet",
                ));
            }
            let padding_key = if settings.x_padding_key.is_empty() {
                "x_padding".to_string()
            } else {
                settings.x_padding_key.clone()
            };
            let padding_header = if settings.x_padding_header.is_empty() {
                "X-Padding".to_string()
            } else {
                settings.x_padding_header.clone()
            };
            let padding_placement = match settings.x_padding_placement.as_str() {
                "" | "queryInHeader" => {
                    crate::config::server_config::XhttpPaddingPlacement::QueryInHeader
                }
                "cookie" => {
                    crate::config::server_config::XhttpPaddingPlacement::Cookie
                }
                "header" => {
                    crate::config::server_config::XhttpPaddingPlacement::Header
                }
                "query" => {
                    crate::config::server_config::XhttpPaddingPlacement::Query
                }
                placement => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "unsupported XHTTP outbound xPaddingPlacement {placement:?}"
                        ),
                    ));
                }
            };
            let padding_method = match settings.x_padding_method.as_str() {
                "" | "repeat-x" => {
                    crate::config::server_config::XhttpPaddingMethod::RepeatX
                }
                "tokenish" => {
                    crate::config::server_config::XhttpPaddingMethod::Tokenish
                }
                method => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "unsupported XHTTP outbound xPaddingMethod {method:?}"
                        ),
                    ));
                }
            };
            if matches!(
                padding_placement,
                crate::config::server_config::XhttpPaddingPlacement::Header
                    | crate::config::server_config::XhttpPaddingPlacement::QueryInHeader
            ) && http::header::HeaderName::from_bytes(padding_header.as_bytes())
                .is_err()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "invalid XHTTP outbound xPaddingHeader {padding_header:?}"
                    ),
                ));
            }
            let session_placement = match settings.session_id_placement.as_str() {
                "" | "path" => OutboundXhttpSessionPlacement::Path,
                "query" => OutboundXhttpSessionPlacement::Query(
                    if settings.session_id_key.is_empty() {
                        "x_session".to_string()
                    } else {
                        settings.session_id_key.clone()
                    },
                ),
                "header" => OutboundXhttpSessionPlacement::Header(
                    if settings.session_id_key.is_empty() {
                        "X-Session".to_string()
                    } else {
                        settings.session_id_key.clone()
                    },
                ),
                "cookie" => OutboundXhttpSessionPlacement::Cookie(
                    if settings.session_id_key.is_empty() {
                        "x_session".to_string()
                    } else {
                        settings.session_id_key.clone()
                    },
                ),
                placement => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "unsupported XHTTP outbound sessionIDPlacement {placement:?}"
                        ),
                    ));
                }
            };
            if !settings.session_id_table.trim().is_empty()
                || settings.session_id_length.is_some()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "XHTTP outbound custom session ID generator is not implemented yet",
                ));
            }
            if !packet_up
                && (!settings.seq_placement.trim().is_empty()
                    || !settings.seq_key.trim().is_empty()
                    || !settings.uplink_data_placement.trim().is_empty()
                    || !settings.uplink_data_key.trim().is_empty())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "XHTTP stream-up outbound packet metadata placement is not implemented yet",
                ));
            }
            let seq_placement = if packet_up {
                let placement = match settings.seq_placement.as_str() {
                    "" | "path" => OutboundXhttpSessionPlacement::Path,
                    "query" => OutboundXhttpSessionPlacement::Query(
                        if settings.seq_key.is_empty() {
                            "x_seq".to_string()
                        } else {
                            settings.seq_key.clone()
                        },
                    ),
                    "header" => OutboundXhttpSessionPlacement::Header(
                        if settings.seq_key.is_empty() {
                            "X-Seq".to_string()
                        } else {
                            settings.seq_key.clone()
                        },
                    ),
                    "cookie" => OutboundXhttpSessionPlacement::Cookie(
                        if settings.seq_key.is_empty() {
                            "x_seq".to_string()
                        } else {
                            settings.seq_key.clone()
                        },
                    ),
                    placement => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "unsupported XHTTP outbound seqPlacement {placement:?}"
                            ),
                        ));
                    }
                };
                match &placement {
                    OutboundXhttpSessionPlacement::Header(key)
                    | OutboundXhttpSessionPlacement::Cookie(key)
                        if http::header::HeaderName::from_bytes(key.as_bytes())
                            .is_err() =>
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "invalid XHTTP outbound seqKey",
                        ));
                    }
                    _ => {}
                }
                placement
            } else {
                OutboundXhttpSessionPlacement::Path
            };
            let uplink_data_placement = if packet_up {
                match settings.uplink_data_placement.as_str() {
                    "" | "body" => OutboundXhttpDataPlacement::Body,
                    "auto" => OutboundXhttpDataPlacement::Auto,
                    "header" => OutboundXhttpDataPlacement::Header,
                    "cookie" => OutboundXhttpDataPlacement::Cookie,
                    placement => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "unsupported XHTTP outbound uplinkDataPlacement {placement:?}"
                            ),
                        ));
                    }
                }
            } else {
                OutboundXhttpDataPlacement::Body
            };
            if !packet_up_explicit
                && matches!(
                    uplink_data_placement,
                    OutboundXhttpDataPlacement::Header
                        | OutboundXhttpDataPlacement::Cookie
                )
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "XHTTP uplinkDataPlacement header/cookie is supported only with explicit packet-up mode",
                ));
            }
            let uplink_data_key = if settings.uplink_data_key.is_empty() {
                match uplink_data_placement {
                    OutboundXhttpDataPlacement::Cookie => "x_data".to_string(),
                    OutboundXhttpDataPlacement::Auto
                    | OutboundXhttpDataPlacement::Header => "X-Data".to_string(),
                    OutboundXhttpDataPlacement::Body => String::new(),
                }
            } else {
                settings.uplink_data_key.clone()
            };
            if matches!(
                uplink_data_placement,
                OutboundXhttpDataPlacement::Header
                    | OutboundXhttpDataPlacement::Cookie
            ) && http::header::HeaderName::from_bytes(uplink_data_key.as_bytes())
                .is_err()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid XHTTP outbound uplinkDataKey",
                ));
            }
            if settings
                .headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("host"))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "XHTTP outbound headers can't contain Host; use host instead",
                ));
            }
            let padding = settings.x_padding_bytes.unwrap_or(XhttpRangePayload {
                from: 100,
                to: 1000,
            });
            if padding.from <= 0 || padding.to <= 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "XHTTP outbound xPaddingBytes must be positive",
                ));
            }
            let uplink_http_method = if settings.uplink_http_method.trim().is_empty()
            {
                "POST".to_string()
            } else {
                settings.uplink_http_method.trim().to_ascii_uppercase()
            };
            if uplink_http_method == "GET" && !packet_up_explicit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "XHTTP stream-up outbound uplinkHTTPMethod cannot be GET",
                ));
            }
            let max_each_post_bytes = normalize_xhttp_positive_range(
                settings.sc_max_each_post_bytes,
                (1_000_000, 1_000_000),
                "scMaxEachPostBytes",
            )?;
            let min_posts_interval_ms = normalize_xhttp_min_posts_interval(
                settings.sc_min_posts_interval_ms,
            );
            let uplink_chunk_size = normalize_xhttp_uplink_chunk_size(
                settings.uplink_chunk_size,
                uplink_data_placement,
                max_each_post_bytes,
            )?;
            let path = if settings.path.trim().is_empty() {
                "/".to_string()
            } else if settings.path.starts_with('/') {
                settings.path
            } else {
                format!("/{}", settings.path)
            };
            Ok(OutboundTransport::Xhttp {
                tls,
                settings: Box::new(OutboundXhttpClientSettings {
                    mode,
                    host: settings.host,
                    path,
                    headers: settings.headers,
                    padding_from: padding.from.min(padding.to),
                    padding_to: padding.from.max(padding.to),
                    padding_obfs_mode: settings.x_padding_obfs_mode,
                    padding_key,
                    padding_header,
                    padding_placement,
                    padding_method,
                    no_grpc_header: settings.no_grpc_header,
                    uplink_http_method,
                    session_placement,
                    seq_placement,
                    uplink_data_placement,
                    uplink_data_key,
                    max_each_post_bytes,
                    min_posts_interval_ms,
                    uplink_chunk_size,
                    xmux: settings.xmux.map(|xmux| OutboundXhttpXmuxSettings {
                        max_concurrency: xmux
                            .max_concurrency
                            .map(|r| (r.from, r.to)),
                        max_connections: xmux
                            .max_connections
                            .map(|r| (r.from, r.to)),
                        c_max_reuse_times: xmux
                            .c_max_reuse_times
                            .map(|r| (r.from, r.to)),
                        h_max_request_times: xmux
                            .h_max_request_times
                            .map(|r| (r.from, r.to)),
                        h_max_reusable_secs: xmux
                            .h_max_reusable_secs
                            .map(|r| (r.from, r.to)),
                        h_keep_alive_period: xmux.h_keep_alive_period,
                    }),
                }),
            })
        }
        "httpupgrade" | "http-upgrade" => {
            if reality.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "REALITY outbound with HTTPUpgrade transport is not implemented yet",
                ));
            }
            let tls = tls.map(|mut settings| {
                if settings.alpn.is_empty() {
                    settings.alpn.push("http/1.1".to_string());
                }
                settings
            });
            let transport = stream
                .transport_settings
                .iter()
                .find(|transport| {
                    matches!(
                        transport.protocol_name.trim().to_ascii_lowercase().as_str(),
                        "httpupgrade" | "http-upgrade"
                    )
                })
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "HTTPUpgrade outbound is missing transport settings",
                    )
                })?;
            let settings = transport.settings.as_ref().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "HTTPUpgrade outbound transport settings are empty",
                )
            })?;
            let settings_type = settings.r#type.trim_start_matches('.');
            if settings_type != TYPE_TRANSPORT_HTTPUPGRADE_CONFIG
                && settings_type != TYPE_TRANSPORT_HTTPUPGRADE_CONFIG_V2RAY
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "unsupported HTTPUpgrade outbound settings type {}",
                        settings.r#type
                    ),
                ));
            }
            let settings =
                HttpUpgradeConfigPayload::decode(settings.value.as_slice())
                    .map_err(|error| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "invalid outbound HTTPUpgrade settings: {error}"
                            ),
                        )
                    })?;
            if settings
                .header
                .keys()
                .any(|name| name.eq_ignore_ascii_case("host"))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "HTTPUpgrade outbound headers can't contain Host; use host instead",
                ));
            }
            Ok(OutboundTransport::HttpUpgrade {
                tls,
                settings: OutboundHttpUpgradeClientSettings {
                    host: settings.host,
                    path: if settings.path.is_empty() {
                        "/".to_string()
                    } else {
                        settings.path
                    },
                    headers: settings.header,
                    ed: settings.ed,
                },
            })
        }
        #[cfg(feature = "grpc_transport")]
        "grpc" => {
            let tls = tls.map(|mut settings| {
                if settings.alpn.is_empty() {
                    settings.alpn.push("h2".to_string());
                }
                settings
            });
            let transport = stream
                .transport_settings
                .iter()
                .find(|transport| {
                    transport.protocol_name.trim().eq_ignore_ascii_case("grpc")
                })
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "gRPC outbound is missing transport settings",
                    )
                })?;
            let settings = transport.settings.as_ref().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "gRPC outbound transport settings are empty",
                )
            })?;
            let settings_type = settings.r#type.trim_start_matches('.');
            if settings_type != TYPE_TRANSPORT_GRPC_CONFIG
                && settings_type != TYPE_TRANSPORT_GRPC_CONFIG_V2RAY
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "unsupported gRPC outbound settings type {}",
                        settings.r#type
                    ),
                ));
            }
            let settings = GrpcConfigPayload::decode(settings.value.as_slice())
                .map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid outbound gRPC settings: {error}"),
                    )
                })?;
            Ok(OutboundTransport::Grpc {
                tls,
                reality,
                settings: OutboundGrpcClientSettings {
                    authority: settings.authority,
                    service_name: settings.service_name,
                    multi_mode: settings.multi_mode,
                    idle_timeout: settings.idle_timeout.max(0),
                    health_check_timeout: settings.health_check_timeout.max(0),
                    permit_without_stream: settings.permit_without_stream,
                    initial_windows_size: settings.initial_windows_size.max(0),
                    user_agent: settings.user_agent,
                },
            })
        }
        network => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("outbound transport {network} is not implemented yet"),
        )),
    }
}

pub(super) fn decode_reality_security(
    stream: &OutboundStreamConfigPayload,
) -> std::io::Result<Option<OutboundRealityClientSettings>> {
    let security = stream.security_type.trim_start_matches('.');
    if security != TYPE_TRANSPORT_REALITY_CONFIG
        && !security.eq_ignore_ascii_case("reality")
    {
        return Ok(None);
    }
    let message = stream
        .security_settings
        .iter()
        .find(|message| {
            message.r#type.trim_start_matches('.') == TYPE_TRANSPORT_REALITY_CONFIG
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "REALITY outbound is missing REALITY security settings",
            )
        })?;
    let reality =
        RealityConfigPayload::decode(message.value.as_slice()).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid outbound REALITY settings: {error}"),
            )
        })?;
    if !reality.dest.is_empty()
        || !reality.r#type.is_empty()
        || reality.xver != 0
        || !reality.server_names.is_empty()
        || !reality.private_key.is_empty()
        || !reality.min_client_ver.is_empty()
        || !reality.max_client_ver.is_empty()
        || reality.max_time_diff != 0
        || !reality.short_ids.is_empty()
        || !reality.mldsa65_seed.is_empty()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "REALITY outbound contains server-side settings",
        ));
    }
    if !matches!(
        reality.fingerprint.trim().to_ascii_lowercase().as_str(),
        "" | "chrome"
    ) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "REALITY outbound fingerprint {} is not implemented; only chrome is supported",
                reality.fingerprint
            ),
        ));
    }
    if reality.public_key.len() != 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "REALITY outbound publicKey must contain exactly 32 bytes",
        ));
    }
    if reality.short_id.len() != 8 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "REALITY outbound shortId must contain exactly 8 bytes",
        ));
    }
    if !reality.mldsa65_verify.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "REALITY outbound ML-DSA verification is not implemented yet",
        ));
    }
    if !reality.master_key_log.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "REALITY outbound masterKeyLog is not implemented yet",
        ));
    }
    if !reality.spider_x.is_empty() && reality.spider_x != "/" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "REALITY outbound spiderX fallback crawling is not implemented yet",
        ));
    }
    let public_key: [u8; 32] =
        reality.public_key.as_slice().try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "REALITY outbound publicKey has invalid length",
            )
        })?;
    let short_id: [u8; 8] =
        reality.short_id.as_slice().try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "REALITY outbound shortId has invalid length",
            )
        })?;
    Ok(Some(OutboundRealityClientSettings {
        public_key,
        short_id,
        server_name: reality.server_name,
    }))
}

pub(super) fn decode_tls_security(
    stream: &OutboundStreamConfigPayload,
) -> std::io::Result<Option<OutboundTlsClientSettings>> {
    let security = stream.security_type.trim_start_matches('.');
    if security.is_empty() || security.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if security != TYPE_TRANSPORT_TLS_CONFIG
        && security != TYPE_TRANSPORT_TLS_CONFIG_V2RAY
        && !security.eq_ignore_ascii_case("tls")
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("outbound security {security} is not implemented yet"),
        ));
    }
    let tls_message = stream
        .security_settings
        .iter()
        .find(|message| {
            let message_type = message.r#type.trim_start_matches('.');
            message_type == TYPE_TRANSPORT_TLS_CONFIG
                || message_type == TYPE_TRANSPORT_TLS_CONFIG_V2RAY
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TLS outbound is missing TLS security settings",
            )
        })?;
    let tls =
        TlsConfigPayload::decode(tls_message.value.as_slice()).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid outbound TLS settings: {error}"),
            )
        })?;
    let custom_root_certificates = validate_tls_payload(&tls)?;
    Ok(Some(OutboundTlsClientSettings {
        server_name: tls.server_name,
        alpn: tls.next_protocol,
        disable_system_root: tls.disable_system_root,
        custom_root_certificates,
    }))
}

pub(super) fn validate_tls_payload(
    tls: &TlsConfigPayload,
) -> std::io::Result<Vec<Vec<u8>>> {
    let mut custom_root_certificates = Vec::new();
    for certificate in &tls.certificate {
        if certificate.usage != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "TLS outbound certificates only support AUTHORITY_VERIFY usage",
            ));
        }
        if !certificate.key.is_empty() || !certificate.key_path.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "TLS outbound client certificates are not implemented",
            ));
        }
        let bytes = if !certificate.certificate_path.trim().is_empty() {
            std::fs::read(certificate.certificate_path.trim()).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to read outbound TLS certificate {}: {error}",
                        certificate.certificate_path
                    ),
                )
            })?
        } else if !certificate.certificate.is_empty() {
            certificate.certificate.clone()
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TLS outbound verify certificate is empty",
            ));
        };
        custom_root_certificates.push(bytes);
    }
    if tls.enable_session_resumption {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TLS enableSessionResumption is not implemented for outbound yet",
        ));
    }
    if !tls.min_version.is_empty() || !tls.max_version.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TLS minVersion/maxVersion are not implemented for outbound yet",
        ));
    }
    if !tls.cipher_suites.is_empty()
        || !tls.fingerprint.is_empty()
        || tls.reject_unknown_sni
        || !tls.master_key_log.is_empty()
        || !tls.curve_preferences.is_empty()
        || !tls.verify_peer_cert_by_name.is_empty()
        || !tls.ech_server_keys.is_empty()
        || !tls.ech_config_list.is_empty()
        || !tls.pinned_peer_cert_sha256.is_empty()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "advanced TLS verification/fingerprint/ECH settings are not implemented for outbound yet",
        ));
    }
    Ok(custom_root_certificates)
}

pub(super) fn decode_ip_or_domain(
    value: Option<&IpOrDomainPayload>,
) -> Option<Address> {
    match value?.address.as_ref()? {
        ip_or_domain_payload::Address::Ip(bytes) => match bytes.as_slice() {
            [a, b, c, d] => {
                Some(Address::Ipv4(std::net::Ipv4Addr::new(*a, *b, *c, *d)))
            }
            bytes if bytes.len() == 16 => {
                let bytes: [u8; 16] = bytes.try_into().ok()?;
                Some(Address::Ipv6(std::net::Ipv6Addr::from(bytes)))
            }
            _ => None,
        },
        ip_or_domain_payload::Address::Domain(domain) if !domain.is_empty() => {
            Some(Address::Hostname(domain.clone()))
        }
        ip_or_domain_payload::Address::Domain(_) => None,
    }
}
