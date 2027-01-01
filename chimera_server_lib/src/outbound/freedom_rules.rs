#[cfg(any(feature = "freedom-default-policy", feature = "freedom-firewall"))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "freedom-firewall")]
use std::ops::RangeInclusive;
use std::{io, net::SocketAddr};

#[cfg(feature = "freedom-firewall")]
use serde_json::Value;

use super::wire::FreedomFinalRulePayload;
#[cfg(feature = "freedom-firewall")]
use super::wire::{FreedomPortListPayload, FreedomPortRangePayload};

#[cfg(feature = "freedom-firewall")]
pub(crate) type CompiledRules = std::sync::Arc<[FreedomFinalRule]>;

// Preserve the validation boundary without carrying an empty Arc in every
// route when the rule engine is absent.
#[cfg(not(feature = "freedom-firewall"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CompiledRules {}

pub(super) fn compile_rules(
    payload: &[FreedomFinalRulePayload],
    tag: &str,
) -> io::Result<CompiledRules> {
    #[cfg(feature = "freedom-firewall")]
    {
        decode_final_rules(payload, tag).map(Into::into)
    }

    #[cfg(not(feature = "freedom-firewall"))]
    if payload.is_empty() {
        Ok(CompiledRules::default())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "freedom outbound {tag} finalRules requires the freedom-firewall feature"
            ),
        ))
    }
}

#[cfg(feature = "freedom-firewall")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FreedomRuleAction {
    Allow,
    Block,
}

#[cfg(any(feature = "freedom-firewall", feature = "freedom-default-policy"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cidr {
    address: IpAddr,
    prefix: u8,
}

#[cfg(any(feature = "freedom-firewall", feature = "freedom-default-policy"))]
impl Cidr {
    fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

#[cfg(feature = "freedom-firewall")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct IpMatcher {
    cidrs: Vec<Cidr>,
}

#[cfg(feature = "freedom-firewall")]
impl IpMatcher {
    fn matches(&self, address: IpAddr) -> bool {
        self.cidrs.iter().any(|cidr| cidr.contains(address))
    }
}

#[cfg(feature = "freedom-firewall")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FreedomFinalRule {
    action: FreedomRuleAction,
    networks: Vec<i32>,
    ports: Vec<RangeInclusive<u16>>,
    ip: Option<IpMatcher>,
}

#[cfg(feature = "freedom-firewall")]
impl FreedomFinalRule {
    fn matches(&self, network: i32, address: IpAddr, port: u16) -> bool {
        (self.networks.is_empty() || self.networks.contains(&network))
            && (self.ports.is_empty()
                || self.ports.iter().any(|range| range.contains(&port)))
            && self
                .ip
                .as_ref()
                .is_none_or(|matcher| matcher.matches(address))
    }
}

#[cfg(feature = "freedom-firewall")]
pub(super) fn compile_static_final_rules(
    raw_rules: impl IntoIterator<Item = Value>,
    outbound_tag: &str,
    field: &str,
) -> Result<Vec<FreedomFinalRulePayload>, String> {
    raw_rules
        .into_iter()
        .enumerate()
        .map(|(index, mut raw)| {
            let path = format!("freedom outbound {outbound_tag} {field}[{index}]");
            crate::config::normalize_xray_fields(
                &mut raw,
                &[
                    "action",
                    "network",
                    "port",
                    "ip",
                    "delay",
                    "blockDelay",
                    "reply",
                    "logLevel",
                ],
            )
            .map_err(|field| format!("{path}.{field} is duplicated"))?;
            let object = raw
                .as_object()
                .ok_or_else(|| format!("{path} must be an object"))?;

            for option in ["delay", "blockDelay", "reply", "logLevel"] {
                if let Some(value) = object.get(option).filter(|v| !v.is_null()) {
                    if option == "logLevel" && value.as_str() == Some("") {
                        continue;
                    }
                    return Err(format!(
                        "{path}.{option} is recognized but not implemented"
                    ));
                }
            }

            let action = match object
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "allow" => 0,
                "block" => 1,
                _ => {
                    return Err(format!(
                        "{path}.action must be \"allow\" or \"block\""
                    ));
                }
            };

            let networks = parse_networks(object.get("network"), &path)?;
            let port_list = parse_ports(object.get("port"), &path)?;
            let ip = parse_ip_rules(object.get("ip"), &path)?;

            Ok(FreedomFinalRulePayload {
                action,
                networks,
                port_list,
                ip,
                block_delay: None,
            })
        })
        .collect()
}

#[cfg(feature = "freedom-firewall")]
pub(super) fn decode_final_rules(
    payload: &[FreedomFinalRulePayload],
    outbound_tag: &str,
) -> io::Result<Vec<FreedomFinalRule>> {
    use crate::geodata::proto::ip_rule;

    payload
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            let path = format!("freedom outbound {outbound_tag} finalRules[{index}]");
            let action = match rule.action {
                0 => FreedomRuleAction::Allow,
                1 => FreedomRuleAction::Block,
                _ => {
                    return Err(invalid_config(format!(
                        "{path} has an unknown action"
                    )));
                }
            };
            if rule.block_delay.is_some() {
                return Err(invalid_config(format!(
                    "{path}.blockDelay is recognized but not implemented"
                )));
            }

            let ports = rule
                .port_list
                .as_ref()
                .map(|list| {
                    list.range
                        .iter()
                        .map(|range| {
                            let from = u16::try_from(range.from).map_err(|_| {
                                invalid_config(format!(
                                    "{path}.port contains a value above 65535"
                                ))
                            })?;
                            let to = u16::try_from(range.to).map_err(|_| {
                                invalid_config(format!(
                                    "{path}.port contains a value above 65535"
                                ))
                            })?;
                            if from > to {
                                return Err(invalid_config(format!(
                                    "{path}.port contains a reversed range"
                                )));
                            }
                            Ok(from..=to)
                        })
                        .collect::<io::Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();

            let mut cidrs = Vec::with_capacity(rule.ip.len());
            for ip_rule in &rule.ip {
                let Some(ip_rule::Value::Custom(custom)) = ip_rule.value.as_ref()
                else {
                    return Err(invalid_config(format!(
                        "{path}.ip supports literal CIDRs only; GeoIP rules are not implemented"
                    )));
                };
                if custom.reverse_match {
                    return Err(invalid_config(format!(
                        "{path}.ip reverse-match rules are not implemented"
                    )));
                }
                let cidr = custom.cidr.as_ref().ok_or_else(|| {
                    invalid_config(format!("{path}.ip contains an empty CIDR"))
                })?;
                let (address, max_prefix) = match cidr.ip.as_slice() {
                    [a, b, c, d] => (
                        IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                        32,
                    ),
                    bytes if bytes.len() == 16 => {
                        let octets: [u8; 16] = bytes.try_into().map_err(|_| {
                            invalid_config(format!("{path}.ip contains an invalid IPv6 CIDR"))
                        })?;
                        (IpAddr::V6(Ipv6Addr::from(octets)), 128)
                    }
                    _ => {
                        return Err(invalid_config(format!(
                            "{path}.ip contains an invalid CIDR address"
                        )));
                    }
                };
                if cidr.prefix > max_prefix {
                    return Err(invalid_config(format!(
                        "{path}.ip contains an invalid CIDR prefix"
                    )));
                }
                // A mapped prefix wholly inside ::ffff:0:0/96 describes IPv4.
                // Broader IPv6 prefixes must not match canonical IPv4 targets.
                let prefix = cidr.prefix as u8;
                let (address, prefix) = if prefix >= 96 && address.to_canonical().is_ipv4() {
                    (address.to_canonical(), prefix - 96)
                } else {
                    (address, prefix)
                };
                cidrs.push(Cidr { address, prefix });
            }

            let ip = (!cidrs.is_empty()).then_some(IpMatcher { cidrs });
            Ok(FreedomFinalRule {
                action,
                networks: rule.networks.clone(),
                ports,
                ip,
            })
        })
        .collect()
}

pub(super) fn allows_targets(
    rules: &CompiledRules,
    inbound_protocol: Option<&str>,
    network: i32,
    targets: &[SocketAddr],
) -> bool {
    if targets.is_empty() {
        return false;
    }
    #[cfg(feature = "freedom-firewall")]
    if !rules.is_empty() {
        return targets.iter().all(|addr| {
            allows(rules, inbound_protocol, network, addr.ip(), addr.port())
        });
    }
    #[cfg(not(feature = "freedom-firewall"))]
    let _ = (rules, network);

    // Determine the protocol default only once for the whole DNS answer.
    match default_policy(inbound_protocol) {
        DefaultPolicy::Block => false,
        DefaultPolicy::Allow => true,
        #[cfg(feature = "freedom-default-policy")]
        DefaultPolicy::BlockPrivate => targets
            .iter()
            .all(|addr| !is_xray_private_ip(addr.ip().to_canonical())),
    }
}

enum DefaultPolicy {
    Allow,
    #[cfg(feature = "freedom-default-policy")]
    BlockPrivate,
    Block,
}

fn default_policy(protocol: Option<&str>) -> DefaultPolicy {
    let Some(protocol) = protocol else {
        return DefaultPolicy::Allow;
    };
    if protocol.eq_ignore_ascii_case("vless-reverse") {
        // Reverse is deny-all unless explicitly allowed, independent of
        // whether normal inbounds restrict private networks.
        return DefaultPolicy::Block;
    }
    #[cfg(feature = "freedom-default-policy")]
    if [
        "vless",
        "vmess",
        "trojan",
        "hysteria",
        "hysteria2",
        "tsubasa",
        "wireguard",
    ]
    .iter()
    .any(|name| protocol.eq_ignore_ascii_case(name))
        || protocol
            .get(.."shadowsocks".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("shadowsocks"))
    {
        return DefaultPolicy::BlockPrivate;
    }
    DefaultPolicy::Allow
}

#[cfg(feature = "freedom-firewall")]
pub(super) fn allows(
    final_rules: &[FreedomFinalRule],
    inbound_protocol: Option<&str>,
    network: i32,
    address: IpAddr,
    port: u16,
) -> bool {
    // Xray common/net.IPAddress treats IPv4-mapped IPv6 as IPv4.
    let address = address.to_canonical();
    for rule in final_rules {
        if rule.matches(network, address, port) {
            return rule.action == FreedomRuleAction::Allow;
        }
    }

    match default_policy(inbound_protocol) {
        DefaultPolicy::Block => false,
        #[cfg(feature = "freedom-default-policy")]
        DefaultPolicy::BlockPrivate => !is_xray_private_ip(address),
        DefaultPolicy::Allow => true,
    }
}

pub(super) fn requires_target_ip_check(
    rules: &CompiledRules,
    inbound_protocol: Option<&str>,
) -> bool {
    #[cfg(feature = "freedom-firewall")]
    if !rules.is_empty() {
        return true;
    }
    #[cfg(not(feature = "freedom-firewall"))]
    let _ = rules;
    !matches!(default_policy(inbound_protocol), DefaultPolicy::Allow)
}

#[cfg(feature = "freedom-default-policy")]
fn is_xray_private_ip(address: IpAddr) -> bool {
    const V4: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 0, 0, 0), 24),
        (Ipv4Addr::new(192, 0, 2, 0), 24),
        (Ipv4Addr::new(192, 88, 99, 0), 24),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        (Ipv4Addr::new(198, 51, 100, 0), 24),
        (Ipv4Addr::new(203, 0, 113, 0), 24),
        (Ipv4Addr::new(224, 0, 0, 0), 3),
    ];
    const V6: &[(Ipv6Addr, u8)] = &[
        (Ipv6Addr::UNSPECIFIED, 127),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];

    match address {
        IpAddr::V4(address) => V4.iter().any(|(network, prefix)| {
            Cidr {
                address: IpAddr::V4(*network),
                prefix: *prefix,
            }
            .contains(IpAddr::V4(address))
        }),
        IpAddr::V6(address) => V6.iter().any(|(network, prefix)| {
            Cidr {
                address: IpAddr::V6(*network),
                prefix: *prefix,
            }
            .contains(IpAddr::V6(address))
        }),
    }
}

#[cfg(feature = "freedom-firewall")]
fn parse_networks(value: Option<&Value>, path: &str) -> Result<Vec<i32>, String> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        // Freedom only builds a NetworkList when provided. No filter matches all networks.
        return Ok(Vec::new());
    };
    let names = parse_string_list(value, &format!("{path}.network"))?;
    Ok(names
        .into_iter()
        .map(|name| match name.to_ascii_lowercase().as_str() {
            "tcp" => 2,
            "udp" => 3,
            "unix" => 4,
            _ => 0,
        })
        .collect())
}

#[cfg(feature = "freedom-firewall")]
fn parse_ports(
    value: Option<&Value>,
    path: &str,
) -> Result<Option<FreedomPortListPayload>, String> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };

    let mut ranges = Vec::new();
    match value {
        Value::Number(number) => {
            let port = number
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or_else(|| format!("{path}.port must be between 0 and 65535"))?;
            if port != 0 {
                ranges.push(FreedomPortRangePayload {
                    from: u32::from(port),
                    to: u32::from(port),
                });
            }
        }
        Value::String(value) => {
            for text in value
                .split(',')
                .map(str::trim)
                .filter(|text| !text.is_empty())
            {
                if text.starts_with("env:") {
                    return Err(format!(
                        "{path}.port environment-variable ranges are not implemented"
                    ));
                }
                let (from, to) = match text.split_once('-') {
                    Some((from, to)) => {
                        (parse_port(from, path)?, parse_port(to, path)?)
                    }
                    None => {
                        let port = parse_port(text, path)?;
                        (port, port)
                    }
                };
                if from > to {
                    return Err(format!(
                        "{path}.port range lower bound must not exceed upper bound"
                    ));
                }
                ranges.push(FreedomPortRangePayload {
                    from: u32::from(from),
                    to: u32::from(to),
                });
            }
        }
        _ => return Err(format!("{path}.port must be a number or string")),
    }

    Ok(Some(FreedomPortListPayload { range: ranges }))
}

#[cfg(feature = "freedom-firewall")]
fn parse_port(value: &str, path: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|_| format!("{path}.port must contain values between 0 and 65535"))
}

#[cfg(feature = "freedom-firewall")]
fn parse_ip_rules(
    value: Option<&Value>,
    path: &str,
) -> Result<Vec<crate::geodata::proto::IpRule>, String> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let values = parse_string_list(value, &format!("{path}.ip"))?;
    let mut geodata = crate::geodata::GeodataStore::default();
    if values.iter().any(|text| {
        let text = text.trim();
        (text.starts_with("geoip:") && !text.starts_with("geoip:!"))
            || (text.starts_with("ext:geoip.dat:")
                && !text.starts_with("ext:geoip.dat:!"))
            || (text.starts_with("ext-ip:geoip.dat:")
                && !text.starts_with("ext-ip:geoip.dat:!"))
    }) {
        geodata.ensure_default_geoip().map_err(|error| {
            format!("{path}.ip could not load Xray GeoIP data: {error}")
        })?;
    }
    parse_ip_rule_values(values, path, &geodata)
}

#[cfg(feature = "freedom-firewall")]
fn parse_ip_rule_values(
    values: Vec<String>,
    path: &str,
    geodata: &crate::geodata::GeodataStore,
) -> Result<Vec<crate::geodata::proto::IpRule>, String> {
    use crate::geodata::proto::{Cidr, CidrRule, IpRule, ip_rule};

    let mut expanded = Vec::new();
    for text in values {
        let text = text.trim();
        if text.is_empty() {
            return Err(format!("{path}.ip contains an empty rule"));
        }
        if text.starts_with('!') {
            return Err(format!(
                "{path}.ip reverse-match rules are not implemented"
            ));
        }
        let geoip = if let Some(code) = text.strip_prefix("geoip:") {
            Some(("geoip.dat", code))
        } else if let Some(reference) = text
            .strip_prefix("ext:")
            .or_else(|| text.strip_prefix("ext-ip:"))
        {
            let (file, code) = reference.split_once(':').ok_or_else(|| {
                format!("{path}.ip has invalid external GeoIP syntax")
            })?;
            Some((file, code))
        } else {
            None
        };
        if let Some((file, code)) = geoip {
            if code.is_empty() || code.starts_with('!') {
                return Err(format!(
                    "{path}.ip requires a positive GeoIP code; reverse-match rules are not implemented"
                ));
            }
            let cidrs = geodata
                .expand_geoip_file(file, code, false)
                .map_err(|error| format!("{path}.ip GeoIP rule failed: {error}"))?;
            if cidrs.is_empty() {
                return Err(format!(
                    "{path}.ip GeoIP code {code:?} resolved to no CIDRs"
                ));
            }
            if cidrs.iter().any(|cidr| cidr.starts_with('!')) {
                return Err(format!(
                    "{path}.ip GeoIP code {code:?} uses reverse-match data, which is not implemented"
                ));
            }
            expanded.extend(cidrs);
        } else {
            expanded.push(text.to_string());
        }
    }

    expanded
        .into_iter()
        .map(|text| {
            let (ip_text, prefix_text) = text
                .as_str()
                .split_once('/')
                .map_or((text.as_str(), None), |(ip, prefix)| (ip, Some(prefix)));
            let address = ip_text.parse::<IpAddr>().map_err(|_| {
                format!("{path}.ip contains an invalid literal IP or CIDR")
            })?;
            let max_prefix = if address.is_ipv4() { 32 } else { 128 };
            let prefix = prefix_text
                .map(|prefix| {
                    prefix.parse::<u32>().map_err(|_| {
                        format!("{path}.ip contains an invalid CIDR prefix")
                    })
                })
                .transpose()?
                .unwrap_or(max_prefix);
            if prefix > max_prefix {
                return Err(format!("{path}.ip contains an invalid CIDR prefix"));
            }
            let ip = match address {
                IpAddr::V4(address) => address.octets().to_vec(),
                IpAddr::V6(address) => address.octets().to_vec(),
            };
            Ok(IpRule {
                value: Some(ip_rule::Value::Custom(CidrRule {
                    cidr: Some(Cidr { ip, prefix }),
                    reverse_match: false,
                })),
            })
        })
        .collect()
}

#[cfg(feature = "freedom-firewall")]
fn parse_string_list(value: &Value, field: &str) -> Result<Vec<String>, String> {
    match value {
        Value::String(value) => Ok(value.split(',').map(str::to_owned).collect()),
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{field} array values must be strings"))
            })
            .collect(),
        _ => Err(format!("{field} must be a string or string array")),
    }
}

#[cfg(feature = "freedom-firewall")]
fn invalid_config(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(all(test, feature = "freedom-firewall"))]
mod tests {
    use super::*;

    fn rule(action: i32, network: i32, port: u32, ip: &str) -> FreedomFinalRule {
        let compiled = compile_static_final_rules(
            [serde_json::json!({
                "action": if action == 0 { "allow" } else { "block" },
                "network": if network == 2 { "tcp" } else { "udp" },
                "port": port,
                "ip": ip,
            })],
            "test",
            "finalRules",
        )
        .unwrap();
        decode_final_rules(&compiled, "test").unwrap().remove(0)
    }

    #[cfg(feature = "tsubasa")]
    #[test]
    fn tsubasa_default_freedom_policy_blocks_private_targets() {
        for network in [2, 3] {
            for ip in ["127.0.0.1", "::1", "192.168.1.5", "::ffff:127.0.0.1"] {
                assert!(!allows(
                    &[],
                    Some("tsubasa"),
                    network,
                    ip.parse().unwrap(),
                    53
                ));
            }
        }
    }

    #[test]
    fn first_matching_rule_overrides_xray_inbound_defaults() {
        let rules = vec![rule(0, 2, 8443, "10.0.0.0/8"), rule(1, 2, 0, "0.0.0.0/0")];
        assert!(allows(
            &rules,
            Some("vless-reverse"),
            2,
            "10.1.2.3".parse().unwrap(),
            8443,
        ));
        assert!(!allows(
            &rules,
            Some("vless-reverse"),
            2,
            "10.1.2.3".parse().unwrap(),
            80,
        ));
    }

    #[cfg(feature = "freedom-default-policy")]
    #[test]
    fn default_rules_match_xray_vless_and_reverse_behavior() {
        assert!(!allows(
            &[],
            Some("vless-reverse"),
            2,
            "203.0.113.10".parse().unwrap(),
            443,
        ));
        assert!(!allows(
            &[],
            Some("vless"),
            2,
            "192.168.1.5".parse().unwrap(),
            443,
        ));
        assert!(allows(
            &[],
            Some("vless"),
            2,
            "1.1.1.1".parse().unwrap(),
            443,
        ));
    }

    #[test]
    fn omitted_and_empty_network_match_both_tcp_and_udp() {
        let compile = |rule| {
            let payload =
                compile_static_final_rules([rule], "direct", "finalRules").unwrap();
            decode_final_rules(&payload, "direct").unwrap()
        };
        let omitted = compile(serde_json::json!({
            "action": "allow",
            "ip": "203.0.113.0/24"
        }));
        assert!(allows(
            &omitted,
            Some("vless-reverse"),
            2,
            "203.0.113.7".parse().unwrap(),
            80,
        ));
        assert!(allows(
            &omitted,
            Some("vless-reverse"),
            3,
            "203.0.113.7".parse().unwrap(),
            80,
        ));

        let tcp_only = compile(serde_json::json!({
            "action": "allow",
            "network": "tcp",
        }));
        assert!(!allows(
            &tcp_only,
            Some("vless-reverse"),
            3,
            "203.0.113.7".parse().unwrap(),
            80,
        ));

        let explicit_empty = compile(serde_json::json!({
            "action": "allow",
            "network": [],
            "ip": "203.0.113.0/24"
        }));
        assert!(allows(
            &explicit_empty,
            Some("vless-reverse"),
            3,
            "203.0.113.7".parse().unwrap(),
            80,
        ));
    }

    #[test]
    fn unsupported_final_rule_inputs_fail_explicitly() {
        for (rule, expected) in [
            (
                serde_json::json!({"action":"block", "blockDelay":"30-60"}),
                "blockDelay",
            ),
            (
                serde_json::json!({"action":"allow", "ip":"!10.0.0.0/8"}),
                "reverse-match",
            ),
            (
                serde_json::json!({"action":"allow", "ip":"geoip:!private"}),
                "reverse-match",
            ),
        ] {
            let error = compile_static_final_rules([rule], "direct", "finalRules")
                .unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn geoip_final_rule_expands_data_and_preserves_first_match_blocking() {
        use crate::geodata::proto::{Cidr, GeoIp, GeoIpList};
        use prost::Message as _;

        let mut geodata = crate::geodata::GeodataStore::default();
        geodata
            .load_geoip_bytes(
                &GeoIpList {
                    entry: vec![GeoIp {
                        code: "PRIVATE".into(),
                        cidr: vec![Cidr {
                            ip: vec![10, 0, 0, 0],
                            prefix: 8,
                        }],
                        reverse_match: false,
                    }],
                }
                .encode_to_vec(),
            )
            .expect("load deterministic private GeoIP fixture");
        let ip = parse_ip_rule_values(
            vec!["geoip:private".into()],
            "freedom outbound direct finalRules[0]",
            &geodata,
        )
        .expect("expand configured GeoIP rule");
        let decoded = decode_final_rules(
            &[
                FreedomFinalRulePayload {
                    action: 1,
                    networks: Vec::new(),
                    port_list: None,
                    ip,
                    block_delay: None,
                },
                FreedomFinalRulePayload {
                    action: 0,
                    networks: Vec::new(),
                    port_list: None,
                    ip: Vec::new(),
                    block_delay: None,
                },
            ],
            "direct",
        )
        .expect("decode expanded GeoIP final rules");

        assert!(!allows(
            &decoded,
            Some("freedom"),
            2,
            "10.4.5.6".parse().unwrap(),
            443,
        ));
        assert!(allows(
            &decoded,
            Some("freedom"),
            2,
            "8.8.8.8".parse().unwrap(),
            443,
        ));
    }
}
