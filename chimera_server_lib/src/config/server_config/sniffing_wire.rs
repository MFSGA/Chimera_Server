//! The Xray SniffingConfig wire contract is shared by receivers and Reverse
//! Bridges. Keep exclusions as domain rules and CIDRs until compilation.
use prost::Message;

#[derive(Clone, PartialEq, Message)]
pub(crate) struct SniffingPayload {
    #[prost(bool, tag = "1")]
    pub(crate) enabled: bool,
    #[prost(string, repeated, tag = "2")]
    pub(crate) destination_override: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    pub(crate) domains_excluded: Vec<crate::geodata::proto::DomainRule>,
    #[prost(bool, tag = "4")]
    pub(crate) metadata_only: bool,
    #[prost(bool, tag = "5")]
    pub(crate) route_only: bool,
    #[prost(message, repeated, tag = "6")]
    pub(crate) ips_excluded: Vec<crate::geodata::proto::IpRule>,
}

#[cfg(any(feature = "api", feature = "vless-reverse"))]
impl SniffingPayload {
    pub(crate) fn exclusion_patterns(
        &self,
    ) -> std::io::Result<(Vec<String>, Vec<String>)> {
        use crate::geodata::proto::{domain, domain_rule, ip_rule};
        let domains = self
            .domains_excluded
            .iter()
            .map(|rule| match rule.value.as_ref() {
                Some(domain_rule::Value::Geosite(rule)) => {
                    if rule.file.is_empty() || rule.code.is_empty() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "sniffing geosite exclusion requires file and code",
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
                    let rule_type =
                        domain::Type::try_from(rule.r#type).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!(
                                    "sniffing domain exclusion has unknown type {}",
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
                    "sniffing domain exclusion is empty",
                )),
            })
            .collect::<std::io::Result<Vec<_>>>()?;

        let ips = self
            .ips_excluded
            .iter()
            .map(|rule| match rule.value.as_ref() {
                Some(ip_rule::Value::Geoip(rule)) => {
                    if rule.file.is_empty() || rule.code.is_empty() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "sniffing geoip exclusion requires file and code",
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
                            "sniffing custom IP exclusion is missing CIDR",
                        )
                    })?;
                    let address = match cidr.ip.as_slice() {
                        [a, b, c, d] => std::net::IpAddr::V4(
                            std::net::Ipv4Addr::new(*a, *b, *c, *d),
                        ),
                        bytes if bytes.len() == 16 => {
                            std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                                <[u8; 16]>::try_from(bytes).expect("length checked"),
                            ))
                        }
                        _ => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "sniffing CIDR has invalid IP length",
                            ));
                        }
                    };
                    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
                    if cidr.prefix > max_prefix {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "sniffing CIDR prefix {} exceeds {}",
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
                    "sniffing IP exclusion is empty",
                )),
            })
            .collect::<std::io::Result<Vec<_>>>()?;

        Ok((domains, ips))
    }

    #[cfg(feature = "api")]
    pub(crate) fn from_compiled(
        config: &super::InboundSniffingConfig,
    ) -> Result<Self, String> {
        let mut destination_override = Vec::new();
        if config.dest_override_http {
            destination_override.push("http".to_owned());
        }
        if config.dest_override_tls {
            destination_override.push("tls".to_owned());
        }
        let (domains, ips) = &config.exclusions.source;
        Ok(Self {
            enabled: config.enabled,
            destination_override,
            domains_excluded: domains
                .iter()
                .cloned()
                .map(encode_domain_rule)
                .collect::<Result<_, _>>()?,
            ips_excluded: ips
                .iter()
                .cloned()
                .map(encode_ip_rule)
                .collect::<Result<_, _>>()?,
            metadata_only: false,
            route_only: config.route_only,
        })
    }
}

#[cfg(any(feature = "vless-reverse", feature = "api"))]
pub(crate) fn encode_domain_rule(
    mut rule: String,
) -> Result<crate::geodata::proto::DomainRule, String> {
    use crate::geodata::proto::{
        Domain, DomainRule, GeoSiteRule, domain, domain_rule,
    };

    if let Some(rest) = rule.strip_prefix("geosite:") {
        rule = format!("ext:geosite.dat:{rest}");
    }
    for prefix in ["ext:", "ext-domain:", "ext-site:"] {
        if let Some(rest) = rule.strip_prefix(prefix) {
            let (file, code_attrs) = rest.split_once(':').ok_or_else(|| {
                format!(
                    "illegal reverse sniffing domain rule {rule:?}: syntax error"
                )
            })?;
            if file.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing domain rule {rule:?}: empty file"
                ));
            }
            if code_attrs.ends_with('@') || code_attrs.contains("@@") {
                return Err(format!(
                    "illegal reverse sniffing domain rule {rule:?}: empty attr"
                ));
            }
            let (code, attrs) =
                code_attrs.split_once('@').unwrap_or((code_attrs, ""));
            if code.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing domain rule {rule:?}: empty code"
                ));
            }
            return Ok(DomainRule {
                value: Some(domain_rule::Value::Geosite(GeoSiteRule {
                    file: file.to_string(),
                    code: code.to_ascii_uppercase(),
                    attrs: attrs.to_ascii_lowercase(),
                })),
            });
        }
    }

    let (rule_type, value) = if let Some(value) = rule.strip_prefix("regexp:") {
        (domain::Type::Regex, value.to_string())
    } else if let Some(value) = rule.strip_prefix("domain:") {
        (domain::Type::Domain, value.to_string())
    } else if let Some(value) = rule.strip_prefix("full:") {
        (domain::Type::Full, value.to_string())
    } else if let Some(value) = rule.strip_prefix("keyword:") {
        (domain::Type::Substr, value.to_string())
    } else if let Some(value) = rule.strip_prefix("dotless:") {
        if value.contains('.') {
            return Err(format!(
                "illegal reverse sniffing domain rule {rule:?}: dotless substring contains a dot"
            ));
        }
        (
            domain::Type::Regex,
            if value.is_empty() {
                "^[^.]*$".to_string()
            } else {
                format!("^[^.]*{value}[^.]*$")
            },
        )
    } else {
        (domain::Type::Substr, rule)
    };

    Ok(DomainRule {
        value: Some(domain_rule::Value::Custom(Domain {
            r#type: rule_type as i32,
            value,
            attribute: Vec::new(),
        })),
    })
}

#[cfg(any(feature = "vless-reverse", feature = "api"))]
pub(crate) fn encode_ip_rule(
    mut rule: String,
) -> Result<crate::geodata::proto::IpRule, String> {
    use crate::geodata::proto::{Cidr, CidrRule, GeoIpRule, IpRule, ip_rule};

    let mut reverse_match = false;
    while let Some(rest) = rule.strip_prefix('!') {
        reverse_match = !reverse_match;
        rule = rest.to_string();
    }
    if let Some(rest) = rule.strip_prefix("geoip:") {
        rule = format!("ext:geoip.dat:{rest}");
    }
    for prefix in ["ext:", "ext-ip:"] {
        if let Some(rest) = rule.strip_prefix(prefix) {
            let (file, mut code) = rest.split_once(':').ok_or_else(|| {
                format!("illegal reverse sniffing IP rule {rule:?}: syntax error")
            })?;
            if file.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing IP rule {rule:?}: empty file"
                ));
            }
            while let Some(rest) = code.strip_prefix('!') {
                reverse_match = !reverse_match;
                code = rest;
            }
            if code.is_empty() {
                return Err(format!(
                    "illegal reverse sniffing IP rule {rule:?}: empty code"
                ));
            }
            return Ok(IpRule {
                value: Some(ip_rule::Value::Geoip(GeoIpRule {
                    file: file.to_string(),
                    code: code.to_ascii_uppercase(),
                    reverse_match,
                })),
            });
        }
    }

    let (ip_text, prefix_text) = rule
        .split_once('/')
        .map_or((rule.as_str(), None), |(ip, prefix)| (ip, Some(prefix)));
    let ip = ip_text.parse::<std::net::IpAddr>().map_err(|_| {
        format!("illegal reverse sniffing IP rule {rule:?}: invalid IP address")
    })?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_text {
        Some(prefix) => prefix.parse::<u32>().map_err(|_| {
            format!("illegal reverse sniffing IP rule {rule:?}: invalid CIDR prefix")
        })?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return Err(format!(
            "illegal reverse sniffing IP rule {rule:?}: CIDR prefix {prefix} exceeds {max_prefix}"
        ));
    }
    let ip = match ip {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    Ok(IpRule {
        value: Some(ip_rule::Value::Custom(CidrRule {
            cidr: Some(Cidr { ip, prefix }),
            reverse_match,
        })),
    })
}
