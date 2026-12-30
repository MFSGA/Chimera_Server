//! Shared Xray domain/IP matchers for routing and sniffing exclusions.
//!
//! Matching and geodata expansion are independent of live routing state.

use std::{net::IpAddr, str::FromStr};

use regex::Regex;

use crate::{config::rule::RuleConfig, geodata::GeodataStore};

const INTERNAL_NEVER_IP_RULE: &str = "\0chimera:never-ip";
const INTERNAL_NEVER_DOMAIN_RULE: &str = "\0chimera:never-domain";

#[derive(Debug, Clone)]
pub(crate) enum DomainMatcher {
    Never,
    Plain(String),
    Domain(String),
    Full(String),
    Regexp(Regex),
}

#[derive(Debug, Clone)]
struct CidrMatcher {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct IpMatcher {
    pub(crate) configured: bool,
    positive: Vec<CidrMatcher>,
    negative: Vec<CidrMatcher>,
}

impl IpMatcher {
    pub(crate) fn from_xray_values(values: Vec<String>) -> Result<Self, String> {
        let configured = !values.is_empty();
        let mut positive = Vec::new();
        let mut negative = Vec::new();
        for value in values {
            if value == INTERNAL_NEVER_IP_RULE {
                continue;
            }
            if let Some(value) = value.trim().strip_prefix('!') {
                negative.push(parse_cidr_matcher(value)?);
            } else {
                positive.push(parse_cidr_matcher(&value)?);
            }
        }
        Ok(Self {
            configured,
            positive,
            negative,
        })
    }

    pub(crate) fn matches(&self, inputs: &[Vec<u8>]) -> bool {
        if !self.configured {
            return true;
        }
        inputs
            .iter()
            .filter_map(|input| decode_ip(input))
            .any(|ip| {
                self.positive.iter().any(|matcher| matcher.matches(ip))
                    || self.matches_reverse(ip)
            })
    }

    fn matches_reverse(&self, input: IpAddr) -> bool {
        let mut has_family = false;
        for matcher in &self.negative {
            if !matches!(
                (matcher.addr, input),
                (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
            ) {
                continue;
            }
            has_family = true;
            if matcher.matches(input) {
                return false;
            }
        }
        has_family
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SniffExclusionMatcher {
    // Preserve original patterns for HandlerService. Do not reconstruct or
    // expand them from the runtime geodata matchers during ListInbounds.
    #[cfg(feature = "api")]
    pub(crate) source: (Vec<String>, Vec<String>),
    domains: Vec<DomainMatcher>,
    ips: IpMatcher,
}

impl SniffExclusionMatcher {
    pub(crate) fn compile(
        domains: Vec<String>,
        ips: Vec<String>,
    ) -> Result<Self, String> {
        #[cfg(feature = "api")]
        let source = {
            // Match the whitespace handling in geodata expansion and matcher
            // parsing. Keep tags such as full: and CIDR prefixes unambiguous.
            let normalized = |values: &[String]| {
                values
                    .iter()
                    .map(|v| v.trim().to_owned())
                    .collect::<Vec<_>>()
            };
            (normalized(&domains), normalized(&ips))
        };
        let mut geodata = GeodataStore::default();
        let rule = RuleConfig {
            domain: domains,
            ip: ips,
            outbound_tag: Some("__sniff_exclusion__".into()),
            ..RuleConfig::default()
        };
        if rule_uses_geoip(&rule) {
            geodata.ensure_default_geoip()?;
        }
        if rule_uses_geosite(&rule) {
            geodata.ensure_default_geosite()?;
        }

        let domains = expand_geosite_values(&geodata, rule.domain)?
            .into_iter()
            .map(|value| parse_domain_matcher(&value))
            .collect::<Result<Vec<_>, _>>()?;
        let ips =
            IpMatcher::from_xray_values(expand_geoip_values(&geodata, rule.ip)?)?;
        Ok(Self {
            domains,
            ips,
            #[cfg(feature = "api")]
            source,
        })
    }

    pub(crate) fn excludes_domain(&self, domain: &str) -> bool {
        !self.domains.is_empty() && matches_domains(&self.domains, domain)
    }

    pub(crate) fn excludes_ip(&self, ip: IpAddr) -> bool {
        if !self.ips.configured {
            return false;
        }
        let encoded = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        self.ips.matches(&[encoded])
    }
}

fn cut_reverse_prefix(mut value: &str) -> (&str, bool) {
    let mut reverse = false;
    while let Some(rest) = value.strip_prefix('!') {
        value = rest;
        reverse = !reverse;
    }
    (value, reverse)
}

pub(crate) fn rule_uses_geoip(rule: &RuleConfig) -> bool {
    rule.ip
        .iter()
        .chain(&rule.source_ip)
        .chain(&rule.source)
        .chain(&rule.local_ip)
        .any(|value| {
            let rule = cut_reverse_prefix(value.trim()).0;
            if rule.starts_with("geoip:") {
                return true;
            }
            rule.strip_prefix("ext:")
                .or_else(|| rule.strip_prefix("ext-ip:"))
                .and_then(|reference| reference.split_once(':'))
                .is_some_and(|(file, _)| file == "geoip.dat")
        })
}

pub(crate) fn rule_uses_geosite(rule: &RuleConfig) -> bool {
    rule.domain.iter().chain(&rule.domains).any(|value| {
        let rule = value.trim();
        if rule.starts_with("geosite:") {
            return true;
        }
        rule.strip_prefix("ext:")
            .or_else(|| rule.strip_prefix("ext-domain:"))
            .or_else(|| rule.strip_prefix("ext-site:"))
            .and_then(|reference| reference.split_once(':'))
            .is_some_and(|(file, _)| file == "geosite.dat")
    })
}

pub(crate) fn expand_geoip_values(
    geodata: &GeodataStore,
    values: Vec<String>,
) -> Result<Vec<String>, String> {
    let mut expanded = Vec::new();
    for value in values {
        let (rule, mut reverse) = cut_reverse_prefix(value.trim());
        if let Some(code) = rule.strip_prefix("geoip:") {
            let (code, code_reverse) = cut_reverse_prefix(code);
            reverse ^= code_reverse;
            if code.trim().is_empty() {
                return Err("xray geoip rule code is required".into());
            }
            let entries = geodata.expand_geoip(code, reverse)?;
            if entries.is_empty() {
                expanded.push(INTERNAL_NEVER_IP_RULE.into());
            } else {
                expanded.extend(entries);
            }
            continue;
        }

        let external = rule
            .strip_prefix("ext:")
            .or_else(|| rule.strip_prefix("ext-ip:"));
        if let Some(reference) = external {
            let (file, code) = reference.split_once(':').ok_or_else(|| {
                "xray external geoip rule syntax error".to_string()
            })?;
            let (code, code_reverse) = cut_reverse_prefix(code);
            reverse ^= code_reverse;
            if file.is_empty() {
                return Err("xray external geoip file is required".into());
            }
            if code.is_empty() {
                return Err("xray external geoip code is required".into());
            }
            let entries = geodata.expand_geoip_file(file, code, reverse)?;
            if entries.is_empty() {
                expanded.push(INTERNAL_NEVER_IP_RULE.into());
            } else {
                expanded.extend(entries);
            }
            continue;
        }

        expanded.push(format!("{}{rule}", if reverse { "!" } else { "" }));
    }
    Ok(expanded)
}

pub(crate) fn expand_geosite_values(
    geodata: &GeodataStore,
    values: Vec<String>,
) -> Result<Vec<String>, String> {
    let mut expanded = Vec::new();
    for value in values {
        let rule = value.trim();
        let (file, reference) =
            if let Some(reference) = rule.strip_prefix("geosite:") {
                ("geosite.dat", reference)
            } else if let Some(reference) = rule
                .strip_prefix("ext:")
                .or_else(|| rule.strip_prefix("ext-domain:"))
                .or_else(|| rule.strip_prefix("ext-site:"))
            {
                reference.split_once(':').ok_or_else(|| {
                    "xray external geosite rule syntax error".to_string()
                })?
            } else {
                expanded.push(value);
                continue;
            };

        if file.is_empty() {
            return Err("xray external geosite file is required".into());
        }
        if reference.ends_with('@') || reference.contains("@@") {
            return Err("xray geosite rule contains an empty attr".into());
        }
        let mut parts = reference.split('@');
        let code = parts.next().unwrap_or_default().trim();
        if code.is_empty() {
            return Err("xray geosite rule code is required".into());
        }
        let attrs = parts
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>();
        let attr_refs = attrs.iter().map(String::as_str).collect::<Vec<_>>();
        let entries = geodata
            .expand_geosite_file(file, code, &attr_refs)?
            .into_iter()
            .filter(|entry| parse_domain_matcher(entry).is_ok())
            .collect::<Vec<_>>();
        if entries.is_empty() {
            expanded.push(INTERNAL_NEVER_DOMAIN_RULE.into());
        } else {
            expanded.extend(entries);
        }
    }
    Ok(expanded)
}

pub(crate) fn parse_domain_matcher(value: &str) -> Result<DomainMatcher, String> {
    if value == INTERNAL_NEVER_DOMAIN_RULE {
        return Ok(DomainMatcher::Never);
    }
    let value = value.trim();
    if let Some(value) = value.strip_prefix("domain:") {
        return normalize_domain_pattern(value).map(DomainMatcher::Domain);
    }
    if let Some(value) = value.strip_prefix("full:") {
        return normalize_domain_pattern(value).map(DomainMatcher::Full);
    }
    if let Some(value) = value.strip_prefix("regexp:") {
        return Regex::new(value)
            .map(DomainMatcher::Regexp)
            .map_err(|error| {
                format!("invalid regexp routing rule {value}: {error}")
            });
    }
    if let Some(value) = value.strip_prefix("dotless:") {
        if value.contains('.') {
            return Err("substr in dotless rule should not contain a dot".into());
        }
        let pattern = if value.is_empty() {
            "^[^.]*$".to_string()
        } else {
            format!("^[^.]*{value}[^.]*$")
        };
        return Regex::new(&pattern)
            .map(DomainMatcher::Regexp)
            .map_err(|error| {
                format!("invalid dotless routing rule {value}: {error}")
            });
    }
    let value = value.strip_prefix("keyword:").unwrap_or(value);
    normalize_domain_pattern(value).map(DomainMatcher::Plain)
}

fn normalize_domain_pattern(value: &str) -> Result<String, String> {
    let value = if value.is_ascii() {
        value.to_string()
    } else {
        idna::domain_to_ascii(value).map_err(|error| {
            format!("invalid internationalized routing domain {value}: {error}")
        })?
    };
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return Err(format!(
            "routing domain pattern does not conform to LDH subset: {value}"
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn parse_cidr_matcher(value: &str) -> Result<CidrMatcher, String> {
    let value = value.trim();
    let Some((ip, prefix)) = value
        .split_once('/')
        .map(|(ip, prefix)| (ip, Some(prefix)))
        .or(Some((value, None)))
    else {
        return Err("invalid cidr rule".into());
    };
    let addr =
        IpAddr::from_str(ip).map_err(|err| format!("invalid ip {ip}: {err}"))?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let prefix = match prefix {
        Some(prefix) => prefix
            .parse::<u8>()
            .map_err(|err| format!("invalid cidr prefix {prefix}: {err}"))?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return Err(format!("cidr prefix {prefix} exceeds {max_prefix}"));
    }
    Ok(CidrMatcher { addr, prefix })
}

fn decode_ip(input: &[u8]) -> Option<IpAddr> {
    match input {
        [a, b, c, d] => Some(IpAddr::from([*a, *b, *c, *d])),
        [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] => Some(IpAddr::from([
            *a, *b, *c, *d, *e, *f, *g, *h, *i, *j, *k, *l, *m, *n, *o, *p,
        ])),
        _ => None,
    }
}

impl CidrMatcher {
    fn matches(&self, input: IpAddr) -> bool {
        match (self.addr, input) {
            (IpAddr::V4(expected), IpAddr::V4(actual)) => {
                prefix_match(&expected.octets(), &actual.octets(), self.prefix)
            }
            (IpAddr::V6(expected), IpAddr::V6(actual)) => {
                prefix_match(&expected.octets(), &actual.octets(), self.prefix)
            }
            _ => false,
        }
    }
}

fn prefix_match(expected: &[u8], actual: &[u8], prefix: u8) -> bool {
    let full_bytes = (prefix / 8) as usize;
    let remaining_bits = prefix % 8;
    if expected[..full_bytes] != actual[..full_bytes] {
        return false;
    }
    if remaining_bits == 0 {
        return true;
    }
    let mask = u8::MAX << (8 - remaining_bits);
    (expected[full_bytes] & mask) == (actual[full_bytes] & mask)
}

pub(crate) fn matches_domains(matchers: &[DomainMatcher], domain: &str) -> bool {
    if matchers.is_empty() {
        return true;
    }
    if domain.is_empty() {
        return false;
    }
    let domain = domain.to_ascii_lowercase();
    matchers.iter().any(|matcher| match matcher {
        DomainMatcher::Never => false,
        DomainMatcher::Plain(value) => domain.contains(value),
        DomainMatcher::Domain(value) => {
            domain == *value || domain.ends_with(&format!(".{value}"))
        }
        DomainMatcher::Full(value) => domain == *value,
        DomainMatcher::Regexp(value) => value.is_match(&domain),
    })
}
