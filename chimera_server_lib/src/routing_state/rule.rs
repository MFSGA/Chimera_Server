#[cfg(feature = "monitoring")]
use crate::routing_webhook::RoutingWebhook;
use std::collections::HashMap;
#[cfg(feature = "monitoring")]
use std::sync::Arc;

use regex::Regex;

use crate::{
    config::rule::{NetworkListConfig, PortRangeConfig, RuleConfig},
    routing_matcher::{
        DomainMatcher, IpMatcher, matches_domains, parse_domain_matcher,
    },
};

use super::RoutingInput;

#[derive(Debug, Clone)]
pub(super) enum RuleTarget {
    Outbound(String),
    Balancer(String),
}

#[derive(Debug, Clone)]
pub(super) struct CompiledRule {
    attrs: AttributeMatcher,
    inbound_tags: Vec<String>,
    local_ips: IpMatcher,
    local_ports: Vec<PortRangeConfig>,
    networks: Vec<String>,
    pub(super) processes: ProcessMatcher,
    protocols: ProtocolMatcher,
    pub(super) rule_tag: String,
    source_ips: IpMatcher,
    source_ports: Vec<PortRangeConfig>,
    pub(super) target: RuleTarget,
    target_domains: Vec<DomainMatcher>,
    pub(super) target_ips: IpMatcher,
    target_ports: Vec<PortRangeConfig>,
    users: UserMatcher,
    vless_routes: Vec<PortRangeConfig>,
    #[cfg(feature = "monitoring")]
    pub(super) webhook: Option<Arc<RoutingWebhook>>,
}

#[derive(Debug, Clone, Default)]
struct ProtocolMatcher {
    pub(super) configured: bool,
    prefixes: Vec<String>,
}

impl ProtocolMatcher {
    fn from_xray_values(values: Vec<String>) -> Self {
        Self {
            configured: !values.is_empty(),
            prefixes: values
                .into_iter()
                .filter(|value| !value.is_empty())
                .collect(),
        }
    }

    fn matches(&self, protocol: &str) -> bool {
        if !self.configured {
            return true;
        }
        !protocol.is_empty()
            && self
                .prefixes
                .iter()
                .any(|prefix| protocol.starts_with(prefix))
    }
}

#[derive(Debug, Clone, Default)]
struct AttributeMatcher {
    pub(super) configured: bool,
    patterns: HashMap<String, Regex>,
}

impl AttributeMatcher {
    fn from_xray_values(values: HashMap<String, String>) -> Result<Self, String> {
        let configured = !values.is_empty();
        let mut patterns = HashMap::new();
        for (key, value) in values {
            let pattern = Regex::new(&value).map_err(|error| {
                format!("invalid routing attribute regexp {key}={value}: {error}")
            })?;
            patterns.insert(key.to_ascii_lowercase(), pattern);
        }
        Ok(Self {
            configured,
            patterns,
        })
    }

    fn matches(&self, attributes: &HashMap<String, String>) -> bool {
        if !self.configured {
            return true;
        }
        if attributes.is_empty() {
            return false;
        }
        let normalized = attributes
            .iter()
            .map(|(key, value)| (key.to_ascii_lowercase(), value))
            .collect::<HashMap<_, _>>();
        self.patterns.iter().all(|(key, pattern)| {
            normalized
                .get(key)
                .is_some_and(|value| pattern.is_match(value))
        })
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct ProcessMatcher {
    pub(super) configured: bool,
    match_self: bool,
    names: Vec<String>,
    paths: Vec<String>,
    folders: Vec<String>,
}

impl ProcessMatcher {
    fn from_xray_values(values: Vec<String>) -> Self {
        let configured = !values.is_empty();
        let mut matcher = Self {
            configured,
            ..Self::default()
        };
        for value in values {
            if value == "self/" {
                matcher.match_self = true;
                continue;
            }
            let value = if value == "xray/" {
                std::env::current_exe()
                    .ok()
                    .and_then(|path| path.to_str().map(ToOwned::to_owned))
                    .unwrap_or_default()
            } else {
                value
            };
            if value.is_empty() {
                continue;
            }
            let value = value.replace('\\', "/");
            if value.ends_with('/') {
                matcher.folders.push(value);
            } else if value.contains('/') {
                matcher.paths.push(value);
            } else {
                matcher
                    .names
                    .push(value.strip_suffix(".exe").unwrap_or(&value).to_string());
            }
        }
        matcher
    }

    fn matches(&self, input: &RoutingInput) -> bool {
        if !self.configured {
            return true;
        }
        if self.match_self && input.process_id == std::process::id() {
            return true;
        }
        let process_name = input
            .process_name
            .strip_suffix(".exe")
            .unwrap_or(&input.process_name);
        if !process_name.is_empty()
            && self.names.iter().any(|name| name == process_name)
        {
            return true;
        }
        let process_path = input.process_path.replace('\\', "/");
        if process_path.is_empty() {
            return false;
        }
        self.paths.iter().any(|path| path == &process_path)
            || self
                .folders
                .iter()
                .any(|folder| process_path.starts_with(folder))
    }
}

#[derive(Debug, Clone, Default)]
struct UserMatcher {
    pub(super) configured: bool,
    exact: Vec<String>,
    regexp: Vec<Regex>,
}

impl UserMatcher {
    fn from_xray_values(values: Vec<String>) -> Self {
        let configured = !values.is_empty();
        let mut exact = Vec::new();
        let mut regexp = Vec::new();
        for value in values {
            if value.is_empty() {
                continue;
            }
            if let Some(pattern) = value.strip_prefix("regexp:") {
                if let Ok(pattern) = Regex::new(pattern) {
                    regexp.push(pattern);
                }
            } else {
                exact.push(value);
            }
        }
        Self {
            configured,
            exact,
            regexp,
        }
    }

    fn matches(&self, user: &str) -> bool {
        if !self.configured {
            return true;
        }
        if user.is_empty() {
            return false;
        }
        self.exact.iter().any(|value| value == user)
            || self.regexp.iter().any(|value| value.is_match(user))
    }
}

impl TryFrom<RuleConfig> for CompiledRule {
    type Error = String;

    fn try_from(rule: RuleConfig) -> Result<Self, Self::Error> {
        #[cfg(not(feature = "monitoring"))]
        if rule.webhook.is_some() {
            return Err(
                "routing rule webhook requires the \"monitoring\" feature".into()
            );
        }
        if !rule_has_effective_fields(&rule) {
            return Err("routing rule has no effective fields".into());
        }

        let outbound_tag = rule.outbound_tag.filter(|tag| !tag.trim().is_empty());
        let balancer_tag = rule.balancer_tag.filter(|tag| !tag.trim().is_empty());
        let target = if let Some(outbound_tag) = outbound_tag {
            RuleTarget::Outbound(outbound_tag)
        } else if let Some(balancer_tag) = balancer_tag {
            RuleTarget::Balancer(balancer_tag)
        } else {
            return Err(
                "neither outboundTag nor balancerTag is specified in routing rule"
                    .into(),
            );
        };

        let mut target_domains = Vec::new();
        for value in rule.domain {
            target_domains.push(parse_domain_matcher(&value)?);
        }

        let target_ips = IpMatcher::from_xray_values(rule.ip)?;
        let source_ips = IpMatcher::from_xray_values(rule.source_ip)?;
        let local_ips = IpMatcher::from_xray_values(rule.local_ip)?;

        Ok(Self {
            attrs: AttributeMatcher::from_xray_values(rule.attrs)?,
            inbound_tags: rule.inbound_tag,
            local_ips,
            local_ports: rule.local_port.0,
            networks: normalize_networks(rule.network),
            processes: ProcessMatcher::from_xray_values(rule.process),
            protocols: ProtocolMatcher::from_xray_values(rule.protocol),
            rule_tag: rule.rule_tag.unwrap_or_default(),
            source_ips,
            source_ports: rule.source_port.0,
            target,
            target_domains,
            target_ips,
            target_ports: rule.port.0,
            users: UserMatcher::from_xray_values(rule.user),
            vless_routes: rule.vless_route.0,
            #[cfg(feature = "monitoring")]
            webhook: rule
                .webhook
                .map(RoutingWebhook::from_config)
                .transpose()?
                .flatten(),
        })
    }
}

impl CompiledRule {
    #[allow(dead_code)] // The dispatcher uses the staged match methods below.
    fn matches(&self, input: &RoutingInput) -> bool {
        self.matches_with_target_ips(input, &input.target_ips)
    }

    pub(super) fn matches_before_target_ip(&self, input: &RoutingInput) -> bool {
        matches_string_list(&self.inbound_tags, &input.inbound_tag)
            && matches_networks(&self.networks, input.network)
            && self.protocols.matches(&input.protocol)
            && matches_ports(&self.target_ports, input.target_port)
            && matches_ports(&self.source_ports, input.source_port)
            && matches_ports(&self.local_ports, input.local_port)
            && matches_ports(&self.vless_routes, input.vless_route)
            && self.users.matches(&input.user)
            && self.attrs.matches(&input.attributes)
    }

    pub(super) fn matches_before_process(&self, input: &RoutingInput) -> bool {
        self.matches_before_target_ip(input)
            && self.target_ips.matches(&input.target_ips)
            && self.source_ips.matches(&input.source_ips)
            && self.local_ips.matches(&input.local_ips)
            && matches_domains(&self.target_domains, &input.target_domain)
    }

    pub(super) fn matches_with_target_ips(
        &self,
        input: &RoutingInput,
        target_ips: &[Vec<u8>],
    ) -> bool {
        matches_string_list(&self.inbound_tags, &input.inbound_tag)
            && matches_networks(&self.networks, input.network)
            && self.protocols.matches(&input.protocol)
            && matches_ports(&self.target_ports, input.target_port)
            && matches_ports(&self.source_ports, input.source_port)
            && matches_ports(&self.local_ports, input.local_port)
            && matches_ports(&self.vless_routes, input.vless_route)
            && self.users.matches(&input.user)
            && self.attrs.matches(&input.attributes)
            && self.target_ips.matches(target_ips)
            && self.source_ips.matches(&input.source_ips)
            && self.local_ips.matches(&input.local_ips)
            && matches_domains(&self.target_domains, &input.target_domain)
            && self.processes.matches(input)
    }
}

pub(super) fn normalize_rule_aliases(mut rule: RuleConfig) -> RuleConfig {
    if !rule.domains.is_empty() {
        rule.domain = std::mem::take(&mut rule.domains);
    }
    if rule.source_ip.is_empty() {
        rule.source_ip = std::mem::take(&mut rule.source);
    } else {
        rule.source.clear();
    }
    rule
}

fn rule_has_effective_fields(rule: &RuleConfig) -> bool {
    !rule.inbound_tag.is_empty()
        || !rule.domain.is_empty()
        || !rule.ip.is_empty()
        || !rule.port.0.is_empty()
        || !rule.network.0.is_empty()
        || !rule.source_ip.is_empty()
        || !rule.source_port.0.is_empty()
        || !rule.user.is_empty()
        || !rule.vless_route.0.is_empty()
        || !rule.protocol.is_empty()
        || !rule.attrs.is_empty()
        || !rule.local_ip.is_empty()
        || !rule.local_port.0.is_empty()
        || !rule.process.is_empty()
}

fn normalize_networks(networks: NetworkListConfig) -> Vec<String> {
    networks
        .0
        .into_iter()
        .map(|network| network.trim().to_ascii_lowercase())
        .filter(|network| !network.is_empty())
        .collect()
}

fn matches_string_list(values: &[String], input: &str) -> bool {
    values.is_empty()
        || (!input.is_empty() && values.iter().any(|value| value == input))
}

fn matches_networks(networks: &[String], input: i32) -> bool {
    if networks.is_empty() {
        return true;
    }
    let network = match input {
        2 => "tcp",
        3 => "udp",
        4 => "unix",
        _ => return false,
    };
    networks.iter().any(|value| value == network)
}

fn matches_ports(ranges: &[PortRangeConfig], port: u32) -> bool {
    let port = port as u16;
    ranges.is_empty()
        || ranges
            .iter()
            .any(|range| port >= range.from && port <= range.to)
}
