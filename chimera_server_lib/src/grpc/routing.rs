use std::{collections::HashMap, net::IpAddr, sync::Arc};

use prost::Message;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::{
    address::{Address, NetLocation},
    config::rule::{
        BalancerConfig, NetworkListConfig, PortListConfig, PortRangeConfig,
        RuleConfig, WebhookRuleConfig,
    },
    outbound::USER_DOMAIN_ACCESS_BLACKHOLE_TAG,
    resolver::Resolver,
    routing_state::{RouteMatch, RoutingEvent, RoutingInput},
    runtime::RuntimeState,
    user_domain::UserDomainAccessAuditContext,
};

use super::proto;

const ERR_NOT_ENOUGH_INFO: &str =
    "common: not enough information for making a decision";
const TYPE_ROUTER_CONFIG: &str = "xray.app.router.Config";
const TYPE_ROUTER_CONFIG_V2RAY: &str = "v2ray.core.app.router.Config";

#[derive(Clone)]
pub(super) struct RoutingServiceImpl {
    runtime: RuntimeState,
    resolver: Arc<dyn Resolver>,
}

#[derive(Clone, PartialEq, Message)]
struct RouterConfigPayload {
    #[prost(enumeration = "RouterDomainStrategyPayload", tag = "1")]
    domain_strategy: i32,
    #[prost(message, repeated, tag = "2")]
    rule: Vec<RoutingRulePayload>,
    #[prost(message, repeated, tag = "3")]
    balancing_rule: Vec<BalancingRulePayload>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ::prost::Enumeration)]
#[repr(i32)]
enum RouterDomainStrategyPayload {
    AsIs = 0,
    IpIfNonMatch = 2,
    IpOnDemand = 3,
}

#[derive(Clone, PartialEq, Message)]
struct RoutingRulePayload {
    #[prost(oneof = "routing_rule_payload::TargetTag", tags = "1, 12")]
    target_tag: Option<routing_rule_payload::TargetTag>,
    #[prost(string, tag = "19")]
    rule_tag: String,
    #[prost(message, repeated, tag = "2")]
    domain: Vec<DomainPayload>,
    #[prost(message, repeated, tag = "10")]
    ip: Vec<IpRulePayload>,
    #[prost(message, optional, tag = "14")]
    port_list: Option<PortListPayload>,
    #[prost(
        enumeration = "proto::xray::common::net::Network",
        repeated,
        tag = "13"
    )]
    networks: Vec<i32>,
    #[prost(message, repeated, tag = "11")]
    source_ip: Vec<IpRulePayload>,
    #[prost(message, optional, tag = "16")]
    source_port_list: Option<PortListPayload>,
    #[prost(string, repeated, tag = "7")]
    user_email: Vec<String>,
    #[prost(string, repeated, tag = "8")]
    inbound_tag: Vec<String>,
    #[prost(string, repeated, tag = "9")]
    protocol: Vec<String>,
    #[prost(map = "string, string", tag = "15")]
    attributes: HashMap<String, String>,
    #[prost(message, repeated, tag = "17")]
    local_ip: Vec<IpRulePayload>,
    #[prost(message, optional, tag = "18")]
    local_port_list: Option<PortListPayload>,
    #[prost(message, optional, tag = "20")]
    vless_route_list: Option<PortListPayload>,
    #[prost(string, repeated, tag = "21")]
    process: Vec<String>,
    #[prost(message, optional, tag = "22")]
    webhook: Option<WebhookConfigPayload>,
}

mod routing_rule_payload {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum TargetTag {
        #[prost(string, tag = "1")]
        Tag(String),
        #[prost(string, tag = "12")]
        BalancingTag(String),
    }
}

#[derive(Clone, PartialEq, Message)]
struct DomainPayload {
    #[prost(enumeration = "DomainTypePayload", tag = "1")]
    r#type: i32,
    #[prost(string, tag = "2")]
    value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ::prost::Enumeration)]
#[repr(i32)]
enum DomainTypePayload {
    Plain = 0,
    Regex = 1,
    Domain = 2,
    Full = 3,
}

#[derive(Clone, PartialEq, Message)]
struct IpRulePayload {
    #[prost(oneof = "ip_rule_payload::Value", tags = "1, 2")]
    value: Option<ip_rule_payload::Value>,
}

mod ip_rule_payload {
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Value {
        #[prost(message, tag = "1")]
        GeoIp(super::GeoIpRulePayload),
        #[prost(message, tag = "2")]
        Custom(super::CidrRulePayload),
    }
}

#[derive(Clone, PartialEq, Message)]
struct GeoIpRulePayload {
    #[prost(string, tag = "1")]
    file: String,
    #[prost(string, tag = "2")]
    code: String,
    #[prost(bool, tag = "3")]
    reverse_match: bool,
}

#[derive(Clone, PartialEq, Message)]
struct CidrRulePayload {
    #[prost(message, optional, tag = "1")]
    cidr: Option<CidrPayload>,
    #[prost(bool, tag = "2")]
    reverse_match: bool,
}

#[derive(Clone, PartialEq, Message)]
struct CidrPayload {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

#[derive(Clone, PartialEq, Message)]
struct PortListPayload {
    #[prost(message, repeated, tag = "1")]
    range: Vec<PortRangePayload>,
}

#[derive(Clone, PartialEq, Message)]
struct PortRangePayload {
    #[prost(uint32, tag = "1")]
    from: u32,
    #[prost(uint32, tag = "2")]
    to: u32,
}

#[derive(Clone, PartialEq, Message)]
struct WebhookConfigPayload {
    #[prost(string, tag = "1")]
    url: String,
    #[prost(uint32, tag = "2")]
    deduplication: u32,
    #[prost(map = "string, string", tag = "3")]
    headers: HashMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
struct BalancingRulePayload {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, repeated, tag = "2")]
    outbound_selector: Vec<String>,
    #[prost(string, tag = "3")]
    strategy: String,
    #[prost(message, optional, tag = "4")]
    strategy_settings: Option<proto::xray::common::serial::TypedMessage>,
    #[prost(string, tag = "5")]
    fallback_tag: String,
}

#[derive(Clone, PartialEq, Message)]
struct StrategyWeightPayload {
    #[prost(bool, tag = "1")]
    regexp: bool,
    #[prost(string, tag = "2")]
    r#match: String,
    #[prost(float, tag = "3")]
    value: f32,
}

#[derive(Clone, PartialEq, Message)]
struct StrategyLeastLoadConfigPayload {
    #[prost(message, repeated, tag = "2")]
    costs: Vec<StrategyWeightPayload>,
    #[prost(int64, repeated, tag = "3")]
    baselines: Vec<i64>,
    #[prost(int32, tag = "4")]
    expected: i32,
    #[prost(int64, tag = "5")]
    max_rtt: i64,
    #[prost(float, tag = "6")]
    tolerance: f32,
}

impl RoutingServiceImpl {
    fn new(runtime: RuntimeState) -> Self {
        let resolver = runtime.data_plane().resolver();
        Self { runtime, resolver }
    }

    #[cfg(test)]
    fn with_resolver(runtime: RuntimeState, resolver: Arc<dyn Resolver>) -> Self {
        Self { runtime, resolver }
    }

    fn parse_typed_message_type(
        typed_message: &proto::xray::common::serial::TypedMessage,
    ) -> &str {
        typed_message.r#type.trim_start_matches('.')
    }

    fn decode_router_config(
        &self,
        typed_message: &proto::xray::common::serial::TypedMessage,
    ) -> Result<RouterConfigPayload, Status> {
        let message_type = Self::parse_typed_message_type(typed_message);
        if ![TYPE_ROUTER_CONFIG, TYPE_ROUTER_CONFIG_V2RAY].contains(&message_type) {
            return Err(Status::invalid_argument(format!(
                "unsupported routing rule config type: {message_type}"
            )));
        }
        RouterConfigPayload::decode(typed_message.value.as_slice()).map_err(|err| {
            Status::invalid_argument(format!(
                "invalid routing rule config payload: {err}"
            ))
        })
    }

    async fn resolve_route(
        &self,
        context: &proto::xray::app::router::command::RoutingContext,
    ) -> Result<(RoutingInput, RouteMatch), Status> {
        let mut input = routing_input_from_context(context);
        let target_summary = routing_target_summary(&input);
        let network_name = routing_network_name(input.network);
        let audit_context = UserDomainAccessAuditContext {
            inbound_tag: &input.inbound_tag,
            protocol: &input.protocol,
            network: &network_name,
            target: &target_summary,
            routing_user: &input.user,
        };
        if !self.runtime.allows_user_domain_access_with_context(
            &input.user,
            &input.target_domain,
            audit_context,
        ) {
            return Ok((
                input,
                RouteMatch {
                    outbound_tag: USER_DOMAIN_ACCESS_BLACKHOLE_TAG.to_string(),
                    outbound_group_tags: Vec::new(),
                    rule_tag: String::new(),
                    resolution_error: None,
                },
            ));
        }
        let routing = self.runtime.routing();
        if routing.domain_strategy()
            == crate::routing_state::DomainStrategy::IpOnDemand
            && routing.needs_target_ip_resolution(&input)
        {
            self.resolve_target_ips(&mut input).await?;
        }
        #[cfg(feature = "process-routing")]
        if routing.requires_process_lookup() {
            crate::routing_process::enrich_routing_input(&mut input).await;
        }
        let outbounds = self.runtime.outbounds();
        let overrides = self.runtime.balancer_overrides();
        let mut route = routing.route(&input, &outbounds, &overrides);
        if route.is_none()
            && routing.domain_strategy()
                == crate::routing_state::DomainStrategy::IpIfNonMatch
            && !input.target_domain.is_empty()
            && !input.target_ips_are_resolved
        {
            self.resolve_target_ips(&mut input).await?;
            #[cfg(feature = "process-routing")]
            if routing.requires_process_lookup() {
                crate::routing_process::enrich_routing_input(&mut input).await;
            }
            route = routing.route(&input, &outbounds, &overrides);
        }
        let Some(route) = route else {
            return Err(Status::unknown(ERR_NOT_ENOUGH_INFO));
        };
        if let Some(error) = route.resolution_error.as_ref() {
            return Err(Status::unknown(error.clone()));
        }
        Ok((input, route))
    }

    async fn resolve_target_ips(
        &self,
        input: &mut RoutingInput,
    ) -> Result<(), Status> {
        if input.target_domain.is_empty() {
            return Ok(());
        }
        let location = NetLocation::new(
            Address::Hostname(input.target_domain.clone()),
            input.target_port as u16,
        );
        let addresses =
            self.resolver
                .resolve_location(&location)
                .await
                .map_err(|error| {
                    self.runtime.data_plane().record_user_domain_dns_failure();
                    Status::unknown(format!("routing DNS lookup failed: {error}"))
                })?;
        if addresses.is_empty() {
            self.runtime.data_plane().record_user_domain_dns_failure();
            return Err(Status::unknown(format!(
                "routing DNS lookup returned no addresses for {}",
                input.target_domain
            )));
        }
        input.target_ips = addresses
            .into_iter()
            .map(|address| match address.ip() {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            })
            .collect();
        input.target_ips_are_resolved = true;
        Ok(())
    }

    fn principle_targets(&self, balancer_tag: &str) -> Result<Vec<String>, Status> {
        let routing = self.runtime.routing();
        if !routing.has_balancer(balancer_tag) {
            return Err(Status::not_found(format!(
                "routing balancer {balancer_tag} not found"
            )));
        }
        let outbounds = self.runtime.outbounds();
        Ok(routing.balancer_principle_targets(balancer_tag, &outbounds))
    }
}

fn routing_input_from_context(
    context: &proto::xray::app::router::command::RoutingContext,
) -> RoutingInput {
    RoutingInput {
        inbound_tag: context.inbound_tag.clone(),
        network: context.network,
        source_ips: context.source_i_ps.clone(),
        target_ips: context.target_i_ps.clone(),
        // TestRoute receives the candidate IPs from its caller. Preserve the
        // command API's existing meaning: these are already available for
        // routing and must not be mistaken for an inbound literal IP that
        // still needs route-only domain resolution.
        target_ips_are_resolved: !context.target_i_ps.is_empty(),
        source_port: context.source_port,
        target_port: context.target_port,
        target_domain: context.target_domain.clone(),
        protocol: context.protocol.clone(),
        user: context.user.clone(),
        #[cfg(feature = "process-routing")]
        process_id: 0,
        #[cfg(feature = "process-routing")]
        process_name: String::new(),
        #[cfg(feature = "process-routing")]
        process_path: String::new(),
        attributes: context.attributes.clone(),
        local_ips: context.local_i_ps.clone(),
        local_port: context.local_port,
        vless_route: context.vless_route,
    }
}

fn routing_target_summary(input: &RoutingInput) -> String {
    let target = if input.target_domain.is_empty() {
        input
            .target_ips
            .first()
            .and_then(|bytes| decode_target_ip(bytes))
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    } else {
        input.target_domain.clone()
    };
    format!("{target}:{}", input.target_port)
}

fn decode_target_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => None,
    }
}

fn routing_network_name(network: i32) -> String {
    proto::xray::common::net::Network::try_from(network)
        .map(|network| network.as_str_name().to_ascii_lowercase())
        .unwrap_or_else(|_| format!("unknown({network})"))
}

fn routing_event_to_context(
    event: RoutingEvent,
) -> proto::xray::app::router::command::RoutingContext {
    proto::xray::app::router::command::RoutingContext {
        inbound_tag: event.input.inbound_tag,
        network: event.input.network,
        source_i_ps: event.input.source_ips,
        target_i_ps: event.input.target_ips,
        source_port: event.input.source_port,
        target_port: event.input.target_port,
        target_domain: event.input.target_domain,
        protocol: event.input.protocol,
        user: event.input.user,
        attributes: event.input.attributes,
        outbound_group_tags: event.route.outbound_group_tags,
        outbound_tag: event.route.outbound_tag,
        local_i_ps: event.input.local_ips,
        local_port: event.input.local_port,
        vless_route: event.input.vless_route,
    }
}

fn selector_enabled(selectors: &[String], field: &str) -> bool {
    selectors.iter().any(|selector| {
        field
            .to_ascii_lowercase()
            .starts_with(&selector.to_ascii_lowercase())
    })
}

fn filter_routing_context(
    context: proto::xray::app::router::command::RoutingContext,
    selectors: &[String],
) -> proto::xray::app::router::command::RoutingContext {
    if selectors.is_empty() {
        return context;
    }

    let mut filtered = proto::xray::app::router::command::RoutingContext::default();

    if selector_enabled(selectors, "inbound") {
        filtered.inbound_tag = context.inbound_tag;
    }
    if selector_enabled(selectors, "network") {
        filtered.network = context.network;
    }
    if selector_enabled(selectors, "ip_source") {
        filtered.source_i_ps = context.source_i_ps;
    }
    if selector_enabled(selectors, "ip_target") {
        filtered.target_i_ps = context.target_i_ps;
    }
    if selector_enabled(selectors, "ip_local") {
        filtered.local_i_ps = context.local_i_ps;
    }
    if selector_enabled(selectors, "port_source") {
        filtered.source_port = context.source_port;
    }
    if selector_enabled(selectors, "port_target") {
        filtered.target_port = context.target_port;
    }
    if selector_enabled(selectors, "port_local") {
        filtered.local_port = context.local_port;
    }
    if selector_enabled(selectors, "domain") {
        filtered.target_domain = context.target_domain;
    }
    if selector_enabled(selectors, "protocol") {
        filtered.protocol = context.protocol;
    }
    if selector_enabled(selectors, "user") {
        filtered.user = context.user;
    }
    if selector_enabled(selectors, "attributes") {
        filtered.attributes = context.attributes;
    }
    if selector_enabled(selectors, "outbound_group") {
        filtered.outbound_group_tags = context.outbound_group_tags;
    }
    if selector_enabled(selectors, "outbound") {
        filtered.outbound_tag = context.outbound_tag;
    }

    filtered
}

fn convert_router_config(
    config: RouterConfigPayload,
) -> Result<(Vec<RuleConfig>, Vec<BalancerConfig>), Status> {
    // Xray's RoutingService.AddRule calls Router.ReloadRules(), which replaces
    // rules/balancers but intentionally leaves the Router's initialized
    // domainStrategy unchanged. The protobuf field is therefore ignored here.
    let rules = config
        .rule
        .into_iter()
        .map(convert_rule_payload)
        .collect::<Result<Vec<_>, _>>()?;
    let balancers = config
        .balancing_rule
        .into_iter()
        .map(convert_balancer_payload)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rules, balancers))
}

fn convert_balancer_payload(
    balancer: BalancingRulePayload,
) -> Result<BalancerConfig, Status> {
    let strategy_kind = balancer.strategy.trim().to_ascii_lowercase();
    let settings = match strategy_kind.as_str() {
        "" | "random" | "roundrobin" | "leastping" => None,
        "leastload" => balancer
            .strategy_settings
            .map(convert_least_load_settings)
            .transpose()?,
        other => {
            return Err(Status::invalid_argument(format!(
                "unsupported routing balancer strategy: {other}"
            )));
        }
    };
    Ok(BalancerConfig {
        tag: balancer.tag,
        outbound_selector: balancer.outbound_selector,
        strategy: crate::config::rule::BalancerStrategyConfig {
            kind: if strategy_kind.is_empty() {
                "random".into()
            } else {
                strategy_kind
            },
            settings,
        },
        fallback_tag: (!balancer.fallback_tag.is_empty())
            .then_some(balancer.fallback_tag),
    })
}

fn convert_least_load_settings(
    settings: proto::xray::common::serial::TypedMessage,
) -> Result<serde_json::Value, Status> {
    let message_type = settings.r#type.trim_start_matches('.');
    if !message_type.is_empty() && !message_type.ends_with("StrategyLeastLoadConfig")
    {
        return Err(Status::invalid_argument(format!(
            "unsupported leastLoad strategy settings type: {message_type}"
        )));
    }
    let settings = StrategyLeastLoadConfigPayload::decode(settings.value.as_slice())
        .map_err(|error| {
            Status::invalid_argument(format!(
                "invalid leastLoad strategy settings payload: {error}"
            ))
        })?;
    Ok(serde_json::json!({
        "costs": settings.costs.into_iter().map(|cost| serde_json::json!({
            "regexp": cost.regexp,
            "match": cost.r#match,
            "value": cost.value,
        })).collect::<Vec<_>>(),
        "baselines": settings.baselines.into_iter().map(|value| format!("{value}ns")).collect::<Vec<_>>(),
        "expected": settings.expected.max(0),
        "maxRTT": format!("{}ns", settings.max_rtt.max(0)),
        "tolerance": settings.tolerance.clamp(0.0, 1.0),
    }))
}

fn convert_rule_payload(rule: RoutingRulePayload) -> Result<RuleConfig, Status> {
    // Reject before with_routing_mut acquires the update lock and publishes.
    crate::routing_state::validate_process_condition(&rule.process)
        .map_err(Status::invalid_argument)?;
    let (outbound_tag, balancer_tag) = match rule.target_tag {
        Some(routing_rule_payload::TargetTag::Tag(tag)) => (Some(tag), None),
        Some(routing_rule_payload::TargetTag::BalancingTag(tag)) => {
            (None, Some(tag))
        }
        None => {
            return Err(Status::invalid_argument(
                "routing rule target tag is required",
            ));
        }
    };

    Ok(RuleConfig {
        rule_tag: (!rule.rule_tag.is_empty()).then_some(rule.rule_tag),
        inbound_tag: rule.inbound_tag,
        outbound_tag,
        balancer_tag,
        domain: rule
            .domain
            .into_iter()
            .map(convert_domain_payload)
            .collect::<Result<Vec<_>, _>>()?,
        domains: Vec::new(),
        ip: convert_ip_rule_payloads(rule.ip)?,
        source_ip: convert_ip_rule_payloads(rule.source_ip)?,
        source: Vec::new(),
        port: convert_port_list(rule.port_list),
        network: NetworkListConfig(
            rule.networks
                .into_iter()
                .filter_map(|network| {
                    proto::xray::common::net::Network::try_from(network).ok()
                })
                .map(|network| network.as_str_name().to_ascii_lowercase())
                .collect(),
        ),
        source_port: convert_port_list(rule.source_port_list),
        user: rule.user_email,
        // Xray's NewPortMatcher preserves presence and narrows each
        // protobuf uint32 to net.Port, even for a range with no matches.
        vless_route: rule.vless_route_list.map(|list| {
            PortListConfig(
                list.range
                    .into_iter()
                    .map(|r| PortRangeConfig {
                        from: r.from as u16,
                        to: r.to as u16,
                    })
                    .collect(),
            )
        }),
        protocol: rule.protocol,
        attrs: rule.attributes,
        local_ip: convert_ip_rule_payloads(rule.local_ip)?,
        local_port: convert_port_list(rule.local_port_list),
        process: rule.process,
        webhook: rule.webhook.and_then(|webhook| {
            (!webhook.url.is_empty()).then_some(WebhookRuleConfig {
                url: webhook.url,
                deduplication: webhook.deduplication,
                headers: webhook.headers,
            })
        }),
    })
}

fn convert_domain_payload(domain: DomainPayload) -> Result<String, Status> {
    let value = domain.value;
    let Ok(domain_type) = DomainTypePayload::try_from(domain.r#type) else {
        return Err(Status::invalid_argument("unsupported routing domain type"));
    };
    Ok(match domain_type {
        DomainTypePayload::Plain => value,
        DomainTypePayload::Regex => format!("regexp:{value}"),
        DomainTypePayload::Domain => format!("domain:{value}"),
        DomainTypePayload::Full => format!("full:{value}"),
    })
}

fn convert_ip_rule_payloads(
    entries: Vec<IpRulePayload>,
) -> Result<Vec<String>, Status> {
    let mut values = Vec::new();
    for entry in entries {
        match entry.value {
            Some(ip_rule_payload::Value::GeoIp(rule)) => {
                if !rule.file.is_empty() {
                    return Err(Status::invalid_argument(
                        "custom routing GeoIP files are not supported",
                    ));
                }
                if rule.code.is_empty() {
                    return Err(Status::invalid_argument(
                        "routing GeoIP code is required",
                    ));
                }
                values.push(format!(
                    "geoip:{}{}",
                    if rule.reverse_match { "!" } else { "" },
                    rule.code
                ));
            }
            Some(ip_rule_payload::Value::Custom(rule)) => {
                let cidr = rule.cidr.ok_or_else(|| {
                    Status::invalid_argument("routing CIDR value is required")
                })?;
                let (ip, max_prefix) = match cidr.ip.as_slice() {
                    [a, b, c, d] => (format!("{a}.{b}.{c}.{d}"), 32),
                    bytes if bytes.len() == 16 => (
                        std::net::Ipv6Addr::from(
                            <[u8; 16]>::try_from(bytes).map_err(|_| {
                                Status::invalid_argument(
                                    "routing CIDR IP must be 4 or 16 bytes",
                                )
                            })?,
                        )
                        .to_string(),
                        128,
                    ),
                    _ => {
                        return Err(Status::invalid_argument(
                            "routing CIDR IP must be 4 or 16 bytes",
                        ));
                    }
                };
                if cidr.prefix > max_prefix {
                    return Err(Status::invalid_argument(
                        "routing CIDR prefix is out of range",
                    ));
                }
                values.push(format!(
                    "{}{ip}/{}",
                    if rule.reverse_match { "!" } else { "" },
                    cidr.prefix
                ));
            }
            None => {
                return Err(Status::invalid_argument(
                    "routing IP rule value is required",
                ));
            }
        }
    }
    Ok(values)
}

fn convert_port_list(port_list: Option<PortListPayload>) -> PortListConfig {
    PortListConfig(
        port_list
            .map(|port_list| {
                port_list
                    .range
                    .into_iter()
                    .map(|range| PortRangeConfig {
                        from: range.from.min(u16::MAX as u32) as u16,
                        to: range.to.min(u16::MAX as u32) as u16,
                    })
                    .collect()
            })
            .unwrap_or_default(),
    )
}

#[tonic::async_trait]
impl proto::xray::app::router::command::routing_service_server::RoutingService
    for RoutingServiceImpl
{
    type SubscribeRoutingStatsStream = ReceiverStream<
        Result<proto::xray::app::router::command::RoutingContext, Status>,
    >;

    async fn subscribe_routing_stats(
        &self,
        request: Request<
            proto::xray::app::router::command::SubscribeRoutingStatsRequest,
        >,
    ) -> Result<Response<Self::SubscribeRoutingStatsStream>, Status> {
        let selectors = request.into_inner().field_selectors;
        let mut routing_updates = self.runtime.subscribe_routing_events();
        let (tx, rx) = mpsc::channel(32);

        tokio::spawn(async move {
            loop {
                match routing_updates.recv().await {
                    Ok(event) => {
                        let context = routing_event_to_context(event);
                        let filtered = filter_routing_context(context, &selectors);
                        if tx.send(Ok(filtered)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn test_route(
        &self,
        request: Request<proto::xray::app::router::command::TestRouteRequest>,
    ) -> Result<Response<proto::xray::app::router::command::RoutingContext>, Status>
    {
        let request = request.into_inner();
        let mut context = request.routing_context.ok_or_else(|| {
            Status::invalid_argument("routing_context is required")
        })?;
        let (input, route) = self.resolve_route(&context).await?;
        context.target_i_ps = input.target_ips.clone();
        context.outbound_tag = route.outbound_tag.clone();
        context.outbound_group_tags = route.outbound_group_tags.clone();

        if request.publish_result {
            self.runtime
                .publish_routing_event(RoutingEvent { input, route });
        }

        Ok(Response::new(filter_routing_context(
            context,
            &request.field_selectors,
        )))
    }

    async fn get_balancer_info(
        &self,
        request: Request<proto::xray::app::router::command::GetBalancerInfoRequest>,
    ) -> Result<
        Response<proto::xray::app::router::command::GetBalancerInfoResponse>,
        Status,
    > {
        let request = request.into_inner();
        let balancer_tag = request.tag.trim();
        if balancer_tag.is_empty() {
            return Err(Status::invalid_argument("balancer tag is required"));
        }

        let principle_targets = self.principle_targets(balancer_tag)?;
        let override_target = self.runtime.balancer_override(balancer_tag);

        Ok(Response::new(
            proto::xray::app::router::command::GetBalancerInfoResponse {
                balancer: Some(proto::xray::app::router::command::BalancerMsg {
                    r#override: override_target.map(|target| {
                        proto::xray::app::router::command::OverrideInfo { target }
                    }),
                    principle_target: Some(
                        proto::xray::app::router::command::PrincipleTargetInfo {
                            tag: principle_targets,
                        },
                    ),
                }),
            },
        ))
    }

    async fn override_balancer_target(
        &self,
        request: Request<
            proto::xray::app::router::command::OverrideBalancerTargetRequest,
        >,
    ) -> Result<
        Response<proto::xray::app::router::command::OverrideBalancerTargetResponse>,
        Status,
    > {
        let request = request.into_inner();
        let balancer_tag = request.balancer_tag.trim();
        if balancer_tag.is_empty() {
            return Err(Status::invalid_argument("balancer_tag is required"));
        }

        if !self.runtime.routing().has_balancer(balancer_tag) {
            return Err(Status::not_found(format!(
                "routing balancer {balancer_tag} not found"
            )));
        }

        let target = request.target.trim();
        if target.is_empty() {
            self.runtime.remove_balancer_override(balancer_tag);
            return Ok(Response::new(
                proto::xray::app::router::command::OverrideBalancerTargetResponse {},
            ));
        }

        self.runtime
            .set_balancer_override(balancer_tag.to_string(), target.to_string());
        Ok(Response::new(
            proto::xray::app::router::command::OverrideBalancerTargetResponse {},
        ))
    }

    async fn add_rule(
        &self,
        request: Request<proto::xray::app::router::command::AddRuleRequest>,
    ) -> Result<Response<proto::xray::app::router::command::AddRuleResponse>, Status>
    {
        let request = request.into_inner();
        let config = request
            .config
            .ok_or_else(|| Status::invalid_argument("routing config is required"))?;
        let (rules, balancers) =
            convert_router_config(self.decode_router_config(&config)?)?;
        self.runtime
            .with_routing_mut(|routing| {
                routing.merge_with_domain_strategy(
                    rules,
                    balancers,
                    request.should_append,
                    None,
                )
            })
            .map_err(Status::invalid_argument)?;
        Ok(Response::new(
            proto::xray::app::router::command::AddRuleResponse {},
        ))
    }

    async fn remove_rule(
        &self,
        request: Request<proto::xray::app::router::command::RemoveRuleRequest>,
    ) -> Result<
        Response<proto::xray::app::router::command::RemoveRuleResponse>,
        Status,
    > {
        let request = request.into_inner();
        if request.rule_tag.trim().is_empty() {
            return Err(Status::invalid_argument("rule_tag is required"));
        }
        self.runtime
            .with_routing_mut(|routing| routing.remove_rule(&request.rule_tag));
        Ok(Response::new(
            proto::xray::app::router::command::RemoveRuleResponse {},
        ))
    }

    async fn list_rule(
        &self,
        _request: Request<proto::xray::app::router::command::ListRuleRequest>,
    ) -> Result<Response<proto::xray::app::router::command::ListRuleResponse>, Status>
    {
        let rules = self
            .runtime
            .routing()
            .list_rules()
            .into_iter()
            .map(|rule| proto::xray::app::router::command::ListRuleItem {
                tag: rule.outbound_tag,
                rule_tag: rule.rule_tag,
            })
            .collect();
        Ok(Response::new(
            proto::xray::app::router::command::ListRuleResponse { rules },
        ))
    }
}

pub(super) fn build_service(
    runtime: RuntimeState,
) -> proto::xray::app::router::command::routing_service_server::RoutingServiceServer<
    RoutingServiceImpl,
> {
    proto::xray::app::router::command::routing_service_server::RoutingServiceServer::new(
        RoutingServiceImpl::new(runtime),
    )
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration,
    };

    use prost::Message;
    use tokio_stream::StreamExt;
    use tonic::{Code, Request};

    use crate::{
        config::rule::{BalancerConfig, RoutingConfig, RuleConfig},
        geodata::{GeodataStore, proto as geodata_proto},
        resolver::Resolver,
        routing_state::RoutingState,
        runtime::OutboundSummary,
    };

    use super::proto::xray::app::router::command::routing_service_server::RoutingService;
    use super::*;

    #[test]
    fn routing_vless_route_empty_proto_never_becomes_a_wildcard() {
        let target = OutboundSummary {
            tag: "direct".into(),
            protocol: "freedom".into(),
            proxy_settings_type: None,
            proxy_settings_value: None,
            sender_settings_type: None,
            sender_settings_value: None,
        };
        for (ranges, word, matches) in [
            (None, 0, true),
            (Some(vec![]), 0, false),
            (Some(vec![(0, 0)]), 0, true),
            (Some(vec![(43982, 43981)]), 43981, false),
            (Some(vec![(65536, 65537)]), 1, true),
            (Some(vec![(65536, 65537)]), 65535, false),
        ] {
            let payload = RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::Tag(
                    "direct".into(),
                )),
                inbound_tag: vec!["entry".into()],
                vless_route_list: ranges.map(|r| PortListPayload {
                    range: r
                        .into_iter()
                        .map(|(from, to)| PortRangePayload { from, to })
                        .collect(),
                }),
                ..Default::default()
            };
            let decoded =
                RoutingRulePayload::decode(payload.encode_to_vec().as_slice())
                    .unwrap();
            let state = RoutingState::from_parts(
                vec![convert_rule_payload(decoded).unwrap()],
                vec![],
            )
            .unwrap();
            let result = state.route(
                &RoutingInput {
                    vless_route: word,
                    inbound_tag: "entry".into(),
                    ..Default::default()
                },
                std::slice::from_ref(&target),
                &HashMap::new(),
            );
            assert_eq!(result.is_some(), matches, "{payload:?}");
        }
    }

    struct StaticResolver;

    impl Resolver for StaticResolver {
        fn resolve_location(
            &self,
            _location: &crate::address::NetLocation,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>
        {
            Box::pin(async { Ok(vec![SocketAddr::from(([203, 0, 113, 2], 443))]) })
        }
    }

    struct FailingResolver;

    impl Resolver for FailingResolver {
        fn resolve_location(
            &self,
            _location: &crate::address::NetLocation,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>
        {
            Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "fixture DNS failure",
                ))
            })
        }
    }

    fn build_runtime(outbounds: &[&str]) -> RuntimeState {
        RuntimeState::new(
            vec![],
            outbounds
                .iter()
                .map(|tag| OutboundSummary {
                    tag: (*tag).to_string(),
                    protocol: "freedom".to_string(),
                    proxy_settings_type: None,
                    proxy_settings_value: None,
                    sender_settings_type: None,
                    sender_settings_value: None,
                })
                .collect(),
        )
    }

    fn install_rules(
        runtime: &RuntimeState,
        rules: Vec<RuleConfig>,
        balancers: Vec<BalancerConfig>,
    ) {
        runtime.replace_routing(
            RoutingState::from_parts(rules, balancers)
                .expect("routing state should build"),
        );
    }

    fn install_geoip_fixture(runtime: &RuntimeState) {
        let mut geodata = GeodataStore::default();
        geodata
            .load_geoip_bytes(
                &geodata_proto::GeoIpList {
                    entry: vec![geodata_proto::GeoIp {
                        code: "TEST".into(),
                        cidr: vec![geodata_proto::Cidr {
                            ip: vec![203, 0, 113, 0],
                            prefix: 24,
                        }],
                        reverse_match: false,
                    }],
                }
                .encode_to_vec(),
            )
            .expect("load gRPC geoip fixture");
        runtime.replace_routing(
            RoutingState::from_parts_with_geodata(vec![], vec![], geodata)
                .expect("install gRPC geodata routing state"),
        );
    }

    fn signed_user_domain_policy(default_action: &str) -> String {
        assert_eq!(default_action, "reject");
        "{\"version\":1,\"generatedAt\":\"2026-01-01T00:00:00.000Z\",\"sourceBackendVersion\":\"test\",\"targetNodeUuid\":\"node-1\",\"defaultAction\":\"reject\",\"users\":[],\"checksum\":\"sha256:5dbfd6c39173b845c52cf308e01156f5fbd6011600118d0fc6adc410217b871a\"}".to_string()
    }

    fn encode_router_config(
        config: RouterConfigPayload,
    ) -> proto::xray::common::serial::TypedMessage {
        proto::xray::common::serial::TypedMessage {
            r#type: TYPE_ROUTER_CONFIG.to_string(),
            value: config.encode_to_vec(),
        }
    }

    fn custom_cidr_rule(
        ip: Vec<u8>,
        prefix: u32,
        reverse_match: bool,
    ) -> IpRulePayload {
        IpRulePayload {
            value: Some(ip_rule_payload::Value::Custom(CidrRulePayload {
                cidr: Some(CidrPayload { ip, prefix }),
                reverse_match,
            })),
        }
    }

    fn geoip_code_rule(code: &str, reverse_match: bool) -> IpRulePayload {
        IpRulePayload {
            value: Some(ip_rule_payload::Value::GeoIp(GeoIpRulePayload {
                file: String::new(),
                code: code.to_string(),
                reverse_match,
            })),
        }
    }

    #[tokio::test]
    async fn routing_test_route_uses_runtime_rules() {
        let runtime = build_runtime(&["direct", "backup"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["inbound-a".into()],
                outbound_tag: Some("direct".into()),
                ..RuleConfig::default()
            }],
            vec![],
        );
        let service = RoutingServiceImpl::new(runtime);

        let response = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "inbound-a".to_string(),
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("test_route failed")
            .into_inner();
        assert_eq!(response.outbound_tag, "direct");
    }

    #[tokio::test]
    async fn routing_test_route_applies_user_domain_policy_before_runtime_rules() {
        let runtime = build_runtime(&["direct"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["inbound-a".into()],
                outbound_tag: Some("direct".into()),
                ..RuleConfig::default()
            }],
            vec![],
        );
        runtime
            .apply_user_domain_policy(&signed_user_domain_policy("reject"))
            .expect("user-domain policy should install");
        let service = RoutingServiceImpl::new(runtime.clone());

        let response = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "inbound-a".to_string(),
                            target_domain: "blocked.example".to_string(),
                            user: "user-1".to_string(),
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("policy rejection should return a route result")
            .into_inner();

        assert_eq!(response.outbound_tag, USER_DOMAIN_ACCESS_BLACKHOLE_TAG);
        assert!(response.outbound_group_tags.is_empty());
        assert_eq!(runtime.user_domain_policy_status().stats.rejected, 1);
    }

    #[tokio::test]
    async fn routing_test_route_resolves_domain_for_ip_strategies() {
        for strategy in ["IpIfNonMatch", "IpOnDemand"] {
            let runtime = build_runtime(&["direct"]);
            runtime.replace_routing(
                RoutingState::from_config(Some(&RoutingConfig {
                    domain_strategy: Some(strategy.into()),
                    rules: vec![RuleConfig {
                        ip: vec!["203.0.113.2/32".into()],
                        outbound_tag: Some("direct".into()),
                        ..RuleConfig::default()
                    }],
                    ..RoutingConfig::default()
                }))
                .expect("domain strategy routing config should build"),
            );
            let service =
                RoutingServiceImpl::with_resolver(runtime, Arc::new(StaticResolver));

            let response = service
                .test_route(Request::new(
                    proto::xray::app::router::command::TestRouteRequest {
                        routing_context: Some(
                            proto::xray::app::router::command::RoutingContext {
                                target_domain: "example.test".into(),
                                target_port: 443,
                                ..Default::default()
                            },
                        ),
                        field_selectors: vec![],
                        publish_result: false,
                    },
                ))
                .await
                .expect("resolved IP route should match")
                .into_inner();

            assert_eq!(response.outbound_tag, "direct");
            assert_eq!(response.target_i_ps, vec![vec![203, 0, 113, 2]]);
        }
    }

    #[tokio::test]
    async fn routing_test_route_records_dns_failure_separately_from_rejection() {
        let runtime = build_runtime(&["direct"]);
        runtime.replace_routing(
            RoutingState::from_config(Some(&RoutingConfig {
                domain_strategy: Some("IpOnDemand".into()),
                rules: vec![RuleConfig {
                    ip: vec!["203.0.113.2/32".into()],
                    outbound_tag: Some("direct".into()),
                    ..RuleConfig::default()
                }],
                ..RoutingConfig::default()
            }))
            .expect("DNS failure routing config should build"),
        );
        let service = RoutingServiceImpl::with_resolver(
            runtime.clone(),
            Arc::new(FailingResolver),
        );

        let error = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            target_domain: "dns-failure.example".into(),
                            target_port: 443,
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect_err("DNS failure should be returned to TestRoute");

        assert_eq!(error.code(), Code::Unknown);
        assert!(error.message().contains("routing DNS lookup failed"));
        let stats = runtime.user_domain_policy_status().stats;
        assert_eq!(stats.dns_failures, 1);
        assert_eq!(stats.rejected, 0);
    }

    #[tokio::test]
    async fn routing_test_route_requires_route_clues() {
        let service = RoutingServiceImpl::new(build_runtime(&["direct", "backup"]));
        let err = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "inbound-a".to_string(),
                            outbound_tag: "direct".to_string(),
                            outbound_group_tags: vec!["direct".to_string()],
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect_err("expected missing routing clues error");
        assert_eq!(err.code(), Code::Unknown);
        assert_eq!(err.message(), ERR_NOT_ENOUGH_INFO);
    }

    #[tokio::test]
    async fn routing_add_rule_and_remove_rule_work() {
        let runtime = build_runtime(&["direct"]);
        let service = RoutingServiceImpl::new(runtime.clone());
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::AsIs as i32,
            rule: vec![RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::Tag(
                    "direct".into(),
                )),
                rule_tag: "rule-a".into(),
                inbound_tag: vec!["api-in".into()],
                ..RoutingRulePayload::default()
            }],
            balancing_rule: vec![],
        };

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: true,
                },
            ))
            .await
            .expect("add_rule should succeed");

        let matched = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "api-in".into(),
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("test_route should use added rule")
            .into_inner();
        assert_eq!(matched.outbound_tag, "direct");

        service
            .remove_rule(Request::new(
                proto::xray::app::router::command::RemoveRuleRequest {
                    rule_tag: "rule-a".into(),
                },
            ))
            .await
            .expect("remove_rule should succeed");

        let err = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "api-in".into(),
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect_err("expected route to disappear after remove_rule");
        assert_eq!(err.code(), Code::Unknown);

        service
            .remove_rule(Request::new(
                proto::xray::app::router::command::RemoveRuleRequest {
                    rule_tag: "missing".into(),
                },
            ))
            .await
            .expect("Xray-compatible missing rule removal should be idempotent");
        assert!(
            runtime
                .routing()
                .route(
                    &RoutingInput {
                        inbound_tag: "api-in".into(),
                        ..RoutingInput::default()
                    },
                    &runtime.outbounds(),
                    &HashMap::new()
                )
                .is_none()
        );
    }

    #[tokio::test]
    async fn routing_add_rule_decodes_xray_nested_custom_cidr_wire_format() {
        let runtime = build_runtime(&["direct"]);
        let service = RoutingServiceImpl::new(runtime);

        // Serialized from the checked-in Xray v26.9.9 app/router/config.proto:
        // Config.rule -> RoutingRule.ip -> IPRule.custom -> CIDRRule.cidr.
        // Keep this independent byte fixture so a locally mirrored message
        // definition cannot make an incorrect wire shape pass its own test.
        let xray_config = vec![
            0x12, 0x16, // Config.rule, length 22
            0x0a, 0x06, b'd', b'i', b'r', b'e', b'c', b't', // RoutingRule.tag
            0x52, 0x0c, // RoutingRule.ip, length 12
            0x12, 0x0a, // IPRule.custom, length 10
            0x0a, 0x08, // CIDRRule.cidr, length 8
            0x0a, 0x04, 10, 42, 0, 0, // CIDR.ip = 10.42.0.0
            0x10, 0x10, // CIDR.prefix = 16
        ];

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(proto::xray::common::serial::TypedMessage {
                        r#type: TYPE_ROUTER_CONFIG.to_string(),
                        value: xray_config,
                    }),
                    should_append: false,
                },
            ))
            .await
            .expect("Xray custom CIDR routing rule should decode");

        let matched = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            target_i_ps: vec![vec![10, 42, 3, 4]],
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("address within Xray CIDR should match")
            .into_inner();
        assert_eq!(matched.outbound_tag, "direct");

        let unmatched = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            target_i_ps: vec![vec![10, 43, 3, 4]],
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect_err("address outside Xray CIDR must not match");
        assert_eq!(unmatched.code(), Code::Unknown);
    }

    #[tokio::test]
    async fn routing_add_rule_matches_user_and_domain_like_xray() {
        let runtime = build_runtime(&["direct", "blocked"]);
        let service = RoutingServiceImpl::new(runtime);
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::AsIs as i32,
            rule: vec![
                RoutingRulePayload {
                    target_tag: Some(routing_rule_payload::TargetTag::Tag(
                        "direct".into(),
                    )),
                    rule_tag: "alice-allowed".into(),
                    user_email: vec!["alice@example.com".into()],
                    domain: vec![DomainPayload {
                        r#type: DomainTypePayload::Full as i32,
                        value: "allowed.example".into(),
                    }],
                    ..RoutingRulePayload::default()
                },
                RoutingRulePayload {
                    target_tag: Some(routing_rule_payload::TargetTag::Tag(
                        "blocked".into(),
                    )),
                    rule_tag: "alice-blocked".into(),
                    user_email: vec!["alice@example.com".into()],
                    domain: vec![DomainPayload {
                        r#type: DomainTypePayload::Full as i32,
                        value: "blocked.example".into(),
                    }],
                    ..RoutingRulePayload::default()
                },
            ],
            balancing_rule: vec![],
        };

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect("user and domain routing rules should be accepted");

        let allowed = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            user: "alice@example.com".into(),
                            target_domain: "allowed.example".into(),
                            target_port: 443,
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("allowed user-domain route should match")
            .into_inner();
        assert_eq!(allowed.outbound_tag, "direct");

        let blocked = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            user: "alice@example.com".into(),
                            target_domain: "blocked.example".into(),
                            target_port: 443,
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("blocked user-domain route should match")
            .into_inner();
        assert_eq!(blocked.outbound_tag, "blocked");

        let other_user = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            user: "bob@example.com".into(),
                            target_domain: "blocked.example".into(),
                            target_port: 443,
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect_err("a different user must not match Alice's rule");
        assert_eq!(other_user.code(), Code::Unknown);
    }

    #[tokio::test]
    async fn routing_add_rule_checks_process_before_publication() {
        let runtime = build_runtime(&["direct", "backup"]);
        let service = RoutingServiceImpl::new(runtime.clone());
        let rule = RoutingRulePayload {
            target_tag: Some(routing_rule_payload::TargetTag::Tag("direct".into())),
            inbound_tag: vec!["api-in".into()],
            rule_tag: "original".into(),
            ..Default::default()
        };
        let request = |rule, should_append| {
            Request::new(proto::xray::app::router::command::AddRuleRequest {
                config: Some(encode_router_config(RouterConfigPayload {
                    rule: vec![rule],
                    ..Default::default()
                })),
                should_append,
            })
        };
        service
            .add_rule(request(rule.clone(), false))
            .await
            .unwrap();
        let restricted = RoutingRulePayload {
            rule_tag: "restricted".into(),
            process: vec!["self/".into()],
            ..rule
        };
        for append in [true, false] {
            let before = runtime.routing();
            let result = service.add_rule(request(restricted.clone(), append)).await;
            if cfg!(all(feature = "process-routing", target_os = "linux")) {
                result.expect("explicitly enabled process rule should install");
                assert_eq!(
                    runtime.routing().list_rules().len(),
                    if append { 2 } else { 1 }
                );
                assert_eq!(
                    runtime.routing().list_rules().last().unwrap().rule_tag,
                    "restricted"
                );
            } else {
                let err = result.unwrap_err();
                assert_eq!(err.code(), Code::InvalidArgument);
                assert!(err.message().contains("routing.rules[].process"));
                assert!(Arc::ptr_eq(&before, &runtime.routing()));
                assert_eq!(runtime.routing().list_rules()[0].rule_tag, "original");
            }
        }
    }

    #[tokio::test]
    async fn routing_add_rule_preserves_webhook_and_balancer_strategy() {
        let runtime = build_runtime(&["direct", "backup"]);
        let service = RoutingServiceImpl::new(runtime.clone());
        let least_load = StrategyLeastLoadConfigPayload {
            expected: 1,
            ..Default::default()
        };
        #[cfg(all(unix, feature = "monitoring"))]
        let webhook = Some(WebhookConfigPayload {
            url: "/tmp/chimera-routing-test.sock:/routing".into(),
            deduplication: 10,
            headers: HashMap::from([("x-test".into(), "ok".into())]),
        });
        #[cfg(not(all(unix, feature = "monitoring")))]
        let webhook = None;
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::AsIs as i32,
            rule: vec![RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::BalancingTag(
                    "auto".into(),
                )),
                rule_tag: "balanced-rule".into(),
                inbound_tag: vec!["api-in".into()],
                webhook,
                ..RoutingRulePayload::default()
            }],
            balancing_rule: vec![BalancingRulePayload {
                tag: "auto".into(),
                outbound_selector: vec!["direct".into(), "backup".into()],
                strategy: "leastLoad".into(),
                strategy_settings: Some(proto::xray::common::serial::TypedMessage {
                    r#type: "xray.app.router.StrategyLeastLoadConfig".into(),
                    value: least_load.encode_to_vec(),
                }),
                fallback_tag: String::new(),
            }],
        };

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect("dynamic rule with Xray-only fields should install");

        runtime.record_outbound_observation(
            "direct",
            crate::routing_state::OutboundObservation {
                alive: true,
                delay_ms: 20,
                health_all: 10,
                health_deviation_ms: 3,
                health_average_ms: 20,
                ..Default::default()
            },
        );
        runtime.record_outbound_observation(
            "backup",
            crate::routing_state::OutboundObservation {
                alive: true,
                delay_ms: 30,
                health_all: 10,
                health_deviation_ms: 8,
                health_average_ms: 30,
                ..Default::default()
            },
        );
        let info = service
            .get_balancer_info(Request::new(
                proto::xray::app::router::command::GetBalancerInfoRequest {
                    tag: "auto".into(),
                },
            ))
            .await
            .expect("leastLoad balancer info")
            .into_inner();
        assert_eq!(
            info.balancer
                .and_then(|balancer| balancer.principle_target)
                .map(|target| target.tag),
            Some(vec!["direct".into()])
        );
    }

    #[tokio::test]
    async fn routing_add_rule_validates_dynamic_webhook_config() {
        let service = RoutingServiceImpl::new(build_runtime(&["direct"]));
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::AsIs as i32,
            rule: vec![RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::Tag(
                    "direct".into(),
                )),
                rule_tag: "bad-webhook".into(),
                inbound_tag: vec!["in".into()],
                webhook: Some(WebhookConfigPayload {
                    url: "not a url".into(),
                    ..Default::default()
                }),
                ..RoutingRulePayload::default()
            }],
            balancing_rule: vec![],
        };
        let error = service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect_err("invalid dynamic webhook must be rejected");
        assert_eq!(error.code(), Code::InvalidArgument);
        assert!(error.message().contains("invalid routing webhook URL"));
    }

    #[tokio::test]
    async fn routing_add_rule_keeps_initialized_domain_strategy() {
        let runtime = build_runtime(&["ip", "domain"]);
        let service = RoutingServiceImpl::new(runtime);
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::IpOnDemand as i32,
            rule: vec![
                RoutingRulePayload {
                    target_tag: Some(routing_rule_payload::TargetTag::Tag(
                        "ip".into(),
                    )),
                    rule_tag: "ip-rule".into(),
                    ip: vec![custom_cidr_rule(vec![203, 0, 113, 7], 32, false)],
                    ..RoutingRulePayload::default()
                },
                RoutingRulePayload {
                    target_tag: Some(routing_rule_payload::TargetTag::Tag(
                        "domain".into(),
                    )),
                    rule_tag: "domain-rule".into(),
                    domain: vec![DomainPayload {
                        r#type: DomainTypePayload::Full as i32,
                        value: "example.com".into(),
                    }],
                    ..RoutingRulePayload::default()
                },
            ],
            balancing_rule: vec![],
        };

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect("dynamic add_rule should succeed");

        let matched = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            target_domain: "example.com".into(),
                            target_i_ps: vec![vec![203, 0, 113, 7]],
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("dynamic test_route should match")
            .into_inner();
        assert_eq!(matched.outbound_tag, "domain");
        assert_eq!(
            service.runtime.routing().domain_strategy(),
            crate::routing_state::DomainStrategy::AsIs
        );
    }

    #[tokio::test]
    async fn routing_add_rule_ignores_unknown_domain_strategy_like_xray() {
        let runtime = build_runtime(&["direct"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["existing".into()],
                outbound_tag: Some("direct".into()),
                ..RuleConfig::default()
            }],
            vec![],
        );
        let service = RoutingServiceImpl::new(runtime.clone());
        let router_config = RouterConfigPayload {
            domain_strategy: 99,
            rule: vec![RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::Tag(
                    "direct".into(),
                )),
                rule_tag: "replacement".into(),
                inbound_tag: vec!["replacement".into()],
                ..RoutingRulePayload::default()
            }],
            balancing_rule: vec![],
        };

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect("Xray ignores dynamic domainStrategy during ReloadRules");

        assert!(
            runtime
                .routing()
                .route(
                    &RoutingInput {
                        inbound_tag: "existing".into(),
                        ..RoutingInput::default()
                    },
                    &runtime.outbounds(),
                    &HashMap::new(),
                )
                .is_none(),
            "replace update should remove previous rules"
        );
        assert!(
            runtime
                .routing()
                .route(
                    &RoutingInput {
                        inbound_tag: "replacement".into(),
                        ..RoutingInput::default()
                    },
                    &runtime.outbounds(),
                    &HashMap::new(),
                )
                .is_some(),
            "replacement rule should be installed"
        );
        assert_eq!(
            runtime.routing().domain_strategy(),
            crate::routing_state::DomainStrategy::AsIs
        );
    }

    #[tokio::test]
    async fn routing_add_rule_resolves_geoip_country_code_from_loaded_data() {
        let runtime = build_runtime(&["direct"]);
        install_geoip_fixture(&runtime);
        let service = RoutingServiceImpl::new(runtime);
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::IpOnDemand as i32,
            rule: vec![RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::Tag(
                    "direct".into(),
                )),
                rule_tag: "geoip-country".into(),
                ip: vec![geoip_code_rule("test", false)],
                ..RoutingRulePayload::default()
            }],
            balancing_rule: vec![],
        };

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect("GeoIP country add_rule should succeed");

        for (ip, expected_match) in
            [(vec![203, 0, 113, 42], true), (vec![192, 0, 2, 42], false)]
        {
            let result = service
                .test_route(Request::new(
                    proto::xray::app::router::command::TestRouteRequest {
                        routing_context: Some(
                            proto::xray::app::router::command::RoutingContext {
                                target_i_ps: vec![ip],
                                ..Default::default()
                            },
                        ),
                        field_selectors: vec![],
                        publish_result: false,
                    },
                ))
                .await;
            assert_eq!(result.is_ok(), expected_match);
        }
    }

    #[tokio::test]
    async fn routing_add_rule_rejects_custom_geoip_file_explicitly() {
        let runtime = build_runtime(&["direct"]);
        let service = RoutingServiceImpl::new(runtime);
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::AsIs as i32,
            rule: vec![RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::Tag(
                    "direct".into(),
                )),
                ip: vec![IpRulePayload {
                    value: Some(ip_rule_payload::Value::GeoIp(GeoIpRulePayload {
                        file: "custom.dat".into(),
                        code: "test".into(),
                        reverse_match: false,
                    })),
                }],
                ..RoutingRulePayload::default()
            }],
            balancing_rule: vec![],
        };

        let error = service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect_err("custom GeoIP file must fail closed");
        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(
            error.message(),
            "custom routing GeoIP files are not supported"
        );
    }

    #[tokio::test]
    async fn routing_add_rule_supports_reverse_geoip_cidrs() {
        let runtime = build_runtime(&["direct"]);
        let service = RoutingServiceImpl::new(runtime);
        let router_config = RouterConfigPayload {
            domain_strategy: RouterDomainStrategyPayload::IpOnDemand as i32,
            rule: vec![RoutingRulePayload {
                target_tag: Some(routing_rule_payload::TargetTag::Tag(
                    "direct".into(),
                )),
                rule_tag: "reverse-geoip".into(),
                ip: vec![custom_cidr_rule(vec![10, 0, 0, 0], 8, true)],
                ..RoutingRulePayload::default()
            }],
            balancing_rule: vec![],
        };

        service
            .add_rule(Request::new(
                proto::xray::app::router::command::AddRuleRequest {
                    config: Some(encode_router_config(router_config)),
                    should_append: false,
                },
            ))
            .await
            .expect("reverse GeoIP add_rule should succeed");

        for (ip, expected_match) in
            [(vec![10, 1, 2, 3], false), (vec![192, 0, 2, 9], true)]
        {
            let result = service
                .test_route(Request::new(
                    proto::xray::app::router::command::TestRouteRequest {
                        routing_context: Some(
                            proto::xray::app::router::command::RoutingContext {
                                target_i_ps: vec![ip],
                                ..Default::default()
                            },
                        ),
                        field_selectors: vec![],
                        publish_result: false,
                    },
                ))
                .await;
            assert_eq!(result.is_ok(), expected_match);
        }
    }

    #[tokio::test]
    async fn routing_test_route_reports_empty_balancer_error() {
        let runtime = build_runtime(&["direct"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["test".into()],
                balancer_tag: Some("empty".into()),
                ..RuleConfig::default()
            }],
            vec![BalancerConfig {
                tag: "empty".into(),
                outbound_selector: vec!["missing-prefix".into()],
                strategy: Default::default(),
                fallback_tag: None,
            }],
        );
        let service = RoutingServiceImpl::new(runtime);

        let error = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "test".into(),
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect_err("empty balancer must fail test_route");

        assert_eq!(error.code(), Code::Unknown);
        assert!(
            error
                .message()
                .contains("balancer empty has no available outbound")
        );
    }

    #[tokio::test]
    async fn routing_test_route_uses_balancer_fallback_and_group_tag() {
        let runtime = build_runtime(&["direct"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["test".into()],
                balancer_tag: Some("auto".into()),
                ..RuleConfig::default()
            }],
            vec![BalancerConfig {
                tag: "auto".into(),
                outbound_selector: vec!["missing-prefix".into()],
                strategy: Default::default(),
                fallback_tag: Some("direct".into()),
            }],
        );
        let service = RoutingServiceImpl::new(runtime);

        let matched = service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "test".into(),
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: false,
                },
            ))
            .await
            .expect("balancer fallback should route")
            .into_inner();

        assert_eq!(matched.outbound_tag, "direct");
        assert_eq!(matched.outbound_group_tags, vec!["auto"]);
    }

    #[tokio::test]
    async fn routing_balancer_info_uses_configured_targets() {
        let runtime = build_runtime(&["direct", "backup", "blocked"]);
        install_rules(
            &runtime,
            vec![],
            vec![BalancerConfig {
                tag: "balancer-a".into(),
                outbound_selector: vec!["back".into(), "direct".into()],
                strategy: Default::default(),
                fallback_tag: None,
            }],
        );
        let service = RoutingServiceImpl::new(runtime);

        let response = service
            .get_balancer_info(Request::new(
                proto::xray::app::router::command::GetBalancerInfoRequest {
                    tag: "balancer-a".to_string(),
                },
            ))
            .await
            .expect("get_balancer_info failed")
            .into_inner();
        let balancer = response.balancer.expect("balancer info missing");
        assert_eq!(
            balancer
                .principle_target
                .expect("principle targets missing")
                .tag,
            vec!["backup".to_string(), "direct".to_string()]
        );
    }

    #[tokio::test]
    async fn routing_subscribe_receives_published_result() {
        let runtime = build_runtime(&["direct"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["inbound-a".into()],
                outbound_tag: Some("direct".into()),
                ..RuleConfig::default()
            }],
            vec![],
        );
        let service = RoutingServiceImpl::new(runtime);
        let mut stream = service
            .subscribe_routing_stats(Request::new(
                proto::xray::app::router::command::SubscribeRoutingStatsRequest {
                    field_selectors: vec![
                        "inbound".to_string(),
                        "outbound".to_string(),
                    ],
                },
            ))
            .await
            .expect("subscribe_routing_stats failed")
            .into_inner();

        service
            .test_route(Request::new(
                proto::xray::app::router::command::TestRouteRequest {
                    routing_context: Some(
                        proto::xray::app::router::command::RoutingContext {
                            inbound_tag: "inbound-a".to_string(),
                            ..Default::default()
                        },
                    ),
                    field_selectors: vec![],
                    publish_result: true,
                },
            ))
            .await
            .expect("test_route publish failed");

        let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("timed out waiting for routing stream item")
            .expect("routing stream closed")
            .expect("routing stream returned error");
        assert_eq!(next.inbound_tag, "inbound-a");
        assert_eq!(next.outbound_tag, "direct");
    }

    #[tokio::test]
    async fn routing_subscribe_receives_real_runtime_route_events() {
        let runtime = build_runtime(&["direct"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["real-in".into()],
                outbound_tag: Some("direct".into()),
                ..RuleConfig::default()
            }],
            vec![],
        );
        let service = RoutingServiceImpl::new(runtime.clone());
        let mut stream = service
            .subscribe_routing_stats(Request::new(
                proto::xray::app::router::command::SubscribeRoutingStatsRequest {
                    field_selectors: vec!["inbound".into(), "outbound".into()],
                },
            ))
            .await
            .expect("subscribe routing stats")
            .into_inner();

        let selected = runtime
            .select_outbound_checked(&RoutingInput {
                inbound_tag: "real-in".into(),
                ..RoutingInput::default()
            })
            .expect("runtime route")
            .expect("selected outbound");
        assert_eq!(selected.tag, "direct");

        let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("timed out waiting for real routing event")
            .expect("routing stream closed")
            .expect("routing stream returned error");
        assert_eq!(next.inbound_tag, "real-in");
        assert_eq!(next.outbound_tag, "direct");
    }

    #[tokio::test]
    async fn routing_override_updates_real_runtime_data_plane() {
        let runtime = build_runtime(&["direct", "backup"]);
        install_rules(
            &runtime,
            vec![RuleConfig {
                inbound_tag: vec!["in".into()],
                balancer_tag: Some("auto".into()),
                ..RuleConfig::default()
            }],
            vec![BalancerConfig {
                tag: "auto".into(),
                outbound_selector: vec!["direct".into(), "backup".into()],
                strategy: Default::default(),
                fallback_tag: None,
            }],
        );
        let service = RoutingServiceImpl::new(runtime.clone());

        service
            .override_balancer_target(Request::new(
                proto::xray::app::router::command::OverrideBalancerTargetRequest {
                    balancer_tag: "auto".into(),
                    target: "backup".into(),
                },
            ))
            .await
            .expect("override balancer target");

        assert_eq!(runtime.balancer_override("auto").as_deref(), Some("backup"));
        let selected = runtime
            .select_outbound_checked(&RoutingInput {
                inbound_tag: "in".into(),
                ..RoutingInput::default()
            })
            .expect("runtime route")
            .expect("selected outbound");
        assert_eq!(selected.tag, "backup");

        let info = service
            .get_balancer_info(Request::new(
                proto::xray::app::router::command::GetBalancerInfoRequest {
                    tag: "auto".into(),
                },
            ))
            .await
            .expect("balancer info")
            .into_inner();
        assert_eq!(
            info.balancer
                .and_then(|balancer| balancer.r#override)
                .map(|override_info| override_info.target)
                .as_deref(),
            Some("backup")
        );

        service
            .override_balancer_target(Request::new(
                proto::xray::app::router::command::OverrideBalancerTargetRequest {
                    balancer_tag: "auto".into(),
                    target: String::new(),
                },
            ))
            .await
            .expect("clear balancer override");
        assert!(runtime.balancer_override("auto").is_none());
    }

    #[tokio::test]
    async fn routing_list_rule_matches_xray_service_shape() {
        let runtime = build_runtime(&["direct", "backup"]);
        install_rules(
            &runtime,
            vec![
                RuleConfig {
                    rule_tag: Some("direct-rule".into()),
                    inbound_tag: vec!["a".into()],
                    outbound_tag: Some("direct".into()),
                    ..RuleConfig::default()
                },
                RuleConfig {
                    rule_tag: Some("balanced-rule".into()),
                    inbound_tag: vec!["b".into()],
                    balancer_tag: Some("auto".into()),
                    ..RuleConfig::default()
                },
            ],
            vec![BalancerConfig {
                tag: "auto".into(),
                outbound_selector: vec!["back".into()],
                strategy: Default::default(),
                fallback_tag: None,
            }],
        );
        let service = RoutingServiceImpl::new(runtime);
        let response = service
            .list_rule(Request::new(
                proto::xray::app::router::command::ListRuleRequest {},
            ))
            .await
            .expect("list rule")
            .into_inner();
        assert_eq!(response.rules.len(), 2);
        assert_eq!(response.rules[0].tag, "direct");
        assert_eq!(response.rules[0].rule_tag, "direct-rule");
        assert_eq!(response.rules[1].tag, "");
        assert_eq!(response.rules[1].rule_tag, "balanced-rule");
    }

    #[test]
    fn routing_field_selectors_follow_xray_prefix_semantics() {
        let context = proto::xray::app::router::command::RoutingContext {
            source_i_ps: vec![vec![192, 0, 2, 1]],
            target_i_ps: vec![vec![198, 51, 100, 2]],
            local_i_ps: vec![vec![203, 0, 113, 3]],
            source_port: 1000,
            target_port: 2000,
            local_port: 3000,
            outbound_group_tags: vec!["auto".into()],
            outbound_tag: "direct".into(),
            ..Default::default()
        };
        let filtered = filter_routing_context(
            context,
            &["ip".into(), "port".into(), "outbound".into()],
        );
        assert_eq!(filtered.source_i_ps, vec![vec![192, 0, 2, 1]]);
        assert_eq!(filtered.target_i_ps, vec![vec![198, 51, 100, 2]]);
        assert_eq!(filtered.local_i_ps, vec![vec![203, 0, 113, 3]]);
        assert_eq!(filtered.source_port, 1000);
        assert_eq!(filtered.target_port, 2000);
        assert_eq!(filtered.local_port, 3000);
        assert_eq!(filtered.outbound_group_tags, vec!["auto"]);
        assert_eq!(filtered.outbound_tag, "direct");
    }
}
