//! Compilation of the complete server startup plan.
//!
//! This combines inbound and outbound configuration with DNS, control-plane,
//! observability, and platform resource plans. It performs no listener binds
//! and starts no background tasks.

use std::{net::SocketAddr, sync::Arc, time::Duration};

#[cfg(feature = "monitoring")]
use crate::{config::def::MetricsConfig, mcp, routing_observer};

use crate::{
    ApiListen, Error, OutboundSummary,
    config::{
        self,
        def::{
            ApiConfig, DEFAULT_SHUTDOWN_GRACE_PERIOD_SECONDS, LiteralConfig,
            PolicyConfig,
        },
        rule::RoutingConfig,
        server_config::{InboundPlan, ServerConfig, ServerProxyConfig},
    },
    outbound,
    resolver::{self, HostRuleValue, NativeResolver, Resolver},
    routing_state::RoutingState,
    user_domain::{UserDomainAccessPublication, parse_publication},
};

#[cfg(all(
    any(feature = "tun-gateway", feature = "xray-tun"),
    target_os = "linux"
))]
use crate::tun_gateway;

pub(crate) fn compile_inbounds(
    inbounds: Vec<config::def::InboudItem>,
) -> Result<Vec<ServerConfig>, Error> {
    inbounds
        .into_iter()
        .map(|inbound| {
            InboundPlan::from_compiled(ServerConfig::try_from(inbound)?)
                .map(InboundPlan::into_server_config)
        })
        .collect::<Result<Vec<_>, _>>()
}

#[derive(Default)]
pub(crate) struct ResolvedApiConfig {
    pub(crate) listen: Option<ApiListen>,
    pub(crate) inbound_tag: Option<String>,
    pub(crate) inbound_uses_tls: bool,
}

pub(crate) fn resolve_api_config(
    api_config: Option<&ApiConfig>,
    routing_config: Option<&RoutingConfig>,
    all_inbounds: &[ServerConfig],
) -> Result<ResolvedApiConfig, Error> {
    let Some(api) = api_config else {
        return Ok(ResolvedApiConfig::default());
    };

    if let Some(listen) = api.listen.as_ref() {
        let listen_addr = listen.parse::<SocketAddr>().map_err(|err| {
            Error::InvalidConfig(format!("invalid api.listen {}: {}", listen, err))
        })?;
        return Ok(ResolvedApiConfig {
            listen: Some(ApiListen::Tcp(listen_addr)),
            inbound_tag: None,
            inbound_uses_tls: false,
        });
    }

    let Some(api_tag) = api.tag.as_deref() else {
        return Ok(ResolvedApiConfig::default());
    };
    let Some(routing) = routing_config else {
        return Err(Error::InvalidConfig(format!(
            "api tag {} requires a routing rule to an API inbound",
            api_tag
        )));
    };

    let mut matched_api_rule = false;
    for rule in &routing.rules {
        if rule.outbound_tag.as_deref() != Some(api_tag) {
            continue;
        }
        matched_api_rule = true;

        for inbound_tag in &rule.inbound_tag {
            let Some(inbound) = all_inbounds
                .iter()
                .find(|config| config.tag == *inbound_tag)
            else {
                continue;
            };

            ensure_api_inbound_protocol(inbound)?;
            return Ok(ResolvedApiConfig {
                listen: Some(api_inbound_listen(inbound)?),
                inbound_tag: Some(inbound.tag.clone()),
                inbound_uses_tls: api_inbound_uses_tls(&inbound.protocol),
            });
        }
    }

    if matched_api_rule {
        return Err(Error::InvalidConfig(format!(
            "api routing for outbound {} does not reference an existing inbound",
            api_tag
        )));
    }

    Err(Error::InvalidConfig(format!(
        "api tag {} is not referenced by any routing rule",
        api_tag
    )))
}

fn api_inbound_listen(inbound: &ServerConfig) -> Result<ApiListen, Error> {
    match &inbound.protocol {
        ServerProxyConfig::Tunnel => match &inbound.bind_location {
            crate::address::BindLocation::Address(addr) if addr.port() != 0 => {
                Ok(ApiListen::Tcp(addr.to_socket_addr()?))
            }
            crate::address::BindLocation::Address(addr) => {
                ApiListen::abstract_unix(&addr.address().to_string())
            }
        },
        _ => match &inbound.bind_location {
            crate::address::BindLocation::Address(addr) => {
                Ok(ApiListen::Tcp(addr.to_socket_addr()?))
            }
        },
    }
}

fn ensure_api_inbound_protocol(inbound: &ServerConfig) -> Result<(), Error> {
    if is_api_inbound_protocol(&inbound.protocol) {
        return Ok(());
    }

    Err(Error::InvalidConfig(format!(
        "api inbound {} must use dokodemo-door or tunnel semantics",
        inbound.tag
    )))
}

fn is_api_inbound_protocol(protocol: &ServerProxyConfig) -> bool {
    match protocol {
        ServerProxyConfig::DokodemoDoor { .. } | ServerProxyConfig::Tunnel => true,
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(tls_config) => matches!(
            tls_config.inner.as_ref(),
            ServerProxyConfig::DokodemoDoor { .. }
        ),
        _ => false,
    }
}

pub(crate) fn ensure_api_tunnels_are_control_only(
    all_inbounds: &[ServerConfig],
    resolved_api: &ResolvedApiConfig,
) -> Result<(), Error> {
    let selected_tunnel_tag = resolved_api.inbound_tag.as_deref().filter(|tag| {
        all_inbounds.iter().any(|inbound| {
            inbound.tag == *tag
                && matches!(inbound.protocol, ServerProxyConfig::Tunnel)
        })
    });

    if let Some(inbound) = all_inbounds.iter().find(|inbound| {
        matches!(inbound.protocol, ServerProxyConfig::Tunnel)
            && Some(inbound.tag.as_str()) != selected_tunnel_tag
    }) {
        return Err(Error::InvalidConfig(format!(
            "tunnel inbound {} is reserved for api.tag routing and cannot run as a proxy inbound",
            inbound.tag
        )));
    }

    Ok(())
}

fn api_inbound_uses_tls(_protocol: &ServerProxyConfig) -> bool {
    #[cfg(feature = "tls")]
    {
        matches!(_protocol, ServerProxyConfig::Tls(_))
    }
    #[cfg(not(feature = "tls"))]
    {
        false
    }
}

#[cfg(feature = "monitoring")]
#[derive(Default)]
pub(crate) struct MonitoringPlan {
    pub(crate) mcp: Option<mcp::McpServerConfig>,
    pub(crate) mcp_configured_without_listen: bool,
    pub(crate) metrics: Option<MetricsConfig>,
    pub(crate) observatory: Option<config::def::ObservatoryConfig>,
    pub(crate) burst_observatory: Option<config::def::BurstObservatoryConfig>,
}

#[cfg(feature = "monitoring")]
impl MonitoringPlan {
    fn compile(
        mcp: Option<config::def::McpConfig>,
        metrics: Option<MetricsConfig>,
        observatory: Option<config::def::ObservatoryConfig>,
        burst_observatory: Option<config::def::BurstObservatoryConfig>,
    ) -> Result<Self, Error> {
        routing_observer::validate_observatory_config(
            observatory.as_ref(),
            burst_observatory.as_ref(),
        )
        .map_err(Error::InvalidConfig)?;

        let metrics = metrics
            .map(|config| {
                let Some(listen) = config.listen.as_deref() else {
                    return Err(Error::InvalidConfig(
                        "metrics.listen is required; tagged metrics outbound routing is not supported".into(),
                    ));
                };
                let listen_addr = listen.parse::<SocketAddr>().map_err(|error| {
                    Error::InvalidConfig(format!("invalid metrics.listen {listen}: {error}"))
                })?;
                Ok(MetricsConfig {
                    listen: Some(listen_addr.to_string()),
                    tag: config.tag,
                })
            })
            .transpose()?;
        let mcp_configured_without_listen =
            mcp.as_ref().is_some_and(|config| config.listen.is_none());
        let mcp = match mcp {
            Some(config::def::McpConfig {
                listen: Some(listen),
                path,
                update_interval_ms,
            }) => {
                let listen = listen.parse::<SocketAddr>().map_err(|err| {
                    Error::InvalidConfig(format!(
                        "invalid mcp.listen {listen}: {err}"
                    ))
                })?;
                Some(mcp::McpServerConfig {
                    listen,
                    path,
                    update_interval: Duration::from_millis(
                        update_interval_ms.max(100),
                    ),
                })
            }
            _ => None,
        };
        Ok(Self {
            mcp,
            mcp_configured_without_listen,
            metrics,
            observatory,
            burst_observatory,
        })
    }
}

pub(crate) struct ValidatedServerPlan {
    pub(crate) inbounds: Vec<ServerConfig>,
    pub(crate) outbounds: Vec<OutboundSummary>,
    pub(crate) routing: RoutingState,
    pub(crate) resolver: Arc<dyn Resolver>,
    pub(crate) policy: Option<PolicyConfig>,
    pub(crate) user_domain_access: Option<UserDomainAccessPublication>,
    pub(crate) api: Option<ApiConfig>,
    #[cfg(feature = "monitoring")]
    pub(crate) monitoring: MonitoringPlan,
    pub(crate) resolved_api: ResolvedApiConfig,
    pub(crate) shutdown_grace_period: Duration,
    // This plan type belongs to the Linux TUN backend; other targets reject
    // configured tunGateway before they reach startup.
    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    pub(crate) tun_gateway: Option<tun_gateway::TunGatewayPlan>,
    #[cfg(all(feature = "xray-tun", target_os = "linux"))]
    pub(crate) xray_tuns: Vec<tun_gateway::XrayTunPlan>,
}

// Counters and the online registry share the traffic capability. Reject
// requests for them before binding, including the MCP connection-count feed.
// Generic metrics and timeout-only policies remain usable without counters.
#[cfg(not(feature = "traffic"))]
fn validate_unmetered_config(config: &LiteralConfig) -> Result<(), Error> {
    let policy = config.policy.as_ref();
    let field = if config.stats.is_some() {
        "stats"
    } else if policy.is_some_and(|p| {
        p.levels.values().flatten().any(|level| {
            level.stats_user_uplink
                || level.stats_user_downlink
                || level.stats_user_online
        })
    }) {
        "policy.levels user statistics"
    } else if policy
        .and_then(|p| p.system.as_ref())
        .is_some_and(|system| {
            system.stats_inbound_uplink
                || system.stats_inbound_downlink
                || system.stats_outbound_uplink
                || system.stats_outbound_downlink
        })
    {
        "policy.system statistics"
    } else if config.api.as_ref().is_some_and(|api| {
        api.services
            .iter()
            .any(|service| service.eq_ignore_ascii_case("StatsService"))
    }) {
        "api.services StatsService"
    } else if config.mcp.as_ref().is_some_and(|mcp| mcp.listen.is_some()) {
        "mcp.listen connection count"
    } else {
        return Ok(());
    };
    Err(Error::InvalidConfig(format!(
        "{field} requires the \"traffic\" feature"
    )))
}

impl ValidatedServerPlan {
    pub(crate) fn compile(config: LiteralConfig) -> Result<Self, Error> {
        #[cfg(not(feature = "traffic"))]
        validate_unmetered_config(&config)?;

        #[cfg(not(feature = "freedom-default-policy"))]
        tracing::warn!(
            feature = "freedom-default-policy",
            "built without Freedom private-address protection; private and loopback destinations may be reachable"
        );

        let LiteralConfig {
            inbounds,
            outbounds,
            api,
            policy,
            routing,
            dns,
            user_domain_access,
            observatory,
            burst_observatory,
            shutdown,
            metrics,
            tun_gateway,
            legacy_reverse_configured,
            mcp,
            ..
        } = config;

        #[cfg(not(feature = "monitoring"))]
        for (field, configured) in [
            ("mcp", mcp.is_some()),
            ("metrics", metrics.is_some()),
            ("observatory", observatory.is_some()),
            ("burstObservatory", burst_observatory.is_some()),
        ] {
            if configured {
                return Err(Error::InvalidConfig(format!(
                    "{field} requires the \"monitoring\" feature"
                )));
            }
        }

        if legacy_reverse_configured {
            return Err(Error::InvalidConfig(
                "root reverse configuration was removed by current Xray and is not supported"
                    .into(),
            ));
        }

        #[cfg(not(feature = "tun-gateway"))]
        if tun_gateway.is_some() {
            return Err(Error::InvalidConfig(
                "tunGateway is configured but the \"tun-gateway\" feature is disabled".into(),
            ));
        }

        #[cfg(all(feature = "tun-gateway", not(target_os = "linux")))]
        if tun_gateway.is_some() {
            return Err(Error::InvalidConfig(
                "tunGateway currently requires a Linux server build".into(),
            ));
        }

        // A logical TUN inbound tag is used by routing and statistics, so it
        // must not alias a listener-backed inbound identity.
        #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
        if let Some(gateway) = tun_gateway.as_ref()
            && inbounds
                .iter()
                .any(|inbound| inbound.tag == gateway.inbound_tag)
        {
            return Err(Error::InvalidConfig(format!(
                "tunGateway.inboundTag {} duplicates a configured inbound tag",
                gateway.inbound_tag
            )));
        }

        // Non-Linux targets return the explicit unsupported-platform error above.
        #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
        let tun_gateway = tun_gateway
            .map(tun_gateway::TunGatewayPlan::try_from)
            .transpose()
            .map_err(Error::InvalidConfig)?;

        #[cfg(not(feature = "api"))]
        if api.is_some() {
            // A tag can consume a data-plane listener even without services.
            return Err(Error::InvalidConfig(
                "api configuration requires the \"api\" feature".into(),
            ));
        }

        let mut listener_inbounds = Vec::with_capacity(inbounds.len());
        let mut xray_tun_items = Vec::new();
        for inbound in inbounds {
            if matches!(&inbound.protocol, config::Protocol::Tun) {
                xray_tun_items.push(inbound);
            } else {
                listener_inbounds.push(inbound);
            }
        }

        #[cfg(not(feature = "xray-tun"))]
        if !xray_tun_items.is_empty() {
            return Err(Error::InvalidConfig(
                "protocol tun is configured but the \"xray-tun\" feature is disabled"
                    .into(),
            ));
        }

        #[cfg(all(feature = "xray-tun", not(target_os = "linux")))]
        if !xray_tun_items.is_empty() {
            return Err(Error::InvalidConfig(
                "protocol tun currently requires a Linux server build".into(),
            ));
        }

        #[cfg(all(feature = "xray-tun", target_os = "linux"))]
        let xray_tuns = xray_tun_items
            .into_iter()
            .map(tun_gateway::XrayTunPlan::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(Error::InvalidConfig)?;

        let inbounds = compile_inbounds(listener_inbounds)?;

        #[cfg(all(feature = "xray-tun", target_os = "linux"))]
        {
            let mut tags = std::collections::HashSet::new();
            for inbound in &inbounds {
                if !inbound.tag.is_empty() {
                    tags.insert(inbound.tag.as_str());
                }
            }
            for inbound in &xray_tuns {
                let tag = inbound.tag();
                if !tag.is_empty() && !tags.insert(tag) {
                    return Err(Error::InvalidConfig(format!(
                        "Xray TUN inbound tag {tag} duplicates another inbound tag"
                    )));
                }
            }
        }
        #[cfg(feature = "vless-reverse")]
        let mut outbounds = compile_configured_outbounds(&outbounds)?;
        #[cfg(not(feature = "vless-reverse"))]
        let outbounds = compile_configured_outbounds(&outbounds)?;
        #[cfg(feature = "vless-reverse")]
        append_vless_reverse_outbounds(&inbounds, &mut outbounds)?;
        let resolver = compile_configured_resolver(dns.as_ref())?;
        let routing_state = RoutingState::from_config(routing.as_ref())
            .map_err(Error::InvalidConfig)?;
        #[cfg(feature = "monitoring")]
        let monitoring =
            MonitoringPlan::compile(mcp, metrics, observatory, burst_observatory)?;

        let user_domain_access = user_domain_access
            .map(|policy| {
                let json_config = serde_json::to_string(&policy).map_err(|error| {
                    Error::InvalidConfig(format!(
                        "could not serialize userDomainAccess configuration: {error}"
                    ))
                })?;
                parse_publication(&json_config).map_err(|failure| {
                    Error::InvalidConfig(format!(
                        "invalid userDomainAccess configuration: {}",
                        failure.message
                    ))
                })
            })
            .transpose()?;

        let resolved_api =
            resolve_api_config(api.as_ref(), routing.as_ref(), &inbounds)?;
        ensure_api_tunnels_are_control_only(&inbounds, &resolved_api)?;
        if let Some(api) = &api {
            let enabled = api
                .services
                .iter()
                .any(|s| s.eq_ignore_ascii_case("SessionService"));
            let mut seen = std::collections::HashSet::new();
            for tag in &api.session_inbounds {
                if tag.is_empty()
                    || tag.len() > 256
                    || !seen.insert(tag)
                    || resolved_api.inbound_tag.as_ref() == Some(tag)
                    || inbounds
                        .iter()
                        .filter(|inbound| &inbound.tag == tag)
                        .count()
                        != 1
                {
                    return Err(Error::InvalidConfig(
                        "sessionInbounds must name distinct existing data inbounds"
                            .into(),
                    ));
                }
            }
            if enabled
                && (!crate::SESSION_SERVICE_SUPPORTED
                    || !matches!(
                        resolved_api.listen,
                        Some(ApiListen::AbstractUnix(_))
                    )
                    || api.session_inbounds.is_empty())
                || !enabled && !api.session_inbounds.is_empty()
            {
                return Err(Error::InvalidConfig(
                    "SessionService requires an abstract Unix listener and explicit sessionInbounds".into(),
                ));
            }
        }

        let shutdown_grace_period = Duration::from_secs(
            shutdown
                .as_ref()
                .map(|config| config.grace_period_seconds)
                .unwrap_or(DEFAULT_SHUTDOWN_GRACE_PERIOD_SECONDS),
        );

        Ok(Self {
            inbounds,
            outbounds,
            routing: routing_state,
            resolver,
            policy,
            user_domain_access,
            api,
            #[cfg(feature = "monitoring")]
            monitoring,
            resolved_api,
            shutdown_grace_period,
            // Keep the compiled runtime plan paired with its Linux-only owner.
            #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
            tun_gateway,
            #[cfg(all(feature = "xray-tun", target_os = "linux"))]
            xray_tuns,
        })
    }

    pub(crate) fn ensure_server_component(&self) -> Result<(), Error> {
        let api_started = self.api.as_ref().is_some_and(|api| {
            self.resolved_api.listen.is_some() && !api.services.is_empty()
        });
        #[cfg(feature = "vless-reverse")]
        let reverse_bridge_started =
            !crate::handler::vless_reverse::bridge_runtime::prepare_reverse_bridge_plans(
                &self.outbounds,
            )
            .map_err(|error| Error::InvalidConfig(error.to_string()))?
            .is_empty();
        #[cfg(not(feature = "vless-reverse"))]
        let reverse_bridge_started = false;
        // A non-Linux plan cannot reach startup; no service capability is
        // advertised on a target without the Linux device backend.
        #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
        let tun_gateway_started = self.tun_gateway.is_some();
        #[cfg(not(all(feature = "tun-gateway", target_os = "linux")))]
        let tun_gateway_started = false;
        #[cfg(all(feature = "xray-tun", target_os = "linux"))]
        let xray_tun_started = !self.xray_tuns.is_empty();
        #[cfg(not(all(feature = "xray-tun", target_os = "linux")))]
        let xray_tun_started = false;

        #[cfg(feature = "monitoring")]
        let monitoring_started =
            self.monitoring.mcp.is_some() || self.monitoring.metrics.is_some();
        #[cfg(not(feature = "monitoring"))]
        let monitoring_started = false;

        if self.inbounds.is_empty()
            && !api_started
            && !monitoring_started
            && !reverse_bridge_started
            && !tun_gateway_started
            && !xray_tun_started
        {
            return Err(Error::InvalidConfig(
                "no servers started; check inbounds/api configuration".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "vless-reverse")]
fn append_vless_reverse_outbounds(
    inbounds: &[ServerConfig],
    outbounds: &mut Vec<OutboundSummary>,
) -> Result<(), Error> {
    let mut reverse_tags = std::collections::BTreeSet::new();
    for inbound in inbounds {
        collect_vless_reverse_tags(&inbound.protocol, &mut reverse_tags);
    }

    for tag in reverse_tags {
        if outbounds.iter().any(|outbound| outbound.tag == tag) {
            return Err(Error::InvalidConfig(format!(
                "VLESS Reverse tag {tag} conflicts with configured outbound {tag}"
            )));
        }
        outbounds.push(OutboundSummary {
            tag,
            protocol: "vless-reverse".to_string(),
            proxy_settings_type: None,
            proxy_settings_value: None,
            sender_settings_type: None,
            sender_settings_value: None,
        });
    }
    Ok(())
}

#[cfg(feature = "vless-reverse")]
fn collect_vless_reverse_tags(
    protocol: &ServerProxyConfig,
    tags: &mut std::collections::BTreeSet<String>,
) {
    match protocol {
        ServerProxyConfig::Vless { users, .. } => {
            tags.extend(
                users
                    .iter()
                    .filter_map(|user| user.reverse.as_ref())
                    .map(|reverse| reverse.tag.clone()),
            );
        }
        #[cfg(feature = "tls")]
        ServerProxyConfig::Tls(config) => {
            collect_vless_reverse_tags(&config.inner, tags);
        }
        #[cfg(feature = "reality")]
        ServerProxyConfig::Reality(config) => {
            collect_vless_reverse_tags(&config.inner, tags);
        }
        ServerProxyConfig::Xhttp { inner, .. } => {
            collect_vless_reverse_tags(inner, tags);
        }
        #[cfg(feature = "httpupgrade")]
        ServerProxyConfig::HttpUpgrade(config) => {
            collect_vless_reverse_tags(&config.inner, tags);
        }
        #[cfg(feature = "grpc_transport")]
        ServerProxyConfig::Grpc(config) => {
            collect_vless_reverse_tags(&config.inner, tags);
        }
        #[cfg(feature = "ws")]
        ServerProxyConfig::Websocket { targets } => match targets.as_ref() {
            crate::util::option::OneOrSome::One(target) => {
                collect_vless_reverse_tags(&target.protocol, tags);
            }
            crate::util::option::OneOrSome::Some(targets) => {
                for target in targets {
                    collect_vless_reverse_tags(&target.protocol, tags);
                }
            }
        },
        _ => {}
    }
}

pub(crate) fn compile_configured_outbounds(
    outbounds: &[config::def::OutboundItem],
) -> Result<Vec<OutboundSummary>, Error> {
    outbounds
        .iter()
        .map(outbound::compile_static_outbound)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::InvalidConfig)
}

fn compile_configured_resolver(
    config: Option<&config::def::DnsConfig>,
) -> Result<Arc<dyn Resolver>, Error> {
    let query_strategy = config
        .map(config::def::DnsConfig::compile_query_strategy)
        .unwrap_or_default();
    let client_ip = config
        .map(config::def::DnsConfig::compile_client_ip)
        .transpose()
        .map_err(Error::InvalidConfig)?
        .flatten();
    let disable_cache = config.and_then(|dns| dns.disable_cache).unwrap_or(false);
    let enable_parallel_query = config
        .map(config::def::DnsConfig::compile_enable_parallel_query)
        .unwrap_or(false);
    let (disable_fallback, disable_fallback_if_match) = config
        .map(config::def::DnsConfig::compile_fallback_options)
        .unwrap_or_default();
    let servers = config
        .map(config::def::DnsConfig::compile_server_configs)
        .transpose()
        .map_err(Error::InvalidConfig)?
        .unwrap_or_default();
    let hosts = config
        .map(config::def::DnsConfig::compile_hosts)
        .transpose()
        .map_err(Error::InvalidConfig)?
        .unwrap_or_default();
    let rules = hosts
        .into_iter()
        .map(|host| {
            let value = match (host.response_code, host.proxied_domain) {
                (Some(code), _) => HostRuleValue::ResponseCode(code),
                (None, Some(domain)) => HostRuleValue::ProxiedDomain(domain),
                (None, None) => HostRuleValue::Ips(host.addresses),
            };
            (host.rule, value)
        })
        .collect();
    NativeResolver::with_host_rules_and_server_configs_with_query_strategy_and_fallback_options_and_runtime_options(
        rules,
        servers,
        query_strategy,
        disable_fallback,
        disable_fallback_if_match,
        client_ip,
        resolver::NativeResolverOptions {
            disable_cache,
            enable_parallel_query,
        },
    )
    .map(|resolver| Arc::new(resolver) as Arc<dyn Resolver>)
    .map_err(|error| Error::InvalidConfig(format!("invalid dns.hosts: {error}")))
}

#[cfg(all(test, not(feature = "traffic")))]
mod unmetered_tests {
    use super::*;
    use serde_json::{Value, json};

    fn compile(mut config: Value) -> Result<ValidatedServerPlan, Error> {
        config["inbounds"] = json!([]);
        config["outbounds"] = json!([]);
        ValidatedServerPlan::compile(serde_json::from_value(config).unwrap())
    }

    fn expect_disabled(config: Value, field: &str) {
        let Err(Error::InvalidConfig(message)) = compile(config) else {
            panic!("expected a missing traffic capability error for {field}");
        };
        assert!(
            message.contains(field) && message.contains("traffic"),
            "{message}"
        );
    }

    #[test]
    fn unmetered_build_rejects_requested_counters_and_online_registry() {
        expect_disabled(json!({"stats": {}}), "stats");
        expect_disabled(
            json!({"api": {"services": ["HandlerService", "sTatSService"]}}),
            "StatsService",
        );
        expect_disabled(json!({"mcp": {"listen": "127.0.0.1:9000"}}), "mcp.listen");
        for field in ["statsUserUplink", "statsUserDownlink", "statsUserOnline"] {
            expect_disabled(
                json!({"policy":{"levels":{"7":{(field):true}}}}),
                "policy.levels",
            );
        }
        for field in [
            "statsInboundUplink",
            "statsInboundDownlink",
            "statsOutboundUplink",
            "statsOutboundDownlink",
        ] {
            expect_disabled(
                json!({"policy":{"system":{(field):true}}}),
                "policy.system",
            );
        }
    }

    #[test]
    fn unmetered_build_keeps_timeout_policy() {
        let plan = compile(json!({
            "policy": {
                "levels":{"0":{"handshake":4, "connIdle":30, "statsUserOnline":false}},
                "system":{"statsOutboundDownlink":false}
            }
        })).unwrap();

        let policy = plan.policy.unwrap();
        let level = policy.levels[&0].as_ref().unwrap();
        assert_eq!(level.handshake, Some(4));
        assert_eq!(level.connection_idle, Some(30));
    }
}

#[cfg(all(test, not(feature = "monitoring")))]
mod without_monitoring {
    use super::*;
    use serde_json::json;

    #[test]
    fn refuses_each_unavailable_service_before_startup() {
        for field in ["metrics", "mcp", "observatory", "burstObservatory"] {
            let cfg = serde_json::from_value(json!({
                "inbounds": [], "outbounds": [], (field): {}
            }))
            .unwrap();
            let Err(Error::InvalidConfig(error)) = ValidatedServerPlan::compile(cfg)
            else {
                panic!("accepted unavailable {field}");
            };
            assert!(
                error.contains(field) && error.contains("monitoring"),
                "{error}"
            );
        }
    }
}

#[cfg(all(test, not(feature = "api")))]
#[test]
fn unavailable_api_cannot_reserve_a_listener_with_a_tag_only() {
    let config = serde_json::from_value(serde_json::json!({
        "inbounds":[], "outbounds":[], "api":{"tag":"management","services":[]}
    }))
    .unwrap();
    let Err(Error::InvalidConfig(message)) = ValidatedServerPlan::compile(config)
    else {
        panic!("accepted uncompiled api");
    };
    assert!(
        message.contains("api") && message.contains("feature"),
        "{message}"
    );
}

#[cfg(all(test, feature = "api", feature = "vless", target_os = "linux"))]
#[test]
fn session_ownership_is_checked_before_launch() {
    let plan = |tags: Vec<&str>| {
        ValidatedServerPlan::compile(serde_json::from_value(serde_json::json!({
        "inbounds":[
            {"tag":"private","listen":"@managed-plan","protocol":"tunnel"},
            {"tag":"users","listen":"127.0.0.1","port":31732,"protocol":"vless",
             "settings":{"clients":[],"decryption":"none"}}
        ],
        "outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[{"type":"field","inboundTag":["private"],"outboundTag":"api"}]},
        "api":{"tag":"api","services":["SessionService"], "sessionInbounds":tags}
    })).unwrap())
    };
    plan(vec!["users"]).unwrap();
    for invalid in [
        vec![""],
        vec![],
        vec!["users", "users"],
        vec!["absent"],
        vec!["private"],
    ] {
        assert!(plan(invalid).is_err());
    }
}
