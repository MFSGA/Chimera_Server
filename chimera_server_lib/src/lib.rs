// async-trait expands async methods into must-use boxed futures; Clippy 1.99 flags
// the macro-generated annotation as redundant throughout this crate.
#![allow(clippy::double_must_use)]

pub use beginning::start_tcp_server;
pub use config::{
    def::LiteralConfig,
    server_config::{ServerConfig, ServerProxyConfig},
};
pub use config_loader::{ConfigFormat, resolve_config_source};
pub use runtime::{OutboundSummary, RuntimeState};
use std::net::SocketAddr;
use tokio_rustls::rustls;
use user_domain::UserDomainAccessPublication;

pub use config::{ConfigError, Error};

/// Whether this build can host the private session RPC on a managed Unix API.
/// The active configuration and per-inbound scopes still require a live check.
pub const SESSION_SERVICE_SUPPORTED: bool =
    cfg!(all(feature = "api", target_os = "linux"));

mod address;

mod async_stream;

mod beginning;

mod config;

mod config_loader;

mod geodata;

#[cfg(feature = "api")]
mod grpc;

#[cfg(feature = "monitoring")]
mod mcp;
#[cfg(feature = "monitoring")]
mod metrics;

mod outbound;

mod runtime;

#[cfg(feature = "reality")]
pub mod reality;

mod log;

mod handler;

mod inbound;

mod resolver;

#[cfg(feature = "hysteria")]
pub mod hysteria2_server;
mod routing_matcher;
#[cfg(feature = "monitoring")]
mod routing_observer;
#[cfg(feature = "process-routing")]
mod routing_process;
mod routing_state;
#[cfg(feature = "monitoring")]
mod routing_webhook;
mod server;
mod session;
mod session_tasks;
#[cfg(feature = "shadowsocks")]
mod shadowsocks_credentials;
#[cfg(all(feature = "reality", feature = "vless"))]
pub mod tcp_reality_server;

mod transport;

mod tls_client_hello;

pub mod traffic;

mod util;

mod xudp_registry;

#[cfg(feature = "wireguard")]
mod wireguard;

// Provisional platform boundary: this module uses Linux L3 system-TUN APIs and
// has only been packet-tested on Linux. Add a device backend plus lifecycle and
// packet tests for another OS before widening this gate.
#[cfg(all(
    any(feature = "tun-gateway", feature = "xray-tun"),
    target_os = "linux"
))]
mod tun_gateway;

mod user_domain;

#[cfg(test)]
use server::plan::{
    compile_configured_outbounds, ensure_api_tunnels_are_control_only,
    resolve_api_config,
};
use server::{
    ServerStartupConfig,
    plan::{ValidatedServerPlan, compile_inbounds},
    start_server_resources, supervise_server,
};

#[allow(clippy::large_enum_variant)]
pub enum ConfigType {
    File(String),

    Str(String),
}

impl ConfigType {
    pub fn try_parse(
        self,
        format: Option<ConfigFormat>,
    ) -> Result<LiteralConfig, Error> {
        match self {
            ConfigType::File(file) => {
                config_loader::parse_config_source(&file, format)
            }
            ConfigType::Str(content) => {
                config_loader::parse_config_content(&content, format)
            }
        }
    }
}

pub enum TokioRuntime {
    MultiThread,
    SingleThread,
}

#[cfg(feature = "tsubasa")]
#[derive(Debug, PartialEq)]
enum TsubasaScheduler {
    Local,
    Shared,
}

#[cfg(feature = "tsubasa")]
fn tsubasa_scheduler(
    config: &LiteralConfig,
    worker_override: Option<&std::ffi::OsStr>,
    available: usize,
) -> Option<TsubasaScheduler> {
    // Tokio honors the environment before available_parallelism. Leave
    // validation and the actual worker count to the runtime builder.
    let workers = match worker_override {
        Some(raw) => raw.to_str()?.parse::<usize>().ok()?,
        None => available,
    };
    if workers != 1
        || !config
            .inbounds
            .iter()
            .any(|inbound| matches!(inbound.protocol, config::Protocol::Tsubasa))
    {
        return None;
    }

    // A single FIFO avoids local queue overflow and worker handoffs.
    // Keep the multi-thread executor for mixed protocols.
    Some(if config.inbounds.len() == 1 {
        TsubasaScheduler::Local
    } else {
        TsubasaScheduler::Shared
    })
}

#[cfg(feature = "tsubasa")]
fn tsubasa_builder(
    scheduler: Option<TsubasaScheduler>,
    automatic: bool,
) -> tokio::runtime::Builder {
    use tokio::runtime::Builder;
    if automatic && matches!(scheduler, Some(TsubasaScheduler::Local)) {
        let mut builder = Builder::new_current_thread();
        // Amortize reactor polls across more ready flows under sustained load.
        // Tokio still checks for I/O when there is no runnable work.
        builder.event_interval(if cfg!(target_os = "linux") { 96 } else { 128 });
        return builder;
    }
    let mut builder = Builder::new_multi_thread();
    if scheduler.is_some() {
        builder.global_queue_interval(24);
    }
    builder
}

pub struct Options {
    pub config: ConfigType,
    pub config_format: Option<ConfigFormat>,

    pub cwd: Option<String>,
    /// None allows automatic selection for a single Tsubasa listener.
    /// Explicit choices always preserve the requested runtime flavor.
    pub rt: Option<TokioRuntime>,
    pub log_file: Option<String>,
}

pub struct ServerRuntime {
    pub inbounds: Vec<ServerConfig>,
    pub runtime_state: RuntimeState,
}

fn install_configured_user_domain_policy(
    runtime_state: &RuntimeState,
    policy: Option<&UserDomainAccessPublication>,
) -> Result<(), Error> {
    let Some(policy) = policy else {
        return Ok(());
    };

    runtime_state
        .apply_user_domain_publication(policy.clone())
        .map(|_| ())
        .map_err(|failure| {
            Error::InvalidConfig(format!(
                "invalid userDomainAccess configuration: {}",
                failure.message
            ))
        })
}

pub fn prepare_server_runtime(
    config: LiteralConfig,
    cwd: Option<&str>,
    log_file: Option<&str>,
) -> Result<ServerRuntime, Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    log::init(config.log.as_ref(), cwd, log_file)?;

    let plan = ValidatedServerPlan::compile(config)?;
    // The preparation API does not own system devices; this Linux runtime path
    // rejects that compile-only use rather than widening its lifecycle scope.
    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    if plan.tun_gateway.is_some() {
        return Err(Error::InvalidConfig(
            "prepare_server_runtime does not start tunGateway; use start() to own its device lifecycle".into(),
        ));
    }
    #[cfg(all(feature = "xray-tun", target_os = "linux"))]
    if !plan.xray_tuns.is_empty() {
        return Err(Error::InvalidConfig(
            "prepare_server_runtime does not start Xray TUN inbounds; use start() to own their device lifecycle".into(),
        ));
    }
    let runtime_state = RuntimeState::new_with_resolver(
        plan.inbounds.clone(),
        plan.outbounds.clone(),
        plan.resolver.clone(),
    );
    runtime_state.replace_policy(plan.policy.as_ref());
    install_configured_user_domain_policy(
        &runtime_state,
        plan.user_domain_access.as_ref(),
    )?;
    runtime_state.replace_routing(plan.routing);

    Ok(ServerRuntime {
        inbounds: plan.inbounds,
        runtime_state,
    })
}

pub fn prepare_server_inbounds(
    config: LiteralConfig,
    cwd: Option<&str>,
    log_file: Option<&str>,
) -> Result<Vec<ServerConfig>, Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    log::init(config.log.as_ref(), cwd, log_file)?;

    if config.tun_gateway.is_some() {
        return Err(Error::InvalidConfig(
            "prepare_server_inbounds does not start tunGateway; use start() to own its device lifecycle".into(),
        ));
    }
    if config
        .inbounds
        .iter()
        .any(|inbound| matches!(&inbound.protocol, config::Protocol::Tun))
    {
        return Err(Error::InvalidConfig(
            "prepare_server_inbounds does not start Xray TUN inbounds; use start() to own their device lifecycle".into(),
        ));
    }
    compile_inbounds(config.inbounds)
}

pub fn is_tcp_reality_server(config: &ServerConfig) -> bool {
    #[cfg(feature = "reality")]
    {
        matches!(config.transport, crate::config::Transport::Tcp)
            && matches!(config.protocol, ServerProxyConfig::Reality(_))
    }
    #[cfg(not(feature = "reality"))]
    {
        let _ = config;
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApiListen {
    Tcp(SocketAddr),
    AbstractUnix(String),
}

impl ApiListen {
    fn abstract_unix(value: &str) -> Result<Self, Error> {
        if !cfg!(target_os = "linux") {
            return Err(Error::InvalidConfig(
                "abstract Unix API listeners are supported only on Linux".into(),
            ));
        }

        let Some(name) = value.strip_prefix('@') else {
            return Err(Error::InvalidConfig(
                "abstract Unix API listen name must start with @".into(),
            ));
        };
        if name.is_empty() {
            return Err(Error::InvalidConfig(
                "abstract Unix API listen name must not be empty".into(),
            ));
        }
        if name.as_bytes().contains(&0) {
            return Err(Error::InvalidConfig(
                "abstract Unix API listen name must not contain NUL".into(),
            ));
        }
        if name.len() > 107 {
            return Err(Error::InvalidConfig(
                "abstract Unix API listen name exceeds Linux sun_path capacity"
                    .into(),
            ));
        }
        Ok(Self::AbstractUnix(name.to_string()))
    }
}

pub fn start(opts: Options) -> Result<(), Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let Options {
        config,
        config_format,
        cwd,
        rt,
        log_file,
    } = opts;
    let config = config.try_parse(config_format)?;

    let rt = match rt.as_ref().unwrap_or(&TokioRuntime::MultiThread) {
        TokioRuntime::MultiThread => {
            #[cfg(not(feature = "tsubasa"))]
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            #[cfg(feature = "tsubasa")]
            let mut builder = tsubasa_builder(
                tsubasa_scheduler(
                    &config,
                    std::env::var_os("TOKIO_WORKER_THREADS").as_deref(),
                    std::thread::available_parallelism().map_or(1, usize::from),
                ),
                rt.is_none(),
            );
            builder.enable_all().build()?
        }
        TokioRuntime::SingleThread => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?,
    };

    rt.block_on(async {
        match start_async(config, cwd.as_deref(), log_file.as_deref()).await {
            Err(e) => {
                eprintln!("start error: {}", e);
                Err(e)
            }
            Ok(_) => Ok(()),
        }
    })
}

pub fn validate(opts: Options) -> Result<(), Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Parse and compile the same plan that startup consumes. Validation does
    // not construct RuntimeState or start any task/listener.
    let config = opts.config.try_parse(opts.config_format)?;
    ValidatedServerPlan::compile(config)?.ensure_server_component()
}

async fn start_async(
    config: LiteralConfig,
    cwd: Option<&str>,
    log_file: Option<&str>,
) -> Result<(), Error> {
    //  todo: log mod
    log::init(config.log.as_ref(), cwd, log_file)?;
    let plan = ValidatedServerPlan::compile(config)?;
    plan.ensure_server_component()?;
    #[cfg(feature = "vless-reverse")]
    let reverse_bridge_plans =
        crate::handler::vless_reverse::bridge_runtime::prepare_reverse_bridge_plans(
            &plan.outbounds,
        )
        .map_err(|error| Error::InvalidConfig(error.to_string()))?;
    let connection_drain_timeout = plan.shutdown_grace_period;
    let api_config = plan.api;
    let resolved_api = plan.resolved_api;
    let api_listen = resolved_api.listen.clone();
    let skip_inbound_tag = resolved_api.inbound_tag.clone();
    // Linux-only TUN plans are transferred only to startup, which owns devices.
    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    let tun_gateway = plan.tun_gateway;
    #[cfg(all(feature = "xray-tun", target_os = "linux"))]
    let xray_tuns = plan.xray_tuns;

    let runtime_state = RuntimeState::new_with_resolver(
        plan.inbounds,
        plan.outbounds,
        plan.resolver,
    );
    runtime_state.replace_policy(plan.policy.as_ref());
    install_configured_user_domain_policy(
        &runtime_state,
        plan.user_domain_access.as_ref(),
    )?;
    runtime_state.replace_routing(plan.routing);
    if api_config.is_some() {
        if let Some(inbound_tag) = resolved_api.inbound_tag.as_deref()
            && resolved_api.inbound_uses_tls
        {
            tracing::warn!(
                "api inbound {} uses tls settings, but local grpc currently listens without tls",
                inbound_tag
            );
        }
        if api_listen.is_none() {
            tracing::warn!("api is configured but no listen address was resolved");
        }
    }

    let service_tasks = start_server_resources(
        &runtime_state,
        ServerStartupConfig {
            #[cfg(feature = "monitoring")]
            monitoring: plan.monitoring,
            skip_inbound_tag,
            api: api_config,
            #[cfg(feature = "api")]
            api_listen,
            #[cfg(feature = "vless-reverse")]
            reverse_bridge_plans,
            // Keep the startup resource field limited to the implemented Linux owner.
            #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
            tun_gateway,
            #[cfg(all(feature = "xray-tun", target_os = "linux"))]
            xray_tuns,
        },
        connection_drain_timeout,
    )
    .await?;

    supervise_server(&runtime_state, service_tasks, connection_drain_timeout).await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        ApiListen, ConfigFormat, ConfigType, ValidatedServerPlan,
        compile_configured_outbounds, ensure_api_tunnels_are_control_only,
        prepare_server_runtime, resolve_api_config,
    };
    use crate::{
        address::{Address, BindLocation, NetLocation},
        config::{
            Transport,
            def::ApiConfig,
            rule::{RoutingConfig, RuleConfig},
            server_config::{DokodemoDoorConfig, ServerConfig, ServerProxyConfig},
        },
    };

    #[cfg(feature = "tsubasa")]
    #[test]
    fn tsubasa_queue_interval_respects_worker_override_and_other_inbounds() {
        use super::{
            TsubasaScheduler::{Local, Shared},
            tsubasa_scheduler as interval,
        };
        use std::ffi::OsStr;

        let mut config: super::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [
                    {"tag": "tcp", "protocol": "socks"},
                    {"tag": "streams", "protocol": "tsubasa"}
                ],
                "outbounds": []
            }))
            .expect("parse inbound types");
        let one = Some(OsStr::new("1"));
        assert_eq!(interval(&config, None, 1), Some(Shared));
        assert_eq!(interval(&config, None, 2), None);
        assert_eq!(interval(&config, one, 4), Some(Shared));
        for value in ["2", "0", "invalid"] {
            assert_eq!(interval(&config, Some(OsStr::new(value)), 1), None);
        }
        let streams = config.inbounds.remove(1);
        assert_eq!(interval(&config, None, 1), None);
        config.inbounds[0] = streams;
        assert_eq!(interval(&config, None, 1), Some(Local));
        assert_eq!(interval(&config, None, 2), None);
        let flavor = |automatic| {
            super::tsubasa_builder(interval(&config, one, 4), automatic)
                .build()
                .unwrap()
                .handle()
                .runtime_flavor()
        };
        assert_eq!(flavor(true), tokio::runtime::RuntimeFlavor::CurrentThread);
        assert_eq!(flavor(false), tokio::runtime::RuntimeFlavor::MultiThread);
        config.inbounds.clear();
        assert_eq!(interval(&config, one, 1), None);
    }

    #[test]
    fn config_type_str_parses_json5_without_panicking() {
        let config = ConfigType::Str(
            r#"{
                // String-backed configurations use the same JSON5 fallback as files.
                inbounds: [],
                outbounds: [],
            }"#
            .to_string(),
        )
        .try_parse(None)
        .expect("string config should parse as JSON5");

        assert!(config.inbounds.is_empty());
        assert!(config.outbounds.is_empty());
    }

    #[test]
    fn config_type_str_respects_explicit_json_format() {
        let error = ConfigType::Str("{inbounds: []}".to_string())
            .try_parse(Some(ConfigFormat::Json))
            .expect_err("JSON mode must reject JSON5-only syntax");

        assert!(
            error.to_string().contains("could not parse JSON"),
            "{error}"
        );
    }

    #[test]
    fn check_compiles_outbounds_like_startup() {
        let config: crate::config::def::LiteralConfig = serde_json::from_str(
            r#"{
                "inbounds": [],
                "outbounds": [
                    {"tag": "broken", "protocol": "vless"}
                ]
            }"#,
        )
        .expect("parse outbound validation config");

        let error = compile_configured_outbounds(&config.outbounds)
            .expect_err("VLESS outbound without settings must fail validation");
        assert!(matches!(
            error,
            crate::Error::InvalidConfig(message)
                if message == "vless outbound broken requires settings"
        ));
    }

    #[test]
    fn prepare_server_runtime_rejects_removed_root_reverse_config() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [],
                "outbounds": [],
                "reverse": {}
            }))
            .expect("parse legacy root reverse config");

        let error = match ValidatedServerPlan::compile(config) {
            Ok(_) => panic!("legacy root reverse must be rejected"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("root reverse configuration was removed by current Xray"),
            "{error}"
        );
    }

    #[test]
    fn prepare_server_runtime_accepts_null_root_reverse_like_xray() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [],
                "outbounds": [],
                "reverse": null
            }))
            .expect("parse null root reverse config");

        ValidatedServerPlan::compile(config)
            .expect("Xray treats a null root reverse pointer as unconfigured");
    }

    #[cfg(feature = "monitoring")]
    #[test]
    fn metrics_listener_config_is_validated_and_counts_as_a_service() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [],
                "outbounds": [],
                "metrics": {
                    "listen": "127.0.0.1:11111",
                    "tag": "metrics_out"
                }
            }))
            .expect("parse metrics listener config");

        let plan = ValidatedServerPlan::compile(config)
            .expect("metrics listener should compile");
        plan.ensure_server_component()
            .expect("metrics listener is a server component");
        let metrics = plan
            .monitoring
            .metrics
            .expect("metrics plan should be retained");
        assert_eq!(metrics.listen.as_deref(), Some("127.0.0.1:11111"));
        assert_eq!(metrics.tag.as_deref(), Some("metrics_out"));
    }

    #[cfg(feature = "monitoring")]
    #[test]
    fn metrics_without_listen_is_rejected_until_tagged_routing_exists() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [],
                "outbounds": [],
                "metrics": { "tag": "metrics_out" }
            }))
            .expect("parse tagged-only metrics config");

        let error = match ValidatedServerPlan::compile(config) {
            Ok(_) => panic!("tag-only metrics config must not be silently ignored"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("metrics.listen is required"));
    }

    #[test]
    fn tun_gateway_is_feature_gated_and_config_validation_is_explicit() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [],
                "outbounds": [],
                "tunGateway": {
                    "name": "site-tun",
                    "address": "10.254.0.1/24",
                    "inboundTag": "office-tun"
                }
            }))
            .expect("parse Chimera tunGateway extension");

        #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
        {
            let plan = ValidatedServerPlan::compile(config)
                .expect("valid TUN gateway config should compile");
            assert!(plan.tun_gateway.is_some());
        }

        #[cfg(any(not(feature = "tun-gateway"), not(target_os = "linux")))]
        {
            let error = match ValidatedServerPlan::compile(config) {
                Ok(_) => panic!("disabled TUN feature must not ignore tunGateway"),
                Err(error) => error,
            };
            #[cfg(not(feature = "tun-gateway"))]
            assert!(error.to_string().contains("feature is disabled"));
            #[cfg(all(feature = "tun-gateway", not(target_os = "linux")))]
            assert!(error.to_string().contains("requires a Linux"));
        }
    }

    #[cfg(all(feature = "xray-tun", target_os = "linux"))]
    #[test]
    fn xray_tun_inbound_compiles_as_a_device_plan_without_socket_listener() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [{
                    "protocol": "tun",
                    "tag": "xray-tun",
                    "settings": {
                        "name": "config-test-tun",
                        "gateway": ["10.20.0.1/24"]
                    }
                }],
                "outbounds": [{"protocol": "freedom", "tag": "direct"}]
            }))
            .expect("parse Xray TUN inbound config");

        let plan = ValidatedServerPlan::compile(config)
            .expect("Xray TUN should compile to its device-backed plan");
        assert!(plan.inbounds.is_empty());
        assert_eq!(plan.xray_tuns.len(), 1);
        assert_eq!(plan.xray_tuns[0].tag(), "xray-tun");
    }

    #[cfg(not(feature = "xray-tun"))]
    #[test]
    fn xray_tun_inbound_is_rejected_when_feature_is_disabled() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [{
                    "protocol": "tun",
                    "tag": "xray-tun",
                    "settings": {}
                }],
                "outbounds": [{"protocol": "freedom", "tag": "direct"}]
            }))
            .expect("parse Xray TUN inbound config");

        let error = match ValidatedServerPlan::compile(config) {
            Ok(_) => panic!("disabled Xray TUN must fail instead of being ignored"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("xray-tun"), "{error}");
        assert!(error.to_string().contains("disabled"), "{error}");
    }

    #[test]
    fn tun_gateway_rejects_unknown_fields_in_its_chimera_extension() {
        let error = serde_json::from_value::<crate::config::def::LiteralConfig>(
            serde_json::json!({
                "inbounds": [],
                "outbounds": [],
                "tunGateway": {
                    "name": "site-tun",
                    "address": "10.254.0.1/24",
                    "inboundTag": "office-tun",
                    "unknownTunOption": 9000
                }
            }),
        )
        .expect_err("unsupported config fields must not be silently ignored");
        assert!(
            error
                .to_string()
                .contains("unknown field `unknownTunOption`")
        );
    }

    #[test]
    fn tun_gateway_mtu_is_a_recognized_chimera_extension_field() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [],
                "outbounds": [],
                "tunGateway": {
                    "name": "site-tun",
                    "address": "10.254.0.1/24",
                    "inboundTag": "office-tun",
                    "mtu": 1280
                }
            }))
            .expect("parse configured Chimera tunGateway MTU");

        assert_eq!(config.tun_gateway.expect("tunGateway").mtu, 1280);
    }

    #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
    #[test]
    fn tun_gateway_tag_cannot_alias_a_listener_inbound_tag() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [{
                    "tag": "office-tun",
                    "listen": "127.0.0.1",
                    "port": 1080,
                    "protocol": "dokodemo-door",
                    "settings": {"address": "127.0.0.1"}
                }],
                "outbounds": [],
                "tunGateway": {
                    "name": "site-tun",
                    "address": "10.254.0.1/24",
                    "inboundTag": "office-tun"
                }
            }))
            .expect("parse duplicate TUN inbound tag config");

        let error = match ValidatedServerPlan::compile(config) {
            Ok(_) => panic!("TUN identity must not alias a listener inbound"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("duplicates a configured inbound tag")
        );
    }

    #[cfg(feature = "vless-reverse")]
    #[test]
    fn reverse_bridge_outbound_counts_as_server_component() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [],
                "outbounds": [{
                    "tag": "reverse-bridge",
                    "protocol": "vless",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": 443,
                        "id": "3ac9b383-75a1-431c-8184-106c80eb2273",
                        "encryption": "none",
                        "reverse": {"tag": "bridge-in"}
                    }
                }]
            }))
            .expect("parse bridge-only config");

        ValidatedServerPlan::compile(config)
            .expect("compile bridge-only config")
            .ensure_server_component()
            .expect("supervised Reverse Bridge is a server component");
    }

    #[cfg(feature = "vless-reverse")]
    #[test]
    fn reverse_inbound_waits_for_an_authenticated_holder_before_publication() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": 443,
                    "protocol": "vless",
                    "tag": "reverse-in",
                    "settings": {
                        "clients": [{
                            "id": "3ac9b383-75a1-431c-8184-106c80eb2273",
                            "reverse": {"tag": "reverse-out"}
                        }],
                        "decryption": "none"
                    }
                }],
                "outbounds": []
            }))
            .expect("parse Reverse capability config");

        let plan = ValidatedServerPlan::compile(config)
            .expect("compile Reverse capability");
        assert!(plan.outbounds.iter().all(|out| out.tag != "reverse-out"));
    }

    #[cfg(feature = "vless-reverse")]
    #[test]
    fn reverse_tag_conflict_with_static_outbound_fails_before_startup() {
        let config: crate::config::def::LiteralConfig =
            serde_json::from_value(serde_json::json!({
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": 443,
                    "protocol": "vless",
                    "tag": "reverse-in",
                    "settings": {
                        "clients": [{
                            "id": "3ac9b383-75a1-431c-8184-106c80eb2273",
                            "reverse": {"tag": "shared-out"}
                        }],
                        "decryption": "none"
                    }
                }],
                "outbounds": [{
                    "tag": "shared-out",
                    "protocol": "freedom"
                }]
            }))
            .expect("parse conflicting Reverse capability config");

        let error = match ValidatedServerPlan::compile(config) {
            Ok(_) => panic!("Reverse tag must not shadow a static outbound"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("VLESS Reverse tag shared-out conflicts"),
            "{error}"
        );
    }

    #[test]
    fn prepare_server_runtime_applies_root_xray_policy() {
        let config: crate::config::def::LiteralConfig = serde_json::from_str(
            r#"{
                "inbounds": [],
                "outbounds": [],
                "policy": {"levels": {"7": {"handshake": 2}}}
            }"#,
        )
        .expect("parse root policy config");
        let prepared = prepare_server_runtime(config, None, None)
            .expect("prepare server runtime");
        assert_eq!(
            prepared.runtime_state.xray_handshake_timeout_for_level(7),
            Duration::from_secs(2)
        );
        assert_eq!(
            prepared.runtime_state.xray_handshake_timeout_for_level(8),
            Duration::from_secs(60)
        );
    }

    #[tokio::test]
    async fn prepare_server_runtime_uses_configured_dns_hosts() {
        let config: crate::config::def::LiteralConfig = serde_json::from_str(
            r#"{
                "inbounds": [],
                "outbounds": [],
                "dns": {"hosts": {
                    "domain:example.com": "192.0.2.10",
                    "alias.example": "mapped.example",
                    "mapped.example": "192.0.2.11"
                }}
            }"#,
        )
        .expect("parse dns hosts config");
        let prepared = prepare_server_runtime(config, None, None)
            .expect("prepare server runtime with dns hosts");
        let location = NetLocation::from_str("WWW.EXAMPLE.COM.:8443", None)
            .expect("parse mapped domain");

        assert_eq!(
            prepared
                .runtime_state
                .data_plane()
                .resolver()
                .resolve_location(&location)
                .await
                .expect("resolve configured host"),
            vec!["192.0.2.10:8443".parse().unwrap()]
        );
        let alias = NetLocation::from_str("alias.example:8443", None)
            .expect("parse proxied mapped domain");
        assert_eq!(
            prepared
                .runtime_state
                .data_plane()
                .resolver()
                .resolve_location(&alias)
                .await
                .expect("resolve proxied configured host"),
            vec!["192.0.2.11:8443".parse().unwrap()]
        );
    }

    #[test]
    fn prepare_server_runtime_does_not_bind_inbound_listeners() {
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0))
            .expect("allocate an inbound test port");
        let port = probe.local_addr().expect("read test port").port();
        drop(probe);
        let config: crate::config::def::LiteralConfig =
            serde_json::from_str(&format!(
                r#"{{
                    "inbounds": [{{
                        "tag": "prepared-only",
                        "listen": "127.0.0.1",
                        "port": {port},
                        "protocol": "dokodemo-door",
                        "settings": {{"address": "example.com", "port": 80}},
                        "streamSettings": {{"network": "tcp"}}
                    }}],
                    "outbounds": [{{"tag": "direct", "protocol": "freedom"}}]
                }}"#
            ))
            .expect("parse prepared-only config");

        let _prepared = prepare_server_runtime(config, None, None)
            .expect("prepare server runtime without binding");
        std::net::TcpListener::bind(("127.0.0.1", port))
            .expect("preparation must not bind the inbound listener");
    }

    fn make_inbound(tag: &str, port: u16) -> ServerConfig {
        ServerConfig {
            tag: tag.to_string(),
            bind_location: BindLocation::Address(NetLocation::new(
                Address::from("127.0.0.1").expect("valid ip"),
                port,
            )),
            protocol: ServerProxyConfig::DokodemoDoor {
                config: DokodemoDoorConfig {
                    target: NetLocation::new(
                        Address::from("127.0.0.1").expect("valid ip"),
                        port,
                    ),
                    follow_redirect: false,
                    user_level: 0,
                },
            },
            transport: Transport::Tcp,
            quic_settings: None,
            sniffing: None,
            tcp_socket_policy: None,
        }
    }

    fn make_tunnel_inbound(tag: &str, listen: &str) -> ServerConfig {
        ServerConfig {
            tag: tag.to_string(),
            bind_location: BindLocation::Address(NetLocation::new(
                Address::from(listen).expect("valid abstract API name"),
                0,
            )),
            protocol: ServerProxyConfig::Tunnel,
            transport: Transport::Tcp,
            quic_settings: None,
            sniffing: None,
            tcp_socket_policy: None,
        }
    }

    fn make_tcp_tunnel_inbound(tag: &str, listen: &str, port: u16) -> ServerConfig {
        ServerConfig {
            tag: tag.to_string(),
            bind_location: BindLocation::Address(NetLocation::new(
                Address::from(listen).expect("valid API bind address"),
                port,
            )),
            protocol: ServerProxyConfig::Tunnel,
            transport: Transport::Tcp,
            quic_settings: None,
            sniffing: None,
            tcp_socket_policy: None,
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn abstract_api_listen_validates_namespace_name() {
        assert_eq!(
            ApiListen::abstract_unix("@/run/chimera/xtls.sock")
                .expect("slashes are valid bytes in the abstract namespace"),
            ApiListen::AbstractUnix("/run/chimera/xtls.sock".into())
        );
        assert!(ApiListen::abstract_unix("@").is_err());
        assert!(ApiListen::abstract_unix("chimera-api").is_err());
        assert!(ApiListen::abstract_unix(&format!("@{}", "a".repeat(108))).is_err());
    }

    #[test]
    fn resolve_api_config_prefers_explicit_listen() {
        let api = ApiConfig {
            session_inbounds: Vec::new(),
            tag: Some("api".into()),
            services: vec!["StatsService".into()],
            listen: Some("127.0.0.1:7000".into()),
        };
        let routing = RoutingConfig {
            rules: vec![RuleConfig {
                inbound_tag: vec!["api-in".into()],
                outbound_tag: Some("api".into()),
                ..RuleConfig::default()
            }],
            ..RoutingConfig::default()
        };
        let inbounds = vec![make_inbound("api-in", 61000)];

        let resolved = resolve_api_config(Some(&api), Some(&routing), &inbounds)
            .expect("api config should resolve");

        assert_eq!(
            resolved.listen,
            Some(ApiListen::Tcp(
                "127.0.0.1:7000".parse().expect("valid API listen")
            ))
        );
        assert!(resolved.inbound_tag.is_none());
    }

    #[test]
    fn resolve_api_config_rejects_api_tag_without_routing() {
        let api = ApiConfig {
            session_inbounds: Vec::new(),
            tag: Some("chimera-api".into()),
            services: vec!["StatsService".into()],
            listen: None,
        };

        let error = match resolve_api_config(Some(&api), None, &[]) {
            Ok(_) => panic!("api.tag without routing must fail closed"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("api tag chimera-api requires a routing rule")
        );
    }

    #[test]
    fn resolve_api_config_rejects_unreferenced_api_tag() {
        let api = ApiConfig {
            session_inbounds: Vec::new(),
            tag: Some("chimera-api".into()),
            services: vec!["StatsService".into()],
            listen: None,
        };
        let routing = RoutingConfig {
            rules: vec![RuleConfig {
                inbound_tag: vec!["other-api-in".into()],
                outbound_tag: Some("other-api".into()),
                ..RuleConfig::default()
            }],
            ..RoutingConfig::default()
        };

        let error = match resolve_api_config(Some(&api), Some(&routing), &[]) {
            Ok(_) => panic!("unreferenced api.tag must fail closed"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains(
                "api tag chimera-api is not referenced by any routing rule"
            )
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_api_config_uses_abstract_tunnel_for_api_tag() {
        let api = ApiConfig {
            session_inbounds: Vec::new(),
            tag: Some("chimera-api".into()),
            services: vec!["StatsService".into(), "HandlerService".into()],
            listen: None,
        };
        let routing = RoutingConfig {
            rules: vec![RuleConfig {
                inbound_tag: vec!["chimera-api-in".into()],
                outbound_tag: Some("chimera-api".into()),
                ..RuleConfig::default()
            }],
            ..RoutingConfig::default()
        };
        let inbounds = vec![make_tunnel_inbound("chimera-api-in", "@chimera-api")];

        let resolved = resolve_api_config(Some(&api), Some(&routing), &inbounds)
            .expect("abstract API tunnel should resolve from routing");

        assert_eq!(
            resolved.listen,
            Some(ApiListen::AbstractUnix("chimera-api".into()))
        );
        assert_eq!(resolved.inbound_tag.as_deref(), Some("chimera-api-in"));
    }

    #[test]
    fn resolve_api_config_uses_tcp_tunnel_for_api_tag() {
        let api = ApiConfig {
            session_inbounds: Vec::new(),
            tag: Some("api".into()),
            services: vec!["HandlerService".into(), "StatsService".into()],
            listen: None,
        };
        let routing = RoutingConfig {
            rules: vec![RuleConfig {
                inbound_tag: vec!["api".into()],
                outbound_tag: Some("api".into()),
                ..RuleConfig::default()
            }],
            ..RoutingConfig::default()
        };
        let inbounds = vec![make_tcp_tunnel_inbound("api", "127.0.0.1", 62789)];

        let resolved = resolve_api_config(Some(&api), Some(&routing), &inbounds)
            .expect("TCP API tunnel should resolve from routing");

        assert_eq!(
            resolved.listen,
            Some(ApiListen::Tcp(
                "127.0.0.1:62789".parse().expect("valid API listen")
            ))
        );
        assert_eq!(resolved.inbound_tag.as_deref(), Some("api"));
    }

    #[test]
    fn unclaimed_tunnel_cannot_run_as_proxy_inbound() {
        let inbounds = vec![make_tunnel_inbound("chimera-api-in", "@chimera-api")];
        let resolved = resolve_api_config(None, None, &inbounds)
            .expect("absence of api config should resolve to no API listener");

        let error = ensure_api_tunnels_are_control_only(&inbounds, &resolved)
            .expect_err("unclaimed tunnel must fail closed");
        assert!(error.to_string().contains(
            "tunnel inbound chimera-api-in is reserved for api.tag routing"
        ));
    }

    #[test]
    fn resolve_api_config_uses_routing_rule_for_api_tag() {
        let api = ApiConfig {
            session_inbounds: Vec::new(),
            tag: Some("REMNAWAVE_API".into()),
            services: vec!["HandlerService".into()],
            listen: None,
        };
        let routing = RoutingConfig {
            rules: vec![RuleConfig {
                inbound_tag: vec!["REMNAWAVE_API_INBOUND".into()],
                outbound_tag: Some("REMNAWAVE_API".into()),
                ..RuleConfig::default()
            }],
            ..RoutingConfig::default()
        };
        let inbounds = vec![make_inbound("REMNAWAVE_API_INBOUND", 61000)];

        let resolved = resolve_api_config(Some(&api), Some(&routing), &inbounds)
            .expect("api inbound should resolve from routing");

        assert_eq!(
            resolved.listen,
            Some(ApiListen::Tcp(
                "127.0.0.1:61000".parse().expect("valid API listen")
            ))
        );
        assert_eq!(
            resolved.inbound_tag.as_deref(),
            Some("REMNAWAVE_API_INBOUND")
        );
    }
}
