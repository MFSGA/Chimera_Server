//! Explicit preparation, startup and supervision for the dedicated HY2 binary.

use std::time::Duration;

use crate::{
    Error, LiteralConfig, RuntimeState, ServerProxyConfig,
    config::Transport,
    install_configured_user_domain_policy, log,
    server::{
        ServerServiceTask, ServerStartupConfig, plan::ValidatedServerPlan,
        start_server_resources, supervise_server,
    },
};

/// Validated HY2 configuration awaiting runtime and listener startup.
pub struct Hysteria2Plan {
    plan: ValidatedServerPlan,
}

impl Hysteria2Plan {
    /// Compile configuration and reject components outside this dedicated server.
    pub fn compile(config: LiteralConfig) -> Result<Self, Error> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        if config.api.is_some()
            || config.mcp.is_some()
            || config.metrics.is_some()
            || config.observatory.is_some()
            || config.burst_observatory.is_some()
            || config.tun_gateway.is_some()
        {
            return Err(Error::InvalidConfig(
                "the dedicated Hysteria2 server does not start control-plane services".into(),
            ));
        }
        let plan = ValidatedServerPlan::compile(config)?;
        if plan.inbounds.is_empty()
            || plan.inbounds.iter().any(|inbound| {
                !matches!(inbound.protocol, ServerProxyConfig::Hysteria2 { .. })
                    || !matches!(inbound.transport, Transport::Quic)
            })
        {
            return Err(Error::InvalidConfig(
                "the dedicated Hysteria2 server requires Hysteria2 QUIC inbounds only".into(),
            ));
        }
        Ok(Self { plan })
    }

    /// Build shared runtime state; listeners are not started by this method.
    pub fn prepare(self) -> Result<PreparedHysteria2, Error> {
        let plan = self.plan;
        let runtime = RuntimeState::new_with_resolver(
            plan.inbounds,
            plan.outbounds,
            plan.resolver,
        );
        runtime.replace_policy(plan.policy.as_ref());
        install_configured_user_domain_policy(
            &runtime,
            plan.user_domain_access.as_ref(),
        )?;
        runtime.replace_routing(plan.routing);
        Ok(PreparedHysteria2 {
            runtime,
            drain_timeout: plan.shutdown_grace_period,
        })
    }
}

/// Install logging and the TLS crypto provider before preparing the server.
pub fn initialize(config: &LiteralConfig, cwd: Option<&str>) -> Result<(), Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    log::init(config.log.as_ref(), cwd, None)
}

/// Runtime state ready to bind configured HY2 listeners.
pub struct PreparedHysteria2 {
    runtime: RuntimeState,
    drain_timeout: Duration,
}

impl PreparedHysteria2 {
    /// Bind listeners and publish readiness, rolling back on failure.
    pub async fn start(self) -> Result<RunningHysteria2, Error> {
        let tasks = start_server_resources(
            &self.runtime,
            ServerStartupConfig {
                mcp: None,
                mcp_configured_without_listen: false,
                metrics: None,
                skip_inbound_tag: None,
                observatory: None,
                burst_observatory: None,
                api: None,
                #[cfg(feature = "api")]
                api_listen: None,
                #[cfg(feature = "vless-reverse")]
                reverse_bridge_plans: Vec::new(),
                #[cfg(all(feature = "tun-gateway", target_os = "linux"))]
                tun_gateway: None,
                #[cfg(all(feature = "xray-tun", target_os = "linux"))]
                xray_tuns: Vec::new(),
            },
            self.drain_timeout,
        )
        .await?;
        Ok(RunningHysteria2 {
            runtime: self.runtime,
            tasks,
            drain_timeout: self.drain_timeout,
        })
    }
}

/// Owns active listeners and supervises shutdown and listener failures.
#[must_use = "call supervise() so shutdown signals and listener failures are handled"]
pub struct RunningHysteria2 {
    runtime: RuntimeState,
    tasks: Vec<ServerServiceTask>,
    drain_timeout: Duration,
}

impl RunningHysteria2 {
    /// Wait for shutdown or failure, then drain and release server resources.
    pub async fn supervise(self) -> Result<(), Error> {
        supervise_server(&self.runtime, self.tasks, self.drain_timeout).await
    }
}

#[cfg(test)]
mod tests {
    use super::Hysteria2Plan;
    use crate::{ConfigType, Error};
    use serde_json::{Value, json};

    fn hysteria2_inbound() -> Value {
        json!({
            "tag": "hy2",
            "port": 8443,
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "users": [{"auth": "test-secret", "email": "test"}]
            },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "hysteriaSettings": {"version": 2},
                "tlsSettings": {
                    "alpn": ["h3"],
                    "certificates": [{
                        "certificateFile": "test.crt",
                        "keyFile": "test.key"
                    }]
                }
            }
        })
    }

    fn compile_config(inbounds: Vec<Value>) -> Result<super::Hysteria2Plan, Error> {
        let input = json!({
            "inbounds": inbounds,
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let config = ConfigType::Str(input.to_string()).try_parse(None)?;
        Hysteria2Plan::compile(config)
    }

    #[test]
    fn accepts_hysteria2_quic_inbound() {
        assert!(compile_config(vec![hysteria2_inbound()]).is_ok());
    }

    #[cfg(feature = "vless")]
    #[test]
    fn rejects_mixed_hysteria2_and_non_hysteria_inbounds() {
        let vless = json!({
            "tag": "vless",
            "port": 10085,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": "3ac9b383-75a1-431c-8184-106c80eb2273"}],
                "decryption": "none"
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        });
        let Err(Error::InvalidConfig(error)) =
            compile_config(vec![hysteria2_inbound(), vless])
        else {
            panic!("expected mixed inbound configuration to be rejected");
        };
        assert!(error.contains("Hysteria2 QUIC"), "{error}");
    }

    #[test]
    fn rejects_control_plane_and_empty_inbounds() {
        for (input, message) in [
            (
                r#"{"inbounds":[],"outbounds":[],"mcp":{}}"#,
                "control-plane",
            ),
            (r#"{"inbounds":[],"outbounds":[]}"#, "Hysteria2 QUIC"),
        ] {
            let config = ConfigType::Str(input.into()).try_parse(None).unwrap();
            let Err(Error::InvalidConfig(error)) = Hysteria2Plan::compile(config)
            else {
                panic!("expected invalid configuration");
            };
            assert!(error.contains(message), "{error}");
        }
    }
}
