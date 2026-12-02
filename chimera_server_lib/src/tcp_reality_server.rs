//! Explicit preparation, startup and supervision for the dedicated TCP REALITY binary.

use std::time::Duration;

use crate::{
    Error, LiteralConfig, RuntimeState, install_configured_user_domain_policy,
    is_tcp_reality_server, log,
    server::{
        ServerServiceTask, ServerStartupConfig, plan::ValidatedServerPlan,
        start_server_resources, supervise_server,
    },
};

/// Validated TCP REALITY configuration awaiting runtime and listener startup.
pub struct TcpRealityPlan {
    plan: ValidatedServerPlan,
}

impl TcpRealityPlan {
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
                "the dedicated TCP REALITY server does not start control-plane services"
                    .into(),
            ));
        }

        let plan = ValidatedServerPlan::compile(config)?;
        if plan.inbounds.is_empty() {
            return Err(Error::InvalidConfig(
                "tcp+reality server requires at least one tcp+reality or tcp+reality+vision inbound"
                    .into(),
            ));
        }
        for inbound in &plan.inbounds {
            if !is_tcp_reality_server(inbound) {
                return Err(Error::InvalidConfig(format!(
                    "inbound {} is not a tcp+reality or tcp+reality+vision server",
                    inbound.tag
                )));
            }
        }

        Ok(Self { plan })
    }

    /// Build shared runtime state; listeners are not started by this method.
    pub fn prepare(self) -> Result<PreparedTcpReality, Error> {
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
        Ok(PreparedTcpReality {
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

/// Runtime state ready to bind configured TCP REALITY listeners.
pub struct PreparedTcpReality {
    runtime: RuntimeState,
    drain_timeout: Duration,
}

impl PreparedTcpReality {
    /// Bind listeners and publish readiness, rolling back on failure.
    pub async fn start(self) -> Result<RunningTcpReality, Error> {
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
        Ok(RunningTcpReality {
            runtime: self.runtime,
            tasks,
            drain_timeout: self.drain_timeout,
        })
    }
}

/// Owns active listeners. Call [`supervise`](Self::supervise) to drain and stop them.
#[must_use = "call supervise() so shutdown signals and listener failures are handled"]
pub struct RunningTcpReality {
    runtime: RuntimeState,
    tasks: Vec<ServerServiceTask>,
    drain_timeout: Duration,
}

impl RunningTcpReality {
    /// Wait for shutdown or failure, then drain and release server resources.
    pub async fn supervise(self) -> Result<(), Error> {
        supervise_server(&self.runtime, self.tasks, self.drain_timeout).await
    }
}

#[cfg(all(test, feature = "vless"))]
mod tests {
    use super::TcpRealityPlan;
    use crate::{ConfigType, Error};
    use serde_json::{Value, json};

    fn reality_inbound() -> Value {
        json!({
            "tag": "reality",
            "listen": "127.0.0.1",
            "port": 443,
            "protocol": "vless",
            "settings": {
                "clients": [{
                    "id": "3ac9b383-75a1-431c-8184-106c80eb2273",
                    "flow": "xtls-rprx-vision"
                }],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "dest": "www.apple.com:443",
                    "serverNames": ["www.apple.com"],
                    "privateKey": "dnprBfWdJgo5yaGClSaZ12TZW-SiD988YmjDKOhXLKI",
                    "shortIds": ["4ac97aaf8b9b0356"]
                }
            }
        })
    }

    fn compile_config(inbounds: Vec<Value>) -> Result<TcpRealityPlan, Error> {
        let input = json!({
            "inbounds": inbounds,
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let config = ConfigType::Str(input.to_string()).try_parse(None)?;
        TcpRealityPlan::compile(config)
    }

    #[test]
    fn accepts_tcp_reality_vision_inbound() {
        assert!(compile_config(vec![reality_inbound()]).is_ok());
    }

    #[test]
    fn rejects_mixed_reality_and_non_reality_inbounds() {
        let socks = json!({
            "tag": "socks",
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {"auth": "noauth"},
            "streamSettings": {"network": "tcp"}
        });
        let Err(Error::InvalidConfig(error)) =
            compile_config(vec![reality_inbound(), socks])
        else {
            panic!("expected mixed inbound configuration to be rejected");
        };
        assert!(error.contains("not a tcp+reality"), "{error}");
    }

    #[test]
    fn rejects_control_plane_and_empty_inbounds() {
        let config =
            ConfigType::Str(r#"{"inbounds":[],"outbounds":[],"mcp":{}}"#.into())
                .try_parse(None)
                .unwrap();
        let Err(Error::InvalidConfig(error)) = TcpRealityPlan::compile(config)
        else {
            panic!("expected control-plane configuration to be rejected");
        };
        assert!(error.contains("control-plane"), "{error}");

        let Err(Error::InvalidConfig(error)) = compile_config(Vec::new()) else {
            panic!("expected empty inbounds to be rejected");
        };
        assert!(error.contains("at least one tcp+reality"), "{error}");
    }
}
