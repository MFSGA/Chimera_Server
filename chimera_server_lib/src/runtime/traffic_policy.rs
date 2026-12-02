use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use crate::{config::def::PolicyConfig, traffic::TrafficContext};

use super::{PolicyRelayTimeouts, PolicySystemStats, PolicyUserStats};

/// Read-only policy capability for traffic accounting and relay behavior.
/// It owns only the shared policy publication, not the rest of server runtime.
#[derive(Debug, Clone)]
pub(crate) struct TrafficPolicyRuntime {
    policy: Arc<RwLock<PolicyConfig>>,
}

impl TrafficPolicyRuntime {
    pub(super) fn new(policy: Arc<RwLock<PolicyConfig>>) -> Self {
        Self { policy }
    }

    pub(crate) fn xray_handshake_timeout_for_level(&self, level: u32) -> Duration {
        const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 60;
        let seconds = self
            .policy
            .read()
            .expect("runtime policy lock poisoned")
            .levels
            .get(&level)
            .and_then(Option::as_ref)
            .and_then(|policy| policy.handshake)
            .map(u64::from)
            .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT_SECS);
        Duration::from_secs(seconds)
    }

    pub(crate) fn xray_connection_idle_timeout_for_level(
        &self,
        level: u32,
    ) -> Duration {
        const DEFAULT_CONNECTION_IDLE_TIMEOUT_SECS: u64 = 300;
        let seconds = self
            .policy
            .read()
            .expect("runtime policy lock poisoned")
            .levels
            .get(&level)
            .and_then(Option::as_ref)
            .and_then(|policy| policy.connection_idle)
            .map(u64::from)
            .unwrap_or(DEFAULT_CONNECTION_IDLE_TIMEOUT_SECS);
        Duration::from_secs(seconds)
    }

    pub(crate) fn policy_user_stats(&self, level: u32) -> PolicyUserStats {
        let policy = self.policy.read().expect("runtime policy lock poisoned");
        let level_policy = policy.levels.get(&level).and_then(Option::as_ref);
        PolicyUserStats {
            uplink: level_policy.is_some_and(|policy| policy.stats_user_uplink),
            downlink: level_policy.is_some_and(|policy| policy.stats_user_downlink),
            online: level_policy.is_some_and(|policy| policy.stats_user_online),
        }
    }

    pub(crate) fn policy_system_stats(&self) -> PolicySystemStats {
        let policy = self.policy.read().expect("runtime policy lock poisoned");
        let system = policy.system.as_ref();
        PolicySystemStats {
            inbound_uplink: system.is_some_and(|policy| policy.stats_inbound_uplink),
            inbound_downlink: system
                .is_some_and(|policy| policy.stats_inbound_downlink),
            outbound_uplink: system
                .is_some_and(|policy| policy.stats_outbound_uplink),
            outbound_downlink: system
                .is_some_and(|policy| policy.stats_outbound_downlink),
        }
    }

    pub(crate) fn apply_traffic_stats_policy(&self, context: &mut TrafficContext) {
        let user = self.policy_user_stats(context.user_level);
        let system = self.policy_system_stats();
        context.set_user_stats_policy(user.uplink, user.downlink, user.online);
        context.set_system_stats_policy(
            system.inbound_uplink,
            system.inbound_downlink,
            system.outbound_uplink,
            system.outbound_downlink,
        );
    }

    pub(crate) fn policy_relay_timeouts(&self, level: u32) -> PolicyRelayTimeouts {
        const DEFAULT_CONNECTION_IDLE_TIMEOUT_SECS: u64 = 300;
        const DEFAULT_UPLINK_ONLY_TIMEOUT_SECS: u64 = 1;
        const DEFAULT_DOWNLINK_ONLY_TIMEOUT_SECS: u64 = 1;

        let policy = self.policy.read().expect("runtime policy lock poisoned");
        let level_policy = policy.levels.get(&level).and_then(Option::as_ref);
        let buffer_size = level_policy
            .and_then(|policy| policy.buffer_size)
            .filter(|size| *size >= 0)
            .map(|kibibytes| {
                usize::try_from(kibibytes)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(1024)
                    .max(1)
            });

        PolicyRelayTimeouts {
            connection_idle: Some(Duration::from_secs(
                level_policy
                    .and_then(|policy| policy.connection_idle)
                    .map(u64::from)
                    .unwrap_or(DEFAULT_CONNECTION_IDLE_TIMEOUT_SECS),
            )),
            uplink_only: Some(Duration::from_secs(
                level_policy
                    .and_then(|policy| policy.uplink_only)
                    .map(u64::from)
                    .unwrap_or(DEFAULT_UPLINK_ONLY_TIMEOUT_SECS),
            )),
            downlink_only: Some(Duration::from_secs(
                level_policy
                    .and_then(|policy| policy.downlink_only)
                    .map(u64::from)
                    .unwrap_or(DEFAULT_DOWNLINK_ONLY_TIMEOUT_SECS),
            )),
            buffer_size,
        }
    }
}
