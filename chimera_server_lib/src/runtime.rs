use std::{
    collections::HashMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use tokio::{sync::broadcast, task::JoinHandle};

#[cfg(feature = "vless")]
use crate::config::server_config::VlessUser;
#[cfg(feature = "hysteria")]
use crate::handler::hysteria2::connection::HysteriaUserStore;
#[cfg(feature = "shadowsocks")]
use crate::handler::shadowsocks::ShadowsocksUserStore;
#[cfg(feature = "trojan")]
use crate::handler::trojan::TrojanUserStore;
#[cfg(feature = "vless")]
use crate::handler::vless_handler::CompiledVlessUsers;
#[cfg(feature = "wireguard")]
use crate::inbound::AlterInboundError;
#[cfg(feature = "wireguard")]
use crate::wireguard::WireGuardPeerStore;
#[cfg(feature = "vmess")]
use crate::{
    config::server_config::VmessUser, handler::vmess::vmess_handler::VmessUserStore,
};
use crate::{
    config::{def::PolicyConfig, server_config::ServerConfig},
    inbound::{InboundFailure, InboundManager},
    resolver::{NativeResolver, Resolver},
    routing_state::{OutboundObservation, RoutingEvent, RoutingInput, RoutingState},
    session_tasks::{ConnectionTaskOwner, ConnectionTaskShutdown},
    traffic::TrafficContext,
    user_domain::{
        UserDomainAccessAuditContext, UserDomainAccessAuditEvent,
        UserDomainAccessFailure, UserDomainAccessPublication,
        UserDomainAccessRevision, UserDomainAccessStatus, parse_publication,
    },
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PolicyUserStats {
    pub uplink: bool,
    pub downlink: bool,
    pub online: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PolicySystemStats {
    pub inbound_uplink: bool,
    pub inbound_downlink: bool,
    pub outbound_uplink: bool,
    pub outbound_downlink: bool,
}

/// Fully resolved TCP policy. Missing configuration uses the defaults below,
/// while an explicit zero remains a zero-duration timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PolicyRelayTimeouts {
    pub connection_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
    pub buffer_size: Option<usize>,
}

impl Default for PolicyRelayTimeouts {
    fn default() -> Self {
        Self {
            connection_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
            buffer_size: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OutboundSummary {
    pub tag: String,
    pub protocol: String,
    pub proxy_settings_type: Option<String>,
    pub proxy_settings_value: Option<Vec<u8>>,
    pub sender_settings_type: Option<String>,
    pub sender_settings_value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RuntimeLifecycleState {
    Starting = 0,
    Running = 1,
    Draining = 2,
    Stopped = 3,
    Failed = 4,
}

impl RuntimeLifecycleState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Draining => "draining",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }

    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Starting,
            1 => Self::Running,
            2 => Self::Draining,
            3 => Self::Stopped,
            4 => Self::Failed,
            _ => unreachable!("invalid runtime lifecycle state"),
        }
    }
}

mod data_plane;
#[cfg(feature = "vless-reverse")]
mod reverse;
use data_plane::DataPlaneState;
#[cfg(feature = "vless-reverse")]
pub(crate) use reverse::ReverseOwner;
mod outbound_routing;
pub(crate) use outbound_routing::OutboundRoutingRuntime;
use outbound_routing::RoutingPublication;
mod traffic_policy;
pub use data_plane::{DataPlaneRuntime, InboundHandshakeRuntime};
#[cfg(feature = "hysteria")]
pub(crate) use traffic_policy::TrafficPolicyRuntime;

#[derive(Debug, Clone)]
pub struct RuntimeState {
    data_plane: DataPlaneRuntime,
    lifecycle: Arc<AtomicU8>,
}

// Runtime/control-plane methods are consumed through feature-selected services and
// dynamic inbound handlers, so a library-only build cannot see every call edge.
#[allow(dead_code)]
impl RuntimeState {
    pub fn data_plane(&self) -> DataPlaneRuntime {
        self.data_plane.clone()
    }

    pub fn new(
        inbounds: Vec<ServerConfig>,
        outbounds: Vec<OutboundSummary>,
    ) -> Self {
        Self::new_with_resolver(inbounds, outbounds, Arc::new(NativeResolver::new()))
    }

    pub(crate) fn new_with_resolver(
        inbounds: Vec<ServerConfig>,
        outbounds: Vec<OutboundSummary>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        #[cfg(feature = "vless-reverse")]
        let reverse_portals =
            crate::handler::vless_reverse::portal::ReversePortalRegistry::new(
                outbounds
                    .iter()
                    .filter(|outbound| outbound.protocol == "vless-reverse")
                    .map(|outbound| outbound.tag.clone()),
            );
        let state = Arc::new(DataPlaneState {
            inbound_manager: Arc::new(InboundManager::new(inbounds)),
            outbound_routing: OutboundRoutingRuntime::new(
                RoutingState::default(),
                outbounds,
            ),
            policy: Arc::new(RwLock::new(PolicyConfig::default())),
            resolver,
            connection_tasks: ConnectionTaskOwner::default(),
            #[cfg(feature = "vless-reverse")]
            reverse_portals,
        });
        Self {
            data_plane: DataPlaneRuntime(state, Default::default()),
            lifecycle: Arc::new(AtomicU8::new(
                RuntimeLifecycleState::Starting as u8,
            )),
        }
    }

    pub(crate) fn lifecycle_state(&self) -> RuntimeLifecycleState {
        RuntimeLifecycleState::from_u8(self.lifecycle.load(Ordering::Acquire))
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.lifecycle_state() == RuntimeLifecycleState::Running
            && !self.data_plane.0.inbound_manager.has_unhealthy_inbound()
    }

    pub(crate) fn unhealthy_inbound(&self) -> Option<InboundFailure> {
        self.data_plane.0.inbound_manager.unhealthy_inbound()
    }

    pub(crate) async fn wait_for_inbound_failure(&self) -> InboundFailure {
        self.data_plane.0.inbound_manager.wait_for_failure().await
    }

    pub(crate) fn mark_running(&self) -> bool {
        self.lifecycle
            .compare_exchange(
                RuntimeLifecycleState::Starting as u8,
                RuntimeLifecycleState::Running as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(crate) fn begin_draining(&self) -> bool {
        loop {
            let current = self.lifecycle.load(Ordering::Acquire);
            let state = RuntimeLifecycleState::from_u8(current);
            match state {
                RuntimeLifecycleState::Starting | RuntimeLifecycleState::Running => {
                    if self
                        .lifecycle
                        .compare_exchange(
                            current,
                            RuntimeLifecycleState::Draining as u8,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return true;
                    }
                }
                RuntimeLifecycleState::Draining
                | RuntimeLifecycleState::Stopped
                | RuntimeLifecycleState::Failed => return false,
            }
        }
    }

    pub(crate) fn finish_shutdown(&self, failed: bool) {
        let state = if failed {
            RuntimeLifecycleState::Failed
        } else {
            RuntimeLifecycleState::Stopped
        };
        self.lifecycle.store(state as u8, Ordering::Release);
    }

    pub(crate) fn spawn_inbound_connection<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.data_plane.0.connection_tasks.spawn(future)
    }

    pub(crate) fn close_inbound_connection_tasks(&self) -> bool {
        self.data_plane.0.connection_tasks.close()
    }

    pub(crate) async fn drain_inbound_connection_tasks(
        &self,
        grace_period: Duration,
    ) -> ConnectionTaskShutdown {
        self.data_plane
            .0
            .connection_tasks
            .drain_or_cancel(grace_period)
            .await
    }

    #[cfg(test)]
    pub(crate) fn tracked_inbound_connection_count(&self) -> usize {
        self.data_plane.0.connection_tasks.len()
    }

    pub fn replace_policy(&self, policy: Option<&PolicyConfig>) {
        *self
            .data_plane
            .0
            .policy
            .write()
            .expect("runtime policy lock poisoned") =
            policy.cloned().unwrap_or_default();
    }

    pub fn xray_handshake_timeout_for_level(&self, level: u32) -> Duration {
        self.data_plane
            .traffic_policy()
            .xray_handshake_timeout_for_level(level)
    }

    pub fn xray_connection_idle_timeout_for_level(&self, level: u32) -> Duration {
        self.data_plane
            .traffic_policy()
            .xray_connection_idle_timeout_for_level(level)
    }

    pub(crate) fn policy_user_stats(&self, level: u32) -> PolicyUserStats {
        self.data_plane.traffic_policy().policy_user_stats(level)
    }

    pub(crate) fn policy_system_stats(&self) -> PolicySystemStats {
        self.data_plane.traffic_policy().policy_system_stats()
    }

    pub(crate) fn apply_traffic_stats_policy(&self, context: &mut TrafficContext) {
        self.data_plane
            .traffic_policy()
            .apply_traffic_stats_policy(context);
    }

    pub(crate) fn inbound_manager(&self) -> Arc<InboundManager> {
        Arc::clone(&self.data_plane.0.inbound_manager)
    }

    pub fn inbounds(&self) -> Vec<ServerConfig> {
        self.data_plane.0.inbound_manager.configs()
    }

    pub fn inbound_by_tag(&self, tag: &str) -> Option<ServerConfig> {
        self.data_plane.0.inbound_manager.config_by_tag(tag)
    }

    /// Legacy low-level mutation facade.
    ///
    /// This only mutates the stored configuration view and does not run the
    /// transactional inbound lifecycle used by startup and the management API.
    #[cfg_attr(
        not(test),
        deprecated(
            note = "low-level inbound mutation bypasses transactional listener lifecycle; prefer configured startup or the management API"
        )
    )]
    pub fn with_inbound_mut<R, F>(&self, tag: &str, mutator: F) -> Option<R>
    where
        F: FnOnce(&mut ServerConfig) -> R,
    {
        self.data_plane
            .0
            .inbound_manager
            .with_config_mut(tag, mutator)
    }

    /// Legacy low-level mutation facade.
    ///
    /// This removes the stored instance directly instead of executing the
    /// generation-aware remove transaction used by the management API.
    #[cfg_attr(
        not(test),
        deprecated(
            note = "low-level inbound removal bypasses the generation-aware lifecycle transaction; prefer the management API"
        )
    )]
    pub fn remove_inbound(&self, tag: &str) -> Option<ServerConfig> {
        self.data_plane.0.inbound_manager.remove_config(tag)
    }

    /// Legacy low-level mutation facade.
    ///
    /// This publishes configuration state without binding the listener or
    /// performing the rollback transaction required for a running inbound.
    #[cfg_attr(
        not(test),
        deprecated(
            note = "low-level inbound addition does not start or transactionally publish a listener; prefer configured startup or the management API"
        )
    )]
    pub fn add_inbound(&self, inbound: ServerConfig) -> Result<(), String> {
        self.data_plane.0.inbound_manager.add_config(inbound)
    }

    /// Legacy task-registration facade retained for compatibility.
    ///
    /// Normal listener tasks are owned and published by InboundManager
    /// transactions; external callers should not assemble that ownership
    /// relationship manually.
    #[cfg_attr(
        not(test),
        deprecated(
            note = "manual inbound task registration bypasses InboundManager ownership; prefer configured startup or the management API"
        )
    )]
    pub fn register_inbound_tasks(&self, tag: &str, handles: Vec<JoinHandle<()>>) {
        self.data_plane
            .0
            .inbound_manager
            .register_tasks(tag, handles);
    }

    /// Legacy task-control facade retained for compatibility.
    ///
    /// Stopping only the registered task handles is not equivalent to the
    /// generation-aware inbound removal transaction.
    #[cfg_attr(
        not(test),
        deprecated(
            note = "stopping task handles directly bypasses the inbound removal transaction; prefer the management API"
        )
    )]
    pub async fn stop_inbound_tasks(&self, tag: &str) -> bool {
        self.data_plane.0.inbound_manager.stop_tasks(tag).await
    }

    #[cfg(feature = "vless")]
    pub(crate) fn vless_users_snapshot(
        &self,
        tag: &str,
    ) -> Option<Arc<CompiledVlessUsers>> {
        self.data_plane.0.inbound_manager.vless_users_snapshot(tag)
    }

    #[cfg(feature = "wireguard")]
    pub(crate) fn wireguard_peer_store(
        &self,
        tag: &str,
    ) -> Option<Arc<WireGuardPeerStore>> {
        self.data_plane.0.inbound_manager.wireguard_peer_store(tag)
    }

    #[cfg(feature = "wireguard")]
    pub(crate) async fn alter_wireguard_peers<E, F>(
        &self,
        tag: &str,
        update_peers: F,
    ) -> Result<(), AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&WireGuardPeerStore) -> Result<(), E> + Send,
    {
        self.data_plane
            .0
            .inbound_manager
            .alter_wireguard_peers(tag, update_peers)
            .await
    }

    #[cfg(feature = "vless")]
    pub(crate) async fn alter_inbound_users<E, F, U>(
        &self,
        tag: &str,
        update_config: F,
        update_vless_users: U,
    ) -> Result<(), crate::inbound::AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&mut Vec<VlessUser>, bool) -> Result<bool, E> + Send,
    {
        self.data_plane
            .0
            .inbound_manager
            .alter_users(self.data_plane(), tag, update_config, update_vless_users)
            .await
    }

    #[cfg(feature = "vmess")]
    pub(crate) fn vmess_user_store(&self, tag: &str) -> Option<Arc<VmessUserStore>> {
        self.data_plane.0.inbound_manager.vmess_user_store(tag)
    }

    #[cfg(feature = "trojan")]
    pub(crate) fn trojan_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<TrojanUserStore>> {
        self.data_plane.0.inbound_manager.trojan_user_store(tag)
    }

    #[cfg(feature = "hysteria")]
    pub(crate) fn hysteria_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<HysteriaUserStore>> {
        self.data_plane.0.inbound_manager.hysteria_user_store(tag)
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shadowsocks_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<ShadowsocksUserStore>> {
        self.data_plane
            .0
            .inbound_manager
            .shadowsocks_user_store(tag)
    }

    #[cfg(feature = "vmess")]
    pub(crate) async fn alter_vmess_users<E, F, U>(
        &self,
        tag: &str,
        update_config: F,
        update_vmess_users: U,
    ) -> Result<(), crate::inbound::AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&mut Vec<VmessUser>) -> Result<(), E> + Send,
    {
        self.data_plane
            .0
            .inbound_manager
            .alter_vmess_users(
                self.data_plane(),
                tag,
                update_config,
                update_vmess_users,
            )
            .await
    }

    #[cfg(feature = "trojan")]
    pub(crate) async fn alter_trojan_users<E, F, U>(
        &self,
        tag: &str,
        update_config: F,
        update_trojan_users: U,
    ) -> Result<(), crate::inbound::AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&TrojanUserStore) -> Result<(), E> + Send,
    {
        self.data_plane
            .0
            .inbound_manager
            .alter_trojan_users(
                self.data_plane(),
                tag,
                update_config,
                update_trojan_users,
            )
            .await
    }

    #[cfg(feature = "hysteria")]
    pub(crate) async fn alter_hysteria_users<E, F, U>(
        &self,
        tag: &str,
        update_config: F,
        update_hysteria_users: U,
    ) -> Result<(), crate::inbound::AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&HysteriaUserStore) -> Result<(), E> + Send,
    {
        self.data_plane
            .0
            .inbound_manager
            .alter_hysteria_users(
                self.data_plane(),
                tag,
                update_config,
                update_hysteria_users,
            )
            .await
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) async fn alter_shadowsocks_users<E, F, U>(
        &self,
        tag: &str,
        update_config: F,
        update_shadowsocks_users: U,
    ) -> Result<(), crate::inbound::AlterInboundError<E>>
    where
        E: Send,
        F: FnOnce(&ServerConfig) -> Result<ServerConfig, E> + Send,
        U: FnOnce(&ShadowsocksUserStore) -> Result<(), E> + Send,
    {
        self.data_plane
            .0
            .inbound_manager
            .alter_shadowsocks_users(
                self.data_plane(),
                tag,
                update_config,
                update_shadowsocks_users,
            )
            .await
    }

    pub fn outbounds(&self) -> Vec<OutboundSummary> {
        self.outbound_snapshot().as_ref().clone()
    }

    fn routing_publication(&self) -> Arc<RoutingPublication> {
        self.data_plane.0.outbound_routing.routing_publication()
    }

    fn outbound_snapshot(&self) -> Arc<Vec<OutboundSummary>> {
        self.data_plane.0.outbound_routing.outbound_snapshot()
    }

    pub fn select_outbound(&self, input: &RoutingInput) -> Option<OutboundSummary> {
        self.select_outbound_checked(input).ok().flatten()
    }

    pub(crate) fn select_outbound_checked(
        &self,
        input: &RoutingInput,
    ) -> Result<Option<OutboundSummary>, String> {
        self.data_plane
            .0
            .outbound_routing
            .select_outbound_checked(input)
    }

    pub(crate) fn match_outbound_checked(
        &self,
        input: &RoutingInput,
    ) -> Result<Option<OutboundSummary>, String> {
        self.data_plane
            .0
            .outbound_routing
            .match_outbound_checked(input)
    }

    pub(crate) fn subscribe_routing_events(
        &self,
    ) -> broadcast::Receiver<RoutingEvent> {
        self.data_plane
            .0
            .outbound_routing
            .subscribe_routing_events()
    }

    pub(crate) fn publish_routing_event(&self, event: RoutingEvent) {
        self.data_plane
            .0
            .outbound_routing
            .publish_observed_routing_event(event);
    }

    pub(crate) fn balancer_overrides(&self) -> HashMap<String, String> {
        self.data_plane.0.outbound_routing.balancer_overrides()
    }

    fn balancer_override_snapshot(&self) -> Arc<HashMap<String, String>> {
        self.data_plane
            .0
            .outbound_routing
            .balancer_override_snapshot()
    }

    pub(crate) fn balancer_override(&self, tag: &str) -> Option<String> {
        self.data_plane.0.outbound_routing.balancer_override(tag)
    }

    pub(crate) fn set_balancer_override(
        &self,
        balancer_tag: impl Into<String>,
        outbound_tag: impl Into<String>,
    ) {
        self.data_plane
            .0
            .outbound_routing
            .set_balancer_override(balancer_tag, outbound_tag);
    }

    pub(crate) fn remove_balancer_override(&self, tag: &str) -> bool {
        self.data_plane
            .0
            .outbound_routing
            .remove_balancer_override(tag)
    }

    pub fn remove_outbound(&self, tag: &str) -> Option<OutboundSummary> {
        #[cfg(feature = "vless-reverse")]
        {
            self.data_plane.remove_routed_outbound(tag)
        }
        #[cfg(not(feature = "vless-reverse"))]
        self.data_plane.0.outbound_routing.remove_outbound(tag)
    }

    pub fn add_outbound(&self, outbound: OutboundSummary) -> Result<(), String> {
        self.data_plane.0.outbound_routing.add_outbound(outbound)
    }

    pub fn routing(&self) -> Arc<RoutingState> {
        self.data_plane.0.outbound_routing.routing()
    }

    pub fn replace_routing(&self, routing: RoutingState) {
        self.data_plane.0.outbound_routing.replace_routing(routing);
    }

    pub(crate) fn record_outbound_observation(
        &self,
        tag: impl Into<String>,
        observation: OutboundObservation,
    ) {
        self.data_plane
            .0
            .outbound_routing
            .record_outbound_observation(tag, observation);
    }

    pub(crate) fn record_passive_outbound_observation(
        &self,
        tag: impl Into<String>,
        observation: OutboundObservation,
    ) {
        self.data_plane
            .0
            .outbound_routing
            .record_passive_outbound_observation(tag, observation);
    }

    pub(crate) fn outbound_observation(
        &self,
        tag: &str,
    ) -> Option<OutboundObservation> {
        self.data_plane.0.outbound_routing.outbound_observation(tag)
    }

    pub(crate) fn outbound_observations(
        &self,
    ) -> HashMap<String, OutboundObservation> {
        self.data_plane.0.outbound_routing.outbound_observations()
    }

    pub(crate) fn active_outbound_observations(
        &self,
    ) -> HashMap<String, OutboundObservation> {
        self.data_plane
            .0
            .outbound_routing
            .active_outbound_observations()
    }

    pub fn with_routing_mut<R, F>(&self, mutator: F) -> R
    where
        F: FnOnce(&mut RoutingState) -> R,
    {
        self.data_plane.0.outbound_routing.with_routing_mut(mutator)
    }

    pub(crate) fn apply_user_domain_policy(
        &self,
        json_config: &str,
    ) -> Result<UserDomainAccessRevision, UserDomainAccessFailure> {
        let publication = parse_publication(json_config)?;
        self.apply_user_domain_publication(publication)
    }

    pub(crate) fn apply_user_domain_publication(
        &self,
        publication: UserDomainAccessPublication,
    ) -> Result<UserDomainAccessRevision, UserDomainAccessFailure> {
        self.data_plane
            .0
            .outbound_routing
            .apply_user_domain_publication(publication)
    }

    pub(crate) fn rollback_user_domain_policy(
        &self,
        version: u64,
    ) -> Result<UserDomainAccessRevision, UserDomainAccessFailure> {
        self.data_plane
            .0
            .outbound_routing
            .rollback_user_domain_policy(version)
    }

    pub(crate) fn user_domain_policy_status(&self) -> UserDomainAccessStatus {
        self.data_plane
            .0
            .outbound_routing
            .user_domain_policy_status()
    }

    pub(crate) fn user_domain_audit_events(
        &self,
        limit: usize,
    ) -> Vec<UserDomainAccessAuditEvent> {
        self.data_plane
            .0
            .outbound_routing
            .user_domain_audit_events(limit)
    }

    #[cfg(test)]
    pub(crate) fn allows_user_domain_access(
        &self,
        identity: &str,
        target_domain: &str,
    ) -> bool {
        self.data_plane
            .0
            .outbound_routing
            .allows_user_domain_access(identity, target_domain)
    }

    pub(crate) fn allows_user_domain_access_with_context(
        &self,
        identity: &str,
        target_domain: &str,
        audit_context: UserDomainAccessAuditContext<'_>,
    ) -> bool {
        self.data_plane
            .0
            .outbound_routing
            .allows_user_domain_access_with_context(
                identity,
                target_domain,
                audit_context,
            )
    }

    #[cfg(test)]
    pub(crate) fn allows_user_domain_access_with_identities(
        &self,
        identities: &[String],
        target_domain: &str,
    ) -> bool {
        self.data_plane
            .0
            .outbound_routing
            .allows_user_domain_access_with_identities(identities, target_domain)
    }

    pub(crate) fn allows_user_domain_access_with_identities_and_context(
        &self,
        identities: &[String],
        target_domain: &str,
        audit_context: UserDomainAccessAuditContext<'_>,
    ) -> bool {
        self.data_plane
            .0
            .outbound_routing
            .allows_user_domain_access_with_identities_and_context(
                identities,
                target_domain,
                audit_context,
            )
    }
}

#[cfg(test)]
mod tests;
