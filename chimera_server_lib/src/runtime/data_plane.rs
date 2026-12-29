use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

#[cfg(feature = "hysteria")]
use crate::handler::hysteria2::connection::HysteriaUserStore;
#[cfg(feature = "shadowsocks")]
use crate::handler::shadowsocks::ShadowsocksUserStore;
#[cfg(feature = "trojan")]
use crate::handler::trojan::TrojanUserStore;
#[cfg(feature = "vless")]
use crate::handler::vless_handler::CompiledVlessUsers;
#[cfg(feature = "vmess")]
use crate::handler::vmess::vmess_handler::VmessUserStore;
#[cfg(feature = "wireguard")]
use crate::wireguard::WireGuardPeerStore;
#[cfg(feature = "vless-reverse")]
use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    handler::vless_reverse::{
        portal::{PortalWorkerLease, ReversePortalRegistry},
        session_stream::ReverseSessionStream,
        worker::ReversePacketSession,
    },
};
use crate::{
    config::def::PolicyConfig, inbound::InboundManager, resolver::Resolver,
    routing_state::OutboundObservation, session_tasks::ConnectionTaskOwner,
};

use super::{
    OutboundRoutingRuntime, OutboundSummary, traffic_policy::TrafficPolicyRuntime,
};

#[derive(Debug, Clone)]
pub struct InboundHandshakeRuntime {
    inbound_manager: Arc<InboundManager>,
    policy: TrafficPolicyRuntime,
}

impl InboundHandshakeRuntime {
    pub fn xray_handshake_timeout_for_level(&self, level: u32) -> Duration {
        self.policy.xray_handshake_timeout_for_level(level)
    }

    #[cfg(feature = "vless")]
    pub(crate) fn vless_users_snapshot(
        &self,
        tag: &str,
    ) -> Option<Arc<CompiledVlessUsers>> {
        self.inbound_manager.vless_users_snapshot(tag)
    }

    #[cfg(feature = "vmess")]
    pub(crate) fn vmess_user_store(&self, tag: &str) -> Option<Arc<VmessUserStore>> {
        self.inbound_manager.vmess_user_store(tag)
    }

    #[cfg(feature = "trojan")]
    pub(crate) fn trojan_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<TrojanUserStore>> {
        self.inbound_manager.trojan_user_store(tag)
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shadowsocks_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<ShadowsocksUserStore>> {
        self.inbound_manager.shadowsocks_user_store(tag)
    }
}

pub(super) struct DataPlaneState {
    pub(super) inbound_manager: Arc<InboundManager>,
    pub(super) outbound_routing: OutboundRoutingRuntime,
    pub(super) policy: Arc<RwLock<PolicyConfig>>,
    pub(super) resolver: Arc<dyn Resolver>,
    pub(super) connection_tasks: ConnectionTaskOwner,
    #[cfg(feature = "vless-reverse")]
    pub(super) reverse_portals: ReversePortalRegistry,
}

impl std::fmt::Debug for DataPlaneState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("DataPlaneState");
        debug
            .field("inbound_manager", &self.inbound_manager)
            .field("outbound_routing", &"[shared]")
            .field("policy", &self.policy)
            .field("connection_tasks", &self.connection_tasks);
        #[cfg(feature = "vless-reverse")]
        debug.field("reverse_portals", &self.reverse_portals);
        debug.finish_non_exhaustive()
    }
}

// The data plane exposes capability methods to optional protocol/control-plane
// handlers; not every feature build links every capability.
#[allow(dead_code)]
impl DataPlaneState {
    pub(super) fn spawn_inbound_connection<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.connection_tasks.spawn(future)
    }

    #[cfg(test)]
    pub(super) fn tracked_inbound_connection_count(&self) -> usize {
        self.connection_tasks.len()
    }
}

#[derive(Debug, Clone)]
pub struct DataPlaneRuntime(
    pub(super) Arc<DataPlaneState>,
    #[cfg(feature = "api")] pub(super) Option<crate::session::control::Scope>,
);

#[allow(dead_code)]
impl DataPlaneRuntime {
    #[cfg(feature = "api")]
    pub(crate) fn with_session_scope(
        mut self,
        scope: Option<crate::session::control::Scope>,
    ) -> Self {
        self.1 = scope;
        self
    }

    #[cfg(feature = "api")]
    pub(crate) fn session_scope(&self) -> Option<&crate::session::control::Scope> {
        self.1.as_ref()
    }

    pub(crate) fn outbound_routing(&self) -> OutboundRoutingRuntime {
        self.0.outbound_routing.clone()
    }

    pub(crate) fn traffic_policy(&self) -> TrafficPolicyRuntime {
        TrafficPolicyRuntime::new(Arc::clone(&self.0.policy))
    }

    pub(crate) fn resolver(&self) -> Arc<dyn Resolver> {
        Arc::clone(&self.0.resolver)
    }

    pub(crate) fn outbounds(&self) -> Vec<OutboundSummary> {
        self.0.outbound_routing.outbound_snapshot().as_ref().clone()
    }

    pub(crate) fn outbound_observation(
        &self,
        tag: &str,
    ) -> Option<OutboundObservation> {
        self.0.outbound_routing.outbound_observation(tag)
    }

    pub(crate) fn record_outbound_observation(
        &self,
        tag: impl Into<String>,
        observation: OutboundObservation,
    ) {
        self.0
            .outbound_routing
            .record_outbound_observation(tag, observation);
    }

    pub(crate) fn record_user_domain_dns_failure(&self) {
        self.0.outbound_routing.record_user_domain_dns_failure();
    }

    pub fn inbound_handshake_runtime(&self) -> InboundHandshakeRuntime {
        InboundHandshakeRuntime {
            inbound_manager: Arc::clone(&self.0.inbound_manager),
            policy: self.traffic_policy(),
        }
    }

    pub(crate) fn spawn_inbound_connection<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.0.spawn_inbound_connection(future)
    }

    #[cfg(test)]
    pub(crate) fn tracked_inbound_connection_count(&self) -> usize {
        self.0.tracked_inbound_connection_count()
    }

    /// Compatibility query retained for callers using `data_plane()`.
    pub fn xray_handshake_timeout_for_level(&self, level: u32) -> Duration {
        self.traffic_policy()
            .xray_handshake_timeout_for_level(level)
    }

    /// Compatibility query retained for callers using `data_plane()`.
    pub fn xray_connection_idle_timeout_for_level(&self, level: u32) -> Duration {
        self.traffic_policy()
            .xray_connection_idle_timeout_for_level(level)
    }

    #[cfg(feature = "vless")]
    pub(crate) fn vless_users_snapshot(
        &self,
        tag: &str,
    ) -> Option<Arc<CompiledVlessUsers>> {
        self.0.inbound_manager.vless_users_snapshot(tag)
    }

    #[cfg(feature = "vmess")]
    pub(crate) fn vmess_user_store(&self, tag: &str) -> Option<Arc<VmessUserStore>> {
        self.0.inbound_manager.vmess_user_store(tag)
    }

    #[cfg(feature = "trojan")]
    pub(crate) fn trojan_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<TrojanUserStore>> {
        self.0.inbound_manager.trojan_user_store(tag)
    }

    #[cfg(feature = "hysteria")]
    pub(crate) fn hysteria_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<HysteriaUserStore>> {
        self.0.inbound_manager.hysteria_user_store(tag)
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shadowsocks_user_store(
        &self,
        tag: &str,
    ) -> Option<Arc<ShadowsocksUserStore>> {
        self.0.inbound_manager.shadowsocks_user_store(tag)
    }

    #[cfg(feature = "wireguard")]
    pub(crate) fn wireguard_peer_store(
        &self,
        tag: &str,
    ) -> Option<Arc<WireGuardPeerStore>> {
        self.0.inbound_manager.wireguard_peer_store(tag)
    }

    pub(crate) fn record_passive_outbound_observation(
        &self,
        tag: impl Into<String>,
        observation: OutboundObservation,
    ) {
        self.0
            .outbound_routing
            .record_passive_outbound_observation(tag, observation);
    }

    #[cfg(feature = "vless-reverse")]
    pub(crate) fn ensure_reverse_portal(&self, tag: &str) -> std::io::Result<()> {
        let routing = &self.0.outbound_routing;
        let _update = routing.update_guard();
        if let Some(existing) = routing.outbound(tag) {
            if existing.protocol != "vless-reverse" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "VLESS Reverse portal tag {tag} conflicts with outbound protocol {}",
                        existing.protocol
                    ),
                ));
            }
            self.0.reverse_portals.ensure_tag(tag);
            return Ok(());
        }

        let mut outbounds = routing.outbound_snapshot().as_ref().clone();
        outbounds.push(OutboundSummary {
            tag: tag.to_string(),
            protocol: "vless-reverse".to_string(),
            proxy_settings_type: None,
            proxy_settings_value: None,
            sender_settings_type: None,
            sender_settings_value: None,
        });
        self.0.reverse_portals.ensure_tag(tag);
        routing.replace_outbounds_locked(outbounds);
        Ok(())
    }

    #[cfg(feature = "vless-reverse")]
    pub(crate) fn remove_reverse_portal(&self, tag: &str) -> bool {
        let routing = &self.0.outbound_routing;
        let _update = routing.update_guard();
        let removed_portal = self.0.reverse_portals.remove_tag(tag);
        routing.remove_outbound_locked(tag).is_some() || removed_portal
    }

    #[cfg(feature = "vless-reverse")]
    pub(crate) async fn attach_reverse_portal(
        &self,
        tag: &str,
        physical: Box<dyn AsyncStream>,
    ) -> std::io::Result<PortalWorkerLease> {
        self.0.reverse_portals.attach_physical(tag, physical).await
    }

    #[cfg(feature = "vless-reverse")]
    pub(crate) fn open_reverse_udp(
        &self,
        tag: &str,
        target: NetLocation,
        source: std::net::SocketAddr,
        local: Option<std::net::SocketAddr>,
    ) -> std::io::Result<ReversePacketSession> {
        self.0.reverse_portals.open_udp(tag, target, source, local)
    }

    #[cfg(feature = "vless-reverse")]
    pub(crate) fn open_reverse_tcp(
        &self,
        tag: &str,
        target: NetLocation,
        source: std::net::SocketAddr,
        local: Option<std::net::SocketAddr>,
    ) -> std::io::Result<ReverseSessionStream> {
        self.0.reverse_portals.open_tcp(tag, target, source, local)
    }
}
