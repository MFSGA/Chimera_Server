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
    #[cfg(all(feature = "ws", feature = "vless"))]
    selected: Option<Arc<crate::inbound::VlessTarget>>,
    #[cfg(feature = "vless")]
    vless: Option<Arc<crate::inbound::VlessListener>>,
    inbound_manager: Arc<InboundManager>,
    policy: TrafficPolicyRuntime,
}

impl InboundHandshakeRuntime {
    #[cfg(all(feature = "ws", feature = "vless"))]
    pub(crate) fn select_websocket_target(&mut self, index: usize) {
        if let Some(root) = self
            .selected
            .take()
            .or_else(|| self.vless.as_ref()?.targets())
        {
            self.selected = Some(root.select(index));
        }
    }

    pub fn xray_handshake_timeout_for_level(&self, level: u32) -> Duration {
        self.policy.xray_handshake_timeout_for_level(level)
    }

    #[cfg(feature = "vless")]
    pub(crate) fn vless_users_snapshot(
        &self,
        tag: &str,
    ) -> Option<Arc<CompiledVlessUsers>> {
        if let Some(bound) = &self.vless {
            #[cfg(feature = "ws")]
            if let Some(target) = &self.selected {
                return Some(target.snapshot(bound, tag));
            }
            return bound.snapshot(tag);
        }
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
    #[cfg(test)]
    pub(super) fn tracked_inbound_connection_count(&self) -> usize {
        self.connection_tasks.len()
    }
}

#[derive(Debug, Clone)]
pub struct DataPlaneRuntime(
    pub(super) Arc<DataPlaneState>,
    pub(super) ListenerCapabilities,
);

#[derive(Clone, Debug, Default)]
pub(super) struct ListenerCapabilities {
    #[cfg(feature = "api")]
    panel: Option<crate::session::control::Scope>,
    #[cfg(feature = "vless")]
    vless: Option<Arc<crate::inbound::VlessListener>>,
}

#[allow(dead_code)]
impl DataPlaneRuntime {
    #[cfg(feature = "api")]
    pub(crate) fn with_session_scope(
        mut self,
        scope: Option<crate::session::control::Scope>,
    ) -> Self {
        self.1.panel = scope;
        self
    }

    #[cfg(feature = "api")]
    pub(crate) fn session_scope(&self) -> Option<&crate::session::control::Scope> {
        self.1.panel.as_ref()
    }

    #[cfg(feature = "vless")]
    pub(crate) fn with_vless_listener(
        mut self,
        listener: Arc<crate::inbound::VlessListener>,
    ) -> Self {
        self.1.vless = Some(listener);
        self
    }

    pub(crate) fn can_interrupt_stream(&self) -> bool {
        #[cfg(feature = "vless")]
        if self.1.vless.is_some() {
            return true;
        }
        #[cfg(feature = "api")]
        if self.session_scope().is_some() {
            return true;
        }
        false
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
            #[cfg(all(feature = "ws", feature = "vless"))]
            selected: None,
            #[cfg(feature = "vless")]
            vless: self.1.vless.clone(),
            inbound_manager: Arc::clone(&self.0.inbound_manager),
            policy: self.traffic_policy(),
        }
    }

    pub(crate) fn spawn_inbound_connection<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        #[cfg(feature = "vless")]
        if let Some(listener) = &self.1.vless {
            return self
                .0
                .connection_tasks
                .spawn_for_listener(future, listener.lifetime.clone());
        }
        self.0.connection_tasks.spawn(future)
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
        if let Some(bound) = &self.1.vless {
            return bound.snapshot(tag);
        }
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
    pub(crate) async fn attach_reverse_worker(
        &self,
        tag: &str,
        token: &crate::handler::vless_reverse::portal::PortalToken,
        physical: Box<dyn AsyncStream>,
        traffic: Option<crate::traffic::TrafficContext>,
    ) -> std::io::Result<PortalWorkerLease> {
        self.0
            .reverse_portals
            .attach_for(tag, token, physical, traffic)
            .await
    }

    #[cfg(all(test, feature = "vless-reverse"))]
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
