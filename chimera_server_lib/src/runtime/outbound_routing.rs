use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, RwLock},
};

use tokio::sync::broadcast;

use crate::{
    outbound::CompiledFreedomSettings,
    routing_state::{
        OutboundObservation, RouteMatch, RoutingEvent, RoutingInput, RoutingState,
    },
    user_domain::{
        UserDomainAccessAuditContext, UserDomainAccessAuditEvent,
        UserDomainAccessFailure, UserDomainAccessPublication,
        UserDomainAccessRevision, UserDomainAccessStatus, UserDomainAccessStore,
    },
};

use super::OutboundSummary;

/// The outbound list and its default are one atomic publication. Xray
/// clears a removed default until a new handler is explicitly added.
/// Preserve Chimera's implicit Freedom only for an initially empty config.
#[derive(Debug, Clone, Copy)]
enum DefaultOutbound {
    Implicit,
    Active(usize),
    Removed,
}

impl DefaultOutbound {
    fn after_add(self, outbound: &OutboundSummary, index: usize) -> Self {
        if outbound.protocol == "vless-reverse" {
            return match self {
                Self::Implicit => Self::Removed,
                _ => self,
            };
        }
        match self {
            Self::Active(_) => self,
            Self::Implicit | Self::Removed => Self::Active(index),
        }
    }

    fn after_remove(self, index: usize) -> Self {
        match self {
            Self::Active(active) if active == index => Self::Removed,
            Self::Active(active) if active > index => Self::Active(active - 1),
            _ => self,
        }
    }
}

type FreedomSettings = Result<Arc<CompiledFreedomSettings>, String>;

#[derive(Debug)]
pub(super) struct RoutingPublication {
    default: DefaultOutbound,
    pub(super) routing: Arc<RoutingState>,
    pub(super) outbounds: Arc<Vec<OutboundSummary>>,
    pub(super) balancer_targets: crate::routing_state::BalancerTargetMap,
    // The index belongs to this publication only. Callers with an owned
    // summary (possibly from another publication) still match by full value.
    freedom_index: HashMap<OutboundSummary, usize>,
    compiled_freedom: Vec<Option<FreedomSettings>>,
}

impl RoutingPublication {
    fn new(
        routing: Arc<RoutingState>,
        outbounds: Arc<Vec<OutboundSummary>>,
        default: DefaultOutbound,
    ) -> Self {
        let balancer_targets = routing.compile_balancer_targets(&outbounds);
        let mut freedom_index = HashMap::new();
        let compiled_freedom = outbounds
            .iter()
            .enumerate()
            .map(|(index, outbound)| {
                outbound
                    .protocol
                    .trim()
                    .eq_ignore_ascii_case("freedom")
                    .then(|| {
                        freedom_index.insert(outbound.clone(), index);
                        crate::outbound::compile_freedom_settings(outbound)
                            .map_err(|error| error.to_string())
                    })
            })
            .collect();
        Self {
            default,
            routing,
            outbounds,
            balancer_targets,
            freedom_index,
            compiled_freedom,
        }
    }
}

struct OutboundRoutingState {
    updates: Mutex<()>,
    publication: RwLock<Arc<RoutingPublication>>,
    user_domain_access: UserDomainAccessStore,
    balancer_overrides: RwLock<Arc<HashMap<String, String>>>,
    events: broadcast::Sender<RoutingEvent>,
}

/// Shared route selection and user-domain policy capability. This handle
/// retains only routing state, not inbound managers, task owners or resolver.
#[derive(Clone)]
pub(crate) struct OutboundRoutingRuntime(Arc<OutboundRoutingState>);

impl OutboundRoutingRuntime {
    pub(super) fn new(
        routing: RoutingState,
        outbounds: Vec<OutboundSummary>,
    ) -> Self {
        let (events, _) = broadcast::channel(256);
        let default = outbounds
            .iter()
            .enumerate()
            .fold(DefaultOutbound::Implicit, |state, (index, outbound)| {
                state.after_add(outbound, index)
            });
        Self(Arc::new(OutboundRoutingState {
            updates: Mutex::new(()),
            publication: RwLock::new(Arc::new(RoutingPublication::new(
                Arc::new(routing),
                Arc::new(outbounds),
                default,
            ))),
            user_domain_access: UserDomainAccessStore::default(),
            balancer_overrides: RwLock::new(Arc::new(HashMap::new())),
            events,
        }))
    }

    pub(super) fn update_guard(&self) -> MutexGuard<'_, ()> {
        self.0
            .updates
            .lock()
            .expect("runtime routing update lock poisoned")
    }

    pub(super) fn routing_publication(&self) -> Arc<RoutingPublication> {
        Arc::clone(
            &self
                .0
                .publication
                .read()
                .expect("runtime routing publication lock poisoned"),
        )
    }

    pub(super) fn publish_routing_publication(
        &self,
        publication: RoutingPublication,
    ) {
        *self
            .0
            .publication
            .write()
            .expect("runtime routing publication lock poisoned") =
            Arc::new(publication);
    }

    pub(super) fn outbound_snapshot(&self) -> Arc<Vec<OutboundSummary>> {
        Arc::clone(&self.routing_publication().outbounds)
    }

    #[cfg(feature = "vless-reverse")]
    pub(super) fn outbound(&self, tag: &str) -> Option<OutboundSummary> {
        if tag.is_empty() {
            return None;
        }
        self.routing_publication()
            .outbounds
            .iter()
            .find(|outbound| outbound.tag == tag)
            .cloned()
    }

    pub(super) fn routing(&self) -> Arc<RoutingState> {
        Arc::clone(&self.routing_publication().routing)
    }

    pub(super) fn balancer_override_snapshot(&self) -> Arc<HashMap<String, String>> {
        Arc::clone(
            &self
                .0
                .balancer_overrides
                .read()
                .expect("runtime balancer overrides lock poisoned"),
        )
    }

    pub(crate) fn select_outbound_checked(
        &self,
        input: &RoutingInput,
    ) -> Result<Option<OutboundSummary>, String> {
        self.select_outbound_checked_internal(input, true)
    }

    pub(crate) fn match_outbound_checked(
        &self,
        input: &RoutingInput,
    ) -> Result<Option<OutboundSummary>, String> {
        self.select_outbound_checked_internal(input, false)
    }

    /// Project the selected UDP outbound and its compiled rules from one
    /// publication. Never retain the index or the decision across packets.
    #[cfg(any(test, feature = "hysteria", feature = "tuic", feature = "tsubasa"))]
    pub(crate) fn with_selected_udp_outbound<T>(
        &self,
        input: &RoutingInput,
        project: impl FnOnce(&OutboundSummary, Option<&CompiledFreedomSettings>) -> T,
    ) -> Result<Option<T>, String> {
        let publication = self.routing_publication();
        let Some(index) = self.select_index(&publication, input, true)? else {
            return Ok(None);
        };
        let settings = publication.compiled_freedom[index]
            .as_ref()
            .map(|result| result.as_deref())
            .transpose()
            .map_err(Clone::clone)?;
        Ok(Some(project(&publication.outbounds[index], settings)))
    }

    pub(crate) fn freedom_settings(
        &self,
        outbound: &OutboundSummary,
    ) -> std::io::Result<Arc<CompiledFreedomSettings>> {
        let publication = self.routing_publication();
        match publication
            .freedom_index
            .get(outbound)
            .and_then(|&i| publication.compiled_freedom[i].as_ref())
        {
            Some(Ok(settings)) => Ok(Arc::clone(settings)),
            Some(Err(error)) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                error.clone(),
            )),
            None => crate::outbound::compile_freedom_settings(outbound),
        }
    }

    pub(crate) fn routing_domain_strategy(
        &self,
    ) -> crate::routing_state::DomainStrategy {
        self.routing().domain_strategy()
    }

    pub(crate) fn routing_needs_target_ip_resolution(
        &self,
        input: &RoutingInput,
    ) -> bool {
        self.routing().needs_target_ip_resolution(input)
    }

    #[cfg(feature = "process-routing")]
    pub(crate) fn routing_needs_process_lookup(&self, input: &RoutingInput) -> bool {
        self.routing().needs_process_lookup(input)
    }

    fn select_outbound_checked_internal(
        &self,
        input: &RoutingInput,
        use_default: bool,
    ) -> Result<Option<OutboundSummary>, String> {
        let publication = self.routing_publication();
        Ok(self
            .select_index(&publication, input, use_default)?
            .map(|index| publication.outbounds[index].clone()))
    }

    fn select_index(
        &self,
        publication: &RoutingPublication,
        input: &RoutingInput,
        use_default: bool,
    ) -> Result<Option<usize>, String> {
        let outbounds = &publication.outbounds;
        let overrides = self.balancer_override_snapshot();
        let Some(route) = publication.routing.route_with_balancer_targets(
            input,
            outbounds.as_ref(),
            overrides.as_ref(),
            &publication.balancer_targets,
        ) else {
            if !use_default {
                return Ok(None);
            }
            let selected = match publication.default {
                DefaultOutbound::Implicit => None,
                DefaultOutbound::Active(i) => Some(i),
                DefaultOutbound::Removed => {
                    return Err("the default outbound was removed".to_owned());
                }
            };
            if let Some(index) = selected {
                self.notify_selection(input, || RouteMatch {
                    outbound_tag: outbounds[index].tag.clone(),
                    outbound_group_tags: Vec::new(),
                    rule_tag: String::new(),
                    resolution_error: None,
                });
            }
            return Ok(selected);
        };
        if let Some(error) = route.resolution_error.clone() {
            return Err(error);
        }
        if route.outbound_tag.is_empty() {
            return Err("routing selected an empty outbound tag".into());
        }
        let selected = outbounds
            .iter()
            .position(|outbound| outbound.tag == route.outbound_tag)
            .ok_or_else(|| {
                format!("routing selected missing outbound {}", route.outbound_tag)
            })?;
        self.notify_selection(input, || route);
        Ok(Some(selected))
    }

    // A broadcast has no history for future subscribers. Avoid copying the
    // routing input (including all IPs and attributes) when nobody is listening.
    fn notify_selection(
        &self,
        input: &RoutingInput,
        route: impl FnOnce() -> RouteMatch,
    ) {
        if self.0.events.receiver_count() != 0 {
            self.publish_routing_event(RoutingEvent {
                input: input.clone(),
                route: route(),
            });
        }
    }

    fn publish_routing_event(&self, event: RoutingEvent) {
        let _ = self.0.events.send(event);
    }

    pub(super) fn subscribe_routing_events(
        &self,
    ) -> broadcast::Receiver<RoutingEvent> {
        self.0.events.subscribe()
    }

    pub(super) fn publish_observed_routing_event(&self, event: RoutingEvent) {
        self.publish_routing_event(event);
    }

    pub(super) fn balancer_overrides(&self) -> HashMap<String, String> {
        self.balancer_override_snapshot().as_ref().clone()
    }

    pub(super) fn balancer_override(&self, tag: &str) -> Option<String> {
        self.balancer_override_snapshot().get(tag).cloned()
    }

    pub(super) fn set_balancer_override(
        &self,
        balancer_tag: impl Into<String>,
        outbound_tag: impl Into<String>,
    ) {
        let mut current = self
            .0
            .balancer_overrides
            .write()
            .expect("runtime balancer overrides lock poisoned");
        let mut next = current.as_ref().clone();
        next.insert(balancer_tag.into(), outbound_tag.into());
        *current = Arc::new(next);
    }

    pub(super) fn remove_balancer_override(&self, tag: &str) -> bool {
        let mut current = self
            .0
            .balancer_overrides
            .write()
            .expect("runtime balancer overrides lock poisoned");
        let mut next = current.as_ref().clone();
        let removed = next.remove(tag).is_some();
        if removed {
            *current = Arc::new(next);
        }
        removed
    }

    #[cfg(not(feature = "vless-reverse"))]
    pub(super) fn remove_outbound(&self, tag: &str) -> Option<OutboundSummary> {
        let _update = self.update_guard();
        self.remove_outbound_locked(tag)
    }

    /// Update the published outbound list while the caller holds `update_guard`.
    /// Used by Reverse portal lifecycle so registry and route publication remain
    /// serialized as one operation.
    pub(super) fn remove_outbound_locked(
        &self,
        tag: &str,
    ) -> Option<OutboundSummary> {
        // As in proxyman/outbound, unnamed handlers have a position but
        // cannot be looked up or removed through the tagged index.
        if tag.is_empty() {
            return None;
        }
        let current = self.routing_publication();
        let mut outbounds = current.outbounds.as_ref().clone();
        let index = outbounds.iter().position(|outbound| outbound.tag == tag)?;
        let removed = outbounds.remove(index);
        current.routing.remove_observation(tag);
        self.publish_routing_publication(RoutingPublication::new(
            Arc::clone(&current.routing),
            Arc::new(outbounds),
            current.default.after_remove(index),
        ));
        Some(removed)
    }

    pub(super) fn add_outbound(
        &self,
        outbound: OutboundSummary,
    ) -> Result<(), String> {
        let _update = self.update_guard();
        self.add_outbound_locked(outbound)
    }

    /// Update the published outbound list while the caller holds `update_guard`.
    pub(super) fn add_outbound_locked(
        &self,
        outbound: OutboundSummary,
    ) -> Result<(), String> {
        let current = self.routing_publication();
        if !outbound.tag.is_empty()
            && current
                .outbounds
                .iter()
                .any(|item| item.tag == outbound.tag)
        {
            return Err(format!("outbound {} already exists", outbound.tag));
        }
        let mut outbounds = current.outbounds.as_ref().clone();
        let default = current.default.after_add(&outbound, outbounds.len());
        outbounds.push(outbound);
        let next = RoutingPublication::new(
            Arc::clone(&current.routing),
            Arc::new(outbounds),
            default,
        );
        // Direct Rust API callers bypass the file and HandlerService adapters.
        // Reuse the candidate's validation, before making its tag visible.
        if let Some(Some(Err(error))) = next.compiled_freedom.last() {
            return Err(error.clone());
        }
        self.publish_routing_publication(next);
        Ok(())
    }

    pub(super) fn replace_routing(&self, routing: RoutingState) {
        let _update = self.update_guard();
        let current = self.routing_publication();
        self.publish_routing_against(&current, routing);
    }

    pub(super) fn with_routing_mut<R, F>(&self, mutator: F) -> R
    where
        F: FnOnce(&mut RoutingState) -> R,
    {
        let _update = self.update_guard();
        let current = self.routing_publication();
        let mut next = (*current.routing).clone();
        let result = mutator(&mut next);
        self.publish_routing_against(&current, next);
        result
    }

    fn publish_routing_against(
        &self,
        current: &RoutingPublication,
        mut routing: RoutingState,
    ) {
        routing.inherit_observations_from(&current.routing);
        self.publish_routing_publication(RoutingPublication::new(
            Arc::new(routing),
            Arc::clone(&current.outbounds),
            current.default,
        ));
    }

    pub(super) fn record_outbound_observation(
        &self,
        tag: impl Into<String>,
        observation: OutboundObservation,
    ) {
        self.routing().record_observation(tag, observation);
    }

    pub(super) fn record_passive_outbound_observation(
        &self,
        tag: impl Into<String>,
        observation: OutboundObservation,
    ) {
        self.routing().record_passive_observation(tag, observation);
    }

    pub(super) fn outbound_observation(
        &self,
        tag: &str,
    ) -> Option<OutboundObservation> {
        self.routing().observation(tag)
    }

    pub(super) fn outbound_observations(
        &self,
    ) -> HashMap<String, OutboundObservation> {
        self.routing().observations()
    }

    pub(super) fn active_outbound_observations(
        &self,
    ) -> HashMap<String, OutboundObservation> {
        self.routing().active_observations()
    }

    pub(crate) fn record_user_domain_dns_failure(&self) {
        self.0.user_domain_access.record_dns_failure();
    }

    pub(crate) fn allows_user_domain_access_with_context(
        &self,
        identity: &str,
        target_domain: &str,
        audit_context: UserDomainAccessAuditContext<'_>,
    ) -> bool {
        self.0.user_domain_access.allows_with_context(
            identity,
            target_domain,
            audit_context,
        )
    }

    pub(crate) fn allows_user_domain_access_with_identities_and_context(
        &self,
        identities: &[String],
        target_domain: &str,
        audit_context: UserDomainAccessAuditContext<'_>,
    ) -> bool {
        self.0
            .user_domain_access
            .allows_with_identities_and_context(
                identities,
                target_domain,
                audit_context,
            )
    }

    pub(super) fn apply_user_domain_publication(
        &self,
        publication: UserDomainAccessPublication,
    ) -> Result<UserDomainAccessRevision, UserDomainAccessFailure> {
        self.0.user_domain_access.apply(publication)
    }

    pub(super) fn rollback_user_domain_policy(
        &self,
        version: u64,
    ) -> Result<UserDomainAccessRevision, UserDomainAccessFailure> {
        self.0.user_domain_access.rollback(version)
    }

    pub(super) fn user_domain_policy_status(&self) -> UserDomainAccessStatus {
        self.0.user_domain_access.status()
    }

    pub(super) fn user_domain_audit_events(
        &self,
        limit: usize,
    ) -> Vec<UserDomainAccessAuditEvent> {
        self.0.user_domain_access.audit_events(limit)
    }

    #[cfg(test)]
    pub(super) fn allows_user_domain_access(
        &self,
        identity: &str,
        target_domain: &str,
    ) -> bool {
        self.0.user_domain_access.allows(identity, target_domain)
    }

    #[cfg(test)]
    pub(super) fn allows_user_domain_access_with_identities(
        &self,
        identities: &[String],
        target_domain: &str,
    ) -> bool {
        self.0
            .user_domain_access
            .allows_with_identities(identities, target_domain)
    }
}
