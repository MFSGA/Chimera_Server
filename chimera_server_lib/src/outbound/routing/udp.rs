//! Direct datagram forwarding for multiplexed UDP associations. Cache the
//! resolution, never the authorization, since both routing and users can change.
use super::{
    DirectOutboundAction, FREEDOM_FINAL_RULES_BLACKHOLE_TAG, NetLocation,
    OutboundRoutingRuntime, Resolver, SocketAddr, connection_routing_input,
    resolve_all_addresses, select_direct_outbound_with_policy_identities,
};
use std::{io, sync::Arc};

pub(crate) struct ResolvedUdpTarget {
    location: NetLocation,
    addresses: Vec<SocketAddr>,
}

pub(crate) struct UdpRoutingContext<'a> {
    pub inbound_tag: &'a str,
    pub user: &'a str,
    pub source_addr: SocketAddr,
    pub protocol: &'static str,
    pub vless_route: u32,
    pub policy_identities: &'a [String],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UdpRoute {
    Forward {
        address: SocketAddr,
        tag: Option<String>,
    },
    Blackhole {
        tag: String,
    },
}

impl ResolvedUdpTarget {
    pub(crate) async fn resolve(
        resolver: &Arc<dyn Resolver>,
        location: NetLocation,
        runtime: &OutboundRoutingRuntime,
    ) -> io::Result<Self> {
        let addresses = match location.to_socket_addr_nonblocking() {
            Some(addr) => vec![addr],
            None => resolve_all_addresses(resolver, &location, runtime).await?,
        };
        if addresses.iter().any(|addr| addr.port() != location.port()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP resolver returned a different destination port",
            ));
        }
        Ok(Self {
            location,
            addresses,
        })
    }

    #[cfg(any(test, feature = "tuic", feature = "hysteria"))]
    pub(crate) fn location(&self) -> &NetLocation {
        &self.location
    }

    #[cfg(any(test, feature = "tuic", feature = "hysteria"))]
    pub(crate) fn route(
        &self,
        runtime: &OutboundRoutingRuntime,
        context: UdpRoutingContext<'_>,
    ) -> io::Result<UdpRoute> {
        self.prepare_route(runtime, context, None)(None)
    }

    /// Return a send address only after checking the same DNS answer that
    /// supplied the routing IP. No second lookup between policy and send.
    /// Build the immutable flow metadata once. The returned function
    /// checks current policy, routing and final rules on every call. It may
    /// take a used accounting tag as storage, never as a routing hint.
    pub(crate) fn prepare_route<'a>(
        &'a self,
        runtime: &'a OutboundRoutingRuntime,
        context: UdpRoutingContext<'a>,
        local_addr: Option<SocketAddr>,
    ) -> impl Fn(Option<String>) -> io::Result<UdpRoute> + 'a {
        const UDP: i32 = 3;
        let address = self.addresses[0]; // resolve_all_addresses rejects empty answers
        let mut input = connection_routing_input(
            context.inbound_tag,
            context.user,
            UDP,
            context.source_addr,
            &self.addresses,
            &self.location,
        );
        input.protocol = context.protocol.to_owned();
        let input = super::apply_routing_metadata(
            input,
            super::InboundRoutingMetadata {
                local_addr,
                vless_route: context.vless_route,
                ..Default::default()
            },
        );
        // Only the audit label is fixed. User policy and the outbound
        // publication must still be read on each datagram.
        let target_summary = super::routing_target_summary(&input);
        move |previous_tag| {
            let action = select_direct_outbound_with_policy_identities(
                runtime,
                &input,
                "udp",
                context.policy_identities,
                &target_summary,
                previous_tag,
            )?;
            Ok(match action {
                DirectOutboundAction::Blackhole { tag } => {
                    UdpRoute::Blackhole { tag }
                }
                DirectOutboundAction::Freedom {
                    tag, final_rules, ..
                } => {
                    if super::super::freedom_rules::allows_targets(
                        &final_rules,
                        Some(context.protocol),
                        UDP,
                        &self.addresses,
                    ) {
                        UdpRoute::Forward { address, tag }
                    } else {
                        UdpRoute::Blackhole {
                            tag: FREEDOM_FINAL_RULES_BLACKHOLE_TAG.to_owned(),
                        }
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "selected outbound does not support direct multiplexed UDP forwarding",
                    ));
                }
            })
        }
    }
}
