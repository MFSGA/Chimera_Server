//! Linux address and route transactions used by TUN ingress owners.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::TryStreamExt;
use rtnetlink::{Handle as NetlinkHandle, RouteMessageBuilder};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// An IPv4 or IPv6 network prefix used by TUN route configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpPrefix {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpPrefix {
    /// Returns whether `address` is inside this prefix.
    ///
    /// Prefix lengths outside the address family's valid range do not match.
    pub fn contains(self, address: IpAddr) -> bool {
        match (self, address) {
            (Self::V4(network, 0), IpAddr::V4(_)) => network.is_unspecified(),
            (Self::V6(network, 0), IpAddr::V6(_)) => network.is_unspecified(),
            (Self::V4(network, prefix), IpAddr::V4(address))
                if (1..=32).contains(&prefix) =>
            {
                let mask = u32::MAX << (32 - prefix);
                u32::from(network) == u32::from(address) & mask
            }
            (Self::V6(network, prefix), IpAddr::V6(address))
                if (1..=128).contains(&prefix) =>
            {
                let mask = u128::MAX << (128 - prefix);
                u128::from(network) == u128::from(address) & mask
            }
            _ => false,
        }
    }

    /// Returns `4` for IPv4 prefixes and `6` for IPv6 prefixes.
    pub fn family(self) -> u8 {
        match self {
            Self::V4(..) => 4,
            Self::V6(..) => 6,
        }
    }
}

/// An IP address and prefix length to install on a TUN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunInterfaceAddress {
    pub address: IpAddr,
    pub prefix_len: u8,
}

/// An error returned while validating or applying Linux TUN netlink changes.
#[derive(Debug)]
pub enum TunNetlinkError {
    InvalidConfig(String),
    Io(std::io::Error),
}

impl std::fmt::Display for TunNetlinkError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(message) => formatter.write_str(message),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for TunNetlinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConfig(_) => None,
            Self::Io(error) => Some(error),
        }
    }
}

impl From<std::io::Error> for TunNetlinkError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

fn setup_rollback_error(
    setup: TunNetlinkError,
    rollback: std::io::Error,
) -> TunNetlinkError {
    TunNetlinkError::Io(std::io::Error::other(format!(
        "{setup}; TUN resource rollback failed: {rollback}"
    )))
}

/// Configures an IPv6 address on a TUN interface using a one-shot netlink connection.
pub async fn configure_ipv6_tun_address(
    device_name: &str,
    address: Ipv6Addr,
    prefix_len: u8,
) -> std::io::Result<()> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let configure_address = async {
        let mut links = handle
            .link()
            .get()
            .match_name(device_name.to_string())
            .execute();
        let link = links.try_next().await.map_err(std::io::Error::other)?;
        let link = link.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("TUN interface {device_name} was not found"),
            )
        })?;
        handle
            .address()
            .add(link.header.index, IpAddr::V6(address), prefix_len)
            .execute()
            .await
            .map_err(std::io::Error::other)
    };

    tokio::select! {
        result = configure_address => result,
        _ = connection => Err(std::io::Error::other(
            "Linux route-netlink connection ended before IPv6 address setup completed",
        )),
    }
}

struct AbortOnDropNetlinkTask(JoinHandle<()>);

impl Drop for AbortOnDropNetlinkTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// A cancellation request is checked only between netlink operations. Once an
// operation has been sent, its acknowledgement must be awaited before the
// owner can decide which resources to remove. The enclosing future still needs
// to be supervised to completion; dropping it does not perform async cleanup.
macro_rules! rollback_if_cancelled {
    ($cancellation:expr, $managed:expr) => {
        if $cancellation.is_some_and(CancellationToken::is_cancelled) {
            let error = match $managed.remove().await {
                Ok(()) => std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "TUN resource installation cancelled",
                ),
                Err(error) => std::io::Error::other(format!(
                    "TUN resource installation cancelled and rollback failed: {error}"
                )),
            };
            return Err(TunNetlinkError::Io(error));
        }
    };
}

/// Owns the routes and source-policy rules installed for a TUN gateway.
///
/// This value must be explicitly removed with [`ManagedTunRouting::remove`]. Dropping it
/// only stops its netlink connection task and leaves the kernel routes and rules installed.
#[must_use = "call remove().await to delete the installed TUN routes and rules"]
pub struct ManagedTunRouting {
    handle: NetlinkHandle,
    _connection: AbortOnDropNetlinkTask,
    routes: Vec<rtnetlink::packet_route::route::RouteMessage>,
    rules: Vec<rtnetlink::packet_route::rule::RuleMessage>,
}

/// Owns addresses installed on an Xray TUN interface.
///
/// This value must be explicitly removed with [`ManagedTunAddresses::remove`]. Dropping it
/// only stops its netlink connection task and leaves the addresses installed.
#[must_use = "call remove().await to delete the installed TUN addresses"]
pub struct ManagedTunAddresses {
    handle: NetlinkHandle,
    _connection: AbortOnDropNetlinkTask,
    interface_index: u32,
    addresses: Vec<TunInterfaceAddress>,
}

/// Owns system routes installed for an Xray TUN interface.
///
/// This value must be explicitly removed with [`ManagedTunSystemRoutes::remove`]. Dropping
/// it only stops its netlink connection task and leaves the routes installed.
#[must_use = "call remove().await to delete the installed Xray TUN system routes"]
pub struct ManagedTunSystemRoutes {
    handle: NetlinkHandle,
    _connection: AbortOnDropNetlinkTask,
    routes: Vec<rtnetlink::packet_route::route::RouteMessage>,
}

impl ManagedTunSystemRoutes {
    /// Removes the installed system routes in reverse installation order.
    pub async fn remove(mut self) -> std::io::Result<()> {
        let mut errors = Vec::new();
        for route in self.routes.drain(..).rev() {
            let description = format!("{route:?}");
            if let Err(error) = self.handle.route().del(route).execute().await {
                tracing::warn!(%error, %description, "failed to remove an Xray TUN system route");
                errors.push(format!("system route {description}: {error}"));
            }
        }
        cleanup_errors(errors)
    }
}

impl ManagedTunAddresses {
    /// Removes the installed interface addresses in reverse installation order.
    pub async fn remove(mut self) -> std::io::Result<()> {
        let mut errors = Vec::new();
        for address in self.addresses.drain(..).rev() {
            let message = tun_address_message(self.interface_index, address);
            if let Err(error) = self.handle.address().del(message).execute().await {
                tracing::warn!(
                    tun_address = %format_args!("{}/{}", address.address, address.prefix_len),
                    %error,
                    "failed to remove an Xray TUN inbound interface address"
                );
                errors.push(format!(
                    "address {}/{}: {error}",
                    address.address, address.prefix_len
                ));
            }
        }
        cleanup_errors(errors)
    }
}

/// Installs the configured gateway addresses and returns an owner for explicit cleanup.
///
/// If installation fails partway through, already-added addresses are removed before
/// returning the original error.
pub async fn install_xray_tun_addresses(
    device_name: &str,
    addresses: &[TunInterfaceAddress],
) -> Result<Option<ManagedTunAddresses>, TunNetlinkError> {
    install_xray_tun_addresses_inner(device_name, addresses, None).await
}

/// Installs addresses with cooperative cancellation between netlink operations.
/// The caller must supervise this future through completion, including rollback.
pub async fn install_xray_tun_addresses_until_cancelled(
    device_name: &str,
    addresses: &[TunInterfaceAddress],
    cancellation: &CancellationToken,
) -> Result<Option<ManagedTunAddresses>, TunNetlinkError> {
    install_xray_tun_addresses_inner(device_name, addresses, Some(cancellation))
        .await
}

async fn install_xray_tun_addresses_inner(
    device_name: &str,
    addresses: &[TunInterfaceAddress],
    cancellation: Option<&CancellationToken>,
) -> Result<Option<ManagedTunAddresses>, TunNetlinkError> {
    if addresses.is_empty() {
        return Ok(None);
    }
    let (connection, handle, _) = rtnetlink::new_connection().map_err(|source| {
        TunNetlinkError::Io(std::io::Error::other(format!(
            "failed to open route-netlink for Xray TUN inbound: {source}"
        )))
    })?;
    let connection = AbortOnDropNetlinkTask(tokio::spawn(connection));
    let mut links = handle
        .link()
        .get()
        .match_name(device_name.to_string())
        .execute();
    let link = links
        .try_next()
        .await
        .map_err(|source| {
            TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to find Xray TUN interface {}: {source}",
                device_name
            )))
        })?
        .ok_or_else(|| {
            TunNetlinkError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Xray TUN interface {device_name} was not found"),
            ))
        })?;
    let mut managed = ManagedTunAddresses {
        handle,
        _connection: connection,
        interface_index: link.header.index,
        addresses: Vec::with_capacity(addresses.len()),
    };
    for address in addresses {
        rollback_if_cancelled!(cancellation, managed);
        if let Err(source) = managed
            .handle
            .address()
            .add(managed.interface_index, address.address, address.prefix_len)
            .execute()
            .await
        {
            let error = TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to add Xray TUN gateway address {}/{}: {source}",
                address.address, address.prefix_len
            )));
            if let Err(cleanup_error) = managed.remove().await {
                tracing::error!(%cleanup_error, "failed to roll back partial Xray TUN address setup");
                return Err(setup_rollback_error(error, cleanup_error));
            }
            return Err(error);
        }
        managed.addresses.push(*address);
    }
    rollback_if_cancelled!(cancellation, managed);
    Ok(Some(managed))
}

fn tun_address_message(
    interface_index: u32,
    address: TunInterfaceAddress,
) -> rtnetlink::packet_route::address::AddressMessage {
    let prefix_len = address.prefix_len;
    match address.address {
        IpAddr::V4(ip) => rtnetlink::AddressMessageBuilder::<Ipv4Addr>::new()
            .index(interface_index)
            .address(ip, prefix_len)
            .build(),
        IpAddr::V6(ip) => rtnetlink::AddressMessageBuilder::<Ipv6Addr>::new()
            .index(interface_index)
            .address(ip, prefix_len)
            .build(),
    }
}

fn build_xray_system_route(
    prefix: IpPrefix,
    interface_index: u32,
) -> rtnetlink::packet_route::route::RouteMessage {
    match prefix {
        IpPrefix::V4(network, length) => RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(network, length)
            .output_interface(interface_index)
            .priority(1)
            .build(),
        IpPrefix::V6(network, length) => RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(network, length)
            .output_interface(interface_index)
            .priority(1)
            .build(),
    }
}

/// Installs Xray TUN system routes and returns an owner for explicit cleanup.
///
/// If installation fails partway through, already-added routes are removed before
/// returning the original error.
pub async fn install_xray_tun_system_routes(
    device_name: &str,
    prefixes: &[IpPrefix],
) -> Result<Option<ManagedTunSystemRoutes>, TunNetlinkError> {
    install_xray_tun_system_routes_inner(device_name, prefixes, None).await
}

/// Installs routes with cooperative cancellation between netlink operations.
/// The caller must supervise this future through completion, including rollback.
pub async fn install_xray_tun_system_routes_until_cancelled(
    device_name: &str,
    prefixes: &[IpPrefix],
    cancellation: &CancellationToken,
) -> Result<Option<ManagedTunSystemRoutes>, TunNetlinkError> {
    install_xray_tun_system_routes_inner(device_name, prefixes, Some(cancellation))
        .await
}

async fn install_xray_tun_system_routes_inner(
    device_name: &str,
    prefixes: &[IpPrefix],
    cancellation: Option<&CancellationToken>,
) -> Result<Option<ManagedTunSystemRoutes>, TunNetlinkError> {
    if prefixes.is_empty() {
        return Ok(None);
    }

    let (connection, handle, _) = rtnetlink::new_connection().map_err(|source| {
        TunNetlinkError::Io(std::io::Error::other(format!(
            "failed to open route-netlink for Xray TUN system routes: {source}"
        )))
    })?;
    let connection = AbortOnDropNetlinkTask(tokio::spawn(connection));
    let mut links = handle
        .link()
        .get()
        .match_name(device_name.to_string())
        .execute();
    let link = links
        .try_next()
        .await
        .map_err(|source| {
            TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to find Xray TUN interface {} for system routes: {source}",
                device_name
            )))
        })?
        .ok_or_else(|| {
            TunNetlinkError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "Xray TUN interface {device_name} was not found for system routes"
                ),
            ))
        })?;
    let mut managed = ManagedTunSystemRoutes {
        handle,
        _connection: connection,
        routes: Vec::with_capacity(prefixes.len()),
    };

    for prefix in prefixes {
        rollback_if_cancelled!(cancellation, managed);
        let route = build_xray_system_route(*prefix, link.header.index);
        if let Err(source) =
            managed.handle.route().add(route.clone()).execute().await
        {
            let error = TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to install Xray TUN system route {prefix:?}: {source}"
            )));
            if let Err(cleanup_error) = managed.remove().await {
                tracing::error!(%cleanup_error, "failed to roll back partial Xray TUN system routes");
                return Err(setup_rollback_error(error, cleanup_error));
            }
            return Err(error);
        }
        managed.routes.push(route);
    }
    rollback_if_cancelled!(cancellation, managed);
    Ok(Some(managed))
}

impl ManagedTunRouting {
    /// Removes installed source-policy rules and routes in reverse installation order.
    pub async fn remove(mut self) -> std::io::Result<()> {
        let mut errors = Vec::new();
        for rule in self.rules.drain(..).rev() {
            let description = format!("{rule:?}");
            if let Err(error) = self.handle.rule().del(rule).execute().await {
                tracing::warn!(%error, %description, "failed to remove a managed TUN source-routing rule");
                errors.push(format!("source rule {description}: {error}"));
            }
        }
        for route in self.routes.drain(..).rev() {
            let description = format!("{route:?}");
            if let Err(error) = self.handle.route().del(route).execute().await {
                tracing::warn!(%error, %description, "failed to remove a managed TUN route");
                errors.push(format!("route {description}: {error}"));
            }
        }
        cleanup_errors(errors)
    }
}

fn cleanup_errors(errors: Vec<String>) -> std::io::Result<()> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(std::io::Error::other(errors.join("; ")))
    }
}

fn build_tun_route(
    prefix: IpPrefix,
    interface_index: u32,
    table_id: u32,
) -> rtnetlink::packet_route::route::RouteMessage {
    use rtnetlink::packet_route::route::RouteScope;

    match prefix {
        IpPrefix::V4(network, length) => RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(network, length)
            .output_interface(interface_index)
            .table_id(table_id)
            .scope(RouteScope::Link)
            .build(),
        IpPrefix::V6(network, length) => RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(network, length)
            .output_interface(interface_index)
            .table_id(table_id)
            .scope(RouteScope::Link)
            .build(),
    }
}

fn build_tun_source_rule(
    prefix: IpPrefix,
    input_interface: &str,
    table_id: u32,
    priority: u32,
) -> rtnetlink::packet_route::rule::RuleMessage {
    use rtnetlink::packet_route::{AddressFamily, rule::RuleAction};

    let mut message = rtnetlink::packet_route::rule::RuleMessage::default();
    message.header.table = if table_id <= u8::MAX as u32 {
        table_id as u8
    } else {
        0
    };
    message.header.action = RuleAction::ToTable;
    message
        .attributes
        .push(rtnetlink::packet_route::rule::RuleAttribute::Priority(
            priority,
        ));
    message
        .attributes
        .push(rtnetlink::packet_route::rule::RuleAttribute::Iifname(
            input_interface.to_string(),
        ));
    if table_id > u8::MAX as u32 {
        message.attributes.push(
            rtnetlink::packet_route::rule::RuleAttribute::Table(table_id),
        );
    }
    match prefix {
        IpPrefix::V4(network, length) => {
            message.header.family = AddressFamily::Inet;
            message.header.src_len = length;
            message.attributes.push(
                rtnetlink::packet_route::rule::RuleAttribute::Source(network.into()),
            );
        }
        IpPrefix::V6(network, length) => {
            message.header.family = AddressFamily::Inet6;
            message.header.src_len = length;
            message.attributes.push(
                rtnetlink::packet_route::rule::RuleAttribute::Source(network.into()),
            );
        }
    }
    message
}

/// Installs TUN routes and source-policy rules and returns an owner for explicit cleanup.
///
/// If installation fails partway through, already-added rules and routes are removed before
/// returning the original error.
pub async fn install_tun_routing(
    device_name: &str,
    input_interface: Option<&str>,
    routes: &[IpPrefix],
    route_from: &[IpPrefix],
    route_table: u32,
    route_rule_priority: u32,
) -> Result<Option<ManagedTunRouting>, TunNetlinkError> {
    install_tun_routing_inner(
        device_name,
        input_interface,
        routes,
        route_from,
        route_table,
        route_rule_priority,
        None,
    )
    .await
}

/// Installs routing with cooperative cancellation between netlink operations.
/// The caller must supervise this future through completion, including rollback.
pub async fn install_tun_routing_until_cancelled(
    device_name: &str,
    input_interface: Option<&str>,
    routes: &[IpPrefix],
    route_from: &[IpPrefix],
    route_table: u32,
    route_rule_priority: u32,
    cancellation: &CancellationToken,
) -> Result<Option<ManagedTunRouting>, TunNetlinkError> {
    install_tun_routing_inner(
        device_name,
        input_interface,
        routes,
        route_from,
        route_table,
        route_rule_priority,
        Some(cancellation),
    )
    .await
}

async fn install_tun_routing_inner(
    device_name: &str,
    input_interface: Option<&str>,
    routes: &[IpPrefix],
    route_from: &[IpPrefix],
    route_table: u32,
    route_rule_priority: u32,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<ManagedTunRouting>, TunNetlinkError> {
    if routes.is_empty() {
        return Ok(None);
    }

    let (connection, handle, _) = rtnetlink::new_connection().map_err(|source| {
        TunNetlinkError::Io(std::io::Error::other(format!(
            "failed to open route-netlink for tunGateway: {source}"
        )))
    })?;
    let connection = AbortOnDropNetlinkTask(tokio::spawn(connection));
    let mut links = handle
        .link()
        .get()
        .match_name(device_name.to_string())
        .execute();
    let link = links
        .try_next()
        .await
        .map_err(|source| {
            TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to find TUN interface {} for managed routes: {source}",
                device_name
            )))
        })?
        .ok_or_else(|| {
            TunNetlinkError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "TUN interface {device_name} was not found for managed routes"
                ),
            ))
        })?;
    let input_interface = input_interface.ok_or_else(|| {
        TunNetlinkError::InvalidConfig(
            "tunGateway.routeInputInterface is required with managed routes".into(),
        )
    })?;
    let mut input_links = handle
        .link()
        .get()
        .match_name(input_interface.to_string())
        .execute();
    let input_link = input_links
        .try_next()
        .await
        .map_err(|source| {
            TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to find tunGateway.routeInputInterface {input_interface}: {source}"
            )))
        })?;
    if input_link.is_none() {
        return Err(TunNetlinkError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "tunGateway.routeInputInterface {input_interface} was not found"
            ),
        )));
    }
    let mut managed = ManagedTunRouting {
        handle,
        _connection: connection,
        routes: Vec::with_capacity(routes.len()),
        rules: Vec::with_capacity(route_from.len()),
    };

    rollback_if_cancelled!(cancellation, managed);
    if let Err(source) =
        verify_managed_route_table_is_empty(&managed.handle, route_table).await
    {
        return Err(TunNetlinkError::Io(std::io::Error::other(format!(
            "tunGateway.routeTable {} must be empty before startup: {source}",
            route_table
        ))));
    }

    for prefix in routes {
        rollback_if_cancelled!(cancellation, managed);
        let route = build_tun_route(*prefix, link.header.index, route_table);
        if let Err(source) =
            managed.handle.route().add(route.clone()).execute().await
        {
            let error = TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to install tunGateway route {prefix:?} in table {}: {source}",
                route_table
            )));
            if let Err(cleanup_error) = managed.remove().await {
                tracing::error!(%cleanup_error, "failed to roll back partial TUN route setup");
                return Err(setup_rollback_error(error, cleanup_error));
            }
            return Err(error);
        }
        managed.routes.push(route);
    }

    rollback_if_cancelled!(cancellation, managed);
    if let Err(source) =
        verify_rule_priority_is_available(&managed.handle, route_rule_priority).await
    {
        let error = TunNetlinkError::Io(std::io::Error::other(format!(
            "tunGateway.routeRulePriority {} is already in use: {source}",
            route_rule_priority
        )));
        if let Err(cleanup_error) = managed.remove().await {
            tracing::error!(%cleanup_error, "failed to roll back TUN routes after a rule-priority conflict");
            return Err(setup_rollback_error(error, cleanup_error));
        }
        return Err(error);
    }

    for prefix in route_from {
        rollback_if_cancelled!(cancellation, managed);
        let rule = build_tun_source_rule(
            *prefix,
            input_interface,
            route_table,
            route_rule_priority,
        );
        let mut add_rule = managed.handle.rule().add();
        *add_rule.message_mut() = rule.clone();
        if let Err(source) = add_rule.execute().await {
            let error = TunNetlinkError::Io(std::io::Error::other(format!(
                "failed to install tunGateway source rule {prefix:?} at priority {}: {source}",
                route_rule_priority
            )));
            if let Err(cleanup_error) = managed.remove().await {
                tracing::error!(%cleanup_error, "failed to roll back partial TUN route setup");
                return Err(setup_rollback_error(error, cleanup_error));
            }
            return Err(error);
        }
        managed.rules.push(rule);
    }

    rollback_if_cancelled!(cancellation, managed);
    Ok(Some(managed))
}

async fn verify_managed_route_table_is_empty(
    handle: &NetlinkHandle,
    table_id: u32,
) -> Result<(), String> {
    use rtnetlink::RouteMessageBuilder;

    for route in [
        RouteMessageBuilder::<Ipv4Addr>::new().build(),
        RouteMessageBuilder::<Ipv6Addr>::new().build(),
    ] {
        let mut routes = handle.route().get(route).execute();
        while let Some(route) =
            routes.try_next().await.map_err(|error| error.to_string())?
        {
            let route_table = route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    rtnetlink::packet_route::route::RouteAttribute::Table(table) => {
                        Some(*table)
                    }
                    _ => None,
                })
                .unwrap_or(u32::from(route.header.table));
            if route_table == table_id {
                return Err("route table already contains a route".into());
            }
        }
    }
    Ok(())
}

async fn verify_rule_priority_is_available(
    handle: &NetlinkHandle,
    priority: u32,
) -> Result<(), String> {
    use rtnetlink::IpVersion;

    for version in [IpVersion::V4, IpVersion::V6] {
        let mut rules = handle.rule().get(version).execute();
        while let Some(rule) =
            rules.try_next().await.map_err(|error| error.to_string())?
        {
            let rule_priority =
                rule.attributes
                    .iter()
                    .find_map(|attribute| match attribute {
                        rtnetlink::packet_route::rule::RuleAttribute::Priority(
                            priority,
                        ) => Some(*priority),
                        _ => None,
                    });
            if rule_priority == Some(priority) {
                return Err(format!("rule priority {priority} is already in use"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtnetlink::packet_route::{AddressFamily, route::RouteAttribute};

    #[test]
    fn xray_tun_auto_routes_use_main_table_and_xray_metric() {
        let route = build_xray_system_route(
            IpPrefix::V4("192.0.2.0".parse().unwrap(), 24),
            42,
        );
        assert_eq!(route.header.address_family, AddressFamily::Inet);
        assert_eq!(route.header.table, 254);
        assert_eq!(route.header.destination_prefix_length, 24);
        assert!(route.attributes.contains(&RouteAttribute::Destination(
            rtnetlink::packet_route::route::RouteAddress::Inet(
                "192.0.2.0".parse().unwrap()
            )
        )));
        assert!(route.attributes.contains(&RouteAttribute::Oif(42)));
        assert!(route.attributes.contains(&RouteAttribute::Priority(1)));

        let default_route =
            build_xray_system_route(IpPrefix::V6(Ipv6Addr::UNSPECIFIED, 0), 43);
        assert_eq!(default_route.header.address_family, AddressFamily::Inet6);
        assert_eq!(default_route.header.destination_prefix_length, 0);
        assert!(default_route.attributes.contains(&RouteAttribute::Oif(43)));
        assert!(
            default_route
                .attributes
                .contains(&RouteAttribute::Priority(1))
        );
    }

    #[test]
    fn ip_prefix_contains_default_and_specific_routes_without_shift_overflow() {
        assert!(
            IpPrefix::V4(Ipv4Addr::UNSPECIFIED, 0)
                .contains(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert!(
            IpPrefix::V6(Ipv6Addr::UNSPECIFIED, 0)
                .contains(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert!(
            IpPrefix::V4("192.0.2.0".parse().unwrap(), 24)
                .contains("192.0.2.42".parse().unwrap())
        );
        assert!(
            !IpPrefix::V4("192.0.2.0".parse().unwrap(), 24)
                .contains("198.51.100.1".parse().unwrap())
        );
        assert!(
            !IpPrefix::V4(Ipv4Addr::UNSPECIFIED, 33)
                .contains(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert!(
            !IpPrefix::V4("192.0.2.0".parse().unwrap(), 0)
                .contains(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }
}
