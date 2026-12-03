//! Linux TUN network-resource transactions.
//!
//! This crate owns interface-address and route installation/rollback. TUN
//! devices, packet forwarding, inbound configuration, and task lifetimes stay
//! with their server-side owners.
//!
//! Multi-step install operations roll back on reported errors, but are not
//! cancellation-safe: cancelling an install future after a kernel change may
//! leave that change installed. Callers must supervise these futures to completion.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{
    IpPrefix, ManagedTunAddresses, ManagedTunRouting, ManagedTunSystemRoutes,
    TunInterfaceAddress, TunNetlinkError, configure_ipv6_tun_address,
    install_tun_routing, install_tun_routing_until_cancelled,
    install_xray_tun_addresses, install_xray_tun_addresses_until_cancelled,
    install_xray_tun_system_routes, install_xray_tun_system_routes_until_cancelled,
};
