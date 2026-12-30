//! PROXY protocol v1/v2 parsing and header encoding.
//!
//! The server owns the policy for accepting a PROXY header and applying its
//! reported source and destination addresses. The optional `inbound` feature enables parsing;
//! outbound header encoding has no runtime dependency.

mod header;

#[cfg(feature = "inbound")]
mod inbound;

#[cfg(test)]
mod tests;

pub use header::build_proxy_protocol_header;

#[cfg(feature = "inbound")]
pub use inbound::{ProxyEndpoints, read_proxy_endpoints, read_proxy_protocol};
