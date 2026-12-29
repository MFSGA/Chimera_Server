#[cfg(feature = "api")]
pub(crate) mod control;
pub(crate) mod dispatcher;
pub(crate) mod policy_stream;
#[cfg(any(all(feature = "xray-tun", target_os = "linux"), test))]
pub(crate) mod quic_sniff;
pub(crate) mod sniff;
pub(crate) mod tcp_relay;
pub(crate) mod udp;
pub(crate) mod xhttp;

#[cfg(all(test, feature = "vless-reverse"))]
mod dispatcher_tests;
