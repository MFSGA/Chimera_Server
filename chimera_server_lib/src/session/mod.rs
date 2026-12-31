#[cfg(feature = "api")]
pub(crate) mod control;
pub(crate) mod dispatcher;
#[cfg(feature = "vless")]
mod mux;
pub(crate) mod policy_stream;
#[cfg(any(all(feature = "xray-tun", target_os = "linux"), test))]
pub(crate) mod quic_sniff;
pub(crate) mod sniff;
pub(crate) mod tcp_relay;
#[cfg(feature = "tsubasa")]
pub(crate) mod tsubasa;
pub(crate) mod udp;
pub(crate) mod user;
pub(crate) mod xhttp;

#[cfg(all(test, feature = "vless-reverse"))]
mod dispatcher_tests;
