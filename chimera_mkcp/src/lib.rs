//! The mKCP wire and per-connection transport engine.
//!
//! This crate owns packet segments, reliable per-conversation state, and the
//! byte-stream endpoint. The server remains responsible for UDP sockets,
//! session dispatch, and driving the connection runtime from its event loop.
//! With the `runtime` feature disabled, only transport configuration and command
//! constants are compiled.
#[cfg(feature = "runtime")]
mod connection;
#[cfg(feature = "runtime")]
mod receiving;
#[cfg(feature = "runtime")]
mod runtime;
#[cfg(feature = "runtime")]
mod segment;
#[cfg(feature = "runtime")]
mod sending;

#[cfg(feature = "runtime")]
pub use connection::MkcpConnectionPhase;
#[cfg(feature = "runtime")]
pub use runtime::{MkcpByteStream, MkcpConnectionRuntime};
#[cfg(feature = "runtime")]
pub use segment::{MkcpSegment, MkcpSessionKey, encode_packet, parse_packet};

#[derive(Debug, Clone, Copy, serde::Deserialize, PartialEq, Eq)]
pub struct MkcpTransportConfig {
    /// Maximum mKCP packet size in bytes.
    pub mtu: u32,
    /// Target update interval in milliseconds.
    pub tti: u32,
    /// Configured uplink capacity in MiB/s, used to derive the sending window.
    pub uplink_capacity: u32,
    /// Configured downlink capacity in MiB/s, used to derive the receive window.
    pub downlink_capacity: u32,
    /// Multiplier applied to the congestion window.
    pub cwnd_multiplier: u32,
    /// Maximum sending-buffer size in bytes.
    pub max_sending_window: u32,
}

impl Default for MkcpTransportConfig {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti: 50,
            uplink_capacity: 5,
            downlink_capacity: 20,
            cwnd_multiplier: 1,
            max_sending_window: 2 * 1024 * 1024,
        }
    }
}

/// mKCP command value that terminates a conversation.
pub const COMMAND_TERMINATE: u8 = 2;

#[cfg(feature = "runtime")]
const COMMAND_PING: u8 = 3;
