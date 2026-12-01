//! XUDP metadata framing shared by protocol and UDP-session adapters.
//!
//! This crate owns only the wire representation. Session streams, GlobalID
//! registration, routing, and connection lifetimes remain with the server.

mod frame;

pub use frame::{FrameMetadata, FrameOption, SessionStatus, TargetNetwork};
