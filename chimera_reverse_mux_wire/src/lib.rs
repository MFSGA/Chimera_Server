//! Xray-compatible VLESS Reverse Mux wire metadata and frame I/O.
//!
//! This crate owns Mux serialization and asynchronous frame boundaries only.
//! Session ID allocation, worker supervision, routing, and Reverse lifecycle
//! remain owned by the server.

mod mux_frame;
mod mux_io;

pub use mux_frame::{
    Destination, FrameMetadata, FrameOption, SessionStatus, TargetNetwork,
    TransferType,
};
pub use mux_io::{
    MuxFrame, XRAY_MUX_UDP_PACKET_SIZE, encode_frame, read_frame,
    read_frame_with_source_and_local,
};
