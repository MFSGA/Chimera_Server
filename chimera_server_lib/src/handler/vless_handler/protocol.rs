#[cfg(any(feature = "tls", feature = "reality"))]
pub(crate) use chimera_vless_wire::read_request_header_after_auth;
pub(crate) use chimera_vless_wire::{
    COMMAND_MUX, COMMAND_RVS, COMMAND_TCP, COMMAND_UDP, ParsedVlessHeader,
    XTLS_VISION_FLOW, read_request_header,
};
