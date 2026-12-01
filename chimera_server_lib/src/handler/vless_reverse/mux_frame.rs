use std::collections::HashSet;

#[allow(unused_imports)] // Preserve the former internal module path.
pub(crate) use chimera_reverse_mux_wire::{
    Destination, FrameMetadata, FrameOption, SessionStatus, TargetNetwork,
    TransferType,
};

/// Tracks active Mux session identifiers for a single Reverse connection.
///
/// The wire crate owns metadata encoding; this state remains with the server
/// connection because it enforces per-connection session lifecycle.
/// No Reverse worker currently instantiates this guard.
#[allow(dead_code)]
#[derive(Debug, Default)]
pub(crate) struct SessionIdTracker {
    active: HashSet<u16>,
}

#[allow(dead_code)]
impl SessionIdTracker {
    pub(crate) fn observe(
        &mut self,
        metadata: &FrameMetadata,
    ) -> std::io::Result<()> {
        match metadata.status {
            SessionStatus::New => {
                if !self.active.insert(metadata.session_id) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "duplicate Xray Mux session id: {}",
                            metadata.session_id
                        ),
                    ));
                }
            }
            SessionStatus::End => {
                self.active.remove(&metadata.session_id);
            }
            SessionStatus::Keep | SessionStatus::KeepAlive => {}
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "mux_frame_tests.rs"]
mod tests;
