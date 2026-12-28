//! Server wiring for the independent MCP adapter.

use std::sync::Arc;

pub(crate) use chimera_mcp::McpServerConfig;

pub(crate) async fn start_mcp_server(
    config: McpServerConfig,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    chimera_mcp::start_mcp_server(
        config,
        Arc::new(crate::traffic::active_connection_count),
    )
    .await
}
