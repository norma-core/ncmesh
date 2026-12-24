//! `ncmesh-mcp`: Native Rust MCP server and multi-identity mesh runtime for local AI agents.

pub mod allowlist;
pub mod bridge;
pub mod daemon;
pub mod http;
pub mod mcp;
pub mod pool;
pub mod settings;
pub mod tunnels;
pub mod vpnd;

pub use allowlist::{ExposeAllowlist, ExposeRule, ExposeTarget, validate_forward_bind};
pub use bridge::{BridgeEndpoint, default_endpoint_file, resolve_bridge_endpoint, serve_bridge};
pub use daemon::DaemonClient;
#[cfg(unix)]
pub use daemon::DaemonServer;
pub use http::HttpServer;
pub use mcp::{
    McpBackend, ResourceContent, ResourceDescriptor, handle_jsonrpc_message, serve_stdio,
};
pub use pool::{IdentityPool, PoolConfig};
pub use settings::McpSettings;
pub use tunnels::{TunnelInfo, TunnelManager, TunnelSpec};
pub use vpnd::VpndClient;
