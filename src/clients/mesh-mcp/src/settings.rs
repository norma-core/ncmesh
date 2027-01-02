//! Centralized per-subsystem settings for `ncmesh-mcp`.
//!
//! All caps, timeouts, paths, protocol limits, and security defaults live here
//! and are exposed via context-scoped accessor methods on [`McpSettings`].

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Scoped view over multi-identity pool limits, paths, and mesh defaults.
#[derive(Debug, Clone, Copy)]
pub struct PoolSettings<'a>(&'a McpSettings);

impl<'a> PoolSettings<'a> {
    /// Maximum number of local identities managed simultaneously by one pool.
    pub const fn max_identities(&self) -> usize {
        self.0.max_identities
    }

    /// Maximum paired peers tracked per identity.
    pub const fn max_peers_per_identity(&self) -> usize {
        self.0.max_peers_per_identity
    }

    /// Maximum configured relays per identity.
    pub const fn max_relays_per_identity(&self) -> usize {
        self.0.max_relays_per_identity
    }

    /// Maximum DNS bindings stored per identity.
    pub const fn max_dns_bindings_per_identity(&self) -> usize {
        self.0.max_dns_bindings_per_identity
    }

    /// Maximum identity name length (ASCII lowercase DNS-safe slug).
    pub const fn max_identity_name_len(&self) -> usize {
        self.0.max_identity_name_len
    }

    /// Maximum `ncmesh://` URI byte length accepted by pairing tools.
    pub const fn max_uri_len(&self) -> usize {
        self.0.max_uri_len
    }

    /// Bounded diagnostic/event ring buffer entries retained per identity.
    pub const fn event_ring_capacity(&self) -> usize {
        self.0.event_ring_capacity
    }

    /// Default UDP listen address for newly started local identities.
    pub const fn default_listen_addr(&self) -> SocketAddr {
        self.0.default_listen_addr
    }

    /// Whether newly created identities use default public relays when none are specified.
    pub const fn default_use_default_relays(&self) -> bool {
        self.0.default_use_default_relays
    }

    /// Timeout waiting for two locally paired identities to complete handshake.
    pub const fn connect_wait_timeout(&self) -> Duration {
        self.0.connect_wait_timeout
    }

    /// Timeout waiting for an authenticated diagnostic ping/pong round-trip.
    pub const fn ping_timeout(&self) -> Duration {
        self.0.ping_timeout
    }

    /// Timeout waiting for a running identity's `MeshService` to shut down cleanly.
    pub const fn shutdown_timeout(&self) -> Duration {
        self.0.shutdown_timeout
    }

    /// Filename for persisted per-identity DNS bindings inside `<state_dir>`.
    pub const fn dns_bindings_filename(&self) -> &'static str {
        "mcp_dns_bindings.tsv"
    }

    /// Filename for persisted per-identity access policy (`inbound_pairing_allowed` + revoked peers).
    pub const fn access_policy_filename(&self) -> &'static str {
        "mcp_access_policy.tsv"
    }

    /// Default isolated state root directory for agent-managed identities.
    ///
    /// Strictly separated from the user's personal desktop VPN state directory.
    pub fn default_state_root(&self) -> PathBuf {
        default_machine_state_root()
    }
}

/// Scoped view over PQ-encrypted `MeshStreamMux` TCP tunnel caps and security policy.
#[derive(Debug, Clone, Copy)]
pub struct TunnelSettings<'a>(&'a McpSettings);

impl<'a> TunnelSettings<'a> {
    /// Maximum concurrent TCP forward/expose tunnels per identity.
    pub const fn max_tunnels_per_identity(&self) -> usize {
        self.0.max_tunnels_per_identity
    }

    /// Maximum concurrent proxied TCP connections per tunnel.
    pub const fn max_connections_per_tunnel(&self) -> usize {
        self.0.max_connections_per_tunnel
    }

    /// Maximum number of `--allow-expose` rules accepted in one allowlist.
    pub const fn max_allowlist_rules(&self) -> usize {
        self.0.max_allowlist_rules
    }

    /// Default bind IP for `tunnel_forward_tcp` (`127.0.0.1`).
    pub const fn default_forward_bind_ip(&self) -> IpAddr {
        self.0.default_forward_bind_ip
    }

    /// Whether `tunnel_forward_tcp` is allowed to bind non-loopback addresses (default: `false`).
    pub const fn allow_non_loopback_bind(&self) -> bool {
        self.0.allow_non_loopback_bind
    }

    /// Timeout opening an outbound `MeshStreamMux` stream to a remote peer.
    pub const fn stream_connect_timeout(&self) -> Duration {
        self.0.stream_connect_timeout
    }

    /// Timeout connecting to a local target TCP service for `tunnel_expose_tcp`.
    pub const fn local_tcp_connect_timeout(&self) -> Duration {
        self.0.local_tcp_connect_timeout
    }

    /// Graceful half-close timeout for proxied streams.
    pub const fn stream_shutdown_timeout(&self) -> Duration {
        self.0.stream_shutdown_timeout
    }

    /// Backoff delay after a transient listener accept error.
    pub const fn accept_error_backoff(&self) -> Duration {
        self.0.accept_error_backoff
    }
}

/// Scoped view over authenticated agent messaging caps and framing.
#[derive(Debug, Clone, Copy)]
pub struct MessageSettings<'a>(&'a McpSettings);

impl<'a> MessageSettings<'a> {
    /// Bounded per-identity inbox ring buffer capacity.
    pub const fn inbox_capacity(&self) -> usize {
        self.0.inbox_capacity
    }

    /// Maximum UTF-8 byte length of a single agent message (fits inside `ncmesh::chunk::MAX_MESSAGE_SIZE`).
    pub const fn max_message_bytes(&self) -> usize {
        self.0.max_message_bytes
    }

    /// Default message count returned by `mesh_read_messages` when `limit` is omitted.
    pub const fn default_read_limit(&self) -> usize {
        self.0.default_read_limit
    }

    /// Hard upper bound on `limit` accepted by `mesh_read_messages`.
    pub const fn max_read_limit(&self) -> usize {
        self.0.max_read_limit
    }

    /// Distinct 13-byte magic prefix for authenticated agent messages.
    ///
    /// First byte (`0x9d`) has high nibble `9` (never IPv4 `4`, IPv6 `6`, or `MeshStreamMux`).
    pub const fn wire_prefix(&self) -> &'static [u8; 13] {
        b"\x9dNCMESH_MSG_\x01"
    }
}

/// Scoped view over MCP stdio JSON-RPC 2.0 protocol limits.
#[derive(Debug, Clone, Copy)]
pub struct McpProtocolSettings<'a>(&'a McpSettings);

impl<'a> McpProtocolSettings<'a> {
    /// Supported MCP protocol versions, newest first.
    pub const fn supported_versions(&self) -> &'static [&'static str] {
        &["2025-03-26", "2024-11-05"]
    }

    /// Default protocol version returned if the client asks for an unknown version.
    pub const fn default_protocol_version(&self) -> &'static str {
        "2025-03-26"
    }

    /// MCP server name advertised in `initialize`.
    pub const fn server_name(&self) -> &'static str {
        "ncmesh-mcp"
    }

    /// MCP server version advertised in `initialize`.
    pub const fn server_version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Maximum single JSON-RPC line length accepted on stdio.
    pub const fn max_line_bytes(&self) -> usize {
        self.0.max_mcp_line_bytes
    }

    /// Maximum byte length of a diagnostics resource payload.
    pub const fn max_diagnostics_bytes(&self) -> usize {
        self.0.max_diagnostics_bytes
    }
}

/// Scoped view over `ncmesh-mcp daemon` Unix socket IPC and file permissions.
#[derive(Debug, Clone, Copy)]
pub struct DaemonSettings<'a>(&'a McpSettings);

impl<'a> DaemonSettings<'a> {
    /// Default Unix domain socket filename inside the state root.
    pub const fn default_socket_filename(&self) -> &'static str {
        "ncmesh-mcp.sock"
    }

    /// Computes the default daemon Unix socket path under `state_root`.
    pub fn default_socket_path(&self, state_root: &Path) -> PathBuf {
        state_root.join(self.default_socket_filename())
    }

    /// Strict owner-only POSIX mode (`0600`) for the daemon Unix socket.
    pub const fn socket_mode(&self) -> u32 {
        self.0.socket_mode
    }

    /// Owner-only POSIX mode (`0700`) for created state directories.
    pub const fn state_dir_mode(&self) -> u32 {
        self.0.state_dir_mode
    }

    /// Owner-only POSIX mode (`0600`) for persisted metadata files.
    pub const fn file_mode(&self) -> u32 {
        self.0.file_mode
    }

    /// Maximum IPC request size in bytes.
    pub const fn max_ipc_request_bytes(&self) -> usize {
        self.0.max_ipc_request_bytes
    }

    /// Maximum IPC response size in bytes.
    pub const fn max_ipc_response_bytes(&self) -> usize {
        self.0.max_ipc_response_bytes
    }

    /// Maximum concurrent Unix socket clients served by `ncmesh-mcp daemon`.
    pub const fn max_concurrent_clients(&self) -> usize {
        self.0.max_concurrent_ipc_clients
    }

    /// Per-request read/write/dispatch timeout on the daemon Unix socket.
    pub const fn ipc_timeout(&self) -> Duration {
        self.0.daemon_ipc_timeout
    }

    /// Backoff delay after a transient Unix socket accept error.
    pub const fn accept_retry_delay(&self) -> Duration {
        self.0.daemon_accept_retry_delay
    }
}

/// Scoped view over optional `ncmesh-vpnd` passthrough IPC.
#[derive(Debug, Clone, Copy)]
pub struct VpndSettings<'a>(&'a McpSettings);

impl<'a> VpndSettings<'a> {
    /// Reserved identity name routing commands to an external `ncmesh-vpnd` daemon.
    pub const fn target_name(&self) -> &'static str {
        "vpnd"
    }

    /// Per-request timeout when talking to `ncmesh-vpnd`.
    pub const fn ipc_timeout(&self) -> Duration {
        self.0.vpnd_ipc_timeout
    }

    /// Maximum response bytes accepted from `ncmesh-vpnd`.
    pub const fn max_response_bytes(&self) -> usize {
        self.0.vpnd_max_response_bytes
    }
}

/// Scoped view over `.ncmesh-id` backup portability guardrails.
#[derive(Debug, Clone, Copy)]
pub struct BackupSettings<'a>(&'a McpSettings);

impl<'a> BackupSettings<'a> {
    /// Maximum length of an environment variable name supplied in `passphrase_env`.
    pub const fn max_passphrase_env_len(&self) -> usize {
        self.0.max_passphrase_env_len
    }

    /// Maximum `.ncmesh-id` backup file byte length accepted on import.
    pub const fn max_backup_bytes(&self) -> usize {
        self.0.max_backup_bytes
    }

    /// Owner-only POSIX file mode (`0600`) for exported `.ncmesh-id` files.
    pub const fn backup_file_mode(&self) -> u32 {
        self.0.backup_file_mode
    }
}

/// Scoped view over the loopback-only MCP Streamable HTTP endpoint (`ncmesh-mcp http`).
#[derive(Debug, Clone, Copy)]
pub struct HttpSettings<'a>(&'a McpSettings);

impl<'a> HttpSettings<'a> {
    /// Default loopback bind address (`127.0.0.1:47629`).
    pub const fn default_bind_addr(&self) -> SocketAddr {
        self.0.http_default_bind_addr
    }

    /// URL path prefix for Streamable HTTP MCP requests (`/mcp`).
    pub const fn path_prefix(&self) -> &'static str {
        "/mcp"
    }

    /// CSPRNG capability token length in bytes (16 bytes = 128 bits = 32 hex chars).
    pub const fn token_byte_len(&self) -> usize {
        self.0.http_token_byte_len
    }

    /// Maximum HTTP request header section size in bytes.
    pub const fn max_header_bytes(&self) -> usize {
        self.0.http_max_header_bytes
    }

    /// Maximum HTTP JSON-RPC request body size in bytes.
    pub const fn max_body_bytes(&self) -> usize {
        self.0.http_max_body_bytes
    }

    /// Maximum concurrent TCP connections accepted by the HTTP server.
    pub const fn max_concurrent_connections(&self) -> usize {
        self.0.http_max_concurrent_connections
    }

    /// Per-request read/dispatch/write timeout for HTTP connections.
    pub const fn io_timeout(&self) -> Duration {
        self.0.http_io_timeout
    }

    /// Backoff delay after a transient TCP accept error.
    pub const fn accept_retry_delay(&self) -> Duration {
        self.0.http_accept_retry_delay
    }
}

/// Master configuration object for `ncmesh-mcp`.
#[derive(Debug, Clone)]
pub struct McpSettings {
    max_identities: usize,
    max_peers_per_identity: usize,
    max_relays_per_identity: usize,
    max_dns_bindings_per_identity: usize,
    max_identity_name_len: usize,
    max_uri_len: usize,
    event_ring_capacity: usize,
    default_listen_addr: SocketAddr,
    default_use_default_relays: bool,
    connect_wait_timeout: Duration,
    ping_timeout: Duration,
    shutdown_timeout: Duration,

    max_tunnels_per_identity: usize,
    max_connections_per_tunnel: usize,
    max_allowlist_rules: usize,
    default_forward_bind_ip: IpAddr,
    allow_non_loopback_bind: bool,
    stream_connect_timeout: Duration,
    local_tcp_connect_timeout: Duration,
    stream_shutdown_timeout: Duration,
    accept_error_backoff: Duration,

    inbox_capacity: usize,
    max_message_bytes: usize,
    default_read_limit: usize,
    max_read_limit: usize,

    max_mcp_line_bytes: usize,
    max_diagnostics_bytes: usize,

    socket_mode: u32,
    state_dir_mode: u32,
    file_mode: u32,
    max_ipc_request_bytes: usize,
    max_ipc_response_bytes: usize,
    max_concurrent_ipc_clients: usize,
    daemon_ipc_timeout: Duration,
    daemon_accept_retry_delay: Duration,

    vpnd_ipc_timeout: Duration,
    vpnd_max_response_bytes: usize,

    max_passphrase_env_len: usize,
    max_backup_bytes: usize,
    backup_file_mode: u32,

    http_default_bind_addr: SocketAddr,
    http_token_byte_len: usize,
    http_max_header_bytes: usize,
    http_max_body_bytes: usize,
    http_max_concurrent_connections: usize,
    http_io_timeout: Duration,
    http_accept_retry_delay: Duration,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            max_identities: 16,
            max_peers_per_identity: 64,
            max_relays_per_identity: 16,
            max_dns_bindings_per_identity: 64,
            max_identity_name_len: 48,
            max_uri_len: 8192,
            event_ring_capacity: 128,
            default_listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            default_use_default_relays: true,
            connect_wait_timeout: Duration::from_secs(10),
            ping_timeout: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(5),

            max_tunnels_per_identity: 16,
            max_connections_per_tunnel: 64,
            max_allowlist_rules: 64,
            default_forward_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            allow_non_loopback_bind: false,
            stream_connect_timeout: Duration::from_secs(10),
            local_tcp_connect_timeout: Duration::from_secs(5),
            stream_shutdown_timeout: Duration::from_secs(2),
            accept_error_backoff: Duration::from_millis(50),

            inbox_capacity: 256,
            max_message_bytes: 8000,
            default_read_limit: 50,
            max_read_limit: 256,

            max_mcp_line_bytes: 1024 * 1024,
            max_diagnostics_bytes: 64 * 1024,

            socket_mode: 0o600,
            state_dir_mode: 0o700,
            file_mode: 0o600,
            max_ipc_request_bytes: 256 * 1024,
            max_ipc_response_bytes: 2 * 1024 * 1024,
            max_concurrent_ipc_clients: 32,
            daemon_ipc_timeout: Duration::from_secs(15),
            daemon_accept_retry_delay: Duration::from_millis(50),

            vpnd_ipc_timeout: Duration::from_secs(5),
            vpnd_max_response_bytes: 1024 * 1024,

            max_passphrase_env_len: 128,
            max_backup_bytes: 2 * 1024 * 1024,
            backup_file_mode: 0o600,

            http_default_bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47629),
            http_token_byte_len: 16,
            http_max_header_bytes: 16 * 1024,
            http_max_body_bytes: 256 * 1024,
            http_max_concurrent_connections: 32,
            http_io_timeout: Duration::from_secs(10),
            http_accept_retry_delay: Duration::from_millis(50),
        }
    }
}

impl McpSettings {
    pub const fn pool(&self) -> PoolSettings<'_> {
        PoolSettings(self)
    }

    pub const fn tunnels(&self) -> TunnelSettings<'_> {
        TunnelSettings(self)
    }

    pub const fn messages(&self) -> MessageSettings<'_> {
        MessageSettings(self)
    }

    pub const fn mcp(&self) -> McpProtocolSettings<'_> {
        McpProtocolSettings(self)
    }

    pub const fn daemon(&self) -> DaemonSettings<'_> {
        DaemonSettings(self)
    }

    pub const fn vpnd(&self) -> VpndSettings<'_> {
        VpndSettings(self)
    }

    pub const fn backup(&self) -> BackupSettings<'_> {
        BackupSettings(self)
    }

    pub const fn http(&self) -> HttpSettings<'_> {
        HttpSettings(self)
    }

    pub fn with_max_identities(mut self, cap: usize) -> Self {
        self.max_identities = cap.clamp(1, 256);
        self
    }

    pub fn with_max_tunnels_per_identity(mut self, cap: usize) -> Self {
        self.max_tunnels_per_identity = cap.clamp(1, 256);
        self
    }

    pub fn with_allow_non_loopback_bind(mut self, allow: bool) -> Self {
        self.allow_non_loopback_bind = allow;
        self
    }

    pub fn with_default_use_default_relays(mut self, enabled: bool) -> Self {
        self.default_use_default_relays = enabled;
        self
    }

    pub fn with_default_listen_addr(mut self, addr: SocketAddr) -> Self {
        self.default_listen_addr = addr;
        self
    }

    pub fn with_inbox_capacity(mut self, cap: usize) -> Self {
        self.inbox_capacity = cap.clamp(1, 4096);
        self
    }
}

fn default_machine_state_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("ncmesh-machines");
        }
        PathBuf::from("ncmesh-machines")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(xdg).join("ncmesh-machines");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("ncmesh-machines");
        }
        PathBuf::from("ncmesh-machines")
    }
    #[cfg(windows)]
    {
        if let Some(app_data) = std::env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()) {
            return PathBuf::from(app_data).join("ncmesh-machines");
        }
        PathBuf::from("ncmesh-machines")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_enforce_safe_caps_and_loopback_policy() {
        let s = McpSettings::default();
        assert_eq!(s.pool().max_identities(), 16);
        assert_eq!(s.tunnels().max_tunnels_per_identity(), 16);
        assert!(!s.tunnels().allow_non_loopback_bind());
        assert_eq!(
            s.tunnels().default_forward_bind_ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(s.daemon().socket_mode(), 0o600);
        assert_eq!(s.backup().backup_file_mode(), 0o600);
        assert!(s.http().default_bind_addr().ip().is_loopback());
        assert_eq!(s.http().token_byte_len(), 16);
        assert!(
            s.messages().max_message_bytes() + s.messages().wire_prefix().len()
                <= ncmesh::chunk::MAX_MESSAGE_SIZE
        );
        assert_ne!(s.messages().wire_prefix()[0] >> 4, 4);
        assert_ne!(s.messages().wire_prefix()[0] >> 4, 6);
    }

    #[test]
    fn default_state_root_uses_isolated_machines_dir() {
        let s = McpSettings::default();
        let root = s.pool().default_state_root();
        assert_eq!(
            root.file_name().and_then(|f| f.to_str()),
            Some("ncmesh-machines")
        );
    }
}
