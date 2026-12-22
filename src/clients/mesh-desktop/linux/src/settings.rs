//! Centralized per-subsystem settings for `ncmesh-vpn-linux` (`ncmesh-vpnd` & `ncmesh-vpnctl`).
//!
//! All caps, timeouts, paths, route protocol tags, and fallback CIDRs live here and are
//! exposed via context-scoped accessor methods on [`LinuxVpnSettings`] (zero inline constants
//! in daemon logic).

use std::net::Ipv4Addr;
use std::time::Duration;

/// Scoped view over Linux kernel TUN and routing parameters.
#[derive(Debug, Clone, Copy)]
pub struct TunnelSettings<'a>(&'a LinuxVpnSettings);

impl<'a> TunnelSettings<'a> {
    /// Default Linux TUN interface name (`ncmesh0`).
    pub fn default_interface_name(&self) -> &str {
        &self.0.default_interface_name
    }

    /// Maximum Linux `IFNAMSIZ - 1` interface name length (15 bytes).
    pub const fn max_interface_name_len(&self) -> usize {
        15
    }

    /// Hard upper bound on concurrent TUN interfaces managed by one `ncmesh-vpnd` daemon.
    pub const fn max_concurrent_tunnels(&self) -> usize {
        self.0.max_concurrent_tunnels
    }

    /// Maximum raw IP packet read buffer size for `/dev/net/tun` (`IFF_NO_PI`).
    pub const fn tun_packet_buf_len(&self) -> usize {
        self.0.tun_packet_buf_len
    }

    /// Non-conflicting RFC 5737 fallback IPv4 `/32` used when Exit Node is active while
    /// overlay IPv4 is disabled/unavailable (mirrors macOS `TunnelRouteBuilder`).
    pub const fn fallback_exit_ipv4(&self) -> Ipv4Addr {
        self.0.fallback_exit_ipv4
    }

    /// RFC 1918 private LAN ranges bypassed around full-tunnel Exit Node unless they
    /// overlap the active shifted IPv4 overlay prefix (mirrors macOS `TunnelRouteBuilder`).
    pub const fn excluded_rfc1918_ipv4_cidrs(&self) -> &'static [&'static str] {
        &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    }

    /// Default split-DNS routing domain (`mesh` -> `~mesh` in `systemd-resolved`).
    pub fn default_split_dns_domain(&self) -> &str {
        &self.0.default_split_dns_domain
    }

    /// Linux `rtm_protocol` tag for routes installed by `ncmesh-vpnd` so teardown and
    /// reconciliation only ever remove routes owned by this daemon.
    pub const fn route_protocol_tag(&self) -> u8 {
        self.0.route_protocol_tag
    }

    /// Route metric for overlay device routes.
    pub const fn overlay_route_metric(&self) -> u32 {
        self.0.overlay_route_metric
    }

    /// Route metric for Exit Node `/1` split-default routes.
    pub const fn exit_route_metric(&self) -> u32 {
        self.0.exit_route_metric
    }

    /// Route metric for `/32` and `/128` underlay bypass routes via the physical gateway.
    pub const fn underlay_bypass_metric(&self) -> u32 {
        self.0.underlay_bypass_metric
    }
}

/// Scoped view over Unix domain socket IPC and filesystem limits.
#[derive(Debug, Clone, Copy)]
pub struct IpcSettings<'a>(&'a LinuxVpnSettings);

impl<'a> IpcSettings<'a> {
    /// Default Unix domain socket path for `ncmesh-vpnd` / `ncmesh-vpnctl`.
    pub fn default_socket_path(&self) -> &str {
        &self.0.default_socket_path
    }

    /// Default persistent state directory root.
    pub fn default_state_dir(&self) -> &str {
        &self.0.default_state_dir
    }

    /// Maximum IPC request payload in bytes (newline-delimited JSON).
    pub const fn max_request_bytes(&self) -> usize {
        self.0.max_ipc_request_bytes
    }

    /// Maximum IPC response payload in bytes accepted by `ncmesh-vpnctl`.
    pub const fn max_response_bytes(&self) -> usize {
        self.0.max_ipc_response_bytes
    }

    /// Maximum concurrent IPC client connections accepted by `ncmesh-vpnd`.
    pub const fn max_concurrent_clients(&self) -> usize {
        self.0.max_ipc_clients
    }

    /// POSIX permission mode applied to the daemon's Unix domain socket (`0600` root-only,
    /// or `0660` when `socket_group` is configured).
    pub const fn socket_mode(&self) -> u32 {
        self.0.socket_mode
    }

    /// Effective POSIX permission mode (`0660` when `socket_group` is set, else `socket_mode`).
    pub fn effective_socket_mode(&self) -> u32 {
        if self.0.socket_group.is_some() {
            self.0.socket_group_mode
        } else {
            self.0.socket_mode
        }
    }

    /// Optional POSIX group name or numeric GID granted `0660` access to the IPC socket
    /// so an unprivileged `ncmesh-desktop` user can attach to the kernel daemon.
    pub fn socket_group(&self) -> Option<&str> {
        self.0.socket_group.as_deref()
    }

    /// POSIX permission mode applied to created state directories (`0700`).
    pub const fn state_dir_mode(&self) -> u32 {
        self.0.state_dir_mode
    }
}

/// Scoped view over Linux netlink, DNS, and lifecycle timers.
#[derive(Debug, Clone, Copy)]
pub struct TimerSettings<'a>(&'a LinuxVpnSettings);

impl<'a> TimerSettings<'a> {
    /// Periodic underlay route-sync interval (matches macOS `routeSyncIntervalSeconds = 5`).
    pub const fn route_sync_interval(&self) -> Duration {
        self.0.route_sync_interval
    }

    /// Per-request IPC read/write timeout (matches macOS `ipcTimeoutSeconds = 5`).
    pub const fn ipc_timeout(&self) -> Duration {
        self.0.ipc_timeout
    }

    /// Socket receive timeout for synchronous Netlink request/ACK exchanges.
    pub const fn netlink_io_timeout(&self) -> Duration {
        self.0.netlink_io_timeout
    }

    /// Backoff before restarting the Netlink path monitor after transient I/O errors.
    pub const fn netlink_monitor_backoff(&self) -> Duration {
        self.0.netlink_monitor_backoff
    }

    /// Debounce window coalescing bursts of Netlink link/route notifications into one wake.
    pub const fn path_change_debounce(&self) -> Duration {
        self.0.path_change_debounce
    }

    /// Maximum time allowed for `resolvectl` subprocess invocations.
    pub const fn resolvectl_timeout(&self) -> Duration {
        self.0.resolvectl_timeout
    }

    /// Maximum graceful drain window on `SIGTERM`/`SIGINT`.
    pub const fn shutdown_timeout(&self) -> Duration {
        self.0.shutdown_timeout
    }
}

/// Scoped view over Netlink buffer caps.
#[derive(Debug, Clone, Copy)]
pub struct NetlinkSettings<'a>(&'a LinuxVpnSettings);

impl<'a> NetlinkSettings<'a> {
    /// Receive buffer size for Netlink ACK/dump messages.
    pub const fn recv_buf_bytes(&self) -> usize {
        self.0.netlink_recv_buf_bytes
    }

    /// Upper bound on total bytes read during a single Netlink route dump.
    pub const fn max_dump_bytes(&self) -> usize {
        self.0.netlink_max_dump_bytes
    }

    /// Upper bound on route messages processed in a single dump.
    pub const fn max_route_entries(&self) -> usize {
        self.0.netlink_max_route_entries
    }
}

/// Top-level centralized settings struct for `ncmesh-vpn-linux`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxVpnSettings {
    default_interface_name: String,
    max_concurrent_tunnels: usize,
    tun_packet_buf_len: usize,
    fallback_exit_ipv4: Ipv4Addr,
    default_split_dns_domain: String,
    route_protocol_tag: u8,
    overlay_route_metric: u32,
    exit_route_metric: u32,
    underlay_bypass_metric: u32,

    default_socket_path: String,
    default_state_dir: String,
    max_ipc_request_bytes: usize,
    max_ipc_response_bytes: usize,
    max_ipc_clients: usize,
    socket_mode: u32,
    socket_group_mode: u32,
    socket_group: Option<String>,
    state_dir_mode: u32,

    route_sync_interval: Duration,
    ipc_timeout: Duration,
    netlink_io_timeout: Duration,
    netlink_monitor_backoff: Duration,
    path_change_debounce: Duration,
    resolvectl_timeout: Duration,
    shutdown_timeout: Duration,

    netlink_recv_buf_bytes: usize,
    netlink_max_dump_bytes: usize,
    netlink_max_route_entries: usize,
}

impl Default for LinuxVpnSettings {
    fn default() -> Self {
        #[cfg(target_os = "freebsd")]
        let (default_socket_path, default_state_dir) =
            ("/var/run/ncmesh/vpnd.sock", "/var/db/ncmesh");
        #[cfg(not(target_os = "freebsd"))]
        let (default_socket_path, default_state_dir) = ("/run/ncmesh/vpnd.sock", "/var/lib/ncmesh");

        Self {
            default_interface_name: "ncmesh0".to_string(),
            max_concurrent_tunnels: 16,
            tun_packet_buf_len: 2048,
            fallback_exit_ipv4: Ipv4Addr::new(192, 0, 2, 2),
            default_split_dns_domain: "mesh".to_string(),
            route_protocol_tag: 99,
            overlay_route_metric: 100,
            exit_route_metric: 50,
            underlay_bypass_metric: 20,

            default_socket_path: default_socket_path.to_string(),
            default_state_dir: default_state_dir.to_string(),
            max_ipc_request_bytes: 65_536,
            max_ipc_response_bytes: 2 * 1024 * 1024,
            max_ipc_clients: 32,
            socket_mode: 0o600,
            socket_group_mode: 0o660,
            socket_group: None,
            state_dir_mode: 0o700,

            route_sync_interval: Duration::from_secs(5),
            ipc_timeout: Duration::from_secs(5),
            netlink_io_timeout: Duration::from_secs(2),
            netlink_monitor_backoff: Duration::from_millis(500),
            path_change_debounce: Duration::from_millis(250),
            resolvectl_timeout: Duration::from_secs(3),
            shutdown_timeout: Duration::from_secs(5),

            netlink_recv_buf_bytes: 65_536,
            netlink_max_dump_bytes: 4 * 1024 * 1024,
            netlink_max_route_entries: 16_384,
        }
    }
}

impl LinuxVpnSettings {
    pub fn tunnel(&self) -> TunnelSettings<'_> {
        TunnelSettings(self)
    }

    pub fn ipc(&self) -> IpcSettings<'_> {
        IpcSettings(self)
    }

    pub fn timers(&self) -> TimerSettings<'_> {
        TimerSettings(self)
    }

    pub fn netlink(&self) -> NetlinkSettings<'_> {
        NetlinkSettings(self)
    }

    /// Grants `0660` group access on the IPC socket to `group` (name or numeric GID).
    pub fn with_socket_group(mut self, group: Option<String>) -> Self {
        self.socket_group = group
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty());
        self
    }
}
