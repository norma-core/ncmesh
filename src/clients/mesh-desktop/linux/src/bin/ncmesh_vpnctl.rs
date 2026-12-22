//! `ncmesh-vpnctl`: CLI controller for `ncmesh-vpnd` over its Unix domain socket.
//!
//! Mirrors macOS `ExtensionIPCClient` actions plus multi-interface `list` and `--interface`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ncmesh_vpn_linux::LinuxVpnSettings;
use ncmesh_vpn_linux::ipc::{JsonValue, encode_object};
use serde_json::Value;

#[derive(Debug, Parser)]
#[command(
    name = "ncmesh-vpnctl",
    version,
    about = "Control client for ncmesh-vpnd"
)]
struct Cli {
    /// Path to the `ncmesh-vpnd` Unix domain socket.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Target interface name when `ncmesh-vpnd` manages multiple tunnels.
    #[arg(short = 'i', long)]
    interface: Option<String>,

    /// Output raw JSON response from the daemon IPC socket (useful for scripts).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// List all managed Linux TUN interfaces.
    List,
    /// Print full JSON state snapshot (matches macOS get_snapshot).
    Status,
    /// Print tunnel interface metadata (matches macOS get_tunnel_info).
    Info,
    /// Print redacted diagnostics bundle (matches macOS get_diagnostics).
    Diagnostics,
    /// Pair or connect to a peer using an ncmesh:// URI.
    Pair { uri: String },
    /// Print this node's shareable ncmesh:// URI.
    Share {
        /// Share public NodeId URI instead of permanent private address.
        #[arg(long)]
        public: bool,
        /// Omit configured operator relays from URI.
        #[arg(long)]
        no_relays: bool,
        /// Embed direct LAN hint (suppressed in relay-only mode).
        #[arg(long)]
        direct: bool,
    },
    /// Set or clear active Exit Node.
    Exit {
        /// Peer NodeId, short_id, or name (omit with --clear to disable Exit Node).
        peer: Option<String>,
        /// Clear the active Exit Node and return to mesh-only routing.
        #[arg(long)]
        clear: bool,
    },
    /// Allow or revoke Exit Node L3 anti-spoof authorization for a peer.
    AllowExit {
        peer: String,
        #[arg(action = clap::ArgAction::Set)]
        allowed: bool,
    },
    /// Toggle relay-only privacy mode.
    RelayOnly {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Toggle *.mesh split DNS.
    SplitDns {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Toggle IPv4 overlay mapping.
    CgnatIpv4 {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Add a UDP or TCP/443 relay endpoint.
    AddRelay {
        endpoint: String,
        #[arg(long)]
        tcp: bool,
    },
    /// Remove a configured relay endpoint.
    RemoveRelay {
        endpoint: String,
        #[arg(long)]
        tcp: bool,
    },
    /// Restore default operator relays.
    RestoreRelays,
    /// Trigger path re-probe / reconnect for a peer.
    Reprobe { peer: String },
    /// Rename a peer (updates split DNS without restarting the tunnel).
    Rename { peer: String, new_name: String },
    /// Unpair and remove a peer (preserving anti-replay .seq/.floor files).
    Remove { peer: String },
    /// Send an E2E diagnostic ping to a connected peer.
    Ping { peer: String },
    /// Trigger OS wake / underlay re-probe across the tunnel.
    Wake,
}

fn build_request_json(cli: &Cli) -> Result<String, String> {
    let mut fields: Vec<(&str, JsonValue)> = Vec::new();
    if let Some(ref iface) = cli.interface {
        fields.push(("interface", JsonValue::String(iface.clone())));
    }

    match &cli.command {
        Cmd::List => fields.push(("action", JsonValue::String("list_tunnels".into()))),
        Cmd::Status => fields.push(("action", JsonValue::String("get_snapshot".into()))),
        Cmd::Info => fields.push(("action", JsonValue::String("get_tunnel_info".into()))),
        Cmd::Diagnostics => fields.push(("action", JsonValue::String("get_diagnostics".into()))),
        Cmd::Pair { uri } => {
            fields.push(("action", JsonValue::String("pair_uri".into())));
            fields.push(("uri", JsonValue::String(uri.clone())));
        }
        Cmd::Share {
            public,
            no_relays,
            direct,
        } => {
            fields.push(("action", JsonValue::String("share_uri".into())));
            fields.push(("permanent_private", JsonValue::Bool(!*public)));
            fields.push(("include_relays", JsonValue::Bool(!*no_relays)));
            fields.push(("include_direct", JsonValue::Bool(*direct)));
        }
        Cmd::Exit { peer, clear } => {
            fields.push(("action", JsonValue::String("set_exit_node".into())));
            let target = if *clear {
                None
            } else {
                match peer {
                    Some(p) if !p.is_empty() => Some(p.clone()),
                    _ => return Err("specify a peer ID/name or pass --clear".to_string()),
                }
            };
            fields.push((
                "peer_id",
                match target {
                    Some(p) => JsonValue::String(p),
                    None => JsonValue::Null,
                },
            ));
        }
        Cmd::AllowExit { peer, allowed } => {
            fields.push(("action", JsonValue::String("set_peer_exit_allowed".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
            fields.push(("allowed", JsonValue::Bool(*allowed)));
        }
        Cmd::RelayOnly { enabled } => {
            fields.push(("action", JsonValue::String("set_relay_only".into())));
            fields.push(("enabled", JsonValue::Bool(*enabled)));
        }
        Cmd::SplitDns { enabled } => {
            fields.push(("action", JsonValue::String("set_split_dns".into())));
            fields.push(("enabled", JsonValue::Bool(*enabled)));
        }
        Cmd::CgnatIpv4 { enabled } => {
            fields.push(("action", JsonValue::String("set_cgnat_ipv4".into())));
            fields.push(("enabled", JsonValue::Bool(*enabled)));
        }
        Cmd::AddRelay { endpoint, tcp } => {
            fields.push(("action", JsonValue::String("add_relay".into())));
            fields.push(("address", JsonValue::String(endpoint.clone())));
            fields.push(("is_tcp", JsonValue::Bool(*tcp)));
        }
        Cmd::RemoveRelay { endpoint, tcp } => {
            fields.push(("action", JsonValue::String("remove_relay".into())));
            fields.push(("address", JsonValue::String(endpoint.clone())));
            fields.push(("is_tcp", JsonValue::Bool(*tcp)));
        }
        Cmd::RestoreRelays => {
            fields.push(("action", JsonValue::String("restore_default_relays".into())));
        }
        Cmd::Reprobe { peer } => {
            fields.push(("action", JsonValue::String("reprobe_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::Rename { peer, new_name } => {
            fields.push(("action", JsonValue::String("rename_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
            fields.push(("new_name", JsonValue::String(new_name.clone())));
        }
        Cmd::Remove { peer } => {
            fields.push(("action", JsonValue::String("remove_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::Ping { peer } => {
            fields.push(("action", JsonValue::String("ping_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::Wake => fields.push(("action", JsonValue::String("notify_wake".into()))),
    }

    Ok(encode_object(&fields))
}

/// Formats an IPC daemon response for human CLI consumption (unless `--json` is set).
/// Returns `(stdout_or_stderr_text, is_error)`.
fn format_response(cmd: &Cmd, raw: &str, json_mode: bool) -> (String, bool) {
    if json_mode {
        let is_err = serde_json::from_str::<Value>(raw)
            .ok()
            .and_then(|v| v.get("ok").and_then(Value::as_bool))
            == Some(false);
        return (raw.to_string(), is_err);
    }

    // `diagnostics` returns plain text directly from the daemon.
    if matches!(cmd, Cmd::Diagnostics) && !raw.trim_start().starts_with('{') {
        return (raw.to_string(), false);
    }

    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return (raw.to_string(), false);
    };

    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("request failed");
        return (format!("error: {msg}"), true);
    }

    match cmd {
        Cmd::Share { .. } => {
            if let Some(uri) = val.get("uri").and_then(Value::as_str) {
                (uri.to_string(), false)
            } else {
                (raw.to_string(), false)
            }
        }
        Cmd::List => {
            let Some(tunnels) = val.get("tunnels").and_then(Value::as_array) else {
                return (raw.to_string(), false);
            };
            if tunnels.is_empty() {
                return ("No tunnels running.".to_string(), false);
            }
            let mut lines = Vec::with_capacity(tunnels.len() + 1);
            lines.push(format!(
                "{:<12} {:<8} {:<22} {:<39} {:<16} {}",
                "INTERFACE", "STATUS", "MODE", "OVERLAY IPV6", "OVERLAY IPV4", "PREFIXES"
            ));
            for t in tunnels {
                let iface = t.get("interface").and_then(Value::as_str).unwrap_or("-");
                let status = if t.get("running").and_then(Value::as_bool).unwrap_or(false) {
                    "up"
                } else {
                    "down"
                };
                let is_exit_server = t
                    .get("exit_server")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let is_ephemeral = t.get("ephemeral").and_then(Value::as_bool).unwrap_or(false);
                let mode = match (is_exit_server, is_ephemeral) {
                    (true, true) => "exit-server,ephemeral",
                    (true, false) => "exit-server",
                    (false, true) => "ephemeral",
                    (false, false) => "client",
                };
                let v6 = t
                    .get("local_overlay_ipv6")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let v4 = t
                    .get("local_cgnat_ipv4")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let v6p = t
                    .get("overlay_ipv6_prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let v4p = t
                    .get("cgnat_ipv4_prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("IPv6-only");
                lines.push(format!(
                    "{iface:<12} {status:<8} {mode:<22} {v6:<39} {v4:<16} {v6p}, {v4p}"
                ));
            }
            (lines.join("\n"), false)
        }
        Cmd::Info => {
            let mut lines = Vec::new();
            let s = |k: &str| val.get(k).and_then(Value::as_str);
            if let Some(iface) = s("interface_name") {
                let ifx = val
                    .get("ifindex")
                    .and_then(Value::as_i64)
                    .map(|n| format!(" (ifindex {n})"))
                    .unwrap_or_default();
                lines.push(format!("Interface:   {iface}{ifx}"));
            }
            if let Some(v6) = s("local_overlay_ipv6").or_else(|| s("overlay_ipv6")) {
                let p = s("overlay_ipv6_prefix").unwrap_or("");
                lines.push(format!("Overlay v6:  {v6} ({p})"));
            }
            if let Some(v4) = s("local_cgnat_ipv4").or_else(|| s("cgnat_ipv4")) {
                let p = s("cgnat_ipv4_prefix").unwrap_or("IPv6-only");
                lines.push(format!("Overlay v4:  {v4} ({p})"));
            }
            if let Some(dom) = s("split_dns_domain") {
                let enabled = val
                    .get("split_dns_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                lines.push(format!(
                    "Split DNS:   *.{dom} ({})",
                    if enabled { "enabled" } else { "disabled" }
                ));
            }
            if let Some(exit_srv) = val.get("exit_server").and_then(Value::as_bool) {
                if exit_srv {
                    let wan = s("exit_wan_interface")
                        .map(|w| format!(" (WAN: {w})"))
                        .unwrap_or_default();
                    lines.push(format!("Exit Server: enabled{wan}"));
                } else {
                    lines.push("Exit Server: disabled".to_string());
                }
            }
            if let Some(eph) = val.get("ephemeral").and_then(Value::as_bool) {
                lines.push(format!(
                    "Identity:    {}",
                    if eph {
                        "ephemeral (RAM-only)"
                    } else {
                        "persistent"
                    }
                ));
            }
            if let Some(exit) = s("exit_node_id") {
                lines.push(format!("Exit Node:   {exit}"));
            }
            if let Some(probe) = s("address_space_probe_source").or_else(|| s("probe_source")) {
                lines.push(format!("Route Probe: {probe}"));
            }
            if let Some(dir) = s("state_dir") {
                lines.push(format!("State Dir:   {dir}"));
            }
            if lines.is_empty() {
                (raw.to_string(), false)
            } else {
                (lines.join("\n"), false)
            }
        }
        Cmd::Status => {
            let mut lines = Vec::new();
            let status = val
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let version = val.get("version").and_then(Value::as_str).unwrap_or("");
            let local = val.get("local");
            let fqdn = local
                .and_then(|l| l.get("fqdn"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let v6 = local
                .and_then(|l| l.get("overlay_ipv6"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let v4 = local
                .and_then(|l| l.get("cgnat_ipv4"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let listen = local
                .and_then(|l| l.get("listen_addr"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let mtu = val.get("mtu").and_then(Value::as_u64).unwrap_or(1280);
            lines.push(format!(
                "Node:   {fqdn}  status={status}  version={version}  mtu={mtu}"
            ));
            lines.push(format!("Local:  v6={v6}  v4={v4}  listen={listen}"));

            if let Some(peers) = val.get("peers").and_then(Value::as_array) {
                lines.push(format!("\nPeers ({}):", peers.len()));
                if peers.is_empty() {
                    lines.push("  (none paired)".to_string());
                } else {
                    for p in peers {
                        let name = p.get("fqdn").and_then(Value::as_str).unwrap_or("-");
                        let st = p.get("status").and_then(Value::as_str).unwrap_or("-");
                        let tr = p
                            .get("transport_label")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let rtt = p
                            .get("rtt_ms")
                            .and_then(Value::as_u64)
                            .map(|m| format!("{m} ms"))
                            .unwrap_or_else(|| "-".to_string());
                        let pv6 = p.get("overlay_ipv6").and_then(Value::as_str).unwrap_or("-");
                        let pv4 = p.get("cgnat_ipv4").and_then(Value::as_str).unwrap_or("-");
                        lines.push(format!(
                            "  {name:<24} {st:<10} {tr:<16} {rtt:<8} {pv6}  {pv4}"
                        ));
                    }
                }
            }

            if let Some(relays) = val.get("relays").and_then(Value::as_array) {
                lines.push(format!("\nRelays ({}):", relays.len()));
                for r in relays {
                    let addr = r.get("addr").and_then(Value::as_str).unwrap_or("-");
                    let proto = r.get("proto").and_then(Value::as_str).unwrap_or("-");
                    let st = r.get("status").and_then(Value::as_str).unwrap_or("-");
                    let rtt = r
                        .get("rtt_ms")
                        .and_then(Value::as_u64)
                        .map(|m| format!("{m} ms"))
                        .unwrap_or_else(|| "-".to_string());
                    lines.push(format!("  {addr:<28} {proto:<4} {st:<10} {rtt}"));
                    if let Some(eps) = r.get("resolved_endpoints").and_then(Value::as_array) {
                        for ep in eps {
                            let ip = ep.get("ip").and_then(Value::as_str).unwrap_or("-");
                            let ep_st = ep.get("status").and_then(Value::as_str).unwrap_or("-");
                            let ep_rtt = ep
                                .get("rtt_ms")
                                .and_then(Value::as_u64)
                                .map(|m| format!("{m} ms"))
                                .unwrap_or_else(|| ep_st.to_string());
                            let live = if ep.get("live").and_then(Value::as_bool).unwrap_or(false) {
                                " [active]"
                            } else {
                                ""
                            };
                            lines.push(format!("    - {ip:<39} {ep_rtt}{live}"));
                        }
                    }
                }
            }

            (lines.join("\n"), false)
        }
        Cmd::Diagnostics => (raw.to_string(), false),
        _ => ("ok".to_string(), false),
    }
}

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let settings = LinuxVpnSettings::default();
    let req = match build_request_json(&cli) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let sock = cli
        .socket
        .unwrap_or_else(|| PathBuf::from(settings.ipc().default_socket_path()));

    match ncmesh_vpn_linux::ipc::unix_socket::send_ipc_request(&sock, &req, &settings).await {
        Ok(resp) => {
            let (out, is_err) = format_response(&cli.command, &resp, cli.json);
            if is_err {
                eprintln!("{out}");
                ExitCode::FAILURE
            } else {
                println!("{out}");
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("error communicating with {}: {err}", sock.display());
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    let _ = Cli::parse();
    eprintln!("ncmesh-vpnctl requires Unix domain sockets.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_prints_raw_uri_by_default_and_json_when_requested() {
        let cmd = Cmd::Share {
            public: false,
            no_relays: false,
            direct: false,
        };
        let raw = r#"{"ok":true,"uri":"ncmesh://example?r=mesh.normacore.dev:443"}"#;
        let (plain, err) = format_response(&cmd, raw, false);
        assert!(!err);
        assert_eq!(plain, "ncmesh://example?r=mesh.normacore.dev:443");

        let (as_json, err_json) = format_response(&cmd, raw, true);
        assert!(!err_json);
        assert_eq!(as_json, raw);
    }

    #[test]
    fn error_response_sets_error_flag_and_formats_message() {
        let cmd = Cmd::Wake;
        let raw = r#"{"ok":false,"error":"unknown interface"}"#;
        let (msg, err) = format_response(&cmd, raw, false);
        assert!(err);
        assert_eq!(msg, "error: unknown interface");
    }

    #[test]
    fn info_and_list_display_exit_server_and_ephemeral_status() {
        let info_json = r#"{"ok":true,"interface_name":"ncmesh0","ifindex":4,"state_dir":"/run/ncmesh-ephemeral/ncmesh0-123-0001","split_dns_domain":"mesh","split_dns_enabled":true,"exit_server":true,"ephemeral":true,"exit_wan_interface":"eth0","overlay_ipv6":"fd00::1","overlay_ipv6_prefix":"fd00::/16","cgnat_ipv4":"100.64.0.2","cgnat_ipv4_prefix":"100.64.0.0/10","probe_source":"getifaddrs + netlink(RTM_GETROUTE)"}"#;
        let (info_out, info_err) = format_response(&Cmd::Info, info_json, false);
        assert!(!info_err);
        assert!(
            info_out.contains("Exit Server: enabled (WAN: eth0)"),
            "{info_out}"
        );
        assert!(
            info_out.contains("Identity:    ephemeral (RAM-only)"),
            "{info_out}"
        );
        assert!(
            info_out.contains("Overlay v6:  fd00::1 (fd00::/16)"),
            "{info_out}"
        );

        let list_json = r#"{"ok":true,"tunnels":[{"interface":"ncmesh0","ifindex":4,"state_dir":"/run/ncmesh-ephemeral/ncmesh0-123-0001","running":true,"local_overlay_ipv6":"fd00::1","local_cgnat_ipv4":"100.64.0.2","overlay_ipv6_prefix":"fd00::/16","cgnat_ipv4_prefix":"100.64.0.0/10","split_dns_enabled":true,"split_dns_domain":"mesh","exit_server":true,"ephemeral":true,"exit_node_id":null,"probe_source":"netlink"}]}"#;
        let (list_out, list_err) = format_response(&Cmd::List, list_json, false);
        assert!(!list_err);
        assert!(list_out.contains("MODE"), "{list_out}");
        assert!(list_out.contains("exit-server,ephemeral"), "{list_out}");
    }
}
