//! `ncmesh-vpnctl`: CLI controller for `ncmesh-vpnd` over its Unix domain socket.
//!
//! Mirrors macOS `ExtensionIPCClient` actions plus multi-interface `list` and `--interface`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ncmesh_vpn_linux::LinuxVpnSettings;
use ncmesh_vpn_linux::ipc::{JsonValue, encode_object};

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
            println!("{resp}");
            if resp.contains(r#""ok":false"#) {
                ExitCode::FAILURE
            } else {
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
