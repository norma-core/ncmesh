//! `ncmesh-mcp` CLI binary:
//! - Default (`stdio` mode): MCP JSON-RPC 2.0 server over stdin/stdout (standalone in-process
//!   pool OR `--socket <path>` proxy to a running `ncmesh-mcp daemon`).
//! - `daemon`: persistent `0600` Unix domain socket multi-identity pool so identities and PQ
//!   TCP tunnels survive across agent restarts and multiple agents share one pool.
//! - `ctl`: human terminal visibility & kill-switch over agent-created identities.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use log::info;
use serde_json::{Value, json};

use ncmesh_mcp::allowlist::ExposeAllowlist;
use ncmesh_mcp::bridge::{resolve_bridge_endpoint, serve_bridge};
use ncmesh_mcp::daemon::DaemonClient;
use ncmesh_mcp::http::HttpServer;
use ncmesh_mcp::mcp::{McpBackend, serve_stdio};
use ncmesh_mcp::pool::{IdentityPool, PoolConfig};
use ncmesh_mcp::settings::McpSettings;

#[derive(Debug, Parser)]
#[command(
    name = "ncmesh-mcp",
    version,
    about = "Native Rust MCP server and multi-identity ncmesh runtime for local AI agents"
)]
struct Cli {
    #[command(flatten)]
    stdio: StdioArgs,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Clone, Args)]
struct PoolCliArgs {
    /// Override isolated machine state root directory.
    #[arg(long)]
    state_root: Option<PathBuf>,

    /// Explicit allowlist rule(s) permitting tunnel_expose_tcp (`host:port` or `host:start-end`).
    /// Repeatable. DENY BY DEFAULT when omitted.
    #[arg(long = "allow-expose", value_name = "HOST:PORT|HOST:START-END")]
    allow_expose: Vec<String>,

    /// Allow tunnel_forward_tcp to bind non-loopback local addresses (default: loopback only).
    #[arg(long)]
    allow_non_loopback_bind: bool,

    /// Optional Linux/BSD ncmesh-vpnd Unix IPC socket path (exposed as identity `"vpnd"`).
    #[arg(long)]
    vpnd_socket: Option<PathBuf>,

    /// Disable default public relays for newly created identities (useful for LAN/offline agents).
    #[arg(long)]
    no_default_relays: bool,

    /// Maximum simultaneous local identities (default: 16).
    #[arg(long)]
    max_identities: Option<usize>,

    /// Maximum concurrent TCP tunnels per identity (default: 16).
    #[arg(long)]
    max_tunnels_per_identity: Option<usize>,
}

#[derive(Debug, Clone, Args)]
struct StdioArgs {
    /// Connect to a running `ncmesh-mcp daemon` Unix socket instead of running an in-process pool.
    #[arg(long)]
    socket: Option<PathBuf>,

    #[command(flatten)]
    pool: PoolCliArgs,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run MCP JSON-RPC 2.0 server over stdio (default when no subcommand is given).
    Stdio(StdioArgs),

    /// Run loopback-only MCP Streamable HTTP server (prints a copyable local capability URL).
    Http {
        /// Loopback bind address (default: 127.0.0.1:47629 with fallback to 127.0.0.1:0 if busy; explicit --bind fails fast).
        #[arg(long)]
        bind: Option<SocketAddr>,

        /// Connect to a running `ncmesh-mcp daemon` Unix socket instead of running an in-process pool.
        #[arg(long)]
        socket: Option<PathBuf>,

        #[command(flatten)]
        pool: PoolCliArgs,
    },

    /// Bridge MCP JSON-RPC 2.0 over stdio to a running local loopback Streamable HTTP server.
    Bridge {
        /// Explicit loopback MCP HTTP capability URL (e.g. http://127.0.0.1:47629/mcp/<token>).
        #[arg(long)]
        url: Option<String>,

        /// Path to JSON file containing {"url":"http://127.0.0.1:..."} (defaults to local-mcp.json).
        #[arg(long)]
        endpoint_file: Option<PathBuf>,
    },

    /// Run persistent 0600 Unix domain socket daemon hosting the multi-identity pool.
    Daemon {
        /// Unix domain socket path (defaults to `<state-root>/ncmesh-mcp.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,

        #[command(flatten)]
        pool: PoolCliArgs,
    },

    /// Human terminal control & kill-switch over a running `ncmesh-mcp daemon`.
    Ctl {
        /// Unix domain socket path (defaults to `<state-root>/ncmesh-mcp.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,

        /// State root used to compute the default socket path when `--socket` is omitted.
        #[arg(long)]
        state_root: Option<PathBuf>,

        /// Print raw JSON output.
        #[arg(long)]
        json: bool,

        #[command(subcommand)]
        action: CtlAction,
    },
}

#[derive(Debug, Subcommand)]
enum CtlAction {
    /// List all identities managed by the daemon.
    List,
    /// Show detailed status for one identity (or `vpnd`).
    Status { identity: String },
    /// Stop a running identity (and close all its tunnels; wipes ephemeral identities).
    Stop { identity: String },
    /// Stop and permanently delete a non-default identity.
    Delete { identity: String },
    /// List active PQ TCP tunnels (optionally filtered to one identity).
    Tunnels { identity: Option<String> },
    /// Mutually pair two local identities without exposing private URIs.
    PairLocal { a: String, b: String },
}

fn build_settings(args: &PoolCliArgs) -> McpSettings {
    let mut settings = McpSettings::default();
    if let Some(cap) = args.max_identities {
        settings = settings.with_max_identities(cap);
    }
    if let Some(cap) = args.max_tunnels_per_identity {
        settings = settings.with_max_tunnels_per_identity(cap);
    }
    if args.allow_non_loopback_bind {
        settings = settings.with_allow_non_loopback_bind(true);
    }
    if args.no_default_relays {
        settings = settings.with_default_use_default_relays(false);
    }
    settings
}

fn build_pool_config(args: &PoolCliArgs) -> Result<(PoolConfig, McpSettings), String> {
    let settings = build_settings(args);
    let state_root = args
        .state_root
        .clone()
        .unwrap_or_else(|| settings.pool().default_state_root());
    let allowlist = ExposeAllowlist::from_raw_rules(&args.allow_expose, &settings)?;
    let cfg = PoolConfig {
        state_root,
        allowlist,
        vpnd_socket: args.vpnd_socket.clone(),
        settings: settings.clone(),
    };
    Ok((cfg, settings))
}

#[tokio::main]
async fn main() -> ExitCode {
    // Strictly send logs to stderr so stdout remains clean for MCP JSON-RPC frames.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"))
        .target(env_logger::Target::Stderr)
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ncmesh-mcp: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        None => run_stdio(cli.stdio).await,
        Some(Command::Stdio(args)) => run_stdio(args).await,
        Some(Command::Http { bind, socket, pool }) => run_http(bind, socket, pool).await,
        Some(Command::Bridge { url, endpoint_file }) => run_bridge(url, endpoint_file).await,
        Some(Command::Daemon { socket, pool }) => run_daemon(socket, pool).await,
        Some(Command::Ctl {
            socket,
            state_root,
            json,
            action,
        }) => run_ctl(socket, state_root, json, action).await,
    }
}

async fn run_stdio(args: StdioArgs) -> Result<(), String> {
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();

    if let Some(socket_path) = args.socket {
        let settings = build_settings(&args.pool);
        let client = Arc::new(DaemonClient::new(socket_path, settings.clone()));
        serve_stdio(stdin, stdout, client, settings)
            .await
            .map_err(|err| format!("MCP stdio error: {err}"))?;
        return Ok(());
    }

    let (pool_cfg, settings) = build_pool_config(&args.pool)?;
    let pool = Arc::new(IdentityPool::open(pool_cfg)?);
    let res = serve_stdio(stdin, stdout, Arc::clone(&pool), settings)
        .await
        .map_err(|err| format!("MCP stdio error: {err}"));
    pool.shutdown_all().await;
    res
}

async fn bind_http_server(
    bind: Option<SocketAddr>,
    settings: McpSettings,
) -> Result<HttpServer, String> {
    match bind {
        Some(explicit_addr) => HttpServer::bind(explicit_addr, settings).await,
        None => {
            let preferred = settings.http().default_bind_addr();
            HttpServer::bind_with_fallback(preferred, settings).await
        }
    }
}

async fn run_http(
    bind: Option<SocketAddr>,
    socket: Option<PathBuf>,
    pool_args: PoolCliArgs,
) -> Result<(), String> {
    if let Some(socket_path) = socket {
        let settings = build_settings(&pool_args);
        let server = bind_http_server(bind, settings.clone()).await?;
        let endpoint = server.endpoint_url();
        info!("ncmesh-mcp http listening on {}", server.masked_url());
        println!("{endpoint}");
        let _ = std::io::stdout().flush();

        let client: Arc<dyn McpBackend> = Arc::new(DaemonClient::new(socket_path, settings));
        let shutdown = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        return server
            .run(client, shutdown)
            .await
            .map_err(|err| format!("MCP HTTP server error: {err}"));
    }

    let (pool_cfg, settings) = build_pool_config(&pool_args)?;
    let pool = Arc::new(IdentityPool::open(pool_cfg)?);
    let server = bind_http_server(bind, settings).await?;
    let endpoint = server.endpoint_url();
    info!("ncmesh-mcp http listening on {}", server.masked_url());
    println!("{endpoint}");
    let _ = std::io::stdout().flush();

    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let res = server
        .run(Arc::clone(&pool) as Arc<dyn McpBackend>, shutdown)
        .await
        .map_err(|err| format!("MCP HTTP server error: {err}"));
    pool.shutdown_all().await;
    res
}

async fn run_bridge(url: Option<String>, endpoint_file: Option<PathBuf>) -> Result<(), String> {
    let endpoint = resolve_bridge_endpoint(url.as_deref(), endpoint_file.as_deref())?;
    info!(
        "ncmesh-mcp bridge forwarding stdio to {}",
        endpoint.redacted_url()
    );
    let settings = McpSettings::default();
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_bridge(stdin, stdout, &endpoint, &settings)
        .await
        .map_err(|err| format!("MCP bridge error: {err}"))
}

async fn run_daemon(socket: Option<PathBuf>, pool_args: PoolCliArgs) -> Result<(), String> {
    #[cfg(unix)]
    {
        use ncmesh_mcp::daemon::DaemonServer;

        let (pool_cfg, settings) = build_pool_config(&pool_args)?;
        let socket_path =
            socket.unwrap_or_else(|| settings.daemon().default_socket_path(&pool_cfg.state_root));
        let pool = Arc::new(IdentityPool::open(pool_cfg)?);
        let server = DaemonServer::bind(&socket_path, settings).map_err(|err| {
            format!(
                "failed to bind daemon socket {}: {err}",
                socket_path.display()
            )
        })?;
        info!(
            "ncmesh-mcp daemon listening on {}",
            server.socket_path().display()
        );

        let shutdown = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let res = server
            .run(Arc::clone(&pool), shutdown)
            .await
            .map_err(|err| format!("daemon server error: {err}"));
        pool.shutdown_all().await;
        res
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, pool_args);
        Err("ncmesh-mcp daemon mode is only supported on Unix platforms".to_string())
    }
}

async fn run_ctl(
    socket: Option<PathBuf>,
    state_root: Option<PathBuf>,
    raw_json: bool,
    action: CtlAction,
) -> Result<(), String> {
    let settings = McpSettings::default();
    let root = state_root.unwrap_or_else(|| settings.pool().default_state_root());
    let socket_path = socket.unwrap_or_else(|| settings.daemon().default_socket_path(&root));
    let client = DaemonClient::new(socket_path, settings);

    let result = match action {
        CtlAction::List => client.call_tool("identity_list", json!({})).await?,
        CtlAction::Status { identity } => {
            client
                .call_tool("identity_status", json!({ "identity": identity }))
                .await?
        }
        CtlAction::Stop { identity } => {
            client
                .call_tool("identity_stop", json!({ "identity": identity }))
                .await?
        }
        CtlAction::Delete { identity } => {
            client
                .call_tool("identity_delete", json!({ "identity": identity }))
                .await?
        }
        CtlAction::Tunnels { identity } => {
            let args = match identity {
                Some(id) => json!({ "identity": id }),
                None => json!({}),
            };
            client.call_tool("tunnel_list", args).await?
        }
        CtlAction::PairLocal { a, b } => {
            client
                .call_tool("mesh_pair_local", json!({ "a": a, "b": b }))
                .await?
        }
    };

    if raw_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string())
        );
    } else {
        print_human(&result);
    }
    Ok(())
}

fn print_human(val: &Value) {
    if let Some(identities) = val.get("identities").and_then(Value::as_array) {
        if identities.is_empty() {
            println!("(no identities)");
            return;
        }
        println!(
            "{:<18} {:<10} {:<10} {:<10} {:<42}",
            "IDENTITY", "KIND", "STATE", "SHORT_ID", "OVERLAY_IPV6"
        );
        for item in identities {
            println!(
                "{:<18} {:<10} {:<10} {:<10} {:<42}",
                item.get("name").and_then(Value::as_str).unwrap_or("-"),
                item.get("kind").and_then(Value::as_str).unwrap_or("-"),
                if item.get("running").and_then(Value::as_bool) == Some(true) {
                    "running"
                } else {
                    "stopped"
                },
                item.get("short_id").and_then(Value::as_str).unwrap_or("-"),
                item.get("overlay_ipv6")
                    .and_then(Value::as_str)
                    .unwrap_or("-"),
            );
        }
        return;
    }

    if let Some(tunnels) = val.get("tunnels").and_then(Value::as_array) {
        if tunnels.is_empty() {
            println!("(no active tunnels)");
            return;
        }
        println!(
            "{:<10} {:<14} {:<12} {:<24} {:<24}",
            "TUNNEL", "IDENTITY", "KIND", "LOCAL", "REMOTE"
        );
        for t in tunnels {
            let kind = t.get("kind").and_then(Value::as_str).unwrap_or("-");
            let (local, remote) = if kind == "forward_tcp" {
                (
                    t.get("local_bind")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_string(),
                    format!(
                        "{}:{}",
                        t.get("peer_name").and_then(Value::as_str).unwrap_or("-"),
                        t.get("remote_port").and_then(Value::as_u64).unwrap_or(0)
                    ),
                )
            } else {
                (
                    t.get("local_target")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_string(),
                    format!(
                        "mesh:{}",
                        t.get("mesh_port").and_then(Value::as_u64).unwrap_or(0)
                    ),
                )
            };
            println!(
                "{:<10} {:<14} {:<12} {:<24} {:<24}",
                t.get("tunnel_id").and_then(Value::as_str).unwrap_or("-"),
                t.get("identity").and_then(Value::as_str).unwrap_or("-"),
                kind,
                local,
                remote
            );
        }
        return;
    }

    println!(
        "{}",
        serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())
    );
}
