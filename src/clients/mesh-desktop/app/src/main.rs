//! Entry point for `ncmesh-desktop` (Wayland / X11 native Rust desktop GUI).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use eframe::egui;
use ncmesh_desktop::{
    BackendHandle, BackendLaunchConfig, DesktopUiSettings, NcmeshDesktopApp, RuntimeMode,
};
use ncmesh_vpn_linux::LinuxVpnSettings;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Auto,
    Daemon,
    Live,
}

#[derive(Debug, Parser)]
#[command(
    name = "ncmesh-desktop",
    version,
    about = "ncmesh Desktop VPN UI (attaches to ncmesh-vpnd or runs Live Mesh in-process)"
)]
struct Cli {
    /// Runtime mode: auto (attach to ncmesh-vpnd if running, else Live Mesh), daemon, or live.
    #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
    mode: ModeArg,

    /// Path to the `ncmesh-vpnd` Unix domain socket.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Preferred TUN interface name when `ncmesh-vpnd` hosts multiple tunnels.
    #[arg(short = 'i', long)]
    interface: Option<String>,

    /// State directory for in-process Live Mesh mode.
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Node label for in-process Live Mesh mode.
    #[arg(long)]
    node_name: Option<String>,

    /// UDP bind address for in-process Live Mesh mode.
    #[arg(long, default_value = "[::]:0")]
    listen: SocketAddr,
}

fn default_live_state_dir(settings: &DesktopUiSettings) -> PathBuf {
    let subdir = settings.runtime().live_state_subdir();
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join(subdir);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join(subdir);
    }
    std::env::temp_dir().join(subdir)
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let ui_settings = DesktopUiSettings::default();
    let linux_settings = LinuxVpnSettings::default();

    let socket_path = cli
        .socket
        .unwrap_or_else(|| PathBuf::from(linux_settings.ipc().default_socket_path()));
    let state_dir = cli
        .state_dir
        .unwrap_or_else(|| default_live_state_dir(&ui_settings));

    let force_mode = match cli.mode {
        ModeArg::Auto => None,
        ModeArg::Daemon => Some(RuntimeMode::Daemon),
        ModeArg::Live => Some(RuntimeMode::LiveLocal),
    };

    let launch = BackendLaunchConfig {
        socket_path,
        preferred_interface: cli.interface,
        state_dir,
        node_name: cli.node_name,
        listen_addr: cli.listen,
        force_mode,
    };

    let backend = BackendHandle::start(launch, ui_settings.clone());
    let layout = ui_settings.layout();
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ncmesh")
            .with_inner_size([
                layout.window_default_width(),
                layout.window_default_height(),
            ])
            .with_min_inner_size([layout.window_min_width(), layout.window_min_height()]),
        ..Default::default()
    };

    match eframe::run_native(
        "ncmesh",
        native_options,
        Box::new(move |cc| Ok(Box::new(NcmeshDesktopApp::new(cc, backend, ui_settings)))),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ncmesh-desktop failed to start GUI: {err}");
            ExitCode::FAILURE
        }
    }
}
