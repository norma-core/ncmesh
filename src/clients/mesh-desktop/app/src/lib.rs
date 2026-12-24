//! `ncmesh-desktop`: Cross-platform native Rust desktop GUI (`eframe`/`egui`) for Linux
//! (and reusable on Windows/macOS), mirroring the macOS SwiftUI `NcmeshApp`.

pub mod app;
pub mod backend;
pub mod model;
pub mod settings;
pub mod views;
pub mod widgets;

pub use app::NcmeshDesktopApp;
pub use backend::{BackendCommand, BackendHandle, BackendLaunchConfig};
pub use model::{BackendState, MainTab, RuntimeMode, VpnSnapshot};
pub use settings::DesktopUiSettings;
