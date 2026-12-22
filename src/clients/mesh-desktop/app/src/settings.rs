//! Centralized per-subsystem UI, layout, polling, and palette settings for `ncmesh-desktop`.
//!
//! Mirrors macOS `Settings.swift` + `DesignSystem.swift` (strict 8pt grid, all fonts >= 12pt,
//! calm semantic colors encoding link state only, zero inline magic literals in views).

use std::time::Duration;

use eframe::egui::Color32;

/// Scoped view over window & layout dimensions (matching macOS `DS`).
#[derive(Debug, Clone, Copy)]
pub struct LayoutSettings<'a>(&'a DesktopUiSettings);

impl<'a> LayoutSettings<'a> {
    pub const fn window_default_width(&self) -> f32 {
        self.0.window_default_width
    }

    pub const fn window_default_height(&self) -> f32 {
        self.0.window_default_height
    }

    pub const fn window_min_width(&self) -> f32 {
        self.0.window_min_width
    }

    pub const fn window_min_height(&self) -> f32 {
        self.0.window_min_height
    }

    pub const fn sidebar_width(&self) -> f32 {
        self.0.sidebar_width
    }

    pub const fn space_xs(&self) -> f32 {
        4.0
    }

    pub const fn space_sm(&self) -> f32 {
        8.0
    }

    pub const fn space_md(&self) -> f32 {
        12.0
    }

    pub const fn space_lg(&self) -> f32 {
        16.0
    }

    pub const fn space_xl(&self) -> f32 {
        24.0
    }

    pub const fn card_radius(&self) -> f32 {
        10.0
    }

    pub const fn control_radius(&self) -> f32 {
        8.0
    }

    pub const fn qr_display_px(&self) -> f32 {
        216.0
    }

    pub const fn qr_module_scale(&self) -> usize {
        6
    }

    pub const fn qr_quiet_zone_modules(&self) -> usize {
        3
    }

    pub const fn sparkline_height(&self) -> f32 {
        64.0
    }
}

/// Scoped view over strict >= 12pt typography scale (matching macOS `DS.Typography`).
#[derive(Debug, Clone, Copy)]
pub struct TypographySettings<'a>(&'a DesktopUiSettings);

impl<'a> TypographySettings<'a> {
    pub const fn hero(&self) -> f32 {
        26.0
    }

    pub const fn section_title(&self) -> f32 {
        19.0
    }

    pub const fn body_row(&self) -> f32 {
        15.0
    }

    pub const fn ui_body(&self) -> f32 {
        14.0
    }

    pub const fn meta(&self) -> f32 {
        13.0
    }

    pub const fn eyebrow(&self) -> f32 {
        12.0
    }

    #[allow(dead_code)]
    pub const fn min_font_pt(&self) -> f32 {
        self.0.min_font_pt
    }
}

/// Scoped view over semantic link/tunnel state tones.
#[derive(Debug, Clone, Copy)]
pub struct PaletteSettings<'a>(&'a DesktopUiSettings);

impl<'a> PaletteSettings<'a> {
    pub const fn ok(&self) -> Color32 {
        self.0.color_ok
    }

    pub const fn primary(&self) -> Color32 {
        self.0.color_primary
    }

    pub const fn warn(&self) -> Color32 {
        self.0.color_warn
    }

    pub const fn error(&self) -> Color32 {
        self.0.color_error
    }

    pub const fn neutral(&self) -> Color32 {
        self.0.color_neutral
    }
}

/// Scoped view over polling timers and bounded UI history caps.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeSettings<'a>(&'a DesktopUiSettings);

impl<'a> RuntimeSettings<'a> {
    /// Background snapshot poll interval while running (matches macOS `enginePollIntervalSeconds = 1.0`).
    pub const fn poll_interval(&self) -> Duration {
        self.0.poll_interval
    }

    /// Slower UI repaint cadence while idle/disconnected (avoids burning CPU/GPU when idle).
    pub const fn idle_repaint_interval(&self) -> Duration {
        self.0.idle_repaint_interval
    }

    /// Duration transient status toast banners remain visible.
    pub const fn toast_duration(&self) -> Duration {
        self.0.toast_duration
    }

    /// Bounded channel capacity between UI frame thread and async backend worker.
    pub const fn command_channel_cap(&self) -> usize {
        self.0.command_channel_cap
    }

    /// Default persistent state directory subfolder under XDG data/config dir for Live Mesh mode.
    pub fn live_state_subdir(&self) -> &'a str {
        &self.0.live_state_subdir
    }

    /// Maximum URI input bytes accepted before redaction/preview.
    pub const fn max_uri_input_bytes(&self) -> usize {
        self.0.max_uri_input_bytes
    }
}

/// Top-level centralized settings struct for `ncmesh-desktop`.
#[derive(Debug, Clone)]
pub struct DesktopUiSettings {
    window_default_width: f32,
    window_default_height: f32,
    window_min_width: f32,
    window_min_height: f32,
    sidebar_width: f32,
    min_font_pt: f32,

    color_ok: Color32,
    color_primary: Color32,
    color_warn: Color32,
    color_error: Color32,
    color_neutral: Color32,

    poll_interval: Duration,
    idle_repaint_interval: Duration,
    toast_duration: Duration,
    command_channel_cap: usize,
    live_state_subdir: String,
    max_uri_input_bytes: usize,
}

impl Default for DesktopUiSettings {
    fn default() -> Self {
        Self {
            window_default_width: 1120.0,
            window_default_height: 780.0,
            window_min_width: 880.0,
            window_min_height: 640.0,
            sidebar_width: 232.0,
            min_font_pt: 12.0,

            color_ok: Color32::from_rgb(48, 209, 88),
            color_primary: Color32::from_rgb(10, 132, 255),
            color_warn: Color32::from_rgb(255, 159, 10),
            color_error: Color32::from_rgb(255, 69, 58),
            color_neutral: Color32::from_rgb(142, 142, 147),

            poll_interval: Duration::from_secs(1),
            idle_repaint_interval: Duration::from_secs(3),
            toast_duration: Duration::from_secs(4),
            command_channel_cap: 32,
            live_state_subdir: "ncmesh-vpn".to_string(),
            max_uri_input_bytes: 8192,
        }
    }
}

impl DesktopUiSettings {
    pub fn layout(&self) -> LayoutSettings<'_> {
        LayoutSettings(self)
    }

    pub fn typography(&self) -> TypographySettings<'_> {
        TypographySettings(self)
    }

    pub fn palette(&self) -> PaletteSettings<'_> {
        PaletteSettings(self)
    }

    pub fn runtime(&self) -> RuntimeSettings<'_> {
        RuntimeSettings(self)
    }
}
