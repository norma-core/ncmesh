//! Centralized per-subsystem UI, layout, polling, and adaptive palette settings for
//! `ncmesh-desktop`, mirroring macOS `Settings.swift` + `DesignSystem.swift` (strict 8pt
//! grid, all fonts >= 12pt, calm hairline surfaces, semantic colors encoding link state only).

use std::time::Duration;

use eframe::egui::{Color32, Stroke, Visuals};

/// Resolved surface & text palette for either Dark or Light appearance.
#[derive(Debug, Clone, Copy)]
pub struct ThemeColors {
    pub window_bg: Color32,
    pub sidebar_bg: Color32,
    pub card_bg: Color32,
    pub table_header_bg: Color32,
    pub input_bg: Color32,
    pub border: Color32,
    pub subtle_border: Color32,
    pub primary_text: Color32,
    pub secondary_text: Color32,
    pub tertiary_text: Color32,
    pub row_hover: Color32,
    pub row_selected: Color32,
    pub accent: Color32,
    pub ok: Color32,
    pub relayed: Color32,
    pub warn: Color32,
    pub error: Color32,
    pub neutral: Color32,
}

impl ThemeColors {
    pub const fn dark() -> Self {
        Self {
            window_bg: Color32::from_rgb(28, 28, 30),
            sidebar_bg: Color32::from_rgb(22, 22, 24),
            card_bg: Color32::from_rgb(34, 34, 38),
            table_header_bg: Color32::from_rgb(26, 26, 29),
            input_bg: Color32::from_rgb(20, 20, 22),
            border: Color32::from_rgb(56, 56, 62),
            subtle_border: Color32::from_rgb(44, 44, 49),
            primary_text: Color32::from_rgb(245, 245, 247),
            secondary_text: Color32::from_rgb(152, 152, 157),
            tertiary_text: Color32::from_rgb(106, 106, 112),
            row_hover: Color32::from_rgba_premultiplied(255, 255, 255, 8),
            row_selected: Color32::from_rgba_premultiplied(10, 132, 255, 32),
            accent: Color32::from_rgb(10, 132, 255),
            ok: Color32::from_rgb(48, 209, 88),
            relayed: Color32::from_rgb(10, 132, 255),
            warn: Color32::from_rgb(255, 159, 10),
            error: Color32::from_rgb(255, 69, 58),
            neutral: Color32::from_rgb(142, 142, 147),
        }
    }

    pub const fn light() -> Self {
        Self {
            window_bg: Color32::from_rgb(246, 246, 248),
            sidebar_bg: Color32::from_rgb(236, 236, 240),
            card_bg: Color32::from_rgb(255, 255, 255),
            table_header_bg: Color32::from_rgb(241, 241, 245),
            input_bg: Color32::from_rgb(255, 255, 255),
            border: Color32::from_rgb(212, 212, 218),
            subtle_border: Color32::from_rgb(228, 228, 234),
            primary_text: Color32::from_rgb(28, 28, 30),
            secondary_text: Color32::from_rgb(108, 108, 114),
            tertiary_text: Color32::from_rgb(152, 152, 157),
            row_hover: Color32::from_rgba_premultiplied(0, 0, 0, 8),
            row_selected: Color32::from_rgba_premultiplied(0, 122, 255, 24),
            accent: Color32::from_rgb(0, 122, 255),
            ok: Color32::from_rgb(36, 178, 66),
            relayed: Color32::from_rgb(0, 122, 255),
            warn: Color32::from_rgb(230, 134, 0),
            error: Color32::from_rgb(225, 48, 38),
            neutral: Color32::from_rgb(122, 122, 128),
        }
    }

    /// Applies this palette onto `egui::Visuals` for crisp, clean native styling.
    pub fn to_egui_visuals(self, dark_mode: bool) -> Visuals {
        let mut v = if dark_mode {
            Visuals::dark()
        } else {
            Visuals::light()
        };
        v.panel_fill = self.window_bg;
        v.window_fill = self.card_bg;
        v.extreme_bg_color = self.input_bg;
        v.faint_bg_color = self.table_header_bg;
        v.override_text_color = Some(self.primary_text);
        v.selection.bg_fill = self.accent;
        v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
        v.widgets.noninteractive.bg_fill = self.card_bg;
        v.widgets.noninteractive.weak_bg_fill = self.card_bg;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.border);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, self.primary_text);
        v.widgets.noninteractive.corner_radius = eframe::egui::CornerRadius::same(8);
        v.widgets.inactive.bg_fill = self.card_bg;
        v.widgets.inactive.weak_bg_fill = self.card_bg;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border);
        v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, self.primary_text);
        v.widgets.inactive.corner_radius = eframe::egui::CornerRadius::same(8);
        v.widgets.hovered.bg_fill = self.table_header_bg;
        v.widgets.hovered.weak_bg_fill = self.table_header_bg;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.accent);
        v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, self.primary_text);
        v.widgets.hovered.corner_radius = eframe::egui::CornerRadius::same(8);
        v.widgets.active.bg_fill = self.accent;
        v.widgets.active.weak_bg_fill = self.accent;
        v.widgets.active.bg_stroke = Stroke::new(1.0_f32, self.accent);
        v.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
        v.widgets.active.corner_radius = eframe::egui::CornerRadius::same(8);
        v
    }
}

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
        20.0
    }

    pub const fn space_xl(&self) -> f32 {
        28.0
    }

    pub const fn table_radius(&self) -> u8 {
        11
    }

    pub const fn toolbar_control_height(&self) -> f32 {
        30.0
    }

    pub const fn control_height(&self) -> f32 {
        34.0
    }

    pub const fn compact_control_height(&self) -> f32 {
        28.0
    }

    pub const fn pill_height(&self) -> f32 {
        22.0
    }

    pub const fn column_gutter(&self) -> f32 {
        28.0
    }

    pub const fn input_radius(&self) -> u8 {
        9
    }

    pub const fn control_radius(&self) -> u8 {
        8
    }

    pub const fn qr_display_px(&self) -> f32 {
        136.0
    }

    pub const fn qr_module_scale(&self) -> usize {
        5
    }

    pub const fn qr_quiet_zone_modules(&self) -> usize {
        2
    }

    pub const fn telemetry_chart_height(&self) -> f32 {
        148.0
    }
}

/// Scoped view over strict >= 12pt typography scale (matching macOS `DS.Typography`).
#[derive(Debug, Clone, Copy)]
pub struct TypographySettings<'a>(&'a DesktopUiSettings);

impl<'a> TypographySettings<'a> {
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

/// Scoped view over polling timers and bounded UI history caps.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeSettings<'a>(&'a DesktopUiSettings);

impl<'a> RuntimeSettings<'a> {
    /// Background snapshot poll interval while live streaming (matches macOS 1.0 s).
    pub const fn poll_interval(&self) -> Duration {
        self.0.poll_interval
    }

    /// Slower UI repaint cadence while idle or paused.
    pub const fn idle_repaint_interval(&self) -> Duration {
        self.0.idle_repaint_interval
    }

    /// Duration transient status toast banners remain visible.
    pub const fn toast_duration(&self) -> Duration {
        self.0.toast_duration
    }

    /// Duration `"Copied ✓"` feedback stays shown on copy buttons.
    pub const fn copy_feedback_duration(&self) -> Duration {
        self.0.copy_feedback_duration
    }

    /// Bounded channel capacity between UI frame thread and async backend worker.
    pub const fn command_channel_cap(&self) -> usize {
        self.0.command_channel_cap
    }

    /// Default persistent state directory subfolder under XDG data dir for Live Mesh mode.
    pub fn live_state_subdir(&self) -> &'a str {
        &self.0.live_state_subdir
    }

    /// Maximum URI input bytes accepted before redaction/preview.
    pub const fn max_uri_input_bytes(&self) -> usize {
        self.0.max_uri_input_bytes
    }

    /// Hub peer capacity advertised in sidebar footer (matches macOS `CapacityConfig`).
    pub const fn hub_max_peers(&self) -> usize {
        self.0.hub_max_peers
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

    poll_interval: Duration,
    idle_repaint_interval: Duration,
    toast_duration: Duration,
    copy_feedback_duration: Duration,
    command_channel_cap: usize,
    live_state_subdir: String,
    max_uri_input_bytes: usize,
    hub_max_peers: usize,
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

            poll_interval: Duration::from_secs(1),
            idle_repaint_interval: Duration::from_secs(3),
            toast_duration: Duration::from_secs(4),
            copy_feedback_duration: Duration::from_millis(1600),
            command_channel_cap: 32,
            live_state_subdir: "ncmesh-vpn".to_string(),
            max_uri_input_bytes: 8192,
            hub_max_peers: 128,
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

    pub fn runtime(&self) -> RuntimeSettings<'_> {
        RuntimeSettings(self)
    }

    pub const fn theme(&self, dark_mode: bool) -> ThemeColors {
        if dark_mode {
            ThemeColors::dark()
        } else {
            ThemeColors::light()
        }
    }
}
