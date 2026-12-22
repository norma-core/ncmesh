//! Top-level `eframe::App` shell mirroring macOS `MainWindowView`:
//! - Fixed 232pt sidebar (`Network`: Peers & Paths, Relays, Pair & Share; `System`: Live Events,
//!   Tunnel & Security) with hairline border and live status footer.
//! - Clean top toolbar with Connect/Disconnect, Live/Paused stream toggle, Engine Mode selector,
//!   multi-interface TUN switcher, Light/Dark theme switch, and live status pill.

use eframe::egui::{
    self, Color32, CornerRadius, FontId, Margin, RichText, Sense, Stroke, TextStyle, Vec2,
};

use crate::backend::{BackendCommand, BackendHandle};
use crate::model::{BackendState, MainTab, RuntimeMode, SemanticTone};
use crate::settings::{DesktopUiSettings, ThemeColors};
use crate::views::{
    UiViewState, show_events_view, show_pair_share_view, show_peers_view, show_relays_view,
    show_tunnel_security_view,
};
use crate::widgets::{
    ControlSize, eyebrow, hairline, primary_button, secondary_button, semantic_pill, tone_color,
    toolbar_pill,
};

pub struct NcmeshDesktopApp {
    backend: BackendHandle,
    settings: DesktopUiSettings,
    selected_tab: MainTab,
    view_state: UiViewState,
    dark_mode: bool,
    live_stream: bool,
    paused_state: Option<BackendState>,
    attached_ctx: bool,
}

impl NcmeshDesktopApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        backend: BackendHandle,
        settings: DesktopUiSettings,
    ) -> Self {
        let dark_mode = true;
        apply_style(&cc.egui_ctx, &settings, dark_mode);
        Self {
            backend,
            settings,
            selected_tab: MainTab::Peers,
            view_state: UiViewState::default(),
            dark_mode,
            live_stream: true,
            paused_state: None,
            attached_ctx: false,
        }
    }
}

fn apply_style(ctx: &egui::Context, settings: &DesktopUiSettings, dark_mode: bool) {
    let typo = settings.typography();
    let theme = settings.theme(dark_mode);
    ctx.set_visuals(theme.to_egui_visuals(dark_mode));

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::proportional(typo.section_title()),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(typo.ui_body()));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(typo.ui_body()));
    style
        .text_styles
        .insert(TextStyle::Monospace, FontId::monospace(typo.meta()));
    style
        .text_styles
        .insert(TextStyle::Small, FontId::proportional(typo.eyebrow()));
    ctx.set_style(style);
}

impl eframe::App for NcmeshDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.attached_ctx {
            self.backend.attach_egui_context(ctx.clone());
            self.attached_ctx = true;
        }

        let live_state = self.backend.snapshot_state();
        let state = if self.live_stream {
            self.paused_state = None;
            live_state
        } else {
            self.paused_state
                .get_or_insert_with(|| live_state.clone())
                .clone()
        };

        let repaint = if self.live_stream && state.snapshot.running {
            self.settings.runtime().poll_interval()
        } else {
            self.settings.runtime().idle_repaint_interval()
        };
        ctx.request_repaint_after(repaint);

        let theme = self.settings.theme(self.dark_mode);

        // Top Toolbar
        egui::TopBottomPanel::top("ncmesh_toolbar")
            .frame(
                egui::Frame::new()
                    .fill(theme.sidebar_bg)
                    .stroke(Stroke::new(1.0_f32, theme.border))
                    .inner_margin(Margin::symmetric(18, 10)),
            )
            .show(ctx, |ui| {
                self.show_toolbar(ui, &state, theme);
            });

        // Left Sidebar (232pt matching macOS)
        egui::SidePanel::left("ncmesh_sidebar")
            .exact_width(self.settings.layout().sidebar_width())
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme.sidebar_bg)
                    .stroke(Stroke::new(1.0_f32, theme.border))
                    .inner_margin(Margin::symmetric(14, 18)),
            )
            .show(ctx, |ui| {
                self.show_sidebar(ui, &state, theme);
            });

        // Central Workspace
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme.window_bg)
                    .inner_margin(Margin::symmetric(28, 24)),
            )
            .show(ctx, |ui| {
                if let Some(ref toast) = state.toast
                    && toast.created_at.elapsed() <= self.settings.runtime().toast_duration()
                {
                    semantic_pill(ui, &toast.text, toast.tone, true, theme, &self.settings);
                    ui.add_space(self.settings.layout().space_md());
                }

                if let Some(ref err) = state.last_error {
                    semantic_pill(
                        ui,
                        &format!("Notice: {err}"),
                        SemanticTone::Warn,
                        false,
                        theme,
                        &self.settings,
                    );
                    ui.add_space(self.settings.layout().space_md());
                }

                egui::ScrollArea::vertical().show(ui, |ui| match self.selected_tab {
                    MainTab::Peers => show_peers_view(
                        ui,
                        &state,
                        &mut self.view_state,
                        &mut self.selected_tab,
                        &self.backend,
                        theme,
                        &self.settings,
                    ),
                    MainTab::Relays => show_relays_view(
                        ui,
                        &state,
                        &mut self.view_state,
                        &self.backend,
                        theme,
                        &self.settings,
                    ),
                    MainTab::PairShare => show_pair_share_view(
                        ui,
                        &state,
                        &mut self.view_state,
                        &self.backend,
                        theme,
                        &self.settings,
                    ),
                    MainTab::Events => {
                        show_events_view(ui, &state, &mut self.view_state, theme, &self.settings);
                    }
                    MainTab::TunnelSecurity => {
                        show_tunnel_security_view(
                            ui,
                            &state,
                            &mut self.view_state,
                            &self.backend,
                            theme,
                            &self.settings,
                        );
                    }
                });
            });
    }
}

impl NcmeshDesktopApp {
    fn show_toolbar(&mut self, ui: &mut egui::Ui, state: &BackendState, theme: ThemeColors) {
        let typo = self.settings.typography();
        let bar_h = self.settings.layout().toolbar_control_height();
        ui.horizontal(|ui| {
            ui.set_min_height(bar_h);
            ui.label(
                RichText::new("ncmesh")
                    .size(typo.section_title())
                    .strong()
                    .color(theme.primary_text),
            );
            if !state.snapshot.local.fqdn.is_empty() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&state.snapshot.local.fqdn)
                        .size(typo.meta())
                        .monospace()
                        .color(theme.secondary_text),
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.spacing_mut().interact_size.y = bar_h;
                ui.spacing_mut().button_padding = Vec2::new(10.0, 0.0);

                // Status Pill (exact 30px height)
                toolbar_pill(
                    ui,
                    state.connection_label(),
                    state.connection_tone(),
                    true,
                    false,
                    theme,
                    &self.settings,
                );

                // Light / Dark Theme Toggle (exact 30px height)
                let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                if secondary_button(
                    ui,
                    theme_label,
                    true,
                    ControlSize::Toolbar,
                    theme,
                    &self.settings,
                )
                .clicked()
                {
                    self.dark_mode = !self.dark_mode;
                    apply_style(ui.ctx(), &self.settings, self.dark_mode);
                }

                // Multi-interface selector when attached to `ncmesh-vpnd` (exact 30px height)
                if state.mode == RuntimeMode::Daemon && !state.daemon_tunnels.is_empty() {
                    let current = state
                        .selected_interface
                        .clone()
                        .unwrap_or_else(|| "Select TUN".to_string());
                    egui::ComboBox::from_id_salt("iface_selector")
                        .selected_text(
                            RichText::new(format!("TUN: {current}"))
                                .size(typo.meta())
                                .color(theme.primary_text),
                        )
                        .show_ui(ui, |ui| {
                            for tun in &state.daemon_tunnels {
                                let label =
                                    format!("{} ({})", tun.interface, tun.overlay_ipv6_prefix);
                                if ui
                                    .selectable_label(
                                        state.selected_interface.as_deref()
                                            == Some(tun.interface.as_str()),
                                        label,
                                    )
                                    .clicked()
                                {
                                    self.backend.send(BackendCommand::SelectInterface(
                                        tun.interface.clone(),
                                    ));
                                }
                            }
                        });
                }

                // Engine Mode Switcher (exact 30px height)
                egui::ComboBox::from_id_salt("mode_selector")
                    .selected_text(
                        RichText::new(state.mode.short_label())
                            .size(typo.meta())
                            .color(theme.primary_text),
                    )
                    .show_ui(ui, |ui| {
                        let daemon_label = if state.daemon_available {
                            format!(
                                "{} ({} iface)",
                                RuntimeMode::Daemon.label(),
                                state.daemon_tunnels.len()
                            )
                        } else {
                            format!("{} (not running)", RuntimeMode::Daemon.label())
                        };
                        if ui
                            .selectable_label(state.mode == RuntimeMode::Daemon, daemon_label)
                            .clicked()
                        {
                            self.backend
                                .send(BackendCommand::SwitchMode(RuntimeMode::Daemon));
                        }
                        if ui
                            .selectable_label(
                                state.mode == RuntimeMode::LiveLocal,
                                RuntimeMode::LiveLocal.label(),
                            )
                            .clicked()
                        {
                            self.backend
                                .send(BackendCommand::SwitchMode(RuntimeMode::LiveLocal));
                        }
                    });

                // Live / Paused Stream Toggle Pill (exact 30px height)
                let live_pill = toolbar_pill(
                    ui,
                    if self.live_stream { "Live" } else { "Paused" },
                    if self.live_stream {
                        SemanticTone::Ok
                    } else {
                        SemanticTone::Neutral
                    },
                    true,
                    true,
                    theme,
                    &self.settings,
                )
                .on_hover_text(if self.live_stream {
                    "Pause live telemetry updates"
                } else {
                    "Resume live telemetry updates"
                });
                if live_pill.clicked() {
                    self.live_stream = !self.live_stream;
                    if self.live_stream {
                        self.paused_state = None;
                    }
                }

                // Connect / Disconnect (Live Mesh) or Refresh (Daemon) — exact 30px height
                if state.mode == RuntimeMode::LiveLocal {
                    if state.snapshot.running {
                        if secondary_button(
                            ui,
                            "Disconnect",
                            true,
                            ControlSize::Toolbar,
                            theme,
                            &self.settings,
                        )
                        .clicked()
                        {
                            self.backend.send(BackendCommand::Disconnect);
                        }
                    } else if primary_button(
                        ui,
                        "Connect",
                        true,
                        ControlSize::Toolbar,
                        false,
                        theme,
                        &self.settings,
                    )
                    .clicked()
                    {
                        self.backend.send(BackendCommand::Connect);
                    }
                } else if secondary_button(
                    ui,
                    "Refresh",
                    true,
                    ControlSize::Toolbar,
                    theme,
                    &self.settings,
                )
                .clicked()
                {
                    self.backend.send(BackendCommand::RefreshNow);
                }
            });
        });
    }

    fn show_sidebar(&mut self, ui: &mut egui::Ui, state: &BackendState, theme: ThemeColors) {
        let settings = &self.settings;
        let layout = settings.layout();
        let typo = settings.typography();

        eyebrow(ui, "Network", theme, settings);
        ui.add_space(layout.space_sm());
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::Peers,
            Some(state.snapshot.peers.len()),
            theme,
            settings,
        );
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::Relays,
            Some(state.snapshot.relays.len()),
            theme,
            settings,
        );
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::PairShare,
            None,
            theme,
            settings,
        );

        ui.add_space(layout.space_lg());
        eyebrow(ui, "System", theme, settings);
        ui.add_space(layout.space_sm());
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::Events,
            Some(state.snapshot.events.len()),
            theme,
            settings,
        );
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::TunnelSecurity,
            None,
            theme,
            settings,
        );

        // Clean architectural footer anchored at bottom (matching macOS sidebarView)
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("{} peers max", settings.runtime().hub_max_peers()))
                    .size(typo.eyebrow())
                    .monospace()
                    .color(theme.secondary_text),
            );
            ui.label(
                RichText::new(format!(
                    "MTU {} · {}",
                    state.snapshot.mtu, state.snapshot.overlay_ipv6_prefix
                ))
                .size(typo.eyebrow())
                .monospace()
                .color(theme.secondary_text),
            );
            if state.mode == RuntimeMode::LiveLocal && !state.snapshot.local.listen_addr.is_empty()
            {
                ui.label(
                    RichText::new(&state.snapshot.local.listen_addr)
                        .size(typo.eyebrow())
                        .monospace()
                        .color(theme.secondary_text),
                );
            } else if state.mode == RuntimeMode::Daemon {
                ui.label(
                    RichText::new(state.active_interface_summary())
                        .size(typo.eyebrow())
                        .monospace()
                        .color(theme.secondary_text),
                );
            }
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(
                    rect.center(),
                    4.0,
                    tone_color(state.connection_tone(), theme),
                );
                ui.label(
                    RichText::new(state.mode.short_label())
                        .size(typo.ui_body())
                        .strong()
                        .color(theme.primary_text),
                );
            });
            ui.add_space(8.0);
            hairline(ui, true, theme);
        });
    }
}

fn sidebar_button(
    ui: &mut egui::Ui,
    selected_tab: &mut MainTab,
    tab: MainTab,
    badge: Option<usize>,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let active = *selected_tab == tab;
    let typo = settings.typography();
    let fill = if active {
        theme.accent
    } else {
        Color32::TRANSPARENT
    };
    let fg = if active {
        Color32::WHITE
    } else {
        theme.primary_text
    };

    let resp = egui::Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(tab.title()).size(typo.ui_body()).color(fg));
                if let Some(count) = badge {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(count.to_string())
                                .size(typo.eyebrow())
                                .monospace()
                                .color(if active {
                                    Color32::from_rgba_unmultiplied(255, 255, 255, 230)
                                } else {
                                    theme.secondary_text
                                }),
                        );
                    });
                }
            });
        })
        .response
        .interact(Sense::click());

    if resp.clicked() {
        *selected_tab = tab;
    }
    ui.add_space(4.0);
}
