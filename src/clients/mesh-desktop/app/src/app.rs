//! Top-level `eframe::App` shell mirroring macOS `MainWindowView`:
//! - Fixed-width sidebar (`Network`: Peers, Relays, Pair & Share; `System`: Live Events, Tunnel & Security)
//! - Top toolbar with Connect/Disconnect, Daemon vs Live Mesh switcher, multi-interface selector,
//!   Light/Dark theme toggle, and live semantic status pill.

use eframe::egui::{self, Color32, CornerRadius, FontId, RichText, TextStyle};

use crate::backend::{BackendCommand, BackendHandle};
use crate::model::{BackendState, MainTab, RuntimeMode};
use crate::settings::DesktopUiSettings;
use crate::views::{
    UiViewState, show_events_view, show_pair_share_view, show_peers_view, show_relays_view,
    show_tunnel_security_view,
};
use crate::widgets::{eyebrow, semantic_pill, tone_color};

pub struct NcmeshDesktopApp {
    backend: BackendHandle,
    settings: DesktopUiSettings,
    selected_tab: MainTab,
    view_state: UiViewState,
    dark_mode: bool,
    attached_ctx: bool,
}

impl NcmeshDesktopApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        backend: BackendHandle,
        settings: DesktopUiSettings,
    ) -> Self {
        apply_typography(&cc.egui_ctx, &settings);
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        Self {
            backend,
            settings,
            selected_tab: MainTab::Peers,
            view_state: UiViewState::default(),
            dark_mode: true,
            attached_ctx: false,
        }
    }
}

fn apply_typography(ctx: &egui::Context, settings: &DesktopUiSettings) {
    let typo = settings.typography();
    let mut style = (*ctx.style()).clone();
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

        let state = self.backend.snapshot_state();
        let repaint = if state.snapshot.running {
            self.settings.runtime().poll_interval()
        } else {
            self.settings.runtime().idle_repaint_interval()
        };
        ctx.request_repaint_after(repaint);

        // Top Toolbar
        egui::TopBottomPanel::top("ncmesh_toolbar")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ctx, |ui| {
                self.show_toolbar(ui, &state);
            });

        // Left Sidebar (232pt matching macOS)
        egui::SidePanel::left("ncmesh_sidebar")
            .exact_width(self.settings.layout().sidebar_width())
            .resizable(false)
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .inner_margin(egui::Margin::symmetric(14, 16)),
            )
            .show(ctx, |ui| {
                self.show_sidebar(ui, &state);
            });

        // Central Workspace
        egui::CentralPanel::default()
            .frame(
                egui::Frame::central_panel(&ctx.style())
                    .inner_margin(egui::Margin::same(self.settings.layout().space_xl() as i8)),
            )
            .show(ctx, |ui| {
                // Transient status toast
                if let Some(ref toast) = state.toast
                    && toast.created_at.elapsed() <= self.settings.runtime().toast_duration()
                {
                    semantic_pill(ui, &toast.text, toast.tone, true, &self.settings);
                    ui.add_space(self.settings.layout().space_md());
                }

                if let Some(ref err) = state.last_error {
                    semantic_pill(
                        ui,
                        &format!("Backend notice: {err}"),
                        crate::model::SemanticTone::Warn,
                        false,
                        &self.settings,
                    );
                    ui.add_space(self.settings.layout().space_md());
                }

                egui::ScrollArea::vertical().show(ui, |ui| match self.selected_tab {
                    MainTab::Peers => show_peers_view(
                        ui,
                        &state,
                        &mut self.view_state,
                        &self.backend,
                        &self.settings,
                    ),
                    MainTab::Relays => show_relays_view(
                        ui,
                        &state,
                        &mut self.view_state,
                        &self.backend,
                        &self.settings,
                    ),
                    MainTab::PairShare => show_pair_share_view(
                        ui,
                        &state,
                        &mut self.view_state,
                        &self.backend,
                        &self.settings,
                    ),
                    MainTab::Events => {
                        show_events_view(ui, &state, &mut self.view_state, &self.settings);
                    }
                    MainTab::TunnelSecurity => {
                        show_tunnel_security_view(ui, &state, &self.backend, &self.settings);
                    }
                });
            });
    }
}

impl NcmeshDesktopApp {
    fn show_toolbar(&mut self, ui: &mut egui::Ui, state: &BackendState) {
        let typo = self.settings.typography();
        ui.horizontal(|ui| {
            ui.label(RichText::new("ncmesh").size(typo.section_title()).strong());
            if !state.snapshot.local.fqdn.is_empty() {
                ui.label(
                    RichText::new(&state.snapshot.local.fqdn)
                        .size(typo.meta())
                        .monospace()
                        .weak(),
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Status Pill
                semantic_pill(
                    ui,
                    state.connection_label(),
                    state.connection_tone(),
                    true,
                    &self.settings,
                );

                // Light / Dark Theme Toggle
                let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                if ui.button(theme_label).clicked() {
                    self.dark_mode = !self.dark_mode;
                    ui.ctx().set_visuals(if self.dark_mode {
                        egui::Visuals::dark()
                    } else {
                        egui::Visuals::light()
                    });
                }

                // Multi-interface selector when attached to `ncmesh-vpnd`
                if state.mode == RuntimeMode::Daemon && !state.daemon_tunnels.is_empty() {
                    let current = state
                        .selected_interface
                        .clone()
                        .unwrap_or_else(|| "Select interface".to_string());
                    egui::ComboBox::from_id_salt("iface_selector")
                        .selected_text(format!("TUN: {current}"))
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

                // Runtime Mode Switcher (Kernel Daemon vs Live Mesh)
                egui::ComboBox::from_id_salt("mode_selector")
                    .selected_text(state.mode.short_label())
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

                // Connect / Disconnect button (Live Mesh) or Refresh (Daemon)
                if state.mode == RuntimeMode::LiveLocal {
                    if state.snapshot.running {
                        if ui.button("Disconnect").clicked() {
                            self.backend.send(BackendCommand::Disconnect);
                        }
                    } else if ui.button("Connect").clicked() {
                        self.backend.send(BackendCommand::Connect);
                    }
                } else if ui.button("Refresh").clicked() {
                    self.backend.send(BackendCommand::RefreshNow);
                }
            });
        });
    }

    fn show_sidebar(&mut self, ui: &mut egui::Ui, state: &BackendState) {
        let settings = &self.settings;
        let layout = settings.layout();
        let typo = settings.typography();

        eyebrow(ui, "Network", settings);
        ui.add_space(layout.space_xs());
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::Peers,
            Some(state.snapshot.peers.len()),
            settings,
        );
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::Relays,
            Some(state.snapshot.relays.len()),
            settings,
        );
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::PairShare,
            None,
            settings,
        );

        ui.add_space(layout.space_lg());
        eyebrow(ui, "System", settings);
        ui.add_space(layout.space_xs());
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::Events,
            Some(state.snapshot.events.len()),
            settings,
        );
        sidebar_button(
            ui,
            &mut self.selected_tab,
            MainTab::TunnelSecurity,
            None,
            settings,
        );

        // Footer status card anchored at bottom
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(layout.space_xs());
            ui.label(
                RichText::new(format!(
                    "MTU {} · {}",
                    state.snapshot.mtu, state.snapshot.overlay_ipv6_prefix
                ))
                .size(typo.eyebrow())
                .monospace()
                .weak(),
            );
            if !state.snapshot.cgnat_ipv4_prefix.is_empty() {
                ui.label(
                    RichText::new(format!("IPv4 · {}", state.snapshot.cgnat_ipv4_prefix))
                        .size(typo.eyebrow())
                        .monospace()
                        .weak(),
                );
            }
            ui.label(
                RichText::new(state.active_interface_summary())
                    .size(typo.eyebrow())
                    .weak(),
            );
            ui.horizontal(|ui| {
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(8.0), egui::Sense::hover());
                ui.painter().circle_filled(
                    rect.center(),
                    4.0,
                    tone_color(state.connection_tone(), settings),
                );
                ui.label(
                    RichText::new(state.mode.short_label())
                        .size(typo.meta())
                        .strong(),
                );
            });
            ui.separator();
        });
    }
}

fn sidebar_button(
    ui: &mut egui::Ui,
    selected_tab: &mut MainTab,
    tab: MainTab,
    badge: Option<usize>,
    settings: &DesktopUiSettings,
) {
    let active = *selected_tab == tab;
    let typo = settings.typography();
    let accent = settings.palette().primary();
    let fill = if active { accent } else { Color32::TRANSPARENT };
    let fg = if active {
        Color32::WHITE
    } else {
        ui.visuals().text_color()
    };

    let resp = egui::Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(settings.layout().control_radius() as u8))
        .inner_margin(egui::Margin::symmetric(10, 8))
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
                                .color(fg),
                        );
                    });
                }
            });
        })
        .response
        .interact(egui::Sense::click());

    if resp.clicked() {
        *selected_tab = tab;
    }
    ui.add_space(4.0);
}
