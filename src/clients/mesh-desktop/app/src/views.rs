//! The five main workspace views mirroring macOS `NcmeshApp`:
//! 1. Peers & Paths (peer list, inspector, hop topology, sparklines, ping/reprobe/rename/remove/exit)
//! 2. Relays (UDP/TCP relays, health/RTT/loss, add/remove/restore defaults)
//! 3. Pair & Share (live redacted URI preview, pair button, share URI toggles, cached QR)
//! 4. Live Events (filterable real-time ring buffer)
//! 5. Tunnel & Security (interface/netlink provenance, auto-shift notices, policy toggles, diagnostics)

use eframe::egui::{self, CornerRadius, RichText, TextEdit};
use ncmesh_vpn_core::{UriPreview, VpnSettings};

use crate::backend::{BackendCommand, BackendHandle};
use crate::model::{
    BackendState, EventFilter, RuntimeMode, SemanticTone, format_bytes, format_uptime,
};
use crate::settings::DesktopUiSettings;
use crate::widgets::{
    QrTextureCache, eyebrow, hop_topology_strip, kpi_card, parse_tone, semantic_pill, sparkline,
    tone_color,
};

/// Mutable UI-only form & selection state kept local to the `eframe` render thread.
pub struct UiViewState {
    pub selected_peer_id: Option<String>,
    pub rename_peer_id: Option<String>,
    pub rename_input: String,
    pub confirm_remove_peer_id: Option<String>,

    pub new_relay_input: String,
    pub new_relay_is_tcp: bool,

    pub pair_uri_input: String,
    pub cached_preview_raw: String,
    pub cached_preview: Option<UriPreview>,
    pub share_permanent_private: bool,
    pub share_include_relays: bool,
    pub share_include_direct: bool,
    pub qr_cache: QrTextureCache,

    pub event_filter: EventFilter,
}

impl Default for UiViewState {
    fn default() -> Self {
        Self {
            selected_peer_id: None,
            rename_peer_id: None,
            rename_input: String::new(),
            confirm_remove_peer_id: None,
            new_relay_input: String::new(),
            new_relay_is_tcp: false,
            pair_uri_input: String::new(),
            cached_preview_raw: String::new(),
            cached_preview: None,
            share_permanent_private: true,
            share_include_relays: true,
            share_include_direct: false,
            qr_cache: QrTextureCache::default(),
            event_filter: EventFilter::All,
        }
    }
}

/// 1. Peers & Paths View
pub fn show_peers_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    backend: &BackendHandle,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    // Header
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Peers & Paths")
                    .size(typo.section_title())
                    .strong(),
            );
            ui.label(
                RichText::new(format!(
                    "{} · {} · {}",
                    snap.local.fqdn, snap.local.overlay_ipv6, snap.local.cgnat_ipv4
                ))
                .size(typo.meta())
                .monospace()
                .weak(),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Wake / Re-probe").clicked() {
                backend.send(BackendCommand::NotifyWake);
            }
        });
    });

    ui.add_space(layout.space_md());

    // Hero KPI Strip (strictly real snapshot values)
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = layout.space_md();
        kpi_card(
            ui,
            "Peers Online",
            &format!(
                "{} / {}",
                snap.metrics.peers_online, snap.metrics.peers_total
            ),
            Some(&format!(
                "{} direct · {} relayed",
                snap.metrics.direct_peers,
                snap.metrics.relayed_peers + snap.metrics.tcp_relayed_peers
            )),
            Some(if snap.metrics.peers_online > 0 {
                SemanticTone::Ok
            } else {
                SemanticTone::Neutral
            }),
            settings,
        );
        kpi_card(
            ui,
            "Throughput",
            &format!(
                "{:.1} / {:.1} Mbps",
                snap.metrics.rx_mbps, snap.metrics.tx_mbps
            ),
            Some(&format!(
                "RX {} · TX {}",
                format_bytes(snap.metrics.rx_bytes_total),
                format_bytes(snap.metrics.tx_bytes_total)
            )),
            None,
            settings,
        );
        kpi_card(
            ui,
            "Relays Healthy",
            &format!(
                "{} / {}",
                snap.metrics.healthy_relays, snap.metrics.relays_total
            ),
            Some(&format!(
                "{} UDP · {} TCP/443",
                snap.metrics.configured_udp_relays, snap.metrics.configured_tcp_relays
            )),
            Some(if snap.metrics.healthy_relays > 0 {
                SemanticTone::Ok
            } else {
                SemanticTone::Warn
            }),
            settings,
        );
        kpi_card(
            ui,
            "Uptime",
            &format_uptime(snap.uptime_sec),
            Some(&format!(
                "{} DNS answered",
                snap.metrics.dns_queries_answered
            )),
            None,
            settings,
        );
    });

    ui.add_space(layout.space_lg());

    if snap.peers.is_empty() {
        egui::Frame::group(ui.style())
            .corner_radius(CornerRadius::same(layout.card_radius() as u8))
            .inner_margin(egui::Margin::same(layout.space_xl() as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("No paired peers yet")
                        .size(typo.body_row())
                        .strong(),
                );
                ui.add_space(layout.space_xs());
                ui.label(
                    RichText::new(
                        "Open Pair & Share to import a peer's ncmesh:// URI or share yours via QR code.",
                    )
                    .size(typo.ui_body())
                    .weak(),
                );
            });
        return;
    }

    // Ensure a valid selection exists.
    if view
        .selected_peer_id
        .as_ref()
        .is_none_or(|id| !snap.peers.iter().any(|p| &p.id == id))
    {
        view.selected_peer_id = snap.peers.first().map(|p| p.id.clone());
    }

    // Peer Table
    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_md() as i8))
        .show(ui, |ui| {
            eyebrow(ui, "Paired Peers", settings);
            ui.add_space(layout.space_sm());
            for peer in &snap.peers {
                let selected = view.selected_peer_id.as_deref() == Some(peer.id.as_str());
                let fill = if selected {
                    let c = settings.palette().primary();
                    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 28)
                } else {
                    Color32::TRANSPARENT
                };
                let resp = egui::Frame::new()
                    .fill(fill)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let st_tone = parse_tone(&peer.status);
                            let (dot_rect, _) = ui
                                .allocate_exact_size(egui::Vec2::splat(10.0), egui::Sense::hover());
                            ui.painter().circle_filled(
                                dot_rect.center(),
                                4.5,
                                tone_color(st_tone, settings),
                            );

                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&peer.name).size(typo.body_row()).strong(),
                                    );
                                    if peer.is_active_exit {
                                        semantic_pill(
                                            ui,
                                            "EXIT NODE",
                                            SemanticTone::Primary,
                                            false,
                                            settings,
                                        );
                                    }
                                });
                                ui.label(
                                    RichText::new(format!("{} · {}", peer.fqdn, peer.overlay_ipv6))
                                        .size(typo.eyebrow())
                                        .monospace()
                                        .weak(),
                                );
                            });

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let rtt_text = peer
                                        .rtt_ms
                                        .or(peer.last_ping_rtt_ms)
                                        .map(|m| format!("{m} ms"))
                                        .unwrap_or_else(|| "—".to_string());
                                    ui.label(
                                        RichText::new(rtt_text)
                                            .size(typo.ui_body())
                                            .monospace()
                                            .strong(),
                                    );
                                    semantic_pill(
                                        ui,
                                        &peer.transport_label,
                                        parse_tone(&peer.transport_kind),
                                        false,
                                        settings,
                                    );
                                },
                            );
                        });
                    })
                    .response
                    .interact(egui::Sense::click());

                if resp.clicked() {
                    view.selected_peer_id = Some(peer.id.clone());
                    view.rename_peer_id = None;
                    view.confirm_remove_peer_id = None;
                }
            }
        });

    ui.add_space(layout.space_lg());

    // Selected Peer Inspector
    let Some(peer) = snap
        .peers
        .iter()
        .find(|p| Some(p.id.as_str()) == view.selected_peer_id.as_deref())
    else {
        return;
    };

    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_lg() as i8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("{} ({})", peer.name, peer.short_id))
                            .size(typo.section_title())
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "IPv6 {} · IPv4 {} · Role {} · Floor {}",
                            peer.overlay_ipv6, peer.cgnat_ipv4, peer.role, peer.floor
                        ))
                        .size(typo.meta())
                        .monospace()
                        .weak(),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Ping").clicked() {
                        backend.send(BackendCommand::PingPeer(peer.id.clone()));
                    }
                    if ui.button("Re-probe").clicked() {
                        backend.send(BackendCommand::ReprobePeer(peer.id.clone()));
                    }
                    if peer.is_active_exit {
                        if ui.button("Clear Exit Node").clicked() {
                            backend.send(BackendCommand::SetExitNode(None));
                        }
                    } else if peer.can_exit && ui.button("Use as Exit Node").clicked() {
                        backend.send(BackendCommand::SetExitNode(Some(peer.id.clone())));
                    }
                });
            });

            ui.add_space(layout.space_md());
            eyebrow(ui, "Active Route Topology", settings);
            ui.add_space(layout.space_xs());
            hop_topology_strip(ui, &peer.hops, &peer.edges, settings);

            ui.add_space(layout.space_md());
            ui.columns(2, |cols| {
                sparkline(
                    &mut cols[0],
                    "Latency History",
                    "ms",
                    &peer.history_rtt,
                    SemanticTone::Primary,
                    settings,
                );
                sparkline(
                    &mut cols[1],
                    "Throughput History",
                    "Mbps",
                    &peer.history_mbps,
                    SemanticTone::Ok,
                    settings,
                );
            });

            ui.add_space(layout.space_md());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "RX {} ({} pkts) · TX {} ({} pkts) · Rekeys {} · Migrations {} · Spoof drops {}",
                        format_bytes(peer.rx_bytes),
                        peer.rx_packets,
                        format_bytes(peer.tx_bytes),
                        peer.tx_packets,
                        peer.rekeys_total,
                        peer.migrations_total,
                        peer.spoof_drops,
                    ))
                    .size(typo.meta())
                    .monospace()
                    .weak(),
                );
            });

            ui.add_space(layout.space_md());
            ui.separator();
            ui.add_space(layout.space_sm());

            // Peer Management Controls (Exit Auth, Rename, Remove)
            ui.horizontal_wrapped(|ui| {
                let mut can_exit = peer.can_exit;
                if ui
                    .checkbox(&mut can_exit, "Authorize as Exit Node (anti-spoof allow)")
                    .changed()
                {
                    backend.send(BackendCommand::SetPeerExitAllowed {
                        peer_id: peer.id.clone(),
                        allowed: can_exit,
                    });
                }

                ui.add_space(layout.space_md());

                if view.rename_peer_id.as_deref() == Some(peer.id.as_str()) {
                    ui.add(
                        TextEdit::singleline(&mut view.rename_input)
                            .desired_width(180.0)
                            .hint_text("new-peer-name"),
                    );
                    if ui.button("Save Name").clicked() && !view.rename_input.trim().is_empty() {
                        backend.send(BackendCommand::RenamePeer {
                            peer_id: peer.id.clone(),
                            new_name: view.rename_input.trim().to_string(),
                        });
                        view.rename_peer_id = None;
                    }
                    if ui.button("Cancel").clicked() {
                        view.rename_peer_id = None;
                    }
                } else if ui.button("Rename…").clicked() {
                    view.rename_peer_id = Some(peer.id.clone());
                    view.rename_input = peer.name.clone();
                }

                if view.confirm_remove_peer_id.as_deref() == Some(peer.id.as_str()) {
                    if ui
                        .button(
                            RichText::new("Confirm Remove")
                                .color(settings.palette().error())
                                .strong(),
                        )
                        .clicked()
                    {
                        backend.send(BackendCommand::RemovePeer(peer.id.clone()));
                        view.confirm_remove_peer_id = None;
                    }
                    if ui.button("Cancel").clicked() {
                        view.confirm_remove_peer_id = None;
                    }
                } else if ui.button("Remove Peer").clicked() {
                    view.confirm_remove_peer_id = Some(peer.id.clone());
                }
            });
        });
}

/// 2. Relays View
pub fn show_relays_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    backend: &BackendHandle,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("Relays").size(typo.section_title()).strong());
            ui.label(
                RichText::new(
                    "Tier-2 UDP (QUIC-shaped) & Tier-3 TCP/443 (TLS 1.3-shaped) operator and custom relays",
                )
                .size(typo.meta())
                .weak(),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Restore Defaults").clicked() {
                backend.send(BackendCommand::RestoreDefaultRelays);
            }
        });
    });

    ui.add_space(layout.space_md());

    // Add Relay Form
    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_md() as i8))
        .show(ui, |ui| {
            eyebrow(ui, "Add Relay Endpoint", settings);
            ui.add_space(layout.space_xs());
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut view.new_relay_input)
                        .desired_width(340.0)
                        .hint_text("relay.example.org:443 or 203.0.113.10:443"),
                );
                ui.selectable_value(&mut view.new_relay_is_tcp, false, "UDP");
                ui.selectable_value(&mut view.new_relay_is_tcp, true, "TCP/443");
                if ui.button("Add Relay").clicked() && !view.new_relay_input.trim().is_empty() {
                    backend.send(BackendCommand::AddRelay {
                        address: view.new_relay_input.trim().to_string(),
                        is_tcp: view.new_relay_is_tcp,
                    });
                    view.new_relay_input.clear();
                }
            });
        });

    ui.add_space(layout.space_lg());

    // Relay List
    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_md() as i8))
        .show(ui, |ui| {
            eyebrow(
                ui,
                &format!("Configured Relays ({})", snap.relays.len()),
                settings,
            );
            ui.add_space(layout.space_sm());
            if snap.relays.is_empty() {
                ui.label(
                    RichText::new("No relays configured.")
                        .size(typo.ui_body())
                        .weak(),
                );
            } else {
                for relay in &snap.relays {
                    ui.horizontal(|ui| {
                        semantic_pill(
                            ui,
                            &relay.status.to_uppercase(),
                            parse_tone(&relay.status),
                            true,
                            settings,
                        );
                        semantic_pill(
                            ui,
                            &relay.proto,
                            if relay.proto == "TCP" {
                                SemanticTone::Warn
                            } else {
                                SemanticTone::Primary
                            },
                            false,
                            settings,
                        );
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(&relay.addr)
                                    .size(typo.body_row())
                                    .monospace()
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} · IPs: {}",
                                    relay.scope,
                                    if relay.ips.is_empty() {
                                        "resolving…"
                                    } else {
                                        &relay.ips
                                    }
                                ))
                                .size(typo.eyebrow())
                                .monospace()
                                .weak(),
                            );
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Remove").clicked() {
                                backend.send(BackendCommand::RemoveRelay {
                                    address: relay.addr.clone(),
                                    is_tcp: relay.proto.eq_ignore_ascii_case("tcp"),
                                });
                            }
                            let rtt = relay
                                .rtt_ms
                                .map(|m| format!("{m} ms · {:.1}% loss", relay.loss_pct))
                                .unwrap_or_else(|| "probing…".to_string());
                            ui.label(RichText::new(rtt).size(typo.meta()).monospace().weak());
                        });
                    });
                    ui.separator();
                }
            }
        });
}

/// 3. Pair & Share View
pub fn show_pair_share_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    backend: &BackendHandle,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();

    ui.label(
        RichText::new("Pair & Share")
            .size(typo.section_title())
            .strong(),
    );
    ui.label(
        RichText::new(
            "Import a peer's ncmesh:// URI or share your permanent private address via QR code.",
        )
        .size(typo.meta())
        .weak(),
    );
    ui.add_space(layout.space_lg());

    ui.columns(2, |cols| {
        // Left: Import / Pair Peer URI
        egui::Frame::group(cols[0].style())
            .corner_radius(CornerRadius::same(layout.card_radius() as u8))
            .inner_margin(egui::Margin::same(layout.space_lg() as i8))
            .show(&mut cols[0], |ui| {
                eyebrow(ui, "Pair a Peer", settings);
                ui.add_space(layout.space_sm());
                ui.add(
                    TextEdit::multiline(&mut view.pair_uri_input)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("ncmesh://..."),
                );

                // Re-parse redacted URI preview ONLY when text changes (cached outside body).
                if view.cached_preview_raw != view.pair_uri_input {
                    view.cached_preview_raw = view.pair_uri_input.clone();
                    let trimmed = view.pair_uri_input.trim();
                    if trimmed.is_empty()
                        || trimmed.len() > settings.runtime().max_uri_input_bytes()
                    {
                        view.cached_preview = None;
                    } else {
                        view.cached_preview =
                            Some(UriPreview::parse(trimmed, &VpnSettings::default()));
                    }
                }

                ui.add_space(layout.space_sm());
                if let Some(ref preview) = view.cached_preview {
                    if preview.valid {
                        semantic_pill(
                            ui,
                            if preview.is_permanent_private {
                                "Valid Permanent Private URI"
                            } else {
                                "Valid Public Node URI"
                            },
                            SemanticTone::Ok,
                            true,
                            settings,
                        );
                        ui.add_space(layout.space_xs());
                        ui.label(
                            RichText::new(format!("Redacted: {}", preview.redacted_uri))
                                .size(typo.eyebrow())
                                .monospace()
                                .weak(),
                        );
                        if let Some(ref v6) = preview.overlay_ipv6 {
                            let v4 = preview.cgnat_ipv4.as_deref().unwrap_or("—");
                            ui.label(
                                RichText::new(format!("Peer IPv6: {v6} · IPv4: {v4}"))
                                    .size(typo.eyebrow())
                                    .monospace()
                                    .weak(),
                            );
                        }
                    } else if let Some(ref err) = preview.error {
                        semantic_pill(ui, err, SemanticTone::Error, false, settings);
                    }
                }

                ui.add_space(layout.space_md());
                let can_pair = view.cached_preview.as_ref().is_some_and(|p| p.valid);
                if ui
                    .add_enabled(can_pair, egui::Button::new("Pair Peer"))
                    .clicked()
                {
                    backend.send(BackendCommand::PairUri(
                        view.pair_uri_input.trim().to_string(),
                    ));
                    view.pair_uri_input.clear();
                    view.cached_preview_raw.clear();
                    view.cached_preview = None;
                }
            });

        // Right: Share This Node's URI + Cached QR
        egui::Frame::group(cols[1].style())
            .corner_radius(CornerRadius::same(layout.card_radius() as u8))
            .inner_margin(egui::Margin::same(layout.space_lg() as i8))
            .show(&mut cols[1], |ui| {
                eyebrow(ui, "Share This Node", settings);
                ui.add_space(layout.space_sm());

                let mut changed = false;
                changed |= ui
                    .checkbox(
                        &mut view.share_permanent_private,
                        "Permanent private address (recommended)",
                    )
                    .changed();
                changed |= ui
                    .checkbox(&mut view.share_include_relays, "Embed configured relays")
                    .changed();
                changed |= ui
                    .add_enabled(
                        !state.snapshot.relay_only,
                        egui::Checkbox::new(
                            &mut view.share_include_direct,
                            "Include direct LAN hint",
                        ),
                    )
                    .changed();

                if changed {
                    backend.send(BackendCommand::RefreshShareUri {
                        permanent_private: view.share_permanent_private,
                        include_relays: view.share_include_relays,
                        include_direct: view.share_include_direct && !state.snapshot.relay_only,
                    });
                }

                ui.add_space(layout.space_md());
                if let Some(ref uri) = state.share_uri {
                    view.qr_cache.show(ui, uri, settings);
                    ui.add_space(layout.space_sm());
                    let mut readonly = uri.clone();
                    ui.add(
                        TextEdit::multiline(&mut readonly)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace)
                            .interactive(false),
                    );
                    ui.add_space(layout.space_xs());
                    if ui.button("Copy Share URI").clicked() {
                        ui.ctx().copy_text(uri.clone());
                    }
                } else {
                    ui.label(
                        RichText::new("Generating share URI…")
                            .size(typo.ui_body())
                            .weak(),
                    );
                }
            });
    });
}

/// 4. Live Events View
pub fn show_events_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();

    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Live Events")
                .size(typo.section_title())
                .strong(),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            for f in [EventFilter::Security, EventFilter::Route, EventFilter::All] {
                ui.selectable_value(&mut view.event_filter, f, f.label());
            }
        });
    });

    ui.add_space(layout.space_md());

    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_md() as i8))
        .show(ui, |ui| {
            let filtered: Vec<_> = state
                .snapshot
                .events
                .iter()
                .filter(|ev| match view.event_filter {
                    EventFilter::All => true,
                    EventFilter::Route => ev.kind == "route",
                    EventFilter::Security => ev.kind == "security",
                })
                .collect();

            if filtered.is_empty() {
                ui.label(
                    RichText::new("No events recorded yet.")
                        .size(typo.ui_body())
                        .weak(),
                );
            } else {
                for ev in filtered {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&ev.ts)
                                .size(typo.eyebrow())
                                .monospace()
                                .weak(),
                        );
                        semantic_pill(ui, &ev.kind, parse_tone(&ev.tone), false, settings);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&ev.title).size(typo.ui_body()).strong());
                            ui.label(RichText::new(&ev.detail).size(typo.meta()).weak());
                        });
                    });
                    ui.separator();
                }
            }
        });
}

/// 5. Tunnel & Security View
pub fn show_tunnel_security_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    backend: &BackendHandle,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Tunnel & Security")
                    .size(typo.section_title())
                    .strong(),
            );
            ui.label(
                RichText::new(match state.mode {
                    RuntimeMode::Daemon => format!(
                        "Linux kernel TUN via ncmesh-vpnd ({})",
                        state.daemon_socket_path
                    ),
                    RuntimeMode::LiveLocal => format!(
                        "In-process ncmesh {} MeshService (run ncmesh-vpnd for kernel TUN routing)",
                        snap.version
                    ),
                })
                .size(typo.meta())
                .weak(),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Refresh Diagnostics").clicked() {
                backend.send(BackendCommand::RefreshDiagnostics);
            }
        });
    });

    ui.add_space(layout.space_lg());

    ui.columns(2, |cols| {
        // Left: L3 Overlay Tunnel & Policy Toggles
        egui::Frame::group(cols[0].style())
            .corner_radius(CornerRadius::same(layout.card_radius() as u8))
            .inner_margin(egui::Margin::same(layout.space_lg() as i8))
            .show(&mut cols[0], |ui| {
                eyebrow(ui, "L3 Overlay Tunnel", settings);
                ui.add_space(layout.space_sm());

                spec_row(ui, "Interface", &state.active_interface_summary(), settings);
                spec_row(ui, "UDP Socket", &snap.local.listen_addr, settings);
                spec_row(ui, "IPv6 Overlay", &snap.overlay_ipv6_prefix, settings);
                if let Some(ref reason) = snap.overlay_ipv6_shift_reason {
                    semantic_pill(ui, reason, SemanticTone::Warn, false, settings);
                }
                spec_row(ui, "IPv4 Overlay", &snap.cgnat_ipv4_prefix, settings);
                if let Some(ref reason) = snap.cgnat_ipv4_shift_reason {
                    semantic_pill(ui, reason, SemanticTone::Warn, false, settings);
                }
                spec_row(
                    ui,
                    "Route Probe",
                    &snap.address_space_probe_source,
                    settings,
                );
                spec_row(ui, "Tunnel MTU", &format!("{} B", snap.mtu), settings);

                ui.add_space(layout.space_sm());
                ui.separator();
                ui.add_space(layout.space_sm());

                let mut split_dns = snap.split_dns_enabled;
                if ui
                    .checkbox(
                        &mut split_dns,
                        format!("Split DNS (*.mesh @ {})", snap.overlay_ipv6_dns),
                    )
                    .changed()
                {
                    backend.send(BackendCommand::SetSplitDns(split_dns));
                }

                let mut cgnat = snap.cgnat_ipv4_enabled;
                if ui
                    .checkbox(&mut cgnat, "Enable IPv4 overlay mapping")
                    .changed()
                {
                    backend.send(BackendCommand::SetCgnatIpv4(cgnat));
                }

                let mut relay_only = snap.relay_only;
                if ui
                    .checkbox(
                        &mut relay_only,
                        "Relay-only privacy mode (no direct UDP probes)",
                    )
                    .changed()
                {
                    backend.send(BackendCommand::SetRelayOnly(relay_only));
                }
            });

        // Right: Security Posture & Conflicts
        egui::Frame::group(cols[1].style())
            .corner_radius(CornerRadius::same(layout.card_radius() as u8))
            .inner_margin(egui::Margin::same(layout.space_lg() as i8))
            .show(&mut cols[1], |ui| {
                eyebrow(ui, "Security & Coexistence", settings);
                ui.add_space(layout.space_sm());

                spec_row(ui, "Handshake", "ML-KEM-1024 + ML-DSA-65", settings);
                spec_row(ui, "Record Cipher", "ChaCha20-Poly1305 (E2E)", settings);
                spec_row(ui, "Cover Shaping", "QUIC (UDP) / TLS 1.3 (TCP)", settings);
                spec_row(
                    ui,
                    "Anti-Spoof Drops",
                    &snap.metrics.spoof_drops_total.to_string(),
                    settings,
                );
                spec_row(
                    ui,
                    "TX / RX Queue Drops",
                    &format!(
                        "{} / {}",
                        snap.metrics.tx_queue_drops_total, snap.metrics.rx_queue_drops_total
                    ),
                    settings,
                );
                spec_row(
                    ui,
                    "Underlay Bypasses",
                    &format!("{} IP(s)", snap.underlay_excluded_ips.len()),
                    settings,
                );

                if !snap.address_space_conflicts.is_empty() {
                    ui.add_space(layout.space_sm());
                    eyebrow(ui, "Detected Prefix Conflicts", settings);
                    for c in &snap.address_space_conflicts {
                        ui.label(
                            RichText::new(format!("• {c}"))
                                .size(typo.eyebrow())
                                .color(settings.palette().warn()),
                        );
                    }
                }
            });
    });

    ui.add_space(layout.space_lg());

    // Redacted Diagnostics Bundle
    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_lg() as i8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                eyebrow(ui, "Redacted Diagnostics (Zero Secrets)", settings);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Copy Diagnostics").clicked() {
                        ui.ctx().copy_text(state.diagnostics_text.clone());
                    }
                });
            });
            ui.add_space(layout.space_xs());
            let mut diag = state.diagnostics_text.clone();
            egui::ScrollArea::vertical()
                .max_height(200.0)
                .show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut diag)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace)
                            .interactive(false),
                    );
                });
        });
}

fn spec_row(ui: &mut egui::Ui, label: &str, value: &str, settings: &DesktopUiSettings) {
    let typo = settings.typography();
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(typo.ui_body()).weak());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(if value.is_empty() { "—" } else { value })
                    .size(typo.meta())
                    .monospace()
                    .strong(),
            );
        });
    });
    ui.add_space(4.0);
}

use eframe::egui::Color32;
