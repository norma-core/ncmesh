//! Clean architectural UI widgets mirroring macOS `DesignSystem.swift`, `HopTopologyView.swift`,
//! `TelemetryChartView.swift`, and `QRCodeView`: hairline dividers, primary/secondary buttons,
//! semantic pills, segmented controls, dual-series telemetry chart, hop-trace strip, and cached QR.

use std::time::Instant;

use eframe::egui::{
    self, Align2, Color32, ColorImage, CornerRadius, FontId, Margin, Pos2, Rect, Response,
    RichText, Sense, Stroke, TextureHandle, TextureOptions, Vec2,
};
use qrcode::QrCode;

use crate::model::{EdgeSnapshot, HopSnapshot, SemanticTone};
use crate::settings::{DesktopUiSettings, ThemeColors};

/// Maps a [`SemanticTone`] to its theme color.
pub const fn tone_color(tone: SemanticTone, theme: ThemeColors) -> Color32 {
    match tone {
        SemanticTone::Ok => theme.ok,
        SemanticTone::Primary => theme.relayed,
        SemanticTone::Warn => theme.warn,
        SemanticTone::Error => theme.error,
        SemanticTone::Neutral => theme.neutral,
    }
}

/// Maps a snapshot string tone (`"ok"`, `"warn"`, `"err"`, etc.) to [`SemanticTone`].
pub fn parse_tone(raw: &str) -> SemanticTone {
    match raw.to_ascii_lowercase().as_str() {
        "ok" | "healthy" | "connected" | "direct" => SemanticTone::Ok,
        "primary" | "info" | "relayed" | "udp" | "webrtc" => SemanticTone::Primary,
        "warn" | "warning" | "reconnecting" | "degraded" | "tcp" | "relayed_tcp" => {
            SemanticTone::Warn
        }
        "err" | "error" => SemanticTone::Error,
        _ => SemanticTone::Neutral,
    }
}

/// Subtle 1px horizontal hairline divider (mirrors macOS `HairlineDivider`).
pub fn hairline(ui: &mut egui::Ui, subtle: bool, theme: ThemeColors) {
    let color = if subtle {
        theme.subtle_border
    } else {
        theme.border
    };
    let width = ui.available_width().max(1.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            Pos2::new(rect.left(), rect.center().y),
            Pos2::new(rect.right(), rect.center().y),
        ],
        Stroke::new(1.0_f32, color),
    );
}

/// Clean framed container with subtle 1px border and rounded corners (mirrors macOS table/card frame).
pub fn hairline_card(
    ui: &mut egui::Ui,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
    margin: Margin,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::new()
        .fill(theme.card_bg)
        .stroke(Stroke::new(1.0_f32, theme.border))
        .corner_radius(CornerRadius::same(settings.layout().table_radius()))
        .inner_margin(margin)
        .show(ui, add_contents);
}

/// Crisp primary accent action button (mirrors macOS `PrimaryActionButtonStyle`).
pub fn primary_button(
    ui: &mut egui::Ui,
    label: &str,
    enabled: bool,
    full_width: bool,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) -> Response {
    let fill = if enabled {
        theme.accent
    } else {
        Color32::from_rgba_unmultiplied(theme.accent.r(), theme.accent.g(), theme.accent.b(), 100)
    };
    let btn = egui::Button::new(
        RichText::new(label)
            .size(settings.typography().ui_body())
            .strong()
            .color(Color32::WHITE),
    )
    .fill(fill)
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(settings.layout().control_radius()))
    .min_size(Vec2::new(
        if full_width {
            ui.available_width().max(100.0)
        } else {
            0.0
        },
        34.0,
    ));
    ui.add_enabled(enabled, btn)
}

/// Crisp secondary hairline button (mirrors macOS `SecondaryActionButtonStyle`).
pub fn secondary_button(
    ui: &mut egui::Ui,
    label: &str,
    enabled: bool,
    compact: bool,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) -> Response {
    let typo = settings.typography();
    let btn = egui::Button::new(
        RichText::new(label)
            .size(if compact { typo.meta() } else { typo.ui_body() })
            .color(if enabled {
                theme.primary_text
            } else {
                theme.tertiary_text
            }),
    )
    .fill(theme.card_bg)
    .stroke(Stroke::new(1.0_f32, theme.border))
    .corner_radius(CornerRadius::same(settings.layout().control_radius()))
    .min_size(Vec2::new(0.0, if compact { 28.0 } else { 34.0 }));
    ui.add_enabled(enabled, btn)
}

/// Copy button with transient `"Copied ✓"` confirmation state.
#[allow(clippy::too_many_arguments)]
pub fn copy_button(
    ui: &mut egui::Ui,
    label: &str,
    text_to_copy: &str,
    copied_slot: &mut Option<Instant>,
    prominent: bool,
    full_width: bool,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let recently_copied =
        copied_slot.is_some_and(|t| t.elapsed() < settings.runtime().copy_feedback_duration());
    let display = if recently_copied { "Copied ✓" } else { label };
    let enabled = !text_to_copy.is_empty();
    let resp = if prominent {
        primary_button(ui, display, enabled, full_width, theme, settings)
    } else {
        secondary_button(ui, display, enabled, !full_width, theme, settings)
    };
    if resp.clicked() && enabled {
        ui.ctx().copy_text(text_to_copy.to_string());
        *copied_slot = Some(Instant::now());
    }
}

/// Renders an uppercase eyebrow label (`12pt` semibold).
pub fn eyebrow(ui: &mut egui::Ui, text: &str, theme: ThemeColors, settings: &DesktopUiSettings) {
    ui.label(
        RichText::new(text.to_uppercase())
            .size(settings.typography().eyebrow())
            .strong()
            .color(theme.secondary_text),
    );
}

/// Renders a crisp semantic badge pill with optional status dot.
pub fn semantic_pill(
    ui: &mut egui::Ui,
    label: &str,
    tone: SemanticTone,
    show_dot: bool,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) -> Response {
    let color = tone_color(tone, theme);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28);
    let stroke = Stroke::new(
        1.0_f32,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 76),
    );
    egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if show_dot {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 3.5, color);
                }
                ui.label(
                    RichText::new(label)
                        .size(settings.typography().meta())
                        .strong()
                        .color(color),
                );
            });
        })
        .response
}

/// Smooth horizontal progress bar (mirrors macOS `RelaysView.meterCell`).
pub fn progress_bar(ui: &mut egui::Ui, fraction: f64, bar_color: Color32, theme: ThemeColors) {
    let clamped = fraction.clamp(0.0, 1.0) as f32;
    let width = ui.available_width().max(60.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 6.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), theme.subtle_border);
    if clamped > 0.0 {
        let fill_w = (rect.width() * clamped).max(6.0).min(rect.width());
        let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
        painter.rect_filled(fill_rect, CornerRadius::same(3), bar_color);
    }
}

/// Dual-series Live Telemetry chart (RTT in blue + Throughput Mbps in green) mirroring
/// macOS `TelemetryChartView.swift`. Never fabricates samples.
pub fn dual_telemetry_chart(
    ui: &mut egui::Ui,
    history_rtt: &[f64],
    history_mbps: &[f64],
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let height = settings.layout().telemetry_chart_height();
    let typo = settings.typography();
    let desired = Vec2::new(ui.available_width().max(180.0), height);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(10), theme.input_bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0_f32, theme.subtle_border),
        egui::StrokeKind::Inside,
    );

    let plot = rect.shrink2(Vec2::new(12.0, 14.0));
    // Subtle horizontal gridlines
    for frac in [0.25_f32, 0.5, 0.75] {
        let y = plot.top() + plot.height() * frac;
        painter.line_segment(
            [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
            Stroke::new(1.0_f32, theme.subtle_border),
        );
    }

    let clean = |src: &[f64]| -> Vec<f64> {
        src.iter()
            .copied()
            .map(|v| if v.is_finite() && v >= 0.0 { v } else { 0.0 })
            .collect()
    };
    let rtt = clean(history_rtt);
    let mbps = clean(history_mbps);
    let rtt_max = rtt.iter().copied().fold(0.0_f64, f64::max);
    let mbps_max = mbps.iter().copied().fold(0.0_f64, f64::max);

    let draw_series = |vals: &[f64], max_v: f64, color: Color32| {
        if vals.len() < 2 || max_v <= 0.0 {
            return;
        }
        let step = plot.width() / (vals.len() - 1) as f32;
        let pts: Vec<Pos2> = vals
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let f = (v / max_v) as f32;
                Pos2::new(
                    plot.left() + i as f32 * step,
                    plot.bottom() - f * plot.height(),
                )
            })
            .collect();
        for pair in pts.windows(2) {
            painter.line_segment([pair[0], pair[1]], Stroke::new(2.0_f32, color));
        }
    };

    if rtt_max <= 0.0 && mbps_max <= 0.0 {
        painter.text(
            plot.center(),
            Align2::CENTER_CENTER,
            "Awaiting live peer samples",
            FontId::proportional(typo.meta()),
            theme.tertiary_text,
        );
    } else {
        draw_series(&mbps, mbps_max.max(1.0), theme.ok);
        draw_series(&rtt, rtt_max.max(1.0), theme.relayed);
    }
}

/// Horizontal multi-hop route schematic (`You -> Relay -> Peer`) mirroring `HopTopologyView.swift`.
pub fn hop_topology_strip(
    ui: &mut egui::Ui,
    hops: &[HopSnapshot],
    edges: &[EdgeSnapshot],
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let typo = settings.typography();
    if hops.is_empty() {
        ui.label(
            RichText::new("No active path established yet.")
                .size(typo.meta())
                .color(theme.secondary_text),
        );
        return;
    }

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
        for (idx, hop) in hops.iter().enumerate() {
            let is_relay = hop.kind == "relay";
            let border = if is_relay {
                theme.relayed
            } else {
                theme.border
            };
            let resp = egui::Frame::new()
                .fill(theme.card_bg)
                .stroke(Stroke::new(1.0_f32, border))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(&hop.label)
                                .size(typo.ui_body())
                                .strong()
                                .color(theme.primary_text),
                        );
                        ui.label(
                            RichText::new(&hop.sub)
                                .size(typo.eyebrow())
                                .monospace()
                                .color(theme.secondary_text),
                        );
                    });
                })
                .response;
            if let Some(ref detail) = hop.detail {
                resp.on_hover_text(detail);
            }

            if let Some(edge) = edges.get(idx) {
                let c = tone_color(parse_tone(&edge.style), theme);
                ui.vertical(|ui| {
                    ui.add_space(6.0);
                    let edge_text = if edge.rtt.is_empty() {
                        format!("── {} ──▶", edge.label)
                    } else {
                        format!("── {} ({}) ──▶", edge.label, edge.rtt)
                    };
                    ui.label(
                        RichText::new(edge_text)
                            .size(typo.eyebrow())
                            .monospace()
                            .color(c),
                    );
                });
            }
        }
    });
}

/// Builds an RGBA `ColorImage` for a QR code (pure function, cached outside frame rendering).
pub fn build_qr_color_image(
    payload: &str,
    module_scale: usize,
    quiet_zone: usize,
) -> Result<ColorImage, String> {
    let code = QrCode::new(payload.as_bytes()).map_err(|err| err.to_string())?;
    let modules = code.width();
    let total_modules = modules + quiet_zone * 2;
    let img_side = total_modules * module_scale;
    let mut pixels = vec![Color32::WHITE; img_side * img_side];

    for y in 0..modules {
        for x in 0..modules {
            if code[(x, y)] == qrcode::Color::Dark {
                let px_start = (x + quiet_zone) * module_scale;
                let py_start = (y + quiet_zone) * module_scale;
                for dy in 0..module_scale {
                    let row_off = (py_start + dy) * img_side;
                    for dx in 0..module_scale {
                        pixels[row_off + px_start + dx] = Color32::BLACK;
                    }
                }
            }
        }
    }

    Ok(ColorImage {
        size: [img_side, img_side],
        pixels,
    })
}

/// Caches the rendered QR texture so it is only rebuilt when `share_uri` changes.
#[derive(Default)]
pub struct QrTextureCache {
    cached_uri: String,
    texture: Option<TextureHandle>,
    overflowed: bool,
}

impl QrTextureCache {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        uri: &str,
        theme: ThemeColors,
        settings: &DesktopUiSettings,
    ) {
        if self.cached_uri != uri {
            self.cached_uri = uri.to_string();
            let layout = settings.layout();
            if uri.is_empty() {
                self.texture = None;
                self.overflowed = false;
            } else {
                match build_qr_color_image(
                    uri,
                    layout.qr_module_scale(),
                    layout.qr_quiet_zone_modules(),
                ) {
                    Ok(img) => {
                        let handle =
                            ui.ctx()
                                .load_texture("ncmesh-share-qr", img, TextureOptions::NEAREST);
                        self.texture = Some(handle);
                        self.overflowed = false;
                    }
                    Err(_) => {
                        self.texture = None;
                        self.overflowed = true;
                    }
                }
            }
        }

        let side = settings.layout().qr_display_px();
        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(10), Color32::WHITE);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0_f32, theme.border),
            egui::StrokeKind::Inside,
        );

        if let Some(ref tex) = self.texture {
            let inner = rect.shrink(8.0);
            ui.painter().image(
                tex.id(),
                inner,
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
        } else {
            let msg = if self.overflowed {
                "PQ URI > QR\nUse Copy URI"
            } else {
                "QR Code"
            };
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                msg,
                FontId::proportional(settings.typography().eyebrow()),
                Color32::from_rgb(90, 90, 96),
            );
            if self.overflowed {
                resp.on_hover_text(
                    "Permanent private PQ URI exceeds QR byte limit — use Copy Pairing URI or uncheck Permanent private address for QR.",
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_color_image_renders_square_black_and_white_modules() {
        let img = build_qr_color_image("ncmesh://test-peer", 4, 2).expect("qr render");
        assert_eq!(img.size[0], img.size[1]);
        assert!(img.size[0] >= 25 * 4);
        assert!(img.pixels.contains(&Color32::BLACK));
        assert!(img.pixels.contains(&Color32::WHITE));
    }
}
