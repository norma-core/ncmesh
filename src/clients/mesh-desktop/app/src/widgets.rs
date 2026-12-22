//! Reusable UI widgets: semantic status pills, cached QR code texture, real telemetry
//! sparklines, and hop-topology strip (zero synthetic data; all fonts >= 12pt).

use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, Pos2, Rect, RichText, Sense, Stroke, TextureHandle,
    TextureOptions, Vec2,
};
use qrcode::QrCode;

use crate::model::{EdgeSnapshot, HopSnapshot, SemanticTone};
use crate::settings::DesktopUiSettings;

/// Maps a [`SemanticTone`] to its palette color.
pub fn tone_color(tone: SemanticTone, settings: &DesktopUiSettings) -> Color32 {
    let p = settings.palette();
    match tone {
        SemanticTone::Ok => p.ok(),
        SemanticTone::Primary => p.primary(),
        SemanticTone::Warn => p.warn(),
        SemanticTone::Error => p.error(),
        SemanticTone::Neutral => p.neutral(),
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

/// Renders a crisp semantic badge pill with optional status dot.
pub fn semantic_pill(
    ui: &mut egui::Ui,
    label: &str,
    tone: SemanticTone,
    show_dot: bool,
    settings: &DesktopUiSettings,
) {
    let color = tone_color(tone, settings);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28);
    let stroke = Stroke::new(
        1.0_f32,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 82),
    );
    egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if show_dot {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 4.0, color);
                }
                ui.label(
                    RichText::new(label)
                        .size(settings.typography().meta())
                        .strong()
                        .color(color),
                );
            });
        });
}

/// Renders an uppercase eyebrow label (`12pt` semibold).
pub fn eyebrow(ui: &mut egui::Ui, text: &str, settings: &DesktopUiSettings) {
    ui.label(
        RichText::new(text.to_uppercase())
            .size(settings.typography().eyebrow())
            .strong()
            .weak(),
    );
}

/// Renders a clean KPI card (metric value + label + optional subtitle).
pub fn kpi_card(
    ui: &mut egui::Ui,
    title: &str,
    value: &str,
    subtitle: Option<&str>,
    tone: Option<SemanticTone>,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_md() as i8))
        .show(ui, |ui| {
            ui.set_min_width(170.0);
            eyebrow(ui, title, settings);
            ui.add_space(layout.space_xs());
            let mut val_text = RichText::new(value).size(typo.hero()).strong().monospace();
            if let Some(t) = tone {
                val_text = val_text.color(tone_color(t, settings));
            }
            ui.label(val_text);
            if let Some(sub) = subtitle {
                ui.add_space(2.0);
                ui.label(RichText::new(sub).size(typo.meta()).weak());
            }
        });
}

/// Renders a real telemetry sparkline from observed samples (never fabricates bars).
pub fn sparkline(
    ui: &mut egui::Ui,
    title: &str,
    unit: &str,
    samples: &[f64],
    tone: SemanticTone,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let color = tone_color(tone, settings);

    egui::Frame::group(ui.style())
        .corner_radius(CornerRadius::same(layout.card_radius() as u8))
        .inner_margin(egui::Margin::same(layout.space_md() as i8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                eyebrow(ui, title, settings);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let latest = samples
                        .iter()
                        .rev()
                        .copied()
                        .find(|v| v.is_finite() && *v > 0.0);
                    let label = match latest {
                        Some(v) => format!("{v:.1} {unit}"),
                        None => "—".to_string(),
                    };
                    ui.label(RichText::new(label).size(typo.meta()).monospace().strong());
                });
            });
            ui.add_space(layout.space_xs());

            let desired = Vec2::new(ui.available_width().max(120.0), layout.sparkline_height());
            let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
            let painter = ui.painter_at(rect);

            let finite: Vec<f64> = samples
                .iter()
                .copied()
                .map(|v| if v.is_finite() && v >= 0.0 { v } else { 0.0 })
                .collect();
            let max_val = finite.iter().copied().fold(0.0_f64, f64::max);

            // Subtle baseline
            painter.line_segment(
                [
                    Pos2::new(rect.left(), rect.bottom() - 1.0),
                    Pos2::new(rect.right(), rect.bottom() - 1.0),
                ],
                Stroke::new(1.0_f32, ui.visuals().widgets.noninteractive.bg_stroke.color),
            );

            if finite.len() >= 2 && max_val > 0.0 {
                let n = finite.len();
                let step_x = rect.width() / (n - 1) as f32;
                let pts: Vec<Pos2> = finite
                    .iter()
                    .enumerate()
                    .map(|(i, &v)| {
                        let frac = (v / max_val) as f32;
                        let x = rect.left() + i as f32 * step_x;
                        let y = rect.bottom() - 4.0 - frac * (rect.height() - 8.0);
                        Pos2::new(x, y)
                    })
                    .collect();
                for pair in pts.windows(2) {
                    painter.line_segment([pair[0], pair[1]], Stroke::new(2.0_f32, color));
                }
            } else {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Awaiting live samples",
                    egui::FontId::proportional(typo.meta()),
                    ui.visuals().weak_text_color(),
                );
            }
        });
}

/// Renders the horizontal multi-hop relay topology chain (`You -> Relay -> Peer`).
pub fn hop_topology_strip(
    ui: &mut egui::Ui,
    hops: &[HopSnapshot],
    edges: &[EdgeSnapshot],
    settings: &DesktopUiSettings,
) {
    let typo = settings.typography();
    if hops.is_empty() {
        ui.label(
            RichText::new("No active path established yet.")
                .size(typo.meta())
                .weak(),
        );
        return;
    }

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
        for (idx, hop) in hops.iter().enumerate() {
            let is_relay = hop.kind == "relay";
            let border = if is_relay {
                tone_color(SemanticTone::Primary, settings)
            } else {
                ui.visuals().widgets.noninteractive.bg_stroke.color
            };
            let resp = egui::Frame::group(ui.style())
                .stroke(Stroke::new(1.0_f32, border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&hop.label).size(typo.ui_body()).strong());
                        ui.label(
                            RichText::new(&hop.sub)
                                .size(typo.eyebrow())
                                .monospace()
                                .weak(),
                        );
                    });
                })
                .response;
            if let Some(ref detail) = hop.detail {
                resp.on_hover_text(detail);
            }

            if let Some(edge) = edges.get(idx) {
                let c = tone_color(parse_tone(&edge.style), settings);
                ui.vertical(|ui| {
                    ui.add_space(4.0);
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
    last_error: Option<String>,
}

impl QrTextureCache {
    pub fn show(&mut self, ui: &mut egui::Ui, uri: &str, settings: &DesktopUiSettings) {
        if self.cached_uri != uri {
            self.cached_uri = uri.to_string();
            let layout = settings.layout();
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
                    self.last_error = None;
                }
                Err(err) => {
                    self.texture = None;
                    self.last_error = Some(err);
                }
            }
        }

        let side = settings.layout().qr_display_px();
        if let Some(ref tex) = self.texture {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
            ui.painter()
                .rect_filled(rect, CornerRadius::same(8), Color32::WHITE);
            let inner = rect.shrink(6.0);
            ui.painter().image(
                tex.id(),
                inner,
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
        } else if let Some(ref err) = self.last_error {
            ui.label(
                RichText::new(format!("QR unavailable: {err}"))
                    .size(settings.typography().meta())
                    .color(settings.palette().warn()),
            );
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
