//! Custom painted widgets: the big connect switch, small switches,
//! segmented choices, cards and the logo.

use crate::theme::Pal;
use eframe::egui::{self, Color32, CornerRadius, Pos2, Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2};
use std::f32::consts::{PI, TAU};

fn arc(center: Pos2, r: f32, start: f32, sweep: f32) -> Vec<Pos2> {
    let n = 28;
    (0..=n).map(|i| {
        let a = start + sweep * i as f32 / n as f32;
        center + vec2(a.cos(), a.sin()) * r
    }).collect()
}

/// The big on/off switch in the middle of the main screen.
/// `busy` draws a spinner in the knob (connecting / disconnecting).
pub fn big_toggle(ui: &mut Ui, p: &Pal, on: bool, busy: bool, attention: Option<Color32>) -> Response {
    let size = vec2(136.0, 70.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let t = ui.ctx().animate_bool_with_time(resp.id, on, 0.22);
    let on_color = attention.unwrap_or(p.fill);
    let track = p.track_off.lerp_to_gamma(on_color, t);
    let radius = rect.height() / 2.0;
    let painter = ui.painter();
    if resp.hovered() {
        painter.rect_stroke(rect.expand(4.0), radius + 4.0, Stroke::new(3.0, on_color.gamma_multiply(0.25)), StrokeKind::Outside);
    }
    painter.rect_filled(rect, radius, track);
    let knob_r = radius - 6.0;
    let x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), t);
    let c = pos2(x, rect.center().y);
    painter.circle_filled(c + vec2(0.0, 2.0), knob_r + 0.5, Color32::from_black_alpha(45));
    painter.circle_filled(c, knob_r, Color32::WHITE);
    if busy {
        let time = ui.input(|i| i.time) as f32;
        painter.line(arc(c, knob_r * 0.48, time * 5.0, PI * 1.4), Stroke::new(3.0, on_color));
        ui.ctx().request_repaint();
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Small switch for settings rows.
pub fn switch(ui: &mut Ui, p: &Pal, on: &mut bool) -> Response {
    let size = vec2(40.0, 22.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_with_time(resp.id, *on, 0.15);
    let enabled = ui.is_enabled();
    let mut track = p.track_off.lerp_to_gamma(p.fill, t);
    if !enabled {
        track = track.gamma_multiply(0.5);
    }
    let r = rect.height() / 2.0;
    ui.painter().rect_filled(rect, r, track);
    let x = egui::lerp((rect.left() + r)..=(rect.right() - r), t);
    ui.painter().circle_filled(pos2(x, rect.center().y), r - 3.0, Color32::WHITE);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A row of mutually exclusive choices. Returns true if the value changed.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, p: &Pal, value: &mut T, options: &[(T, &str)]) -> bool {
    let h = 32.0;
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::hover());
    ui.painter().rect_filled(rect, 9.0, p.field);
    ui.painter().rect_stroke(rect, 9.0, Stroke::new(1.0, p.border), StrokeKind::Inside);
    let w = rect.width() / options.len() as f32;
    let mut changed = false;
    for (i, (v, label)) in options.iter().enumerate() {
        let r = egui::Rect::from_min_size(pos2(rect.left() + w * i as f32, rect.top()), vec2(w, h)).shrink(3.0);
        let id = ui.scope_id().with(("seg", i, label));
        let resp = ui.interact(r, id, Sense::click());
        let selected = *value == *v;
        if resp.clicked() && !selected && ui.is_enabled() {
            *value = *v;
            changed = true;
        }
        if selected {
            ui.painter().rect_filled(r, 7.0, p.fill);
        } else if resp.hovered() && ui.is_enabled() {
            ui.painter().rect_filled(r, 7.0, p.border);
        }
        let color = if selected { p.on_accent } else { p.text };
        let color = if ui.is_enabled() { color } else { color.gamma_multiply(0.5) };
        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, *label, egui::FontId::proportional(13.5), color);
    }
    changed
}

/// A row of coloured dots with their names. Returns true if the value changed.
pub fn swatches<T: PartialEq + Copy>(ui: &mut Ui, p: &Pal, value: &mut T, options: &[(T, &str, Color32)]) -> bool {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::hover());
    let w = rect.width() / options.len() as f32;
    let mut changed = false;
    for (i, (v, name, color)) in options.iter().enumerate() {
        let r = egui::Rect::from_min_size(pos2(rect.left() + w * i as f32, rect.top()), vec2(w, rect.height()));
        let resp = ui.interact(r, ui.scope_id().with(("swatch", i)), Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
        let selected = *value == *v;
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, true, selected, *name));
        if resp.clicked() && !selected {
            *value = *v;
            changed = true;
        }
        let c = pos2(r.center().x, r.top() + 18.0);
        ui.painter().circle_filled(c, 11.0, *color);
        if selected || resp.hovered() {
            ui.painter().circle_stroke(c, 15.0, Stroke::new(2.0, if selected { p.accent } else { p.border }));
        }
        let ink = if selected { p.text } else { p.weak };
        ui.painter().text(pos2(c.x, r.bottom() - 7.0), egui::Align2::CENTER_CENTER, *name, egui::FontId::proportional(11.0), ink);
    }
    changed
}

/// Rounded white (or dark) card spanning the available width.
pub fn card<R>(ui: &mut Ui, p: &Pal, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), add).inner
        })
        .inner
}

/// Coloured notice box (warnings, errors).
pub fn banner(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.5)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), add);
        });
}

pub fn section_title(ui: &mut Ui, p: &Pal, text: &str) {
    ui.add_space(10.0);
    if crate::theme::is_compact(ui.ctx()) {
        ui.label(RichText::new(text).size(13.0).color(p.weak));
    } else {
        ui.label(RichText::new(text.to_uppercase()).size(11.5).color(p.weak).strong());
    }
    ui.add_space(2.0);
}

/// Round "?" button. Returns whether its explanation is open.
fn help_button(ui: &mut Ui, p: &Pal, title: &str) -> bool {
    let id = ui.scope_id().with(("help", title));
    let mut open = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
    if resp.clicked() {
        open = !open;
        ui.ctx().data_mut(|d| d.insert_temp(id, open));
    }
    let color = if open || resp.hovered() { p.accent } else { p.weak };
    ui.painter().circle_stroke(rect.center(), 7.5, Stroke::new(1.2, color));
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, "?", egui::FontId::proportional(11.0), color);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Penjelasan");
    open
}

/// Small grey explanation, wrapped.
pub fn note(ui: &mut Ui, p: &Pal, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).small().color(p.weak)).wrap());
}

/// Title of a control. Compact layout: `help` opens with a "?" next to it.
/// Classic layout: only the title, the caller shows the text where it belongs
/// (see `classic_note`).
pub fn title_help(ui: &mut Ui, p: &Pal, title: &str, help: &str) {
    let compact = crate::theme::is_compact(ui.ctx());
    let open = ui
        .horizontal(|ui| {
            ui.label(RichText::new(title).strong());
            compact && help_button(ui, p, title)
        })
        .inner;
    if open {
        note(ui, p, help);
    }
}

/// An explanation the compact layout keeps behind a "?" (`title_help`).
pub fn classic_note(ui: &mut Ui, p: &Pal, text: &str) {
    if !crate::theme::is_compact(ui.ctx()) {
        note(ui, p, text);
    }
}

/// A settings row: title + description on the left, a switch on the right.
/// Compact layout: the description opens with a "?".
pub fn switch_row(ui: &mut Ui, p: &Pal, on: &mut bool, title: &str, desc: &str) -> bool {
    let mut changed = false;
    if crate::theme::is_compact(ui.ctx()) {
        let mut open = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).strong());
            open = !desc.is_empty() && help_button(ui, p, title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                changed = switch(ui, p, on).changed();
            });
        });
        if open {
            note(ui, p, desc);
        }
        return changed;
    }
    let w = ui.available_width();
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(vec2(w - 52.0, 0.0), egui::Layout::top_down(egui::Align::LEFT), |ui| {
            ui.label(RichText::new(title).strong());
            if !desc.is_empty() {
                ui.label(RichText::new(desc).small().color(p.weak));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            changed = switch(ui, p, on).changed();
        });
    });
    changed
}

/// The SwingPRO mark: a disc with a swinging arc and a dot.
pub fn logo(ui: &mut Ui, p: &Pal, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let c = rect.center();
    let r = size / 2.0;
    let painter = ui.painter();
    painter.circle_filled(c, r, p.fill);
    painter.line(arc(c, r * 0.62, PI * 0.95, PI * 1.1), Stroke::new(r * 0.2, p.on_accent));
    painter.circle_filled(c, r * 0.2, p.on_accent);
    resp
}

/// Gear icon button.
pub fn gear_button(ui: &mut Ui, p: &Pal) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::click());
    let painter = ui.painter();
    if resp.hovered() {
        painter.rect_filled(rect, 8.0, p.border);
    }
    let c = rect.center();
    let color = p.text;
    for i in 0..8 {
        let a = i as f32 / 8.0 * TAU;
        let d = vec2(a.cos(), a.sin());
        painter.line_segment([c + d * 6.0, c + d * 9.5], Stroke::new(3.2, color));
    }
    painter.circle_stroke(c, 6.2, Stroke::new(2.2, color));
    painter.circle_filled(c, 2.4, color);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Pengaturan")
}

/// Back arrow button.
pub fn back_button(ui: &mut Ui, p: &Pal) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::click());
    let painter = ui.painter();
    if resp.hovered() {
        painter.rect_filled(rect, 8.0, p.border);
    }
    let c = rect.center();
    let s = Stroke::new(2.2, p.text);
    painter.line_segment([c + vec2(-6.0, 0.0), c + vec2(6.0, 0.0)], s);
    painter.line(vec![c + vec2(-1.0, -5.0), c + vec2(-6.0, 0.0), c + vec2(-1.0, 5.0)], s);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Kembali")
}

/// Bar chart icon button (opens the connection monitor).
pub fn chart_button(ui: &mut Ui, p: &Pal) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::click());
    let painter = ui.painter();
    if resp.hovered() {
        painter.rect_filled(rect, 8.0, p.border);
    }
    let base = rect.center().y + 8.0;
    for (i, h) in [7.0, 15.0, 11.0].into_iter().enumerate() {
        let x = rect.center().x - 7.0 + i as f32 * 7.0;
        let bar = egui::Rect::from_min_max(pos2(x - 2.2, base - h), pos2(x + 2.2, base));
        painter.rect_filled(bar, 1.5, p.text);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Monitor koneksi")
}
