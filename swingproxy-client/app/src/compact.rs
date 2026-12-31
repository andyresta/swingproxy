//! The compact layout ("Ringkas"): tabs at the bottom, a round power button,
//! and a short settings menu with one topic per page. Same settings and same
//! behaviour as the classic layout; long explanations open with a "?".

use crate::theme::Pal;
use crate::{App, DNS_LEAK_HELP, IPV6_HELP, LINK_HELP, Look, Page, QUIC_HELP, RULES_HELP, fake_ip_help, human_bytes, human_duration, rule_count, widgets};
use eframe::egui::{self, Align, Align2, Color32, CornerRadius, FontId, Layout, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, UiBuilder, pos2, vec2};
use std::f32::consts::{FRAC_PI_2, PI, TAU};
use std::sync::atomic::Ordering;
use swingproxy_core::{EchState, Endpoint, Phase, RouteMode, SplitMode, Status};

/// A page of the settings menu.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    Route,
    Server,
    Fallback,
    Split,
    Advanced,
    Speed,
    App,
    Log,
}

impl Topic {
    fn title(self) -> &'static str {
        match self {
            Topic::Route => "Jalur",
            Topic::Server => "Server",
            Topic::Fallback => "Saat VPN putus",
            Topic::Split => "Split tunnel",
            Topic::Advanced => "Lanjutan",
            Topic::Speed => "Speed test",
            Topic::App => "Aplikasi",
            Topic::Log => "Log",
        }
    }

    /// Can't be edited while connected.
    fn locked_while_busy(self) -> bool {
        !matches!(self, Topic::App | Topic::Log | Topic::Speed)
    }
}

const NAV_H: f32 = 60.0;

impl App {
    pub(crate) fn compact(&mut self, ui: &mut Ui, p: &Pal, status: &Status, phase: &Phase, busy: bool) {
        let full = ui.max_rect();
        ui.painter().rect_filled(full, 0.0, p.bg);
        let nav = Rect::from_min_max(pos2(full.left(), full.bottom() - NAV_H), full.max);
        let content = Rect::from_min_max(full.min, pos2(full.right(), nav.top())).shrink2(vec2(18.0, 14.0));
        ui.scope_builder(UiBuilder::new().max_rect(content).id_salt("page"), |ui| match self.page {
            Page::Home => self.compact_home(ui, p, status, phase, busy),
            Page::Jumper => self.compact_jumper(ui, p, busy),
            Page::Settings => match self.topic {
                None => self.compact_menu(ui, p),
                Some(t) => self.compact_topic(ui, p, t, busy),
            },
        });
        self.nav_bar(ui, p, nav, busy);
    }

    /// Leave the current page: saves first; if something is invalid, opens
    /// the topic where it can be corrected instead.
    /// (Settings in use can't be edited, so there is nothing to save then.)
    fn go(&mut self, page: Page, topic: Option<Topic>, busy: bool) {
        if busy || self.apply_settings(false) {
            self.notice = None;
            self.page = page;
            self.topic = topic;
        } else if self.topic.is_some() {
            self.page = Page::Settings; // `apply_settings` chose the topic
        }
    }

    fn nav_bar(&mut self, ui: &mut Ui, p: &Pal, rect: Rect, busy: bool) {
        ui.painter().rect_filled(rect, 0.0, p.card);
        ui.painter().hline(rect.x_range(), rect.top(), Stroke::new(1.0, p.border));
        let tabs = [("Beranda", Page::Home), ("Jumper", Page::Jumper), ("Pengaturan", Page::Settings)];
        let w = rect.width() / tabs.len() as f32;
        for (i, (label, page)) in tabs.into_iter().enumerate() {
            let r = Rect::from_min_size(pos2(rect.left() + w * i as f32, rect.top()), vec2(w, rect.height()));
            let resp = ui.interact(r, ui.scope_id().with(("nav", i)), Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
            resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
            let color = if self.page == page {
                p.accent
            } else if resp.hovered() {
                p.text
            } else {
                p.weak
            };
            let c = pos2(r.center().x, r.top() + 21.0);
            match i {
                0 => icon_home(ui, c, color),
                1 => icon_jumper(ui, c, color),
                _ => icon_sliders(ui, c, color),
            }
            ui.painter().text(pos2(c.x, r.top() + 44.0), Align2::CENTER_CENTER, label, FontId::proportional(12.0), color);
            if resp.clicked() {
                self.go(page, None, busy);
            }
        }
    }

    fn notice_banner(&self, ui: &mut Ui, p: &Pal) {
        if let Some(n) = &self.notice {
            widgets::banner(ui, p.err, |ui| {
                ui.add(egui::Label::new(RichText::new(n).color(p.err)).wrap());
            });
            ui.add_space(8.0);
        }
    }

    // ------------------------------------------------------------ home

    fn compact_home(&mut self, ui: &mut Ui, p: &Pal, status: &Status, phase: &Phase, busy: bool) {
        ui.horizontal(|ui| {
            widgets::logo(ui, p, 24.0);
            ui.label(RichText::new("SwingPRO").size(16.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::chart_button(ui, p).clicked() {
                    self.monitor.open = true;
                }
            });
        });
        let view_h = ui.available_height();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let start = ui.cursor().top();
            ui.vertical_centered(|ui| {
                ui.add_space(30.0);
                let mut look = self.look(p, phase);
                let waiting = !busy && self.elevation_pending();
                if waiting {
                    look = Look { on: true, spin: true, attention: None, title: "Menunggu izin…", title_color: p.text, sub: "Masukkan password di jendela yang muncul".into(), sub_color: p.weak };
                }
                let Look { on, spin, attention, title, title_color, sub, sub_color } = look;
                let resp = power_button(ui, p, on, spin, attention);
                if resp.clicked() && !waiting && !matches!(phase, Phase::Stopping) {
                    if busy {
                        self.disconnect();
                    } else {
                        let ctx = ui.ctx().clone();
                        self.connect_or_elevate(&ctx);
                    }
                }
                ui.add_space(16.0);
                ui.label(RichText::new(title).size(22.0).strong().color(title_color));
                if !sub.is_empty() {
                    ui.add(egui::Label::new(RichText::new(sub).size(13.0).color(sub_color)).wrap());
                }
                if let Phase::Direct(why) = phase {
                    ui.label(RichText::new(why).small().color(p.weak));
                }
                if let Some(d) = status.connected_for() {
                    ui.label(RichText::new(human_duration(d)).size(13.0).color(p.weak));
                }
                ui.add_space(12.0);
                self.notice_banner(ui, p);
                self.updater.banner(ui, p, busy);
            });
            // Pin the speed to the bottom, using its height from the last frame.
            let used = ui.cursor().top() - start;
            ui.add_space((view_h - used - self.card_h - 8.0).max(10.0));
            let top = ui.cursor().top();
            let (tx, rx) = (status.counters.tx.load(Ordering::Relaxed), status.counters.rx.load(Ordering::Relaxed));
            // Not connected: no speed, and the totals of the last connection.
            let running = busy && matches!(phase, Phase::Connected | Phase::Direct(_) | Phase::Reconnecting(_));
            let (down, up) = if running {
                self.rate.update(tx, rx);
                (self.rate.down, self.rate.up)
            } else {
                (0.0, 0.0)
            };
            ui.columns(2, |c| {
                speed_tile(&mut c[0], p, "Unduh", down, rx);
                speed_tile(&mut c[1], p, "Unggah", up, tx);
            });
            let h = ui.min_rect().bottom() - top;
            if (h - self.card_h).abs() > 0.5 {
                self.card_h = h;
                ui.ctx().request_repaint();
            }
        });
    }

    fn split_value(&self) -> String {
        match (rule_count(&self.rules_text), self.cfg.split_mode) {
            (0, _) => "Mati".into(),
            (n, SplitMode::Exclude) => format!("{n} dikecualikan"),
            (n, SplitMode::Include) => format!("Hanya {n} aturan"),
        }
    }

    // ------------------------------------------------------------ jumper tab

    fn compact_jumper(&mut self, ui: &mut Ui, p: &Pal, busy: bool) {
        ui.label(RichText::new("Jumper").size(20.0).strong());
        ui.add_space(6.0);
        widgets::segmented(ui, p, &mut self.lend, &[(false, "Pakai jumper"), (true, "Jadikan jumper")]);
        ui.add_space(8.0);
        egui::ScrollArea::vertical().id_salt(("jumper", self.lend)).auto_shrink([false, false]).show(ui, |ui| {
            self.notice_banner(ui, p);
            if self.lend {
                // Not tied to the connection: can be changed while connected.
                let reconnect = busy && self.cfg.jumper_node && !self.session_jumper_node;
                if self.jumpers.node_section(ui, p, &mut self.cfg, reconnect) {
                    self.save_jumpers();
                }
                return;
            }
            if busy {
                locked(ui, p);
            }
            let live = busy.then(|| self.engine.lock().unwrap().status().jumpers());
            ui.add_enabled_ui(!busy, |ui| {
                if self.jumpers.list_section(ui, p, &mut self.cfg, live) {
                    self.save_jumpers();
                }
            });
        });
    }

    // ------------------------------------------------------------ settings

    fn compact_menu(&mut self, ui: &mut Ui, p: &Pal) {
        ui.label(RichText::new("Pengaturan").size(20.0).strong());
        let server = Endpoint::parse(&self.cfg.link).map(|e| e.host).unwrap_or_else(|_| "Belum diatur".into());
        let route = if self.cfg.route == RouteMode::Vpn { "VPN" } else { "Jumper" };
        let fallback = if self.cfg.fallback_direct { "Tetap online" } else { "Blokir internet" };
        let split = self.split_value();
        let groups: [(&str, &[(Topic, &str)]); 2] = [
            ("Koneksi", &[(Topic::Route, route), (Topic::Server, &server), (Topic::Fallback, fallback), (Topic::Split, &split)]),
            ("Lainnya", &[(Topic::Speed, ""), (Topic::App, ""), (Topic::Advanced, ""), (Topic::Log, "")]),
        ];
        let mut open = None;
        for (name, rows) in groups {
            widgets::section_title(ui, p, name);
            menu_card(ui, p, |ui| {
                for (i, (t, value)) in rows.iter().enumerate() {
                    if menu_row(ui, p, t.title(), value, i > 0).clicked() {
                        open = Some(*t);
                    }
                }
            });
        }
        self.notice_banner(ui, p);
        ui.add_space(10.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(format!("SwingPRO {}", env!("CARGO_PKG_VERSION"))).small().color(p.weak));
        });
        if let Some(t) = open {
            self.notice = None;
            self.topic = Some(t);
        }
    }

    fn compact_topic(&mut self, ui: &mut Ui, p: &Pal, topic: Topic, busy: bool) {
        ui.horizontal(|ui| {
            if widgets::back_button(ui, p).clicked() {
                self.go(Page::Settings, None, busy);
            }
            ui.label(RichText::new(topic.title()).size(18.0).strong());
        });
        ui.add_space(8.0);
        let lock = busy && topic.locked_while_busy();
        egui::ScrollArea::vertical().id_salt(topic.title()).auto_shrink([false, false]).show(ui, |ui| {
            if lock {
                locked(ui, p);
            }
            self.notice_banner(ui, p);
            if topic == Topic::Server {
                self.domain_status(ui, p);
            }
            ui.add_enabled_ui(!lock, |ui| match topic {
                Topic::Route => {
                    let route = &mut self.cfg.route;
                    if option(ui, p, *route == RouteMode::Vpn, "VPN", "Internet lewat server VPN.") {
                        *route = RouteMode::Vpn;
                    }
                    ui.add_space(4.0);
                    if option(ui, p, *route == RouteMode::Jumper, "Jumper", "Internet lewat PC lain yang memasang SwingPRO.") {
                        *route = RouteMode::Jumper;
                    }
                }
                Topic::Server => self.server_topic(ui, p),
                Topic::Fallback => {
                    let on = &mut self.cfg.fallback_direct;
                    if option(ui, p, *on, "Tetap online", "Pakai jaringan biasa sampai VPN tersambung lagi.") {
                        *on = true;
                    }
                    ui.add_space(4.0);
                    if option(ui, p, !*on, "Blokir internet", "Kill switch: tidak ada traffic di luar VPN.") {
                        *on = false;
                    }
                }
                Topic::Split => self.split_topic(ui, p),
                Topic::Advanced => widgets::card(ui, p, |ui| {
                    widgets::switch_row(ui, p, &mut self.cfg.ipv6, "Lewatkan IPv6", IPV6_HELP);
                    ui.add_space(8.0);
                    widgets::switch_row(ui, p, &mut self.cfg.block_dns_leak, "Cegah kebocoran DNS", DNS_LEAK_HELP);
                    ui.add_space(8.0);
                    let help = fake_ip_help(self.cfg.fake_ip);
                    widgets::switch_row(ui, p, &mut self.cfg.fake_ip, "Fake IP", help);
                    ui.add_space(8.0);
                    widgets::switch_row(ui, p, &mut self.cfg.block_quic, "Paksa TCP untuk QUIC", QUIC_HELP);
                }),
                Topic::Speed => widgets::card(ui, p, |ui| self.speed_section(ui, p)),
                Topic::App => widgets::card(ui, p, |ui| {
                    self.appearance_choice(ui, p);
                    ui.add_space(12.0);
                    let help = if self.tray.is_some() {
                        "Tutup jendela = SwingPRO pindah ke tray dan koneksi tetap jalan. Keluar lewat menu tray."
                    } else {
                        "Desktop ini tidak punya system tray, jadi menutup jendela akan keluar dari SwingPRO."
                    };
                    if widgets::switch_row(ui, p, &mut self.cfg.close_to_tray, "Tetap jalan saat ditutup", help) {
                        self.save_app_settings();
                    }
                    ui.add_space(12.0);
                    self.updater.settings_row(ui, p);
                }),
                Topic::Log => {
                    let h = (ui.clip_rect().height() - 70.0).max(120.0);
                    self.log_view(ui, p, h);
                }
            });
        });
    }

    /// While connected through the VPN: does the network see the server's name?
    fn domain_status(&self, ui: &mut Ui, p: &Pal) {
        let status = self.engine.lock().unwrap().status();
        if status.phase() != Phase::Connected || !self.cfg.route.uses_vpn() {
            return;
        }
        let shown = match status.ech.get() {
            EchState::Hidden => "Tersembunyi (ECH)",
            EchState::Retrying | EchState::Off => "Terlihat",
        };
        widgets::card(ui, p, |ui| fact(ui, p, "Nama domain", shown));
        ui.add_space(4.0);
    }

    fn server_topic(&mut self, ui: &mut Ui, p: &Pal) {
        widgets::card(ui, p, |ui| {
            widgets::title_help(ui, p, "Link koneksi", LINK_HELP);
            ui.horizontal(|ui| {
                let w = ui.available_width() - 78.0;
                ui.add(
                    egui::TextEdit::singleline(&mut self.cfg.link)
                        .password(!self.show_link)
                        .hint_text("https://vpn.domain.com/path-rahasia")
                        .desired_width(w),
                );
                if ui.add_sized([70.0, 28.0], egui::Button::new(if self.show_link { "Sembunyi" } else { "Lihat" })).clicked() {
                    self.show_link = !self.show_link;
                }
            });
        });
    }

    fn split_topic(&mut self, ui: &mut Ui, p: &Pal) {
        widgets::card(ui, p, |ui| {
            widgets::segmented(
                ui,
                p,
                &mut self.cfg.split_mode,
                &[(SplitMode::Exclude, "Kecualikan"), (SplitMode::Include, "Hanya ini")],
            );
            widgets::note(
                ui,
                p,
                match self.cfg.split_mode {
                    SplitMode::Exclude => "Alamat di daftar ini tidak lewat VPN.",
                    SplitMode::Include => "Hanya alamat di daftar ini yang lewat VPN.",
                },
            );
            ui.add_space(8.0);
            widgets::title_help(ui, p, "Daftar alamat", RULES_HELP);
            ui.add(
                egui::TextEdit::multiline(&mut self.rules_text)
                    .hint_text("satu per baris, contoh:\nklikbca.com\n*.go.id\n10.0.0.0/8")
                    .desired_rows(12)
                    .desired_width(f32::INFINITY)
                    .code_editor(),
            );
        });
    }
}

// ---------------------------------------------------------------- widgets

fn locked(ui: &mut Ui, p: &Pal) {
    widgets::banner(ui, p.accent, |ui| {
        ui.label("Putuskan koneksi dulu untuk mengubah.");
    });
    ui.add_space(8.0);
}

/// Name on the left, value on the right (cut off if too long).
fn fact(ui: &mut Ui, p: &Pal, name: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(name).color(p.weak));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(egui::Label::new(RichText::new(value).strong()).truncate());
        });
    });
}

fn speed_tile(ui: &mut Ui, p: &Pal, name: &str, rate: f64, total: u64) {
    widgets::card(ui, p, |ui| {
        ui.label(RichText::new(name).small().color(p.weak));
        ui.label(RichText::new(format!("{}/s", human_bytes(rate))).size(18.0).strong());
        ui.label(RichText::new(format!("Total {}", human_bytes(total as f64))).small().color(p.weak));
    });
}

fn menu_card(ui: &mut Ui, p: &Pal, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.vertical(add);
    });
}

/// A line of the settings menu: title, current value, chevron.
fn menu_row(ui: &mut Ui, p: &Pal, title: &str, value: &str, divider: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 48.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, title));
    let painter = ui.painter();
    if resp.hovered() {
        painter.rect_filled(rect.shrink(3.0), 9.0, p.field);
    }
    if divider {
        painter.hline((rect.left() + 14.0)..=(rect.right() - 14.0), rect.top(), Stroke::new(1.0, p.border));
    }
    let y = rect.center().y;
    let name = painter.text(pos2(rect.left() + 14.0, y), Align2::LEFT_CENTER, title, FontId::proportional(14.5), p.text);
    let x = rect.right() - 18.0;
    painter.line(vec![pos2(x - 4.0, y - 4.5), pos2(x, y), pos2(x - 4.0, y + 4.5)], Stroke::new(1.6, p.weak));
    let right = x - 12.0;
    let mut job = egui::text::LayoutJob::simple_singleline(value.into(), FontId::proportional(13.0), p.weak);
    job.wrap = egui::text::TextWrapping::truncate_at_width((right - name.right() - 12.0).max(0.0));
    let galley = painter.layout_job(job);
    painter.galley(pos2(right - galley.size().x, y - galley.size().y / 2.0), galley, p.weak);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// One of a few exclusive choices, as a card. Returns true when picked.
fn option(ui: &mut Ui, p: &Pal, selected: bool, title: &str, desc: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 64.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, true, selected, title));
    let painter = ui.painter();
    let line = if selected { Stroke::new(1.6, p.accent) } else { Stroke::new(1.0, p.border) };
    painter.rect(rect, 12.0, p.card, line, StrokeKind::Inside);
    let c = pos2(rect.left() + 22.0, rect.center().y);
    painter.circle_stroke(c, 8.0, Stroke::new(1.6, if selected { p.accent } else { p.weak }));
    if selected {
        painter.circle_filled(c, 4.0, p.accent);
    }
    let x = rect.left() + 42.0;
    painter.text(pos2(x, c.y - 10.0), Align2::LEFT_CENTER, title, FontId::proportional(14.5), p.text);
    painter.text(pos2(x, c.y + 11.0), Align2::LEFT_CENTER, desc, FontId::proportional(12.0), p.weak);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

fn arc(c: Pos2, r: f32, start: f32, sweep: f32) -> Vec<Pos2> {
    (0..=48).map(|i| c + egui::Vec2::angled(start + sweep * i as f32 / 48.0) * r).collect()
}

/// The round on/off button. `busy` turns its ring into a spinner.
fn power_button(ui: &mut Ui, p: &Pal, on: bool, busy: bool, attention: Option<Color32>) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(148.0, 148.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, on, "Sambungkan"));
    let t = ui.ctx().animate_bool_with_time(resp.id, on && !busy, 0.2);
    let color = attention.unwrap_or(p.accent);
    let fill = attention.unwrap_or(p.fill);
    let on_fill = if attention.is_some() && !ui.visuals().dark_mode { Color32::WHITE } else { p.on_accent };
    let c = rect.center();
    let painter = ui.painter();
    painter.circle_filled(c, 56.0, p.card.lerp_to_gamma(fill, t));
    if t < 1.0 {
        painter.circle_stroke(c, 56.0, Stroke::new(1.0, p.border));
    }
    let ring = if resp.hovered() { color.gamma_multiply(0.6) } else { p.track_off.lerp_to_gamma(color.gamma_multiply(0.45), t) };
    painter.circle_stroke(c, 68.0, Stroke::new(4.0, if busy { p.border } else { ring }));
    if busy {
        let time = ui.input(|i| i.time) as f32;
        painter.line(arc(c, 68.0, (time * 4.0) % TAU, PI * 0.6), Stroke::new(4.0, color));
        ui.ctx().request_repaint();
    }
    let glyph = Stroke::new(5.0, if busy { color } else { p.weak.lerp_to_gamma(on_fill, t) });
    painter.line(arc(c, 20.0, -FRAC_PI_2 + 0.65, TAU - 1.3), glyph);
    painter.line_segment([c - vec2(0.0, 25.0), c - vec2(0.0, 5.0)], glyph);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn icon_home(ui: &Ui, c: Pos2, color: Color32) {
    let s = Stroke::new(1.8, color);
    ui.painter().line(vec![c + vec2(-9.0, 0.0), c + vec2(0.0, -8.0), c + vec2(9.0, 0.0)], s);
    ui.painter().line(vec![c + vec2(-6.0, -1.5), c + vec2(-6.0, 7.5), c + vec2(6.0, 7.5), c + vec2(6.0, -1.5)], s);
}

/// Two PCs, one hop between them.
fn icon_jumper(ui: &Ui, c: Pos2, color: Color32) {
    let s = Stroke::new(1.8, color);
    ui.painter().circle_stroke(c + vec2(-7.0, 4.0), 3.0, s);
    ui.painter().circle_stroke(c + vec2(7.0, 4.0), 3.0, s);
    ui.painter().line(arc(c + vec2(0.0, 1.0), 7.5, PI * 1.05, PI * 0.9), s);
}

fn icon_sliders(ui: &Ui, c: Pos2, color: Color32) {
    for (y, knob) in [(-6.0, 3.5), (0.0, -3.5), (6.0, 2.0)] {
        ui.painter().hline((c.x - 8.5)..=(c.x + 8.5), c.y + y, Stroke::new(1.8, color));
        ui.painter().circle_filled(c + vec2(knob, y), 2.8, color);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Backend, ClientConfig, Engine, LogBuffer};
    use std::sync::{Arc, Mutex, mpsc};

    fn app(rt: &tokio::runtime::Runtime, file: &str, link: &str) -> App {
        let engine = Arc::new(Mutex::new(Backend::new(Engine::new(rt.handle().clone()))));
        let path = std::env::temp_dir().join(format!("swingpro-compact-{}-{file}.toml", std::process::id()));
        let cfg = ClientConfig { link: link.into(), ..ClientConfig::default() };
        App::new(engine, cfg, path, LogBuffer::new(1), false, None, mpsc::channel().1, rt.handle().clone())
    }

    #[test]
    fn leaving_a_page_saves_or_opens_what_is_wrong() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut a = app(&rt, "nav", "bukan link");
        a.go(Page::Jumper, None, false);
        assert!(a.page == Page::Settings && a.topic == Some(Topic::Server) && a.notice.is_some());

        a.cfg.link.clear();
        a.rules_text = "10.0.0.0/99".into();
        a.go(Page::Home, None, false);
        assert!(a.page == Page::Settings && a.topic == Some(Topic::Split));

        a.rules_text = "*.go.id".into();
        a.go(Page::Home, None, false);
        assert!(a.page == Page::Home && a.topic.is_none() && a.notice.is_none());
        assert_eq!(ClientConfig::load(&a.cfg_path).unwrap().split_rules, ["*.go.id"]);
        let _ = std::fs::remove_file(&a.cfg_path);
    }
}
