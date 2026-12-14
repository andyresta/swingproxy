//! The "Monitor koneksi" window: apps biggest first (20 per page), and per
//! app the destinations it reaches, how much data and which way.
//!
//! Only fetched while the window is open (once a second), so it costs
//! nothing otherwise.

use crate::backend::Backend;
use crate::theme::Pal;
use crate::{human_bytes, human_duration};
use eframe::egui::{self, Align, Color32, Layout, Rect, RichText, Sense, Stroke, TextStyle, TextWrapMode, Ui, WidgetText, pos2, vec2};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_core::monitor::{AppRow, DestRow, Inlet, MonitorQuery, MonitorView, Proto, Route};
use swingproxy_core::probe::{self, ProbeResult, Verdict};

const PER_PAGE: usize = 20;
const REFRESH: Duration = Duration::from_secs(1);
const ROW_H: f32 = 28.0;
/// Width of the "Aksi" column (copy + check icons).
const ACTIONS_W: f32 = 70.0;
/// How long the copy icon shows a tick after copying.
const COPIED_FOR: Duration = Duration::from_millis(1500);

/// "Cek status" of a destination.
enum Check {
    Running(Instant),
    Done(ProbeResult, Instant),
}

type Checks = Arc<Mutex<HashMap<String, Check>>>;

#[derive(Default)]
pub struct MonitorWin {
    pub open: bool,
    /// The app whose details are shown (its group name).
    selected: Option<String>,
    page: usize,
    detail_page: usize,
    search: String,
    active_only: bool,
    view: Option<MonitorView>,
    fetched: Option<Instant>,
    rates: Rates,
    /// Results of "cek status", by destination.
    checks: Checks,
    /// The row just copied (shows a tick for a moment).
    copied: Option<(String, Instant)>,
    /// SwingPRO's local proxy while connected (checks go through it).
    proxy: Option<SocketAddr>,
    /// Names behind [`Route::Jumper`] (from the last view).
    jumpers: Vec<String>,
}

/// Bytes per second, from the totals of two views.
#[derive(Default)]
struct Rates {
    prev: HashMap<String, (Instant, u64)>,
    now: HashMap<String, f64>,
}

impl Rates {
    fn update(&mut self, key: String, total: u64) {
        let t = Instant::now();
        if let Some((pt, pv)) = self.prev.get(&key) {
            let dt = t.duration_since(*pt).as_secs_f64();
            if dt < 0.5 {
                return; // too close to measure; keep the last rate
            }
            self.now.insert(key.clone(), total.saturating_sub(*pv) as f64 / dt);
        }
        self.prev.insert(key, (t, total));
    }

    fn get(&self, key: &str) -> f64 {
        self.now.get(key).copied().unwrap_or(0.0)
    }
}

fn dest_key(d: &DestRow) -> String {
    format!("d|{}|{:?}|{:?}|{:?}", d.dest, d.proto, d.route, d.inlet)
}

fn route_label(route: Route, jumpers: &[String]) -> String {
    match route {
        Route::Vpn => "VPN".into(),
        Route::Split => "Split tunnel".into(),
        Route::Fallback => "Langsung (VPN putus)".into(),
        Route::Jumper(i) => format!("Jumper · {}", jumpers.get(i as usize).map(String::as_str).unwrap_or("?")),
    }
}

const JUMPER_COLOR: Color32 = Color32::from_rgb(0x8b, 0x5c, 0xf6);

/// "VPN", "Split tunnel", "VPN 70% · Split 30%", with "via proxy" if the app
/// used the local proxy itself.
fn routes_summary(a: &AppRow) -> String {
    let all = a.vpn + a.split + a.fallback + a.jumper;
    let total = all.max(1) as f64;
    let parts: Vec<(&str, u64)> = [("VPN", a.vpn), ("Jumper", a.jumper), ("Split", a.split), ("Langsung", a.fallback)]
        .into_iter()
        .filter(|(_, b)| *b > 0)
        .collect();
    let mut s = match parts.as_slice() {
        [] => "—".to_string(),
        [(_, _)] if a.split > 0 => "Split tunnel".into(),
        [(name, _)] => name.to_string(),
        many => many.iter().map(|(n, b)| format!("{n} {:.0}%", *b as f64 * 100.0 / total)).collect::<Vec<_>>().join(" · "),
    };
    if a.via_proxy > 0 {
        s.push_str(if a.via_proxy == all { " · via proxy" } else { " · sebagian via proxy" });
    }
    s
}

fn route_color(p: &Pal, a: &AppRow) -> Color32 {
    if a.fallback > 0 {
        p.warn
    } else if a.split > 0 && a.vpn == 0 && a.jumper == 0 {
        Color32::from_rgb(0x10, 0xa3, 0x7f)
    } else if a.jumper > 0 && a.vpn == 0 {
        JUMPER_COLOR
    } else {
        p.text
    }
}

fn rate_text(r: f64) -> String {
    if r < 1.0 { "—".into() } else { format!("{}/s", human_bytes(r)) }
}

/// One table row: fixed-width cells (`None` = takes the rest), clickable if asked.
fn row(ui: &mut Ui, p: &Pal, widths: &[Option<f32>], cells: Vec<(RichText, Align)>, clickable: bool, stripe: bool) -> egui::Response {
    let w = ui.available_width();
    let sense = if clickable { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(vec2(w, ROW_H), sense);
    let painter = ui.painter_at(rect);
    if clickable && resp.hovered() {
        painter.rect_filled(rect, 6.0, p.accent.gamma_multiply(0.14));
    } else if stripe {
        painter.rect_filled(rect, 6.0, p.field);
    }
    let fixed: f32 = widths.iter().flatten().sum();
    let flex = (w - 12.0 - fixed).max(60.0);
    let mut x = rect.left() + 6.0;
    for (cw, (text, align)) in widths.iter().zip(cells) {
        let cw = cw.unwrap_or(flex);
        let inner = cw - 10.0;
        let galley = WidgetText::from(text).into_galley(ui, Some(TextWrapMode::Truncate), inner, TextStyle::Body);
        let y = rect.center().y - galley.size().y / 2.0;
        let gx = if align == Align::Max { x + inner - galley.size().x } else { x };
        painter.galley(pos2(gx, y), galley, p.text);
        x += cw;
    }
    if clickable { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

fn header(ui: &mut Ui, p: &Pal, widths: &[Option<f32>], names: &[(&str, Align)]) {
    let cells = names.iter().map(|(n, a)| (RichText::new(*n).small().strong().color(p.weak), *a)).collect();
    row(ui, p, widths, cells, false, false);
    ui.separator();
}

/// "‹ Sebelumnya   Halaman 2 dari 5   Berikutnya ›"; returns the new page.
fn pager(ui: &mut Ui, p: &Pal, page: usize, items: usize) -> usize {
    let pages = items.div_ceil(PER_PAGE).max(1);
    let page = page.min(pages - 1);
    let mut new = page;
    ui.horizontal(|ui| {
        if ui.add_enabled(page > 0, egui::Button::new("‹ Sebelumnya")).clicked() {
            new = page - 1;
        }
        ui.label(RichText::new(format!("Halaman {} dari {pages}", page + 1)).color(p.weak));
        if ui.add_enabled(page + 1 < pages, egui::Button::new("Berikutnya ›")).clicked() {
            new = page + 1;
        }
    });
    new
}

impl MonitorWin {
    /// Draws the window if open (call every frame from the main window).
    /// `proxy`: the local proxy while connected (for "cek status").
    pub fn show(&mut self, ctx: &egui::Context, engine: &Mutex<Backend>, icon: Arc<egui::IconData>, proxy: Option<SocketAddr>) {
        if !self.open {
            return;
        }
        self.proxy = proxy;
        self.refresh(engine);
        let builder = egui::ViewportBuilder::default()
            .with_title("SwingPRO · Monitor koneksi")
            .with_inner_size([880.0, 620.0])
            .with_min_inner_size([620.0, 420.0])
            .with_icon(icon);
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("swingpro-monitor"), builder, |ui, _class| {
            if ui.ctx().input(|i| i.viewport().close_requested()) {
                self.open = false;
                return;
            }
            let p = crate::theme::current(ui.ctx());
            egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(18, 14)).show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                match self.selected.clone() {
                    None => self.apps(ui, &p),
                    Some(name) => self.detail(ui, &p, &name),
                }
            });
        });
        let running = self.checks.lock().unwrap().values().any(|c| matches!(c, Check::Running(_)));
        let copied = self.copied.as_ref().is_some_and(|(_, t)| t.elapsed() < COPIED_FOR);
        ctx.request_repaint_after(if running || copied { Duration::from_millis(100) } else { REFRESH });
    }

    fn refresh(&mut self, engine: &Mutex<Backend>) {
        let query = MonitorQuery { app: self.selected.clone() };
        let due = self.fetched.is_none_or(|t| t.elapsed() >= REFRESH);
        let stale = self.view.as_ref().is_some_and(|v| v.detail.as_ref().map(|d| &d.name) != query.app.as_ref());
        if !due && !stale {
            return;
        }
        let Some(v) = engine.lock().unwrap().monitor_view(query) else { return };
        if self.view.as_ref() != Some(&v) || due {
            for a in &v.apps {
                self.rates.update(format!("a|{}", a.name), a.total());
            }
            if let Some(d) = &v.detail {
                for r in &d.dests {
                    self.rates.update(dest_key(r), r.up + r.down);
                }
            }
        }
        self.view = Some(v);
        self.fetched = Some(Instant::now());
    }

    fn title(ui: &mut Ui, p: &Pal, title: &str, sub: String) {
        ui.label(RichText::new(title).size(20.0).strong());
        ui.label(RichText::new(sub).color(p.weak));
        ui.add_space(6.0);
    }

    fn apps(&mut self, ui: &mut Ui, p: &Pal) {
        let empty = MonitorView::default();
        let v = self.view.as_ref().unwrap_or(&empty);
        let since = v.since_secs.map(|s| format!("sejak {} lalu", human_duration(Duration::from_secs(s)))).unwrap_or_default();
        Self::title(ui, p, "Monitor koneksi", format!("Aplikasi diurutkan dari data terbesar · {since}"));

        ui.horizontal(|ui| {
            ui.label("Cari:");
            if ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("nama aplikasi").desired_width(220.0)).changed() {
                self.page = 0;
            }
            if ui.checkbox(&mut self.active_only, "Hanya yang sedang aktif").changed() {
                self.page = 0;
            }
        });
        ui.add_space(6.0);

        let q = self.search.trim().to_lowercase();
        let list: Vec<&AppRow> = v
            .apps
            .iter()
            .filter(|a| q.is_empty() || a.name.to_lowercase().contains(&q))
            .filter(|a| !self.active_only || a.active > 0)
            .collect();
        let total: u64 = v.apps.iter().map(AppRow::total).sum();

        let widths = [Some(36.0), None, Some(170.0), Some(90.0), Some(90.0), Some(90.0), Some(90.0), Some(78.0)];
        header(
            ui,
            p,
            &widths,
            &[
                ("#", Align::Min),
                ("Aplikasi / layanan", Align::Min),
                ("Jalur", Align::Min),
                ("Unduh", Align::Max),
                ("Unggah", Align::Max),
                ("Total", Align::Max),
                ("Kecepatan", Align::Max),
                ("Koneksi", Align::Max),
            ],
        );
        if list.is_empty() {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                let msg = if v.apps.is_empty() {
                    "Belum ada koneksi tercatat. Sambungkan SwingPRO lalu pakai internet seperti biasa."
                } else {
                    "Tidak ada aplikasi yang cocok."
                };
                ui.label(RichText::new(msg).color(p.weak));
            });
        }
        let page = self.page.min(list.len().saturating_sub(1) / PER_PAGE);
        let mut open = None;
        egui::ScrollArea::vertical().max_height(ui.available_height() - 70.0).auto_shrink([false, true]).show(ui, |ui| {
            for (i, a) in list.iter().enumerate().skip(page * PER_PAGE).take(PER_PAGE) {
                let rate = self.rates.get(&format!("a|{}", a.name));
                let cells = vec![
                    (RichText::new(format!("{}", i + 1)).color(p.weak), Align::Min),
                    (RichText::new(&a.name).strong(), Align::Min),
                    (RichText::new(routes_summary(a)).color(route_color(p, a)), Align::Min),
                    (RichText::new(human_bytes(a.down as f64)), Align::Max),
                    (RichText::new(human_bytes(a.up as f64)), Align::Max),
                    (RichText::new(human_bytes(a.total() as f64)).strong(), Align::Max),
                    (RichText::new(rate_text(rate)).color(if rate >= 1.0 { p.accent } else { p.weak }), Align::Max),
                    (RichText::new(format!("{} / {}", a.active, a.conns)).color(p.weak), Align::Max),
                ];
                if row(ui, p, &widths, cells, true, i % 2 == 1).on_hover_text("Klik untuk melihat tujuan aplikasi ini").clicked() {
                    open = Some(a.name.clone());
                }
            }
        });
        let shown = list.len();
        if let Some(name) = open {
            self.selected = Some(name);
            self.detail_page = 0;
            self.fetched = None; // fetch its details now
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            self.page = pager(ui, p, page, shown);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("{} aplikasi · total {}", v.apps.len(), human_bytes(total as f64))).color(p.weak));
            });
        });
        Self::footnote(ui, p);
    }

    fn detail(&mut self, ui: &mut Ui, p: &Pal, name: &str) {
        ui.horizontal(|ui| {
            if crate::widgets::back_button(ui, p).clicked() {
                self.selected = None;
                self.fetched = None;
            }
            ui.label(RichText::new("Semua aplikasi").color(p.weak));
        });
        let empty = MonitorView::default();
        // Taken out while drawing (the row actions need `self`), put back at the end.
        let taken = self.view.take();
        let v = taken.as_ref().unwrap_or(&empty);
        self.jumpers.clone_from(&v.jumpers);
        let app = v.apps.iter().find(|a| a.name == name);
        let detail = v.detail.as_ref().filter(|d| d.name == name);

        let sub = match app {
            Some(a) => format!(
                "Unduh {} · Unggah {} · {} koneksi aktif dari {} · {}",
                human_bytes(a.down as f64),
                human_bytes(a.up as f64),
                a.active,
                a.conns,
                routes_summary(a)
            ),
            None => "Tidak ada data lagi untuk aplikasi ini.".into(),
        };
        Self::title(ui, p, name, sub);
        if let Some(path) = detail.map(|d| d.path.as_str()).filter(|s| !s.is_empty()) {
            ui.label(RichText::new(path).small().color(p.weak));
            ui.add_space(4.0);
        }

        let widths = [None, Some(52.0), Some(150.0), Some(84.0), Some(84.0), Some(84.0), Some(66.0), Some(82.0), Some(ACTIONS_W)];
        header(
            ui,
            p,
            &widths,
            &[
                ("Tujuan (domain / IP : port)", Align::Min),
                ("Prot.", Align::Min),
                ("Jalur", Align::Min),
                ("Unduh", Align::Max),
                ("Unggah", Align::Max),
                ("Kecepatan", Align::Max),
                ("Koneksi", Align::Max),
                ("Terakhir", Align::Max),
                ("Aksi", Align::Max),
            ],
        );
        let rows: &[DestRow] = detail.map(|d| d.dests.as_slice()).unwrap_or_default();
        if detail.is_none() {
            ui.add_space(12.0);
            ui.label(RichText::new("Memuat…").color(p.weak));
        }
        let page = self.detail_page.min(rows.len().saturating_sub(1) / PER_PAGE);
        egui::ScrollArea::vertical().max_height(ui.available_height() - 70.0).auto_shrink([false, true]).show(ui, |ui| {
            for (i, d) in rows.iter().enumerate().skip(page * PER_PAGE).take(PER_PAGE) {
                let rate = self.rates.get(&dest_key(d));
                let way = way_text(d, &self.jumpers);
                let way_color = match d.route {
                    Route::Vpn => p.text,
                    Route::Split => Color32::from_rgb(0x10, 0xa3, 0x7f),
                    Route::Fallback => p.warn,
                    Route::Jumper(_) => JUMPER_COLOR,
                };
                let last = match d.idle_secs {
                    None => RichText::new("aktif").color(p.accent),
                    Some(s) => RichText::new(format!("{} lalu", ago(s))).color(p.weak),
                };
                let cells = vec![
                    (RichText::new(&d.dest).strong(), Align::Min),
                    (RichText::new(if d.proto == Proto::Tcp { "TCP" } else { "UDP" }).color(p.weak), Align::Min),
                    (RichText::new(way).color(way_color), Align::Min),
                    (RichText::new(human_bytes(d.down as f64)), Align::Max),
                    (RichText::new(human_bytes(d.up as f64)), Align::Max),
                    (RichText::new(rate_text(rate)).color(if rate >= 1.0 { p.accent } else { p.weak }), Align::Max),
                    (RichText::new(format!("{} / {}", d.active, d.conns)).color(p.weak), Align::Max),
                    (last, Align::Max),
                    (RichText::new(""), Align::Max),
                ];
                let rect = row(ui, p, &widths, cells, false, i % 2 == 1).rect;
                self.actions(ui, p, name, d, rect);
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            self.detail_page = pager(ui, p, page, rows.len());
            if let Some(d) = detail
                && d.total_dests > d.dests.len()
            {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(format!("{} tujuan terbesar dari {}", d.dests.len(), d.total_dests)).color(p.weak));
                });
            }
        });
        Self::footnote(ui, p);
        self.view = taken;
    }

    /// The copy and check icons at the end of a destination row.
    fn actions(&mut self, ui: &mut Ui, p: &Pal, app: &str, d: &DestRow, row: Rect) {
        let key = check_key(d);
        let y = row.center().y;
        let right = row.right() - 6.0 - 10.0;
        let copy_r = Rect::from_center_size(pos2(right - 42.0, y), vec2(24.0, 24.0));
        let check_r = Rect::from_center_size(pos2(right - 12.0, y), vec2(24.0, 24.0));

        // Copy the record.
        let resp = ui.interact(copy_r, ui.scope_id().with(("monitor-copy", app, &key)), Sense::click());
        let just = self.copied.as_ref().is_some_and(|(k, t)| *k == key && t.elapsed() < COPIED_FOR);
        if resp.hovered() {
            ui.painter().rect_filled(copy_r, 6.0, p.border);
        }
        if just {
            draw_tick(ui, copy_r, p.accent);
        } else {
            draw_copy(ui, copy_r, p.text);
        }
        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(if just { "Tersalin" } else { "Salin record ini" });
        if resp.clicked() {
            let status = match self.checks.lock().unwrap().get(&key) {
                Some(Check::Done(r, t)) => format!("{} (dicek {} lalu)", r.line(), ago(t.elapsed().as_secs())),
                Some(Check::Running(_)) => "sedang dicek".into(),
                None => "belum dicek".into(),
            };
            ui.ctx().copy_text(record_text(app, d, &way_text(d, &self.jumpers), &status));
            self.copied = Some((key.clone(), Instant::now()));
        }

        // Check whether it answers.
        let target = check_target(d);
        let resp = ui.interact(check_r, ui.scope_id().with(("monitor-check", app, &key)), Sense::click());
        if resp.hovered() && target.is_some() {
            ui.painter().rect_filled(check_r, 6.0, p.border);
        }
        let state = match self.checks.lock().unwrap().get(&key) {
            Some(Check::Running(t)) => Some(Err(*t)),
            Some(Check::Done(r, t)) => Some(Ok((r.clone(), *t))),
            None => None,
        };
        let tip = match (&target, &state, self.proxy) {
            (None, _, _) => "Cek status hanya untuk TCP, dan UDP port 443 (dicek lewat HTTPS)".to_string(),
            (_, Some(Err(_)), _) => "Sedang mengecek…".into(),
            (_, Some(Ok((r, t))), _) => format!("{}\nDicek {} lalu · klik untuk cek lagi", r.line(), ago(t.elapsed().as_secs())),
            (_, None, None) => "Sambungkan SwingPRO dulu untuk mengecek".into(),
            (_, None, Some(_)) => "Cek status: apakah tujuan ini menjawab (lewat jalur yang sama)".into(),
        };
        match &state {
            Some(Err(started)) => draw_spinner(ui, check_r, p.accent, started.elapsed().as_secs_f32()),
            Some(Ok((r, _))) => draw_verdict(ui, check_r, &r.verdict, p),
            None => draw_pulse(ui, check_r, if target.is_some() && self.proxy.is_some() { p.text } else { p.weak }),
        }
        let resp = resp.on_hover_text(tip);
        let can = target.is_some() && self.proxy.is_some() && !matches!(state, Some(Err(_)));
        if can {
            let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
            if resp.clicked()
                && let (Some(proxy), Some(target)) = (self.proxy, target)
            {
                self.checks.lock().unwrap().insert(key.clone(), Check::Running(Instant::now()));
                let (checks, ctx, udp) = (self.checks.clone(), ui.ctx().clone(), d.proto == Proto::Udp);
                probe::check_in_background(proxy, target, move |mut r| {
                    if udp {
                        r.summary = format!("lewat HTTPS (TCP): {}", r.summary);
                    }
                    checks.lock().unwrap().insert(key, Check::Done(r, Instant::now()));
                    ctx.request_repaint();
                });
            }
        }
    }

    fn footnote(ui: &mut Ui, p: &Pal) {
        ui.add_space(2.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Data hanya di memori dan dimulai ulang tiap kali tersambung. Aturan split tunnel berupa IP/rentang IP \
                     dilewatkan langsung oleh sistem, jadi tidak tercatat di sini.",
                )
                .small()
                .color(p.weak),
            )
            .wrap(),
        );
    }
}

fn check_key(d: &DestRow) -> String {
    format!("{}|{:?}", d.dest, d.proto)
}

/// What "cek status" connects to: the destination itself (TCP), or for UDP
/// port 443 (QUIC) the same host over HTTPS. Other UDP cannot be checked.
fn check_target(d: &DestRow) -> Option<String> {
    match d.proto {
        Proto::Tcp => Some(d.dest.clone()),
        Proto::Udp if d.dest.ends_with(":443") => Some(d.dest.clone()),
        Proto::Udp => None,
    }
}

/// The record put on the clipboard.
/// "VPN", "Jumper · PC-RUMAH · via proxy", …
fn way_text(d: &DestRow, jumpers: &[String]) -> String {
    let mut way = route_label(d.route, jumpers);
    if d.inlet == Inlet::Proxy {
        way.push_str(" · via proxy");
    }
    way
}

fn record_text(app: &str, d: &DestRow, way: &str, status: &str) -> String {
    let proto = if d.proto == Proto::Tcp { "TCP" } else { "UDP" };
    let last = match d.idle_secs {
        None => "aktif".to_string(),
        Some(s) => format!("{} lalu", ago(s)),
    };
    format!(
        "Aplikasi : {app}\nTujuan   : {} ({proto})\nJalur    : {way}\nUnduh    : {}\nUnggah   : {}\nKoneksi  : {} aktif dari {}\nTerakhir : {last}\nStatus   : {status}",
        d.dest,
        human_bytes(d.down as f64),
        human_bytes(d.up as f64),
        d.active,
        d.conns,
    )
}

// Icons, drawn (no icon font needed).

fn draw_copy(ui: &Ui, r: Rect, c: Color32) {
    let s = Stroke::new(1.5, c);
    let back = Rect::from_min_size(r.center() + vec2(-6.0, -7.0), vec2(9.0, 11.0));
    let front = back.translate(vec2(3.5, 3.5));
    let painter = ui.painter();
    painter.rect_stroke(back, 2.0, s, egui::StrokeKind::Middle);
    painter.rect_filled(front, 2.0, ui.visuals().window_fill);
    painter.rect_stroke(front, 2.0, s, egui::StrokeKind::Middle);
}

fn draw_tick(ui: &Ui, r: Rect, c: Color32) {
    let k = r.center();
    ui.painter().line(vec![k + vec2(-5.0, 0.5), k + vec2(-1.5, 4.0), k + vec2(5.5, -4.0)], Stroke::new(2.0, c));
}

/// Idle check icon: a heartbeat line.
fn draw_pulse(ui: &Ui, r: Rect, c: Color32) {
    let k = r.center();
    let pts = [(-7.0, 0.0), (-3.5, 0.0), (-1.5, -5.0), (1.5, 5.0), (3.5, 0.0), (7.0, 0.0)];
    ui.painter().line(pts.iter().map(|(x, y)| k + vec2(*x, *y)).collect(), Stroke::new(1.6, c));
}

fn draw_spinner(ui: &Ui, r: Rect, c: Color32, t: f32) {
    let k = r.center();
    let start = t * 6.0;
    let pts = (0..=20).map(|i| {
        let a = start + std::f32::consts::PI * 1.4 * i as f32 / 20.0;
        k + vec2(a.cos(), a.sin()) * 6.5
    });
    ui.painter().line(pts.collect(), Stroke::new(2.0, c));
}

fn draw_verdict(ui: &Ui, r: Rect, v: &Verdict, p: &Pal) {
    let k = r.center();
    let green = Color32::from_rgb(0x10, 0xa3, 0x7f);
    let painter = ui.painter();
    let w = Stroke::new(2.0, Color32::WHITE);
    match v {
        Verdict::Ok => {
            painter.circle_filled(k, 8.5, green);
            painter.line(vec![k + vec2(-4.0, 0.5), k + vec2(-1.0, 3.5), k + vec2(4.5, -3.0)], w);
        }
        Verdict::Warn => {
            painter.circle_filled(k, 8.5, p.warn);
            painter.line_segment([k + vec2(0.0, -4.5), k + vec2(0.0, 1.0)], w);
            painter.circle_filled(k + vec2(0.0, 4.0), 1.2, Color32::WHITE);
        }
        Verdict::Failed => {
            painter.circle_filled(k, 8.5, p.err);
            painter.line_segment([k + vec2(-3.5, -3.5), k + vec2(3.5, 3.5)], w);
            painter.line_segment([k + vec2(3.5, -3.5), k + vec2(-3.5, 3.5)], w);
        }
    }
}

fn ago(s: u64) -> String {
    match s {
        0..=59 => format!("{s} dtk"),
        60..=3599 => format!("{} mnt", s / 60),
        _ => format!("{} jam", s / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(vpn: u64, split: u64, fallback: u64, via_proxy: u64) -> AppRow {
        AppRow { name: "x".into(), down: vpn + split + fallback, vpn, split, fallback, via_proxy, ..AppRow::default() }
    }

    #[test]
    fn route_summaries() {
        assert_eq!(routes_summary(&app(100, 0, 0, 0)), "VPN");
        assert_eq!(routes_summary(&app(0, 50, 0, 0)), "Split tunnel");
        assert_eq!(routes_summary(&app(70, 30, 0, 0)), "VPN 70% · Split 30%");
        assert_eq!(routes_summary(&app(100, 0, 0, 100)), "VPN · via proxy");
        assert_eq!(routes_summary(&app(0, 0, 0, 0)), "—");
        let j = AppRow { jumper: 60, ..app(40, 0, 0, 0) };
        assert_eq!(routes_summary(&j), "VPN 40% · Jumper 60%");
    }

    #[test]
    fn record_and_check_target() {
        let d = DestRow {
            dest: "api.telegram.org:443".into(),
            proto: Proto::Tcp,
            route: Route::Vpn,
            inlet: Inlet::Tun,
            up: 1024,
            down: 2048,
            active: 4,
            conns: 4,
            idle_secs: None,
        };
        let t = record_text("bun.exe", &d, &way_text(&d, &[]), "HTTP 200 OK · 120 ms");
        let j = DestRow { route: Route::Jumper(1), ..d.clone() };
        assert_eq!(way_text(&j, &["A".into(), "PC-RUMAH".into()]), "Jumper · PC-RUMAH");
        assert!(t.contains("Tujuan   : api.telegram.org:443 (TCP)"), "{t}");
        assert!(t.contains("Jalur    : VPN\n"), "{t}");
        assert!(t.ends_with("Status   : HTTP 200 OK · 120 ms"), "{t}");
        assert_eq!(check_target(&d).as_deref(), Some("api.telegram.org:443"));
        let quic = DestRow { proto: Proto::Udp, ..d.clone() };
        assert!(check_target(&quic).is_some());
        let dns = DestRow { proto: Proto::Udp, dest: "8.8.8.8:53".into(), ..d };
        assert!(check_target(&dns).is_none());
    }

    #[test]
    fn ago_is_short() {
        assert_eq!(ago(5), "5 dtk");
        assert_eq!(ago(125), "2 mnt");
        assert_eq!(ago(7300), "2 jam");
    }
}
