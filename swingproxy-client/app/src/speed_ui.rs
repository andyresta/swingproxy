//! Settings → Speed test: the PC, the VPN server and the internet in a row,
//! with the speed and ping of each link (see `swingproxy_core::speedtest`).

use crate::theme::Pal;
use eframe::egui::{self, Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, Ui, pos2, vec2};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use swingproxy_core::speedtest::{self, Report};

pub struct SpeedTest {
    rt: tokio::runtime::Handle,
    report: Arc<Mutex<Report>>,
    /// The last run included "without VPN".
    with_direct: bool,
}

impl SpeedTest {
    pub fn new(rt: tokio::runtime::Handle) -> SpeedTest {
        SpeedTest { rt, report: Arc::default(), with_direct: false }
    }

    fn start(&mut self, ctx: &egui::Context, proxy: SocketAddr, with_direct: bool) {
        if self.report.lock().unwrap().running {
            return;
        }
        self.with_direct = with_direct;
        // Shown at once, before the task gets going.
        *self.report.lock().unwrap() = Report { running: true, step: "Memulai".into(), ..Default::default() };
        self.rt.spawn(speedtest::run(proxy, with_direct, self.report.clone()));
        // Repaint while it runs: the numbers and the moving line.
        let (report, ctx) = (self.report.clone(), ctx.clone());
        self.rt.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                ctx.request_repaint();
                if !report.lock().unwrap().running {
                    break;
                }
            }
        });
    }

    /// The whole section. `proxy`: the session's local proxy, while connected.
    pub fn ui(&mut self, ui: &mut Ui, p: &Pal, proxy: Option<SocketAddr>, via_server: bool) {
        let r = self.report.lock().unwrap().clone();
        let ready = proxy.filter(|_| via_server);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Speed test").strong());
                let sub = if r.running {
                    format!("{}…", r.step)
                } else if let Some(t) = r.finished {
                    format!("Dites {} lalu · memakai sekitar 40 MB data", ago(t.elapsed()))
                } else {
                    "Memakai sekitar 40 MB data".into()
                };
                ui.label(RichText::new(sub).small().color(p.weak));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = if r.running { "Mengukur…" } else { "Mulai tes" };
                if ui.add_enabled(ready.is_some() && !r.running, egui::Button::new(label)).clicked()
                    && let Some(proxy) = ready
                {
                    self.start(ui.ctx(), proxy, false);
                }
            });
        });
        ui.add_space(10.0);
        diagram(ui, p, &r);
        ui.add_space(8.0);

        if proxy.is_none() {
            note(ui, p, "Sambungkan VPN dulu: tes berjalan lewat koneksi yang sedang dipakai.", p.weak);
            return;
        }
        if !via_server {
            note(ui, p, "Speed test hanya untuk jalur VPN (server), bukan Jumper.", p.weak);
            return;
        }
        if r.finished.is_none() && !r.running {
            note(ui, p, "Klik Mulai tes. Kecepatan tiap sambungan muncul di garisnya; yang paling lambat diberi warna kuning.", p.weak);
            return;
        }

        // Totals.
        ui.horizontal_wrapped(|ui| {
            stat(ui, p, "Total ke internet", r.total.down_mbps.map(mbps_text));
            stat(ui, p, "Ping total", r.total.ping_ms.map(ms_text));
            if self.with_direct || !r.direct.is_empty() {
                stat(ui, p, "Tanpa VPN", r.direct.down_mbps.map(mbps_text));
            }
        });
        ui.add_space(6.0);
        for (what, leg) in [("PC ke server", &r.pc_server), ("Server ke internet", &r.server_net), ("Lewat VPN", &r.total), ("Tanpa VPN", &r.direct)] {
            if let Some(e) = &leg.error {
                note(ui, p, &format!("{what}: {e}"), p.err);
            }
        }
        if !r.running && r.finished.is_some() {
            if let Some(text) = verdict(&r) {
                note(ui, p, &text, p.text);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(ready.is_some(), egui::Button::new("Bandingkan tanpa VPN")).clicked()
                    && let Some(proxy) = ready
                {
                    self.start(ui.ctx(), proxy, true);
                }
            });
            note(ui, p, "Bandingkan tanpa VPN: tes yang sama ditambah unduhan ±25 MB lewat jaringan biasa (tidak lewat VPN).", p.weak);
        }
    }
}

/// One sentence: where it is slow.
fn verdict(r: &Report) -> Option<String> {
    let text = match r.bottleneck()? {
        "pc_server" => "Yang paling lambat: jaringan PC ke server (Wi-Fi atau ISP Anda), bukan VPS-nya.",
        _ => "Yang paling lambat: koneksi internet VPS. Jaringan PC ke server masih lebih cepat.",
    };
    Some(text.to_string())
}

fn note(ui: &mut Ui, _p: &Pal, text: &str, color: Color32) {
    ui.add(egui::Label::new(RichText::new(text).small().color(color)).wrap());
}

fn stat(ui: &mut Ui, p: &Pal, name: &str, value: Option<String>) {
    egui::Frame::new().fill(p.field).corner_radius(egui::CornerRadius::same(8)).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(name).small().color(p.weak));
            ui.label(RichText::new(value.unwrap_or_else(|| "—".into())).size(16.0).strong());
        });
    });
}

fn mbps_text(v: f64) -> String {
    if v >= 100.0 { format!("{v:.0} Mbps") } else { format!("{v:.1} Mbps") }
}

fn ms_text(v: f64) -> String {
    format!("{v:.0} ms")
}

fn ago(d: Duration) -> String {
    match d.as_secs() {
        0..60 => "baru saja".into(),
        s @ 60..3600 => format!("{} mnt", s / 60),
        s => format!("{} jam", s / 3600),
    }
}

// ------------------------------------------------------------------ picture

const NODE: f32 = 46.0;

fn diagram(ui: &mut Ui, p: &Pal, r: &Report) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(w, 124.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let y = rect.top() + 40.0;
    let xs = [rect.left() + NODE * 0.5 + 6.0, rect.center().x, rect.right() - NODE * 0.5 - 6.0];
    let slow = if r.running { None } else { r.bottleneck() };
    let t = ui.input(|i| i.time) as f32;

    // Links first, nodes on top.
    let whole = r.step.starts_with("PC ke internet");
    let links = [
        (&r.pc_server, "pc_server", whole || r.step.ends_with("server")),
        (&r.server_net, "server_net", whole || r.step.starts_with("Server ke")),
    ];
    for (i, (leg, key, active)) in links.into_iter().enumerate() {
        let (a, b) = (xs[i] + NODE * 0.5 + 4.0, xs[i + 1] - NODE * 0.5 - 4.0);
        let color = if slow == Some(key) {
            p.warn
        } else if leg.down_mbps.is_some() {
            p.accent
        } else if leg.error.is_some() {
            p.err
        } else {
            p.border
        };
        dashed(&painter, pos2(a, y), pos2(b, y), Stroke::new(2.0, color), if active { t * 30.0 } else { 0.0 });
        let mid = (a + b) / 2.0;
        // Speeds above the line, ping below.
        let mut speed = Vec::new();
        if let Some(d) = leg.down_mbps {
            speed.push((true, mbps_text(d)));
        }
        if let Some(u) = leg.up_mbps {
            speed.push((false, mbps_text(u)));
        }
        arrows_text(&painter, pos2(mid, y - 14.0), &speed, p.text, b - a);
        let below = match (leg.ping_ms, &leg.error, active) {
            (Some(ms), _, _) => Some(format!("ping {}", ms_text(ms))),
            (None, _, true) => Some("mengukur…".into()),
            (None, Some(_), _) => Some("gagal".into()),
            _ => None,
        };
        if let Some(text) = below {
            pill(&painter, pos2(mid, y + 16.0), &text, if slow == Some(key) { p.warn } else { p.weak }, p);
        }
    }
    let labels = [("PC ini", ""), ("Server VPN", ""), ("Internet", "Cloudflare")];
    for (i, x) in xs.into_iter().enumerate() {
        let c = pos2(x, y);
        let box_ = Rect::from_center_size(c, vec2(NODE, NODE));
        let fill = if i == 1 { p.fill.gamma_multiply(0.18) } else { p.field };
        painter.rect_filled(box_, 12.0, fill);
        painter.rect_stroke(box_, 12.0, Stroke::new(1.0, p.border), egui::StrokeKind::Inside);
        let ink = if i == 1 { p.accent } else { p.text };
        match i {
            0 => icon_pc(&painter, c, ink),
            1 => icon_server(&painter, c, ink),
            _ => icon_globe(&painter, c, ink),
        }
        painter.text(pos2(x, y + NODE * 0.5 + 12.0), Align2::CENTER_CENTER, labels[i].0, FontId::proportional(12.5), p.text);
        if !labels[i].1.is_empty() {
            painter.text(pos2(x, y + NODE * 0.5 + 27.0), Align2::CENTER_CENTER, labels[i].1, FontId::proportional(11.0), p.weak);
        }
    }
}

fn dashed(painter: &egui::Painter, a: Pos2, b: Pos2, stroke: Stroke, offset: f32) {
    let (dash, gap) = (6.0, 4.0);
    let len = b.x - a.x;
    let mut x = -(offset % (dash + gap));
    while x < len {
        let s = x.max(0.0);
        let e = (x + dash).min(len);
        if e > s {
            painter.line_segment([pos2(a.x + s, a.y), pos2(a.x + e, a.y)], stroke);
        }
        x += dash + gap;
    }
}

/// "▼ 42 Mbps  ▲ 18 Mbps" centred on `at`, with drawn arrows; on two lines
/// when one does not fit in `max_w` (the compact window).
fn arrows_text(painter: &egui::Painter, at: Pos2, parts: &[(bool, String)], color: Color32, max_w: f32) {
    if parts.is_empty() {
        return;
    }
    let font = FontId::proportional(12.5);
    let galleys: Vec<_> = parts.iter().map(|(_, t)| painter.layout_no_wrap(t.clone(), font.clone(), color)).collect();
    let (arrow, space) = (9.0, 10.0);
    let total: f32 = galleys.iter().map(|g| arrow + 3.0 + g.size().x).sum::<f32>() + space * (parts.len() as f32 - 1.0);
    if total > max_w && parts.len() > 1 {
        for (i, part) in parts.iter().enumerate() {
            arrows_text(painter, pos2(at.x, at.y - 13.0 + 14.0 * i as f32 - 1.0), std::slice::from_ref(part), color, f32::INFINITY);
        }
        return;
    }
    let mut x = at.x - total / 2.0;
    for ((down, _), g) in parts.iter().zip(galleys) {
        let cy = at.y;
        let pts = if *down {
            vec![pos2(x, cy - 3.0), pos2(x + arrow, cy - 3.0), pos2(x + arrow / 2.0, cy + 4.0)]
        } else {
            vec![pos2(x, cy + 4.0), pos2(x + arrow, cy + 4.0), pos2(x + arrow / 2.0, cy - 3.0)]
        };
        painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        x += arrow + 3.0;
        let h = g.size().y;
        let w = g.size().x;
        painter.galley(pos2(x, cy - h / 2.0), g, color);
        x += w + space;
    }
}

fn pill(painter: &egui::Painter, at: Pos2, text: &str, color: Color32, p: &Pal) {
    let g = painter.layout_no_wrap(text.to_string(), FontId::proportional(11.0), color);
    let r = Rect::from_center_size(at, g.size() + vec2(14.0, 6.0));
    painter.rect_filled(r, r.height() / 2.0, if color == p.warn { p.warn.gamma_multiply(0.15) } else { p.field });
    painter.galley(r.center() - g.size() / 2.0, g, color);
}

fn icon_pc(painter: &egui::Painter, c: Pos2, ink: Color32) {
    let s = Stroke::new(1.6, ink);
    let screen = Rect::from_center_size(c + vec2(0.0, -3.0), vec2(22.0, 15.0));
    painter.rect_stroke(screen, 2.0, s, egui::StrokeKind::Middle);
    painter.line_segment([pos2(c.x, screen.bottom()), pos2(c.x, screen.bottom() + 4.0)], s);
    painter.line_segment([pos2(c.x - 6.0, screen.bottom() + 5.0), pos2(c.x + 6.0, screen.bottom() + 5.0)], s);
}

fn icon_server(painter: &egui::Painter, c: Pos2, ink: Color32) {
    let s = Stroke::new(1.6, ink);
    for dy in [-6.0, 6.0] {
        let r = Rect::from_center_size(c + vec2(0.0, dy), vec2(22.0, 9.0));
        painter.rect_stroke(r, 2.0, s, egui::StrokeKind::Middle);
        painter.circle_filled(pos2(r.left() + 4.5, r.center().y), 1.4, ink);
    }
}

fn icon_globe(painter: &egui::Painter, c: Pos2, ink: Color32) {
    let s = Stroke::new(1.6, ink);
    painter.circle_stroke(c, 11.0, s);
    painter.line_segment([pos2(c.x - 11.0, c.y), pos2(c.x + 11.0, c.y)], s);
    let pts: Vec<Pos2> = (0..=24)
        .map(|i| {
            let a = std::f32::consts::PI * (i as f32 / 24.0 - 0.5);
            pos2(c.x + 4.5 * a.cos(), c.y + 11.0 * a.sin())
        })
        .collect();
    painter.add(egui::Shape::line(pts.clone(), s));
    painter.add(egui::Shape::line(pts.iter().map(|q| pos2(2.0 * c.x - q.x, q.y)).collect(), s));
}

#[cfg(test)]
mod tests {
    use super::*;
    use swingproxy_core::speedtest::Leg;

    #[test]
    fn texts() {
        assert_eq!(mbps_text(41.96), "42.0 Mbps");
        assert_eq!(mbps_text(850.4), "850 Mbps");
        assert_eq!(ms_text(38.4), "38 ms");
        assert_eq!(ago(Duration::from_secs(5)), "baru saja");
        assert_eq!(ago(Duration::from_secs(150)), "2 mnt");
        let mut r = Report::default();
        assert!(verdict(&r).is_none());
        r.pc_server = Leg { down_mbps: Some(40.0), ..Default::default() };
        r.server_net = Leg { down_mbps: Some(800.0), ..Default::default() };
        assert!(verdict(&r).unwrap().contains("PC ke server"));
        r.pc_server.down_mbps = Some(900.0);
        assert!(verdict(&r).unwrap().contains("VPS"));
    }
}
