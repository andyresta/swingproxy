//! Settings for jumpers: the route (VPN / Jumper / Mix), the list of
//! jumpers with their live state, and "this PC is a jumper".
//!
//! While connected the engine checks the jumpers and the list shows its
//! view; while not connected the list checks them itself every few seconds,
//! so it is live either way.

use crate::theme::Pal;
use crate::widgets;
use eframe::egui::{self, Color32, RichText, Ui};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_core::direct::{DirectNet, PhysIface};
use swingproxy_core::jumper::cloud::{self, PairCode};
use swingproxy_core::jumper::node::{Node, NodeOptions};
use swingproxy_core::jumper::pool::{CHECK_EVERY, JumperStatus};
use swingproxy_core::jumper::discover::Found;
use swingproxy_core::jumper::{self, Checked, JumperEntry, PORT, Target};
use swingproxy_core::{ClientConfig, RouteMode};

const JUMPER_COLOR: Color32 = Color32::from_rgb(0x8b, 0x5c, 0xf6);

/// Answer of a check still to come.
type Pending = Arc<Mutex<Option<Result<Checked, String>>>>;
/// Answer of a search on this PC's network.
type Searched = Result<Vec<Found>, String>;
/// Answer of pairing with a Jumper Cloud still to come.
type Pairing = Arc<Mutex<Option<Result<JumperEntry, String>>>>;

/// Result of a check made by the settings page.
#[derive(Clone)]
enum Seen {
    Alive { name: String, millis: u64 },
    Down(String),
}

pub struct JumperUi {
    rt: tokio::runtime::Handle,
    input: String,
    /// Adding (the + button) in progress: the address and the answer to come.
    adding: Option<(String, Pending)>,
    add_msg: Option<(bool, String)>,
    /// Search on this PC's network: running, and the last answer.
    searching: Option<Arc<Mutex<Option<Searched>>>>,
    found: Option<Searched>,
    /// Checks made while not connected, by address.
    seen: Arc<Mutex<HashMap<String, Seen>>>,
    checking: Arc<AtomicBool>,
    last_round: Option<Instant>,
    /// This PC as a jumper.
    node: Option<Node>,
    node_err: Option<(NodeOptions, String)>,
    /// This PC's address on its network (looked up in the background: slow on Windows).
    my_ip: Arc<Mutex<Option<String>>>,
    my_ip_at: Option<Instant>,
    /// Adding a Jumper Cloud (with a code) instead of a local one.
    add_cloud: bool,
    pairing: Option<Pairing>,
}

impl JumperUi {
    pub fn new(rt: tokio::runtime::Handle) -> JumperUi {
        JumperUi {
            rt,
            input: String::new(),
            adding: None,
            add_msg: None,
            searching: None,
            found: None,
            seen: Arc::default(),
            checking: Arc::default(),
            last_round: None,
            node: None,
            node_err: None,
            my_ip: Arc::default(),
            my_ip_at: None,
            add_cloud: false,
            pairing: None,
        }
    }

    /// The sockets for checks: around SwingPRO's own TUN if it is up.
    fn direct() -> DirectNet {
        PhysIface::detect().map(DirectNet::bound).unwrap_or_default()
    }

    // ------------------------------------------------------------ this PC as a jumper

    /// Starts / stops the jumper of this PC to match the settings. Every frame.
    pub fn sync_node(&mut self, cfg: &ClientConfig, dir: &Path) {
        // Local network only; the internet goes through Jumper Cloud (paired PCs).
        let want = cfg.jumper_node.then_some(NodeOptions {
            allow_internet: false,
            // Like the jumper PC itself: its own network included.
            allow_lan: true,
        });
        match want {
            None => {
                self.node = None;
                self.node_err = None;
            }
            Some(o) if self.node.as_ref().is_some_and(|n| n.options() == o) => {}
            Some(o) if self.node_err.as_ref().is_some_and(|(failed, _)| *failed == o) => {}
            Some(o) => {
                self.node = None; // other options: restart
                match Node::start(&self.rt, o, dir) {
                    Ok(n) => {
                        self.node = Some(n);
                        self.node_err = None;
                    }
                    Err(e) => {
                        tracing::warn!("jumper tidak bisa diaktifkan: {e}");
                        self.node_err = Some((o, e.to_string()));
                    }
                }
            }
        }
        if let Some(n) = &self.node {
            // An empty or bad link shows as the reason it is not online.
            n.set_cloud(cfg.jumper_node_cloud.then_some(cfg.link.trim()));
        }
    }

    /// Keeps the jumper's way out like this PC's own apps: through this PC's
    /// SwingPRO (its VPN, split tunnel, ...) while connected via the VPN,
    /// otherwise (not connected, or on the normal network because the VPN
    /// failed, or itself using jumpers) straight out of this PC's network.
    pub fn sync_via(&self, cfg: &ClientConfig, on_vpn: bool) {
        let Some(n) = &self.node else { return };
        let proxy = on_vpn.then(|| cfg.listen.parse::<std::net::SocketAddr>().ok()).flatten();
        let avoid = cfg.jumpers.iter().filter_map(|j| Target::parse(&j.addr).ok()?.host.parse().ok()).collect();
        n.set_via(proxy, avoid);
    }

    /// Home page line while this PC lends its connection.
    pub fn node_line(&self) -> Option<String> {
        self.node.as_ref().map(|n| {
            let v = n.view();
            match v.clients {
                0 => "Aktif, belum ada PC".to_string(),
                c => format!("{c} PC memakai PC ini"),
            }
        })
    }

    fn this_ip(&mut self, ctx: &egui::Context) -> Option<String> {
        if self.my_ip_at.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
            self.my_ip_at = Some(Instant::now());
            let (out, ctx) = (self.my_ip.clone(), ctx.clone());
            self.rt.spawn_blocking(move || {
                *out.lock().unwrap() = PhysIface::detect().and_then(|i| i.ipv4).map(|ip| ip.to_string());
                ctx.request_repaint();
            });
        }
        self.my_ip.lock().unwrap().clone()
    }

    /// Returns true when the settings changed (to be saved).
    /// `reconnect`: turned on while the VPN is connected; PCs on other
    /// subnets can use it after reconnecting.
    pub fn node_section(&mut self, ui: &mut Ui, p: &Pal, cfg: &mut ClientConfig, reconnect: bool) -> bool {
        let mut changed = false;
        widgets::section_title(ui, p, "Jadikan jumper");
        widgets::card(ui, p, |ui| {
            changed |= widgets::switch_row(
                ui,
                p,
                &mut cfg.jumper_node,
                "Jadikan PC ini jumper",
                "PC lain yang memasang SwingPRO keluar ke internet seolah-olah dari PC ini: lewat VPN PC ini kalau tersambung (termasuk split tunnel-nya), atau langsung lewat jaringan PC ini kalau tidak tersambung atau sedang fallback.",
            );
            if !cfg.jumper_node {
                return;
            }
            ui.add_space(6.0);
            if let Some((_, e)) = &self.node_err {
                ui.label(RichText::new(format!("Belum aktif: {e}")).small().color(p.err));
            } else if let Some(n) = &self.node {
                let v = n.view();
                let ip = self.this_ip(ui.ctx()).unwrap_or_else(|| "…".into());
                ui.label(RichText::new(format!("Aktif · alamat untuk PC lain: {ip}")).strong().color(p.accent));
                let used = match v.clients {
                    0 => "Belum ada PC yang memakai".to_string(),
                    c => format!("{c} PC sedang memakai · {} diteruskan", human_bytes(v.bytes)),
                };
                ui.label(RichText::new(used).small().color(p.weak));
                ui.label(
                    RichText::new(format!("Port {PORT}. Untuk https:// sidik jari sertifikat: {}…", &v.fingerprint[..16]))
                        .small()
                        .color(p.weak),
                );
            }
            if reconnect {
                ui.add(
                    egui::Label::new(
                        RichText::new("Putuskan lalu sambungkan VPN sekali agar PC dari subnet lain bisa memakai jumper ini.")
                            .small()
                            .color(p.warn),
                    )
                    .wrap(),
                );
            }
            ui.add_space(10.0);
            ui.label(RichText::new("Mode").strong());
            changed |= widgets::segmented(ui, p, &mut cfg.jumper_node_cloud, &[(false, "Local"), (true, "Cloud")]);
            let desc = if cfg.jumper_node_cloud {
                "Local + Cloud: PC di jaringan yang sama, dan PC yang sudah dipasangkan dengan kode dari mana saja lewat internet                  (melalui server VPN yang sama, terenkripsi antar-PC). Tidak perlu membuka port di router."
            } else {
                "Hanya PC di jaringan yang sama (192.168.x, 10.x, Tailscale)."
            };
            ui.add(egui::Label::new(RichText::new(desc).small().color(p.weak)).wrap());
            if cfg.jumper_node_cloud
                && let Some(n) = &self.node
            {
                Self::cloud_section(ui, p, n);
            }
        });
        changed
    }

    /// Jumper Cloud on this PC: online or not, pairing codes, paired PCs.
    fn cloud_section(ui: &mut Ui, p: &Pal, n: &Node) {
        let v = n.cloud_view();
        ui.add_space(8.0);
        let (color, state) = if v.online {
            (p.accent, "Online di server: PC yang dipasangkan bisa memakai PC ini".to_string())
        } else {
            (p.warn, format!("Belum online · {}", v.reason))
        };
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
            ui.painter().circle_filled(dot.center(), 4.5, color);
            ui.add(egui::Label::new(RichText::new(state).small().color(color)).wrap());
        });
        ui.add_space(6.0);
        match &v.code {
            Some((code, left)) => {
                ui.label(RichText::new("Kode pasangan (masukkan di PC lain: Jumper → Cloud)").small().color(p.weak));
                ui.horizontal(|ui| {
                    ui.label(RichText::new(code).monospace().size(18.0).strong().color(JUMPER_COLOR));
                    if ui.small_button("Salin").clicked() {
                        ui.ctx().copy_text(code.clone());
                    }
                    if ui.small_button("Batal").clicked() {
                        n.cancel_code();
                    }
                });
                let secs = left.as_secs();
                ui.label(
                    RichText::new(format!("Berlaku {}:{:02} lagi, sekali pakai. Jangan bagikan ke orang lain.", secs / 60, secs % 60))
                        .small()
                        .color(p.weak),
                );
                ui.ctx().request_repaint_after(Duration::from_secs(1));
            }
            None => {
                if ui.add_enabled(v.online, egui::Button::new("Tambah perangkat")).on_hover_text("Buat kode pasangan untuk satu PC").clicked() {
                    n.new_code();
                }
            }
        }
        ui.add_space(6.0);
        if v.devices.is_empty() {
            ui.label(RichText::new("Belum ada perangkat yang dipasangkan.").small().color(p.weak));
        } else {
            ui.label(RichText::new("Perangkat yang dipasangkan").small().strong());
        }
        let mut revoke = None;
        for d in &v.devices {
            ui.horizontal(|ui| {
                let on = d.connected > 0;
                let (dot, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.0, if on { p.accent } else { p.weak });
                ui.label(RichText::new(&d.name).strong());
                ui.label(RichText::new(if on { "tersambung" } else { "tidak tersambung" }).small().color(p.weak));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Cabut").on_hover_text("Putuskan dan hapus izin PC ini").clicked() {
                        revoke = Some(d.fingerprint.clone());
                    }
                });
            });
        }
        if let Some(fp) = revoke {
            n.revoke(&fp);
        }
        if v.on {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
    }

    // ------------------------------------------------------------ route + list

    /// VPN / Jumper / Mix (inside the "Koneksi" card).
    pub fn route_choice(ui: &mut Ui, p: &Pal, cfg: &mut ClientConfig) {
        ui.label(RichText::new("Jalur").strong());
        widgets::segmented(ui, p, &mut cfg.route, &[(RouteMode::Vpn, "VPN"), (RouteMode::Jumper, "Jumper"), (RouteMode::Mix, "Mix")]);
        let desc = match cfg.route {
            RouteMode::Vpn => "Semua lewat server VPN.",
            RouteMode::Jumper => "Semua lewat jumper (PC lain yang memasang SwingPRO). Link server tidak dipakai.",
            RouteMode::Mix => {
                "Lewat server VPN dulu. Kalau VPN putus, atau alamat tertentu tidak bisa dibuka lewat VPN, lewat jumper yang aktif. \
                 Alamat yang gagal lewat VPN diingat selama sesi ini, jadi langsung lewat jumper. Tanpa jumper: sama dengan VPN."
            }
        };
        ui.add(egui::Label::new(RichText::new(desc).small().color(p.weak)).wrap());
    }

    /// The jumper list. `live`: the engine's view while connected.
    /// Returns true when the list changed (to be saved).
    pub fn list_section(&mut self, ui: &mut Ui, p: &Pal, cfg: &mut ClientConfig, live: Option<Vec<JumperStatus>>) -> bool {
        let mut changed = self.finish_adding(cfg) | self.finish_pairing(cfg);
        if live.is_none() {
            self.check_round(ui.ctx(), &cfg.jumpers);
        }
        widgets::section_title(ui, p, "Jumper");
        widgets::card(ui, p, |ui| {
            if !cfg.route.uses_jumpers() {
                ui.add(
                    egui::Label::new(RichText::new("Dipakai saat Jalur = Jumper atau Mix.").small().color(p.weak)).wrap(),
                );
                ui.add_space(6.0);
            }
            // Add.
            ui.label(RichText::new("Tambah jumper").strong());
            let before = self.add_cloud;
            widgets::segmented(ui, p, &mut self.add_cloud, &[(false, "Local"), (true, "Cloud")]);
            if self.add_cloud != before {
                self.input.clear();
                self.add_msg = None;
            }
            ui.add_space(4.0);
            let adding = self.adding.is_some() || self.pairing.is_some();
            let cloud = self.add_cloud;
            ui.horizontal(|ui| {
                const SIDE: f32 = 28.0;
                let w = ui.available_width() - 2.0 * (SIDE + ui.spacing().item_spacing.x);
                let w = if cloud { w + SIDE + ui.spacing().item_spacing.x } else { w };
                let hint = if cloud { "Kode dari PC jumper: ABCD-EFGH-JKLM-NPQR-STUV" } else { "192.168.1.20 atau https://pc-rumah" };
                let edit = ui.add_enabled(!adding, egui::TextEdit::singleline(&mut self.input).hint_text(hint).desired_width(w));
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if adding {
                    // Checking the jumper: a spinner where the button was.
                    ui.allocate_ui(egui::vec2(SIDE, SIDE), |ui| {
                        ui.centered_and_justified(|ui| ui.add(egui::Spinner::new().size(18.0).color(p.accent)));
                    })
                    .response
                    .on_hover_text(if cloud { "Memasangkan…" } else { "Mengecek jumper…" });
                } else {
                    let plus = ui
                        .add(egui::Button::new("").min_size(egui::vec2(SIDE, SIDE)))
                        .on_hover_text(if cloud { "Pasangkan dengan kode" } else { "Tambah jumper" });
                    let color = if ui.is_enabled() { p.accent } else { p.weak };
                    let (c, s) = (plus.rect.center(), egui::Stroke::new(2.2, color));
                    ui.painter().line_segment([c - egui::vec2(6.0, 0.0), c + egui::vec2(6.0, 0.0)], s);
                    ui.painter().line_segment([c - egui::vec2(0.0, 6.0), c + egui::vec2(0.0, 6.0)], s);
                    if (plus.clicked() || enter) && ui.is_enabled() {
                        let addr = self.input.trim().to_string();
                        if cloud {
                            self.start_pairing(ui.ctx(), cfg, addr);
                        } else {
                            self.start_adding(ui.ctx(), cfg, addr);
                        }
                    }
                }
                // Search this PC's network (local jumpers only).
                if cloud {
                } else if self.searching.is_some() {
                    ui.allocate_ui(egui::vec2(SIDE, SIDE), |ui| {
                        ui.centered_and_justified(|ui| ui.add(egui::Spinner::new().size(18.0).color(p.accent)));
                    })
                    .response
                    .on_hover_text("Mencari jumper di jaringan ini…");
                } else {
                    let find = ui.add(egui::Button::new("").min_size(egui::vec2(SIDE, SIDE))).on_hover_text("Cari jumper di jaringan ini");
                    let color = if ui.is_enabled() { p.accent } else { p.weak };
                    let (c, s) = (find.rect.center() + egui::vec2(-1.5, -1.5), egui::Stroke::new(2.0, color));
                    ui.painter().circle_stroke(c, 5.0, s);
                    ui.painter().line_segment([c + egui::vec2(3.6, 3.6), c + egui::vec2(7.5, 7.5)], egui::Stroke::new(2.4, color));
                    if find.clicked() && ui.is_enabled() {
                        self.start_search(ui.ctx());
                    }
                }
            });
            let help = if cloud {
                "Di PC jumper: Jadikan jumper → Mode Cloud → Tambah perangkat, lalu masukkan kodenya di sini.                  Kedua PC harus memakai link server VPN yang sama; koneksinya terenkripsi antar-PC."
            } else {
                "IP atau nama komputer saja (port otomatis). Pakai https:// agar koneksi ke jumper terenkripsi."
            };
            ui.add(egui::Label::new(RichText::new(help).small().color(p.weak)).wrap());
            if let Some((ok, m)) = &self.add_msg {
                ui.add(egui::Label::new(RichText::new(m).small().color(if *ok { p.accent } else { p.err })).wrap());
            }
            if !cloud {
                self.found_list(ui, p, cfg, adding);
            }
            if cfg.jumpers.is_empty() {
                return;
            }

            // How they are used.
            ui.add_space(10.0);
            let how = match cfg.jumpers.iter().find(|j| j.addr == cfg.jumper_use) {
                Some(j) => format!("Hanya lewat {} (yang lain tidak dipakai).", j.label()),
                None => "Bergiliran di antara jumper yang aktif; tujuan yang sama tetap lewat jumper yang sama.".into(),
            };
            ui.add(egui::Label::new(RichText::new(how).small().color(p.weak)).wrap());
            ui.add_space(4.0);

            let live_map: HashMap<String, JumperStatus> = live.unwrap_or_default().into_iter().map(|s| (s.addr.clone(), s)).collect();
            let seen = self.seen.lock().unwrap().clone();
            let mut remove = None;
            for (i, j) in cfg.jumpers.iter().enumerate() {
                // (colour, text) of the state
                let (color, state) = match live_map.get(&j.addr) {
                    Some(s) => match s.alive {
                        Some(true) => (p.accent, format!("aktif · {} ms · {} koneksi", s.millis.unwrap_or(0), s.conns)),
                        Some(false) => (p.err, format!("mati · {}", s.reason)),
                        None => (p.weak, "mengecek…".into()),
                    },
                    None if j.cloud_id().is_some() => (p.weak, "dicek saat VPN/jumper tersambung".into()),
                    None => match seen.get(&j.addr) {
                        Some(Seen::Alive { millis, .. }) => (p.accent, format!("aktif · {millis} ms")),
                        Some(Seen::Down(why)) => (p.err, format!("mati · {why}")),
                        None => (p.weak, "mengecek…".into()),
                    },
                };
                let name = match seen.get(&j.addr) {
                    Some(Seen::Alive { name, .. }) if j.name.is_empty() => name.clone(),
                    _ => j.label(),
                };
                ui.separator();
                ui.horizontal(|ui| {
                    let (dot, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 4.5, color);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(name).strong());
                            if j.addr == cfg.jumper_use {
                                ui.label(RichText::new("dipakai").small().color(JUMPER_COLOR));
                            }
                        });
                        let shown = match j.cloud_id() {
                            Some(id) => format!("Cloud · {} · lewat server, terenkripsi", id.to_ascii_uppercase()),
                            None => {
                                let secure = if Target::parse(&j.addr).is_ok_and(|t| t.tls) { " · https" } else { "" };
                                format!("{}{secure}", j.addr)
                            }
                        };
                        ui.label(RichText::new(shown).small().color(p.weak));
                        ui.add(egui::Label::new(RichText::new(state).small().color(color)).wrap());
                    });
                });
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    let only = j.addr == cfg.jumper_use;
                    let label = if only { "Bergiliran lagi" } else { "Pakai hanya ini" };
                    if ui.small_button(label).clicked() {
                        cfg.jumper_use = if only { String::new() } else { j.addr.clone() };
                        changed = true;
                    }
                    if ui.small_button("Hapus").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                let gone = cfg.jumpers.remove(i);
                if cfg.jumper_use == gone.addr {
                    cfg.jumper_use.clear();
                }
                self.seen.lock().unwrap().remove(&gone.addr);
                changed = true;
            }
        });
        changed
    }

    /// Search results: jumpers on this PC's network, each with a + to add it.
    fn found_list(&mut self, ui: &mut Ui, p: &Pal, cfg: &ClientConfig, adding: bool) {
        let done = self.searching.as_ref().and_then(|out| out.lock().unwrap().take());
        if let Some(r) = done {
            self.found = Some(r);
            self.searching = None;
        }
        let Some(found) = &self.found else { return };
        ui.add_space(6.0);
        let list = match found {
            Err(e) => {
                ui.label(RichText::new(format!("Pencarian gagal: {e}")).small().color(p.err));
                return;
            }
            Ok(l) if l.is_empty() => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Tidak ada jumper di jaringan ini. Jaringan kantor atau Wi-Fi tamu bisa memblokir pencarian: tambahkan lewat IP.",
                        )
                        .small()
                        .color(p.weak),
                    )
                    .wrap(),
                );
                return;
            }
            Ok(l) => l.clone(),
        };
        ui.label(RichText::new("Ditemukan di jaringan ini").small().strong());
        let mut add = None;
        for f in &list {
            let ip = f.ip.to_string();
            let known = cfg.jumpers.iter().any(|j| Target::parse(&j.addr).is_ok_and(|t| t.host == ip || t.host.eq_ignore_ascii_case(&f.info.name)));
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.0, if f.compatible() { JUMPER_COLOR } else { p.weak });
                ui.label(RichText::new(&f.info.name).strong());
                ui.label(RichText::new(&ip).color(p.weak));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if known {
                        ui.label(RichText::new("sudah di daftar").small().color(p.weak));
                    } else if !f.compatible() {
                        ui.label(RichText::new(format!("versi berbeda ({})", f.info.version)).small().color(p.err));
                    } else if ui.add_enabled(!adding, egui::Button::new("+").small()).on_hover_text("Tambah jumper ini").clicked() {
                        add = Some(ip.clone());
                    }
                });
            });
        }
        if let Some(ip) = add {
            self.start_adding(ui.ctx(), cfg, ip);
        }
    }

    fn start_search(&mut self, ctx: &egui::Context) {
        let out: Arc<Mutex<Option<Searched>>> = Arc::default();
        let (o, ctx) = (out.clone(), ctx.clone());
        self.found = None;
        self.rt.spawn(async move {
            let r = jumper::discover::search().await.map_err(|e| e.to_string());
            *o.lock().unwrap() = Some(r);
            ctx.request_repaint();
        });
        self.searching = Some(out);
    }

    fn start_adding(&mut self, ctx: &egui::Context, cfg: &ClientConfig, addr: String) {
        let t = match Target::parse(&addr) {
            Ok(t) => t,
            Err(e) => {
                self.add_msg = Some((false, e));
                return;
            }
        };
        if cfg.jumpers.iter().any(|j| Target::parse(&j.addr).is_ok_and(|o| o.host.eq_ignore_ascii_case(&t.host) && o.port == t.port)) {
            self.add_msg = Some((false, "jumper ini sudah ada di daftar".into()));
            return;
        }
        self.add_msg = None;
        let out: Pending = Arc::default();
        let (o, a, ctx) = (out.clone(), addr.clone(), ctx.clone());
        self.rt.spawn(async move {
            let d = tokio::task::spawn_blocking(Self::direct).await.unwrap_or_default();
            *o.lock().unwrap() = Some(jumper::check(&d, &a, "").await);
            ctx.request_repaint();
        });
        self.adding = Some((addr, out));
    }

    /// Adds the jumper once its check answered yes. Returns true if added.
    fn finish_adding(&mut self, cfg: &mut ClientConfig) -> bool {
        let Some((addr, out)) = &self.adding else { return false };
        let Some(r) = out.lock().unwrap().take() else { return false };
        let addr = addr.clone();
        self.adding = None;
        match r {
            Ok(c) => {
                self.add_msg = Some((true, format!("{} ditambahkan ({} ms, SwingPRO {})", c.info.name, c.millis, c.info.version)));
                self.seen.lock().unwrap().insert(addr.clone(), Seen::Alive { name: c.info.name.clone(), millis: c.millis });
                cfg.jumpers.push(JumperEntry { addr, name: c.info.name, pin: c.pin, ..Default::default() });
                self.input.clear();
                true
            }
            Err(e) => {
                self.add_msg = Some((false, format!("Tidak ditambahkan: {e}")));
                false
            }
        }
    }

    fn start_pairing(&mut self, ctx: &egui::Context, cfg: &ClientConfig, code: String) {
        let c = match PairCode::parse(&code) {
            Ok(c) => c,
            Err(e) => {
                self.add_msg = Some((false, e));
                return;
            }
        };
        if cfg.link.trim().is_empty() {
            self.add_msg = Some((false, "Isi link server VPN dulu: Jumper Cloud lewat server yang sama dengan PC jumper".into()));
            return;
        }
        if cfg.jumpers.iter().any(|j| j.cloud_id().as_deref() == Some(c.id.as_str())) {
            self.add_msg = Some((false, "jumper ini sudah ada di daftar".into()));
            return;
        }
        self.add_msg = None;
        let out: Pairing = Arc::default();
        let (o, link, ctx) = (out.clone(), cfg.link.clone(), ctx.clone());
        self.rt.spawn(async move {
            let d = tokio::task::spawn_blocking(Self::direct).await.unwrap_or_default();
            *o.lock().unwrap() = Some(cloud::pair(&link, &code, d).await);
            ctx.request_repaint();
        });
        self.pairing = Some(out);
    }

    /// Adds the Jumper Cloud once pairing worked. Returns true if added.
    fn finish_pairing(&mut self, cfg: &mut ClientConfig) -> bool {
        let Some(out) = &self.pairing else { return false };
        let Some(r) = out.lock().unwrap().take() else { return false };
        self.pairing = None;
        match r {
            Ok(e) => {
                self.add_msg = Some((true, format!("{} dipasangkan (Jumper Cloud)", e.label())));
                cfg.jumpers.push(e);
                self.input.clear();
                true
            }
            Err(e) => {
                self.add_msg = Some((false, format!("Tidak dipasangkan: {e}")));
                false
            }
        }
    }

    /// While not connected: checks every jumper every few seconds.
    fn check_round(&mut self, ctx: &egui::Context, list: &[JumperEntry]) {
        ctx.request_repaint_after(CHECK_EVERY);
        if list.is_empty() || self.checking.load(Ordering::Relaxed) || self.last_round.is_some_and(|t| t.elapsed() < CHECK_EVERY) {
            return;
        }
        self.last_round = Some(Instant::now());
        self.checking.store(true, Ordering::Relaxed);
        // Jumper Cloud is checked through the server once connected.
        let list: Vec<JumperEntry> = list.iter().filter(|j| j.cloud_id().is_none()).cloned().collect();
        let (seen, busy, ctx) = (self.seen.clone(), self.checking.clone(), ctx.clone());
        self.rt.spawn(async move {
            let d = tokio::task::spawn_blocking(Self::direct).await.unwrap_or_default();
            let checks = list.into_iter().map(|j| {
                let d = d.clone();
                async move {
                    let r = jumper::check(&d, &j.addr, &j.pin).await;
                    (j.addr, r)
                }
            });
            for (addr, r) in futures_join(checks).await {
                let s = match r {
                    Ok(c) => Seen::Alive { name: c.info.name, millis: c.millis },
                    Err(e) => Seen::Down(e),
                };
                seen.lock().unwrap().insert(addr, s);
            }
            busy.store(false, Ordering::Relaxed);
            ctx.request_repaint();
        });
    }

    /// Settings directory (the jumper certificate lives there).
    pub fn cert_dir(cfg_path: &Path) -> PathBuf {
        cfg_path.parent().map(Path::to_path_buf).unwrap_or_default()
    }
}

/// Runs the futures together (no extra dependency).
async fn futures_join<F>(futs: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futs.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::new();
    for h in handles {
        if let Ok(v) = h.await {
            out.push(v);
        }
    }
    out
}

fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{v:.0} {}", U[i]) } else { format!("{v:.1} {}", U[i]) }
}
