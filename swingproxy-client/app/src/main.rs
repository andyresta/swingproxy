// Release builds on Windows: no console window behind the app.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod backend;
mod compact;
mod jumper_ui;
mod logbuf;
mod monitor_ui;
#[cfg(target_os = "macos")]
mod helper;
#[cfg(target_os = "macos")]
mod macos;
mod single;
mod speed_ui;
mod theme;
mod tray;
mod updater;
mod widgets;

use backend::Backend;
use eframe::egui::{self, Align, Layout, RichText};
use logbuf::LogBuffer;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_core::config::{Appearance, Tint, UiStyle, default_config_path};
use swingproxy_core::{ClientConfig, EchState, Endpoint, Engine, Mode, Phase, RouteMode, Rules, SplitMode};
use theme::Pal;
use tray::{Cmd, Tray};

const IPV6_HELP: &str = "Mode VPN penuh. Mati: aplikasi diarahkan ke IPv4. Hidup: aplikasi boleh memakai IPv6. Keduanya lewat server, tidak bocor.";
const DNS_LEAK_HELP: &str = "Mode VPN penuh (Windows): DNS hanya lewat VPN. Matikan kalau aplikasi kantor tidak bisa menemukan servernya.";
const QUIC_HELP: &str = "Browser (YouTube, Google, dll.) memakai HTTPS biasa lewat TCP, bukan QUIC/UDP: lebih lancar lewat VPN. Matikan kalau ada aplikasi yang hanya jalan dengan QUIC.";
const LINK_HELP: &str = "Alamat server + path rahasia. Kalau server memakai kunci: https://KUNCI@domain/path.";
const RULES_HELP: &str = "domain.com = domain + semua subdomain · *.domain.com = subdomain saja · \
    * dan ? = wildcard · IP, 192.168.*, atau CIDR 10.0.0.0/8 · # = komentar";

#[derive(PartialEq)]
enum Page {
    Home,
    /// Own tab in the compact layout; part of the settings in the classic one.
    Jumper,
    Settings,
}

/// How the main switch and the text next to it look, see `App::look`.
struct Look {
    on: bool,
    spin: bool,
    attention: Option<egui::Color32>,
    title: &'static str,
    title_color: egui::Color32,
    sub: String,
    sub_color: egui::Color32,
}

struct App {
    /// "This PC is a jumper" when the current connection started (the VPN
    /// routes depend on it).
    session_jumper_node: bool,
    engine: Arc<Mutex<Backend>>,
    cfg: ClientConfig,
    cfg_path: PathBuf,
    logs: LogBuffer,
    page: Page,
    /// Compact layout: the open settings topic (None = the menu).
    topic: Option<compact::Topic>,
    /// Compact layout, jumper tab: "Jadikan jumper" instead of the list.
    lend: bool,
    show_link: bool,
    show_logs: bool,
    /// Message for the user (validation errors, save errors).
    notice: Option<String>,
    rate: RateMeter,
    /// Split tunnel rules as edited (one per line).
    rules_text: String,
    /// Height of the home page info card (for bottom alignment).
    card_h: f32,
    /// None if the desktop has no tray: closing the window then quits.
    tray: Option<Tray>,
    /// From the tray menu and from later launches of the app.
    cmds: Receiver<Cmd>,
    /// Closing for real (Keluar, relaunch as Administrator), not to the tray.
    quitting: bool,
    /// The connection monitor window.
    monitor: monitor_ui::MonitorWin,
    /// Jumper settings, and this PC as a jumper.
    jumpers: jumper_ui::JumperUi,
    /// Newer SwingPRO releases: banner, download, installer.
    updater: updater::Updater,
    speed: speed_ui::SpeedTest,
    /// `--autoconnect` while the service is still starting (right after an
    /// update installed it again): connect once it answers.
    connect_when_service: Option<Instant>,
    /// macOS / Linux: answer of the password dialog (it runs on its own thread).
    #[cfg(unix)]
    elevating: Option<Receiver<Result<(), String>>>,
    /// macOS: the helper was started (password given); connect once it answers.
    #[cfg(target_os = "macos")]
    await_helper: Option<Instant>,
}

#[derive(Default)]
struct RateMeter {
    last: Option<(Instant, u64, u64)>,
    up: f64,
    down: f64,
}

impl RateMeter {
    fn update(&mut self, tx: u64, rx: u64) {
        let now = Instant::now();
        match self.last {
            Some((t, ptx, prx)) => {
                let dt = now.duration_since(t).as_secs_f64();
                if dt >= 1.0 {
                    self.up = tx.saturating_sub(ptx) as f64 / dt;
                    self.down = rx.saturating_sub(prx) as f64 / dt;
                    self.last = Some((now, tx, rx));
                }
            }
            None => self.last = Some((now, tx, rx)),
        }
    }
}

fn human_bytes(b: f64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{v:.0} {}", U[i]) } else { format!("{v:.1} {}", U[i]) }
}

fn human_duration(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

/// The app is always the full VPN (the "proxy only" mode is gone). Older
/// settings may say proxy, or open the local proxy to the network, which the
/// full VPN (and the Windows service) does not allow: back to the defaults.
fn always_full_vpn(mut cfg: ClientConfig) -> ClientConfig {
    cfg.mode = Mode::Tun;
    if !cfg.listen.parse::<std::net::SocketAddr>().is_ok_and(|a| a.ip().is_loopback()) {
        cfg.listen = ClientConfig::default().listen;
    }
    cfg
}

fn fake_ip_help(on: bool) -> &'static str {
    if on {
        "Mode VPN penuh: DNS langsung dijawab dengan alamat sementara 198.18.x.x, nama situs dicari oleh server saat tersambung. Paling cepat, tapi antivirus (mis. Kaspersky) bisa bingung."
    } else {
        "Mode VPN penuh: nama situs dicari lewat VPN (dari server) dan aplikasi mendapat alamat asli. Cocok dengan antivirus; tiap situs baru sedikit lebih lama."
    }
}

fn rule_lines(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect()
}

fn rule_count(text: &str) -> usize {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count()
}

impl App {
    #[allow(clippy::too_many_arguments)]
    fn new(
        engine: Arc<Mutex<Backend>>,
        cfg: ClientConfig,
        cfg_path: PathBuf,
        logs: LogBuffer,
        autoconnect: bool,
        tray: Option<Tray>,
        cmds: Receiver<Cmd>,
        rt: tokio::runtime::Handle,
    ) -> App {
        let rules_text = cfg.split_rules.join("\n");
        let cfg = always_full_vpn(cfg);
        let mut app = App {
            engine,
            cfg,
            cfg_path,
            logs,
            page: Page::Home,
            topic: None,
            lend: false,
            show_link: false,
            show_logs: false,
            notice: None,
            rate: RateMeter::default(),
            rules_text,
            card_h: 0.0,
            tray,
            cmds,
            quitting: false,
            monitor: monitor_ui::MonitorWin::default(),
            updater: updater::Updater::new(rt.clone()),
            speed: speed_ui::SpeedTest::new(rt.clone()),
            connect_when_service: None,
            jumpers: jumper_ui::JumperUi::new(rt),
            session_jumper_node: false,
            #[cfg(unix)]
            elevating: None,
            #[cfg(target_os = "macos")]
            await_helper: None,
        };
        if autoconnect && app.ready_to_connect().is_none() {
            if cfg!(windows) && app.needs_admin() {
                app.connect_when_service = Some(Instant::now());
            } else {
                app.connect();
            }
        }
        app
    }

    /// See `connect_when_service`.
    fn service_connect(&mut self, ctx: &egui::Context) {
        let Some(since) = self.connect_when_service else { return };
        if self.service_ready() {
            self.connect_when_service = None;
            self.connect();
        } else if since.elapsed() > Duration::from_secs(20) {
            // No service: the banner offers "Jalankan sebagai Administrator".
            self.connect_when_service = None;
        } else {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    /// Copy the edited fields into the config, validate and save.
    /// Returns false (with a notice) if something is invalid.
    fn apply_settings(&mut self, require_link: bool) -> bool {
        self.notice = None;
        self.cfg.link = self.cfg.link.trim().to_string();
        if (require_link && self.cfg.route.uses_vpn()) || !self.cfg.link.is_empty() {
            if let Err(e) = Endpoint::parse(&self.cfg.link) {
                self.topic = Some(compact::Topic::Server);
                self.notice = Some(format!("Link koneksi tidak valid: {e}"));
                return false;
            }
        }
        self.cfg.split_rules = rule_lines(&self.rules_text);
        if let Err(errs) = Rules::parse(self.cfg.split_mode, &self.cfg.split_rules) {
            self.topic = Some(compact::Topic::Split);
            self.notice = Some(format!("Aturan split tunnel tidak valid:\n{}", errs.join("\n")));
            return false;
        }
        if let Err(e) = self.cfg.save(&self.cfg_path) {
            self.notice = Some(format!("Gagal menyimpan pengaturan: {e}"));
            return false;
        }
        true
    }

    /// What is still missing before connecting, if anything.
    fn ready_to_connect(&self) -> Option<&'static str> {
        if self.cfg.route.uses_vpn() && self.cfg.link.trim().is_empty() {
            return Some("Tempel link koneksi dulu, lalu nyalakan lagi.");
        }
        if self.cfg.route.uses_jumpers() && self.cfg.jumpers.is_empty() {
            return Some("Tambahkan jumper dulu, lalu nyalakan lagi.");
        }
        None
    }

    /// Everything needed to connect is there and saved; otherwise opens the
    /// page where it is missing.
    fn prepare(&mut self) -> bool {
        if let Some(why) = self.ready_to_connect() {
            if self.cfg.route.uses_jumpers() {
                self.page = Page::Jumper;
                self.lend = false;
            } else {
                self.page = Page::Settings;
                self.topic = Some(compact::Topic::Server);
            }
            self.notice = Some(why.into());
            return false;
        }
        if !self.apply_settings(true) {
            self.page = Page::Settings;
            return false;
        }
        true
    }

    /// Connect, asking for the administrator password first if it is needed.
    fn connect_or_elevate(&mut self, ctx: &egui::Context) {
        if !self.needs_admin() {
            self.connect();
        } else if self.prepare() {
            self.relaunch_as_admin(ctx);
        }
    }

    fn connect(&mut self) {
        if !self.prepare() {
            return;
        }
        self.rate = RateMeter::default();
        self.session_jumper_node = self.cfg.jumper_node;
        self.engine.lock().unwrap().start(self.cfg.clone());
    }

    fn disconnect(&mut self) {
        self.engine.lock().unwrap().stop();
    }

    #[cfg(windows)]
    fn relaunch_as_admin(&mut self, ctx: &egui::Context) {
        let _ = self.cfg.save(&self.cfg_path);
        let cfg = self.cfg_path.to_string_lossy().into_owned();
        match swingproxy_core::privilege::relaunch_elevated(&["--autoconnect", "--config", &cfg]) {
            Ok(()) => {
                self.quitting = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => self.notice = Some(e.to_string()),
        }
    }

    /// macOS (osascript) and Linux (pkexec) ask for the password in their own
    /// dialog; waiting for it here would freeze the window, so it runs on a
    /// thread (see `elevation_done`).
    #[cfg(all(unix, not(target_os = "macos")))]
    fn relaunch_as_admin(&mut self, ctx: &egui::Context) {
        if self.elevating.is_some() {
            return;
        }
        let _ = self.cfg.save(&self.cfg_path);
        let cfg = self.cfg_path.to_string_lossy().into_owned();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = swingproxy_core::privilege::relaunch_elevated(&["--autoconnect", "--config", &cfg]).map_err(|e| e.to_string());
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        self.notice = None;
        self.elevating = Some(rx);
    }

    /// macOS: only the VPN part runs as root, in `swingpro --helper`; this
    /// window stays a normal user app (a GUI running as root gets no Apple
    /// Events: the Dock could not bring it back, and its menu bar icon may not
    /// show). The password dialog runs on a thread (see `elevation_done`).
    #[cfg(target_os = "macos")]
    fn relaunch_as_admin(&mut self, ctx: &egui::Context) {
        if self.elevating.is_some() || self.await_helper.is_some() {
            return;
        }
        if !self.apply_settings(true) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = swingproxy_core::privilege::relaunch_elevated(&["--helper"]).map_err(|e| e.to_string());
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        self.notice = None;
        self.elevating = Some(rx);
    }

    /// The helper answers: connect through it (what the user asked for).
    #[cfg(target_os = "macos")]
    fn helper_ready(&mut self, ctx: &egui::Context) {
        let Some(since) = self.await_helper else { return };
        if self.service_ready() {
            self.await_helper = None;
            self.connect();
        } else if since.elapsed() > Duration::from_secs(20) {
            self.await_helper = None;
            self.notice = Some("Helper SwingPRO tidak merespons. Coba klik \"Jalankan sebagai Administrator\" lagi.".into());
        } else {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    /// The password dialog was answered: quit (the root SwingPRO takes over),
    /// on macOS wait for the helper, or explain.
    #[cfg(unix)]
    fn elevation_done(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.elevating else { return };
        match rx.try_recv() {
            #[cfg(target_os = "macos")]
            Ok(Ok(())) => {
                self.elevating = None;
                self.await_helper = Some(Instant::now());
                ctx.request_repaint();
            }
            #[cfg(not(target_os = "macos"))]
            Ok(Ok(())) => {
                self.elevating = None;
                self.quitting = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Ok(Err(e)) => {
                self.elevating = None;
                self.notice = Some(e);
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => self.elevating = None,
        }
    }

    /// The password dialog is open, or the helper it starts is not up yet.
    fn elevation_pending(&self) -> bool {
        #[cfg(target_os = "macos")]
        return self.elevating.is_some() || self.await_helper.is_some();
        #[cfg(all(unix, not(target_os = "macos")))]
        return self.elevating.is_some();
        #[cfg(not(unix))]
        false
    }

    fn needs_admin(&self) -> bool {
        self.cfg.mode == Mode::Tun && !swingproxy_core::privilege::is_elevated() && !self.service_ready()
    }

    /// The SwingPRO service (Windows) or root helper (macOS) runs full VPN mode for us.
    fn service_ready(&self) -> bool {
        self.engine.lock().unwrap().service_ready()
    }

    // ------------------------------------------------------------ tray

    fn show_window(ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    /// Connect / disconnect from the tray menu. Anything that needs the user
    /// (no link yet, Administrator needed, invalid settings) opens the window.
    fn tray_toggle(&mut self, ctx: &egui::Context) {
        let (phase, busy) = {
            let e = self.engine.lock().unwrap();
            (e.status().phase(), e.is_busy())
        };
        if matches!(phase, Phase::Stopping) {
            return;
        }
        if busy {
            self.disconnect();
        } else if self.needs_admin() {
            self.page = Page::Home;
            Self::show_window(ctx);
            if theme::is_compact(ctx) && !self.elevation_pending() {
                self.connect_or_elevate(ctx);
            }
        } else {
            self.connect();
            if self.notice.is_some() {
                Self::show_window(ctx);
            }
        }
    }

    /// Save only the jumper settings, so half-edited settings stay unsaved.
    fn save_jumpers(&mut self) {
        let mut on_disk = ClientConfig::load(&self.cfg_path).unwrap_or_else(|_| self.cfg.clone());
        on_disk.jumpers.clone_from(&self.cfg.jumpers);
        on_disk.jumper_use.clone_from(&self.cfg.jumper_use);
        on_disk.jumper_node = self.cfg.jumper_node;
        on_disk.jumper_node_cloud = self.cfg.jumper_node_cloud;
        if let Err(e) = on_disk.save(&self.cfg_path) {
            self.notice = Some(format!("Gagal menyimpan pengaturan: {e}"));
        }
    }

    /// Save only the "Aplikasi" settings, so half-edited settings stay unsaved.
    fn save_app_settings(&mut self) {
        let mut on_disk = ClientConfig::load(&self.cfg_path).unwrap_or_else(|_| self.cfg.clone());
        on_disk.close_to_tray = self.cfg.close_to_tray;
        on_disk.ui_style = self.cfg.ui_style;
        on_disk.appearance = self.cfg.appearance;
        on_disk.tint = self.cfg.tint;
        if let Err(e) = on_disk.save(&self.cfg_path) {
            self.notice = Some(format!("Gagal menyimpan pengaturan: {e}"));
        }
    }

    fn admin_banner(&mut self, ui: &mut egui::Ui, p: &Pal) {
        widgets::banner(ui, p.warn, |ui| {
            let hint = swingproxy_core::privilege::elevation_hint();
            ui.label(RichText::new("Mode VPN penuh butuh hak Administrator").strong().color(p.warn));
            ui.label(RichText::new(hint).small());
            ui.add_space(4.0);
            let waiting = self.elevation_pending();
            let label = if waiting { "Menunggu password..." } else { "Jalankan sebagai Administrator" };
            if ui.add_enabled(!waiting, egui::Button::new(RichText::new(label).small())).clicked() {
                let ctx = ui.ctx().clone();
                self.relaunch_as_admin(&ctx);
            }
        });
    }

    // ------------------------------------------------------------ home page

    fn home(&mut self, ui: &mut egui::Ui, p: &Pal, status: &swingproxy_core::Status, phase: &Phase, busy: bool) {
        // Top bar: logo + name, gear on the right.
        ui.horizontal(|ui| {
            widgets::logo(ui, p, 26.0);
            ui.label(RichText::new("SwingPRO").size(17.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::gear_button(ui, p).clicked() {
                    self.notice = None;
                    self.page = Page::Settings;
                }
                if widgets::chart_button(ui, p).clicked() {
                    self.monitor.open = true;
                }
            });
        });

        ui.vertical_centered(|ui| {
            ui.add_space(48.0);
            self.switch_and_status(ui, p, phase, busy);
        });
        // Pin the info card to the bottom, using its height from the last frame.
        ui.add_space((ui.available_height() - self.card_h).max(12.0));
        let top = ui.cursor().top();
        self.info_card(ui, p, status, phase, busy);
        let h = ui.min_rect().bottom() - top;
        if (h - self.card_h).abs() > 0.5 {
            self.card_h = h;
            ui.ctx().request_repaint();
        }
    }

    /// The connection state in words and colours.
    fn look(&self, p: &Pal, phase: &Phase) -> Look {
        let server = match self.cfg.route {
            RouteMode::Jumper => "jumper".to_string(),
            _ => Endpoint::parse(&self.cfg.link).map(|e| e.host).unwrap_or_default(),
        };
        let connected_sub = match self.cfg.route {
            RouteMode::Jumper => "Internet Anda lewat jumper",
            RouteMode::Vpn => "Internet Anda lewat VPN pribadi",
        };
        let (on, spin, attention, title, title_color, sub, sub_color) = match phase {
            Phase::Stopped => (false, false, None, "Tidak terhubung", p.text, "Internet Anda tidak lewat VPN".to_string(), p.weak),
            Phase::Connecting => (true, true, None, "Menghubungkan…", p.text, format!("ke {server}"), p.weak),
            Phase::Connected => (true, false, None, "Terhubung", p.accent, connected_sub.to_string(), p.weak),
            Phase::Reconnecting(why) => (true, true, None, "Menyambung ulang…", p.text, why.clone(), p.weak),
            Phase::Direct(_) => (
                true,
                false,
                Some(p.warn),
                "Tanpa VPN",
                p.warn,
                "Server tidak terjangkau. Internet tetap jalan lewat jaringan biasa, mencoba lagi otomatis.".to_string(),
                p.weak,
            ),
            Phase::Stopping => (false, true, None, "Memutuskan…", p.text, String::new(), p.weak),
            Phase::Failed(e) => (false, false, None, "Gagal tersambung", p.err, e.clone(), p.err),
        };
        Look { on, spin, attention, title, title_color, sub, sub_color }
    }

    fn switch_and_status(&mut self, ui: &mut egui::Ui, p: &Pal, phase: &Phase, busy: bool) {
        let Look { on, spin, attention, title, title_color, sub, sub_color } = self.look(p, phase);

        let resp = widgets::big_toggle(ui, p, on, spin, attention);
        if resp.clicked() && !matches!(phase, Phase::Stopping) {
            if busy { self.disconnect() } else { self.connect() }
        }

        ui.add_space(22.0);
        ui.label(RichText::new(title).size(24.0).strong().color(title_color));
        ui.add_space(2.0);
        if !sub.is_empty() {
            ui.add(egui::Label::new(RichText::new(sub).size(13.5).color(sub_color)).wrap());
        }
        if let Phase::Direct(why) = phase {
            ui.label(RichText::new(why).small().color(p.weak));
        }

        if let Some(n) = self.notice.clone() {
            ui.add_space(10.0);
            widgets::banner(ui, p.err, |ui| {
                ui.label(RichText::new(n).color(p.err));
            });
        }
        if self.needs_admin() && !busy {
            ui.add_space(10.0);
            self.admin_banner(ui, p);
        }
        ui.add_space(10.0);
        self.updater.banner(ui, p, busy);
    }

    fn info_card(&mut self, ui: &mut egui::Ui, p: &Pal, status: &swingproxy_core::Status, phase: &Phase, busy: bool) {
        let row = |ui: &mut egui::Ui, k: &str, v: String| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(k).color(p.weak));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(v).strong());
                });
            });
        };
        widgets::card(ui, p, |ui| {
            let jumpers = || {
                let live = status.jumpers();
                let n = self.cfg.jumpers.len();
                match live.iter().filter(|j| j.alive == Some(true)).count() {
                    _ if !busy => format!("{n} terdaftar"),
                    a => format!("{a} dari {n} aktif"),
                }
            };
            if self.cfg.route.uses_vpn() {
                let server = Endpoint::parse(&self.cfg.link).map(|e| e.display()).unwrap_or_else(|_| "belum diatur".into());
                row(ui, "Server", server);
            }
            if self.cfg.route == RouteMode::Jumper {
                row(ui, "Jalur", format!("Jumper · {}", jumpers()));
            }
            let n = rule_count(&self.rules_text);
            let split = match (n, self.cfg.split_mode) {
                (0, _) => "Mati".to_string(),
                (n, SplitMode::Exclude) => format!("{n} aturan dikecualikan"),
                (n, SplitMode::Include) => format!("Hanya {n} aturan"),
            };
            row(ui, "Split tunnel", split);
            if let Some(line) = self.jumpers.node_line() {
                row(ui, "PC ini jumper", line);
            }
            if busy && matches!(phase, Phase::Connected | Phase::Direct(_) | Phase::Reconnecting(_)) {
                let c = &status.counters;
                let (tx, rx) = (c.tx.load(Ordering::Relaxed), c.rx.load(Ordering::Relaxed));
                self.rate.update(tx, rx);
                if matches!(phase, Phase::Connected) && self.cfg.route.uses_vpn() {
                    let shown = match status.ech.get() {
                        EchState::Hidden => "Tersembunyi (ECH)",
                        EchState::Retrying => "Terlihat (ECH dicoba lagi otomatis)",
                        EchState::Off => "Terlihat",
                    };
                    row(ui, "Nama domain", shown.into());
                }
                ui.separator();
                row(ui, "Unduh", format!("{}/s", human_bytes(self.rate.down)));
                row(ui, "Unggah", format!("{}/s", human_bytes(self.rate.up)));
                row(ui, "Total", format!("{} / {}", human_bytes(rx as f64), human_bytes(tx as f64)));
                if let Some(d) = status.connected_for() {
                    row(ui, "Durasi", human_duration(d));
                }
            }
        });
    }

    // -------------------------------------------------------- settings page

    fn settings(&mut self, ui: &mut egui::Ui, p: &Pal, busy: bool) {
        ui.horizontal(|ui| {
            if widgets::back_button(ui, p).clicked() {
                // Running settings can't be edited, so only save when stopped.
                if busy || self.apply_settings(false) {
                    self.page = Page::Home;
                }
            }
            ui.label(RichText::new("Pengaturan").size(17.0).strong());
        });
        ui.add_space(4.0);

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if busy {
                widgets::banner(ui, p.accent, |ui| {
                    ui.label("Matikan koneksi dulu untuk mengubah pengaturan.");
                });
            }
            if let Some(n) = self.notice.clone() {
                ui.add_space(6.0);
                widgets::banner(ui, p.err, |ui| {
                    ui.label(RichText::new(n).color(p.err));
                });
            }

            ui.add_enabled_ui(!busy, |ui| {
                self.connection_section(ui, p);
                if self.needs_admin() {
                    ui.add_space(8.0);
                    self.admin_banner(ui, p);
                }
                let live = busy.then(|| self.engine.lock().unwrap().status().jumpers());
                if self.jumpers.list_section(ui, p, &mut self.cfg, live) {
                    self.save_jumpers();
                }

                widgets::section_title(ui, p, "Fallback");
                widgets::card(ui, p, |ui| {
                    let fallback_desc = if self.cfg.fallback_direct {
                            "Internet tetap jalan saat server tidak terjangkau; VPN tersambung lagi otomatis."
                        } else {
                            "Kill switch: tidak ada traffic di luar VPN, internet putus selama VPN putus."
                    };
                    widgets::switch_row(ui, p, &mut self.cfg.fallback_direct, "Pakai jaringan biasa kalau VPN gagal", fallback_desc);
                });

                self.split_section(ui, p);

                widgets::section_title(ui, p, "Lanjutan");
                widgets::card(ui, p, |ui| {
                    widgets::switch_row(ui, p, &mut self.cfg.ipv6, "Lewatkan IPv6", IPV6_HELP);
                    ui.add_space(8.0);
                    widgets::switch_row(ui, p, &mut self.cfg.block_dns_leak, "Cegah kebocoran DNS", DNS_LEAK_HELP);
                    ui.add_space(8.0);
                    let fake_ip_desc = fake_ip_help(self.cfg.fake_ip);
                    widgets::switch_row(ui, p, &mut self.cfg.fake_ip, "Fake IP (alamat sementara)", fake_ip_desc);
                    ui.add_space(8.0);
                    widgets::switch_row(ui, p, &mut self.cfg.block_quic, "Paksa TCP untuk QUIC", QUIC_HELP);
                });
            });

            // Not tied to the connection: can be changed while connected.
            let reconnect = self.engine.lock().unwrap().is_busy() && self.cfg.jumper_node && !self.session_jumper_node;
            if self.jumpers.node_section(ui, p, &mut self.cfg, reconnect) {
                self.save_jumpers();
            }

            widgets::section_title(ui, p, "Speed test");
            widgets::card(ui, p, |ui| self.speed_section(ui, p));

            widgets::section_title(ui, p, "Aplikasi");
            widgets::card(ui, p, |ui| {
                let desc = if self.tray.is_some() {
                    "Tutup jendela = SwingPRO pindah ke tray dan koneksi tetap jalan. Keluar lewat menu tray."
                } else {
                    "Desktop ini tidak punya system tray, jadi menutup jendela akan keluar dari SwingPRO."
                };
                if widgets::switch_row(ui, p, &mut self.cfg.close_to_tray, "Tetap jalan di tray saat ditutup", desc) {
                    self.save_app_settings();
                }
                ui.add_space(8.0);
                self.appearance_choice(ui, p);
                ui.add_space(8.0);
                self.updater.settings_row(ui, p);
            });

            widgets::section_title(ui, p, "Log");
            widgets::card(ui, p, |ui| {
                widgets::switch_row(ui, p, &mut self.show_logs, "Tampilkan log", "Untuk mencari tahu kalau ada masalah.");
                if self.show_logs {
                    ui.add_space(4.0);
                    self.log_view(ui, p, 180.0);
                }
            });

            ui.add_space(14.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(format!("SwingPRO {}", env!("CARGO_PKG_VERSION"))).small().color(p.weak));
            });
            ui.add_space(6.0);
        });
    }

    /// Layout and light / dark, applied at once.
    fn appearance_choice(&mut self, ui: &mut egui::Ui, p: &Pal) {
        let before = self.cfg.ui_style;
        ui.label(RichText::new("Tema").strong());
        let mut changed = widgets::segmented(ui, p, &mut self.cfg.ui_style, &[(UiStyle::Classic, "Klasik"), (UiStyle::Compact, "Ringkas")]);
        ui.add_space(8.0);
        ui.label(RichText::new("Warna").strong());
        let colors = [
            (Tint::Default, "Bawaan"),
            (Tint::Mint, "Mint"),
            (Tint::Sky, "Langit"),
            (Tint::Lavender, "Lavender"),
            (Tint::Rose, "Mawar"),
            (Tint::Peach, "Persik"),
        ]
        .map(|(t, name)| (t, name, theme::swatch(ui.ctx(), t)));
        changed |= widgets::swatches(ui, p, &mut self.cfg.tint, &colors);
        ui.add_space(8.0);
        ui.label(RichText::new("Mode").strong());
        changed |= widgets::segmented(
            ui,
            p,
            &mut self.cfg.appearance,
            &[(Appearance::System, "Sistem"), (Appearance::Light, "Terang"), (Appearance::Dark, "Gelap")],
        );
        if !changed {
            return;
        }
        theme::setup(ui.ctx(), &self.cfg);
        if self.cfg.ui_style != before {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::InnerSize(theme::window_size(self.cfg.ui_style)));
            // Stay where the choice is made.
            self.page = Page::Settings;
            self.topic = Some(compact::Topic::App);
        }
        self.save_app_settings();
    }

    fn log_view(&mut self, ui: &mut egui::Ui, p: &Pal, height: f32) {
        if ui.button("Salin log").clicked() {
            ui.ctx().copy_text(self.logs.lines().join("\n"));
        }
        egui::Frame::new().fill(p.field).corner_radius(8).inner_margin(8).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::both().max_height(height).stick_to_bottom(true).show(ui, |ui| {
                for line in self.logs.lines() {
                    ui.label(RichText::new(line).monospace().size(11.0));
                }
            });
        });
    }

    fn connection_section(&mut self, ui: &mut egui::Ui, p: &Pal) {
        widgets::section_title(ui, p, "Koneksi");
        widgets::card(ui, p, |ui| {
            ui.label(RichText::new("Link koneksi").strong());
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
            ui.label(RichText::new(LINK_HELP).small().color(p.weak));

            ui.add_space(12.0);
            jumper_ui::JumperUi::route_choice(ui, p, &mut self.cfg);

            ui.add_space(6.0);
            let desc = if self.service_ready() {
                if cfg!(windows) {
                    "Semua aplikasi lewat VPN, dijalankan oleh layanan SwingPRO (tanpa Administrator)."
                } else {
                    "Semua aplikasi lewat VPN, dijalankan oleh helper SwingPRO (sudah diberi izin administrator)."
                }
            } else {
                "Semua aplikasi lewat VPN. Butuh hak Administrator."
            };
            ui.add(egui::Label::new(RichText::new(desc).small().color(p.weak)).wrap());
        });
    }

    fn split_section(&mut self, ui: &mut egui::Ui, p: &Pal) {
        widgets::section_title(ui, p, "Split tunnel");
        widgets::card(ui, p, |ui| {
            widgets::segmented(
                ui,
                p,
                &mut self.cfg.split_mode,
                &[(SplitMode::Exclude, "Kecualikan"), (SplitMode::Include, "Hanya ini")],
            );
            let desc = match self.cfg.split_mode {
                SplitMode::Exclude => "Alamat di daftar ini TIDAK lewat VPN (pakai jaringan biasa).",
                SplitMode::Include => "HANYA alamat di daftar ini yang lewat VPN, sisanya jaringan biasa.",
            };
            ui.label(RichText::new(desc).small().color(p.weak));
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.rules_text)
                    .hint_text("satu aturan per baris, contoh:\nklikbca.com\n*.go.id\n*bank*\n192.168.*\n10.0.0.0/8")
                    .desired_rows(6)
                    .desired_width(f32::INFINITY)
                    .code_editor(),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(
                        RULES_HELP,
                    )
                    .small()
                    .color(p.weak),
                )
                .wrap(),
            );
        });
    }
}

impl eframe::App for App {
    /// Runs even while the window is hidden in the tray.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(unix)]
        self.elevation_done(ctx);
        #[cfg(target_os = "macos")]
        self.helper_ready(ctx);
        while let Ok(cmd) = self.cmds.try_recv() {
            match cmd {
                Cmd::Show => Self::show_window(ctx),
                Cmd::Toggle => self.tray_toggle(ctx),
                Cmd::Update => {
                    self.page = Page::Home;
                    self.updater.undismiss();
                    Self::show_window(ctx);
                }
                Cmd::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && self.cfg.close_to_tray
            && self.tray.is_some()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        self.jumpers.sync_node(&self.cfg, &jumper_ui::JumperUi::cert_dir(&self.cfg_path));
        let (phase, busy) = {
            let e = self.engine.lock().unwrap();
            (e.status().phase(), e.is_busy())
        };
        // This PC as a jumper: the other PCs go out the way this PC's own apps do.
        let on_vpn = phase == Phase::Connected && self.cfg.route == RouteMode::Vpn;
        self.jumpers.sync_via(&self.cfg, on_vpn);
        self.service_connect(ctx);
        self.updater.tick(ctx);
        if let Some(tray) = &mut self.tray {
            tray.update(&phase, busy);
            tray.set_update(self.updater.available());
        }
        if busy {
            // Keep stats, state and the tray fresh while something is happening.
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let (status, busy) = {
            let e = self.engine.lock().unwrap();
            (e.status(), e.is_busy())
        };
        let phase = status.phase();
        let p = theme::current(ui.ctx());

        if theme::is_compact(ui.ctx()) {
            self.compact(ui, &p, &status, &phase, busy);
        } else {
            egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(18, 14)).show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                match self.page {
                    Page::Home => self.home(ui, &p, &status, &phase, busy),
                    Page::Jumper | Page::Settings => self.settings(ui, &p, busy),
                }
            });
        }
        // "Cek status" goes through our own local proxy, while connected.
        let proxy = self.local_proxy(busy);
        self.monitor.show(ui.ctx(), &self.engine, app_icon(), proxy);
    }
}

impl App {
    /// The session's local proxy, while a session runs.
    /// (A proxy open to the network, 0.0.0.0, is still reached on this machine.)
    fn local_proxy(&self, busy: bool) -> Option<std::net::SocketAddr> {
        busy.then(|| self.cfg.listen.parse::<std::net::SocketAddr>().ok()).flatten().map(|mut a| {
            if a.ip().is_unspecified() {
                a.set_ip(if a.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() });
            }
            a
        })
    }

    /// Settings → Speed test (both layouts): only once connected.
    fn speed_section(&mut self, ui: &mut egui::Ui, p: &theme::Pal) {
        let connected = self.engine.lock().unwrap().status().phase() == Phase::Connected;
        let proxy = self.local_proxy(connected);
        self.speed.ui(ui, p, proxy, self.cfg.route == RouteMode::Vpn);
    }
}

fn icon() -> egui::IconData {
    egui::IconData { rgba: tray::logo_rgba(64, [79, 70, 229]), width: 64, height: 64 }
}

fn app_icon() -> Arc<egui::IconData> {
    static ICON: std::sync::OnceLock<Arc<egui::IconData>> = std::sync::OnceLock::new();
    ICON.get_or_init(|| Arc::new(icon())).clone()
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    // macOS: the root half (full VPN mode), started by the app; no window.
    #[cfg(target_os = "macos")]
    if args.iter().any(|a| a == "--helper") {
        std::process::exit(helper::run());
    }
    // Used by the installer: quit the running SwingPRO (exit code 0 once none runs).
    if args.iter().any(|a| a == "--quit") {
        std::process::exit(if single::ask_quit(Duration::from_secs(15)) { 0 } else { 1 });
    }
    let autoconnect = args.iter().any(|a| a == "--autoconnect");
    // --config <file>: use another config file (default: the per-user config dir)
    let cfg_path = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);
    let logs = LogBuffer::new(400);
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tun2proxy=warn,ipstack=warn,tun=warn")),
        )
        .with_ansi(false)
        .with_target(false)
        .with_writer(logs.clone())
        .init();
    swingproxy_core::fdlimit::raise();
    // A second launch only brings the running SwingPRO back. Checked before
    // cleanup_stale(): those "stale" routes may be the running one's VPN. After a
    // relaunch as Administrator the old process may still be exiting.
    let wait = if autoconnect { Duration::from_secs(8) } else { Duration::ZERO };
    let instance = match single::acquire(wait) {
        single::Instance::Other => return Ok(()),
        single::Instance::First(l) => Some(l),
        single::Instance::Unknown => None,
    };

    // VPN mode runs netsh/route: keep their cmd windows from popping up.
    swingproxy_core::console::hide_child_consoles();
    // Routes left behind if SwingPRO crashed or was killed last time; not
    // while the SwingPRO service is connected (those routes are its VPN).
    #[cfg(any(windows, target_os = "macos"))]
    let service_connected = swingproxy_core::service::snapshot().is_some_and(|s| s.busy);
    #[cfg(not(any(windows, target_os = "macos")))]
    let service_connected = false;
    if !service_connected {
        swingproxy_core::tun_mode::cleanup_stale();
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    let engine = Arc::new(Mutex::new(Backend::new(Engine::new(rt.handle().clone()))));
    let cfg = ClientConfig::load(&cfg_path).unwrap_or_default();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SwingPRO")
            .with_inner_size(theme::window_size(cfg.ui_style))
            .with_resizable(false)
            .with_maximize_button(false)
            .with_icon(icon()),
        ..Default::default()
    };
    let e2 = engine.clone();
    let rt_handle = rt.handle().clone();
    let result = eframe::run_native(
        "SwingPRO",
        options,
        Box::new(move |cc| {
            theme::setup(&cc.egui_ctx, &cfg);
            #[cfg(any(windows, target_os = "macos"))]
            {
                let (logs, ctx) = (logs.clone(), cc.egui_ctx.clone());
                let svc = swingproxy_core::service::ServiceClient::spawn(move |l| logs.push_line(l), move || ctx.request_repaint());
                if svc.available() {
                    if cfg!(windows) {
                        tracing::info!("layanan SwingPRO tersedia: mode VPN penuh tanpa Administrator");
                    } else {
                        tracing::info!("helper SwingPRO (root) tersedia: mode VPN penuh siap");
                    }
                }
                e2.lock().unwrap().attach(svc);
            }
            let (tx, rx) = mpsc::channel();
            if let Some(l) = instance {
                single::serve(l, tx.clone(), cc.egui_ctx.clone());
            }
            // Dock click after the window was closed (hidden) or minimized: show it.
            #[cfg(target_os = "macos")]
            {
                let (tx, ctx) = (tx.clone(), cc.egui_ctx.clone());
                macos::on_reopen(move || {
                    let _ = tx.send(Cmd::Show);
                    ctx.request_repaint();
                });
            }
            // Created here: macOS wants the event loop already running.
            let tray = match Tray::new(&cc.egui_ctx, tx) {
                Ok(t) => Some(t),
                Err(e) => {
                    tracing::warn!("system tray unavailable: {e}");
                    None
                }
            };
            Ok(Box::new(App::new(e2, cfg, cfg_path, logs, autoconnect, tray, rx, rt_handle)))
        }),
    );
    // Window closed: disconnect and restore network settings before exiting.
    engine.lock().unwrap().shutdown(Duration::from_secs(10));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_settings_become_the_full_vpn() {
        let old = ClientConfig { mode: Mode::Proxy, listen: "0.0.0.0:1080".into(), ..ClientConfig::default() };
        let c = always_full_vpn(old);
        assert_eq!((c.mode, c.listen.as_str()), (Mode::Tun, "127.0.0.1:1080"));
        let kept = always_full_vpn(ClientConfig { listen: "127.0.0.1:2080".into(), ..ClientConfig::default() });
        assert_eq!(kept.listen, "127.0.0.1:2080");
    }
}
