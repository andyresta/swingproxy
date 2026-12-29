//! Updates in the window: asks GitHub for a newer SwingPRO now and then,
//! shows a banner, and on "Update sekarang" downloads the installer, checks
//! its signature and starts it (Windows asks UAC; the installer closes
//! SwingPRO and opens it again). Elsewhere the button opens the download page.

use crate::theme::Pal;
use crate::widgets;
use eframe::egui::{self, RichText};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_core::update::{self, Downloaded, Release};

/// First check this long after the start (the connection comes first).
const FIRST_CHECK: Duration = Duration::from_secs(20);
const EVERY: Duration = Duration::from_secs(6 * 3600);
/// After a failed check (no network yet, GitHub busy).
const RETRY: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Default, PartialEq)]
enum Job {
    #[default]
    Idle,
    Checking,
    /// Bytes done, total.
    Downloading(u64, u64),
    /// The UAC prompt is open.
    Approving,
    /// The installer runs: it closes SwingPRO.
    Installing,
}

#[derive(Debug, Clone, Default)]
struct Shared {
    job: Job,
    release: Option<Release>,
    /// Downloaded and checked: "Coba lagi" after a refused UAC skips the download.
    downloaded: Option<Downloaded>,
    error: Option<String>,
    /// The last check found nothing newer.
    up_to_date: bool,
    /// The last check was asked for in the settings: show its answer there.
    manual: bool,
    checked_at: Option<Instant>,
    failed_at: Option<Instant>,
}

pub struct Updater {
    rt: tokio::runtime::Handle,
    shared: Arc<Mutex<Shared>>,
    started: Instant,
    /// "Nanti" for this version: no banner until a newer one (or the next start).
    dismissed: Option<String>,
}

impl Updater {
    pub fn new(rt: tokio::runtime::Handle) -> Updater {
        Updater { rt, shared: Arc::default(), started: Instant::now(), dismissed: None }
    }

    /// The version waiting to be installed, for the tray.
    pub fn available(&self) -> Option<String> {
        self.shared.lock().unwrap().release.as_ref().map(|r| r.version.clone())
    }

    /// Called every frame (also while hidden in the tray): checks when due.
    pub fn tick(&mut self, ctx: &egui::Context) {
        let next = {
            let s = self.shared.lock().unwrap();
            if s.job != Job::Idle {
                return;
            }
            match (s.checked_at, s.failed_at) {
                (_, Some(f)) if s.checked_at.is_none_or(|c| f > c) => f + RETRY,
                (Some(c), _) => c + EVERY,
                (None, _) => self.started + FIRST_CHECK,
            }
        };
        let now = Instant::now();
        if now >= next {
            self.check(ctx, false);
        } else {
            // Wakes the app for the next check even when nothing else happens.
            ctx.request_repaint_after(next - now);
        }
    }

    fn check(&self, ctx: &egui::Context, manual: bool) {
        {
            let mut s = self.shared.lock().unwrap();
            if s.job != Job::Idle {
                return;
            }
            s.job = Job::Checking;
            s.manual = manual;
            s.error = None;
        }
        let (shared, ctx) = (self.shared.clone(), ctx.clone());
        self.rt.spawn(async move {
            let r = update::check().await;
            let mut s = shared.lock().unwrap();
            s.job = Job::Idle;
            match r {
                Ok(found) => {
                    if let Some(rel) = &found {
                        tracing::info!("pembaruan tersedia: SwingPRO {} (sekarang {})", rel.version, update::current());
                    }
                    if found.as_ref().map(|r| &r.version) != s.release.as_ref().map(|r| &r.version) {
                        s.downloaded = None;
                    }
                    s.up_to_date = found.is_none();
                    s.release = found;
                    s.checked_at = Some(Instant::now());
                    s.failed_at = None;
                }
                Err(e) => {
                    tracing::info!("cek pembaruan gagal: {e}");
                    s.failed_at = Some(Instant::now());
                    if s.manual {
                        s.error = Some(format!("Cek pembaruan gagal: {e}"));
                    }
                }
            }
            ctx.request_repaint();
        });
    }

    /// Download (if needed), check and start the installer; `reconnect`:
    /// the new SwingPRO connects again by itself.
    fn install(&self, ctx: &egui::Context, reconnect: bool) {
        let (rel, have) = {
            let mut s = self.shared.lock().unwrap();
            let Some(rel) = s.release.clone() else { return };
            if s.job != Job::Idle {
                return;
            }
            s.error = None;
            s.job = Job::Downloading(0, rel.installer.as_ref().map_or(0, |i| i.size));
            (rel, s.downloaded.clone())
        };
        let Some(inst) = rel.installer.clone() else { return };
        let (shared, ctx) = (self.shared.clone(), ctx.clone());
        self.rt.spawn(async move {
            let got = match have {
                Some(d) => Ok(d),
                None => {
                    let (sh, c) = (shared.clone(), ctx.clone());
                    update::download(&inst, move |done, total| {
                        sh.lock().unwrap().job = Job::Downloading(done, total);
                        c.request_repaint();
                    })
                    .await
                }
            };
            let d = match got {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("unduh pembaruan gagal: {e}");
                    let mut s = shared.lock().unwrap();
                    s.job = Job::Idle;
                    s.error = Some(format!("Unduhan gagal: {e}"));
                    ctx.request_repaint();
                    return;
                }
            };
            tracing::info!("installer {} diunduh, tanda tangan cocok", inst.name);
            {
                let mut s = shared.lock().unwrap();
                s.downloaded = Some(d.clone());
                s.job = Job::Approving;
            }
            ctx.request_repaint();
            // The UAC prompt blocks until answered: not on the runtime's threads.
            let r = tokio::task::spawn_blocking(move || run_installer(&d, reconnect)).await.unwrap_or_else(|e| Err(e.to_string()));
            let mut s = shared.lock().unwrap();
            match r {
                Ok(()) => {
                    tracing::info!("installer SwingPRO {} berjalan", rel.version);
                    s.job = Job::Installing;
                }
                Err(e) => {
                    s.job = Job::Idle;
                    s.error = Some(e);
                }
            }
            ctx.request_repaint();
        });
    }

    /// The banner on the home page, while a newer version is known.
    pub fn banner(&mut self, ui: &mut egui::Ui, p: &Pal, busy: bool) {
        let s = self.shared.lock().unwrap().clone();
        let Some(rel) = &s.release else { return };
        let active = !matches!(s.job, Job::Idle | Job::Checking);
        if self.dismissed.as_ref() == Some(&rel.version) && !active && s.error.is_none() {
            return;
        }
        widgets::banner(ui, p.accent, |ui| {
            ui.label(RichText::new(format!("SwingPRO {} tersedia", rel.version)).strong().color(p.accent));
            match s.job {
                Job::Downloading(done, total) => {
                    let f = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                    ui.label(RichText::new("Mengunduh pembaruan…").small());
                    ui.add(egui::ProgressBar::new(f).show_percentage().desired_height(14.0));
                }
                Job::Approving => {
                    ui.label(RichText::new("Klik \"Yes\" di jendela izin Windows (UAC) untuk memasang.").small());
                }
                Job::Installing => {
                    ui.label(RichText::new("Memasang pembaruan… SwingPRO tertutup sebentar lalu terbuka lagi.").small());
                }
                Job::Idle | Job::Checking => {
                    ui.label(RichText::new(format!("Versi Anda {}.", update::current())).small().color(p.weak));
                    if let Some(e) = &s.error {
                        ui.add(egui::Label::new(RichText::new(e).small().color(p.err)).wrap());
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if rel.installer.is_some() {
                            let label = if s.error.is_some() { "Coba lagi" } else { "Update sekarang" };
                            if ui.button(RichText::new(label).strong()).clicked() {
                                self.install(ui.ctx(), busy);
                            }
                            if ui.button("Lihat perubahan").clicked() {
                                let _ = update::open_page(&rel.page);
                            }
                        } else if ui.button(RichText::new("Buka halaman unduhan").strong()).clicked() {
                            let _ = update::open_page(&rel.page);
                        }
                        if ui.button("Nanti").clicked() {
                            self.dismissed = Some(rel.version.clone());
                            self.shared.lock().unwrap().error = None;
                        }
                    });
                }
            }
        });
        ui.add_space(8.0);
    }

    /// In the settings: the version, "Periksa pembaruan" and its answer.
    pub fn settings_row(&mut self, ui: &mut egui::Ui, p: &Pal) {
        let s = self.shared.lock().unwrap().clone();
        ui.horizontal(|ui| {
            ui.label(RichText::new("Pembaruan").strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let checking = s.job == Job::Checking;
                let label = if checking { "Memeriksa…" } else { "Periksa pembaruan" };
                if ui.add_enabled(s.job == Job::Idle, egui::Button::new(label)).clicked() {
                    self.dismissed = None;
                    self.check(ui.ctx(), true);
                }
            });
        });
        let (text, color) = match (&s.release, &s.error) {
            (_, Some(e)) if s.manual && s.release.is_none() => (e.clone(), p.err),
            (Some(r), _) => (format!("Versi {} tersedia (Anda {}): lihat halaman utama.", r.version, update::current()), p.accent),
            (None, _) if s.up_to_date && s.manual => (format!("SwingPRO {} sudah versi terbaru.", update::current()), p.weak),
            _ => (format!("Versi {}. Diperiksa otomatis tiap 6 jam.", update::current()), p.weak),
        };
        ui.add(egui::Label::new(RichText::new(text).small().color(color)).wrap());
    }

    /// Settings asked from elsewhere: show the banner again.
    pub fn undismiss(&mut self) {
        self.dismissed = None;
    }
}

#[cfg(windows)]
fn run_installer(d: &Downloaded, reconnect: bool) -> Result<(), String> {
    update::install(d, reconnect).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn run_installer(_: &Downloaded, _: bool) -> Result<(), String> {
    Err("pasang otomatis hanya di Windows".into())
}
