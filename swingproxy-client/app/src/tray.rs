//! System tray icon: closing the window hides SwingPRO here and the
//! connection keeps running. Windows: notification area, macOS: menu bar,
//! Linux: StatusNotifierItem over D-Bus (KDE, XFCE, Cinnamon, Ubuntu's GNOME;
//! plain GNOME needs the AppIndicator extension).

use eframe::egui;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use swingproxy_core::Phase;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// What the tray (or a second launch of the app) asks the window for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmd {
    Show,
    Toggle,
    Quit,
}

/// Connection state as the tray shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    Off,
    Busy,
    On,
    /// VPN unreachable, using the normal network.
    Direct,
    Failed,
}

impl Look {
    fn of(phase: &Phase) -> Look {
        match phase {
            Phase::Stopped => Look::Off,
            Phase::Connected => Look::On,
            Phase::Direct(_) => Look::Direct,
            Phase::Failed(_) => Look::Failed,
            Phase::Connecting | Phase::Reconnecting(_) | Phase::Stopping => Look::Busy,
        }
    }

    fn disc(self) -> [u8; 3] {
        match self {
            Look::Off => [120, 124, 136],
            Look::Busy | Look::Direct => [217, 119, 6],
            Look::On => [79, 70, 229],
            Look::Failed => [220, 38, 38],
        }
    }

    fn tooltip(self) -> &'static str {
        match self {
            Look::Off => "SwingPRO — tidak terhubung",
            Look::Busy => "SwingPRO — menghubungkan…",
            Look::On => "SwingPRO — terhubung",
            Look::Direct => "SwingPRO — server tidak terjangkau, pakai jaringan biasa",
            Look::Failed => "SwingPRO — gagal tersambung",
        }
    }
}

/// The SwingPRO logo (white arc + dot on a disc) as `n`×`n` RGBA.
pub fn logo_rgba(n: u32, disc: [u8; 3]) -> Vec<u8> {
    let mut rgba = Vec::with_capacity((n * n * 4) as usize);
    let s = n as f32 / 64.0; // drawn on a 64 px grid
    let c = (n as f32 - 1.0) / 2.0;
    for y in 0..n {
        for x in 0..n {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt() / s;
            let px = if d <= 31.0 {
                if ((17.0..=23.0).contains(&d) && (y as f32) < c + 6.0 * s) || d <= 6.0 {
                    [255, 255, 255, 255] // arc + dot
                } else {
                    [disc[0], disc[1], disc[2], 255]
                }
            } else {
                [0, 0, 0, 0]
            };
            rgba.extend_from_slice(&px);
        }
    }
    rgba
}

fn tray_icon(look: Look) -> Option<Icon> {
    const N: u32 = 32;
    Icon::from_rgba(logo_rgba(N, look.disc()), N, N).ok()
}

pub struct Tray {
    icon: TrayIcon,
    toggle: MenuItem,
    shown: Option<(Look, bool)>,
}

impl Tray {
    /// Must run on the main thread with the event loop already running
    /// (macOS), i.e. from eframe's app creator.
    pub fn new(ctx: &egui::Context, tx: Sender<Cmd>) -> Result<Tray, String> {
        let show = MenuItem::with_id("show", "Buka SwingPRO", true, None);
        let toggle = MenuItem::with_id("toggle", "Sambungkan", true, None);
        let quit = MenuItem::with_id("quit", "Keluar", true, None);
        let menu = Menu::with_items(&[&show, &toggle, &PredefinedMenuItem::separator(), &quit])
            .map_err(|e| e.to_string())?;

        // Events arrive on the tray's thread (Linux) or inside the event
        // loop: pass them on and wake the app, even when its window is hidden.
        let send = {
            let ctx = ctx.clone();
            move |cmd: Cmd| {
                let _ = tx.send(cmd);
                ctx.request_repaint();
            }
        };
        let s = send.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| match e.id.as_ref() {
            "show" => s(Cmd::Show),
            "toggle" => s(Cmd::Toggle),
            "quit" => s(Cmd::Quit),
            _ => {}
        })));
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| match e {
            TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. }
            | TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } => send(Cmd::Show),
            _ => {}
        }));

        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(Look::Off.tooltip())
            .with_icon(tray_icon(Look::Off).ok_or("bad tray icon")?)
            // Left click opens the window; the menu is on right click.
            // macOS menu bar items open their menu on any click.
            .with_menu_on_left_click(cfg!(target_os = "macos"))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Tray { icon, toggle, shown: None })
    }

    /// Reflect the connection state. Cheap when nothing changed.
    pub fn update(&mut self, phase: &Phase, busy: bool) {
        let look = Look::of(phase);
        if self.shown == Some((look, busy)) {
            return;
        }
        self.shown = Some((look, busy));
        let _ = self.icon.set_icon(tray_icon(look));
        let _ = self.icon.set_tooltip(Some(look.tooltip()));
        self.toggle.set_text(if busy { "Putuskan" } else { "Sambungkan" });
        self.toggle.set_enabled(!matches!(phase, Phase::Stopping));
    }
}
