//! One SwingPRO per user. The first one listens on a loopback port; a second
//! launch asks it to show its window and exits, instead of starting a second
//! VPN next to the first (likely, now that closing only hides to the tray).

use crate::tray::Cmd;
use eframe::egui;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

const HELLO: &[u8] = b"swingpro:show\n";

/// Per user, so two accounts on one machine don't find each other.
fn addr() -> SocketAddr {
    // As root (password prompt or sudo) still the user's port: the relaunch
    // keeps USER, sudo sets SUDO_USER.
    let user = std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USERNAME"))
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    let h = user.bytes().fold(5381u32, |h, b| h.wrapping_mul(33) ^ b as u32);
    SocketAddr::from((Ipv4Addr::LOCALHOST, 47_100 + (h % 800) as u16))
}

pub enum Instance {
    /// We are the one: keep this and pass it to [`serve`].
    First(TcpListener),
    /// Another SwingPRO is running and was asked to show itself.
    Other,
    /// The port is held by something else: run without the check.
    Unknown,
}

/// `wait`: keep trying to take the port this long first. Used when the app
/// relaunches itself (as Administrator) while the old process is exiting.
pub fn acquire(wait: Duration) -> Instance {
    let addr = addr();
    let until = Instant::now() + wait;
    loop {
        if let Ok(l) = TcpListener::bind(addr) {
            return Instance::First(l);
        }
        if Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    match TcpStream::connect_timeout(&addr, Duration::from_millis(800)) {
        Ok(mut s) => {
            let _ = s.write_all(HELLO);
            Instance::Other
        }
        Err(_) => Instance::Unknown,
    }
}

/// Answer later launches: each one that says hello brings the window back.
pub fn serve(listener: TcpListener, tx: Sender<Cmd>, ctx: egui::Context) {
    std::thread::Builder::new()
        .name("single-instance".into())
        .spawn(move || {
            for mut s in listener.incoming().flatten() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0u8; 32];
                let n = s.read(&mut buf).unwrap_or(0);
                if buf[..n] == *HELLO {
                    let _ = tx.send(Cmd::Show);
                    ctx.request_repaint();
                }
            }
        })
        .ok();
}
