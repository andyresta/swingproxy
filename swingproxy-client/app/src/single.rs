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
/// Asks the running SwingPRO to quit for real (disconnect, restore the
/// network): the installer uses it, since closing the window only hides it.
const QUIT: &[u8] = b"swingpro:quit\n";
const QUIT_ACK: &[u8] = b"ok\n";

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

/// `swingpro --quit`: asks the running SwingPRO to quit and waits until it
/// has (at most `wait`). True when none runs any more; false when it did not
/// answer (an older version, which ignores the request) or is still exiting.
pub fn ask_quit(wait: Duration) -> bool {
    let addr = addr();
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) else {
        return true; // not running
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut ack = [0u8; 8];
    let acked = s.write_all(QUIT).is_ok() && s.read(&mut ack).is_ok_and(|n| ack[..n] == *QUIT_ACK);
    if !acked {
        return false;
    }
    // The port is free once the process has exited.
    let until = Instant::now() + wait;
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(200));
        if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err() {
            return true;
        }
    }
    false
}

/// Answer later launches: each one that says hello brings the window back;
/// `--quit` makes it quit.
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
                } else if buf[..n] == *QUIT {
                    let _ = tx.send(Cmd::Quit);
                    let _ = s.write_all(QUIT_ACK);
                    ctx.request_repaint();
                }
            }
        })
        .ok();
}
