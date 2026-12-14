//! Full VPN mode without running the app as Administrator.
//!
//! A background service (Windows: `swingpro-svc.exe`, installed by the
//! installer, runs as SYSTEM; macOS: `swingpro --helper`, started by the app
//! through the password dialog, runs as root) owns the TUN, routes and DNS. The app runs as
//! the normal user and only asks it to connect, disconnect and report status.
//!
//! Protocol: one JSON request line per connection, one JSON response line
//! back (see [`Request`] / [`Response`]).

use crate::config::{ClientConfig, Mode};
use crate::engine::{Engine, Phase};
use crate::monitor::{MonitorQuery, MonitorView};
use crate::tunnel::EchState;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

#[cfg(windows)]
mod pipe;
#[cfg(windows)]
pub use pipe::*;

#[cfg(target_os = "macos")]
mod unix;
#[cfg(target_os = "macos")]
pub use unix::*;

#[cfg(any(windows, target_os = "macos"))]
mod client;
#[cfg(any(windows, target_os = "macos"))]
pub use client::*;

/// The Windows service's name (also its key in the service manager).
pub const SERVICE_NAME: &str = "SwingPRO";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Connect in full VPN mode with this configuration.
    Start { config: ClientConfig },
    Stop,
    /// State, plus log lines numbered `log_from` and later.
    Status { log_from: u64 },
    /// The connection monitor (which app goes where).
    Monitor { query: MonitorQuery },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Ok,
    Error(String),
    Status(Snapshot),
    Monitor(MonitorView),
}

/// What the app shows, as seen by the service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// A session is running or still shutting down.
    pub busy: bool,
    pub phase: Phase,
    pub tx: u64,
    pub rx: u64,
    pub ech: EchState,
    pub connected_secs: Option<u64>,
    /// Jumper mode: the jumpers and which are active.
    #[serde(default)]
    pub jumpers: Vec<crate::jumper::pool::JumperStatus>,
    /// Mix: the VPN is down and the jumpers carry the traffic.
    #[serde(default)]
    pub backup: bool,
    /// Mix: destinations sent to jumpers because the VPN could not reach them.
    #[serde(default)]
    pub remembered: usize,
    pub logs: Vec<String>,
    /// Number of the next log line (the `log_from` of the next request).
    pub log_next: u64,
}

impl Snapshot {
    pub fn of(engine: &Engine, logs: &LogRing, log_from: u64) -> Snapshot {
        let s = engine.status();
        let (logs, log_next) = logs.since(log_from);
        Snapshot {
            busy: engine.is_busy(),
            phase: s.phase(),
            tx: s.counters.tx.load(Ordering::Relaxed),
            rx: s.counters.rx.load(Ordering::Relaxed),
            ech: s.ech.get(),
            connected_secs: s.connected_for().map(|d| d.as_secs()),
            jumpers: s.jumpers(),
            backup: s.on_backup(),
            remembered: s.remembered(),
            logs,
            log_next,
        }
    }
}

/// The service only runs full VPN mode, with its local proxy on this machine
/// only (it runs as SYSTEM: no open proxy on the network from a user's request).
pub fn check_request_config(cfg: &ClientConfig) -> Result<(), String> {
    if cfg.mode != Mode::Tun {
        return Err("layanan SwingPRO hanya menjalankan mode VPN penuh".into());
    }
    match cfg.listen.parse::<SocketAddr>() {
        Ok(a) if a.ip().is_loopback() => Ok(()),
        _ => Err(format!(
            "alamat proxy lokal {} tidak diizinkan untuk mode VPN penuh: pakai 127.0.0.1:PORT",
            cfg.listen
        )),
    }
}

/// Answers one request (the transport is the caller's business).
pub fn handle(engine: &Mutex<Engine>, logs: &LogRing, req: Request) -> Response {
    let mut engine = engine.lock().unwrap();
    match req {
        Request::Start { config } => {
            if let Err(e) = check_request_config(&config) {
                return Response::Error(e);
            }
            if !engine.is_busy() {
                tracing::info!("permintaan sambung dari aplikasi");
                engine.start(config);
            }
            Response::Ok
        }
        Request::Stop => {
            if engine.is_busy() {
                tracing::info!("permintaan putus dari aplikasi");
            }
            engine.stop();
            Response::Ok
        }
        Request::Status { log_from } => Response::Status(Snapshot::of(&engine, logs, log_from)),
        Request::Monitor { query } => {
            let monitor = engine.monitor();
            drop(engine); // the view takes a moment: do not hold up start/stop
            Response::Monitor(monitor.view(&query))
        }
    }
}

/// The service's recent log lines, numbered so the app can fetch only new ones.
pub struct LogRing {
    inner: Mutex<(VecDeque<String>, u64)>,
    cap: usize,
}

impl LogRing {
    pub fn new(cap: usize) -> LogRing {
        LogRing { inner: Mutex::new((VecDeque::with_capacity(cap), 0)), cap }
    }

    pub fn push(&self, line: &str) {
        let mut g = self.inner.lock().unwrap();
        if g.0.len() == self.cap {
            g.0.pop_front();
        }
        g.0.push_back(line.to_string());
        g.1 += 1;
    }

    /// Lines numbered `from` and later (those still kept), and the next number.
    pub fn since(&self, from: u64) -> (Vec<String>, u64) {
        let g = self.inner.lock().unwrap();
        let (lines, next) = (&g.0, g.1);
        let first = next - lines.len() as u64;
        let skip = from.saturating_sub(first).min(lines.len() as u64) as usize;
        (lines.iter().skip(skip).cloned().collect(), next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_ring_numbers_and_drops_old_lines() {
        let r = LogRing::new(3);
        assert_eq!(r.since(0), (vec![], 0));
        for l in ["a", "b", "c", "d"] {
            r.push(l);
        }
        // "a" (0) was dropped; asking from 0 gives what is left.
        assert_eq!(r.since(0), (vec!["b".into(), "c".into(), "d".into()], 4));
        assert_eq!(r.since(3), (vec!["d".into()], 4));
        assert_eq!(r.since(4), (vec![], 4));
        assert_eq!(r.since(u64::MAX), (vec![], 4));
    }

    #[test]
    fn protocol_round_trip() {
        let cfg = ClientConfig { mode: Mode::Tun, ..ClientConfig::default() };
        let monitor = Request::Monitor { query: MonitorQuery { app: Some("chrome.exe".into()) } };
        for req in [Request::Start { config: cfg }, Request::Stop, Request::Status { log_from: 7 }, monitor] {
            let text = serde_json::to_string(&req).unwrap();
            assert!(!text.contains('\n'));
            let back: Request = serde_json::from_str(&text).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), text);
        }
        let snap = Snapshot {
            busy: true,
            phase: Phase::Reconnecting("putus".into()),
            tx: 1,
            rx: 2,
            ech: EchState::Retrying,
            connected_secs: Some(5),
            jumpers: vec![crate::jumper::pool::JumperStatus { addr: "10.0.0.1".into(), alive: Some(true), ..Default::default() }],
            backup: true,
            remembered: 3,
            logs: vec!["x".into()],
            log_next: 9,
        };
        let text = serde_json::to_string(&Response::Status(snap.clone())).unwrap();
        match serde_json::from_str::<Response>(&text).unwrap() {
            Response::Status(s) => assert_eq!(s, snap),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn service_runs_only_vpn_mode_on_loopback() {
        let mut cfg = ClientConfig { mode: Mode::Tun, ..ClientConfig::default() };
        assert!(check_request_config(&cfg).is_ok());
        cfg.listen = "0.0.0.0:1080".into();
        assert!(check_request_config(&cfg).is_err());
        cfg.listen = "[::1]:1080".into();
        assert!(check_request_config(&cfg).is_ok());
        cfg.mode = Mode::Proxy;
        assert!(check_request_config(&cfg).is_err());
    }
}
