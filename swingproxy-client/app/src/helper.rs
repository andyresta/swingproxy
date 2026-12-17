//! macOS: `swingpro --helper`, the root half of SwingPRO.
//!
//! Started by the app (as the user) through the macOS password dialog when
//! full VPN mode needs root. It owns the TUN, routes and DNS and answers the
//! app over a Unix socket (`swingproxy_core::service`). The window stays a
//! normal user app, so the Dock, the menu bar icon and close/minimize work.
//!
//! It quits by itself once nothing is connected and the app has stopped
//! asking (the app polls every 2 s while open), restoring the network first.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use swingproxy_core::Engine;
use swingproxy_core::service::{self, LogRing};
use tokio_util::sync::CancellationToken;

const IDLE: Duration = Duration::from_secs(30);
const STOP_TIME: Duration = Duration::from_secs(10);

pub fn run() -> i32 {
    let logs = init_logging();
    swingproxy_core::fdlimit::raise();
    let Some((uid, _)) = swingproxy_core::privilege::invoking_user() else {
        eprintln!("swingpro --helper: jalankan sebagai root lewat aplikasi SwingPRO (SWINGPRO_UID/SUDO_UID tidak ada)");
        return 2;
    };
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return 1;
        }
    };
    let engine = Arc::new(Mutex::new(Engine::new(rt.handle().clone())));
    // Routes/DNS left behind if a helper crashed or the Mac lost power.
    swingproxy_core::tun_mode::cleanup_stale();
    tracing::info!("helper SwingPRO {} berjalan (root) untuk uid {uid}", env!("CARGO_PKG_VERSION"));

    let stop = CancellationToken::new();
    {
        let stop = stop.clone();
        rt.spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
                return;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            stop.cancel();
        });
    }
    let served = rt.block_on(service::serve(engine.clone(), logs, stop, uid, Some(IDLE)));
    // Disconnect and restore the network before the process ends.
    engine.lock().unwrap().shutdown(STOP_TIME);
    match served {
        Ok(()) => {
            tracing::info!("helper SwingPRO berhenti");
            0
        }
        Err(e) => {
            tracing::warn!("socket helper SwingPRO tidak bisa dibuka: {e}");
            1
        }
    }
}

// ------------------------------------------------------------ logging

/// Log lines go to a ring the app reads.
fn init_logging() -> Arc<LogRing> {
    let ring = Arc::new(LogRing::new(500));
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tun2proxy=warn,ipstack=warn,tun=warn")),
        )
        .with_ansi(false)
        .with_target(false)
        .with_writer(RingWriter(ring.clone()))
        .init();
    ring
}

#[derive(Clone)]
struct RingWriter(Arc<LogRing>);

struct Line {
    buf: Vec<u8>,
    ring: Arc<LogRing>,
}

impl io::Write for Line {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.buf);
        for l in text.lines().filter(|l| !l.trim().is_empty()) {
            self.ring.push(l);
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RingWriter {
    type Writer = Line;
    fn make_writer(&'a self) -> Line {
        Line { buf: Vec::with_capacity(256), ring: self.0.clone() }
    }
}
