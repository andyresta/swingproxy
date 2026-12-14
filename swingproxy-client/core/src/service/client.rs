//! The app's side of the service, whatever the transport (Windows named
//! pipe, macOS Unix socket): [`ServiceClient`] mirrors the service's state
//! for the UI, using the transport's [`request`](super::request).

use super::{Request, Response, Snapshot, request};
use crate::config::ClientConfig;
use crate::engine::{Phase, Status};
use crate::monitor::{MonitorQuery, MonitorView};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Remote {
    /// The service answered the last poll.
    reachable: bool,
    busy: bool,
    /// A start/stop was asked and not yet seen by the service.
    pending: bool,
}

/// The app's view of the service: like [`Engine`](crate::engine::Engine), but the work happens in
/// the service. A thread polls it (every 0.5 s while connected, 2 s idle)
/// and mirrors its state into [`ServiceClient::status`].
pub struct ServiceClient {
    cmds: mpsc::Sender<Request>,
    status: Arc<Status>,
    remote: Arc<Mutex<Remote>>,
    monitor: Arc<Mutex<MonitorWant>>,
}

/// The connection monitor, fetched only while the app shows it.
#[derive(Default)]
struct MonitorWant {
    query: MonitorQuery,
    asked: Option<Instant>,
    view: Option<MonitorView>,
}

/// The monitor stops being fetched this long after the app last asked.
const MONITOR_IDLE: Duration = Duration::from_secs(3);

impl ServiceClient {
    /// `on_log`: each new log line of the service. `wake`: something changed
    /// (repaint the UI).
    pub fn spawn(on_log: impl Fn(&str) + Send + 'static, wake: impl Fn() + Send + 'static) -> ServiceClient {
        let (tx, rx) = mpsc::channel();
        let status = Arc::new(Status::default());
        let remote = Arc::new(Mutex::new(Remote::default()));
        let monitor = Arc::new(Mutex::new(MonitorWant::default()));
        let mut w = Worker {
            status: status.clone(),
            remote: remote.clone(),
            monitor: monitor.clone(),
            log_from: 0,
            on_log: Box::new(on_log),
            wake: Box::new(wake),
        };
        // The first answer right away: the app decides on it at start.
        w.poll();
        std::thread::Builder::new().name("swingpro-service".into()).spawn(move || w.run(rx)).ok();
        ServiceClient { cmds: tx, status, remote, monitor }
    }

    /// The latest connection monitor view (refreshed in the background while
    /// the app keeps asking; a new `query` is fetched right away).
    pub fn monitor_view(&self, query: MonitorQuery) -> Option<MonitorView> {
        let mut m = self.monitor.lock().unwrap();
        let fresh = m.query != query || m.asked.is_none_or(|t| t.elapsed() > MONITOR_IDLE);
        m.query = query.clone();
        m.asked = Some(Instant::now());
        if fresh {
            let _ = self.cmds.send(Request::Monitor { query });
        }
        m.view.clone()
    }

    /// The service is installed, running and answering.
    pub fn available(&self) -> bool {
        self.remote.lock().unwrap().reachable
    }

    pub fn is_busy(&self) -> bool {
        let r = self.remote.lock().unwrap();
        r.busy || r.pending
    }

    pub fn status(&self) -> Arc<Status> {
        self.status.clone()
    }

    pub fn start(&self, config: ClientConfig) {
        self.remote.lock().unwrap().pending = true;
        self.status.show(Phase::Connecting);
        let _ = self.cmds.send(Request::Start { config });
    }

    pub fn stop(&self) {
        if self.is_busy() {
            self.remote.lock().unwrap().pending = true;
            self.status.show(Phase::Stopping);
        }
        let _ = self.cmds.send(Request::Stop);
    }

    /// Stops and waits (up to `timeout`) until the service has restored the network.
    pub fn shutdown(&self, timeout: Duration) {
        if !self.is_busy() {
            return;
        }
        self.stop();
        let until = Instant::now() + timeout;
        while self.is_busy() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

struct Worker {
    status: Arc<Status>,
    remote: Arc<Mutex<Remote>>,
    monitor: Arc<Mutex<MonitorWant>>,
    log_from: u64,
    on_log: Box<dyn Fn(&str) + Send>,
    wake: Box<dyn Fn() + Send>,
}

impl Worker {
    fn run(mut self, rx: mpsc::Receiver<Request>) {
        loop {
            let watched = self.monitor_wanted();
            let wait = if self.remote.lock().unwrap().busy {
                Duration::from_millis(500)
            } else if watched {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(2)
            };
            match rx.recv_timeout(wait) {
                Ok(Request::Monitor { .. }) => {
                    self.fetch_monitor();
                    continue; // a new selection: no status round needed
                }
                Ok(cmd) => self.send(cmd),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.poll();
            if self.monitor_wanted() {
                self.fetch_monitor();
            }
            let done = {
                let mut r = self.remote.lock().unwrap();
                std::mem::take(&mut r.pending)
            };
            if done {
                (self.wake)();
            }
        }
    }

    fn monitor_wanted(&self) -> bool {
        self.monitor.lock().unwrap().asked.is_some_and(|t| t.elapsed() < MONITOR_IDLE)
    }

    fn fetch_monitor(&mut self) {
        let query = self.monitor.lock().unwrap().query.clone();
        if let Ok(Response::Monitor(v)) = request(&Request::Monitor { query }) {
            self.monitor.lock().unwrap().view = Some(v);
            (self.wake)();
        }
    }

    fn send(&mut self, cmd: Request) {
        let failed = match request(&cmd) {
            Ok(Response::Error(e)) => Some(e),
            Ok(_) => None,
            Err(e) => Some(format!("layanan SwingPRO tidak bisa dihubungi: {e}")),
        };
        if let Some(e) = failed {
            tracing::warn!("{e}");
            if matches!(cmd, Request::Start { .. }) {
                self.status.show(Phase::Failed(e));
            }
        }
    }

    fn poll(&mut self) {
        let snap = match request(&Request::Status { log_from: self.log_from }) {
            Ok(Response::Status(s)) => Some(s),
            _ => None,
        };
        let mut r = self.remote.lock().unwrap();
        let before = (r.reachable, r.busy);
        match snap {
            Some(s) => {
                for l in &s.logs {
                    (self.on_log)(l);
                }
                self.log_from = s.log_next;
                self.status.mirror(&s);
                r.reachable = true;
                r.busy = s.busy;
            }
            None => {
                if r.busy {
                    self.status.show(Phase::Failed("layanan SwingPRO berhenti".into()));
                }
                r.reachable = false;
                r.busy = false;
            }
        }
        if before != (r.reachable, r.busy) || r.busy {
            drop(r);
            (self.wake)();
        }
    }
}

/// For callers that only need one look (e.g. before cleaning up stale routes).
pub fn snapshot() -> Option<Snapshot> {
    match request(&Request::Status { log_from: u64::MAX }) {
        Ok(Response::Status(s)) => Some(s),
        _ => None,
    }
}

