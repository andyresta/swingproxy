//! Windows transport: a named pipe served by the SwingPRO service (SYSTEM).
//!
//! Security:
//! * remote clients are refused, and only the machine's interactive users
//!   (plus SYSTEM and Administrators) may open the pipe;
//! * users may read and write but not create pipe instances, so only the
//!   service (or an Administrator) can serve it;
//! * the app checks that the process at the other end is the running
//!   service before sending anything (the request holds the secret link).

use super::{LogRing, Request, Response, SERVICE_NAME, Snapshot, handle};
use crate::config::ClientConfig;
use crate::engine::{Engine, Phase, Status};
use crate::monitor::{MonitorQuery, MonitorView};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

pub const PIPE_NAME: &str = r"\\.\pipe\SwingPRO";

/// SYSTEM and Administrators: everything. Interactive users: read, write
/// data and attributes, but not FILE_APPEND_DATA (= create a pipe instance).
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";
const MAX_REQUEST: u64 = 256 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------- server

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// Only read by the OS while creating pipe instances.
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    fn new(sddl: &str) -> io::Result<SecurityDescriptor> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(SecurityDescriptor(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn create(name: &str, sd: &SecurityDescriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, &mut sa as *mut SECURITY_ATTRIBUTES as *mut core::ffi::c_void)
    }
}

/// Serves the app until `stop`. Fails if the pipe cannot be created (for
/// example another process holds its name).
pub async fn serve(engine: Arc<Mutex<Engine>>, logs: Arc<LogRing>, stop: CancellationToken) -> io::Result<()> {
    serve_on(PIPE_NAME, PIPE_SDDL, engine, logs, stop).await
}

pub async fn serve_on(
    name: &str,
    sddl: &str,
    engine: Arc<Mutex<Engine>>,
    logs: Arc<LogRing>,
    stop: CancellationToken,
) -> io::Result<()> {
    let sd = SecurityDescriptor::new(sddl)?;
    // The first instance fails if another process already holds the name.
    let mut next = Some(create(name, &sd, true)?);
    loop {
        let server = match next.take() {
            Some(s) => s,
            None => match create(name, &sd, false) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("pipe layanan tidak bisa dibuat: {e}");
                    tokio::select! {
                        _ = stop.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                    }
                }
            },
        };
        let connected = tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            r = server.connect() => r,
        };
        // A fresh instance for the next client before answering this one.
        next = create(name, &sd, false).ok();
        if let Err(e) = connected {
            tracing::debug!("pipe connect: {e}");
            continue;
        }
        let (engine, logs) = (engine.clone(), logs.clone());
        tokio::spawn(async move {
            if let Err(e) = answer(server, &engine, &logs).await {
                tracing::debug!("pipe: {e}");
            }
        });
    }
}

async fn answer(conn: NamedPipeServer, engine: &Mutex<Engine>, logs: &LogRing) -> io::Result<()> {
    let mut reader = tokio::io::BufReader::new(conn);
    let mut line = String::new();
    tokio::time::timeout(IO_TIMEOUT, (&mut reader).take(MAX_REQUEST).read_line(&mut line))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request timeout"))??;
    let resp = match serde_json::from_str::<Request>(&line) {
        Ok(req) => handle(engine, logs, req),
        Err(e) => Response::Error(format!("permintaan tidak dikenal: {e}")),
    };
    let mut out = serde_json::to_string(&resp).map_err(io::Error::other)?;
    out.push('\n');
    let mut conn = reader.into_inner();
    conn.write_all(out.as_bytes()).await?;
    conn.flush().await?;
    // Closing now could drop the reply before the app has read it: wait for
    // the app to hang up.
    let mut rest = [0u8; 64];
    let _ = tokio::time::timeout(IO_TIMEOUT, conn.read(&mut rest)).await;
    Ok(())
}

// ---------------------------------------------------------------- client

/// The process id of the running SwingPRO service.
pub fn service_pid() -> Option<u32> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).ok()?;
    let st = s.query_status().ok()?;
    if st.current_state == ServiceState::Running { st.process_id } else { None }
}

/// Asks the SwingPRO service. Fails if it is not running, or if something
/// else serves its pipe.
pub fn request(req: &Request) -> io::Result<Response> {
    let pid = service_pid().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "layanan SwingPRO tidak berjalan"))?;
    request_on(PIPE_NAME, Some(pid), req)
}

/// `server_pid`: refuse to talk unless that process serves the pipe.
pub fn request_on(name: &str, server_pid: Option<u32>, req: &Request) -> io::Result<Response> {
    let mut pipe = open(name)?;
    if let Some(pid) = server_pid {
        let mut actual = 0u32;
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as HANDLE, &mut actual) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if actual != pid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "pipe SwingPRO dilayani proses lain, bukan layanan SwingPRO"));
        }
    }
    let mut line = serde_json::to_string(req).map_err(io::Error::other)?;
    line.push('\n');
    pipe.write_all(line.as_bytes())?;
    let mut reply = String::new();
    BufReader::new(pipe).read_line(&mut reply)?;
    serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn open(name: &str) -> io::Result<File> {
    for _ in 0..40 {
        let r = OpenOptions::new()
            // Read + write data only: GENERIC_WRITE would ask for "create
            // instance" too, which the pipe's security refuses to users.
            .access_mode(FILE_GENERIC_READ | FILE_WRITE_DATA)
            // The service may identify, not impersonate, the user.
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name);
        match r {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => std::thread::sleep(Duration::from_millis(25)),
            r => return r,
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "layanan SwingPRO sibuk"))
}

// ------------------------------------------------------- app-side client

#[derive(Default)]
struct Remote {
    /// The service answered the last poll.
    reachable: bool,
    busy: bool,
    /// A start/stop was asked and not yet seen by the service.
    pending: bool,
}

/// The app's view of the service: like [`Engine`], but the work happens in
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;

    /// The real security: a normal user may talk to the pipe but not serve
    /// it (no second instance), so nobody can pose as the service.
    #[test]
    fn users_may_open_but_not_serve_the_pipe() {
        if crate::privilege::is_elevated() {
            return; // Administrators may do both.
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _guard = rt.enter();
        let name = format!(r"\\.\pipe\SwingPRO-sec-{}", std::process::id());
        let sd = SecurityDescriptor::new(PIPE_SDDL).unwrap();
        let _first = create(&name, &sd, true).unwrap();
        let err = create(&name, &sd, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");
        open(&name).expect("interactive user opens the pipe");
    }

    /// A real pipe, served in-process (not elevated, so VPN start fails with
    /// the Administrator message; that is enough to check the round trip).
    #[test]
    fn pipe_round_trip() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let name = format!(r"\\.\pipe\SwingPRO-test-{}", std::process::id());
        let engine = Arc::new(Mutex::new(Engine::new(rt.handle().clone())));
        let logs = Arc::new(LogRing::new(10));
        logs.push("halo");
        let stop = CancellationToken::new();
        let pipe: &'static str = name.clone().leak();
        // Everyone: the test runs as a normal user, who may not create
        // instances under the real security (only the service may).
        let server = rt.spawn(serve_on(pipe, "D:P(A;;GA;;;WD)", engine, logs, stop.clone()));
        std::thread::sleep(Duration::from_millis(200));
        let me = std::process::id();

        let ask = |req: Request| request_on(&name, Some(me), &req).unwrap();
        match ask(Request::Status { log_from: 0 }) {
            Response::Status(s) => {
                assert!(!s.busy);
                assert_eq!(s.phase, Phase::Stopped);
                assert_eq!(s.logs, vec!["halo".to_string()]);
                assert_eq!(s.log_next, 1);
            }
            r => panic!("{r:?}"),
        }
        match ask(Request::Monitor { query: MonitorQuery::default() }) {
            Response::Monitor(v) => assert!(v.apps.is_empty()),
            r => panic!("{r:?}"),
        }
        // Proxy mode is not the service's job.
        assert!(matches!(ask(Request::Start { config: ClientConfig::default() }), Response::Error(_)));
        // Another process serving the pipe is refused before anything is sent.
        let err = request_on(&name, Some(me + 1), &Request::Stop).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Elevated, this would really start a VPN: only check it when not.
        if !crate::privilege::is_elevated() {
            let cfg = ClientConfig { mode: Mode::Tun, link: "https://example.com/x".into(), ..ClientConfig::default() };
            assert!(matches!(ask(Request::Start { config: cfg }), Response::Ok));
            let until = Instant::now() + Duration::from_secs(5);
            let phase = loop {
                if let Response::Status(s) = ask(Request::Status { log_from: u64::MAX })
                    && (!s.busy || Instant::now() > until)
                {
                    break s.phase;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            assert!(matches!(phase, Phase::Failed(_)), "{phase:?}");
        }
        assert!(matches!(ask(Request::Stop), Response::Ok));

        stop.cancel();
        rt.block_on(server).unwrap().unwrap();
    }
}
