//! macOS transport: a Unix socket served by the SwingPRO helper (root).
//!
//! The app runs as the user, so its window, Dock icon and menu bar icon work
//! normally (a GUI running as root gets no Apple Events from the user's
//! session: the Dock cannot reopen it). Full VPN mode needs root, so the app
//! starts the helper (`swingpro --helper`) once through the macOS password
//! dialog and asks it to connect, disconnect and report status.
//!
//! Security:
//! * the socket lives in a root-owned folder (`/var/run/swingpro`), so only
//!   root can create or replace it;
//! * the socket file belongs to the user with mode 0600: other accounts
//!   cannot connect, and the helper also checks the peer's uid;
//! * the app checks that root serves the socket before sending anything
//!   (the request holds the secret link).

use super::{LogRing, Request, Response, handle};
use crate::engine::Engine;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

/// Root-owned folder holding one socket per user.
pub const SOCKET_DIR: &str = "/var/run/swingpro";
const MAX_REQUEST: u64 = 256 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// The socket of the helper serving user `uid`.
pub fn socket_path(uid: u32) -> PathBuf {
    PathBuf::from(format!("{SOCKET_DIR}/{uid}.sock"))
}

// ---------------------------------------------------------------- server

/// Serves user `uid` until `stop`, or until no session runs and nobody asked
/// anything for `idle` (the app polls every 2 s while it is open).
pub async fn serve(
    engine: Arc<Mutex<Engine>>,
    logs: Arc<LogRing>,
    stop: CancellationToken,
    uid: u32,
    idle: Option<Duration>,
) -> io::Result<()> {
    let dir = Path::new(SOCKET_DIR);
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    serve_on(&socket_path(uid), uid, engine, logs, stop, idle).await
}

pub async fn serve_on(
    path: &Path,
    uid: u32,
    engine: Arc<Mutex<Engine>>,
    logs: Arc<LogRing>,
    stop: CancellationToken,
    idle: Option<Duration>,
) -> io::Result<()> {
    // Another helper still answering: leave it alone.
    if StdUnixStream::connect(path).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "helper SwingPRO lain sudah berjalan"));
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    if unsafe { libc::geteuid() } == 0 {
        std::os::unix::fs::chown(path, Some(uid), None)?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

    let last = Arc::new(Mutex::new(Instant::now()));
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let result = loop {
        let conn = tokio::select! {
            _ = stop.cancelled() => break Ok(()),
            _ = tick.tick() => {
                if let Some(idle) = idle
                    && !engine.lock().unwrap().is_busy()
                    && last.lock().unwrap().elapsed() >= idle
                {
                    tracing::info!("helper SwingPRO tidak dipakai lagi, berhenti");
                    break Ok(());
                }
                continue;
            }
            r = listener.accept() => r,
        };
        let conn = match conn {
            Ok((c, _)) => c,
            Err(e) => {
                tracing::debug!("socket accept: {e}");
                continue;
            }
        };
        match conn.peer_cred() {
            Ok(c) if c.uid() == uid || c.uid() == 0 => {}
            Ok(c) => {
                tracing::warn!("permintaan dari uid {} ditolak", c.uid());
                continue;
            }
            Err(e) => {
                tracing::debug!("peer_cred: {e}");
                continue;
            }
        }
        *last.lock().unwrap() = Instant::now();
        let (engine, logs) = (engine.clone(), logs.clone());
        tokio::spawn(async move {
            if let Err(e) = answer(conn, &engine, &logs).await {
                tracing::debug!("socket: {e}");
            }
        });
    };
    let _ = std::fs::remove_file(path);
    result
}

async fn answer(conn: UnixStream, engine: &Mutex<Engine>, logs: &LogRing) -> io::Result<()> {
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
    conn.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------- client

/// Asks this user's SwingPRO helper. Fails if it is not running, or if
/// something other than root serves its socket.
pub fn request(req: &Request) -> io::Result<Response> {
    request_on(&socket_path(unsafe { libc::getuid() }), Some(0), req)
}

/// `server_uid`: refuse to talk unless that user serves the socket.
pub fn request_on(path: &Path, server_uid: Option<u32>, req: &Request) -> io::Result<Response> {
    let mut sock = StdUnixStream::connect(path)?;
    sock.set_read_timeout(Some(IO_TIMEOUT))?;
    sock.set_write_timeout(Some(IO_TIMEOUT))?;
    if let Some(want) = server_uid {
        let (mut uid, mut gid) = (0, 0);
        if unsafe { libc::getpeereid(sock.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if uid != want {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "socket SwingPRO dilayani proses lain, bukan helper SwingPRO"));
        }
    }
    let mut line = serde_json::to_string(req).map_err(io::Error::other)?;
    line.push('\n');
    sock.write_all(line.as_bytes())?;
    let mut reply = String::new();
    BufReader::new(sock).read_line(&mut reply)?;
    serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientConfig;
    use crate::engine::Phase;

    /// A real socket, served in-process by this (non-root) user.
    #[test]
    fn socket_round_trip_and_idle_exit() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = std::env::temp_dir().join(format!("swingpro-sock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.sock");
        let engine = Arc::new(Mutex::new(Engine::new(rt.handle().clone())));
        let logs = Arc::new(LogRing::new(10));
        logs.push("halo");
        let me = unsafe { libc::getuid() };
        let server = {
            let (p, e, l) = (path.clone(), engine.clone(), logs.clone());
            rt.spawn(async move { serve_on(&p, me, e, l, CancellationToken::new(), Some(Duration::from_secs(2))).await })
        };
        std::thread::sleep(Duration::from_millis(200));

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let ask = |req: Request| request_on(&path, Some(me), &req).unwrap();
        match ask(Request::Status { log_from: 0 }) {
            Response::Status(s) => {
                assert!(!s.busy);
                assert_eq!(s.phase, Phase::Stopped);
                assert_eq!(s.logs, vec!["halo".to_string()]);
            }
            r => panic!("{r:?}"),
        }
        // Proxy mode is not the helper's job.
        assert!(matches!(ask(Request::Start { config: ClientConfig::default() }), Response::Error(_)));
        // The app refuses a socket not served by root (here: by us, asking for uid+1).
        let err = request_on(&path, Some(me + 1), &Request::Stop).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // A second helper on the same socket is refused.
        let second = rt.block_on(serve_on(&path, me, engine.clone(), logs.clone(), CancellationToken::new(), None));
        assert_eq!(second.unwrap_err().kind(), io::ErrorKind::AddrInUse);

        // Nobody asks any more and nothing runs: the helper quits and removes its socket.
        rt.block_on(server).unwrap().unwrap();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
