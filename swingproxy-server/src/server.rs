use crate::admin::{self, Admin, Req, Resp};
use crate::approval::{Approvals, Decision, Hello, clean};
use crate::config::{AuthMode, Config};
use crate::devices::DeviceStore;
use crate::relay;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use swingproxy_protocol::ws::{spawn_mux, ws_config};
use swingproxy_protocol::{
    APPROVAL_HEADER, CLIENT_VERSION_HEADER, Counters, DEVICE_ID_HEADER, DEVICE_NAME_HEADER, DEVICE_OS_HEADER, Inbound, PROTOCOL_VERSION, Role,
    VERSION_HEADER,
};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{self, StatusCode};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD: usize = 16 * 1024;
/// Largest request body the portal reads (login form, one action).
const MAX_BODY: usize = 16 * 1024;
/// How often traffic totals and approvals are written to disk.
const SAVE_EVERY: Duration = Duration::from_secs(15);

struct Ctx {
    path: String,
    auth: AuthMode,
    devices: DeviceStore,
    allow_private: bool,
    hub: swingproxy_protocol::hub::Hub,
    approvals: Arc<Approvals>,
    admin: Admin,
}

impl Ctx {
    fn new(cfg: &Config, devices: DeviceStore, approvals: Approvals, admin: Admin) -> Ctx {
        Ctx {
            path: cfg.path.clone(),
            auth: cfg.auth,
            devices,
            allow_private: cfg.allow_private,
            hub: Default::default(),
            approvals: Arc::new(approvals),
            admin,
        }
    }
}

/// Whether the server may write in `dir` (the service may have a read-only config dir).
fn writable(dir: &Path) -> bool {
    let probe = dir.join(".swingproxy-write-test");
    let ok = std::fs::create_dir_all(dir).is_ok() && std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(probe);
    ok
}

/// What a request without valid credentials sees: an ordinary 404 page.
fn not_found() -> ErrorResponse {
    http::Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("Content-Type", "text/html")
        .body(Some(admin::NOT_FOUND_BODY.to_string()))
        .expect("static response")
}

/// A computer still waiting for the admin: 403 with a header the client knows.
fn awaiting_approval() -> ErrorResponse {
    let mut r = not_found();
    *r.status_mut() = StatusCode::FORBIDDEN;
    r.headers_mut().insert(APPROVAL_HEADER, http::HeaderValue::from_static("pending"));
    r
}

/// The browser's or client's address as nginx (and Cloudflare in front of it) reports it.
fn real_ip(get: impl Fn(&str) -> Option<String>, peer: SocketAddr) -> String {
    get("cf-connecting-ip")
        .or_else(|| get("x-real-ip"))
        .or_else(|| get("x-forwarded-for"))
        .map(|v| clean(v.split(',').next().unwrap_or(&v), 64))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| peer.ip().to_string())
}

/// A client's id: 16..64 hex characters. Older clients send none; they get an
/// id from their key (or their address without keys).
fn device_id(sent: Option<&str>, key_id: &str, ip: &str) -> String {
    match sent.map(str::trim) {
        Some(id) if (16..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit()) => id.to_ascii_lowercase(),
        _ if !key_id.is_empty() => format!("key-{key_id}"),
        _ => format!("ip-{}", clean(ip, 64)),
    }
}

fn load_tls(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("cannot read {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("bad certificate {}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key).with_context(|| format!("cannot read key {}", key.display()))?;
    // ring keeps the build free of cmake/nasm; post-quantum key exchange is not needed here.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub async fn run(cfg: Config, config_path: &Path) -> Result<()> {
    let devices_path = cfg.devices_path(config_path);
    let n = crate::devices::load(&devices_path)?.len();
    if cfg.auth == AuthMode::Path {
        tracing::warn!("auth = path: no keys, anyone who knows the secret path can connect");
    } else if n == 0 {
        tracing::warn!("no devices yet: add one with `swingproxy-server device add <name>`");
    }
    let tls = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(c), Some(k)) => Some(load_tls(c, k)?),
        _ => None,
    };
    let state_path = cfg.state_path(config_path, std::env::var("STATE_DIRECTORY").ok());
    let persistent = state_path.parent().is_some_and(writable);
    if !persistent {
        tracing::warn!(
            "cannot write {}: approvals and traffic totals are kept in memory only (lost on restart); \
             give the service a writable state directory (systemd: StateDirectory=swingproxy)",
            state_path.display()
        );
    }
    let approvals = Approvals::load(persistent.then_some(state_path.clone()), cfg.require_approval);
    let env_pw = std::env::var("SWINGPROXY_ADMIN_PASSWORD").ok();
    let admin = Admin::new(cfg.admin_path(config_path)).with_env_hash(admin::hash_from_env(env_pw.as_deref())?);
    drop(env_pw);
    if admin.password_from_env() {
        tracing::info!("admin password from SWINGPROXY_ADMIN_PASSWORD (wins over the admin file)");
    } else if !admin.has_password() {
        tracing::warn!("no admin password yet: set SWINGPROXY_ADMIN_PASSWORD or run `swingproxy-server admin password` to open the portal");
    }
    if cfg.require_approval {
        tracing::info!(state = %state_path.display(), "new computers wait for approval in the admin portal");
    }
    let ctx = Arc::new(Ctx::new(&cfg, DeviceStore::new(devices_path), approvals, admin));
    {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SAVE_EVERY);
            loop {
                tick.tick().await;
                ctx.approvals.flush_traffic();
                ctx.approvals.save();
                ctx.admin.prune();
            }
        });
    }
    let listener = TcpListener::bind(&cfg.listen).await.with_context(|| format!("cannot listen on {}", cfg.listen))?;
    tracing::info!(
        listen = %cfg.listen,
        tls = tls.is_some(),
        devices = n,
        "swingproxy-server {} ready",
        env!("CARGO_PKG_VERSION")
    );

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("shutting down");
                ctx.approvals.flush_traffic();
                ctx.approvals.save();
                return Ok(());
            }
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    // e.g. too many open files: back off instead of spinning
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
        };
        let ctx = ctx.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(tcp, peer, ctx, tls).await {
                tracing::debug!(%peer, "connection ended: {e:#}");
            }
        });
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn handle(tcp: TcpStream, peer: SocketAddr, ctx: Arc<Ctx>, tls: Option<TlsAcceptor>) -> Result<()> {
    let _ = tcp.set_nodelay(true);
    match tls {
        Some(acc) => {
            let s = tokio::time::timeout(HANDSHAKE_TIMEOUT, acc.accept(tcp)).await.context("TLS timeout")??;
            serve(s, peer, ctx).await
        }
        None => serve(tcp, peer, ctx).await,
    }
}

async fn serve<S>(stream: S, peer: SocketAddr, ctx: Arc<Ctx>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Plain HTTP requests (a browser, a scanner) never reach the WebSocket
    // library, which would just drop them: answer with the decoy 404 page.
    let (head, mut stream) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(stream)).await.context("request timeout")??;
    if !is_websocket_upgrade(&head) {
        // A browser: the decoy 404, or the admin portal at the secret path.
        let resp = match parse_request(head, &mut stream, peer).await {
            Some(req) if req.path == ctx.path => {
                let view = admin::View { approvals: &ctx.approvals, devices: &ctx.devices, key_mode: ctx.auth == AuthMode::Key };
                ctx.admin.http(&req, &view)
            }
            _ => Resp::not_found(),
        };
        let _ = stream.write_all(&resp.to_bytes()).await;
        let _ = stream.shutdown().await;
        return Ok(());
    }
    let stream = Prefixed { buf: head, pos: 0, inner: stream };

    let mut hello: Option<Hello> = None;
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if req.uri().path() != ctx.path {
            return Err(not_found());
        }
        let h = req.headers();
        let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
        // Behind nginx the real address arrives in a header.
        let client_ip = real_ip(get, peer);
        let (key, key_id) = if ctx.auth == AuthMode::Path {
            (String::new(), String::new())
        } else {
            let token = h
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("");
            let Some(dev) = ctx.devices.verify(token) else {
                tracing::info!(client = %client_ip, "rejected: invalid device key");
                return Err(not_found());
            };
            if ctx.approvals.key_revoked(&dev.id) {
                tracing::info!(device = %dev.name, client = %client_ip, "rejected: key revoked in the portal");
                return Err(not_found());
            }
            (dev.name, dev.id)
        };
        if let Some(v) = h.get(VERSION_HEADER).and_then(|v| v.to_str().ok())
            && v.trim() != PROTOCOL_VERSION.to_string()
        {
            tracing::warn!(device = %key, client_version = v, "rejected: protocol version mismatch");
            let mut r = not_found();
            *r.status_mut() = StatusCode::UPGRADE_REQUIRED;
            return Err(r);
        }
        let header = |k: &str, max: usize| h.get(k).and_then(|v| v.to_str().ok()).map(|v| clean(v, max)).unwrap_or_default();
        let name = Some(header(DEVICE_NAME_HEADER, 64)).filter(|n| !n.is_empty()).unwrap_or_else(|| {
            if key.is_empty() { "(klien lama)".to_string() } else { format!("{key} (klien lama)") }
        });
        let mut me = Hello {
            id: device_id(h.get(DEVICE_ID_HEADER).and_then(|v| v.to_str().ok()), &key_id, &client_ip),
            name,
            os: header(DEVICE_OS_HEADER, 48),
            client: header(CLIENT_VERSION_HEADER, 32),
            key,
            key_id,
            ip: client_ip,
        };
        ctx.approvals.identify(&mut me);
        match ctx.approvals.check(&me) {
            Decision::Allow => {}
            Decision::Pending => {
                tracing::info!(pc = %me.name, id = %me.id, client = %me.ip, "waiting for approval");
                return Err(awaiting_approval());
            }
            Decision::Refuse => {
                tracing::info!(pc = %me.name, id = %me.id, client = %me.ip, "rejected: computer disabled");
                return Err(not_found());
            }
        }
        hello = Some(me);
        Ok(resp)
    };
    let ws = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config())),
    )
    .await
    .context("handshake timeout")?
    .context("handshake")?;
    let hello = hello.context("handshake without hello")?;
    // Jumper Cloud knows a PC by its key name (or "no-key"), as before.
    let device = if hello.key.is_empty() { "no-key".to_string() } else { hello.key.clone() };
    let client_ip = hello.ip.clone();

    let counters = Arc::new(Counters::default());
    let (mux, inbound) = spawn_mux(ws, Role::Server, counters.clone());
    let mut inbound = inbound.expect("server role has inbound");
    // Shows in the portal while open; closing the mux (disable / revoke) ends the loop below.
    let _live = ctx.approvals.connected(&hello, counters.clone(), mux.clone());
    tracing::info!(device = %device, pc = %hello.name, client = %client_ip, "connected");
    let allow_private = ctx.allow_private;
    while let Some(ib) = inbound.recv().await {
        match ib {
            Inbound::Tcp(p) if swingproxy_protocol::speed::is_speed(&p.target) => {
                let device = device.clone();
                tokio::spawn(async move { crate::speed::handle(p, &device).await });
            }
            Inbound::Tcp(p) if swingproxy_protocol::hub::is_hub(&p.target) => {
                let (ctx, device) = (ctx.clone(), device.clone());
                tokio::spawn(async move { ctx.hub.handle(p, &device).await });
            }
            Inbound::Tcp(p) => {
                tracing::debug!(device = %device, target = %p.target, "tcp");
                tokio::spawn(relay::tcp(p, allow_private));
            }
            Inbound::Udp(p) => {
                tokio::spawn(relay::udp(p, allow_private));
            }
        }
    }
    mux.close();
    tracing::info!(
        device = %device,
        client = %client_ip,
        sent_mb = counters.tx.load(Ordering::Relaxed) as f64 / 1e6,
        recv_mb = counters.rx.load(Ordering::Relaxed) as f64 / 1e6,
        "disconnected"
    );
    Ok(())
}

/// Reads until the end of the HTTP request head (or MAX_HEAD bytes / EOF).
/// Returns everything read so far, which may include bytes after the head.
async fn read_head<S: AsyncRead + Unpin>(mut stream: S) -> Result<(Vec<u8>, S)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HEAD {
            break;
        }
    }
    Ok((buf, stream))
}

/// Parses a plain HTTP request (head already read) and reads its body, up to
/// MAX_BODY. None if it is not a request this server understands.
async fn parse_request<S: AsyncRead + Unpin>(buf: Vec<u8>, stream: &mut S, peer: SocketAddr) -> Option<Req> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let text = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let get = |k: &str| headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let ip = real_ip(get, peer);
    let len: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    if len > MAX_BODY {
        return None;
    }
    let mut body = buf[end + 4..].to_vec();
    while body.len() < len {
        let mut chunk = vec![0u8; len - body.len()];
        let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read(&mut chunk)).await.ok()?.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Some(Req { method, path: path.to_string(), query: query.to_string(), headers, body, ip })
}

fn is_websocket_upgrade(head: &[u8]) -> bool {
    let end = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(head.len());
    let text = String::from_utf8_lossy(&head[..end]);
    text.split("\r\n").skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("upgrade") && v.to_ascii_lowercase().contains("websocket"))
    })
}

/// A stream that first replays bytes already read from it.
struct Prefixed<S> {
    buf: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, out: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.remaining());
            let start = self.pos;
            out.put_slice(&self.buf[start..start + n]);
            self.pos += n;
            if self.pos == self.buf.len() {
                self.buf = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx(auth: AuthMode, require: bool) -> Arc<Ctx> {
        let dir = std::env::temp_dir().join(format!("swp-test-{}", crate::config::random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg: Config = toml::from_str("listen = \"127.0.0.1:0\"\npath = \"/rahasia\"\n").unwrap();
        cfg.auth = auth;
        cfg.require_approval = require;
        let approvals = Approvals::load(Some(dir.join("approvals.toml")), require);
        crate::admin::set_password(&dir.join("admin.toml"), "kata-sandi-admin").unwrap();
        Arc::new(Ctx::new(&cfg, DeviceStore::new(dir.join("devices.toml")), approvals, Admin::new(dir.join("admin.toml"))))
    }

    async fn ask(req: &str) -> String {
        ask_ctx(req, test_ctx(AuthMode::Key, true)).await
    }

    async fn ask_ctx(req: &str, ctx: Arc<Ctx>) -> String {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let task = tokio::spawn(serve(server, peer, ctx));
        client.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
        task.abort();
        String::from_utf8_lossy(&out).into_owned()
    }

    fn upgrade(path: &str, extra: &str) -> String {
        format!(
            "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra}\r\n"
        )
    }

    const PC: &str = "x-swingpro-device-id: 0123456789abcdef0123\r\nx-swingpro-device-name: KANTOR-PC\r\nx-swingpro-os: windows x86_64\r\n";

    #[tokio::test]
    async fn new_computer_waits_for_approval() {
        let ctx = test_ctx(AuthMode::Path, true);
        let r = ask_ctx(&upgrade("/rahasia", PC), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        assert!(r.to_ascii_lowercase().contains("x-swingpro-approval: pending"), "{r}");
        let snap = ctx.approvals.snapshot();
        assert_eq!(snap.pcs[0].name, "KANTOR-PC");
        assert_eq!(snap.pcs[0].os, "windows x86_64");

        ctx.approvals.set_status("0123456789abcdef0123", crate::approval::Status::Allowed);
        let r = ask_ctx(&upgrade("/rahasia", PC), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 101"), "allowed: {r}");

        ctx.approvals.set_status("0123456789abcdef0123", crate::approval::Status::Disabled);
        let r = ask_ctx(&upgrade("/rahasia", PC), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 404"), "disabled looks like a wrong path: {r}");
    }

    #[tokio::test]
    async fn portal_is_hidden_without_the_cookie() {
        let ctx = test_ctx(AuthMode::Key, true);
        let r = ask_ctx("GET /rahasia HTTP/1.1\r\nHost: x\r\n\r\n", ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 404") && !r.contains("<form"), "{r}");
        // Wrong cookie value: still the plain page; the password is not even checked.
        let body = "password=kata-sandi-admin";
        let post = |cookie: &str| {
            format!("POST /rahasia HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        };
        let r = ask_ctx(&post("swingpro=admin"), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 404") && !r.contains("Set-Cookie"), "{r}");
        // Other paths never show the form.
        let r = ask_ctx("GET /lain HTTP/1.1\r\nHost: x\r\nCookie: swingpro=administrator\r\n\r\n", ctx.clone()).await;
        assert!(!r.contains("<form"), "{r}");
    }

    #[tokio::test]
    async fn portal_login_and_actions() {
        let ctx = test_ctx(AuthMode::Path, true);
        let gate = "Cookie: swingpro=administrator\r\n";
        let r = ask_ctx(&format!("GET /rahasia HTTP/1.1\r\nHost: x\r\n{gate}\r\n"), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 404") && r.contains("<form") && r.contains("<center>nginx</center>"), "{r}");

        let login = |pw: &str| {
            let body = format!("password={pw}");
            format!("POST /rahasia HTTP/1.1\r\nHost: x\r\n{gate}Content-Length: {}\r\n\r\n{body}", body.len())
        };
        let r = ask_ctx(&login("salah-sekali-ini"), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 404") && !r.contains("swingpro_sid"), "{r}");
        let r = ask_ctx(&login("kata-sandi-admin"), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 303"), "{r}");
        let sid = r.split("swingpro_sid=").nth(1).unwrap().split(';').next().unwrap().to_string();
        assert!(r.contains("HttpOnly") && r.contains("Secure") && r.contains("SameSite=Strict") && r.contains("Path=/rahasia"));

        // A computer asks; the portal lists it and allows it.
        ask_ctx(&upgrade("/rahasia", PC), ctx.clone()).await;
        let session = format!("Cookie: swingpro_sid={sid}\r\n");
        let r = ask_ctx(&format!("GET /rahasia?api=state HTTP/1.1\r\nHost: x\r\n{session}\r\n"), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("KANTOR-PC") && r.contains("\"pending\""), "{r}");
        let page = ask_ctx(&format!("GET /rahasia HTTP/1.1\r\nHost: x\r\n{session}\r\n"), ctx.clone()).await;
        let csrf = page.split("name=\"csrf\" content=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
        assert!(page.contains("Content-Security-Policy: default-src 'none'"), "{page}");

        let act = |csrf: &str| {
            let body = format!(r#"{{"csrf":"{csrf}","action":"allow","id":"0123456789abcdef0123"}}"#);
            format!("POST /rahasia HTTP/1.1\r\nHost: x\r\n{session}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        };
        let r = ask_ctx(&act("bukan-token"), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 403"), "wrong csrf: {r}");
        let r = ask_ctx(&act(&csrf), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("\"ok\":true"), "{r}");
        let r = ask_ctx(&upgrade("/rahasia", PC), ctx.clone()).await;
        assert!(r.starts_with("HTTP/1.1 101"), "allowed now: {r}");
    }

    #[tokio::test]
    async fn login_is_rate_limited() {
        let ctx = test_ctx(AuthMode::Key, true);
        let body = "password=tebakan-salah";
        let req = format!("POST /rahasia HTTP/1.1\r\nHost: x\r\nCookie: swingpro=administrator\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        for _ in 0..5 {
            assert!(ask_ctx(&req, ctx.clone()).await.contains("salah"));
        }
        let ok = "password=kata-sandi-admin";
        let right = format!("POST /rahasia HTTP/1.1\r\nHost: x\r\nCookie: swingpro=administrator\r\nContent-Length: {}\r\n\r\n{ok}", ok.len());
        let r = ask_ctx(&right, ctx.clone()).await;
        assert!(r.contains("coba lagi nanti") && !r.contains("swingpro_sid"), "locked even with the right password: {r}");
    }

    #[test]
    fn ids_from_old_clients() {
        assert_eq!(device_id(Some("ABCDEF0123456789"), "k", "1.1.1.1"), "abcdef0123456789");
        assert_eq!(device_id(Some("short"), "k1", "1.1.1.1"), "key-k1");
        assert_eq!(device_id(None, "", "1.1.1.1"), "ip-1.1.1.1");
    }

    #[tokio::test]
    async fn plain_http_gets_decoy_404() {
        for path in ["/", "/rahasia", "/lain"] {
            let r = ask(&format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")).await;
            assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{path}: {r}");
            assert!(r.contains("<center>nginx</center>"));
        }
    }

    #[tokio::test]
    async fn websocket_without_key_gets_404() {
        let r = ask(
            "GET /rahasia HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
    }

    #[tokio::test]
    async fn path_mode_needs_no_key() {
        let r = ask_ctx(&upgrade("/rahasia", ""), test_ctx(AuthMode::Path, false)).await;
        assert!(r.starts_with("HTTP/1.1 101"), "right path, no key, approval off: {r}");
        let r = ask_ctx(&upgrade("/salah", ""), test_ctx(AuthMode::Path, false)).await;
        assert!(r.starts_with("HTTP/1.1 404"), "wrong path: {r}");
    }

    #[test]
    fn detects_upgrade() {
        assert!(is_websocket_upgrade(b"GET / HTTP/1.1\r\nUpgrade: WebSocket\r\n\r\n"));
        assert!(!is_websocket_upgrade(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert!(!is_websocket_upgrade(b"GET /upgrade:websocket HTTP/1.1\r\n\r\n"));
    }
}
