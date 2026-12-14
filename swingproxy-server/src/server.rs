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
use swingproxy_protocol::{Counters, Inbound, PROTOCOL_VERSION, Role, VERSION_HEADER};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{self, StatusCode};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD: usize = 16 * 1024;
const NOT_FOUND_BODY: &str =
    "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n";

struct Ctx {
    path: String,
    auth: AuthMode,
    devices: DeviceStore,
    allow_private: bool,
    hub: swingproxy_protocol::hub::Hub,
}

/// What a request without valid credentials sees: an ordinary 404 page.
fn not_found() -> ErrorResponse {
    http::Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("Content-Type", "text/html")
        .body(Some(NOT_FOUND_BODY.to_string()))
        .expect("static response")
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
    let ctx = Arc::new(Ctx { path: cfg.path.clone(), auth: cfg.auth, devices: DeviceStore::new(devices_path), allow_private: cfg.allow_private, hub: Default::default() });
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
            _ = &mut shutdown => { tracing::info!("shutting down"); return Ok(()); }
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
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            NOT_FOUND_BODY.len(),
            NOT_FOUND_BODY
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return Ok(());
    }
    let stream = Prefixed { buf: head, pos: 0, inner: stream };

    let mut device: Option<String> = None;
    let mut client_ip: String = peer.ip().to_string();
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if req.uri().path() != ctx.path {
            return Err(not_found());
        }
        let h = req.headers();
        // Behind nginx the real address arrives in a header.
        if let Some(ip) = h.get("x-real-ip").or_else(|| h.get("x-forwarded-for")).and_then(|v| v.to_str().ok()) {
            client_ip = ip.split(',').next().unwrap_or(ip).trim().to_string();
        }
        let name = if ctx.auth == AuthMode::Path {
            "no-key".to_string()
        } else {
            let token = h
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("");
            let Some(name) = ctx.devices.verify(token) else {
                tracing::info!(client = %client_ip, "rejected: invalid device key");
                return Err(not_found());
            };
            name
        };
        if let Some(v) = h.get(VERSION_HEADER).and_then(|v| v.to_str().ok())
            && v.trim() != PROTOCOL_VERSION.to_string()
        {
            tracing::warn!(device = %name, client_version = v, "rejected: protocol version mismatch");
            let mut r = not_found();
            *r.status_mut() = StatusCode::UPGRADE_REQUIRED;
            return Err(r);
        }
        device = Some(name);
        Ok(resp)
    };
    let ws = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config())),
    )
    .await
    .context("handshake timeout")?
    .context("handshake")?;
    let device = device.unwrap_or_default();

    let counters = Arc::new(Counters::default());
    let (mux, inbound) = spawn_mux(ws, Role::Server, counters.clone());
    let mut inbound = inbound.expect("server role has inbound");
    tracing::info!(device = %device, client = %client_ip, "connected");
    let allow_private = ctx.allow_private;
    while let Some(ib) = inbound.recv().await {
        match ib {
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

    async fn ask(req: &str) -> String {
        ask_with(req, AuthMode::Key).await
    }

    async fn ask_with(req: &str, auth: AuthMode) -> String {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let dir = std::env::temp_dir().join(format!("swp-test-{}", std::process::id()));
        let ctx = Arc::new(Ctx { path: "/rahasia".into(), auth, devices: DeviceStore::new(dir.join("devices.toml")), allow_private: false, hub: Default::default() });
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let task = tokio::spawn(serve(server, peer, ctx));
        client.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
        task.abort();
        String::from_utf8_lossy(&out).into_owned()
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
        let upgrade = |path: &str| {
            format!(
                "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
        };
        let r = ask_with(&upgrade("/rahasia"), AuthMode::Path).await;
        assert!(r.starts_with("HTTP/1.1 101"), "right path, no key: {r}");
        let r = ask_with(&upgrade("/salah"), AuthMode::Path).await;
        assert!(r.starts_with("HTTP/1.1 404"), "wrong path: {r}");
    }

    #[test]
    fn detects_upgrade() {
        assert!(is_websocket_upgrade(b"GET / HTTP/1.1\r\nUpgrade: WebSocket\r\n\r\n"));
        assert!(!is_websocket_upgrade(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert!(!is_websocket_upgrade(b"GET /upgrade:websocket HTTP/1.1\r\n\r\n"));
    }
}
