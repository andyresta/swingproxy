//! The connection to the SwingPRO server. Reconnects transparently.
//!
//! Finding the server: DNS over HTTPS first (immune to DNS blocking on the
//! local network), then the network's own DNS, then the last addresses that
//! worked. When the server publishes an ECH key (Cloudflare does), the TLS
//! handshake hides the server name: the network only sees the public name
//! from the key (e.g. `cloudflare-ech.com`).

use crate::direct::DirectNet;
use crate::doh;
use crate::link::Endpoint;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use swingproxy_protocol::ws::{spawn_mux, ws_config};
use swingproxy_protocol::{Addr, Counters, Mux, MuxStream, PROTOCOL_VERSION, Role, UdpSession, VERSION_HEADER};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::HeaderValue;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Shorter, so that a network blocking ECH still leaves time to retry without it.
const ECH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

pub struct Tunnel {
    ep: Endpoint,
    /// Last resolved server addresses. While `pinned` (TUN mode active) they
    /// are not looked up again: DNS would then go through the tunnel itself,
    /// and these exact addresses are the ones routed around it.
    addrs: std::sync::Mutex<Vec<SocketAddr>>,
    pinned: AtomicBool,
    counters: Arc<Counters>,
    current: Mutex<Option<Mux>>,
    /// Copy of `current` readable without waiting (never blocked by a connect in progress).
    live: std::sync::Mutex<Option<Mux>>,
    tls: Option<TlsConnector>,
    /// Sockets that bypass the tunnel (DoH lookups while the TUN is up).
    direct: std::sync::Mutex<DirectNet>,
    /// The server's ECHConfigList, when it offers Encrypted Client Hello.
    ech: std::sync::Mutex<Option<Vec<u8>>>,
    /// ECH failed on this network but a plain handshake worked: stop trying it
    /// until the next fresh lookup (keeps quick reconnects quick).
    skip_ech: AtomicBool,
    /// Whether the live connection hides the server name (ECH accepted).
    ech_active: Arc<AtomicBool>,
}

fn roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn tls_connector() -> TlsConnector {
    #[allow(deprecated)] // ring provider: no cmake/nasm needed on any OS
    let provider = rustls::crypto::ring::default_provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots())
        .with_no_client_auth();
    // WebSocket needs HTTP/1.1; nginx would otherwise prefer h2.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

/// TLS 1.3 with Encrypted Client Hello (needs aws-lc-rs for HPKE).
fn ech_connector(list: &[u8]) -> io::Result<TlsConnector> {
    use rustls::client::{EchConfig, EchMode};
    let ech = EchConfig::new(rustls::pki_types::EchConfigListBytes::from(list), rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("kunci ECH tidak bisa dipakai: {e}")))?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_ech(EchMode::from(ech))
        .map_err(io::Error::other)?
        .with_root_certificates(roots())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// The server answered but refused us (wrong key, removed device, version
/// mismatch). Retrying cannot help, so this is never hidden by a fallback.
#[derive(Debug)]
pub struct Rejected(pub String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Rejected {}

/// Whether `e` means the server rejected this client (see [`Rejected`]).
pub fn is_rejected(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<Rejected>())
}

/// The server did not accept our ECH key (it rotated its keys).
#[derive(Debug)]
struct EchRejected;

impl std::fmt::Display for EchRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("server menolak kunci ECH (kuncinya sudah diganti)")
    }
}

impl std::error::Error for EchRejected {}

fn is_ech_rejected(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<EchRejected>())
}

fn tls_error(e: io::Error) -> io::Error {
    let ech_rejected = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).is_some_and(|r| {
        matches!(r, rustls::Error::PeerIncompatible(rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(_)))
    });
    if ech_rejected { io::Error::other(EchRejected) } else { io::Error::new(e.kind(), format!("TLS: {e}")) }
}

fn ws_error(e: tungstenite::Error) -> io::Error {
    match e {
        tungstenite::Error::Http(resp) => {
            let code = resp.status().as_u16();
            match code {
                404 => io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    Rejected("server menolak koneksi (HTTP 404): alamat/path salah, kunci salah, atau perangkat sudah dicabut".into()),
                ),
                426 => io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    Rejected("versi client dan server tidak cocok: perbarui keduanya".into()),
                ),
                502..=504 => io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("HTTP {code}: nginx aktif tetapi swingproxy-server tidak berjalan"),
                ),
                _ => io::Error::other(format!("server menjawab HTTP {code}")),
            }
        }
        tungstenite::Error::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// Wraps a tunnel-connect error. On Windows a socket the system blocked
/// locally (WSAEACCES / error 10013 — typically Cloudflare WARP / Cloudflare
/// One or other security software) gets a clear explanation instead of the raw
/// OS message, so the user knows what to turn off.
fn connect_failed(addr: SocketAddr, e: io::Error) -> io::Error {
    #[cfg(windows)]
    if e.raw_os_error() == Some(10013) {
        return io::Error::new(e.kind(), format!("tidak bisa menghubungi {addr}: {}", crate::winnet::blocked_socket_hint()));
    }
    io::Error::new(e.kind(), format!("tidak bisa menghubungi {addr}: {e}"))
}

async fn system_lookup(host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("DNS untuk {host} timeout")))?
        .map(|addrs| addrs.map(|a| a.ip()).collect())
        .map_err(|e| io::Error::new(e.kind(), format!("tidak bisa menemukan alamat {host}: {e}")))
}

impl Tunnel {
    /// `ech_active` is updated with whether the live connection hides the server name.
    pub fn new(ep: Endpoint, counters: Arc<Counters>, ech_active: Arc<AtomicBool>) -> Tunnel {
        let tls = ep.tls.then(tls_connector);
        Tunnel {
            ep,
            addrs: std::sync::Mutex::new(Vec::new()),
            pinned: AtomicBool::new(false),
            counters,
            current: Mutex::new(None),
            live: std::sync::Mutex::new(None),
            tls,
            direct: std::sync::Mutex::new(DirectNet::plain()),
            ech: std::sync::Mutex::new(None),
            skip_ech: AtomicBool::new(false),
            ech_active,
        }
    }

    /// Server addresses from the last successful lookup.
    pub fn server_addrs(&self) -> Vec<SocketAddr> {
        self.addrs.lock().unwrap().clone()
    }

    /// While pinned, the server name is not looked up again (TUN mode is up).
    pub fn set_pinned(&self, pinned: bool) {
        self.pinned.store(pinned, Ordering::Release);
    }

    /// How to open sockets around the tunnel (the physical interface while the TUN is up).
    pub fn set_direct(&self, d: DirectNet) {
        *self.direct.lock().unwrap() = d;
    }

    fn direct(&self) -> DirectNet {
        self.direct.lock().unwrap().clone()
    }

    fn set_ech(&self, ech: Option<Vec<u8>>) {
        *self.ech.lock().unwrap() = ech;
    }

    async fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        let cached = self.server_addrs();
        if self.pinned.load(Ordering::Acquire) && !cached.is_empty() {
            return Ok(cached);
        }
        let (host, port) = (self.ep.host.as_str(), self.ep.port);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        self.skip_ech.store(false, Ordering::Release);
        let ips = match doh::lookup(&self.direct(), host).await {
            Ok(a) => {
                tracing::info!(ech = a.ech.is_some(), "alamat server didapat lewat DNS terenkripsi (DoH)");
                doh::remember(host, &a);
                self.set_ech(a.ech);
                a.ips
            }
            Err(e) => {
                tracing::warn!("DNS terenkripsi gagal ({e}), memakai DNS jaringan");
                let saved = doh::cached(host);
                if self.ech.lock().unwrap().is_none() {
                    self.set_ech(saved.as_ref().and_then(|s| s.ech.clone()));
                }
                let system = system_lookup(host, port).await;
                let mut ips = system.as_ref().cloned().unwrap_or_default();
                // A blocking network may answer with fake addresses: the last ones that worked go after.
                let known = saved.map(|s| s.ips).unwrap_or_default().into_iter().chain(cached.iter().map(|a| a.ip()));
                for ip in known {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
                if ips.is_empty() {
                    return Err(system.err().unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{host} tidak punya alamat IP"))));
                }
                ips
            }
        };
        let mut addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        addrs.dedup();
        *self.addrs.lock().unwrap() = addrs.clone();
        Ok(addrs)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    pub fn counters(&self) -> &Arc<Counters> {
        &self.counters
    }

    /// The live connection, connecting first if needed.
    pub async fn mux(&self) -> io::Result<Mux> {
        let mut cur = self.current.lock().await;
        if let Some(m) = cur.as_ref()
            && !m.is_closed()
        {
            return Ok(m.clone());
        }
        let m = self.connect().await?;
        *cur = Some(m.clone());
        *self.live.lock().unwrap() = Some(m.clone());
        Ok(m)
    }

    /// The live connection if there is one, without connecting.
    pub fn try_current(&self) -> Option<Mux> {
        self.live.lock().unwrap().as_ref().filter(|m| !m.is_closed()).cloned()
    }

    pub async fn close(&self) {
        self.live.lock().unwrap().take();
        if let Some(m) = self.current.lock().await.take() {
            m.close();
        }
    }

    /// Opens a stream without waiting for the server to confirm it reached the
    /// target (see [`Mux::open_tcp_eager`]): the request and the first bytes
    /// travel together, saving one round trip to the server per connection.
    pub async fn open_tcp(&self, target: &Addr) -> io::Result<MuxStream> {
        let m = self.mux().await?;
        match m.open_tcp_eager(target) {
            Err(_) if m.is_closed() => self.mux().await?.open_tcp_eager(target),
            r => r,
        }
    }

    pub async fn open_udp(&self) -> io::Result<UdpSession> {
        let m = self.mux().await?;
        match m.open_udp().await {
            Err(_) if m.is_closed() => self.mux().await?.open_udp().await,
            r => r,
        }
    }

    /// Tries each server address until one completes the handshake.
    async fn connect(&self) -> io::Result<Mux> {
        let mut last = io::Error::other("tidak ada alamat server");
        for addr in self.resolve().await? {
            match self.connect_to(addr).await {
                Ok(m) => return Ok(m),
                Err(e) if is_rejected(&e) => return Err(e),
                Err(e) => {
                    tracing::debug!(%addr, "connect failed: {e}");
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// With ECH when the server offers it; without it if ECH does not get through.
    async fn connect_to(&self, addr: SocketAddr) -> io::Result<Mux> {
        let ech = if self.ep.tls && !self.skip_ech.load(Ordering::Acquire) { self.ech.lock().unwrap().clone() } else { None };
        let Some(key) = ech else {
            return self.handshake(addr, None).await;
        };
        match self.handshake(addr, Some(&key)).await {
            Ok(m) => return Ok(m),
            Err(e) if is_rejected(&e) => return Err(e),
            Err(e) if is_ech_rejected(&e) => {
                // The server rotated its keys: fetch the current one once.
                if let Ok(a) = doh::lookup(&self.direct(), &self.ep.host).await
                    && let Some(fresh) = a.ech.clone()
                    && fresh != key
                {
                    doh::remember(&self.ep.host, &a);
                    self.set_ech(Some(fresh.clone()));
                    match self.handshake(addr, Some(&fresh)).await {
                        Ok(m) => return Ok(m),
                        Err(e) if is_rejected(&e) => return Err(e),
                        Err(e) => tracing::warn!("ECH: {e}"),
                    }
                }
                tracing::warn!("ECH ditolak server, menyambung tanpa ECH (nama domain terlihat oleh jaringan)");
            }
            Err(e) => tracing::warn!("koneksi dengan ECH gagal ({e}), mencoba tanpa ECH (nama domain terlihat oleh jaringan)"),
        }
        let m = self.handshake(addr, None).await?;
        self.skip_ech.store(true, Ordering::Release);
        Ok(m)
    }

    fn request(&self) -> io::Result<Request> {
        let mut req = self.ep.ws_url().into_client_request().map_err(ws_error)?;
        let h = req.headers_mut();
        if !self.ep.token.is_empty() {
            let auth = HeaderValue::from_str(&format!("Bearer {}", self.ep.token)).map_err(io::Error::other)?;
            h.insert("authorization", auth);
        }
        h.insert(VERSION_HEADER, HeaderValue::from(PROTOCOL_VERSION));
        h.insert("user-agent", HeaderValue::from_static(USER_AGENT));
        Ok(req)
    }

    /// TCP + (TLS, with ECH when `ech` is given) + WebSocket to one address.
    async fn handshake(&self, addr: SocketAddr, ech: Option<&[u8]>) -> io::Result<Mux> {
        // In TUN mode pinned to the physical interface: never loops into the TUN,
        // even before the bypass routes follow a network change.
        let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, self.direct().tcp(&Addr::Socket(addr))).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(connect_failed(addr, e)),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, format!("tidak bisa menghubungi {addr}: timeout"))),
        };
        let _ = tcp.set_nodelay(true);
        let req = self.request()?;

        let fut = async {
            let Some(plain) = &self.tls else {
                let (ws, _) = tokio_tungstenite::client_async_with_config(req, tcp, Some(ws_config())).await.map_err(ws_error)?;
                return Ok::<_, io::Error>((spawn_mux(ws, Role::Client, self.counters.clone()).0, false));
            };
            let connector = match ech {
                Some(list) => ech_connector(list)?,
                None => plain.clone(),
            };
            let name = rustls::pki_types::ServerName::try_from(self.ep.host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let s = connector.connect(name, tcp).await.map_err(tls_error)?;
            let hidden = s.get_ref().1.ech_status() == rustls::client::EchStatus::Accepted;
            let (ws, _) = tokio_tungstenite::client_async_with_config(req, s, Some(ws_config())).await.map_err(ws_error)?;
            Ok((spawn_mux(ws, Role::Client, self.counters.clone()).0, hidden))
        };
        let limit = if ech.is_some() { ECH_HANDSHAKE_TIMEOUT } else { HANDSHAKE_TIMEOUT };
        let (mux, hidden) = tokio::time::timeout(limit, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake dengan server timeout"))??;
        self.ech_active.store(hidden, Ordering::Release);
        tracing::info!(server = %self.ep.display(), %addr, ech = hidden, "tunnel connected");
        Ok(mux)
    }
}
