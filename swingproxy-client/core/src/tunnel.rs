//! The connection to the SwingPRO server. Reconnects transparently.
//!
//! Finding the server: DNS over HTTPS first (immune to DNS blocking on the
//! local network), then the network's own DNS, then the last addresses that
//! worked. When the server publishes an ECH key (Cloudflare does), the TLS
//! handshake hides the server name: the network only sees the public name
//! from the key (e.g. `cloudflare-ech.com`).
//!
//! When ECH does not get through (a network that blocks it, a hiccup, keys
//! rotated) the tunnel connects without it, so it keeps working, and tries ECH
//! again later: reconnects skip it for a while (1 min, doubling up to 10 min),
//! and in the background a new ECH connection is made; once it works, new
//! streams use it and the old connection closes when its streams are done.
//!
//! Next to the main connection the tunnel keeps a few extra ones to the same
//! server (see [`Tunnel::pool_loop`]): new streams go to the least busy one,
//! so one big download does not hold up everything else, and when the main
//! connection dies an extra one takes over at once instead of a reconnect.
//! Each connection pings every 5 s and counts as dead after 15 s of silence.

use crate::direct::{DirectNet, PhysIface};
use crate::doh;
use crate::link::Endpoint;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};
use swingproxy_protocol::ws::{Keepalive, spawn_mux_with, ws_config};
use swingproxy_protocol::{
    APPROVAL_HEADER, Addr, CLIENT_VERSION_HEADER, Counters, DEVICE_ID_HEADER, DEVICE_NAME_HEADER, DEVICE_OS_HEADER, Mux, MuxStream,
    PROTOCOL_VERSION, Role, UdpSession, VERSION_HEADER,
};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio_util::sync::CancellationToken;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Shorter, so that a network blocking ECH still leaves time to retry without it.
const ECH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// The next server address is tried when the previous one has not connected
/// within this time (happy eyeballs, RFC 8305 uses 250 ms): a dead or slow
/// address no longer costs a whole timeout.
const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(300);
/// First pause before ECH is tried again after it failed; doubles up to the max.
const ECH_RETRY_MIN: Duration = Duration::from_secs(60);
const ECH_RETRY_MAX: Duration = Duration::from_secs(600);
/// After a failed connection attempt, new streams fail at once for this long
/// instead of each making an attempt of its own (hundreds per second while the
/// network is down, all for the same answer).
const STREAM_RETRY_AFTER: Duration = Duration::from_secs(1);
/// How often the background task checks whether ECH can be tried again.
const ECH_UPGRADE_CHECK: Duration = Duration::from_secs(15);
/// Our side of the keep-alive: a dead connection (Wi-Fi gone, NAT dropped)
/// is noticed within 15 s instead of 30 s. The server keeps its own timing.
const CLIENT_KEEPALIVE: Keepalive = Keepalive { ping: Duration::from_secs(5), idle: Duration::from_secs(15) };
/// Extra connections next to the main one (see [`Tunnel::pool_loop`]).
const POOL_EXTRA: usize = 2;
/// How often the pool is checked and topped up.
const POOL_CHECK: Duration = Duration::from_secs(5);
/// After an extra connection could not be made.
const POOL_RETRY: Duration = Duration::from_secs(30);
/// A replaced connection (by an ECH one, or a pool connection that showed the
/// server name) is closed once its streams are done, once no data moved
/// through it for [`DRAIN_QUIET`], or after [`DRAIN_MAX`] at the latest.
/// Streams that just sit open (push channels, idle keep-alive sockets) would
/// otherwise hold it for the full time; apps open them again on the new one.
const DRAIN_MAX: Duration = Duration::from_secs(30 * 60);
const DRAIN_QUIET: Duration = Duration::from_secs(20);
const DRAIN_CHECK: Duration = Duration::from_secs(2);

/// What the network can see of the server name on the live connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum EchState {
    /// Visible: the server offers no ECH (or its key is unknown).
    Off,
    /// Hidden by ECH.
    Hidden,
    /// Visible for now: ECH did not get through and is tried again automatically.
    Retrying,
}

/// [`EchState`] shared with the UI.
#[derive(Debug, Default)]
pub struct EchView(AtomicU8);

impl EchView {
    pub fn get(&self) -> EchState {
        match self.0.load(Ordering::Relaxed) {
            1 => EchState::Hidden,
            2 => EchState::Retrying,
            _ => EchState::Off,
        }
    }

    pub(crate) fn set(&self, s: EchState) {
        let v = match s {
            EchState::Off => 0,
            EchState::Hidden => 1,
            EchState::Retrying => 2,
        };
        self.0.store(v, Ordering::Relaxed);
    }
}

/// When ECH may be tried again after it failed (exponential backoff).
#[derive(Debug, Default)]
struct EchRetry {
    not_before: Option<Instant>,
    backoff: Duration,
}

impl EchRetry {
    fn allowed(&self, now: Instant) -> bool {
        self.not_before.is_none_or(|t| now >= t)
    }

    /// ECH failed (a plain connection worked): wait longer each time.
    fn failed(&mut self, now: Instant) -> Duration {
        self.backoff = if self.backoff.is_zero() { ECH_RETRY_MIN } else { (self.backoff * 2).min(ECH_RETRY_MAX) };
        self.not_before = Some(now + self.backoff);
        self.backoff
    }

    fn reset(&mut self) {
        *self = EchRetry::default();
    }
}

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
    /// The last attempt, if it failed (see [`STREAM_RETRY_AFTER`]).
    failed: std::sync::Mutex<Option<(Instant, io::Error)>>,
    /// Sockets that bypass the tunnel (DoH lookups while the TUN is up).
    direct: std::sync::Mutex<DirectNet>,
    /// The server's ECHConfigList, when it offers Encrypted Client Hello.
    ech: std::sync::Mutex<Option<Vec<u8>>>,
    /// ECH failed but a plain handshake worked: when to try it again.
    ech_retry: std::sync::Mutex<EchRetry>,
    /// Address of the live connection (where an ECH upgrade connects to).
    live_addr: std::sync::Mutex<Option<SocketAddr>>,
    /// Whether the live connection hides the server name (shown in the UI).
    ech_view: Arc<EchView>,
    /// A Jumper Cloud: reached through this server tunnel, not directly.
    relay: Option<(Arc<Tunnel>, String)>,
    /// Extra connections to the same server (see [`Tunnel::pool_loop`]),
    /// with whether each hides the server name.
    extra: std::sync::Mutex<Vec<(Mux, bool)>>,
    /// No new extra connection before this (the last one failed).
    pool_wait: std::sync::Mutex<Option<Instant>>,
}

fn roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

pub(crate) fn tls_connector() -> TlsConnector {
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

/// The server knows this computer but its admin has not allowed it yet.
/// Not fatal: the client keeps asking until the admin allows it.
#[derive(Debug)]
pub struct AwaitingApproval;

impl std::fmt::Display for AwaitingApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "menunggu izin admin server untuk PC ini ({}): minta admin mengizinkannya di portal server", crate::device::name())
    }
}

impl std::error::Error for AwaitingApproval {}

/// Whether `e` means this computer waits for the admin (see [`AwaitingApproval`]).
pub fn is_awaiting_approval(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<AwaitingApproval>())
}

/// `e` again, for another caller; stays recognisable to [`is_rejected`] and
/// [`is_awaiting_approval`].
fn copy_error(e: &io::Error) -> io::Error {
    let msg = e.to_string();
    if is_rejected(e) {
        io::Error::new(e.kind(), Rejected(msg))
    } else if is_awaiting_approval(e) {
        io::Error::new(e.kind(), AwaitingApproval)
    } else {
        io::Error::new(e.kind(), msg)
    }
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
            let pending = resp.headers().get(APPROVAL_HEADER).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"pending"));
            match code {
                403 if pending => io::Error::new(io::ErrorKind::PermissionDenied, AwaitingApproval),
                404 => io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    Rejected("server menolak koneksi (HTTP 404): alamat/path salah, kunci salah, atau PC ini dinonaktifkan/dicabut admin server".into()),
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
    /// `ech_view` is updated with whether the live connection hides the server name.
    pub fn new(ep: Endpoint, counters: Arc<Counters>, ech_view: Arc<EchView>) -> Tunnel {
        let tls = ep.tls.then(tls_connector);
        Tunnel::with_tls(ep, counters, ech_view, tls)
    }

    /// With its own TLS settings (a jumper: its own pinned certificate).
    pub fn with_tls(ep: Endpoint, counters: Arc<Counters>, ech_view: Arc<EchView>, tls: Option<TlsConnector>) -> Tunnel {
        Tunnel {
            ep,
            addrs: std::sync::Mutex::new(Vec::new()),
            pinned: AtomicBool::new(false),
            counters,
            current: Mutex::new(None),
            live: std::sync::Mutex::new(None),
            failed: std::sync::Mutex::new(None),
            tls,
            direct: std::sync::Mutex::new(DirectNet::plain()),
            ech: std::sync::Mutex::new(None),
            ech_retry: std::sync::Mutex::new(EchRetry::default()),
            live_addr: std::sync::Mutex::new(None),
            ech_view,
            relay: None,
            extra: std::sync::Mutex::new(Vec::new()),
            pool_wait: std::sync::Mutex::new(None),
        }
    }

    /// A Jumper Cloud `id`, through `server` (the SwingPRO server both PCs
    /// use); `tls`: this PC's key for it and its pinned certificate.
    pub fn via_relay(server: Arc<Tunnel>, id: String, tls: TlsConnector, counters: Arc<Counters>) -> Tunnel {
        let mut t = Tunnel::with_tls(crate::jumper::cloud::inner_endpoint(), counters, Arc::default(), Some(tls));
        t.relay = Some((server, id));
        t
    }

    /// The server tunnel a Jumper Cloud goes through.
    pub fn relay_server(&self) -> Option<&Arc<Tunnel>> {
        self.relay.as_ref().map(|(s, _)| s)
    }

    /// Server addresses from the last successful lookup.
    pub fn server_addrs(&self) -> Vec<SocketAddr> {
        if let Some((s, _)) = &self.relay {
            return s.server_addrs();
        }
        self.addrs.lock().unwrap().clone()
    }

    /// While pinned, the server name is not looked up again (TUN mode is up).
    pub fn set_pinned(&self, pinned: bool) {
        if let Some((s, _)) = &self.relay {
            s.set_pinned(pinned);
        }
        self.pinned.store(pinned, Ordering::Release);
    }

    /// How to open sockets around the tunnel (the physical interface while the TUN is up).
    pub fn set_direct(&self, d: DirectNet) {
        if let Some((s, _)) = &self.relay {
            s.set_direct(d.clone());
        }
        *self.direct.lock().unwrap() = d;
        // Another network: it may well let ECH through.
        self.ech_retry.lock().unwrap().reset();
        self.failed.lock().unwrap().take();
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

    /// The live connection, connecting first if needed. Always tries: for the
    /// callers that keep the tunnel up and pause between attempts themselves.
    pub async fn mux(&self) -> io::Result<Mux> {
        self.mux_or_connect(false).await
    }

    /// Like [`mux`](Self::mux) for one stream: right after a failed attempt it
    /// fails with the same error instead of connecting again. Of the main and
    /// the extra connections, the one with the fewest open streams.
    async fn stream_mux(&self) -> io::Result<Mux> {
        let main = self.mux_or_connect(true).await?;
        Ok(least_busy(main, &self.extra.lock().unwrap()))
    }

    /// The error of an attempt that failed less than [`STREAM_RETRY_AFTER`] ago.
    fn just_failed(&self) -> Option<io::Error> {
        let f = self.failed.lock().unwrap();
        let (at, e) = f.as_ref()?;
        (at.elapsed() < STREAM_RETRY_AFTER).then(|| copy_error(e))
    }

    async fn mux_or_connect(&self, for_stream: bool) -> io::Result<Mux> {
        let mut cur = self.current.lock().await;
        if let Some(m) = cur.as_ref()
            && !m.is_closed()
        {
            return Ok(m.clone());
        }
        // The main connection died: a live extra one takes over at once.
        if let Some((m, hidden)) = self.take_extra() {
            tracing::info!("koneksi utama putus: koneksi cadangan langsung dipakai");
            *cur = Some(m.clone());
            *self.live.lock().unwrap() = Some(m.clone());
            self.show_ech(hidden);
            return Ok(m);
        }
        // Checked with the lock held: streams that waited for an attempt share its result.
        if for_stream && let Some(e) = self.just_failed() {
            return Err(e);
        }
        let (m, addr, hidden) = match self.connect().await {
            Ok(c) => c,
            Err(e) => {
                *self.failed.lock().unwrap() = Some((Instant::now(), copy_error(&e)));
                return Err(e);
            }
        };
        self.failed.lock().unwrap().take();
        *cur = Some(m.clone());
        *self.live.lock().unwrap() = Some(m.clone());
        *self.live_addr.lock().unwrap() = Some(addr);
        self.show_ech(hidden);
        Ok(m)
    }

    fn show_ech(&self, hidden: bool) {
        let state = if hidden {
            EchState::Hidden
        } else if self.ep.tls && self.ech.lock().unwrap().is_some() {
            EchState::Retrying
        } else {
            EchState::Off
        };
        self.ech_view.set(state);
    }

    /// Runs until `stop`: while the live connection shows the server name
    /// although the server offers ECH, tries to replace it with an ECH one.
    pub async fn ech_upgrade_loop(self: Arc<Self>, stop: CancellationToken) {
        let mut tick = tokio::time::interval(ECH_UPGRADE_CHECK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tick.tick() => {}
            }
            self.try_upgrade_ech().await;
        }
    }

    async fn try_upgrade_ech(&self) {
        if self.ech_view.get() != EchState::Retrying || !self.ech_retry.lock().unwrap().allowed(Instant::now()) {
            return;
        }
        // No live connection: the next reconnect tries ECH itself.
        if self.try_current().is_none() {
            return;
        }
        let key = self.ech.lock().unwrap().clone();
        let addr = *self.live_addr.lock().unwrap();
        let (Some(key), Some(addr)) = (key, addr) else { return };
        tracing::info!("mencoba menyambung lagi dengan ECH (nama domain disembunyikan)");
        let fresh = match self.try_ech(addr, &key).await {
            Ok(m) => m,
            Err(e) => {
                let wait = self.ech_retry.lock().unwrap().failed(Instant::now());
                tracing::info!("ECH masih belum bisa ({e}), dicoba lagi dalam {} detik", wait.as_secs());
                if let Some(n) = self.current_network().await {
                    doh::set_ech_blocked(&n, true);
                }
                return;
            }
        };
        if let Some(n) = self.current_network().await {
            doh::set_ech_blocked(&n, false);
        }
        let mut cur = self.current.lock().await;
        match cur.take() {
            Some(old) if !old.is_closed() => {
                *cur = Some(fresh.clone());
                *self.live.lock().unwrap() = Some(fresh);
                self.ech_retry.lock().unwrap().reset();
                self.show_ech(true);
                tracing::info!("beralih ke koneksi ECH: nama domain kembali tersembunyi");
                tokio::spawn(drain(old));
            }
            // Closed or replaced meanwhile (network change, disconnect): leave it to the reconnect.
            other => {
                *cur = other;
                fresh.close();
            }
        }
    }

    /// The live connection if there is one, without connecting.
    pub fn try_current(&self) -> Option<Mux> {
        self.live.lock().unwrap().as_ref().filter(|m| !m.is_closed()).cloned()
    }

    pub async fn close(&self) {
        self.live.lock().unwrap().take();
        for (m, _) in self.extra.lock().unwrap().drain(..) {
            m.close();
        }
        if let Some(m) = self.current.lock().await.take() {
            m.close();
        }
    }

    /// A live extra connection, taken out of the pool (dead ones are dropped).
    fn take_extra(&self) -> Option<(Mux, bool)> {
        let mut extra = self.extra.lock().unwrap();
        extra.retain(|(m, _)| !m.is_closed());
        // The busiest one: it has the most to lose.
        let i = (0..extra.len()).max_by_key(|&i| extra[i].0.stream_count())?;
        Some(extra.swap_remove(i))
    }

    /// Runs until `stop`: keeps [`POOL_EXTRA`] extra connections to the
    /// server while the main one is up (only for the VPN server tunnel).
    pub async fn pool_loop(self: Arc<Self>, stop: CancellationToken) {
        let mut tick = tokio::time::interval(POOL_CHECK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tick.tick() => {}
            }
            self.fill_pool().await;
        }
        for (m, _) in self.extra.lock().unwrap().drain(..) {
            m.close();
        }
    }

    async fn fill_pool(&self) {
        let Some(main) = self.try_current() else { return };
        let Some(addr) = *self.live_addr.lock().unwrap() else { return };
        let main_hidden = self.ech_view.get() == EchState::Hidden;
        {
            let mut extra = self.extra.lock().unwrap();
            extra.retain(|(m, _)| !m.is_closed());
            // The main connection hides the server name: extra ones that show
            // it are replaced (closed once their streams are done).
            if main_hidden {
                for (m, _) in extra.iter().filter(|(_, hidden)| !hidden) {
                    tokio::spawn(drain(m.clone()));
                }
                extra.retain(|(_, hidden)| *hidden);
            }
            if extra.len() >= POOL_EXTRA {
                return;
            }
        }
        if self.pool_wait.lock().unwrap().is_some_and(|t| Instant::now() < t) {
            return;
        }
        match self.connect_to(addr).await {
            // Still the same main connection (not closed or replaced meanwhile).
            Ok((m, hidden)) if self.try_current().is_some_and(|c| c.same(&main)) => {
                let mut extra = self.extra.lock().unwrap();
                extra.push((m, hidden));
                tracing::debug!(extra = extra.len(), "koneksi cadangan ke server siap");
            }
            Ok((m, _)) => m.close(),
            Err(e) => {
                tracing::debug!("koneksi cadangan ke server gagal: {e}");
                *self.pool_wait.lock().unwrap() = Some(Instant::now() + POOL_RETRY);
            }
        }
    }

    /// Opens a stream without waiting for the server to confirm it reached the
    /// target (see [`Mux::open_tcp_eager`]): the request and the first bytes
    /// travel together, saving one round trip to the server per connection.
    pub async fn open_tcp(&self, target: &Addr) -> io::Result<MuxStream> {
        let m = self.stream_mux().await?;
        match m.open_tcp_eager(target) {
            Err(_) if m.is_closed() => self.stream_mux().await?.open_tcp_eager(target),
            r => r,
        }
    }

    /// Opens a stream and waits until the server reached `target` (an error
    /// if it could not): to know whether a destination works through the VPN.
    pub async fn open_tcp_confirmed(&self, target: &Addr) -> io::Result<MuxStream> {
        let m = self.stream_mux().await?;
        m.open_tcp(target).await
    }

    pub async fn open_udp(&self) -> io::Result<UdpSession> {
        let m = self.stream_mux().await?;
        match m.open_udp().await {
            Err(_) if m.is_closed() => self.stream_mux().await?.open_udp().await,
            r => r,
        }
    }

    /// Resolves the server and connects to the first address that answers.
    /// On a network known to block ECH, connects without it right away
    /// (ECH is then tried again in the background).
    async fn connect(&self) -> io::Result<(Mux, SocketAddr, bool)> {
        if let Some((server, id)) = &self.relay {
            // Boxed: the server tunnel is a Tunnel too (async recursion).
            return Box::pin(self.connect_relay(server, id)).await;
        }
        let started = Instant::now();
        let addrs = self.resolve().await?;
        let resolved = started.elapsed();
        let offers_ech = self.ep.tls && self.ech.lock().unwrap().is_some();
        let network = if offers_ech { self.current_network().await } else { None };
        if let Some(n) = &network
            && doh::ech_blocked(n)
        {
            let mut retry = self.ech_retry.lock().unwrap();
            if retry.allowed(Instant::now()) {
                let wait = retry.failed(Instant::now());
                tracing::info!(
                    "jaringan ini sebelumnya memblokir ECH: menyambung tanpa ECH dulu, ECH dicoba lagi dalam {} detik",
                    wait.as_secs()
                );
            }
        }
        let tries_ech = offers_ech && self.ech_retry.lock().unwrap().allowed(Instant::now());
        let (m, addr, hidden) = self.race(addrs).await?;
        if tries_ech && let Some(n) = &network {
            doh::set_ech_blocked(n, !hidden);
        }
        tracing::info!(
            "tersambung dalam {:.1} dtk (cari alamat server {:.1} dtk)",
            started.elapsed().as_secs_f32(),
            resolved.as_secs_f32()
        );
        Ok((m, addr, hidden))
    }

    /// Connects to the first of `addrs` that completes the handshake,
    /// starting the next address whenever the ones running have not
    /// answered within [`NEXT_ADDRESS_AFTER`].
    async fn race(&self, addrs: Vec<SocketAddr>) -> io::Result<(Mux, SocketAddr, bool)> {
        let mut queue = addrs.into_iter();
        let mut running = FuturesUnordered::new();
        let mut last = io::Error::other("tidak ada alamat server");
        loop {
            if running.is_empty() {
                match queue.next() {
                    Some(a) => running.push(self.attempt(a)),
                    None => return Err(last),
                }
            }
            tokio::select! {
                Some((addr, r)) = running.next() => match r {
                    // Dropping `running` cancels the other attempts.
                    Ok((m, hidden)) => return Ok((m, addr, hidden)),
                    // The server answered: another address would say the same.
                    Err(e) if is_rejected(&e) || is_awaiting_approval(&e) => return Err(e),
                    Err(e) => {
                        tracing::info!(%addr, "alamat server gagal: {e}");
                        last = e;
                    }
                },
                _ = tokio::time::sleep(NEXT_ADDRESS_AFTER), if !queue.as_slice().is_empty() => {
                    if let Some(a) = queue.next() {
                        running.push(self.attempt(a));
                    }
                }
            }
        }
    }

    async fn attempt(&self, addr: SocketAddr) -> (SocketAddr, io::Result<(Mux, bool)>) {
        (addr, self.connect_to(addr).await)
    }

    /// Which network the machine is on (interface + gateway), to remember
    /// per network whether ECH gets through.
    async fn current_network(&self) -> Option<String> {
        let id = |i: &PhysIface| match i.gateway {
            Some(gw) => format!("{}|{gw}", i.name),
            None => i.name.clone(),
        };
        if let Some(i) = self.direct().iface() {
            return Some(id(i));
        }
        tokio::task::spawn_blocking(PhysIface::detect).await.ok().flatten().map(|i| id(&i))
    }

    /// With ECH when the server offers it; without it if ECH does not get
    /// through (then ECH is skipped for a while, see [`EchRetry`]).
    /// Returns whether the server name is hidden.
    async fn connect_to(&self, addr: SocketAddr) -> io::Result<(Mux, bool)> {
        let allowed = self.ech_retry.lock().unwrap().allowed(Instant::now());
        let ech = if self.ep.tls && allowed { self.ech.lock().unwrap().clone() } else { None };
        let Some(key) = ech else {
            return self.handshake(addr, None).await;
        };
        let t = Instant::now();
        match self.try_ech(addr, &key).await {
            Ok(m) => {
                self.ech_retry.lock().unwrap().reset();
                return Ok((m, true));
            }
            Err(e) if is_rejected(&e) || is_awaiting_approval(&e) => return Err(e),
            Err(e) => tracing::warn!(
                "koneksi dengan ECH gagal setelah {:.1} dtk ({e}), mencoba tanpa ECH (nama domain terlihat oleh jaringan)",
                t.elapsed().as_secs_f32()
            ),
        }
        let plain = self.handshake(addr, None).await?;
        // Only now: if the plain handshake failed too, the network was the problem, not ECH.
        let wait = self.ech_retry.lock().unwrap().failed(Instant::now());
        tracing::info!("ECH dicoba lagi otomatis dalam {} detik", wait.as_secs());
        Ok(plain)
    }

    /// One connection with ECH; if the server rejects the key (rotated),
    /// fetches the current one and tries once more.
    async fn try_ech(&self, addr: SocketAddr, key: &[u8]) -> io::Result<Mux> {
        let e = match self.handshake(addr, Some(key)).await {
            Ok((m, true)) => return Ok(m),
            Ok((m, false)) => {
                m.close();
                return Err(io::Error::other("server tidak memakai ECH"));
            }
            Err(e) => e,
        };
        if !is_ech_rejected(&e) {
            return Err(e);
        }
        let a = doh::lookup(&self.direct(), &self.ep.host).await.map_err(|_| io::Error::other(EchRejected))?;
        let Some(fresh) = a.ech.clone().filter(|f| f != key) else {
            return Err(io::Error::other(EchRejected));
        };
        doh::remember(&self.ep.host, &a);
        self.set_ech(Some(fresh.clone()));
        match self.handshake(addr, Some(&fresh)).await? {
            (m, true) => Ok(m),
            (m, false) => {
                m.close();
                Err(io::Error::other("server tidak memakai ECH"))
            }
        }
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
        // Who this computer is, so the server admin can allow it (see device.rs).
        h.insert(DEVICE_ID_HEADER, HeaderValue::from_static(crate::device::id()));
        for (k, v) in [(DEVICE_NAME_HEADER, crate::device::name()), (DEVICE_OS_HEADER, crate::device::os())] {
            if let Ok(v) = HeaderValue::from_str(&v) {
                h.insert(k, v);
            }
        }
        h.insert(CLIENT_VERSION_HEADER, HeaderValue::from_static(env!("CARGO_PKG_VERSION")));
        Ok(req)
    }

    /// TCP + (TLS, with ECH when `ech` is given) + WebSocket to one address.
    async fn handshake(&self, addr: SocketAddr, ech: Option<&[u8]>) -> io::Result<(Mux, bool)> {
        // In TUN mode pinned to the physical interface: never loops into the TUN,
        // even before the bypass routes follow a network change.
        let t0 = Instant::now();
        let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, self.direct().tcp(&Addr::Socket(addr))).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(connect_failed(addr, e)),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, format!("tidak bisa menghubungi {addr}: timeout"))),
        };
        let _ = tcp.set_nodelay(true);
        let tcp_ms = t0.elapsed().as_millis() as u64;
        let req = self.request()?;

        let fut = async {
            let Some(plain) = &self.tls else {
                let (ws, _) = tokio_tungstenite::client_async_with_config(req, tcp, Some(ws_config())).await.map_err(ws_error)?;
                return Ok::<_, io::Error>((spawn_mux_with(ws, Role::Client, self.counters.clone(), CLIENT_KEEPALIVE).0, false));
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
            Ok((spawn_mux_with(ws, Role::Client, self.counters.clone(), CLIENT_KEEPALIVE).0, hidden))
        };
        let limit = if ech.is_some() { ECH_HANDSHAKE_TIMEOUT } else { HANDSHAKE_TIMEOUT };
        let (mux, hidden) = tokio::time::timeout(limit, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake dengan server timeout"))??;
        let tls_ms = t0.elapsed().as_millis() as u64 - tcp_ms;
        tracing::info!(server = %self.ep.display(), %addr, ech = hidden, tcp_ms, tls_ms, "tunnel connected");
        Ok((mux, hidden))
    }
}

impl Tunnel {
    /// Jumper Cloud: through the server to the jumper, TLS with it, then the
    /// usual WebSocket + mux inside.
    async fn connect_relay(&self, server: &Tunnel, id: &str) -> io::Result<(Mux, SocketAddr, bool)> {
        use crate::jumper::cloud;
        let tls = self.tls.as_ref().ok_or_else(|| io::Error::other("Jumper Cloud tanpa kunci"))?;
        let started = Instant::now();
        let fut = async {
            let (s, _) = cloud::open(server, id, tls, cloud::Hello::Use).await?;
            let (ws, _) = tokio_tungstenite::client_async_with_config(self.request()?, s, Some(ws_config())).await.map_err(ws_error)?;
            Ok::<_, io::Error>(spawn_mux_with(ws, Role::Client, self.counters.clone(), CLIENT_KEEPALIVE).0)
        };
        let mux = tokio::time::timeout(cloud::OPEN_TIMEOUT, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "jumper cloud tidak menjawab (timeout)"))??;
        tracing::info!(jumper = %id, ms = started.elapsed().as_millis() as u64, "jumper cloud tersambung lewat server");
        Ok((mux, SocketAddr::from(([0, 0, 0, 0], 0)), false))
    }
}

/// The connection with the fewest open streams; `main` on a tie.
fn least_busy(main: Mux, extra: &[(Mux, bool)]) -> Mux {
    let mut best = main;
    for (m, _) in extra {
        if !m.is_closed() && m.stream_count() < best.stream_count() {
            best = m.clone();
        }
    }
    best
}

/// Closes a replaced connection once its streams are done or quiet (see
/// [`DRAIN_QUIET`]), so a download in progress is not cut off.
async fn drain(old: Mux) {
    drain_with(old, DRAIN_QUIET, DRAIN_CHECK, DRAIN_MAX).await
}

async fn drain_with(old: Mux, quiet: Duration, check: Duration, max: Duration) {
    let deadline = Instant::now() + max;
    let (mut moved, mut quiet_since) = (old.bytes_moved(), Instant::now());
    while !old.is_closed() && old.stream_count() > 0 && Instant::now() < deadline {
        tokio::time::sleep(check).await;
        let now_moved = old.bytes_moved();
        if now_moved != moved {
            (moved, quiet_since) = (now_moved, Instant::now());
        } else if quiet_since.elapsed() >= quiet {
            break;
        }
    }
    old.close();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ech_retry_backs_off_then_resets() {
        let t0 = Instant::now();
        let mut r = EchRetry::default();
        assert!(r.allowed(t0));
        assert_eq!(r.failed(t0), Duration::from_secs(60));
        assert!(!r.allowed(t0 + Duration::from_secs(59)));
        assert!(r.allowed(t0 + Duration::from_secs(60)));
        assert_eq!(r.failed(t0), Duration::from_secs(120));
        assert_eq!(r.failed(t0), Duration::from_secs(240));
        assert_eq!(r.failed(t0), Duration::from_secs(480));
        assert_eq!(r.failed(t0), Duration::from_secs(600), "capped");
        assert_eq!(r.failed(t0), Duration::from_secs(600));
        r.reset();
        assert!(r.allowed(t0));
        assert_eq!(r.failed(t0), Duration::from_secs(60), "starts over after a success");
    }

    /// Live: a dead first address does not hold the connection up.
    /// `SWINGPRO_TEST_LINK=https://... cargo test -p swingproxy-core dead_first -- --ignored`
    #[tokio::test]
    #[ignore = "needs SWINGPRO_TEST_LINK (a real server)"]
    async fn dead_first_address_costs_no_timeout() {
        let Ok(link) = std::env::var("SWINGPRO_TEST_LINK") else { return };
        let t = Tunnel::new(Endpoint::parse(&link).unwrap(), Arc::new(Counters::default()), Arc::new(EchView::default()));
        let real = t.resolve().await.unwrap();
        // A blackhole address (TEST-NET-1, never answers) first.
        let dead = SocketAddr::new(IpAddr::from([192, 0, 2, 1]), real[0].port());
        let started = Instant::now();
        let (m, addr, _) = t.race([vec![dead], real].concat()).await.unwrap();
        let took = started.elapsed();
        assert_ne!(addr, dead);
        assert!(took < CONNECT_TIMEOUT / 2, "took {took:?}: waited for the dead address");
        m.close();
    }

    /// Live: ECH fails (unusable key), the tunnel connects without it, then
    /// the background upgrade switches to an ECH connection and closes the old one.
    /// `SWINGPRO_TEST_LINK=https://... cargo test -p swingproxy-core ech_fallback -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn ech_fallback_then_upgrade() {
        let Ok(link) = std::env::var("SWINGPRO_TEST_LINK") else { return };
        let view = Arc::new(EchView::default());
        let t = Tunnel::new(Endpoint::parse(&link).unwrap(), Arc::new(Counters::default()), view.clone());
        t.resolve().await.unwrap();
        let good = t.ech.lock().unwrap().clone().expect("the server offers ECH");
        t.set_pinned(true); // keep the key below (no new lookup)
        t.set_ech(Some(vec![0, 4, 1, 2, 3, 4]));
        let first = t.mux().await.unwrap();
        assert_eq!(view.get(), EchState::Retrying);
        assert!(!t.ech_retry.lock().unwrap().allowed(Instant::now()), "ECH skipped for a while");

        t.set_ech(Some(good));
        t.ech_retry.lock().unwrap().reset();
        t.try_upgrade_ech().await;
        assert_eq!(view.get(), EchState::Hidden);
        assert!(t.try_current().is_some_and(|m| !m.is_closed()));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(first.is_closed(), "the replaced connection had no streams: closed");
    }

    #[test]
    fn copied_error_keeps_the_rejection() {
        let no = io::Error::new(io::ErrorKind::PermissionDenied, Rejected("ditolak".into()));
        let c = copy_error(&no);
        assert!(is_rejected(&c));
        assert_eq!((c.kind(), c.to_string()), (no.kind(), no.to_string()));
        assert!(!is_rejected(&copy_error(&io::Error::other("putus"))));
    }

    #[test]
    fn server_says_wait_for_the_admin() {
        let resp = |code: u16, pending: bool| {
            let mut b = tungstenite::http::Response::builder().status(code);
            if pending {
                b = b.header(APPROVAL_HEADER, "pending");
            }
            ws_error(tungstenite::Error::Http(Box::new(b.body(None).unwrap())))
        };
        let e = resp(403, true);
        assert!(is_awaiting_approval(&e) && !is_rejected(&e), "{e}");
        assert!(e.to_string().contains("menunggu izin admin"), "{e}");
        assert!(is_awaiting_approval(&copy_error(&e)), "survives copying");
        let e = resp(403, false);
        assert!(!is_awaiting_approval(&e), "a plain 403 is something else");
        assert!(is_rejected(&resp(404, false)));
    }

    /// Streams opened while the server is unreachable share one attempt.
    #[tokio::test]
    async fn streams_do_not_hammer_an_unreachable_server() {
        // Accepts and hangs up: every attempt is counted, and fails.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = attempts.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                n.fetch_add(1, Ordering::SeqCst);
                drop(s);
            }
        });
        let ep = Endpoint { tls: false, host: "127.0.0.1".into(), port, path: "/x".into(), token: String::new() };
        let t = Arc::new(Tunnel::new(ep, Arc::new(Counters::default()), Arc::new(EchView::default())));
        let target = Addr::Domain("example.com".into(), 443);
        let streams: Vec<_> = (0..50)
            .map(|_| {
                let (t, target) = (t.clone(), target.clone());
                tokio::spawn(async move { t.open_tcp(&target).await.is_err() })
            })
            .collect();
        for s in streams {
            assert!(s.await.unwrap());
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "one attempt for all of them");

        assert!(t.mux().await.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "the supervisor always tries");

        t.set_direct(DirectNet::plain());
        assert!(t.open_tcp(&target).await.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 3, "another network: tried at once");
    }

    /// A local server for tests: accepts tunnels (plain WebSocket) and echoes
    /// every TCP stream. Returns its port and how many tunnels it accepted.
    async fn echo_server() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use swingproxy_protocol::Inbound;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = accepted.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                n.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let ws = tokio_tungstenite::accept_async_with_config(s, Some(ws_config())).await.unwrap();
                    let (_m, inbound) = spawn_mux_with(ws, Role::Server, Arc::default(), Keepalive::default());
                    let mut inbound = inbound.unwrap();
                    while let Some(ib) = inbound.recv().await {
                        if let Inbound::Tcp(p) = ib {
                            tokio::spawn(async move {
                                let (mut r, mut w) = tokio::io::split(p.accept());
                                let _ = tokio::io::copy(&mut r, &mut w).await;
                            });
                        }
                    }
                });
            }
        });
        (port, accepted)
    }

    async fn echoes(s: &mut MuxStream) -> bool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 2];
        s.write_all(b"hi").await.is_ok() && s.read_exact(&mut buf).await.is_ok() && &buf == b"hi"
    }

    /// Streams spread over the main and the extra connections; when the main
    /// one dies an extra one takes over without connecting again.
    #[tokio::test]
    async fn pool_spreads_streams_and_takes_over() {
        let (port, accepted) = echo_server().await;
        let ep = Endpoint { tls: false, host: "127.0.0.1".into(), port, path: "/x".into(), token: String::new() };
        let t = Arc::new(Tunnel::new(ep, Arc::new(Counters::default()), Arc::new(EchView::default())));
        let main = t.mux().await.unwrap();
        for _ in 0..POOL_EXTRA + 2 {
            t.fill_pool().await;
        }
        assert_eq!(t.extra.lock().unwrap().len(), POOL_EXTRA, "topped up, not more");
        assert_eq!(accepted.load(Ordering::SeqCst), 1 + POOL_EXTRA);

        let target = Addr::Domain("echo.test".into(), 7);
        let mut streams = Vec::new();
        for _ in 0..2 * (1 + POOL_EXTRA) {
            let mut s = t.open_tcp_confirmed(&target).await.unwrap();
            assert!(echoes(&mut s).await);
            streams.push(s);
        }
        assert_eq!(main.stream_count(), 2, "evenly spread");
        assert!(t.extra.lock().unwrap().iter().all(|(m, _)| m.stream_count() == 2));

        main.close();
        let next = t.mux().await.unwrap();
        assert!(!next.same(&main) && !next.is_closed());
        assert_eq!(accepted.load(Ordering::SeqCst), 1 + POOL_EXTRA, "taken over, no new connection");
        assert_eq!(t.extra.lock().unwrap().len(), POOL_EXTRA - 1);
        // Streams on the other connections keep working; those on the dead one ended.
        let mut alive = 0;
        for s in &mut streams {
            if tokio::time::timeout(Duration::from_secs(2), echoes(s)).await.unwrap_or(false) {
                alive += 1;
            }
        }
        assert_eq!(alive, 2 * POOL_EXTRA);

        t.fill_pool().await;
        assert_eq!(t.extra.lock().unwrap().len(), POOL_EXTRA, "topped up again");
        let mut s = t.open_tcp_confirmed(&target).await.unwrap();
        assert!(echoes(&mut s).await);

        t.close().await;
        assert!(t.extra.lock().unwrap().is_empty());
    }

    /// A replaced connection stays while data moves on it and closes once it
    /// goes quiet, even with a stream still open.
    #[tokio::test]
    async fn drain_waits_for_traffic_then_closes_quiet_connection() {
        let (port, _) = echo_server().await;
        let ep = Endpoint { tls: false, host: "127.0.0.1".into(), port, path: "/x".into(), token: String::new() };
        let t = Tunnel::new(ep, Arc::new(Counters::default()), Arc::new(EchView::default()));
        let old = t.mux().await.unwrap();
        let mut s = t.open_tcp_confirmed(&Addr::Domain("echo.test".into(), 7)).await.unwrap();
        let task = tokio::spawn(drain_with(old.clone(), Duration::from_millis(400), Duration::from_millis(50), Duration::from_secs(30)));
        for _ in 0..10 {
            assert!(echoes(&mut s).await);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!old.is_closed(), "busy: kept");
        tokio::time::timeout(Duration::from_secs(3), task).await.expect("closed once quiet").unwrap();
        assert!(old.is_closed());
    }

    #[test]
    fn ech_view_round_trip() {
        let v = EchView::default();
        assert_eq!(v.get(), EchState::Off);
        for s in [EchState::Hidden, EchState::Retrying, EchState::Off] {
            v.set(s);
            assert_eq!(v.get(), s);
        }
    }
}
