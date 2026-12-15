//! "Jadikan jumper": other PCs that run SwingPRO leave the internet through
//! this one.
//!
//! Listens on [`super::PORT`] (IPv4 and IPv6). Each connection is plain HTTP
//! or TLS (told apart by the first byte) with this PC's own certificate,
//! made once and kept next to the settings so its fingerprint stays the same.
//! `GET /swingpro-jumper/info` says who we are; a WebSocket on
//! `/swingpro-jumper` carries the same mux as the SwingPRO server.
//!
//! Traffic leaves through this PC's real network interface, never into its
//! own VPN (if SwingPRO here is connected in full VPN mode too).
//!
//! Safety, since there is no key: by default only PCs on a local/private
//! network may connect, and destinations on this PC's own network
//! (192.168.x, 10.x, …) and the PC itself are refused.

use super::{INFO_PATH, Info, PATH, PORT, is_private};
use crate::direct::{DirectNet, PhysIface};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use swingproxy_protocol::ws::{spawn_mux, ws_config};
use swingproxy_protocol::{Addr, Counters, Inbound, PROTOCOL_VERSION, PendingTcp, PendingUdp, Role, VERSION_HEADER};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_util::sync::CancellationToken;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEAD: usize = 8 * 1024;
const UDP_IDLE: Duration = Duration::from_secs(120);
/// DNS questions for this PC's network looked up at once, per UDP session.
const DNS_AT_ONCE: usize = 32;
/// How often the network interface is looked up again.
const IFACE_TTL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeOptions {
    /// Also accept PCs from the internet (not only local/private networks).
    pub allow_internet: bool,
    /// Let them reach this PC's own network (192.168.x, 10.x, …).
    pub allow_lan: bool,
}

/// What the settings show about this PC as a jumper.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeView {
    pub port: u16,
    /// PCs connected right now.
    pub clients: usize,
    /// Bytes relayed since it was switched on.
    pub bytes: u64,
    /// SHA-256 of the certificate, for https:// (to compare on the other PC).
    pub fingerprint: String,
}

/// This PC as a Jumper Cloud (through the SwingPRO server).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudView {
    /// Switched on (a server link is set).
    pub on: bool,
    /// Registered at the server right now.
    pub online: bool,
    /// Why not online.
    pub reason: String,
    /// The pairing code on screen and how long it still works.
    pub code: Option<(String, Duration)>,
    pub devices: Vec<DeviceView>,
}

/// A PC paired with this jumper.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceView {
    pub name: String,
    pub fingerprint: String,
    /// Unix seconds.
    pub added: u64,
    /// Connections from it right now.
    pub connected: usize,
}

/// Paired PCs, kept next to the certificate.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct Paired {
    name: String,
    fingerprint: String,
    #[serde(default)]
    added: u64,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct PairedFile {
    #[serde(default, rename = "device")]
    devices: Vec<Paired>,
}

#[derive(Default)]
struct Cloud {
    on: bool,
    online: bool,
    reason: String,
    code: Option<(super::cloud::PairCode, std::time::Instant, u32)>,
    devices: Vec<Paired>,
    /// Per paired PC: cuts its connections when removed, and how many.
    live: HashMap<String, (CancellationToken, usize)>,
}

fn paired_path(dir: &Path) -> PathBuf {
    dir.join("jumper-cloud.toml")
}

fn load_paired(dir: &Path) -> Vec<Paired> {
    std::fs::read_to_string(paired_path(dir)).ok().and_then(|t| toml::from_str::<PairedFile>(&t).ok()).map(|f| f.devices).unwrap_or_default()
}

fn save_paired(dir: &Path, devices: &[Paired]) {
    let text = toml::to_string_pretty(&PairedFile { devices: devices.to_vec() }).unwrap_or_default();
    let tmp = paired_path(dir).with_extension("toml.tmp");
    if let Err(e) = std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, paired_path(dir))) {
        tracing::warn!("daftar perangkat Jumper Cloud tidak tersimpan: {e}");
    }
}

struct Shared {
    opts: NodeOptions,
    clients: AtomicUsize,
    bytes: AtomicU64,
    /// This PC's real network, refreshed in the background (finding it can
    /// take seconds on Windows: never on a connection's path).
    iface: tokio::sync::watch::Sender<Option<DirectNet>>,
    /// This PC's own SwingPRO path while it is connected (its local proxy),
    /// and PCs not to send that way (this PC's own jumpers: no loops).
    via: std::sync::Mutex<(Option<SocketAddr>, Vec<IpAddr>)>,
    cloud: std::sync::Mutex<Cloud>,
    /// Where the certificate and the paired PCs are kept.
    dir: PathBuf,
    /// Tests: a node stands in for the SwingPRO server, Jumper Cloud relay included.
    #[cfg(test)]
    hub: swingproxy_protocol::hub::Hub,
}

impl Shared {
    fn set_cloud(&self, online: bool, reason: &str) {
        let mut c = self.cloud.lock().unwrap();
        if c.online != online {
            match online {
                true => tracing::info!("jumper cloud: online di server"),
                false => tracing::info!("jumper cloud: tidak online ({reason})"),
            }
        }
        c.online = online;
        c.reason = reason.to_string();
    }

    fn is_paired(&self, fp: &str) -> bool {
        self.cloud.lock().unwrap().devices.iter().any(|d| d.fingerprint == fp)
    }

    /// Checks a pairing try against the code on screen (used up when right).
    fn use_code(&self, check: &dyn Fn(&str) -> bool) -> bool {
        let mut c = self.cloud.lock().unwrap();
        let Some((code, at, tries)) = c.code.as_mut() else { return false };
        if at.elapsed() > super::cloud::CODE_VALID || *tries >= super::cloud::CODE_TRIES {
            c.code = None;
            return false;
        }
        if check(&code.secret) {
            c.code = None;
            true
        } else {
            *tries += 1;
            false
        }
    }

    fn add_device(&self, name: String, fp: String) {
        let mut c = self.cloud.lock().unwrap();
        c.devices.retain(|d| d.fingerprint != fp);
        let added = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        tracing::info!(%name, "jumper cloud: perangkat dipasangkan");
        c.devices.push(Paired { name, fingerprint: fp, added });
        save_paired(&self.dir, &c.devices);
    }

    /// One more connection of paired PC `fp`; its token ends them all when it is removed.
    fn device_in(&self, fp: &str, parent: &CancellationToken) -> CancellationToken {
        let mut c = self.cloud.lock().unwrap();
        let e = c.live.entry(fp.to_string()).or_insert_with(|| (parent.child_token(), 0));
        e.1 += 1;
        e.0.clone()
    }

    fn device_out(&self, fp: &str) {
        let mut c = self.cloud.lock().unwrap();
        if let Some(e) = c.live.get_mut(fp) {
            e.1 = e.1.saturating_sub(1);
            if e.1 == 0 {
                c.live.remove(fp);
            }
        }
    }

    /// Where traffic from `peer` to `target` goes: this PC's SwingPRO path
    /// (VPN, split tunnel, ...) while it is connected, else straight out.
    /// This PC's own network (allowed by `allow_lan`) is always direct.
    /// The local proxy stopped answering: straight out until told otherwise.
    fn lost_via(&self, proxy: SocketAddr) {
        let mut g = self.via.lock().unwrap();
        if g.0 == Some(proxy) {
            tracing::info!("jumper: SwingPRO PC ini tidak tersambung lagi, PC lain diteruskan langsung");
            g.0 = None;
        }
    }

    fn via_for(&self, peer: IpAddr, target: &Addr) -> Option<SocketAddr> {
        if let Addr::Socket(a) = target
            && is_private(a.ip())
        {
            return None;
        }
        let g = self.via.lock().unwrap();
        g.0.filter(|_| !g.1.contains(&peer.to_canonical()))
    }

    /// This PC's real network, around its own TUN if one is up.
    async fn direct(&self) -> DirectNet {
        let mut rx = self.iface.subscribe();
        match rx.wait_for(Option::is_some).await {
            Ok(d) => d.clone().unwrap_or_default(),
            Err(_) => DirectNet::plain(),
        }
    }

    fn allowed_dest(&self, ip: IpAddr) -> bool {
        // Tests run everything on this PC: loopback stands for "this PC's network".
        if cfg!(test) && ip.is_loopback() {
            return self.opts.allow_lan;
        }
        !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || (!self.opts.allow_lan && is_private(ip)))
    }
}

/// A running jumper; stops when dropped.
pub struct Node {
    stop: CancellationToken,
    shared: Arc<Shared>,
    fingerprint: String,
    rt: tokio::runtime::Handle,
    cloud_id: String,
    cloud_tls: tokio_rustls::TlsAcceptor,
    /// The server link it is online at, and what stops that.
    cloud_task: std::sync::Mutex<Option<(String, CancellationToken)>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Node {
    /// Starts listening. `dir`: where the certificate is kept.
    pub fn start(rt: &tokio::runtime::Handle, opts: NodeOptions, dir: &Path) -> io::Result<Node> {
        Node::start_on(rt, opts, dir, PORT)
    }

    pub fn start_on(rt: &tokio::runtime::Handle, opts: NodeOptions, dir: &Path, port: u16) -> io::Result<Node> {
        let (cert, key) = load_or_make_cert(dir)?;
        let fingerprint = super::fingerprint(&cert);
        let cloud_id = super::cloud::jumper_id(&cert);
        let cloud_tls = super::cloud::acceptor(cert.clone(), key.clone())?;
        let tls = acceptor(cert, key)?;
        let _guard = rt.enter();
        let v4 = std_listener(SocketAddr::from(([0, 0, 0, 0], port)), false).map_err(|e| in_use(e, port))?;
        let v6 = std_listener(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)), true).ok();
        let stop = CancellationToken::new();
        let shared = Arc::new(Shared {
            opts,
            clients: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            iface: tokio::sync::watch::Sender::new(None),
            via: Default::default(),
            cloud: std::sync::Mutex::new(Cloud { devices: load_paired(dir), ..Default::default() }),
            dir: dir.to_path_buf(),
            #[cfg(test)]
            hub: Default::default(),
        });
        rt.spawn(watch_iface(shared.clone(), stop.child_token()));
        for l in std::iter::once(v4).chain(v6) {
            let l = TcpListener::from_std(l)?;
            rt.spawn(accept_loop(l, shared.clone(), tls.clone(), stop.child_token()));
        }
        // Answers "who is a jumper here?" (see `discover.rs`). Without it the
        // jumper still works, it just cannot be found by searching.
        match std::net::UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port))).and_then(|s| {
            s.set_nonblocking(true)?;
            UdpSocket::from_std(s)
        }) {
            Ok(s) => {
                rt.spawn(answer_searches(s, shared.clone(), stop.child_token()));
            }
            Err(e) => tracing::warn!("jumper: pencarian di jaringan lokal tidak bisa dijawab (UDP {port}): {e}"),
        }
        tracing::info!(port, ?opts, "jumper aktif");
        Ok(Node { stop, shared, fingerprint, rt: rt.clone(), cloud_id, cloud_tls, cloud_task: Default::default() })
    }

    /// Jumper Cloud on (through the server of `link`) or off (`None`).
    pub fn set_cloud(&self, link: Option<&str>) {
        let mut task = self.cloud_task.lock().unwrap();
        if task.as_ref().map(|(l, _)| l.as_str()) == link {
            return;
        }
        if let Some((_, stop)) = task.take() {
            stop.cancel();
        }
        {
            let mut c = self.shared.cloud.lock().unwrap();
            c.on = link.is_some();
            c.online = false;
            c.reason = if link.is_some() { "menyambung ke server".into() } else { String::new() };
            if link.is_none() {
                c.code = None;
            }
        }
        let Some(link) = link else { return };
        let stop = self.stop.child_token();
        *task = Some((link.to_string(), stop.clone()));
        match crate::link::Endpoint::parse(link) {
            Ok(ep) => {
                self.rt.spawn(cloud_host(self.shared.clone(), ep, self.cloud_id.clone(), self.cloud_tls.clone(), stop));
            }
            Err(_) => self.shared.set_cloud(false, "link server VPN belum diisi atau tidak valid"),
        }
    }

    pub fn cloud_view(&self) -> CloudView {
        let mut c = self.shared.cloud.lock().unwrap();
        if c.code.as_ref().is_some_and(|(_, at, tries)| at.elapsed() > super::cloud::CODE_VALID || *tries >= super::cloud::CODE_TRIES) {
            c.code = None;
        }
        CloudView {
            on: c.on,
            online: c.online,
            reason: c.reason.clone(),
            code: c.code.as_ref().map(|(code, at, _)| (code.show(), super::cloud::CODE_VALID.saturating_sub(at.elapsed()))),
            devices: c
                .devices
                .iter()
                .map(|d| DeviceView {
                    name: d.name.clone(),
                    fingerprint: d.fingerprint.clone(),
                    added: d.added,
                    connected: c.live.get(&d.fingerprint).map_or(0, |e| e.1),
                })
                .collect(),
        }
    }

    /// A new pairing code for one more PC (replaces the one on screen).
    pub fn new_code(&self) -> String {
        let code = super::cloud::PairCode::new(&self.cloud_id);
        let shown = code.show();
        self.shared.cloud.lock().unwrap().code = Some((code, std::time::Instant::now(), 0));
        shown
    }

    pub fn cancel_code(&self) {
        self.shared.cloud.lock().unwrap().code = None;
    }

    /// Removes a paired PC and cuts its connections.
    pub fn revoke(&self, fingerprint: &str) {
        let mut c = self.shared.cloud.lock().unwrap();
        c.devices.retain(|d| d.fingerprint != fingerprint);
        save_paired(&self.shared.dir, &c.devices);
        if let Some((t, _)) = c.live.remove(fingerprint) {
            t.cancel();
        }
        tracing::info!("jumper cloud: perangkat dicabut");
    }

    pub fn view(&self) -> NodeView {
        NodeView {
            port: PORT,
            clients: self.shared.clients.load(Ordering::Relaxed),
            bytes: self.shared.bytes.load(Ordering::Relaxed),
            fingerprint: self.fingerprint.clone(),
        }
    }

    pub fn options(&self) -> NodeOptions {
        self.shared.opts
    }

    /// This PC's SwingPRO is connected through its VPN: forward the PCs using
    /// this jumper through `proxy` (its local proxy) too, so they get this
    /// PC's VPN, split tunnel and the rest. `None`: straight out (not
    /// connected, or on the normal network because the VPN failed).
    /// `avoid`: this PC's own jumpers, never sent that way (no loops).
    pub fn set_via(&self, proxy: Option<SocketAddr>, avoid: Vec<IpAddr>) {
        let mut g = self.shared.via.lock().unwrap();
        let avoid: Vec<IpAddr> = avoid.into_iter().map(|ip| ip.to_canonical()).collect();
        if g.0 != proxy {
            match proxy {
                Some(p) => tracing::info!(proxy = %p, "jumper: PC lain diteruskan lewat VPN PC ini"),
                None => tracing::info!("jumper: PC lain diteruskan langsung lewat jaringan PC ini"),
            }
        }
        *g = (proxy, avoid);
    }
}

/// Stays online at the server as a Jumper Cloud; answers each PC that asks.
async fn cloud_host(shared: Arc<Shared>, ep: crate::link::Endpoint, id: String, tls: tokio_rustls::TlsAcceptor, stop: CancellationToken) {
    use super::cloud;
    use tokio::io::AsyncBufReadExt;
    let tunnel = Arc::new(crate::tunnel::Tunnel::new(ep, Arc::default(), Arc::default()));
    let host = cloud::relay("host", &id);
    let mut wait = Duration::from_secs(2);
    loop {
        // This PC's real network: around its own VPN if that is up.
        let d = tokio::select! { _ = stop.cancelled() => break, d = shared.direct() => d };
        tunnel.set_direct(d);
        let r = tokio::select! { _ = stop.cancelled() => break, r = tunnel.open_tcp_confirmed(&host) => r };
        match r {
            Ok(s) => {
                shared.set_cloud(true, "");
                wait = Duration::from_secs(2);
                let mut lines = tokio::io::BufReader::new(s).lines();
                loop {
                    let line = tokio::select! { _ = stop.cancelled() => break, l = lines.next_line() => l };
                    match line {
                        Ok(Some(l)) => {
                            let session = l.trim().to_string();
                            if (8..=64).contains(&session.len()) && session.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
                                tokio::spawn(cloud_session(tunnel.clone(), session, shared.clone(), tls.clone(), stop.clone()));
                            }
                        }
                        _ => break,
                    }
                }
                if stop.is_cancelled() {
                    break;
                }
                shared.set_cloud(false, "terputus dari server, menyambung lagi");
            }
            Err(e) => shared.set_cloud(false, &cloud::server_error(e).to_string()),
        }
        tokio::select! { _ = stop.cancelled() => break, _ = tokio::time::sleep(wait) => {} }
        wait = (wait * 2).min(Duration::from_secs(30));
    }
    tunnel.close().await;
}

/// One PC through the server: TLS with its key, paired (or pairing now), then
/// the same protocol as on the local network.
async fn cloud_session(tunnel: Arc<crate::tunnel::Tunnel>, session: String, shared: Arc<Shared>, tls: tokio_rustls::TlsAcceptor, stop: CancellationToken) {
    use super::cloud;
    let fut = async {
        let s = tunnel.open_tcp_confirmed(&cloud::relay("accept", &session)).await?;
        let mut t = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(s)).await.map_err(|_| timeout())??;
        let me = super::computer_name();
        let v = tokio::time::timeout(HANDSHAKE_TIMEOUT, cloud::welcome(&mut t, |fp| shared.is_paired(fp), |check| shared.use_code(check), &me))
            .await
            .map_err(|_| timeout())??;
        Ok::<_, io::Error>((t, v))
    };
    let (t, fp) = match fut.await {
        Ok((t, cloud::Verdict::Known(fp))) => (t, fp),
        Ok((t, cloud::Verdict::Paired(fp, name))) => {
            shared.add_device(name, fp.clone());
            (t, fp)
        }
        Err(e) => return tracing::info!("jumper cloud: PC ditolak: {e}"),
    };
    let token = shared.device_in(&fp, &stop);
    // No address to show: the PC came through the server.
    let _ = serve(t, SocketAddr::from(([0, 0, 0, 0], 0)), shared.clone(), token).await;
    shared.device_out(&fp);
}

async fn answer_searches(s: UdpSocket, shared: Arc<Shared>, stop: CancellationToken) {
    let Some(reply) = super::discover::answer(&Info::here()) else { return };
    let mut buf = [0u8; 2048];
    loop {
        let (n, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            r = s.recv_from(&mut buf) => match r {
                Ok(x) => x,
                // Windows reports an earlier answer that could not be delivered here.
                Err(_) => continue,
            },
        };
        if !super::discover::is_question(&buf[..n]) || (!shared.opts.allow_internet && !is_private(peer.ip())) {
            continue;
        }
        tracing::debug!(%peer, "jumper: menjawab pencarian");
        let _ = s.send_to(&reply, peer).await;
    }
}

/// Keeps [`Shared::iface`] current (the network may change: Wi-Fi, cable, VPN).
async fn watch_iface(shared: Arc<Shared>, stop: CancellationToken) {
    loop {
        // Tests run on loopback only.
        let d = if cfg!(test) {
            DirectNet::plain()
        } else {
            tokio::task::spawn_blocking(|| PhysIface::detect().map(DirectNet::bound).unwrap_or_default()).await.unwrap_or_default()
        };
        shared.iface.send_replace(Some(d));
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(IFACE_TTL) => {}
        }
    }
}

fn in_use(e: io::Error, port: u16) -> io::Error {
    if e.kind() == io::ErrorKind::AddrInUse {
        io::Error::new(e.kind(), format!("port {port} sudah dipakai program lain (atau SwingPRO lain di PC ini)"))
    } else {
        e
    }
}

fn std_listener(addr: SocketAddr, v6only: bool) -> io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let s = socket2::Socket::new(domain, socket2::Type::STREAM, None)?;
    if v6only {
        s.set_only_v6(true)?;
    }
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    s.listen(128)?;
    s.set_nonblocking(true)?;
    Ok(s.into())
}

/// The certificate other PCs pin: made once, then reused.
fn load_or_make_cert(dir: &Path) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (cp, kp): (PathBuf, PathBuf) = (dir.join("jumper-cert.der"), dir.join("jumper-key.der"));
    if let (Ok(c), Ok(k)) = (std::fs::read(&cp), std::fs::read(&kp))
        && !c.is_empty()
        && !k.is_empty()
    {
        return Ok((c, k));
    }
    let name = super::computer_name();
    let ck = rcgen::generate_simple_self_signed(vec![name.clone(), "swingpro-jumper".into()]).map_err(io::Error::other)?;
    let (c, k) = (ck.cert.der().to_vec(), ck.signing_key.serialize_der());
    std::fs::create_dir_all(dir)?;
    std::fs::write(&kp, &k)?;
    std::fs::write(&cp, &c)?;
    tracing::info!("sertifikat jumper dibuat untuk {name}");
    Ok((c, k))
}

fn acceptor(cert: Vec<u8>, key: Vec<u8>) -> io::Result<tokio_rustls::TlsAcceptor> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
        .map_err(io::Error::other)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

async fn accept_loop(l: TcpListener, shared: Arc<Shared>, tls: tokio_rustls::TlsAcceptor, stop: CancellationToken) {
    loop {
        let (s, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            r = l.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::debug!("jumper accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        if !shared.opts.allow_internet && !is_private(peer.ip()) {
            tracing::info!(%peer, "jumper: koneksi dari internet ditolak (hanya jaringan lokal)");
            continue;
        }
        let (shared, tls, stop) = (shared.clone(), tls.clone(), stop.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(s, peer, shared, tls, stop).await {
                tracing::debug!(%peer, "jumper: {e}");
            }
        });
    }
}

async fn handle(s: TcpStream, peer: SocketAddr, shared: Arc<Shared>, tls: tokio_rustls::TlsAcceptor, stop: CancellationToken) -> io::Result<()> {
    let _ = s.set_nodelay(true);
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, s.peek(&mut first)).await.map_err(|_| timeout())??;
    if n == 1 && first[0] == 0x16 {
        let t = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(s)).await.map_err(|_| timeout())??;
        serve(t, peer, shared, stop).await
    } else {
        serve(s, peer, shared, stop).await
    }
}

fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timeout")
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(s: S, peer: SocketAddr, shared: Arc<Shared>, stop: CancellationToken) -> io::Result<()> {
    let (head, mut s) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(s)).await.map_err(|_| timeout())??;
    let line = head.split(|&b| b == b'\n').next().map(|l| String::from_utf8_lossy(l).to_string()).unwrap_or_default();
    let path = line.split_whitespace().nth(1).unwrap_or("");
    if path == INFO_PATH {
        let body = serde_json::to_string(&Info::here()).map_err(io::Error::other)?;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(resp.as_bytes()).await?;
        let _ = s.shutdown().await;
        return Ok(());
    }
    let upgrade = String::from_utf8_lossy(&head).to_ascii_lowercase().contains("upgrade: websocket");
    if path != PATH || !upgrade {
        // A browser: a page saying the jumper works (handy for testing from another PC).
        let resp = if line.starts_with("GET ") {
            let body = success_page(peer, shared.clients.load(Ordering::Relaxed));
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        } else {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        };
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.shutdown().await;
        return Ok(());
    }
    let s = Prefixed { buf: head, pos: 0, inner: s };
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if let Some(v) = req.headers().get(VERSION_HEADER).and_then(|v| v.to_str().ok())
            && v.trim() != PROTOCOL_VERSION.to_string()
        {
            let mut r = ErrorResponse::new(Some("SwingPRO version mismatch".into()));
            *r.status_mut() = StatusCode::UPGRADE_REQUIRED;
            return Err(r);
        }
        Ok(resp)
    };
    let ws = tokio::time::timeout(HANDSHAKE_TIMEOUT, tokio_tungstenite::accept_hdr_async_with_config(s, callback, Some(ws_config())))
        .await
        .map_err(|_| timeout())?
        .map_err(io::Error::other)?;
    let counters = Arc::new(Counters::default());
    let (mux, inbound) = spawn_mux(ws, Role::Server, counters.clone());
    let Some(mut inbound) = inbound else { return Ok(()) };
    shared.clients.fetch_add(1, Ordering::Relaxed);
    tracing::info!(%peer, "jumper: PC tersambung");
    // Switched off: the PCs using it are cut off too (their streams end with the mux).
    while let Some(ib) = tokio::select! { ib = inbound.recv() => ib, _ = stop.cancelled() => None } {
        match ib {
            #[cfg(test)]
            Inbound::Tcp(p) if swingproxy_protocol::hub::is_hub(&p.target) => {
                let shared = shared.clone();
                tokio::spawn(async move { shared.hub.handle(p, "test").await });
            }
            Inbound::Tcp(p) => {
                tokio::spawn(relay_tcp(p, shared.clone(), peer.ip()));
            }
            Inbound::Udp(p) => {
                tokio::spawn(relay_udp(p, shared.clone(), peer.ip()));
            }
        }
    }
    mux.close();
    shared.clients.fetch_sub(1, Ordering::Relaxed);
    let total = counters.tx.load(Ordering::Relaxed) + counters.rx.load(Ordering::Relaxed);
    tracing::info!(%peer, mb = total as f64 / 1e6, "jumper: PC terputus");
    Ok(())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// What a browser sees at http://<jumper>:45445/
fn success_page(peer: SocketAddr, clients: usize) -> String {
    let info = Info::here();
    let row = |k: &str, v: &str| format!("<tr><td>{k}</td><td>{}</td></tr>", html_escape(v));
    let rows = [
        row("Nama PC", &info.name),
        row("Versi SwingPRO", &info.version),
        row("Port", &PORT.to_string()),
        row("Diakses dari", &peer.ip().to_canonical().to_string()),
        row("PC sedang memakai", &clients.to_string()),
    ]
    .concat();
    format!(
        r##"<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SwingPRO Jumper Success</title>
<style>
:root{{color-scheme:light dark;--bg:#f5f3ff;--card:#fff;--text:#1f1b2e;--weak:#6b6680;--accent:#7c3aed;--ok:#16a34a;--line:#e7e3f5}}
@media (prefers-color-scheme:dark){{:root{{--bg:#13111c;--card:#1d1a29;--text:#ece9f6;--weak:#9c97b0;--line:#2c2840}}}}
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:32px 36px;width:min(420px,92vw);text-align:center;box-shadow:0 10px 40px rgba(60,30,120,.12)}}
.mark{{width:64px;height:64px;border-radius:50%;background:var(--ok);display:grid;place-items:center;margin:0 auto 14px}}
h1{{font-size:22px;margin:0 0 4px}}p{{margin:0 0 20px;color:var(--weak)}}
table{{width:100%;border-collapse:collapse;text-align:left}}td{{padding:8px 0;border-top:1px solid var(--line)}}td:first-child{{color:var(--weak)}}td:last-child{{text-align:right;font-weight:600}}
.brand{{margin-top:18px;font-size:12px;color:var(--accent);font-weight:600;letter-spacing:.04em}}
</style></head><body><main class="card">
<div class="mark"><svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg></div>
<h1>SwingPRO Jumper Success</h1>
<p>PC ini bisa dipakai sebagai jumper. Tambahkan alamat ini di SwingPRO PC Anda.</p>
<table>{rows}</table>
<div class="brand">SWINGPRO</div>
</main></body></html>"##
    )
}

async fn read_head<S: AsyncRead + Unpin>(mut s: S) -> io::Result<(Vec<u8>, S)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HEAD {
            break;
        }
    }
    Ok((buf, s))
}

/// Resolves `target` on this PC's network, keeping only allowed addresses.
async fn resolve(shared: &Shared, d: &DirectNet, target: &Addr) -> io::Result<Vec<SocketAddr>> {
    let mut addrs: Vec<SocketAddr> = d.resolve(target).await?.into_iter().filter(|a| shared.allowed_dest(a.ip())).collect();
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "tujuan di jaringan lokal jumper tidak diizinkan"));
    }
    addrs.sort_by_key(|a| a.is_ipv6());
    Ok(addrs)
}

async fn relay_tcp(p: PendingTcp, shared: Arc<Shared>, peer: IpAddr) {
    if let Some(proxy) = shared.via_for(peer, &p.target) {
        match super::via::tcp(proxy, &p.target).await {
            Ok(mut out) => {
                let mut s = p.accept();
                if let Ok((up, down)) = tokio::io::copy_bidirectional_with_sizes(&mut s, &mut out, 64 * 1024, 64 * 1024).await {
                    shared.bytes.fetch_add(up + down, Ordering::Relaxed);
                }
                return;
            }
            // This PC's SwingPRO is no longer there: straight out.
            Err(e) if e.kind() == io::ErrorKind::NotConnected => shared.lost_via(proxy),
            Err(e) => return p.reject(&e.to_string()),
        }
    }
    let d = shared.direct().await;
    let out = async {
        let addrs = resolve(&shared, &d, &p.target).await?;
        let mut last = io::Error::other("no address");
        for a in addrs {
            // Loopback (tests only, see `allowed_dest`) is not on the network interface.
            let d = if a.ip().is_loopback() { DirectNet::plain() } else { d.clone() };
            match d.tcp(&Addr::Socket(a)).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    match out.await {
        Ok(mut out) => {
            let mut s = p.accept();
            if let Ok((up, down)) = tokio::io::copy_bidirectional_with_sizes(&mut s, &mut out, 64 * 1024, 64 * 1024).await {
                shared.bytes.fetch_add(up + down, Ordering::Relaxed);
            }
        }
        Err(e) => p.reject(&e.to_string()),
    }
}

async fn recv_opt(sock: Option<&UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn relay_udp(p: PendingUdp, shared: Arc<Shared>, peer: IpAddr) {
    // Internet destinations through this PC's SwingPRO path while connected.
    let public = Addr::Socket(SocketAddr::from(([1, 1, 1, 1], 0)));
    let mut via = match shared.via_for(peer, &public) {
        Some(proxy) => match super::via::Udp::open(proxy).await {
            Ok(u) => Some(u),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => {
                shared.lost_via(proxy);
                None
            }
            Err(e) => return p.reject(&e.to_string()),
        },
        None => None,
    };
    let d = shared.direct().await;
    let sock4 = match d.udp(false) {
        Ok(s) => s,
        Err(e) => return p.reject(&e.to_string()),
    };
    let sock6 = d.udp(true).ok();
    let mut sess = p.accept();
    let tx = sess.sender();
    let mut names: HashMap<String, Option<SocketAddr>> = HashMap::new();
    let dns_slots = Arc::new(tokio::sync::Semaphore::new(DNS_AT_ONCE));
    let (mut b4, mut b6, mut bv) = (vec![0u8; 65536], vec![0u8; 65536], vec![0u8; 65536]);
    let mut deadline = tokio::time::Instant::now() + UDP_IDLE;
    loop {
        let (via_ctl, via_link) = match via.as_mut() {
            Some(u) => (Some(&mut u.ctl), Some(&u.link)),
            None => (None, None),
        };
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            _ = via_closed(via_ctl) => break,
            r = via_recv(via_link, &mut bv) => if let Ok((src, a, b)) = r {
                deadline = tokio::time::Instant::now() + UDP_IDLE;
                shared.bytes.fetch_add((b - a) as u64, Ordering::Relaxed);
                if tx.send_to(&src, &bv[a..b]).is_err() { break }
            },
            m = sess.recv_from() => {
                let Some((dst, data)) = m else { break };
                deadline = tokio::time::Instant::now() + UDP_IDLE;
                // A DNS question for this PC's network (`dns::JUMPER_DNS`): answered
                // here, also while this PC's VPN is on, so names only this network
                // knows work for the other PC too. A few at a time; more are dropped.
                if matches!(&dst, Addr::Socket(a) if *a == crate::dns::JUMPER_DNS) {
                    if let Ok(slot) = dns_slots.clone().try_acquire_owned() {
                        let (shared, d, tx) = (shared.clone(), d.clone(), tx.clone());
                        tokio::spawn(async move {
                            let lookup = |name: String| async move {
                                resolve(&shared, &d, &Addr::Domain(name, 0)).await.map(|v| v.into_iter().map(|a| a.ip()).collect())
                            };
                            if let Some(answer) = crate::dns::answer_here(&data, lookup).await {
                                let _ = tx.send_to(&dst, &answer);
                            }
                            drop(slot);
                        });
                    }
                    continue;
                }
                if let Some(link) = via_link
                    && !matches!(&dst, Addr::Socket(a) if is_private(a.ip()))
                {
                    shared.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    let _ = link.send_to(&dst, &data).await;
                    continue;
                }
                let sa = match &dst {
                    Addr::Socket(a) => shared.allowed_dest(a.ip()).then_some(*a),
                    Addr::Domain(h, port) => {
                        if !names.contains_key(h) {
                            let r = resolve(&shared, &d, &dst).await.ok().and_then(|v| v.into_iter().next());
                            if names.len() > 256 { names.clear(); }
                            names.insert(h.clone(), r);
                        }
                        names[h].map(|a| SocketAddr::new(a.ip(), *port))
                    }
                };
                let Some(sa) = sa else { continue };
                shared.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                let _ = match (sa, sock6.as_ref()) {
                    (SocketAddr::V4(_), _) => sock4.send_to(&data, sa).await,
                    (SocketAddr::V6(_), Some(s6)) => s6.send_to(&data, sa).await,
                    (SocketAddr::V6(_), None) => continue,
                };
            }
            r = sock4.recv_from(&mut b4) => if let Ok((n, src)) = r {
                deadline = tokio::time::Instant::now() + UDP_IDLE;
                shared.bytes.fetch_add(n as u64, Ordering::Relaxed);
                if tx.send_to(&Addr::Socket(src), &b4[..n]).is_err() { break }
            },
            r = recv_opt(sock6.as_ref(), &mut b6) => if let Ok((n, src)) = r {
                deadline = tokio::time::Instant::now() + UDP_IDLE;
                shared.bytes.fetch_add(n as u64, Ordering::Relaxed);
                if tx.send_to(&Addr::Socket(src), &b6[..n]).is_err() { break }
            },
        }
    }
}

async fn via_closed(ctl: Option<&mut TcpStream>) {
    match ctl {
        Some(c) => super::via::closed(c).await,
        None => std::future::pending().await,
    }
}

async fn via_recv(link: Option<&super::via::UdpLink>, buf: &mut [u8]) -> io::Result<(Addr, usize, usize)> {
    match link {
        Some(l) => l.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// A stream that first replays bytes already read from it.
struct Prefixed<S> {
    buf: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.remaining());
            let start = self.pos;
            out.put_slice(&self.buf[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
