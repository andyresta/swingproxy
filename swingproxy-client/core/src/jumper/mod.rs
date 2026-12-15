//! Jumper: leave the internet through another PC that runs SwingPRO, instead
//! of the VPN server.
//!
//! * [`node`]: the PC that lends its connection ("Jadikan jumper"). It
//!   listens on [`PORT`] and speaks the same protocol as the SwingPRO server
//!   (WebSocket + mux), over plain HTTP or HTTPS with its own certificate.
//! * [`pool`]: the PC that uses jumpers. Every jumper is checked all the time;
//!   connections go to the active ones in turn (round robin, the same
//!   destination stays on the same jumper for a while) or to one chosen jumper.
//!
//! A jumper is written as `192.168.1.20`, `pc-kantor`, `http://…` or
//! `https://…`; no key and no port (always [`PORT`]). With https the
//! certificate is the jumper's own: its fingerprint is remembered when the
//! jumper is added and must stay the same afterwards (like SSH).

pub mod cloud;
pub mod discover;
pub mod mix;
pub mod node;
pub mod pool;
pub mod via;

use crate::direct::DirectNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_protocol::Addr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The port every jumper listens on.
pub const PORT: u16 = 45445;

/// Private networks: where the PCs using a jumper come from. While this PC
/// is a jumper and its full VPN is up, they stay out of the VPN, or its
/// answers to PCs on other subnets would vanish into the VPN.
pub const PRIVATE_RANGES: [(std::net::IpAddr, u8); 5] = [
    (std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0)), 8),
    (std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 0, 0)), 12),
    (std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 0, 0)), 16),
    (std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 0)), 10),
    (std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
];
/// WebSocket path of the tunnel.
pub const PATH: &str = "/swingpro-jumper";
/// "Are you a SwingPRO jumper?" (JSON [`Info`]).
pub const INFO_PATH: &str = "/swingpro-jumper/info";
/// Marker in [`Info`], so any other web server is not mistaken for a jumper.
const KIND: &str = "swingpro-jumper";
/// Time for one check (connect + TLS + answer).
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(4);

/// A jumper in the settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumperEntry {
    /// As typed: `192.168.1.20`, `https://pc-kantor`.
    pub addr: String,
    /// Computer name the jumper reported when it was added.
    #[serde(default)]
    pub name: String,
    /// https: SHA-256 of the jumper's certificate (hex), remembered when added.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pin: String,
    /// Jumper Cloud: this PC's own certificate and key for that jumper (hex
    /// DER), made when pairing. Empty for a jumper on the local network.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
}

impl JumperEntry {
    /// Jumper Cloud (through the server): its id at the server.
    pub fn cloud_id(&self) -> Option<String> {
        self.addr.strip_prefix(cloud::PREFIX).map(|id| id.trim().to_ascii_lowercase())
    }

    /// Name to show: the computer name, else the address.
    pub fn label(&self) -> String {
        if self.name.is_empty() { self.addr.clone() } else { self.name.clone() }
    }
}

/// Where a jumper is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Target {
    /// `ip`, `host`, `http://host`, `https://host` (a `:port` is accepted but not needed).
    pub fn parse(s: &str) -> Result<Target, String> {
        let s = s.trim();
        let lower = s.to_ascii_lowercase();
        let (rest, tls) = if lower.starts_with("https://") {
            (&s[8..], true)
        } else if lower.starts_with("http://") {
            (&s[7..], false)
        } else if lower.contains("://") {
            return Err("pakai http:// atau https://".into());
        } else {
            (s, false)
        };
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() {
            return Err("alamat kosong".into());
        }
        if rest.contains(['/', '@', '?', ' ']) {
            return Err("cukup IP atau nama komputer, tanpa path".into());
        }
        let bad_port = || "port tidak valid".to_string();
        let (host, port) = if let Some(h) = rest.strip_prefix('[') {
            let (h, after) = h.split_once(']').ok_or("alamat IPv6 tidak valid")?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| bad_port())?,
                None if after.is_empty() => PORT,
                None => return Err("alamat IPv6 tidak valid".into()),
            };
            (h.to_string(), port)
        } else if rest.matches(':').count() > 1 {
            (rest.to_string(), PORT) // bare IPv6
        } else {
            match rest.split_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().map_err(|_| bad_port())?),
                None => (rest.to_string(), PORT),
            }
        };
        if host.is_empty() {
            return Err("alamat kosong".into());
        }
        Ok(Target { host, port, tls })
    }

    /// The tunnel endpoint of this jumper.
    pub fn endpoint(&self) -> crate::link::Endpoint {
        crate::link::Endpoint { host: self.host.clone(), port: self.port, path: PATH.into(), tls: self.tls, token: String::new() }
    }

    fn addr(&self) -> Addr {
        match self.host.parse() {
            Ok(ip) => Addr::Socket(std::net::SocketAddr::new(ip, self.port)),
            Err(_) => Addr::Domain(self.host.clone(), self.port),
        }
    }

    fn host_header(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.tls { 443 } else { 80 } { h } else { format!("{h}:{}", self.port) }
    }
}

/// What a jumper says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    pub kind: String,
    /// Computer name.
    pub name: String,
    /// SwingPRO version.
    pub version: String,
    /// Tunnel protocol version.
    pub protocol: u32,
}

impl Info {
    pub fn here() -> Info {
        Info {
            kind: KIND.into(),
            name: computer_name(),
            version: env!("CARGO_PKG_VERSION").into(),
            protocol: swingproxy_protocol::PROTOCOL_VERSION,
        }
    }
}

/// This computer's name (what other PCs see as the jumper's name).
pub fn computer_name() -> String {
    #[cfg(windows)]
    let n = std::env::var("COMPUTERNAME").ok();
    #[cfg(unix)]
    let n = {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for its length; the name is NUL terminated on success.
        let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0;
        ok.then(|| String::from_utf8_lossy(&buf[..buf.iter().position(|&b| b == 0).unwrap_or(0)]).into_owned())
    };
    #[cfg(not(any(windows, unix)))]
    let n: Option<String> = None;
    n.map(|s| s.trim().trim_end_matches(".local").to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "SwingPRO".into())
}

/// Result of checking a jumper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub info: Info,
    pub millis: u64,
    /// https: fingerprint of the certificate it showed (to remember when adding).
    pub pin: String,
}

/// Is `entry` a SwingPRO jumper that is on, and does it still show the same
/// certificate? `pin` empty: whatever certificate it shows is reported (adding).
pub async fn check(direct: &DirectNet, addr: &str, pin: &str) -> Result<Checked, String> {
    let t = Target::parse(addr)?;
    let started = Instant::now();
    let seen = Arc::new(Mutex::new(String::new()));
    let fut = async {
        let tcp = direct.tcp(&t.addr()).await.map_err(|e| unreachable(&t, &e))?;
        let _ = tcp.set_nodelay(true);
        if t.tls {
            let tls = tls_connector(pin, seen.clone())
                .connect(server_name(&t.host)?, tcp)
                .await
                .map_err(|e| tls_failed(&e, pin))?;
            ask_info(tls, &t).await
        } else {
            ask_info(tcp, &t).await
        }
    };
    let info = tokio::time::timeout(CHECK_TIMEOUT, fut).await.map_err(|_| "tidak menjawab (timeout)".to_string())??;
    if info.protocol != swingproxy_protocol::PROTOCOL_VERSION {
        return Err(format!("versi SwingPRO berbeda ({}), perbarui SwingPRO di jumper", info.version));
    }
    let pin = seen.lock().unwrap().clone();
    Ok(Checked { info, millis: started.elapsed().as_millis() as u64, pin })
}

fn unreachable(t: &Target, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => format!("{} menolak: SwingPRO di sana belum dijadikan jumper", t.host),
        io::ErrorKind::TimedOut => format!("{} tidak terjangkau (firewall, atau PC-nya mati)", t.host),
        _ => format!("{} tidak terjangkau: {e}", t.host),
    }
}

fn tls_failed(e: &io::Error, pin: &str) -> String {
    let changed = e
        .get_ref()
        .and_then(|i| i.downcast_ref::<rustls::Error>())
        .is_some_and(|r| matches!(r, rustls::Error::InvalidCertificate(_)));
    if changed && !pin.is_empty() {
        "sertifikat jumper berubah (SwingPRO dipasang ulang, atau PC lain memakai alamat ini): hapus lalu tambahkan lagi".into()
    } else {
        format!("HTTPS gagal: {e} (jumper tanpa https? coba tanpa https://)")
    }
}

pub(crate) fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, String> {
    rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| format!("alamat tidak valid: {e}"))
}

/// `GET INFO_PATH`, answer parsed as [`Info`].
async fn ask_info<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, t: &Target) -> Result<Info, String> {
    let req = format!("GET {INFO_PATH} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", t.host_header());
    s.write_all(req.as_bytes()).await.map_err(|e| format!("koneksi putus: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while buf.len() < 16 * 1024 {
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            // TLS peers often skip close_notify: what came is enough.
            Err(_) if !buf.is_empty() => break,
            Err(e) => return Err(format!("koneksi putus: {e}")),
        }
    }
    let not_jumper = || format!("{} menjawab, tapi bukan jumper SwingPRO", t.host);
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(not_jumper)?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(not_jumper());
    }
    let info: Info = serde_json::from_str(body.trim()).map_err(|_| not_jumper())?;
    if info.kind != KIND {
        return Err(not_jumper());
    }
    Ok(info)
}

/// Hex SHA-256 of a certificate.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect()
}

/// TLS to a jumper: its own certificate, accepted when its fingerprint is
/// `pin` (or any, when adding: then the fingerprint is written to `seen`).
/// The handshake signature is still verified, so whoever answers really
/// holds that certificate's key.
pub(crate) fn tls_connector(pin: &str, seen: Arc<Mutex<String>>) -> tokio_rustls::TlsConnector {
    #[allow(deprecated)] // ring provider, as for the server connection
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCert { pin: pin.to_ascii_lowercase(), seen, provider: provider.clone() });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedCert {
    pin: String,
    seen: Arc<Mutex<String>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let fp = fingerprint(end_entity);
        *self.seen.lock().unwrap() = fp.clone();
        if self.pin.is_empty() || self.pin == fp {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Whether an address is on a private / local network (LAN, VPN, CGNAT).
pub fn is_private(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let t = Target::parse("192.168.1.20").unwrap();
        assert_eq!(t, Target { host: "192.168.1.20".into(), port: PORT, tls: false });
        assert_eq!(t.endpoint().ws_url(), "ws://192.168.1.20:45445/swingpro-jumper");
        assert_eq!(Target::parse(" HTTPS://pc-kantor/ ").unwrap(), Target { host: "pc-kantor".into(), port: PORT, tls: true });
        assert_eq!(Target::parse("http://10.0.0.5:8000").unwrap().port, 8000);
        assert_eq!(Target::parse("fe80::1").unwrap().host, "fe80::1");
        assert_eq!(Target::parse("[fd00::2]:9").unwrap(), Target { host: "fd00::2".into(), port: 9, tls: false });
        for bad in ["", "https://", "ftp://x", "a/b", "k@host", "host:abc"] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn private_ranges() {
        for ip in ["192.168.1.1", "10.2.3.4", "172.20.0.1", "100.100.1.1", "127.0.0.1", "fd00::1", "fe80::1"] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "152.53.101.236", "2606:4700::1111"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }
}

/// Everything on this PC: a jumper, an engine that uses it, a web server behind it.
#[cfg(test)]
mod e2e {
    use super::node::{Node, NodeOptions};
    use super::*;
    use crate::config::{ClientConfig, Mode, RouteMode};
    use crate::engine::{Engine, Phase};
    use crate::monitor::{MonitorQuery, Route};
    use std::net::SocketAddr;
    use tokio::net::{TcpListener, TcpStream};

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// A web server answering "hello from <port>".
    async fn web() -> SocketAddr {
        web_on(1).await
    }

    /// On 127.0.0.`n` (each its own destination for round robin).
    async fn web_on(n: u8) -> SocketAddr {
        let l = TcpListener::bind(SocketAddr::from(([127, 0, 0, n], 0))).await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let body = format!("hello from {}", a.port());
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        a
    }

    async fn get_via_socks(proxy: SocketAddr, dest: SocketAddr) -> String {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        let mut req = vec![5, 1, 0];
        Addr::Socket(dest).encode(&mut req);
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0, "SOCKS connect failed");
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut body = Vec::new();
        s.read_to_end(&mut body).await.unwrap();
        String::from_utf8_lossy(&body).to_string()
    }

    /// Like [`get_via_socks`], by name ("localhost"): names are not this
    /// PC's network, so a jumper sends them its own SwingPRO way.
    async fn get_name_via_socks(proxy: SocketAddr, host: &str, port: u16) -> String {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        let mut req = vec![5, 1, 0];
        Addr::Domain(host.into(), port).encode(&mut req);
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0, "SOCKS connect failed");
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut body = Vec::new();
        s.read_to_end(&mut body).await.unwrap();
        String::from_utf8_lossy(&body).to_string()
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("swingpro-jumper-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn check_add_and_use_jumpers() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("a");
        let port = free_port();
        let node = Node::start_on(rt.handle(), NodeOptions { allow_lan: true, ..Default::default() }, &dir, port).unwrap();
        let plain = format!("127.0.0.1:{port}");
        let secure = format!("https://127.0.0.1:{port}");
        let d = DirectNet::plain();

        // Adding: is it a SwingPRO jumper that is on?
        let c = rt.block_on(check(&d, &plain, "")).unwrap();
        assert_eq!(c.info.name, computer_name());
        assert!(c.pin.is_empty());
        let c = rt.block_on(check(&d, &secure, "")).unwrap();
        assert_eq!(c.pin, node.view().fingerprint, "https: the certificate fingerprint is remembered");
        assert!(rt.block_on(check(&d, &secure, &c.pin)).is_ok());
        let wrong = rt.block_on(check(&d, &secure, &"0".repeat(64))).unwrap_err();
        assert!(wrong.contains("sertifikat jumper berubah"), "{wrong}");
        // The same certificate after a restart (stored next to the settings).
        let again = Node::start_on(rt.handle(), NodeOptions::default(), &dir, free_port()).unwrap();
        assert_eq!(again.view().fingerprint, c.pin);
        drop(again);
        // Nothing there / something that is not a jumper.
        let off = rt.block_on(check(&d, &format!("127.0.0.1:{}", free_port()), "")).unwrap_err();
        assert!(off.contains("menolak"), "{off}");
        let site = rt.block_on(web());
        let other = rt.block_on(check(&d, &format!("127.0.0.1:{}", site.port()), "")).unwrap_err();
        assert!(other.contains("bukan jumper"), "{other}");

        // Use them: both entries, taking turns.
        let proxy = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let cfg = ClientConfig {
            mode: Mode::Proxy,
            listen: proxy.to_string(),
            fallback_direct: false,
            route: RouteMode::Jumper,
            jumpers: vec![
                JumperEntry { addr: plain.clone(), name: "A".into(), ..Default::default() },
                JumperEntry { addr: secure.clone(), name: "B".into(), pin: c.pin.clone(), ..Default::default() },
            ],
            ..ClientConfig::default()
        };
        let mut engine = Engine::new(rt.handle().clone());
        engine.start(cfg);
        let until = std::time::Instant::now() + Duration::from_secs(15);
        while engine.status().phase() != Phase::Connected {
            assert!(std::time::Instant::now() < until, "not connected: {:?}", engine.status().phase());
            std::thread::sleep(Duration::from_millis(50));
        }
        let list = engine.status().jumpers();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|j| j.alive == Some(true)), "{list:?}");

        let sites: Vec<SocketAddr> = (2..6).map(|n| rt.block_on(web_on(n))).collect();
        for s in &sites {
            let body = rt.block_on(get_via_socks(proxy, *s));
            assert!(body.ends_with(&format!("hello from {}", s.port())), "{body}");
        }
        // The same site again goes the same way.
        let body = rt.block_on(get_via_socks(proxy, sites[0]));
        assert!(body.ends_with(&format!("hello from {}", sites[0].port())));
        let list = engine.status().jumpers();
        assert!(list.iter().all(|j| j.conns >= 2), "round robin uses both: {list:?}");
        assert_eq!(list.iter().map(|j| j.conns).sum::<u64>(), 5);
        assert!(node.view().clients >= 1);

        // The monitor shows which jumper.
        let me = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_string();
        std::thread::sleep(Duration::from_millis(500));
        let v = engine.monitor().view(&MonitorQuery { app: Some(me.clone()) });
        assert_eq!(v.jumpers, ["A", "B"]);
        if let Some(d) = v.detail.as_ref().filter(|d| !d.dests.is_empty()) {
            assert!(d.dests.iter().all(|r| matches!(r.route, Route::Jumper(_))), "{d:?}");
        }
        let app = v.apps.iter().find(|a| a.name == me);
        if let Some(a) = app {
            assert_eq!(a.jumper, a.total());
        }

        // The jumper goes off: seen within seconds, then nothing goes through.
        drop(node);
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while engine.status().jumpers().iter().any(|j| j.alive == Some(true)) {
            assert!(std::time::Instant::now() < until, "jumper still shown active");
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(matches!(engine.status().phase(), Phase::Reconnecting(_)), "{:?}", engine.status().phase());
        engine.shutdown(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_chosen_jumper() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("b");
        let (p1, p2) = (free_port(), free_port());
        let n1 = Node::start_on(rt.handle(), NodeOptions { allow_lan: true, ..Default::default() }, &dir, p1).unwrap();
        let n2 = Node::start_on(rt.handle(), NodeOptions { allow_lan: true, ..Default::default() }, &dir, p2).unwrap();
        let proxy = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let second = format!("127.0.0.1:{p2}");
        let cfg = ClientConfig {
            listen: proxy.to_string(),
            fallback_direct: false,
            route: RouteMode::Jumper,
            jumpers: vec![
                JumperEntry { addr: format!("127.0.0.1:{p1}"), ..Default::default() },
                JumperEntry { addr: second.clone(), ..Default::default() },
            ],
            jumper_use: second,
            ..ClientConfig::default()
        };
        let mut engine = Engine::new(rt.handle().clone());
        engine.start(cfg);
        let until = std::time::Instant::now() + Duration::from_secs(15);
        while engine.status().phase() != Phase::Connected {
            assert!(std::time::Instant::now() < until, "not connected: {:?}", engine.status().phase());
            std::thread::sleep(Duration::from_millis(50));
        }
        for _ in 0..3 {
            let s = rt.block_on(web());
            assert!(rt.block_on(get_via_socks(proxy, s)).ends_with(&format!("hello from {}", s.port())));
        }
        let list = engine.status().jumpers();
        assert_eq!((list[0].conns, list[1].conns, list[1].chosen), (0, 3, true), "{list:?}");
        engine.shutdown(Duration::from_secs(5));
        drop((n1, n2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mix: the VPN first, jumpers while it is down, back to the VPN when it returns.
    /// A second jumper stands in for the VPN server (same protocol).
    #[test]
    fn mix_uses_jumpers_while_the_vpn_is_down() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("c");
        let (pv, pj) = (free_port(), free_port());
        let opts = NodeOptions { allow_lan: true, ..Default::default() };
        let vpn = Node::start_on(rt.handle(), opts, &dir, pv).unwrap();
        let _jumper = Node::start_on(rt.handle(), opts, &dir, pj).unwrap();
        let proxy = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let cfg = ClientConfig {
            link: format!("http://127.0.0.1:{pv}{PATH}"),
            listen: proxy.to_string(),
            fallback_direct: false,
            route: RouteMode::Mix,
            jumpers: vec![JumperEntry { addr: format!("127.0.0.1:{pj}"), name: "J".into(), ..Default::default() }],
            ..ClientConfig::default()
        };
        let mut engine = Engine::new(rt.handle().clone());
        engine.start(cfg);
        let wait = |what: &str, ok: &dyn Fn() -> bool| {
            let until = std::time::Instant::now() + Duration::from_secs(25);
            while !ok() {
                assert!(std::time::Instant::now() < until, "timeout: {what} ({:?})", engine.status().phase());
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        let status = engine.status();
        wait("connected", &|| status.phase() == Phase::Connected && vpn.view().clients == 1);
        let jumped = || status.jumpers()[0].conns;
        let get = |n: u8| {
            let s = rt.block_on(web_on(n));
            assert!(rt.block_on(get_via_socks(proxy, s)).ends_with(&format!("hello from {}", s.port())));
        };
        get(2);
        assert_eq!(jumped(), 0, "VPN up: through the VPN");
        assert!(!status.on_backup());

        drop(vpn);
        wait("on backup", &|| status.on_backup());
        assert_eq!(status.phase(), Phase::Connected, "still working, through the jumper");
        get(3);
        assert_eq!(jumped(), 1, "VPN down: through the jumper");

        let vpn = Node::start_on(rt.handle(), opts, &dir, pv).unwrap();
        wait("VPN back", &|| !status.on_backup() && vpn.view().clients == 1);
        get(4);
        assert_eq!(jumped(), 1, "VPN back: through the VPN again");
        engine.shutdown(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mix remembers, for the session, destinations the VPN cannot reach:
    /// they go straight to a jumper. Gone after a reconnect.
    /// The "VPN" here refuses this PC's network; the jumper allows it.
    #[test]
    fn mix_remembers_what_the_vpn_cannot_reach() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("d");
        let (pv, pj) = (free_port(), free_port());
        let _vpn = Node::start_on(rt.handle(), NodeOptions::default(), &dir, pv).unwrap();
        let _jumper = Node::start_on(rt.handle(), NodeOptions { allow_lan: true, ..Default::default() }, &dir, pj).unwrap();
        let proxy = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let link = format!("http://127.0.0.1:{pv}{PATH}");
        let mut engine = Engine::new(rt.handle().clone());
        let status = engine.status();
        let wait = |what: &str, ok: &dyn Fn() -> bool| {
            let until = std::time::Instant::now() + Duration::from_secs(20);
            while !ok() {
                assert!(std::time::Instant::now() < until, "timeout: {what} ({:?})", status.phase());
                std::thread::sleep(Duration::from_millis(50));
            }
        };

        // Mix is the default; without jumpers it is just the VPN.
        let base = ClientConfig { link, listen: proxy.to_string(), fallback_direct: false, ..ClientConfig::default() };
        assert_eq!(base.route, RouteMode::Mix);
        engine.start(base.clone());
        wait("connected", &|| status.phase() == Phase::Connected);
        assert!(status.jumpers().is_empty());
        engine.shutdown(Duration::from_secs(5));

        let cfg = ClientConfig { jumpers: vec![JumperEntry { addr: format!("127.0.0.1:{pj}"), name: "J".into(), ..Default::default() }], ..base };
        engine.start(cfg.clone());
        wait("connected", &|| status.phase() == Phase::Connected && status.jumpers().first().is_some_and(|j| j.alive == Some(true)));
        assert!(!status.on_backup());
        let site = rt.block_on(web_on(7));
        let get = || assert!(rt.block_on(get_via_socks(proxy, site)).ends_with(&format!("hello from {}", site.port())));
        let jumped = || status.jumpers()[0].conns;

        // First time: the VPN cannot reach it; the same connection goes through the jumper.
        let t = std::time::Instant::now();
        get();
        assert!(t.elapsed() < Duration::from_secs(3), "no long wait: {:?}", t.elapsed());
        assert_eq!(jumped(), 1);
        wait("remembered", &|| status.remembered() == 1);
        // Remembered: straight to the jumper.
        get();
        get();
        assert_eq!(jumped(), 3);
        assert_eq!(status.remembered(), 1);
        let v = engine.monitor().view(&MonitorQuery::default());
        assert_eq!(v.jumpers, ["J"]);

        // A new session forgets.
        engine.shutdown(Duration::from_secs(5));
        engine.start(cfg);
        wait("connected again", &|| status.phase() == Phase::Connected);
        assert_eq!(status.remembered(), 0);
        engine.shutdown(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A jumper answers a search; a stopped one does not; this PC is skipped.
    #[test]
    fn search_finds_jumpers() {
        use super::discover::{ask, Found};
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("e");
        let port = free_port();
        let node = Node::start_on(rt.handle(), NodeOptions::default(), &dir, port).unwrap();
        let asks = || vec![(SocketAddr::from(([127, 0, 0, 1], 0)), vec![SocketAddr::from(([127, 0, 0, 1], port))])];
        let found = rt.block_on(ask(asks(), Default::default(), Duration::from_millis(500))).unwrap();
        assert_eq!(found, [Found { ip: "127.0.0.1".parse().unwrap(), info: Info::here() }]);
        assert!(found[0].compatible());
        let me = [found[0].ip].into_iter().collect();
        assert!(rt.block_on(ask(asks(), me, Duration::from_millis(300))).unwrap().is_empty());
        drop(node);
        std::thread::sleep(Duration::from_millis(100));
        assert!(rt.block_on(ask(asks(), Default::default(), Duration::from_millis(300))).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A browser opening the jumper gets a "success" page.
    #[test]
    fn browser_sees_a_success_page() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("f");
        let port = free_port();
        let _node = Node::start_on(rt.handle(), NodeOptions::default(), &dir, port).unwrap();
        for path in ["/", PATH] {
            let page = rt.block_on(async {
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
                let mut out = String::new();
                s.read_to_string(&mut out).await.unwrap();
                out
            });
            assert!(page.starts_with("HTTP/1.1 200"), "{path}: {page}");
            assert!(page.contains("SwingPRO Jumper Success") && page.contains(&Info::here().name), "{path}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A jumper whose own SwingPRO is connected sends the other PC the way
    /// its own apps go (its VPN); not connected, or its proxy gone: straight out.
    #[test]
    fn jumper_forwards_through_its_own_vpn() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("g");
        let (pv, pj) = (free_port(), free_port());
        let opts = NodeOptions { allow_lan: true, ..Default::default() };
        // The jumper PC's VPN server, and the jumper PC's SwingPRO connected to it.
        let vpn = Node::start_on(rt.handle(), opts, &dir, pv).unwrap();
        let jumper_proxy = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let mut jumper_pc = Engine::new(rt.handle().clone());
        jumper_pc.start(ClientConfig {
            link: format!("http://127.0.0.1:{pv}{PATH}"),
            listen: jumper_proxy.to_string(),
            fallback_direct: false,
            route: RouteMode::Vpn,
            ..ClientConfig::default()
        });
        let jumper = Node::start_on(rt.handle(), opts, &dir, pj).unwrap();
        // The other PC, through the jumper.
        let proxy = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let mut client = Engine::new(rt.handle().clone());
        client.start(ClientConfig {
            listen: proxy.to_string(),
            fallback_direct: false,
            route: RouteMode::Jumper,
            jumpers: vec![JumperEntry { addr: format!("127.0.0.1:{pj}"), name: "J".into(), ..Default::default() }],
            ..ClientConfig::default()
        });
        let wait = |what: &str, ok: &dyn Fn() -> bool| {
            let until = std::time::Instant::now() + Duration::from_secs(25);
            while !ok() {
                assert!(std::time::Instant::now() < until, "timeout: {what}");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        let (js, cs) = (jumper_pc.status(), client.status());
        wait("both connected", &|| js.phase() == Phase::Connected && cs.phase() == Phase::Connected);
        let site = rt.block_on(web());
        let get = || assert!(rt.block_on(get_name_via_socks(proxy, "localhost", site.port())).ends_with(&format!("hello from {}", site.port())));

        // Connected: through the jumper PC's VPN.
        jumper.set_via(Some(jumper_proxy), vec![]);
        get();
        wait("carried by the jumper PC's VPN", &|| vpn.view().bytes > 0);

        // Not connected: straight out of the jumper PC.
        jumper.set_via(None, vec![]);
        let before = vpn.view().bytes;
        get();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(vpn.view().bytes, before, "not through the VPN");

        // The other PC is one of the jumper PC's own jumpers: never back that way.
        jumper.set_via(Some(jumper_proxy), vec!["127.0.0.1".parse().unwrap()]);
        get();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(vpn.view().bytes, before, "no loop");

        // Its SwingPRO gone: straight out instead of failing.
        jumper_pc.shutdown(Duration::from_secs(5));
        jumper.set_via(Some(jumper_proxy), vec![]);
        get();
        client.shutdown(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A DNS query for `name` (one question, RD set).
    fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    /// Where nothing answers DNS: a closed port on this PC (stands in for the
    /// public resolvers, which only know public names).
    fn no_resolver() -> Vec<SocketAddr> {
        vec![SocketAddr::from(([127, 0, 0, 1], free_port()))]
    }

    fn router(up: crate::router::Upstream) -> crate::router::Router {
        let rules = crate::rules::Rules::parse(crate::rules::SplitMode::Exclude, &[]).unwrap();
        crate::router::Router::new(up, false, rules, crate::monitor::Monitor::new())
    }

    fn running_pool(rt: &tokio::runtime::Runtime, port: u16, stop: &tokio_util::sync::CancellationToken) -> Arc<pool::Pool> {
        let entries = [JumperEntry { addr: format!("127.0.0.1:{port}"), name: "J".into(), ..Default::default() }];
        let p = pool::Pool::new(&entries, "", Arc::default(), Arc::default(), None).unwrap();
        rt.spawn(p.clone().run(stop.clone()));
        rt.block_on(p.wait_active()).unwrap();
        p
    }

    /// Full VPN with real addresses, Jumper mode: a name is looked up on the
    /// jumper's own network ("localhost" here), which the public resolvers
    /// do not know; as with fake IP, where the jumper gets the name.
    #[test]
    fn jumper_mode_names_come_from_the_jumpers_network() {
        use crate::dns::{Resolver, answer_ips};
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("h");
        let pj = free_port();
        let _jumper = Node::start_on(rt.handle(), NodeOptions { allow_lan: true, ..Default::default() }, &dir, pj).unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let pool = running_pool(&rt, pj, &stop);
        let dns = Resolver::new().with_upstream(no_resolver());
        let router = router(crate::router::Upstream::Jumper(pool));

        let t = std::time::Instant::now();
        let a = rt.block_on(dns.answer(&dns_query(0x1234, "localhost", 1), &router)).unwrap();
        assert_eq!(&a[..2], &[0x12, 0x34], "the app's own ID");
        assert_eq!(a[3] & 0x0f, 0, "NOERROR");
        let ips = answer_ips(&a).unwrap();
        assert!(!ips.is_empty() && ips.iter().all(|ip| ip.is_loopback()), "{ips:?}");
        assert!(t.elapsed() < Duration::from_secs(2), "the jumper answers first: {:?}", t.elapsed());
        stop.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mix: a name the VPN's resolvers cannot answer is asked of a jumper;
    /// its addresses then go straight to the jumper (the VPN cannot reach them).
    #[test]
    fn mix_asks_a_jumper_for_names_the_vpn_does_not_know() {
        use crate::dns::{Resolver, answer_ips};
        use crate::tunnel::Tunnel;
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let dir = temp_dir("i");
        let (pv, pj) = (free_port(), free_port());
        // The "VPN" refuses this PC's network; the jumper allows it.
        let _vpn = Node::start_on(rt.handle(), NodeOptions::default(), &dir, pv).unwrap();
        let _jumper = Node::start_on(rt.handle(), NodeOptions { allow_lan: true, ..Default::default() }, &dir, pj).unwrap();
        let vpn = Arc::new(Tunnel::new(crate::link::Endpoint::parse(&format!("http://127.0.0.1:{pv}{PATH}")).unwrap(), Arc::default(), Arc::default()));
        rt.block_on(vpn.mux()).unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let mix = mix::Mix::new(vpn, running_pool(&rt, pj, &stop));
        let dns = Resolver::new().with_upstream(no_resolver());
        let router = router(crate::router::Upstream::Mix(mix.clone()));

        let a = rt.block_on(dns.answer(&dns_query(0x0042, "localhost", 1), &router)).unwrap();
        assert_eq!(&a[..2], &[0x00, 0x42]);
        assert_eq!(a[3] & 0x0f, 0, "answered by the jumper");
        let ips = answer_ips(&a).unwrap();
        assert!(!ips.is_empty() && ips.iter().all(|ip| ip.is_loopback()), "{ips:?}");
        assert_eq!(mix.remembered(), ips.len(), "its addresses go straight to the jumper");
        stop.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SOCKS5 CONNECT reply code (0: connected).
    async fn socks_reply(proxy: SocketAddr, dest: SocketAddr) -> u8 {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        let mut req = vec![5, 1, 0];
        Addr::Socket(dest).encode(&mut req);
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        rep[1]
    }

    /// Jumper Cloud: pairing with a code through the server, using it, a code
    /// working only once, and a removed PC cut off.
    #[test]
    fn cloud_pair_use_and_revoke() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let (ds, dj) = (temp_dir("cs"), temp_dir("cj"));
        let (ps, pj) = (free_port(), free_port());
        let opts = NodeOptions { allow_lan: true, ..Default::default() };
        // The SwingPRO server both PCs use, and the jumper PC online there.
        let _server = Node::start_on(rt.handle(), opts, &ds, ps).unwrap();
        let link = format!("http://127.0.0.1:{ps}{PATH}");
        let jumper = Node::start_on(rt.handle(), opts, &dj, pj).unwrap();
        jumper.set_cloud(Some(&link));
        let wait = |what: &str, ok: &dyn Fn() -> bool| {
            let until = std::time::Instant::now() + Duration::from_secs(25);
            while !ok() {
                assert!(std::time::Instant::now() < until, "timeout: {what}");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        wait("jumper online at the server", &|| jumper.cloud_view().online);

        // A wrong code is refused; the right one pairs, once.
        let code = jumper.new_code();
        let other = cloud::PairCode { secret: cloud::PairCode::new("x").secret, ..cloud::PairCode::parse(&code).unwrap() }.show();
        assert!(rt.block_on(cloud::pair(&link, &other, DirectNet::plain())).is_err());
        let entry = rt.block_on(cloud::pair(&link, &code, DirectNet::plain())).unwrap();
        assert_eq!(entry.name, computer_name());
        assert_eq!(entry.pin, jumper.view().fingerprint, "the jumper's certificate is pinned");
        assert!(entry.cloud_id().is_some());
        let view = jumper.cloud_view();
        assert_eq!(view.devices.len(), 1);
        assert_eq!(view.code, None, "a code works once");
        assert!(rt.block_on(cloud::pair(&link, &code, DirectNet::plain())).is_err());

        // Used like any jumper, through the server.
        let proxy = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let mut client = Engine::new(rt.handle().clone());
        client.start(ClientConfig {
            link: link.clone(),
            listen: proxy.to_string(),
            fallback_direct: false,
            route: RouteMode::Jumper,
            jumpers: vec![entry.clone()],
            ..ClientConfig::default()
        });
        let status = client.status();
        wait("connected", &|| status.phase() == Phase::Connected);
        let site = rt.block_on(web());
        assert!(rt.block_on(get_via_socks(proxy, site)).ends_with(&format!("hello from {}", site.port())));
        assert_eq!(jumper.cloud_view().devices[0].connected, 1);

        // Removed on the jumper: cut off, not let in again, and shown off with the
        // reason (it is still registered at the server, which is not enough).
        jumper.revoke(&view.devices[0].fingerprint);
        wait("cut off", &|| jumper.view().clients == 0);
        wait("shown off", &|| status.jumpers()[0].alive == Some(false));
        let why = status.jumpers()[0].reason.clone();
        assert!(why.contains("dicabut"), "{why}");
        assert!(jumper.cloud_view().online, "the jumper itself is still online at the server");
        assert_ne!(rt.block_on(socks_reply(proxy, site)), 0);
        client.shutdown(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&ds);
        let _ = std::fs::remove_dir_all(&dj);
    }
}
