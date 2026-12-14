//! "Cek status" in the connection monitor: can a destination be reached,
//! and what does it answer? Goes through SwingPRO's own local proxy, so the
//! check takes the same way as the apps (VPN or split tunnel, same rules).
//!
//! * HTTPS ports (443, 8443): TLS with full certificate checks, then
//!   `HEAD /`; the HTTP status line is the answer. A bare IP has no name
//!   to check the certificate against: a server that answers the TLS
//!   handshake counts as reachable (nothing is sent to it then).
//! * HTTP ports (80, 8080): `HEAD /` in the clear.
//! * Other ports: the connection is opened and watched briefly (an
//!   unreachable destination closes it right away).

use crate::inbound::parse_host_port;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use swingproxy_protocol::Addr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Whole check, connection to answer.
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// Non-HTTP ports: closed within this = not reachable.
const WATCH_OPEN: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The destination answered (any HTTP status counts: the server is there).
    Ok,
    /// Reached, but the answer says something is wrong (HTTP 5xx).
    Warn,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub verdict: Verdict,
    /// For people, e.g. `HTTP 200 OK` or `tidak tersambung: ...`.
    pub summary: String,
    pub millis: u64,
}

impl ProbeResult {
    /// One line: summary and time.
    pub fn line(&self) -> String {
        format!("{} · {} ms", self.summary, self.millis)
    }
}

/// Checks `dest` (`host:port`) through the local proxy at `proxy`.
pub async fn check(proxy: SocketAddr, dest: &str) -> ProbeResult {
    let started = Instant::now();
    let r = tokio::time::timeout(CHECK_TIMEOUT, run(proxy, dest)).await;
    let (verdict, summary) = match r {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => (Verdict::Failed, e),
        Err(_) => (Verdict::Failed, format!("tidak ada jawaban dalam {} dtk", CHECK_TIMEOUT.as_secs())),
    };
    ProbeResult { verdict, summary, millis: started.elapsed().as_millis() as u64 }
}

/// [`check`] on a thread of its own (for the UI); `done` gets the result.
pub fn check_in_background(proxy: SocketAddr, dest: String, done: impl FnOnce(ProbeResult) + Send + 'static) {
    std::thread::spawn(move || {
        let r = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt.block_on(check(proxy, &dest)),
            Err(e) => ProbeResult { verdict: Verdict::Failed, summary: format!("tidak bisa mengecek: {e}"), millis: 0 },
        };
        done(r);
    });
}

async fn run(proxy: SocketAddr, dest: &str) -> Result<(Verdict, String), String> {
    let addr = parse_host_port(dest, 443).ok_or_else(|| format!("alamat tidak dikenali: {dest}"))?;
    let mut s = socks_connect(proxy, &addr).await?;
    let host = match &addr {
        Addr::Domain(d, _) => d.clone(),
        Addr::Socket(a) => a.ip().to_string(),
    };
    match addr.port() {
        443 | 8443 => {
            let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| format!("nama tidak valid: {e}"))?;
            match crate::tunnel::tls_connector().connect(name, s).await {
                Ok(tls) => http_head(tls, &host).await,
                // Servers answer a bare IP with a certificate for their names
                // (or a stand-in one): it answered, that is all we can know.
                Err(e) if matches!(addr, Addr::Socket(_)) && is_certificate_error(&e) => Ok((
                    Verdict::Ok,
                    "server menjawab TLS (tujuan berupa IP: sertifikatnya untuk nama domain, isi tidak dicek)".into(),
                )),
                Err(e) => Err(format!("TLS gagal: {e}")),
            }
        }
        80 | 8080 => http_head(s, &host).await,
        _ => {
            let mut b = [0u8; 1];
            match tokio::time::timeout(WATCH_OPEN, s.read(&mut b)).await {
                Ok(Ok(0)) => Err("tersambung lalu langsung ditutup (tujuan tidak bisa dihubungi?)".into()),
                Ok(Err(e)) => Err(format!("terputus: {e}")),
                Ok(Ok(_)) => Ok((Verdict::Ok, "port terbuka, tujuan mengirim data".into())),
                Err(_) => Ok((Verdict::Ok, "port terbuka (bukan HTTP, isi tidak dicek)".into())),
            }
        }
    }
}

/// The TLS handshake reached the certificate and refused it (so the server answered).
fn is_certificate_error(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|r| matches!(r, rustls::Error::InvalidCertificate(_)))
}

/// SOCKS5 CONNECT through our own proxy.
async fn socks_connect(proxy: SocketAddr, addr: &Addr) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect(proxy).await.map_err(|e| format!("proxy SwingPRO tidak bisa dihubungi ({proxy}): {e}"))?;
    let io = |e: std::io::Error| format!("proxy SwingPRO: {e}");
    s.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(io)?;
    let mut req = vec![5, 1, 0];
    addr.encode(&mut req);
    s.write_all(&req).await.map_err(io)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.map_err(io)?;
    match rep[1] {
        0 => Ok(s),
        2 => Err("ditolak oleh server VPN".into()),
        4 => Err("tujuan tidak terjangkau".into()),
        5 => Err("koneksi ditolak tujuan".into()),
        n => Err(format!("tidak tersambung (kode SOCKS {n})")),
    }
}

async fn http_head<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, host: &str) -> Result<(Verdict, String), String> {
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SwingPRO-cek\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.map_err(|e| format!("terputus saat mengirim: {e}"))?;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while !buf.contains(&b'\n') && buf.len() < 4096 {
        let n = s.read(&mut chunk).await.map_err(|e| format!("terputus saat menunggu jawaban: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let line = String::from_utf8_lossy(&buf);
    let line = line.lines().next().unwrap_or("").trim();
    parse_status(line).ok_or_else(|| {
        if line.is_empty() { "tersambung, tapi tujuan tidak menjawab".into() } else { format!("jawaban bukan HTTP: {line:.60}") }
    })
}

/// `HTTP/1.1 404 Not Found` -> (Ok, "HTTP 404 Not Found").
fn parse_status(line: &str) -> Option<(Verdict, String)> {
    let rest = line.strip_prefix("HTTP/")?;
    let mut parts = rest.splitn(3, ' ');
    let _version = parts.next()?;
    let code: u16 = parts.next()?.parse().ok()?;
    let reason = parts.next().unwrap_or("").trim();
    let verdict = if code >= 500 { Verdict::Warn } else { Verdict::Ok };
    let text = if reason.is_empty() { format!("HTTP {code}") } else { format!("HTTP {code} {reason}") };
    Some((verdict, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines() {
        assert_eq!(parse_status("HTTP/1.1 200 OK"), Some((Verdict::Ok, "HTTP 200 OK".into())));
        assert_eq!(parse_status("HTTP/1.1 404 Not Found"), Some((Verdict::Ok, "HTTP 404 Not Found".into())));
        assert_eq!(parse_status("HTTP/1.0 503 Service Unavailable"), Some((Verdict::Warn, "HTTP 503 Service Unavailable".into())));
        assert_eq!(parse_status("HTTP/2 204"), Some((Verdict::Ok, "HTTP 204".into())));
        assert_eq!(parse_status("SSH-2.0-OpenSSH"), None);
    }

    #[test]
    fn certificate_errors_are_recognised() {
        let cert = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert!(is_certificate_error(&cert));
        let other = std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::DecryptError);
        assert!(!is_certificate_error(&other));
        assert!(!is_certificate_error(&std::io::Error::from(std::io::ErrorKind::TimedOut)));
    }

    /// A local proxy that refuses: the reason comes back in words.
    #[tokio::test]
    async fn refused_by_proxy() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 64];
            let _ = s.read(&mut req).await;
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let r = check(proxy, "example.com:443").await;
        assert_eq!(r.verdict, Verdict::Failed);
        assert_eq!(r.summary, "koneksi ditolak tujuan");
    }

    #[tokio::test]
    async fn no_proxy_running() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let r = check(SocketAddr::from(([127, 0, 0, 1], port)), "example.com:80").await;
        assert_eq!(r.verdict, Verdict::Failed);
        assert!(r.summary.starts_with("proxy SwingPRO tidak bisa dihubungi"), "{}", r.summary);
    }
}
