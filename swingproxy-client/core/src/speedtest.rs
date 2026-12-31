//! Speed test: PC to server, server to internet, PC to internet through the
//! VPN and (optionally) without it. Runs in the app and goes through the
//! local proxy of the running session (in the app or in the SwingPRO
//! service), so it measures exactly the path the apps take. The router sends
//! the `*.speed.swingpro` names to the server (see
//! [`swingproxy_protocol::speed`]) and [`DIRECT`] to the test site over the
//! normal network.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_protocol::speed::{self, CF_HOST};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// The test site over the normal network (handled by the router, never sent anywhere).
pub const DIRECT: &str = "direct.speed.swingpro";
/// Per direction: at most this much data, for at most this long.
const DOWN_BYTES: u64 = 25_000_000;
const UP_BYTES: u64 = 10_000_000;
const LIMIT: Duration = Duration::from_secs(8);
const PINGS: usize = 5;
const STEP_TIMEOUT: Duration = Duration::from_secs(20);

/// One link in the picture.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Leg {
    pub ping_ms: Option<f64>,
    pub down_mbps: Option<f64>,
    pub up_mbps: Option<f64>,
    pub error: Option<String>,
}

impl Leg {
    pub fn is_empty(&self) -> bool {
        *self == Leg::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub running: bool,
    /// What it is measuring now ("" when done).
    pub step: String,
    pub pc_server: Leg,
    pub server_net: Leg,
    /// PC to internet through the VPN (what the browser gets).
    pub total: Leg,
    /// PC to internet without the VPN (only when asked).
    pub direct: Leg,
    pub finished: Option<Instant>,
}

impl Report {
    /// The slowest link, by download speed: "pc_server" or "server_net".
    pub fn bottleneck(&self) -> Option<&'static str> {
        match (self.pc_server.down_mbps, self.server_net.down_mbps) {
            (Some(a), Some(b)) if a <= b => Some("pc_server"),
            (Some(_), Some(_)) => Some("server_net"),
            _ => None,
        }
    }
}

/// Runs the whole test, filling `report` as it goes.
pub async fn run(proxy: SocketAddr, with_direct: bool, report: Arc<Mutex<Report>>) {
    let set = |f: &dyn Fn(&mut Report)| f(&mut report.lock().unwrap());
    set(&|r| {
        *r = Report { running: true, ..Default::default() };
    });

    set(&|r| r.step = "Ping ke server".into());
    match step(ping_server(proxy)).await {
        Ok(ms) => set(&|r| r.pc_server.ping_ms = Some(ms)),
        Err(e) => {
            // An older server does not know the name and resets the stream.
            let old = matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof);
            let msg = if old {
                "server belum mendukung speed test: perbarui server ke 0.2.4 atau lebih baru".to_string()
            } else {
                e.to_string()
            };
            set(&|r| r.pc_server.error = Some(msg.clone()));
        }
    }
    if report.lock().unwrap().pc_server.error.is_none() {
        set(&|r| r.step = "Download dari server".into());
        match step(down_server(proxy)).await {
            Ok(v) => set(&|r| r.pc_server.down_mbps = Some(v)),
            Err(e) => set(&|r| r.pc_server.error = Some(format!("download: {e}"))),
        }
        set(&|r| r.step = "Upload ke server".into());
        match step(up_server(proxy)).await {
            Ok(v) => set(&|r| r.pc_server.up_mbps = Some(v)),
            Err(e) => set(&|r| r.pc_server.error = Some(format!("upload: {e}"))),
        }
        set(&|r| r.step = "Server ke internet".into());
        let net = step(server_net(proxy)).await.unwrap_or_else(|e| Leg { error: Some(e.to_string()), ..Default::default() });
        set(&|r| r.server_net = net.clone());
    }

    set(&|r| r.step = "PC ke internet lewat VPN".into());
    let total = site(proxy, CF_HOST).await;
    set(&|r| r.total = total.clone());

    if with_direct {
        set(&|r| r.step = "PC ke internet tanpa VPN".into());
        let direct = site(proxy, DIRECT).await;
        set(&|r| r.direct = direct.clone());
    }
    set(&|r| {
        r.running = false;
        r.step.clear();
        r.finished = Some(Instant::now());
    });
}

async fn step<T>(f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(STEP_TIMEOUT, f).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "waktu habis"))?
}

async fn ping_server(proxy: SocketAddr) -> io::Result<f64> {
    let mut s = socks(proxy, speed::PING, 1).await?;
    let mut best = Duration::MAX;
    let mut b = [0u8; 1];
    for i in 0..PINGS {
        let started = Instant::now();
        s.write_all(&[i as u8]).await?;
        s.read_exact(&mut b).await?;
        best = best.min(started.elapsed());
    }
    Ok(best.as_secs_f64() * 1000.0)
}

async fn down_server(proxy: SocketAddr) -> io::Result<f64> {
    let mut s = socks(proxy, speed::DOWN, 1).await?;
    s.write_u64(DOWN_BYTES).await?;
    let mut buf = vec![0u8; 64 * 1024];
    // Timed from the first byte: the request's own round trip is the ping.
    let n = s.read(&mut buf).await?;
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let started = Instant::now();
    let mut got = 0u64;
    while got + (n as u64) < DOWN_BYTES && started.elapsed() < LIMIT {
        match tokio::time::timeout(LIMIT.saturating_sub(started.elapsed()), s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(k)) => got += k as u64,
            Ok(Err(e)) => return Err(e),
        }
    }
    Ok(speed::mbps(got, started.elapsed()))
}

async fn up_server(proxy: SocketAddr) -> io::Result<f64> {
    let s = socks(proxy, speed::UP, 1).await?;
    let (mut r, mut w) = tokio::io::split(s);
    let chunk = speed::filler();
    let started = Instant::now();
    let mut sent = 0u64;
    while sent < UP_BYTES && started.elapsed() < LIMIT {
        w.write_all(&chunk).await?;
        sent += chunk.len() as u64;
    }
    w.shutdown().await?;
    let got = r.read_u64().await?;
    let micros = r.read_u64().await?;
    let took = if micros > 0 { Duration::from_micros(micros) } else { started.elapsed() };
    Ok(speed::mbps(got, took))
}

async fn server_net(proxy: SocketAddr) -> io::Result<Leg> {
    let s = socks(proxy, speed::NET, 1).await?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).await?;
    let v: serde_json::Value = serde_json::from_str(line.trim()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Leg {
        ping_ms: v["ping_ms"].as_f64(),
        down_mbps: v["down_mbps"].as_f64(),
        up_mbps: None,
        error: v["error"].as_str().map(str::to_string),
    })
}

/// Ping and download from the test site, through the proxy to `host`
/// ([`CF_HOST`] through the VPN, or [`DIRECT`]).
async fn site(proxy: SocketAddr, host: &str) -> Leg {
    let mut leg = Leg::default();
    match step(async {
        let mut s = tls(proxy, host).await?;
        speed::http_rtt(&mut s, 3).await
    })
    .await
    {
        Ok(rtt) => leg.ping_ms = Some(rtt.as_secs_f64() * 1000.0),
        Err(e) => {
            leg.error = Some(format!("{CF_HOST}: {e}"));
            return leg;
        }
    }
    match step(async {
        let s = tls(proxy, host).await?;
        speed::http_download(s, DOWN_BYTES, LIMIT).await
    })
    .await
    {
        Ok((bytes, took)) => leg.down_mbps = Some(speed::mbps(bytes, took)),
        Err(e) => leg.error = Some(format!("{CF_HOST}: {e}")),
    }
    leg
}

async fn tls(proxy: SocketAddr, host: &str) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let s = socks(proxy, host, 443).await?;
    let name = rustls::pki_types::ServerName::try_from(CF_HOST).map_err(io::Error::other)?;
    crate::doh::tls().connect(name, s).await
}

/// A SOCKS5 CONNECT to `host:port` through the local proxy.
async fn socks(proxy: SocketAddr, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await.map_err(|e| io::Error::new(e.kind(), format!("proxy lokal {proxy} tidak menjawab (sudah tersambung?): {e}")))?;
    let _ = s.set_nodelay(true);
    s.write_all(&[5, 1, 0]).await?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).await?;
    if hello != [5, 0] {
        return Err(io::Error::other("proxy lokal menolak"));
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("{host} tidak bisa dibuka lewat VPN")));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => s.read_u8().await? as usize + 2,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "jawaban SOCKS tidak dikenal")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against a running session (server 0.2.4+):
    /// `SWINGPRO_TEST_PROXY=127.0.0.1:1080 cargo test -p swingproxy-core speedtest_live -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "needs SWINGPRO_TEST_PROXY (a connected session)"]
    async fn speedtest_live() {
        let Ok(proxy) = std::env::var("SWINGPRO_TEST_PROXY") else { return };
        let report = Arc::new(Mutex::new(Report::default()));
        run(proxy.parse().unwrap(), true, report.clone()).await;
        let r = report.lock().unwrap().clone();
        println!("{r:#?}");
        assert!(!r.running && r.finished.is_some());
        assert!(r.pc_server.error.is_none() && r.pc_server.ping_ms.is_some(), "{:?}", r.pc_server);
        assert!(r.pc_server.down_mbps.unwrap() > 0.0 && r.pc_server.up_mbps.unwrap() > 0.0);
        assert!(r.server_net.down_mbps.unwrap() > 0.0, "{:?}", r.server_net);
        assert!(r.total.down_mbps.unwrap() > 0.0, "{:?}", r.total);
        assert!(r.direct.down_mbps.unwrap() > 0.0, "{:?}", r.direct);
        assert!(r.bottleneck().is_some());
    }
}
