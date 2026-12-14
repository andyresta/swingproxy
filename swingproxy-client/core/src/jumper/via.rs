//! A jumper whose own SwingPRO is connected forwards the PCs using it the
//! way its own apps go: through its local SwingPRO proxy (the one full VPN
//! mode feeds), so its VPN, split tunnel rules and everything else apply as
//! if the other PC were this one. Plain SOCKS5 (no authentication), TCP
//! CONNECT and UDP ASSOCIATE, to 127.0.0.1 only.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use swingproxy_protocol::Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const HANDSHAKE: Duration = Duration::from_secs(20);

fn err(what: &str) -> io::Error {
    io::Error::other(format!("lewat VPN PC jumper: {what}"))
}

async fn handshake(proxy: SocketAddr, cmd: u8, target: &Addr) -> io::Result<(TcpStream, Addr)> {
    // The proxy is gone (this PC's SwingPRO just disconnected): NotConnected,
    // so the caller goes straight out instead.
    let mut s = TcpStream::connect(proxy).await.map_err(|e| io::Error::new(io::ErrorKind::NotConnected, e))?;
    let _ = s.set_nodelay(true);
    s.write_all(&[5, 1, 0]).await?;
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await?;
    if m != [5, 0] {
        return Err(err("proxy lokal menolak"));
    }
    let mut req = vec![5, cmd, 0];
    target.encode(&mut req);
    s.write_all(&req).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    let mut rest = vec![head[3]];
    match head[3] {
        1 => rest.resize(1 + 6, 0),
        4 => rest.resize(1 + 18, 0),
        3 => {
            let n = s.read_u8().await? as usize;
            rest.push(n as u8);
            rest.resize(2 + n + 2, 0);
            s.read_exact(&mut rest[2..]).await?;
        }
        _ => return Err(err("jawaban proxy tidak dikenal")),
    }
    if head[3] != 3 {
        s.read_exact(&mut rest[1..]).await?;
    }
    if head[1] != 0 {
        return Err(match head[1] {
            2 => io::Error::new(io::ErrorKind::PermissionDenied, "lewat VPN PC jumper: ditolak"),
            3 | 4 => io::Error::new(io::ErrorKind::HostUnreachable, "lewat VPN PC jumper: tujuan tidak terjangkau"),
            5 => io::Error::new(io::ErrorKind::ConnectionRefused, "lewat VPN PC jumper: koneksi ditolak tujuan"),
            6 => io::Error::new(io::ErrorKind::TimedOut, "lewat VPN PC jumper: waktu habis"),
            _ => err("gagal"),
        });
    }
    let (bound, _) = Addr::decode(&rest).map_err(|_| err("alamat jawaban rusak"))?;
    Ok((s, bound))
}

/// Opens `target` through the local proxy.
pub async fn tcp(proxy: SocketAddr, target: &Addr) -> io::Result<TcpStream> {
    tokio::time::timeout(HANDSHAKE, handshake(proxy, 1, target)).await.map_err(|_| err("waktu habis"))?.map(|(s, _)| s)
}

/// A UDP association with the local proxy: `link` carries the datagrams;
/// the association ends when `ctl` (its control connection) closes.
pub struct Udp {
    pub ctl: TcpStream,
    pub link: UdpLink,
}

pub struct UdpLink {
    sock: UdpSocket,
    relay: SocketAddr,
}

impl Udp {
    pub async fn open(proxy: SocketAddr) -> io::Result<Udp> {
        let any = Addr::Socket(SocketAddr::from(([0, 0, 0, 0], 0)));
        let (ctl, bound) = tokio::time::timeout(HANDSHAKE, handshake(proxy, 3, &any)).await.map_err(|_| err("waktu habis"))??;
        let relay = match bound {
            Addr::Socket(a) if a.ip().is_unspecified() => SocketAddr::new(proxy.ip(), a.port()),
            Addr::Socket(a) => a,
            Addr::Domain(..) => return Err(err("alamat UDP proxy tidak dikenal")),
        };
        let sock = UdpSocket::bind(SocketAddr::new(proxy.ip(), 0)).await?;
        Ok(Udp { ctl, link: UdpLink { sock, relay } })
    }
}

/// Resolves when the proxy ends the association (its control connection closes).
pub async fn closed(ctl: &mut TcpStream) {
    let mut b = [0u8; 64];
    loop {
        match ctl.read(&mut b).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

impl UdpLink {
    pub async fn send_to(&self, dst: &Addr, data: &[u8]) -> io::Result<()> {
        let mut pkt = Vec::with_capacity(data.len() + 24);
        pkt.extend_from_slice(&[0, 0, 0]);
        dst.encode(&mut pkt);
        pkt.extend_from_slice(data);
        self.sock.send_to(&pkt, self.relay).await.map(drop)
    }

    /// Next datagram: (source, start of the payload in `buf`, its end).
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(Addr, usize, usize)> {
        loop {
            let (n, from) = self.sock.recv_from(buf).await?;
            if from != self.relay || n < 4 || buf[2] != 0 {
                continue;
            }
            if let Ok((src, used)) = Addr::decode(&buf[3..n]) {
                return Ok((src, 3 + used, n));
            }
        }
    }
}
