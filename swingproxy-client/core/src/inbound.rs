//! Local proxy: SOCKS5 (CONNECT + UDP ASSOCIATE) and HTTP (CONNECT + plain)
//! on the same port. The first byte decides which protocol is spoken.

use crate::monitor::{Counted, Proto, Route, Source, Tracked};
use crate::router::Router;
use std::collections::HashMap;
use swingproxy_protocol::{UdpSender, UdpSession};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use swingproxy_protocol::Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

const MAX_HTTP_HEAD: usize = 64 * 1024;

pub async fn serve(listener: TcpListener, router: Arc<Router>, stop: CancellationToken) {
    loop {
        let (sock, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("local proxy accept: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let router = router.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {}
                r = handle(sock, router) => if let Err(e) = r {
                    tracing::debug!(%peer, "local connection: {e}");
                }
            }
        });
    }
}

async fn handle(s: TcpStream, router: Arc<Router>) -> io::Result<()> {
    let _ = s.set_nodelay(true);
    let mut first = [0u8; 1];
    if s.peek(&mut first).await? == 0 {
        return Ok(());
    }
    // Who is behind it (for the connection monitor): known once bytes arrive.
    let src = router.monitor.source(s.peer_addr()?);
    if first[0] == 5 { socks5(s, router, src).await } else { http(s, router, src).await }
}

fn socks_reply_code(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => 5,
        io::ErrorKind::PermissionDenied => 2,
        io::ErrorKind::TimedOut => 4,
        io::ErrorKind::NotFound => 4,
        _ => 1,
    }
}

async fn read_socks_addr(s: &mut TcpStream, atyp: u8) -> io::Result<Addr> {
    let mut buf = vec![atyp];
    match atyp {
        1 => buf.resize(1 + 6, 0),
        4 => buf.resize(1 + 18, 0),
        3 => {
            let len = s.read_u8().await?;
            buf.push(len);
            buf.resize(2 + len as usize + 2, 0);
            s.read_exact(&mut buf[2..]).await?;
            return Addr::decode(&buf).map(|(a, _)| a).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad SOCKS address type")),
    }
    s.read_exact(&mut buf[1..]).await?;
    Addr::decode(&buf).map(|(a, _)| a).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

async fn socks5(mut s: TcpStream, router: Arc<Router>, src: Source) -> io::Result<()> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await?;
    let mut methods = vec![0u8; hdr[1] as usize];
    s.read_exact(&mut methods).await?;
    // Username/password (0x02) is accepted and ignored: tools sometimes insist on sending it.
    let method = if methods.contains(&0) {
        0
    } else if methods.contains(&2) {
        2
    } else {
        s.write_all(&[5, 0xff]).await?;
        return Ok(());
    };
    s.write_all(&[5, method]).await?;
    if method == 2 {
        let _ver = s.read_u8().await?;
        let ulen = s.read_u8().await? as usize;
        let mut skip = vec![0u8; ulen];
        s.read_exact(&mut skip).await?;
        let plen = s.read_u8().await? as usize;
        let mut skip = vec![0u8; plen];
        s.read_exact(&mut skip).await?;
        s.write_all(&[1, 0]).await?;
    }

    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    let addr = read_socks_addr(&mut s, req[3]).await?;
    match req[1] {
        // Full VPN without fake IP: DNS from the TUN arrives as DNS over TCP.
        1 if matches!(&addr, Addr::Socket(a) if a.port() == 53) && router.dns.is_some() => {
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let dns = router.dns.clone().expect("checked above");
            dns.serve_tcp(s, router).await
        }
        1 => match router.open_tcp(&addr).await {
            Ok((mut ms, route)) => {
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                let t = router.monitor.open(&src, &router.shown(&addr), Proto::Tcp, route);
                let _ = tokio::io::copy_bidirectional_with_sizes(&mut Counted::new(&mut s, &t), &mut ms, 64 * 1024, 64 * 1024).await;
                Ok(())
            }
            Err(e) => {
                tracing::debug!(target = %addr, "open failed: {e}");
                s.write_all(&[5, socks_reply_code(&e), 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                Ok(())
            }
        },
        3 => udp_associate(s, router, src).await,
        _ => {
            s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            Ok(())
        }
    }
}

async fn udp_associate(mut s: TcpStream, router: Arc<Router>, src: Source) -> io::Result<()> {
    let local_ip = s.local_addr()?.ip();
    let peer_ip = s.peer_addr()?.ip();
    let udp = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
    let mut reply = vec![5, 0, 0];
    Addr::Socket(udp.local_addr()?).encode(&mut reply);
    s.write_all(&reply).await?;

    // Each datagram is routed on its own: tunnel (session opened on first use)
    // or direct (split tunnel rule / fallback).
    let mut sess: Option<UdpSession> = None;
    let mut sess_route = Route::Vpn;
    let mut sender: Option<UdpSender> = None;
    let (mut out4, mut out6): (Option<UdpSocket>, Option<UdpSocket>) = (None, None);
    let mut client: Option<SocketAddr> = None;
    let (mut buf, mut b4, mut b6) = (vec![0u8; 65536], vec![0u8; 65536], vec![0u8; 65536]);
    let mut ctl = [0u8; 64];
    let mut seen = UdpSeen::default();
    loop {
        tokio::select! {
            r = s.read(&mut ctl) => match r {
                Ok(0) | Err(_) => break, // control connection closed: association ends
                Ok(_) => {}
            },
            r = udp.recv_from(&mut buf) => {
                let (n, from) = r?;
                if !from_client(from, peer_ip) { continue; }
                client = Some(from);
                let Some((dst, data)) = parse_udp_request(&buf[..n]) else { continue };
                if let Some((d, why)) = router.direct_for(&dst) {
                    seen.sent(&router, &src, &dst, why, data.len());
                    let Ok(addrs) = d.resolve(&dst).await else { continue };
                    let a = addrs[0];
                    let slot = if a.is_ipv4() { &mut out4 } else { &mut out6 };
                    if slot.is_none() {
                        *slot = d.udp(a.is_ipv6()).ok();
                    }
                    if let Some(sock) = slot.as_ref() {
                        let _ = sock.send_to(data, a).await;
                    }
                } else {
                    if router.block_quic && is_quic(&dst) {
                        // The browser falls back to HTTPS over TCP at once.
                        continue;
                    }
                    if sender.is_none() {
                        match router.open_udp().await {
                            Ok((x, route)) => {
                                sender = Some(x.sender());
                                sess = Some(x);
                                sess_route = route;
                            }
                            Err(e) => {
                                tracing::debug!("UDP via tunnel unavailable: {e}");
                                continue;
                            }
                        }
                    }
                    seen.sent(&router, &src, &dst, sess_route, data.len());
                    if sender.as_ref().is_some_and(|tx| tx.send_to(&dst, data).is_err()) {
                        sess = None;
                        sender = None;
                    }
                }
            }
            m = recv_sess(&mut sess) => match m {
                Some((from, data)) => if let Some(c) = client {
                    seen.got(&from.to_string(), &[sess_route], data.len());
                    let _ = udp.send_to(&udp_reply(&from, &data), c).await;
                },
                None => { sess = None; sender = None; }
            },
            r = recv_opt(out4.as_ref(), &mut b4) => {
                if let (Ok((n, from)), Some(c)) = (r, client) {
                    seen.got(&from.to_string(), &[Route::Split, Route::Fallback], n);
                    let _ = udp.send_to(&udp_reply(&Addr::Socket(from), &b4[..n]), c).await;
                }
            }
            r = recv_opt(out6.as_ref(), &mut b6) => {
                if let (Ok((n, from)), Some(c)) = (r, client) {
                    seen.got(&from.to_string(), &[Route::Split, Route::Fallback], n);
                    let _ = udp.send_to(&udp_reply(&Addr::Socket(from), &b6[..n]), c).await;
                }
            }
        }
    }
    Ok(())
}

/// UDP destinations of one association, for the connection monitor.
#[derive(Default)]
struct UdpSeen {
    map: HashMap<(String, Route), Tracked>,
    last: Option<(String, Route)>,
}

/// Destinations tracked per association (a client spraying more is rare).
const UDP_SEEN_MAX: usize = 256;

impl UdpSeen {
    fn sent(&mut self, router: &Router, src: &Source, dst: &Addr, route: Route, n: usize) {
        let key = (dst.to_string(), route);
        if !self.map.contains_key(&key) && self.map.len() < UDP_SEEN_MAX {
            self.map.insert(key.clone(), router.monitor.open(src, &router.shown(dst), Proto::Udp, route));
        }
        if let Some(t) = self.map.get(&key) {
            t.up(n);
            self.last = Some(key);
        }
    }

    /// A reply from `from`; counted to the last destination if it answers
    /// from another address (a name resolved to an IP, a server switching).
    fn got(&self, from: &str, routes: &[Route], n: usize) {
        let t = routes.iter().find_map(|r| self.map.get(&(from.to_string(), *r)));
        if let Some(t) = t.or_else(|| self.last.as_ref().and_then(|k| self.map.get(k))) {
            t.down(n);
        }
    }
}

async fn recv_sess(s: &mut Option<UdpSession>) -> Option<(Addr, bytes::Bytes)> {
    match s {
        Some(x) => x.recv_from().await,
        None => std::future::pending().await,
    }
}

async fn recv_opt(sock: Option<&UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// QUIC / HTTP/3: UDP to port 443.
fn is_quic(dst: &Addr) -> bool {
    let port = match dst {
        Addr::Socket(a) => a.port(),
        Addr::Domain(_, p) => *p,
    };
    port == 443
}

/// Parses a SOCKS5 UDP request datagram: RSV(2) FRAG(1) ADDR DATA.
/// Fragmented datagrams are not supported.
fn parse_udp_request(pkt: &[u8]) -> Option<(Addr, &[u8])> {
    if pkt.len() < 4 || pkt[2] != 0 {
        return None;
    }
    let (dst, k) = Addr::decode(&pkt[3..]).ok()?;
    Some((dst, &pkt[3 + k..]))
}

fn udp_reply(src: &Addr, data: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(data.len() + 24);
    pkt.extend_from_slice(&[0, 0, 0]);
    src.encode(&mut pkt);
    pkt.extend_from_slice(data);
    pkt
}

fn from_client(from: SocketAddr, peer_ip: IpAddr) -> bool {
    // only the client that asked may use this relay
    from.ip() == peer_ip || (from.ip().is_loopback() && peer_ip.is_loopback())
}

/// Parses `host:port`, `[v6]:port` or `host` (with `default_port`).
pub fn parse_host_port(s: &str, default_port: u16) -> Option<Addr> {
    let s = s.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default_port,
        };
        (h, port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, p.parse().ok()?),
            _ => (s, default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(match host.parse::<IpAddr>() {
        Ok(ip) => Addr::Socket(SocketAddr::new(ip, port)),
        Err(_) => Addr::Domain(host.to_string(), port),
    })
}

async fn http(mut s: TcpStream, router: Arc<Router>, src: Source) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HTTP_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP header too large"));
        }
        let mut chunk = [0u8; 4096];
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let rest = buf[head_end..].to_vec();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("HTTP/1.1"));

    const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(addr) = parse_host_port(target, 443) else {
            return s.write_all(BAD_REQUEST).await;
        };
        match router.open_tcp(&addr).await {
            Ok((mut ms, route)) => {
                s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                let t = router.monitor.open(&src, &router.shown(&addr), Proto::Tcp, route);
                if !rest.is_empty() {
                    t.up(rest.len());
                    ms.write_all(&rest).await?;
                }
                let _ = tokio::io::copy_bidirectional_with_sizes(&mut Counted::new(&mut s, &t), &mut ms, 64 * 1024, 64 * 1024).await;
            }
            Err(e) => {
                tracing::debug!(target = %addr, "open failed: {e}");
                s.write_all(BAD_GATEWAY).await?;
            }
        }
        return Ok(());
    }

    // Plain HTTP with an absolute URI: http://host[:port]/path
    let Some(after) = target.strip_prefix("http://") else {
        return s.write_all(BAD_REQUEST).await;
    };
    let (authority, path) = match after.find('/') {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, "/"),
    };
    let Some(addr) = parse_host_port(authority, 80) else {
        return s.write_all(BAD_REQUEST).await;
    };
    let mut out = format!("{method} {path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let name = line.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if matches!(name.as_str(), "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    // One request per connection keeps the relay simple and correct.
    out.push_str("Connection: close\r\n\r\n");
    match router.open_tcp(&addr).await {
        Ok((mut ms, route)) => {
            let t = router.monitor.open(&src, &router.shown(&addr), Proto::Tcp, route);
            t.up(out.len() + rest.len());
            ms.write_all(out.as_bytes()).await?;
            if !rest.is_empty() {
                ms.write_all(&rest).await?;
            }
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut Counted::new(&mut s, &t), &mut ms, 64 * 1024, 64 * 1024).await;
        }
        Err(e) => {
            tracing::debug!(target = %addr, "open failed: {e}");
            s.write_all(BAD_GATEWAY).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_is_udp_443() {
        assert!(is_quic(&Addr::Domain("www.youtube.com".into(), 443)));
        assert!(is_quic(&Addr::Socket("142.250.4.91:443".parse().unwrap())));
        assert!(!is_quic(&Addr::Domain("dns.google".into(), 853)));
        assert!(!is_quic(&Addr::Socket("8.8.8.8:53".parse().unwrap())));
    }

    #[test]
    fn host_port() {
        assert_eq!(parse_host_port("github.com:443", 80), Some(Addr::Domain("github.com".into(), 443)));
        assert_eq!(parse_host_port("github.com", 80), Some(Addr::Domain("github.com".into(), 80)));
        assert_eq!(parse_host_port("1.2.3.4:8080", 80), Some(Addr::Socket("1.2.3.4:8080".parse().unwrap())));
        assert_eq!(parse_host_port("[::1]:443", 80), Some(Addr::Socket("[::1]:443".parse().unwrap())));
        assert_eq!(parse_host_port("", 80), None);
        assert_eq!(parse_host_port("host:notaport", 80), None);
    }
}
