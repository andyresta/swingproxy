//! Connects tunnel streams to the real internet.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use swingproxy_protocol::{Addr, PendingTcp, PendingUdp};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::time::{Instant, timeout};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(8);
const UDP_IDLE: Duration = Duration::from_secs(120);

/// Whether a destination is on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)) // 100.64.0.0/10 CGNAT
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80) // link local
        }
    }
}

async fn resolve(target: &Addr) -> io::Result<Vec<SocketAddr>> {
    let mut addrs: Vec<SocketAddr> = match target {
        Addr::Socket(s) => vec![*s],
        Addr::Domain(host, port) => timeout(RESOLVE_TIMEOUT, lookup_host((host.as_str(), *port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS timeout"))??
            .collect(),
    };
    // IPv4 first: many VPSes have broken or missing IPv6 routes.
    addrs.sort_by_key(|a| a.is_ipv6());
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "host has no addresses"));
    }
    Ok(addrs)
}

fn filter(addrs: Vec<SocketAddr>, allow_private: bool) -> io::Result<Vec<SocketAddr>> {
    if allow_private {
        return Ok(addrs);
    }
    let ok: Vec<_> = addrs.into_iter().filter(|a| is_public(a.ip())).collect();
    if ok.is_empty() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "private destination not allowed"));
    }
    Ok(ok)
}

async fn connect(target: &Addr, allow_private: bool) -> io::Result<TcpStream> {
    let addrs = filter(resolve(target).await?, allow_private)?;
    let mut last = io::Error::new(io::ErrorKind::Other, "no address");
    for a in addrs {
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, "connect timeout"),
        }
    }
    Err(last)
}

pub async fn tcp(p: PendingTcp, allow_private: bool) {
    let target = p.target.clone();
    match connect(&target, allow_private).await {
        Ok(mut out) => {
            let mut s = p.accept();
            match tokio::io::copy_bidirectional_with_sizes(&mut s, &mut out, 64 * 1024, 64 * 1024).await {
                Ok((up, down)) => tracing::trace!(%target, up, down, "stream done"),
                Err(e) => tracing::trace!(%target, "stream ended: {e}"),
            }
        }
        Err(e) => {
            tracing::debug!(%target, "connect failed: {e}");
            p.reject(&e.to_string());
        }
    }
}

async fn recv_opt(sock: Option<&UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

pub async fn udp(p: PendingUdp, allow_private: bool) {
    let sock4 = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => return p.reject(&e.to_string()),
    };
    let sock6 = UdpSocket::bind("[::]:0").await.ok();
    let mut sess = p.accept();
    let tx = sess.sender();
    let mut dns_cache: HashMap<String, Option<SocketAddr>> = HashMap::new();
    let mut b4 = vec![0u8; 65536];
    let mut b6 = vec![0u8; 65536];
    let mut deadline = Instant::now() + UDP_IDLE;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            m = sess.recv_from() => {
                let Some((dst, data)) = m else { break };
                deadline = Instant::now() + UDP_IDLE;
                let sa = match &dst {
                    Addr::Socket(s) => Some(*s),
                    Addr::Domain(h, _) => {
                        if !dns_cache.contains_key(h) {
                            let r = resolve(&dst).await.ok().and_then(|v| v.into_iter().next());
                            if dns_cache.len() > 256 { dns_cache.clear(); }
                            dns_cache.insert(h.clone(), r);
                        }
                        dns_cache[h].map(|a| SocketAddr::new(a.ip(), dst.port()))
                    }
                };
                let Some(sa) = sa else { continue };
                if !allow_private && !is_public(sa.ip()) { continue; }
                let _ = match (sa, sock6.as_ref()) {
                    (SocketAddr::V4(_), _) => sock4.send_to(&data, sa).await,
                    (SocketAddr::V6(_), Some(s6)) => s6.send_to(&data, sa).await,
                    (SocketAddr::V6(_), None) => continue,
                };
            }
            r = sock4.recv_from(&mut b4) => {
                if let Ok((n, src)) = r {
                    deadline = Instant::now() + UDP_IDLE;
                    if tx.send_to(&Addr::Socket(src), &b4[..n]).is_err() { break }
                }
            }
            r = recv_opt(sock6.as_ref(), &mut b6) => {
                if let Ok((n, src)) = r {
                    deadline = Instant::now() + UDP_IDLE;
                    let src = match src.ip() {
                        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                            Some(v4) => SocketAddr::new(IpAddr::V4(v4), src.port()),
                            None => src,
                        },
                        _ => src,
                    };
                    if tx.send_to(&Addr::Socket(src), &b6[..n]).is_err() { break }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ranges() {
        for ip in ["8.8.8.8", "140.82.112.3", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "100.64.1.1", "169.254.1.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "0.0.0.0"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
