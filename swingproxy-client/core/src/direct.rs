//! Connections over the normal network (split tunnel + fallback).
//!
//! In proxy mode a plain socket is enough. In TUN mode the OS routes
//! everything into the TUN, so "direct" sockets are pinned to the physical
//! interface that was the default before the TUN came up, and host names are
//! resolved with that interface's own DNS servers (the system resolver would
//! return the TUN's virtual addresses).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use swingproxy_protocol::Addr;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const FALLBACK_DNS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];

/// The physical network interface (Wi-Fi / Ethernet).
#[derive(Debug, Clone)]
pub struct PhysIface {
    pub index: u32,
    pub name: String,
    pub ipv4: Option<Ipv4Addr>,
    /// Prefix length of `ipv4`'s network (0: unknown).
    pub ipv4_prefix: u8,
    pub ipv6: Option<Ipv6Addr>,
    pub dns: Vec<IpAddr>,
    pub gateway: Option<Ipv4Addr>,
    pub gateway6: Option<Ipv6Addr>,
}

impl PhysIface {
    /// The current default interface (never the TUN on Windows and macOS;
    /// on Linux call it before the TUN is up).
    pub fn detect() -> Option<PhysIface> {
        #[cfg(windows)]
        let i = {
            // Our TUN routes are /1, never a default route, so the best default
            // route is always the real network, TUN up or not.
            let tun = crate::winnet::iface_by_alias(crate::tun_mode::TUN_NAME).map(|(i, _)| i);
            let (index, gw) = crate::winnet::best_default_route(windows_sys::Win32::Networking::WinSock::AF_INET, tun)?;
            let i = netdev::get_interfaces().into_iter().find(|i| i.index == index)?;
            let IpAddr::V4(gw4) = gw else { return None };
            (i, Some(gw4))
        };
        // macOS: the TUN's routes are /1 too (macnet), so the default route is
        // the real network, TUN up or not.
        #[cfg(target_os = "macos")]
        let i = match crate::macnet::default_route() {
            Some((name, gw4)) => (netdev::get_interfaces().into_iter().find(|i| i.name == name)?, gw4),
            None => {
                let i = netdev::get_default_interface().ok()?;
                if i.ipv4.iter().any(|n| n.addr() == crate::macnet::TUN_IP) {
                    return None;
                }
                let gw4 = i.gateway.as_ref().and_then(|g| g.ipv4.first().copied());
                (i, gw4)
            }
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        let i = {
            let i = netdev::get_default_interface().ok()?;
            let gw4 = i.gateway.as_ref().and_then(|g| g.ipv4.first().copied());
            (i, gw4)
        };
        let (i, gateway) = i;
        let ipv4 = i.ipv4.first().map(|n| n.addr());
        let ipv4_prefix = i.ipv4.first().map(|n| n.prefix_len()).unwrap_or(0);
        let ipv6 = i.ipv6.iter().map(|n| n.addr()).find(|a| (a.segments()[0] & 0xe000) == 0x2000);
        // DNS servers on the LAN are fine; ones inside the TUN range are not.
        let dns = i.dns_servers.clone();
        // macOS: netdev reads /etc/resolv.conf, which shows the TUN's DNS
        // while connected; split-tunnel names need the network's own.
        #[cfg(target_os = "macos")]
        let dns = {
            let own = crate::macnet::physical_dns();
            let ours = |d: &IpAddr| *d == IpAddr::V4(crate::macnet::TUN_PEER) || (crate::macnet::relay_on() && d.to_string() == crate::macnet::RELAY_DNS);
            if own.is_empty() { dns.into_iter().filter(|d| !ours(d)).collect() } else { own }
        };
        let gateway6 = i.gateway.as_ref().and_then(|g| g.ipv6.first().copied());
        // Windows: "Wi-Fi" instead of the adapter GUID (only used in logs there).
        let name = if cfg!(windows) { i.friendly_name.clone().unwrap_or_else(|| i.name.clone()) } else { i.name.clone() };
        Some(PhysIface { index: i.index, name, ipv4, ipv4_prefix, ipv6, dns, gateway, gateway6 })
    }

    /// `dest/len` lies on this interface's own network (no gateway in between).
    /// Such destinations (a jumper on the same Wi-Fi, a LAN printer) are kept
    /// off the TUN by the network's own route; a route "via the gateway" would
    /// break them on networks whose gateway does not send traffic back into
    /// the same network.
    pub fn on_link(&self, dest: IpAddr, len: u8) -> bool {
        let (IpAddr::V4(d), Some(own)) = (dest, self.ipv4) else { return false };
        let p = self.ipv4_prefix;
        if p == 0 || len < p {
            return false;
        }
        let mask = u32::MAX.checked_shl(32 - p as u32).unwrap_or(0);
        u32::from(d) & mask == u32::from(own) & mask
    }

    /// What identifies "the same network" (a change means: reconnect).
    pub fn key(&self) -> (u32, Option<Ipv4Addr>, Option<Ipv4Addr>) {
        (self.index, self.ipv4, self.gateway)
    }
}

/// Opens sockets that do not go through the tunnel.
#[derive(Debug, Clone, Default)]
pub struct DirectNet {
    iface: Option<PhysIface>,
}

impl DirectNet {
    /// Ordinary sockets (no TUN active).
    pub fn plain() -> DirectNet {
        DirectNet { iface: None }
    }

    /// Sockets pinned to `iface` (TUN active).
    pub fn bound(iface: PhysIface) -> DirectNet {
        DirectNet { iface: Some(iface) }
    }

    /// The interface sockets are pinned to, if any.
    pub fn iface(&self) -> Option<&PhysIface> {
        self.iface.as_ref()
    }

    pub async fn resolve(&self, target: &Addr) -> io::Result<Vec<SocketAddr>> {
        let (host, port) = match target {
            Addr::Socket(s) => return Ok(vec![*s]),
            Addr::Domain(h, p) => (h.as_str(), *p),
        };
        let addrs: Vec<SocketAddr> = match &self.iface {
            None => tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS timeout"))??
                .collect(),
            Some(i) => self.dns_lookup(i, host).await?.into_iter().map(|ip| SocketAddr::new(ip, port)).collect(),
        };
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{host}: alamat tidak ditemukan")));
        }
        Ok(addrs)
    }

    pub async fn tcp(&self, target: &Addr) -> io::Result<TcpStream> {
        let mut last = io::Error::other("no address");
        for a in self.resolve(target).await? {
            let sock = if a.is_ipv4() { socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)? } else { socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)? };
            if let Some(i) = &self.iface {
                pin_to_iface(&sock, i, a.is_ipv6())?;
            }
            sock.set_nonblocking(true)?;
            let sock = TcpSocket::from_std_stream(std::net::TcpStream::from(sock));
            match tokio::time::timeout(CONNECT_TIMEOUT, sock.connect(a)).await {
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

    pub fn udp(&self, ipv6: bool) -> io::Result<UdpSocket> {
        let domain = if ipv6 { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
        let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
        if let Some(i) = &self.iface {
            pin_to_iface(&sock, i, ipv6)?;
        }
        if sock.local_addr().ok().and_then(|a| a.as_socket()).is_none() {
            let any: SocketAddr = if ipv6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
            sock.bind(&any.into())?;
        }
        sock.set_nonblocking(true)?;
        UdpSocket::from_std(sock.into())
    }

    async fn dns_lookup(&self, iface: &PhysIface, host: &str) -> io::Result<Vec<IpAddr>> {
        let servers: Vec<IpAddr> = iface.dns.iter().copied().filter(|d| d.is_ipv4()).chain(FALLBACK_DNS).collect();
        let sock = self.udp(false)?;
        let id = (std::process::id() as u16) ^ (host.len() as u16).rotate_left(7) ^ 0x5a5a;
        let query = dns::build_query(id, host);
        let mut buf = vec![0u8; 1500];
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{host}: alamat tidak ditemukan"));
        for server in servers {
            if sock.send_to(&query, SocketAddr::new(server, 53)).await.is_err() {
                continue;
            }
            let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
            loop {
                match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) if from.ip() == server => match dns::parse_a_records(&buf[..n], id) {
                        Some(ips) if !ips.is_empty() => return Ok(ips),
                        Some(_) => break, // answered: no IPv4 address
                        None => continue, // not our answer
                    },
                    Ok(Ok(_)) => continue,
                    Ok(Err(e)) => {
                        last = e;
                        break;
                    }
                    Err(_) => {
                        last = io::Error::new(io::ErrorKind::TimedOut, "DNS timeout");
                        break;
                    }
                }
            }
        }
        Err(last)
    }
}

/// Makes a socket leave through `iface` whatever the routing table says.
#[allow(unused_variables)]
fn pin_to_iface(sock: &socket2::Socket, iface: &PhysIface, ipv6: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        sock.bind_device(Some(iface.name.as_bytes()))?;
    }
    #[cfg(target_os = "macos")]
    {
        let idx = std::num::NonZeroU32::new(iface.index);
        if ipv6 { sock.bind_device_by_index_v6(idx)? } else { sock.bind_device_by_index_v4(idx)? }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{IPPROTO_IP, IPPROTO_IPV6, IP_UNICAST_IF, IPV6_UNICAST_IF, setsockopt};
        let raw = sock.as_raw_socket() as usize;
        // IP_UNICAST_IF takes the index in network byte order, IPV6_UNICAST_IF in host order.
        let (level, opt, val) = if ipv6 {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, iface.index)
        } else {
            (IPPROTO_IP, IP_UNICAST_IF, iface.index.to_be())
        };
        let r = unsafe { setsockopt(raw, level, opt, &val as *const u32 as *const u8, 4) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        // Also use the interface's own address as source.
        let src: Option<SocketAddr> = if ipv6 { iface.ipv6.map(|a| SocketAddr::new(a.into(), 0)) } else { iface.ipv4.map(|a| SocketAddr::new(a.into(), 0)) };
        if let Some(src) = src {
            sock.bind(&src.into())?;
        }
    }
    Ok(())
}

/// Minimal DNS client (A records only).
mod dns {
    use std::net::{IpAddr, Ipv4Addr};

    pub fn build_query(id: u16, host: &str) -> Vec<u8> {
        let mut q = Vec::with_capacity(32 + host.len());
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
        for label in host.trim_end_matches('.').split('.') {
            let l = &label.as_bytes()[..label.len().min(63)];
            q.push(l.len() as u8);
            q.extend_from_slice(l);
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]); // root, type A, class IN
        q
    }

    fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
        loop {
            let len = *b.get(i)? as usize;
            if len == 0 {
                return Some(i + 1);
            }
            if len & 0xc0 == 0xc0 {
                return Some(i + 2);
            }
            i += 1 + len;
        }
    }

    /// `None` if this is not a response to `id`.
    pub fn parse_a_records(b: &[u8], id: u16) -> Option<Vec<IpAddr>> {
        if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id || b[2] & 0x80 == 0 {
            return None;
        }
        let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
        let an = u16::from_be_bytes([b[6], b[7]]) as usize;
        let mut i = 12;
        for _ in 0..qd {
            i = skip_name(b, i)? + 4;
        }
        let mut out = Vec::new();
        for _ in 0..an {
            i = skip_name(b, i)?;
            let h = b.get(i..i + 10)?;
            let (typ, rdlen) = (u16::from_be_bytes([h[0], h[1]]), u16::from_be_bytes([h[8], h[9]]) as usize);
            let data = b.get(i + 10..i + 10 + rdlen)?;
            if typ == 1 && rdlen == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])));
            }
            i += 10 + rdlen;
        }
        Some(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_response() {
            let q = build_query(0x1234, "github.com");
            // response = query with QR set + one compressed A answer
            let mut r = q.clone();
            r[2] |= 0x80;
            r[7] = 1; // ANCOUNT = 1
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 140, 82, 112, 3]);
            assert_eq!(parse_a_records(&r, 0x1234).unwrap(), vec![IpAddr::V4(Ipv4Addr::new(140, 82, 112, 3))]);
            assert!(parse_a_records(&r, 0x9999).is_none());
            assert!(parse_a_records(&q, 0x1234).is_none()); // a query, not a response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore] // live network: needs unfiltered direct DNS (fails behind WARP/corporate DNS filtering)
    async fn bound_lookup_and_connect() {
        // Uses the real network: pin to the default interface like TUN mode does.
        let Some(iface) = PhysIface::detect() else { return };
        let net = DirectNet::bound(iface);
        // (some networks filter names like one.one.one.one in their DNS)
        let addrs = net.resolve(&Addr::Domain("www.google.com".into(), 443)).await.unwrap();
        assert!(!addrs.is_empty());
        let s = net.tcp(&Addr::Socket(addrs[0])).await.unwrap();
        assert!(s.peer_addr().is_ok());
    }
}

#[cfg(test)]
mod detect_tests {
    #[test]
    fn detect_physical_not_tun() {
        let p = super::PhysIface::detect();
        println!("{p:?}");
        if let Some(p) = p {
            assert_ne!(p.name, crate::tun_mode::TUN_NAME);
            assert!(p.gateway.is_some());
        }
    }

    #[test]
    fn on_link_destinations() {
        use super::PhysIface;
        let p = PhysIface { index: 1, name: "Wi-Fi".into(), ipv4: Some("10.62.11.58".parse().unwrap()), ipv4_prefix: 24, ipv6: None, dns: vec![], gateway: Some("10.62.11.1".parse().unwrap()), gateway6: None };
        assert!(p.on_link("10.62.11.20".parse().unwrap(), 32));
        assert!(!p.on_link("10.62.12.20".parse().unwrap(), 32));
        assert!(!p.on_link("10.62.0.0".parse().unwrap(), 16), "a wider range still needs its route");
        assert!(!p.on_link("152.53.101.236".parse().unwrap(), 32));
        assert!(!PhysIface { ipv4_prefix: 0, ..p.clone() }.on_link("10.62.11.20".parse().unwrap(), 32));
    }
}
