//! Decides, per connection, whether traffic goes through the tunnel (the VPN
//! server, or jumpers) or directly over the normal network (split tunnel
//! rules, fallback).

use crate::direct::DirectNet;
use crate::jumper::pool::Pool;
use crate::monitor::{Monitor, Route};
use crate::rules::Rules;
use crate::tunnel::{Tunnel, is_rejected};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use swingproxy_protocol::{Addr, MuxStream, UdpSession};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Where tunnelled traffic goes: the VPN server, or other PCs (jumpers).
#[derive(Clone)]
pub enum Upstream {
    Vpn(Arc<Tunnel>),
    Jumper(Arc<Pool>),
}

impl Upstream {
    fn tunnel(&self) -> Option<&Arc<Tunnel>> {
        match self {
            Upstream::Vpn(t) => Some(t),
            Upstream::Jumper(_) => None,
        }
    }

    pub(crate) fn pool(&self) -> Option<&Arc<Pool>> {
        match self {
            Upstream::Jumper(p) => Some(p),
            Upstream::Vpn(_) => None,
        }
    }

    /// Connects (VPN) or waits for an active jumper.
    pub async fn connect(&self) -> io::Result<()> {
        match self {
            Upstream::Vpn(t) => t.mux().await.map(|_| ()),
            Upstream::Jumper(p) => p.wait_active().await,
        }
    }

    /// Resolves when nothing is left: VPN lost / no jumper active.
    pub async fn lost(&self) {
        match self {
            Upstream::Vpn(t) => {
                if let Some(m) = t.try_current() {
                    m.closed().await;
                }
            }
            Upstream::Jumper(p) => p.wait_lost().await,
        }
    }

    pub fn is_down(&self) -> bool {
        match self {
            Upstream::Vpn(t) => t.try_current().is_none(),
            Upstream::Jumper(p) => !p.any_active(),
        }
    }

    pub fn set_direct(&self, d: DirectNet) {
        if let Some(t) = self.tunnel() {
            t.set_direct(d.clone());
        }
        if let Some(p) = self.pool() {
            p.set_direct(d);
        }
    }

    pub fn set_pinned(&self, pinned: bool) {
        if let Some(t) = self.tunnel() {
            t.set_pinned(pinned);
        }
        if let Some(p) = self.pool() {
            p.set_pinned(pinned);
        }
    }

    /// Addresses the TUN must route around.
    pub fn server_addrs(&self) -> Vec<std::net::SocketAddr> {
        let mut v = self.tunnel().map(|t| t.server_addrs()).unwrap_or_default();
        v.extend(self.pool().map(|p| p.server_addrs()).unwrap_or_default());
        v
    }

    /// Drops the connection(s); the next use reconnects.
    pub async fn close(&self) {
        if let Some(t) = self.tunnel() {
            t.close().await;
        }
        if let Some(p) = self.pool() {
            p.close().await;
        }
    }

    pub async fn open_tcp(&self, target: &Addr) -> io::Result<(MuxStream, Route)> {
        match self {
            Upstream::Vpn(t) => t.open_tcp(target).await.map(|s| (s, Route::Vpn)),
            Upstream::Jumper(p) => p.open_tcp(target).await.map(|(s, i)| (s, Route::Jumper(i as u16))),
        }
    }

    pub async fn open_udp(&self) -> io::Result<(UdpSession, Route)> {
        match self {
            Upstream::Vpn(t) => t.open_udp().await.map(|s| (s, Route::Vpn)),
            Upstream::Jumper(p) => p.open_udp().await.map(|(s, i)| (s, Route::Jumper(i as u16))),
        }
    }
}

pub struct Router {
    pub up: Upstream,
    /// When the tunnel is down, connect directly instead of failing.
    /// Only for proxy mode: in TUN mode the engine takes the TUN down instead.
    pub fallback: bool,
    pub rules: Rules,
    /// Which app goes where (the connection monitor).
    pub monitor: Arc<Monitor>,
    /// How to reach the normal network right now; `None` = not possible
    /// (TUN active but the physical interface is unknown).
    direct: RwLock<Option<DirectNet>>,
    /// Full VPN without fake IP: answers DNS and knows the name behind each address it gave.
    pub dns: Option<Arc<crate::dns::Resolver>>,
    /// QUIC (UDP 443) that would go through the tunnel is dropped: browsers
    /// then use HTTPS over TCP at once, which fares far better inside a TCP tunnel.
    pub block_quic: bool,
}

/// A connection to the destination, through the tunnel or direct.
pub enum Conn {
    Tunnel(MuxStream),
    Direct(TcpStream),
}

impl Router {
    pub fn new(up: Upstream, fallback: bool, rules: Rules, monitor: Arc<Monitor>) -> Router {
        Router { up, fallback, rules, monitor, direct: RwLock::new(Some(DirectNet::plain())), dns: None, block_quic: false }
    }

    /// Answers DNS itself (full VPN without fake IP), see `dns.rs`.
    pub fn with_dns(mut self, dns: Option<Arc<crate::dns::Resolver>>) -> Router {
        self.dns = dns;
        self
    }

    /// `target` as shown in the connection monitor: by name when it is an
    /// address the DNS here gave out.
    pub fn shown(&self, target: &Addr) -> Addr {
        self.dns.as_ref().and_then(|d| d.named(target)).unwrap_or_else(|| target.clone())
    }

    /// For a DNS question about `name`: the normal network to ask, when a split
    /// tunnel rule keeps that name out of the VPN.
    pub fn dns_direct(&self, name: &str) -> Option<DirectNet> {
        if self.rules.go_direct(&Addr::Domain(name.to_string(), 0)) { self.direct() } else { None }
    }

    pub fn set_direct(&self, d: Option<DirectNet>) {
        *self.direct.write().unwrap() = d;
    }

    pub fn direct(&self) -> Option<DirectNet> {
        self.direct.read().unwrap().clone()
    }

    fn tunnel_down(&self) -> bool {
        self.up.is_down()
    }

    /// Direct connection to use for `target` and why, if it should not use the tunnel.
    pub fn direct_for(&self, target: &Addr) -> Option<(DirectNet, Route)> {
        let named = self.dns.as_ref().and_then(|d| d.named(target));
        let why = if self.rules.go_direct_named(target, named.as_ref()) {
            Route::Split
        } else if self.fallback && self.tunnel_down() {
            Route::Fallback
        } else {
            return None;
        };
        self.direct().map(|d| (d, why))
    }

    /// Connects to `target`; also says which way it went.
    pub async fn open_tcp(&self, target: &Addr) -> io::Result<(Conn, Route)> {
        if swingproxy_protocol::speed::is_speed(target) {
            return self.open_speed(target).await;
        }
        if let Some((d, why)) = self.direct_for(target) {
            tracing::debug!(%target, "direct");
            return d.tcp(target).await.map(|s| (Conn::Direct(s), why));
        }
        match self.up.open_tcp(target).await {
            Ok((s, route)) => Ok((Conn::Tunnel(s), route)),
            Err(e) if !is_rejected(&e) && self.fallback && self.tunnel_down() => match self.direct() {
                Some(d) => d.tcp(target).await.map(|s| (Conn::Direct(s), Route::Fallback)),
                None => Err(e),
            },
            Err(e) => Err(e),
        }
    }

    pub async fn open_udp(&self) -> io::Result<(UdpSession, Route)> {
        self.up.open_udp().await
    }

    /// Speed test streams (see [`crate::speedtest`]): always to the server,
    /// never direct or through a jumper; [`crate::speedtest::DIRECT`] is the
    /// test site over the normal network, for the "without VPN" comparison.
    async fn open_speed(&self, target: &Addr) -> io::Result<(Conn, Route)> {
        if matches!(target, Addr::Domain(h, _) if h == crate::speedtest::DIRECT) {
            let d = self.direct().ok_or_else(|| io::Error::other("jaringan biasa tidak diketahui"))?;
            let site = Addr::Domain(swingproxy_protocol::speed::CF_HOST.into(), 443);
            return d.tcp(&site).await.map(|s| (Conn::Direct(s), Route::Split));
        }
        match &self.up {
            Upstream::Vpn(_) => self.up.open_tcp(target).await.map(|(s, r)| (Conn::Tunnel(s), r)),
            Upstream::Jumper(_) => Err(io::Error::other("speed test hanya untuk koneksi lewat server VPN")),
        }
    }
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tunnel(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Direct(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Tunnel(s) => Pin::new(s).poll_write(cx, data),
            Conn::Direct(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tunnel(s) => Pin::new(s).poll_flush(cx),
            Conn::Direct(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tunnel(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Direct(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
