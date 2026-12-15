//! Decides, per connection, whether traffic goes through the tunnel (the VPN
//! server, or jumpers) or directly over the normal network (split tunnel
//! rules, fallback).

use crate::direct::DirectNet;
use crate::jumper::mix::Mix;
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
    /// The VPN; jumpers while it is down and for what it cannot reach (see `jumper/mix.rs`).
    Mix(Arc<Mix>),
}

/// Mix: how often "is the VPN back?" may be tried at most.
const MIX_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(15);

impl Upstream {
    fn tunnel(&self) -> Option<&Arc<Tunnel>> {
        match self {
            Upstream::Vpn(t) => Some(t),
            Upstream::Mix(m) => Some(&m.vpn),
            Upstream::Jumper(_) => None,
        }
    }

    pub(crate) fn pool(&self) -> Option<&Arc<Pool>> {
        match self {
            Upstream::Jumper(p) => Some(p),
            Upstream::Mix(m) => Some(&m.pool),
            Upstream::Vpn(_) => None,
        }
    }

    /// Mix with the VPN connected.
    pub(crate) fn mix_vpn_up(&self) -> bool {
        matches!(self, Upstream::Mix(m) if m.vpn.try_current().is_some())
    }

    /// Connects (VPN) or waits for an active jumper; Mix: whichever comes first.
    pub async fn connect(&self) -> io::Result<()> {
        match self {
            Upstream::Vpn(t) => t.mux().await.map(|_| ()),
            Upstream::Jumper(p) => p.wait_active().await,
            Upstream::Mix(m) => {
                let vpn = async { m.vpn.mux().await.map(|_| ()) };
                let jumper = m.pool.wait_active();
                tokio::pin!(vpn, jumper);
                // A refused VPN (wrong key) must not stop the jumpers: plain error here.
                let both = |v: io::Error, j: io::Error| io::Error::new(j.kind(), format!("VPN: {v}; {j}"));
                tokio::select! {
                    r = &mut vpn => match r {
                        Ok(()) => Ok(()),
                        Err(v) => jumper.await.map_err(|j| both(v, j)),
                    },
                    r = &mut jumper => match r {
                        Ok(()) => Ok(()),
                        Err(j) => vpn.await.map_err(|v| both(v, j)),
                    },
                }
            }
        }
    }

    /// Resolves when nothing is left: VPN lost / no jumper active / Mix: both.
    pub async fn lost(&self) {
        match self {
            Upstream::Vpn(t) => {
                if let Some(m) = t.try_current() {
                    m.closed().await;
                }
            }
            Upstream::Jumper(p) => p.wait_lost().await,
            Upstream::Mix(..) => {
                while !self.is_down() {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        }
    }

    pub fn is_down(&self) -> bool {
        let vpn_down = self.tunnel().is_none_or(|t| t.try_current().is_none());
        let jumper_down = self.pool().is_none_or(|p| !p.any_active());
        match self {
            Upstream::Vpn(_) => vpn_down,
            Upstream::Jumper(_) => jumper_down,
            Upstream::Mix(..) => vpn_down && jumper_down,
        }
    }

    /// Mix: the VPN is down and the jumpers carry the traffic.
    pub fn on_backup(&self) -> bool {
        matches!(self, Upstream::Mix(m) if m.on_backup())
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
            Upstream::Mix(m) => m.open_tcp(target).await,
        }
    }

    pub async fn open_udp(&self) -> io::Result<(UdpSession, Route)> {
        match self {
            Upstream::Vpn(t) => t.open_udp().await.map(|s| (s, Route::Vpn)),
            Upstream::Jumper(p) => p.open_udp().await.map(|(s, i)| (s, Route::Jumper(i as u16))),
            Upstream::Mix(m) => m.open_udp().await,
        }
    }
}

/// Mix: keeps (re)connecting the VPN in the background, so traffic moves
/// back from the jumpers as soon as it is reachable again.
pub async fn mix_vpn_loop(t: Arc<Tunnel>, stop: tokio_util::sync::CancellationToken) {
    let mut wait = std::time::Duration::from_secs(1);
    loop {
        if let Some(m) = t.try_current() {
            wait = std::time::Duration::from_secs(1);
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = m.closed() => tracing::warn!("mix: VPN terputus, koneksi baru lewat jumper"),
            }
            continue;
        }
        let r = tokio::select! {
            _ = stop.cancelled() => return,
            r = tokio::time::timeout(std::time::Duration::from_secs(25), t.mux()) => r,
        };
        match r {
            Ok(Ok(_)) => tracing::info!("mix: VPN tersambung, koneksi baru kembali lewat VPN"),
            Ok(Err(e)) => tracing::debug!("mix: VPN belum bisa: {e}"),
            Err(_) => tracing::debug!("mix: VPN belum menjawab"),
        }
        if t.try_current().is_none() {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            wait = (wait * 2).min(MIX_RETRY_MAX);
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
}

/// A connection to the destination, through the tunnel or direct.
pub enum Conn {
    Tunnel(MuxStream),
    Direct(TcpStream),
}

impl Router {
    pub fn new(up: Upstream, fallback: bool, rules: Rules, monitor: Arc<Monitor>) -> Router {
        Router { up, fallback, rules, monitor, direct: RwLock::new(Some(DirectNet::plain())), dns: None }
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
