//! Decides, per connection, whether traffic goes through the tunnel or
//! directly over the normal network (split tunnel rules, fallback).

use crate::direct::DirectNet;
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

pub struct Router {
    pub tunnel: Arc<Tunnel>,
    /// When the tunnel is down, connect directly instead of failing.
    /// Only for proxy mode: in TUN mode the engine takes the TUN down instead.
    pub fallback: bool,
    pub rules: Rules,
    /// Which app goes where (the connection monitor).
    pub monitor: Arc<Monitor>,
    /// How to reach the normal network right now; `None` = not possible
    /// (TUN active but the physical interface is unknown).
    direct: RwLock<Option<DirectNet>>,
}

/// A connection to the destination, through the tunnel or direct.
pub enum Conn {
    Tunnel(MuxStream),
    Direct(TcpStream),
}

impl Router {
    pub fn new(tunnel: Arc<Tunnel>, fallback: bool, rules: Rules, monitor: Arc<Monitor>) -> Router {
        Router { tunnel, fallback, rules, monitor, direct: RwLock::new(Some(DirectNet::plain())) }
    }

    pub fn set_direct(&self, d: Option<DirectNet>) {
        *self.direct.write().unwrap() = d;
    }

    pub fn direct(&self) -> Option<DirectNet> {
        self.direct.read().unwrap().clone()
    }

    fn tunnel_down(&self) -> bool {
        self.tunnel.try_current().is_none()
    }

    /// Direct connection to use for `target` and why, if it should not use the tunnel.
    pub fn direct_for(&self, target: &Addr) -> Option<(DirectNet, Route)> {
        let why = if self.rules.go_direct(target) {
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
        match self.tunnel.open_tcp(target).await {
            Ok(s) => Ok((Conn::Tunnel(s), Route::Vpn)),
            Err(e) if !is_rejected(&e) && self.fallback && self.tunnel_down() => match self.direct() {
                Some(d) => d.tcp(target).await.map(|s| (Conn::Direct(s), Route::Fallback)),
                None => Err(e),
            },
            Err(e) => Err(e),
        }
    }

    pub async fn open_udp(&self) -> io::Result<UdpSession> {
        self.tunnel.open_udp().await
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
