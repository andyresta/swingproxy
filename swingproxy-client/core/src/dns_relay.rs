//! macOS: a DNS relay on 127.0.0.1:53 in front of the TUN's virtual DNS.
//!
//! macnet points the primary service's DNS at the TUN. mDNSResponder sends a
//! service's queries out of that service's own interface (`scutil --dns`
//! shows `if_index : en0`), so a query for the TUN's DNS left through the real
//! network instead of the utun and never got an answer: every name lookup
//! timed out while connected (apps hung, `curl` "Resolving timed out").
//! Loopback is reachable from any interface scope (the usual dnscrypt-proxy /
//! dnsmasq setup on macOS), so the service's DNS becomes 127.0.0.1 and this
//! relay forwards each query from an unscoped socket to the TUN's DNS, which the
//! /1 routes carry into the TUN, where tun2proxy answers it (fake IP) or hands
//! it to `dns.rs` (real addresses looked up through the tunnel).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

/// Where the system asks while connected.
pub const LISTEN: &str = "127.0.0.1:53";
/// The TUN's virtual DNS (tun2proxy answers every port 53 query in the TUN).
/// Must match [`crate::dns::TUN_DNS`].
const UPSTREAM: &str = "192.0.2.53:53";
const TIMEOUT: Duration = Duration::from_secs(5);

/// Binds 127.0.0.1:53 (UDP and TCP) and relays until `stop`. None if the
/// port is taken (another local DNS server): the caller keeps the old way.
pub async fn start(stop: CancellationToken) -> Option<()> {
    let udp = match UdpSocket::bind(LISTEN).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::warn!("relay DNS {LISTEN} tidak bisa dipakai ({e}): DNS langsung ke VPN");
            return None;
        }
    };
    // TCP is only for answers too big for UDP; without it UDP still works.
    let tcp = TcpListener::bind(LISTEN).await.map_err(|e| tracing::debug!("relay DNS TCP: {e}")).ok();
    let upstream: SocketAddr = UPSTREAM.parse().expect("upstream address");

    let s = stop.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, from) = tokio::select! {
                _ = s.cancelled() => break,
                r = udp.recv_from(&mut buf) => match r {
                    Ok(v) => v,
                    Err(e) => { tracing::debug!("relay DNS: {e}"); continue; }
                },
            };
            let (udp, query) = (udp.clone(), buf[..n].to_vec());
            tokio::spawn(async move {
                if let Some(answer) = ask_udp(upstream, &query).await {
                    let _ = udp.send_to(&answer, from).await;
                }
            });
        }
    });

    if let Some(tcp) = tcp {
        tokio::spawn(async move {
            loop {
                let (conn, _) = tokio::select! {
                    _ = stop.cancelled() => break,
                    r = tcp.accept() => match r {
                        Ok(v) => v,
                        Err(e) => { tracing::debug!("relay DNS TCP: {e}"); continue; }
                    },
                };
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(TIMEOUT * 2, relay_tcp(conn, upstream)).await;
                });
            }
        });
    }
    tracing::info!("relay DNS aktif di {LISTEN}");
    Some(())
}

async fn ask_udp(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(query, upstream).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(TIMEOUT, sock.recv(&mut buf)).await.ok()?.ok()?;
    buf.truncate(n);
    Some(buf)
}

/// DNS over TCP: 2-byte length, then the message (RFC 1035 4.2.2).
async fn relay_tcp(mut conn: TcpStream, upstream: SocketAddr) -> std::io::Result<()> {
    let mut up = TcpStream::connect(upstream).await?;
    loop {
        let len = match conn.read_u16().await {
            Ok(l) => l as usize,
            Err(_) => return Ok(()), // client done
        };
        let mut msg = vec![0u8; len];
        conn.read_exact(&mut msg).await?;
        up.write_u16(len as u16).await?;
        up.write_all(&msg).await?;
        let alen = up.read_u16().await? as usize;
        let mut answer = vec![0u8; alen];
        up.read_exact(&mut answer).await?;
        conn.write_u16(alen as u16).await?;
        conn.write_all(&answer).await?;
    }
}
