//! Finding jumpers on this PC's own network: one UDP broadcast to port
//! [`PORT`]; every SwingPRO jumper on the same network (subnet) answers with
//! its [`Info`]. Broadcasts do not cross routers, and some networks (guest
//! Wi-Fi, office networks) do not pass them at all: adding by address still
//! works there.
//!
//! The question is padded to [`ASK_LEN`] bytes and answers are always
//! shorter, so a jumper cannot be used to amplify traffic.

use super::{Info, PORT};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

const MAGIC: &[u8] = b"SWINGPRO-JUMPER?";
/// Size of a question.
pub const ASK_LEN: usize = 256;
/// How long to listen for answers.
pub const LISTEN: Duration = Duration::from_millis(1500);

/// A jumper that answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub ip: IpAddr,
    pub info: Info,
}

impl Found {
    /// Same SwingPRO tunnel protocol as this PC.
    pub fn compatible(&self) -> bool {
        self.info.protocol == Info::here().protocol
    }
}

fn question() -> Vec<u8> {
    let mut q = MAGIC.to_vec();
    q.resize(ASK_LEN, 0);
    q
}

/// Node side: is `pkt` a question?
pub fn is_question(pkt: &[u8]) -> bool {
    pkt.len() >= ASK_LEN && pkt.starts_with(MAGIC)
}

/// Node side: the answer (always shorter than a question).
pub fn answer(info: &Info) -> Option<Vec<u8>> {
    let a = serde_json::to_vec(info).ok()?;
    (a.len() < ASK_LEN).then_some(a)
}

/// The IPv4 networks of this PC that can be searched: up, not loopback, not a
/// VPN/TUN adapter, private addresses. (address, broadcast address)
fn local_networks() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    netdev::get_interfaces()
        .into_iter()
        .filter(|i| i.is_up() && !i.is_loopback() && !i.is_tun())
        // SwingPRO's own VPN adapter (it has a private address too).
        .filter(|i| {
            let tun = crate::tun_mode::TUN_NAME;
            i.name != tun && i.friendly_name.as_deref() != Some(tun) && !i.description.as_deref().is_some_and(|d| d.contains("Wintun"))
        })
        .flat_map(|i| i.ipv4)
        .filter(|n| n.prefix_len() <= 30 && super::is_private(IpAddr::V4(n.addr())) && !n.addr().is_link_local())
        .map(|n| (n.addr(), n.broadcast()))
        .collect()
}

/// Looks for jumpers on this PC's networks. Slow-ish (lists the network
/// adapters, then listens for [`LISTEN`]): call it off the UI thread.
pub async fn search() -> io::Result<Vec<Found>> {
    let nets = tokio::task::spawn_blocking(local_networks).await.unwrap_or_default();
    if nets.is_empty() {
        return Err(io::Error::other("PC ini tidak tersambung ke jaringan lokal"));
    }
    let mut asks = Vec::new();
    for (ip, bcast) in &nets {
        // Directed broadcast, and the plain one (some networks only pass that).
        asks.push((SocketAddr::from((*ip, 0)), vec![SocketAddr::from((*bcast, PORT)), SocketAddr::from(([255, 255, 255, 255], PORT))]));
    }
    // This PC itself (when it is a jumper too) is not a result.
    let me: HashSet<IpAddr> = nets.iter().map(|(ip, _)| IpAddr::V4(*ip)).collect();
    ask(asks, me, LISTEN).await
}

/// Sends the question from each `(bind, targets)` and collects answers for `wait`.
pub async fn ask(asks: Vec<(SocketAddr, Vec<SocketAddr>)>, skip: HashSet<IpAddr>, wait: Duration) -> io::Result<Vec<Found>> {
    let q = question();
    let mut socks = Vec::new();
    let mut last_err = None;
    for (bind, targets) in asks {
        let s = match UdpSocket::bind(bind).await {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let _ = s.set_broadcast(true);
        let mut sent = false;
        for t in targets {
            match s.send_to(&q, t).await {
                Ok(_) => sent = true,
                Err(e) => last_err = Some(e),
            }
        }
        if sent {
            socks.push(s);
        }
    }
    if socks.is_empty() {
        return Err(last_err.unwrap_or_else(|| io::Error::other("tidak bisa mengirim pencarian")));
    }
    let mut found: Vec<Found> = Vec::new();
    let until = tokio::time::Instant::now() + wait;
    let listen = socks.iter().map(|s| collect(s, until));
    for list in futures_util::future::join_all(listen).await {
        for f in list {
            if !skip.contains(&f.ip) && !found.iter().any(|x| x.ip == f.ip) {
                found.push(f);
            }
        }
    }
    found.sort_by(|a, b| a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()).then(a.ip.cmp(&b.ip)));
    Ok(found)
}

async fn collect(s: &UdpSocket, until: tokio::time::Instant) -> Vec<Found> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while let Ok(Ok((n, from))) = tokio::time::timeout_at(until, s.recv_from(&mut buf)).await {
        if let Ok(info) = serde_json::from_slice::<Info>(&buf[..n])
            && info.kind == Info::here().kind
        {
            out.push(Found { ip: from.ip(), info });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_smaller_than_questions() {
        let q = question();
        assert!(is_question(&q));
        assert!(!is_question(MAGIC));
        assert!(!is_question(&[0u8; ASK_LEN]));
        let long = Info { name: "N".repeat(200), ..Info::here() };
        assert!(answer(&Info::here()).unwrap().len() < q.len());
        assert_eq!(answer(&long), None);
    }
}
