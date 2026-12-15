//! Mix: the VPN first, jumpers as the alternative.
//!
//! * VPN down (cannot connect, dropped): new connections go through jumpers
//!   until it is back (it reconnects in the background, see
//!   [`crate::router::mix_vpn_loop`]).
//! * VPN up, but a destination cannot be reached through it (the server
//!   answers that it cannot connect there, or does not answer in time): that
//!   connection goes through a jumper at once, and the destination (domain
//!   or IP) is remembered: later connections to it go straight to a jumper
//!   instead of trying the VPN again. The memory lasts for one session
//!   (connect → disconnect; changing settings needs a reconnect too).
//! * The first connection to a destination waits for the server to confirm
//!   (one round trip); once a destination is known to work through the VPN,
//!   its connections open without waiting, as in VPN mode.

use super::pool::Pool;
use crate::monitor::Route;
use crate::tunnel::Tunnel;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use swingproxy_protocol::{Addr, MuxStream, UdpSession};

/// How long the VPN server may take to reach a new destination.
pub const CONFIRM: Duration = Duration::from_secs(8);
const MEMORY_MAX: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// Reached through the VPN before.
    Vpn,
    /// Not reachable through the VPN: straight to a jumper.
    Jumper,
}

pub struct Mix {
    pub vpn: Arc<Tunnel>,
    pub pool: Arc<Pool>,
    memory: Mutex<HashMap<String, Seen>>,
}

/// What a destination is remembered by: the domain, or the IP (no port).
pub fn host_key(target: &Addr) -> String {
    match target {
        Addr::Domain(h, _) => h.trim_end_matches('.').to_ascii_lowercase(),
        Addr::Socket(a) => a.ip().to_string(),
    }
}

impl Mix {
    pub fn new(vpn: Arc<Tunnel>, pool: Arc<Pool>) -> Arc<Mix> {
        Arc::new(Mix { vpn, pool, memory: Mutex::new(HashMap::new()) })
    }

    fn seen(&self, key: &str) -> Option<Seen> {
        self.memory.lock().unwrap().get(key).copied()
    }

    fn remember(&self, key: String, s: Seen) {
        let mut m = self.memory.lock().unwrap();
        if m.len() >= MEMORY_MAX {
            // Forget the "works through the VPN" ones first: they only cost a round trip.
            m.retain(|_, v| *v == Seen::Jumper);
            if m.len() >= MEMORY_MAX {
                m.clear();
            }
        }
        m.insert(key, s);
    }

    /// Addresses only a jumper's network knows (its DNS gave them, see
    /// `dns.rs`): their connections go straight to a jumper, as for a
    /// destination the VPN could not reach.
    pub fn prefer_jumper(&self, ips: &[IpAddr]) {
        for ip in ips {
            self.remember(ip.to_string(), Seen::Jumper);
        }
    }

    /// Destinations sent to jumpers because the VPN could not reach them.
    pub fn remembered(&self) -> usize {
        self.memory.lock().unwrap().values().filter(|v| **v == Seen::Jumper).count()
    }

    /// The VPN is down and the jumpers carry the traffic.
    pub fn on_backup(&self) -> bool {
        self.vpn.try_current().is_none() && self.pool.any_active()
    }

    async fn via_jumper(&self, target: &Addr) -> io::Result<(MuxStream, Route)> {
        self.pool.open_tcp(target).await.map(|(s, i)| (s, Route::Jumper(i as u16)))
    }

    pub async fn open_tcp(&self, target: &Addr) -> io::Result<(MuxStream, Route)> {
        let key = host_key(target);
        let vpn_up = self.vpn.try_current().is_some();
        match self.seen(&key) {
            // Known not to work through the VPN (unless no jumper is there to take it).
            Some(Seen::Jumper) if self.pool.any_active() || !vpn_up => return self.via_jumper(target).await,
            Some(Seen::Jumper) => {}
            // Known to work: open without waiting, as in VPN mode.
            Some(Seen::Vpn) if vpn_up => match self.vpn.open_tcp(target).await {
                Ok(s) => return Ok((s, Route::Vpn)),
                Err(e) => tracing::debug!("mix: VPN gagal ({e}), lewat jumper"),
            },
            _ => {}
        }
        if !vpn_up {
            return self.via_jumper(target).await;
        }
        // New destination: wait until the server says it reached it.
        match tokio::time::timeout(CONFIRM, self.vpn.open_tcp_confirmed(target)).await {
            Ok(Ok(s)) => {
                self.remember(key, Seen::Vpn);
                Ok((s, Route::Vpn))
            }
            failed => {
                let why = match failed {
                    Ok(Err(e)) => e.to_string(),
                    _ => "server VPN tidak menjawab".into(),
                };
                // The VPN itself dropped meanwhile: not this destination's fault.
                if self.vpn.try_current().is_some() {
                    tracing::info!(dest = %key, "tidak bisa lewat VPN ({why}): lewat jumper selama sesi ini");
                    self.remember(key, Seen::Jumper);
                }
                self.via_jumper(target).await
            }
        }
    }

    pub async fn open_udp(&self) -> io::Result<(UdpSession, Route)> {
        if self.vpn.try_current().is_some()
            && let Ok(s) = self.vpn.open_udp().await
        {
            return Ok((s, Route::Vpn));
        }
        self.pool.open_udp().await.map(|(s, i)| (s, Route::Jumper(i as u16)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_the_host_only() {
        assert_eq!(host_key(&Addr::Domain("Bank.Example.".into(), 443)), "bank.example");
        assert_eq!(host_key(&Addr::Socket("10.1.2.3:8080".parse().unwrap())), "10.1.2.3");
    }
}
