//! The jumpers this PC uses: checked all the time, connections spread over
//! the active ones.
//!
//! * Every jumper is asked "who are you" every [`CHECK_EVERY`] (and at once
//!   when a connection through it fails), so the list shows live which are on.
//! * Round robin: each new destination goes to the next active jumper; the
//!   same destination stays on its jumper for [`STICKY_FOR`], so sites that
//!   tie a login to the IP address keep working.
//! * One chosen jumper: only that one (nothing else, also when it is off).
//! * A connection whose jumper fails goes to the next active one.

use super::{JumperEntry, Target};
use crate::direct::DirectNet;
use crate::tunnel::{EchView, Tunnel};
use futures_util::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_protocol::{Addr, Counters, MuxStream, UdpSession};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

pub const CHECK_EVERY: Duration = Duration::from_secs(3);
pub const STICKY_FOR: Duration = Duration::from_secs(10 * 60);
const STICKY_MAX: usize = 4096;
/// Longest a Jumper Cloud check may take: through the server to the jumper,
/// TLS with it, WebSocket (normally about four round trips to the server).
pub const CLOUD_CHECK_TIMEOUT: Duration = Duration::from_secs(8);
/// A Jumper Cloud that is off is tried again after this at most (it doubles from [`CHECK_EVERY`]).
const CLOUD_RETRY_MAX: Duration = Duration::from_secs(30);

/// One jumper as the app shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumperStatus {
    pub addr: String,
    pub name: String,
    /// `None` until the first check is done.
    pub alive: Option<bool>,
    /// Answer time of the last check.
    pub millis: Option<u64>,
    /// Why it is off.
    pub reason: String,
    /// Connections sent through it in this session.
    pub conns: u64,
    /// The one chosen jumper (not taking turns).
    pub chosen: bool,
}

struct Member {
    entry: JumperEntry,
    tunnel: Arc<Tunnel>,
    state: Mutex<JumperStatus>,
    conns: AtomicU64,
    /// Jumper Cloud while off: (no new try before, the wait after the next failure).
    retry: Mutex<(Instant, Duration)>,
}

impl Member {
    fn is_cloud(&self) -> bool {
        self.tunnel.relay_server().is_some()
    }

    async fn check(&self, d: &DirectNet) -> Result<super::Checked, String> {
        if !self.is_cloud() {
            return super::check(d, &self.entry.addr, &self.entry.pin).await;
        }
        let checked = |millis| super::Checked {
            info: super::Info { name: self.entry.label(), ..super::Info::here() },
            millis,
            pin: self.entry.pin.clone(),
        };
        // The session to the jumper itself is up (it has its own pings): on, at no cost.
        if self.tunnel.try_current().is_some() {
            return Ok(checked(self.state.lock().unwrap().millis.unwrap_or(0)));
        }
        // Off: not tried again before its time (each try goes through the server).
        let not_yet = Instant::now() < self.retry.lock().unwrap().0;
        if not_yet {
            let s = self.state.lock().unwrap();
            if s.alive == Some(false) {
                return Err(s.reason.clone());
            }
        }
        // Being registered at the server is not enough (this PC may have been
        // removed there, or the jumper PC asleep): open the session for real.
        // It then carries the first connections without waiting.
        let started = Instant::now();
        let r = match tokio::time::timeout(CLOUD_CHECK_TIMEOUT, self.tunnel.mux()).await {
            Ok(Ok(_)) => Ok(checked(started.elapsed().as_millis() as u64)),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("jumper tidak menjawab lewat server (timeout)".into()),
        };
        let mut retry = self.retry.lock().unwrap();
        *retry = match r {
            Ok(_) => (Instant::now(), CHECK_EVERY),
            Err(_) => (Instant::now() + retry.1, (retry.1 * 2).min(CLOUD_RETRY_MAX)),
        };
        r
    }
}

pub struct Pool {
    members: Vec<Member>,
    chosen: Option<usize>,
    next: AtomicUsize,
    sticky: Mutex<HashMap<String, (usize, Instant)>>,
    alive: watch::Sender<usize>,
    recheck: Notify,
    direct: Mutex<DirectNet>,
    /// Where the app reads the live list.
    out: Arc<Mutex<Vec<JumperStatus>>>,
}

impl Pool {
    /// `chosen`: address of the jumper to always use; empty = take turns.
    /// `server`: the SwingPRO server tunnel, for Jumper Cloud entries.
    pub fn new(
        entries: &[JumperEntry],
        chosen: &str,
        counters: Arc<Counters>,
        out: Arc<Mutex<Vec<JumperStatus>>>,
        server: Option<Arc<Tunnel>>,
    ) -> Result<Arc<Pool>, String> {
        if entries.is_empty() {
            return Err("daftar jumper masih kosong".into());
        }
        let mut members = Vec::new();
        for e in entries {
            let tunnel = match e.cloud_id() {
                Some(id) => {
                    let server = server.clone().ok_or_else(|| format!("jumper {}: Jumper Cloud perlu link server VPN", e.label()))?;
                    let tls = super::cloud::connector_for(e).map_err(|err| format!("jumper {}: {err}", e.label()))?;
                    Arc::new(Tunnel::via_relay(server, id, tls, counters.clone()))
                }
                None => {
                    let t = Target::parse(&e.addr).map_err(|err| format!("jumper {}: {err}", e.addr))?;
                    let tls = t.tls.then(|| super::tls_connector(&e.pin, Arc::default()));
                    Arc::new(Tunnel::with_tls(t.endpoint(), counters.clone(), Arc::new(EchView::default()), tls))
                }
            };
            let state = JumperStatus { addr: e.addr.clone(), name: e.label(), ..JumperStatus::default() };
            members.push(Member {
                entry: e.clone(),
                tunnel,
                state: Mutex::new(state),
                conns: AtomicU64::new(0),
                retry: Mutex::new((Instant::now(), CHECK_EVERY)),
            });
        }
        let chosen = match chosen.trim() {
            "" => None,
            c => Some(members.iter().position(|m| m.entry.addr == c).ok_or_else(|| format!("jumper pilihan {c} tidak ada di daftar"))?),
        };
        if let Some(i) = chosen {
            members[i].state.lock().unwrap().chosen = true;
        }
        let pool = Pool {
            members,
            chosen,
            next: AtomicUsize::new(0),
            sticky: Mutex::new(HashMap::new()),
            alive: watch::Sender::new(0),
            recheck: Notify::new(),
            direct: Mutex::new(DirectNet::plain()),
            out,
        };
        pool.publish();
        Ok(Arc::new(pool))
    }

    /// Names in list order (the monitor shows `Jumper · name`).
    pub fn names(&self) -> Vec<String> {
        self.members.iter().map(|m| m.entry.label()).collect()
    }

    fn publish(&self) {
        let list: Vec<JumperStatus> = self
            .members
            .iter()
            .map(|m| JumperStatus { conns: m.conns.load(Ordering::Relaxed), ..m.state.lock().unwrap().clone() })
            .collect();
        let alive = list.iter().enumerate().filter(|(i, s)| s.alive == Some(true) && self.chosen.is_none_or(|c| c == *i)).count();
        *self.out.lock().unwrap() = list;
        self.alive.send_if_modified(|n| std::mem::replace(n, alive) != alive);
    }

    fn is_alive(&self, i: usize) -> bool {
        self.members[i].state.lock().unwrap().alive == Some(true)
    }

    /// Checks all jumpers until `stop`.
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        loop {
            self.check_all().await;
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(CHECK_EVERY) => {}
                _ = self.recheck.notified() => {}
            }
        }
    }

    async fn check_all(&self) {
        let direct = self.direct.lock().unwrap().clone();
        let mut checks: FuturesUnordered<_> = self
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let d = direct.clone();
                async move { (i, m.check(&d).await) }
            })
            .collect();
        while let Some((i, r)) = checks.next().await {
            let m = &self.members[i];
            let was = {
                let mut s = m.state.lock().unwrap();
                let was = s.alive;
                match r {
                    Ok(c) => {
                        s.alive = Some(true);
                        s.millis = Some(c.millis);
                        s.reason.clear();
                        s.name = c.info.name;
                    }
                    Err(e) => {
                        s.alive = Some(false);
                        s.millis = None;
                        s.reason = e;
                    }
                }
                if was != s.alive {
                    match s.alive {
                        Some(true) => tracing::info!(jumper = %s.addr, name = %s.name, "jumper aktif"),
                        _ => tracing::warn!(jumper = %s.addr, "jumper mati: {}", s.reason),
                    }
                }
                was
            };
            if was == Some(true) && !self.is_alive(i) {
                m.tunnel.close().await;
            }
            self.publish();
        }
    }

    /// One more connection through jumper `i` (shown live).
    fn used(&self, i: usize) {
        let n = self.members[i].conns.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(s) = self.out.lock().unwrap().get_mut(i) {
            s.conns = n;
        }
    }

    /// A connection through jumper `i` failed: check again now.
    fn failed(&self, i: usize, e: &io::Error) {
        tracing::info!(jumper = %self.members[i].entry.addr, "lewat jumper gagal: {e}");
        self.recheck.notify_one();
    }

    /// Jumpers to try for a new connection, best first.
    fn candidates(&self, key: Option<&str>) -> Vec<usize> {
        if let Some(c) = self.chosen {
            return if self.is_alive(c) { vec![c] } else { Vec::new() };
        }
        let alive: Vec<usize> = (0..self.members.len()).filter(|&i| self.is_alive(i)).collect();
        if alive.is_empty() {
            return alive;
        }
        if let Some(k) = key
            && let Some(&(i, at)) = self.sticky.lock().unwrap().get(k)
            && at.elapsed() < STICKY_FOR
            && alive.contains(&i)
        {
            let mut v = vec![i];
            v.extend(alive.iter().filter(|&&j| j != i));
            return v;
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % alive.len();
        alive[start..].iter().chain(&alive[..start]).copied().collect()
    }

    fn stick(&self, key: &str, i: usize) {
        let mut s = self.sticky.lock().unwrap();
        if s.len() >= STICKY_MAX {
            s.retain(|_, (_, at)| at.elapsed() < STICKY_FOR);
            if s.len() >= STICKY_MAX {
                s.clear();
            }
        }
        s.insert(key.to_string(), (i, Instant::now()));
    }

    fn none_active(&self) -> io::Error {
        match self.chosen {
            Some(c) => {
                let s = self.members[c].state.lock().unwrap();
                io::Error::new(io::ErrorKind::NotConnected, format!("jumper {} mati: {}", s.name, s.reason))
            }
            None => io::Error::new(io::ErrorKind::NotConnected, "tidak ada jumper yang aktif"),
        }
    }

    /// A stream to `target` through a jumper; also says which one.
    pub async fn open_tcp(&self, target: &Addr) -> io::Result<(MuxStream, usize)> {
        let key = match target {
            Addr::Domain(h, _) => h.clone(),
            Addr::Socket(a) => a.ip().to_string(),
        };
        let mut last = None;
        for i in self.candidates(Some(&key)) {
            match self.members[i].tunnel.open_tcp(target).await {
                Ok(s) => {
                    self.used(i);
                    self.stick(&key, i);
                    return Ok((s, i));
                }
                Err(e) => {
                    self.failed(i, &e);
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| self.none_active()))
    }

    pub async fn open_udp(&self) -> io::Result<(UdpSession, usize)> {
        let mut last = None;
        for i in self.candidates(None) {
            match self.members[i].tunnel.open_udp().await {
                Ok(s) => {
                    self.used(i);
                    return Ok((s, i));
                }
                Err(e) => {
                    self.failed(i, &e);
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| self.none_active()))
    }

    pub fn any_active(&self) -> bool {
        *self.alive.borrow() > 0
    }

    /// Waits until a jumper is active; the error says why none is.
    pub async fn wait_active(&self) -> io::Result<()> {
        let mut rx = self.alive.subscribe();
        // The first round of checks decides; afterwards whatever comes first.
        let first_round = async {
            loop {
                if self.members.iter().all(|m| m.state.lock().unwrap().alive.is_some()) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let longest = if self.members.iter().any(Member::is_cloud) { CLOUD_CHECK_TIMEOUT } else { super::CHECK_TIMEOUT };
        let _ = tokio::time::timeout(longest + Duration::from_secs(1), first_round).await;
        if *rx.borrow_and_update() > 0 {
            return Ok(());
        }
        let why = self.why_none();
        tokio::select! {
            r = rx.wait_for(|n| *n > 0) => r.map(|_| ()).map_err(|_| io::Error::other("berhenti")),
            _ = tokio::time::sleep(CHECK_EVERY * 2) => Err(io::Error::new(io::ErrorKind::NotConnected, why)),
        }
    }

    fn why_none(&self) -> String {
        let reasons: Vec<String> = self
            .members
            .iter()
            .enumerate()
            .filter(|(i, _)| self.chosen.is_none_or(|c| c == *i))
            .map(|(_, m)| {
                let s = m.state.lock().unwrap();
                if s.reason.is_empty() { format!("{}: belum menjawab", s.name) } else { format!("{}: {}", s.name, s.reason) }
            })
            .collect();
        format!("tidak ada jumper yang aktif ({})", reasons.join("; "))
    }

    /// Resolves once no jumper (or not the chosen one) is active.
    pub async fn wait_lost(&self) {
        let mut rx = self.alive.subscribe();
        let _ = rx.wait_for(|n| *n == 0).await;
    }

    /// How to reach the jumpers (around the TUN while it is up).
    pub fn set_direct(&self, d: DirectNet) {
        for m in &self.members {
            m.tunnel.set_direct(d.clone());
        }
        *self.direct.lock().unwrap() = d;
        self.recheck.notify_one();
    }

    pub fn set_pinned(&self, pinned: bool) {
        for m in &self.members {
            m.tunnel.set_pinned(pinned);
        }
    }

    /// Jumper addresses known so far (kept out of the TUN).
    pub fn server_addrs(&self) -> Vec<SocketAddr> {
        let mut v = Vec::new();
        for m in &self.members {
            v.extend(m.tunnel.server_addrs());
            if let Ok(t) = Target::parse(&m.entry.addr)
                && let Ok(ip) = t.host.parse()
            {
                v.push(SocketAddr::new(ip, t.port));
            }
        }
        v.sort();
        v.dedup();
        v
    }

    pub async fn close(&self) {
        for m in &self.members {
            m.tunnel.close().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(n: usize, chosen: &str) -> Arc<Pool> {
        let entries: Vec<JumperEntry> = (1..=n).map(|i| JumperEntry { addr: format!("10.0.0.{i}"), ..Default::default() }).collect();
        Pool::new(&entries, chosen, Arc::default(), Arc::default(), None).unwrap()
    }

    fn set_alive(p: &Pool, i: usize, alive: bool) {
        p.members[i].state.lock().unwrap().alive = Some(alive);
        p.publish();
    }

    #[test]
    fn takes_turns_between_active_ones_and_keeps_a_destination() {
        let p = pool(3, "");
        assert!(p.candidates(None).is_empty());
        assert!(!p.any_active());
        for i in 0..3 {
            set_alive(&p, i, i != 1);
        }
        assert!(p.any_active());
        let firsts: Vec<usize> = (0..4).map(|_| p.candidates(None)[0]).collect();
        assert_eq!(firsts, [0, 2, 0, 2]);
        // Every candidate list holds all active ones (failover).
        assert_eq!(p.candidates(None).len(), 2);
        p.stick("bank.example", 2);
        for _ in 0..3 {
            assert_eq!(p.candidates(Some("bank.example"))[0], 2);
        }
        // Its jumper went off: another one takes it.
        set_alive(&p, 2, false);
        assert_eq!(p.candidates(Some("bank.example")), [0]);
    }

    #[test]
    fn one_chosen_jumper_only() {
        let p = pool(2, "10.0.0.2");
        set_alive(&p, 0, true);
        assert!(p.candidates(None).is_empty(), "the other one is not used");
        assert!(!p.any_active());
        set_alive(&p, 1, true);
        assert_eq!(p.candidates(None), [1]);
        assert!(p.any_active());
        assert!(p.out.lock().unwrap()[1].chosen);
    }

    #[test]
    fn bad_lists_are_refused() {
        assert!(Pool::new(&[], "", Arc::default(), Arc::default(), None).is_err());
        let e = [JumperEntry { addr: "10.0.0.1".into(), ..Default::default() }];
        assert!(Pool::new(&e, "10.9.9.9", Arc::default(), Arc::default(), None).is_err());
        let bad = [JumperEntry { addr: "ftp://x".into(), ..Default::default() }];
        assert!(Pool::new(&bad, "", Arc::default(), Arc::default(), None).is_err());
    }
}
