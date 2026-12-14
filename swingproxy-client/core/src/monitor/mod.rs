//! Connection monitor: which app reaches which destination, how much data,
//! and which way (VPN, split tunnel, fallback; through the TUN or the local
//! proxy). Kept in memory only, for the current session; nothing is written
//! to disk or sent anywhere.
//!
//! Built to stay off the data path: bytes are counted with relaxed atomics,
//! the shared table is only locked when a connection opens or closes, and
//! finding the app behind a connection (Windows) happens on its own thread,
//! in batches, after the connection is already running.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Instant;
use swingproxy_protocol::Addr;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(windows)]
mod win;

/// Shown when the app behind a connection cannot be found.
pub const UNKNOWN_APP: &str = "Tidak diketahui";

/// Which way a connection leaves this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Through the tunnel (the VPN server).
    Vpn,
    /// Directly, because a split tunnel rule says so.
    Split,
    /// Directly, because the tunnel was down (proxy mode fallback).
    Fallback,
    /// Through another PC running SwingPRO (index in [`MonitorView::jumpers`]).
    Jumper(u16),
}

/// How the connection reached SwingPRO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Inlet {
    /// Captured by the TUN (full VPN mode).
    Tun,
    /// The app talked to the local proxy (SOCKS5 / HTTP) itself.
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

// ------------------------------------------------------ tun2proxy hook

/// tun2proxy's socket towards our proxy -> (UDP?, the app's own socket).
static TUN_PEERS: LazyLock<Mutex<HashMap<SocketAddr, (bool, SocketAddr)>>> = LazyLock::new(Default::default);
/// Entries are taken as soon as the proxy reads the request; what is left
/// comes from sessions that died first, so the map is simply emptied then.
const TUN_PEERS_MAX: usize = 8192;

fn on_tun_session(udp: bool, proxy_side: SocketAddr, app: SocketAddr) {
    let mut m = TUN_PEERS.lock().unwrap();
    if m.len() >= TUN_PEERS_MAX {
        m.clear();
    }
    m.insert(proxy_side, (udp, app));
}

/// Lets tun2proxy tell us the app socket behind each of its connections
/// (once per process; harmless to call again).
pub fn install_tun_hook() {
    tun2proxy::set_session_hook(on_tun_session);
}

// ------------------------------------------------------------- monitor

/// The socket of the app, as the OS knows it (what identifies the app).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppSock {
    pub addr: SocketAddr,
    pub udp: bool,
}

/// Where a proxy connection came from.
#[derive(Debug, Clone, Copy)]
pub struct Source {
    sock: AppSock,
    inlet: Inlet,
}

/// The program behind connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    /// Group name, e.g. `chrome.exe` or `svchost.exe · Windows Update`.
    pub name: String,
    /// Full path of the program (may be empty).
    pub path: String,
}

#[derive(Default)]
pub struct Counters {
    /// Sent by the app.
    pub up: AtomicU64,
    /// Received by the app.
    pub down: AtomicU64,
}

// `sock` and `tries` are for the app lookup (Windows only for now).
#[cfg_attr(not(windows), allow(dead_code))]
struct Live {
    sock: AppSock,
    app: Option<Arc<App>>,
    dest: String,
    proto: Proto,
    route: Route,
    inlet: Inlet,
    c: Arc<Counters>,
    /// Closed before its app was known: folded in once it is.
    closed: bool,
    tries: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    app: String,
    dest: String,
    proto: Proto,
    route: Route,
    inlet: Inlet,
}

#[derive(Debug, Clone, Copy, Default)]
struct Agg {
    up: u64,
    down: u64,
    conns: u64,
    last: Option<Instant>,
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    live: HashMap<u64, Live>,
    closed: HashMap<Key, Agg>,
    paths: HashMap<String, String>,
    /// Ids waiting for their app to be found.
    pending: Vec<u64>,
    /// The lookup thread runs (or must not: tests).
    resolver: bool,
    /// This OS can tell which app owns a socket.
    find_apps: bool,
    since: Option<Instant>,
    /// Names of the jumpers of this session ([`Route::Jumper`] indexes).
    jumpers: Vec<String>,
}

/// Destinations kept per session (closed ones; the oldest go first).
const MAX_CLOSED: usize = 20_000;
/// Destinations sent in an app's details.
const MAX_DEST_ROWS: usize = 500;
/// Lookups of an app before giving up on it.
const MAX_TRIES: u8 = 3;

pub struct Monitor {
    inner: Mutex<Inner>,
    wake: Condvar,
}

/// A connection being watched: count its bytes, drop it when it ends.
pub struct Tracked {
    mon: Arc<Monitor>,
    id: u64,
    c: Arc<Counters>,
}

impl Tracked {
    pub fn up(&self, n: usize) {
        self.c.up.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn down(&self, n: usize) {
        self.c.down.fetch_add(n as u64, Ordering::Relaxed);
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.mon.close(self.id);
    }
}

impl Monitor {
    pub fn new() -> Arc<Monitor> {
        let inner = Inner { find_apps: cfg!(windows), ..Inner::default() };
        Arc::new(Monitor { inner: Mutex::new(inner), wake: Condvar::new() })
    }

    /// Forgets everything (a new session starts).
    pub fn clear(&self) {
        let mut i = self.inner.lock().unwrap();
        i.closed.clear();
        i.paths.clear();
        i.since = Some(Instant::now());
        i.jumpers.clear();
    }

    /// Names of the jumpers in use (in list order).
    pub fn set_jumpers(&self, names: Vec<String>) {
        self.inner.lock().unwrap().jumpers = names;
    }

    /// Who is behind the proxy connection from `peer`. Call once per proxy
    /// connection, before anything can fail, so the TUN entry is consumed.
    pub fn source(&self, peer: SocketAddr) -> Source {
        match TUN_PEERS.lock().unwrap().remove(&peer) {
            Some((udp, app)) => Source { sock: AppSock { addr: app, udp }, inlet: Inlet::Tun },
            None => Source { sock: AppSock { addr: peer, udp: false }, inlet: Inlet::Proxy },
        }
    }

    /// Starts watching a connection to `dest`.
    pub fn open(self: &Arc<Self>, src: &Source, dest: &Addr, proto: Proto, route: Route) -> Tracked {
        let c = Arc::new(Counters::default());
        let mut i = self.inner.lock().unwrap();
        let app = if i.find_apps { None } else { Some(unknown_app()) };
        let live = Live { sock: src.sock, app, dest: dest.to_string(), proto, route, inlet: src.inlet, c: c.clone(), closed: false, tries: 0 };
        let id = i.next_id;
        i.next_id += 1;
        if i.since.is_none() {
            i.since = Some(Instant::now());
        }
        let needs_app = live.app.is_none();
        i.live.insert(id, live);
        if needs_app {
            i.pending.push(id);
            if !i.resolver {
                i.resolver = true;
                spawn_resolver(Arc::downgrade(self));
            }
            self.wake.notify_one();
        }
        drop(i);
        Tracked { mon: self.clone(), id, c }
    }

    fn close(&self, id: u64) {
        let mut i = self.inner.lock().unwrap();
        let Some(l) = i.live.get_mut(&id) else { return };
        if l.app.is_none() {
            l.closed = true; // the resolver folds it in
            return;
        }
        if let Some(l) = i.live.remove(&id) {
            i.fold(l);
        }
    }

    /// Everything per app, and the destinations of `q.app` if asked.
    pub fn view(&self, q: &MonitorQuery) -> MonitorView {
        let i = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut apps: HashMap<&str, AppRow> = HashMap::new();
        let mut dests: HashMap<(&str, Proto, Route, Inlet), DestRow> = HashMap::new();
        let want = q.app.as_deref();
        // Closed destinations and live connections alike: (app, dest, ..., bytes, open now).
        let closed = i.closed.iter().map(|(k, a)| (k.app.as_str(), k.dest.as_str(), k.proto, k.route, k.inlet, *a, false));
        let live = i.live.values().filter_map(|l| {
            let app = l.app.as_ref()?; // not shown until its app is found (moments)
            let a = Agg { up: l.c.up.load(Ordering::Relaxed), down: l.c.down.load(Ordering::Relaxed), conns: 1, last: Some(now) };
            Some((app.name.as_str(), l.dest.as_str(), l.proto, l.route, l.inlet, a, !l.closed))
        });
        for (app, dest, proto, route, inlet, a, active) in closed.chain(live) {
            let row = apps.entry(app).or_insert_with(|| AppRow { name: app.to_string(), ..AppRow::default() });
            row.add(a, route, inlet, active);
            if want != Some(app) {
                continue;
            }
            let d = dests.entry((dest, proto, route, inlet)).or_insert_with(|| DestRow {
                dest: dest.to_string(),
                proto,
                route,
                inlet,
                up: 0,
                down: 0,
                active: 0,
                conns: 0,
                idle_secs: None,
            });
            d.up += a.up;
            d.down += a.down;
            d.conns += a.conns;
            if active {
                d.active += 1;
                d.idle_secs = None;
            } else if d.active == 0 {
                let idle = a.last.map(|t| now.saturating_duration_since(t).as_secs());
                d.idle_secs = match (d.idle_secs, idle) {
                    (Some(x), Some(y)) => Some(x.min(y)),
                    (x, y) => x.or(y),
                };
            }
        }
        let mut apps: Vec<AppRow> = apps.into_values().collect();
        apps.sort_by(|a, b| b.total().cmp(&a.total()).then_with(|| a.name.cmp(&b.name)));
        let detail = want.map(|name| {
            let mut rows: Vec<DestRow> = dests.into_values().collect();
            rows.sort_by(|a, b| (b.up + b.down).cmp(&(a.up + a.down)).then_with(|| a.dest.cmp(&b.dest)));
            let total = rows.len();
            rows.truncate(MAX_DEST_ROWS);
            AppDetail { name: name.to_string(), path: i.paths.get(name).cloned().unwrap_or_default(), dests: rows, total_dests: total }
        });
        MonitorView { since_secs: i.since.map(|t| now.saturating_duration_since(t).as_secs()), apps, detail, jumpers: i.jumpers.clone() }
    }
}

impl Inner {
    fn fold(&mut self, l: Live) {
        let app = l.app.unwrap_or_else(unknown_app);
        if !app.path.is_empty() && !self.paths.contains_key(&app.name) {
            self.paths.insert(app.name.clone(), app.path.clone());
        }
        let key = Key { app: app.name.clone(), dest: l.dest, proto: l.proto, route: l.route, inlet: l.inlet };
        let a = self.closed.entry(key).or_default();
        a.up += l.c.up.load(Ordering::Relaxed);
        a.down += l.c.down.load(Ordering::Relaxed);
        a.conns += 1;
        a.last = Some(Instant::now());
        if self.closed.len() > MAX_CLOSED {
            self.trim();
        }
    }

    /// Drops the destinations idle the longest (a tenth of the table).
    fn trim(&mut self) {
        let mut by_age: Vec<(Option<Instant>, Key)> = self.closed.iter().map(|(k, a)| (a.last, k.clone())).collect();
        by_age.sort_by_key(|(t, _)| *t);
        for (_, k) in by_age.into_iter().take(MAX_CLOSED / 10) {
            self.closed.remove(&k);
        }
    }

    /// Applies lookups: `found[i]` is the app of `ids[i]`, if found.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn apply(&mut self, ids: &[u64], found: Vec<Option<App>>) {
        for (&id, app) in ids.iter().zip(found) {
            let Some(l) = self.live.get_mut(&id) else { continue };
            match app {
                Some(a) => l.app = Some(Arc::new(a)),
                None => {
                    l.tries += 1;
                    // An app that already closed its socket will not show up later.
                    if l.tries >= MAX_TRIES || l.closed {
                        l.app = Some(unknown_app());
                    } else {
                        self.pending.push(id);
                        continue;
                    }
                }
            }
            if l.closed
                && let Some(l) = self.live.remove(&id)
            {
                self.fold(l);
            }
        }
    }
}

fn unknown_app() -> Arc<App> {
    static UNKNOWN: LazyLock<Arc<App>> = LazyLock::new(|| Arc::new(App { name: UNKNOWN_APP.into(), path: String::new() }));
    UNKNOWN.clone()
}

/// Finds apps in batches, on its own thread, while the monitor exists.
fn spawn_resolver(mon: Weak<Monitor>) {
    let r = std::thread::Builder::new().name("swingpro-monitor".into()).spawn(move || resolver(mon));
    if r.is_err() {
        tracing::debug!("connection monitor: no app lookup thread");
    }
}

#[cfg(not(windows))]
fn resolver(_mon: Weak<Monitor>) {}

#[cfg(windows)]
fn resolver(mon: Weak<Monitor>) {
    let mut procs = win::Procs::default();
    loop {
        let Some(m) = mon.upgrade() else { return };
        let ids = {
            let i = m.inner.lock().unwrap();
            let (i, _) = m.wake.wait_timeout_while(i, std::time::Duration::from_secs(5), |i| i.pending.is_empty()).unwrap();
            if i.pending.is_empty() {
                continue; // let go of the monitor now and then, so it can be dropped
            }
            drop(i);
            // A burst of new connections (a web page) becomes one lookup.
            std::thread::sleep(std::time::Duration::from_millis(40));
            let mut i = m.inner.lock().unwrap();
            std::mem::take(&mut i.pending)
        };
        let socks: Vec<Option<AppSock>> = {
            let i = m.inner.lock().unwrap();
            ids.iter().map(|id| i.live.get(id).map(|l| l.sock)).collect()
        };
        let found = procs.lookup(&socks);
        m.inner.lock().unwrap().apply(&ids, found);
        // Retries wait a little: the OS may not list a brand new socket yet.
        if !m.inner.lock().unwrap().pending.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
}

// ---------------------------------------------------------------- view

/// What the app asks for.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MonitorQuery {
    /// Also the destinations of this app (its group name).
    pub app: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MonitorView {
    /// Seconds since the session (and so the counting) began.
    pub since_secs: Option<u64>,
    /// Biggest first.
    pub apps: Vec<AppRow>,
    pub detail: Option<AppDetail>,
    /// Names for [`Route::Jumper`].
    #[serde(default)]
    pub jumpers: Vec<String>,
}

impl MonitorView {
    /// Name of the jumper behind a [`Route::Jumper`].
    pub fn jumper_name(&self, i: u16) -> &str {
        self.jumpers.get(i as usize).map(String::as_str).unwrap_or("?")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AppRow {
    pub name: String,
    pub up: u64,
    pub down: u64,
    /// Connections open now.
    pub active: u32,
    /// Connections since the session began.
    pub conns: u64,
    /// Bytes by way out: VPN, split tunnel, fallback.
    pub vpn: u64,
    pub split: u64,
    pub fallback: u64,
    /// Through jumpers (other PCs running SwingPRO).
    #[serde(default)]
    pub jumper: u64,
    /// Bytes that came in through the local proxy (the rest through the TUN).
    pub via_proxy: u64,
}

impl AppRow {
    pub fn total(&self) -> u64 {
        self.up + self.down
    }

    fn add(&mut self, a: Agg, route: Route, inlet: Inlet, active: bool) {
        let bytes = a.up + a.down;
        self.up += a.up;
        self.down += a.down;
        self.conns += a.conns;
        if active {
            self.active += 1;
        }
        match route {
            Route::Vpn => self.vpn += bytes,
            Route::Split => self.split += bytes,
            Route::Fallback => self.fallback += bytes,
            Route::Jumper(_) => self.jumper += bytes,
        }
        if inlet == Inlet::Proxy {
            self.via_proxy += bytes;
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AppDetail {
    pub name: String,
    pub path: String,
    /// Biggest first (at most [`MAX_DEST_ROWS`]).
    pub dests: Vec<DestRow>,
    /// Destinations in all (also those not sent).
    pub total_dests: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DestRow {
    /// `host:port` or `ip:port`, as the app asked for it.
    pub dest: String,
    pub proto: Proto,
    pub route: Route,
    pub inlet: Inlet,
    pub up: u64,
    pub down: u64,
    pub active: u32,
    pub conns: u64,
    /// Seconds since last used; `None` while open.
    pub idle_secs: Option<u64>,
}

// ------------------------------------------------------- byte counting

/// The app's side of a proxied connection, counting what passes.
pub struct Counted<'a, S> {
    inner: &'a mut S,
    t: &'a Tracked,
}

impl<'a, S> Counted<'a, S> {
    pub fn new(inner: &'a mut S, t: &'a Tracked) -> Self {
        Counted { inner, t }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut *me.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = r {
            me.t.up(buf.filled().len() - before);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<'_, S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        let r = Pin::new(&mut *me.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = r {
            me.t.down(n);
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A monitor whose apps the test sets itself (no lookup thread).
    fn monitor() -> Arc<Monitor> {
        let m = Monitor::new();
        let mut i = m.inner.lock().unwrap();
        i.find_apps = true;
        i.resolver = true;
        drop(i);
        m
    }

    fn src(port: u16) -> Source {
        Source { sock: AppSock { addr: SocketAddr::from(([127, 0, 0, 1], port)), udp: false }, inlet: Inlet::Proxy }
    }

    /// Sets the app of every pending connection, as the resolver would.
    fn resolve_all(m: &Monitor, name: &str) {
        let mut i = m.inner.lock().unwrap();
        let ids = std::mem::take(&mut i.pending);
        let found = ids.iter().map(|_| Some(App { name: name.into(), path: format!("C:\\{name}") })).collect();
        i.apply(&ids, found);
    }

    #[test]
    fn groups_per_app_biggest_first_and_keeps_closed_bytes() {
        let m = monitor();
        let a = m.open(&src(1), &Addr::Domain("a.example".into(), 443), Proto::Tcp, Route::Vpn);
        a.down(1000);
        resolve_all(&m, "small.exe");
        let b = m.open(&src(2), &Addr::Domain("b.example".into(), 443), Proto::Tcp, Route::Split);
        b.down(5000);
        b.up(10);
        resolve_all(&m, "big.exe");
        // Connections still waiting for their app are not shown yet.
        let _c = m.open(&src(3), &Addr::Domain("c.example".into(), 443), Proto::Tcp, Route::Vpn);

        let v = m.view(&MonitorQuery::default());
        let names: Vec<&str> = v.apps.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["big.exe", "small.exe"]);
        assert_eq!((v.apps[0].split, v.apps[0].active), (5010, 1));

        drop(b);
        let v = m.view(&MonitorQuery { app: Some("big.exe".into()) });
        assert_eq!((v.apps[0].total(), v.apps[0].active, v.apps[0].conns), (5010, 0, 1));
        let d = v.detail.unwrap();
        assert_eq!(d.path, "C:\\big.exe");
        assert_eq!(d.dests.len(), 1);
        assert_eq!((d.dests[0].dest.as_str(), d.dests[0].route, d.dests[0].active), ("b.example:443", Route::Split, 0));
        assert!(d.dests[0].idle_secs.is_some());
    }

    #[test]
    fn closed_before_its_app_is_known_still_counts() {
        let m = monitor();
        let t = m.open(&src(1), &Addr::Domain("x.example".into(), 80), Proto::Tcp, Route::Vpn);
        t.up(7);
        drop(t);
        assert!(m.view(&MonitorQuery::default()).apps.is_empty());
        // The app is gone with its socket: it counts as unknown.
        let mut i = m.inner.lock().unwrap();
        let ids = std::mem::take(&mut i.pending);
        i.apply(&ids, vec![None]);
        drop(i);
        let v = m.view(&MonitorQuery::default());
        assert_eq!((v.apps[0].name.as_str(), v.apps[0].up), (UNKNOWN_APP, 7));
        assert!(m.inner.lock().unwrap().live.is_empty());
    }

    #[test]
    fn same_destination_merges_in_details() {
        let m = monitor();
        for _ in 0..3 {
            let t = m.open(&src(1), &Addr::Domain("cdn.example".into(), 443), Proto::Tcp, Route::Vpn);
            t.down(100);
            resolve_all(&m, "app.exe");
        }
        let v = m.view(&MonitorQuery { app: Some("app.exe".into()) });
        let d = &v.detail.unwrap().dests[0];
        assert_eq!((d.down, d.conns, d.active), (300, 3, 0)); // each closed at the end of its turn
    }

    #[test]
    fn tun_sessions_are_recognised_once() {
        let proxy_side = SocketAddr::from(([127, 0, 0, 1], 50001));
        let app = SocketAddr::from(([10, 0, 0, 33], 61000));
        on_tun_session(true, proxy_side, app);
        let m = monitor();
        let s = m.source(proxy_side);
        assert_eq!((s.inlet, s.sock), (Inlet::Tun, AppSock { addr: app, udp: true }));
        // Consumed: the same port later is a plain proxy client.
        assert_eq!(m.source(proxy_side).inlet, Inlet::Proxy);
    }

    #[tokio::test]
    async fn counts_both_directions_without_changing_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let m = monitor();
        let t = m.open(&src(1), &Addr::Domain("x".into(), 1), Proto::Tcp, Route::Vpn);
        let (mut app, mut ours) = tokio::io::duplex(64);
        let mut counted = Counted::new(&mut ours, &t);
        app.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        counted.read_exact(&mut buf).await.unwrap();
        counted.write_all(b"world!").await.unwrap();
        let mut back = [0u8; 6];
        app.read_exact(&mut back).await.unwrap();
        assert_eq!((&buf, &back), (b"hello", b"world!"));
        assert_eq!((t.c.up.load(Ordering::Relaxed), t.c.down.load(Ordering::Relaxed)), (5, 6));
    }
}
