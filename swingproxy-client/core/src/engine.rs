//! Starts / stops everything and reports status. Used by both the GUI and the CLI.
//!
//! Fallback (like WARP): with `fallback_direct` on, the machine keeps using
//! the normal network whenever the VPN server cannot be reached, and switches
//! to the VPN as soon as it can.
//! * proxy mode: the local proxy connects directly while the tunnel is down;
//! * TUN mode: the TUN interface is only up while the tunnel is connected;
//!   if the tunnel drops and a quick reconnect fails, the TUN is taken down
//!   (routes and DNS restored) and brought back once the server answers.

use crate::config::{ClientConfig, Mode, RouteMode};
use crate::link::Endpoint;
use crate::direct::{DirectNet, PhysIface};
use crate::jumper::pool::{JumperStatus, Pool};
use crate::router::{Router, Upstream};
use crate::rules::Rules;
use crate::tunnel::{self, Tunnel};
use crate::monitor::Monitor;
use crate::tun_mode::{NetEvent, TunOptions};
use crate::{inbound, tun_mode};
use anyhow::{Context, Result, anyhow};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use swingproxy_protocol::Counters;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Time allowed for one connection attempt (TCP + TLS + WebSocket).
const FULL_ATTEMPT: Duration = Duration::from_secs(25);
/// With the TUN up and the tunnel down nothing works, so a reconnect gets
/// only this long before we fall back to the normal network.
const QUICK_RETRY: Duration = Duration::from_secs(6);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Phase {
    Stopped,
    Connecting,
    Connected,
    /// Connection lost, retrying. The text says why.
    Reconnecting(String),
    /// VPN not reachable: using the normal network, retrying in the background.
    Direct(String),
    Stopping,
    /// Stopped because of an error.
    Failed(String),
}

#[derive(Default)]
pub struct Status {
    phase: Mutex<Option<Phase>>,
    connected_since: Mutex<Option<Instant>>,
    pub counters: Arc<Counters>,
    /// Whether the live connection hides the server name from the network (ECH).
    pub ech: Arc<crate::tunnel::EchView>,
    /// Jumper mode: every jumper and whether it is active (live).
    pub jumpers: Arc<Mutex<Vec<JumperStatus>>>,
    /// Mix: the VPN is down and the jumpers carry the traffic.
    pub backup: std::sync::atomic::AtomicBool,
    /// Mix: destinations sent to jumpers because the VPN could not reach them.
    pub remembered: std::sync::atomic::AtomicUsize,
}

impl Status {
    pub fn phase(&self) -> Phase {
        self.phase.lock().unwrap().clone().unwrap_or(Phase::Stopped)
    }

    fn set(&self, p: Phase) {
        let mut since = self.connected_since.lock().unwrap();
        match &p {
            Phase::Connected => {
                if since.is_none() {
                    *since = Some(Instant::now());
                }
            }
            Phase::Reconnecting(_) => {}
            _ => *since = None,
        }
        *self.phase.lock().unwrap() = Some(p);
    }

    pub fn connected_for(&self) -> Option<Duration> {
        self.connected_since.lock().unwrap().map(|t| t.elapsed())
    }

    /// Shows a phase decided outside an engine (the app waiting for the service).
    pub fn show(&self, p: Phase) {
        self.set(p);
    }

    /// Shows the state of the engine that runs in the service.
    pub fn mirror(&self, s: &crate::service::Snapshot) {
        *self.phase.lock().unwrap() = Some(s.phase.clone());
        *self.connected_since.lock().unwrap() =
            s.connected_secs.and_then(|secs| Instant::now().checked_sub(Duration::from_secs(secs)));
        self.counters.tx.store(s.tx, std::sync::atomic::Ordering::Relaxed);
        self.counters.rx.store(s.rx, std::sync::atomic::Ordering::Relaxed);
        self.ech.set(s.ech);
        *self.jumpers.lock().unwrap() = s.jumpers.clone();
        self.backup.store(s.backup, std::sync::atomic::Ordering::Relaxed);
        self.remembered.store(s.remembered, std::sync::atomic::Ordering::Relaxed);
    }

    /// Mix: destinations sent to jumpers because the VPN could not reach them.
    pub fn remembered(&self) -> usize {
        self.remembered.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Mix: the VPN is down and the jumpers carry the traffic.
    pub fn on_backup(&self) -> bool {
        self.backup.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Jumper mode: the jumpers and which are active.
    pub fn jumpers(&self) -> Vec<JumperStatus> {
        self.jumpers.lock().unwrap().clone()
    }
}

pub struct Engine {
    rt: tokio::runtime::Handle,
    status: Arc<Status>,
    monitor: Arc<Monitor>,
    run: Option<(CancellationToken, JoinHandle<()>)>,
}

impl Engine {
    pub fn new(rt: tokio::runtime::Handle) -> Engine {
        Engine { rt, status: Arc::new(Status::default()), monitor: Monitor::new(), run: None }
    }

    pub fn status(&self) -> Arc<Status> {
        self.status.clone()
    }

    /// Which app goes where during the current (or last) session.
    pub fn monitor(&self) -> Arc<Monitor> {
        self.monitor.clone()
    }

    /// True while a session is running or still shutting down.
    pub fn is_busy(&self) -> bool {
        self.run.as_ref().is_some_and(|(_, h)| !h.is_finished())
    }

    pub fn start(&mut self, cfg: ClientConfig) {
        if self.is_busy() {
            return;
        }
        let stop = CancellationToken::new();
        let status = self.status.clone();
        status.set(Phase::Connecting);
        status.jumpers.lock().unwrap().clear();
        self.monitor.clear();
        let monitor = self.monitor.clone();
        let s2 = stop.clone();
        let handle = self.rt.spawn(async move {
            match run(cfg, status.clone(), monitor, s2).await {
                Ok(()) => status.set(Phase::Stopped),
                Err(e) => {
                    tracing::error!("{e:#}");
                    status.set(Phase::Failed(format!("{e:#}")));
                }
            }
        });
        self.run = Some((stop, handle));
    }

    pub fn stop(&mut self) {
        if let Some((stop, h)) = &self.run
            && !h.is_finished()
        {
            self.status.set(Phase::Stopping);
            stop.cancel();
        }
    }

    /// Stops and waits (up to `timeout`) so routes/DNS are restored before exit.
    pub fn shutdown(&mut self, timeout: Duration) {
        self.stop();
        if let Some((_, h)) = self.run.take() {
            let _ = self.rt.block_on(async { tokio::time::timeout(timeout, h).await });
        }
    }
}

struct TunHandle {
    stop: CancellationToken,
    task: JoinHandle<Result<()>>,
}

impl TunHandle {
    /// `jumper_node`: this PC is a jumper (private networks stay out of the VPN).
    fn start(socks: SocketAddr, up: &Upstream, router: &Arc<Router>, opts: TunOptions, phys: Option<PhysIface>, jumper_node: bool, parent: &CancellationToken) -> TunHandle {
        let ips = up.server_addrs().iter().map(|a| a.ip()).collect();
        let stop = parent.child_token();
        let on_event = net_event_handler(up.clone(), router.clone());
        let mut bypass = router.rules.bypass_ranges();
        if jumper_node {
            tracing::info!("PC ini jumper: jaringan privat (10.x, 172.16-31.x, 192.168.x, 100.64.x) tidak lewat VPN");
            bypass.extend(crate::jumper::PRIVATE_RANGES);
        }
        let task = tokio::spawn(tun_mode::run(socks, ips, bypass, opts, phys, on_event, stop.clone()));
        TunHandle { stop, task }
    }

    /// Stops the TUN and waits for routes and DNS to be restored.
    async fn shutdown(self) {
        self.stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(8), self.task).await;
    }
}

/// Reacts to the computer's network changing under the TUN: split tunnel and
/// the tunnel itself now leave through the new interface, and the tunnel
/// connection (bound to the old one, or dead after sleep) is replaced.
fn net_event_handler(up: Upstream, router: Arc<Router>) -> tun_mode::OnNetEvent {
    Arc::new(move |ev| {
        if let NetEvent::Changed(p) = ev {
            let direct = p.map(DirectNet::bound);
            up.set_direct(direct.clone().unwrap_or_default());
            router.set_direct(direct);
        }
        let up = up.clone();
        tokio::spawn(async move { up.close().await });
    })
}

/// Mix: keeps [`Status::on_backup`] and [`Status::remembered`] current.
async fn show_mix(mix: Arc<crate::jumper::mix::Mix>, status: Arc<Status>, stop: CancellationToken) {
    use std::sync::atomic::Ordering::Relaxed;
    loop {
        status.backup.store(mix.on_backup(), Relaxed);
        status.remembered.store(mix.remembered(), Relaxed);
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
    status.backup.store(false, Relaxed);
    status.remembered.store(0, Relaxed);
}

/// Resolves when the TUN task ends on its own (an error); never if there is no TUN.
async fn tun_exited(tun: &mut Option<TunHandle>) -> anyhow::Error {
    match tun.as_mut() {
        Some(t) => match (&mut t.task).await {
            Ok(Ok(())) => anyhow!("mode VPN berhenti tiba-tiba"),
            Ok(Err(e)) => e,
            Err(e) => anyhow!("mode VPN crash: {e}"),
        },
        None => std::future::pending().await,
    }
}

async fn run(cfg: ClientConfig, status: Arc<Status>, monitor: Arc<Monitor>, stop: CancellationToken) -> Result<()> {
    if cfg.mode == Mode::Tun {
        tun_mode::check_prerequisites()?;
    }
    let rules = Rules::parse(cfg.split_mode, &cfg.split_rules)
        .map_err(|errs| anyhow!("aturan split tunnel tidak valid:
{}", errs.join("
")))?;
    // Jumpers: other PCs running SwingPRO (all traffic, or as the VPN's backup).
    // Mix without jumpers is just the VPN.
    let jumpers_on = cfg.route == RouteMode::Jumper || (cfg.route == RouteMode::Mix && !cfg.jumpers.is_empty());
    let pool = if jumpers_on {
        // Jumper Cloud goes through the SwingPRO server: its own connection
        // there (counted separately: the jumper tunnels inside count the traffic).
        let server = if cfg.jumpers.iter().any(|j| j.cloud_id().is_some()) {
            let ep = Endpoint::parse(&cfg.link).context("Jumper Cloud perlu link server VPN yang valid")?;
            Some(Arc::new(Tunnel::new(ep, Arc::default(), Arc::default())))
        } else {
            None
        };
        let pool = Pool::new(&cfg.jumpers, &cfg.jumper_use, status.counters.clone(), status.jumpers.clone(), server)
            .map_err(|e| anyhow!("jumper: {e}"))?;
        monitor.set_jumpers(pool.names());
        tokio::spawn(pool.clone().run(stop.child_token()));
        Some(pool)
    } else {
        None
    };
    let tunnel = if cfg.route.uses_vpn() {
        let ep = Endpoint::parse(&cfg.link).context("link koneksi tidak valid")?;
        let tunnel = Arc::new(Tunnel::new(ep, status.counters.clone(), status.ech.clone()));
        // ECH that did not get through is tried again in the background.
        tokio::spawn(tunnel.clone().ech_upgrade_loop(stop.child_token()));
        Some(tunnel)
    } else {
        None
    };
    let up = match (tunnel, pool) {
        (Some(t), None) => Upstream::Vpn(t),
        (None, Some(p)) => {
            tracing::info!(jumpers = cfg.jumpers.len(), "mode jumper: lewat PC lain, bukan server VPN");
            Upstream::Jumper(p)
        }
        (Some(t), Some(p)) => {
            tracing::info!(jumpers = cfg.jumpers.len(), "mode mix: lewat VPN, jumper sebagai cadangan");
            tokio::spawn(crate::router::mix_vpn_loop(t.clone(), stop.child_token()));
            let mix = crate::jumper::mix::Mix::new(t, p);
            tokio::spawn(show_mix(mix.clone(), status.clone(), stop.child_token()));
            Upstream::Mix(mix)
        }
        (None, None) => unreachable!("every route mode uses the VPN or jumpers"),
    };

    // Without fallback the first connection must succeed (no silent direct traffic).
    if !cfg.fallback_direct {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            r = up.connect() => {
                r.context(match cfg.route {
                    RouteMode::Vpn => "gagal terhubung ke server",
                    RouteMode::Jumper => "gagal memakai jumper",
                    RouteMode::Mix => "VPN maupun jumper tidak bisa dipakai",
                })?;
            }
        }
    }

    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("tidak bisa membuka proxy lokal di {} (port sudah dipakai?)", cfg.listen))?;
    let local = listener.local_addr()?;
    tracing::info!("local proxy (SOCKS5 + HTTP) on {local}");
    // In TUN mode the engine itself falls back by taking the TUN down.
    if cfg.mode == Mode::Tun {
        crate::monitor::install_tun_hook();
    }
    // Full VPN without fake IP: DNS answered here with real addresses (dns.rs).
    let dns = (cfg.mode == Mode::Tun && !cfg.fake_ip).then(|| Arc::new(crate::dns::Resolver::new()));
    let router = Arc::new(Router::new(up.clone(), cfg.fallback_direct && cfg.mode == Mode::Proxy, rules, monitor).with_dns(dns));
    tokio::spawn(inbound::serve(listener, router.clone(), stop.child_token()));

    let mut tun: Option<TunHandle> = None;
    let result = supervise(&cfg, &up, &router, &status, &stop, local, &mut tun).await;
    if let Some(t) = tun.take() {
        t.shutdown().await;
    }
    stop.cancel();
    up.close().await;
    result
}

/// Keeps the tunnel connected, brings the TUN up/down and updates the status.
async fn supervise(
    cfg: &ClientConfig,
    up: &Upstream,
    router: &Arc<Router>,
    status: &Status,
    stop: &CancellationToken,
    local: SocketAddr,
    tun: &mut Option<TunHandle>,
) -> Result<()> {
    let fallback = cfg.fallback_direct;
    let mut backoff = Duration::from_secs(1);
    loop {
        let limit = if tun.is_some() && fallback { QUICK_RETRY } else { FULL_ATTEMPT };
        let attempt = tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            e = tun_exited(tun) => { *tun = None; return Err(e) }
            r = tokio::time::timeout(limit, up.connect()) => {
                r.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, if cfg.route == RouteMode::Jumper { "jumper tidak menjawab" } else { "server tidak menjawab" })))
            }
        };
        match attempt {
            Ok(()) => {
                backoff = Duration::from_secs(1);
                if cfg.mode == Mode::Tun && tun.is_none() {
                    // Remember the real network interface before the TUN takes over:
                    // split tunnel traffic leaves through it.
                    let iface = PhysIface::detect();
                    match &iface {
                        Some(i) => tracing::info!(interface = %i.name, "physical interface"),
                        None if !router.rules.is_empty() => {
                            tracing::warn!("physical interface not found: split tunnel rules will use the VPN")
                        }
                        None => {}
                    }
                    let direct = iface.clone().map(DirectNet::bound);
                    // The tunnel itself and DoH lookups (new ECH keys) must also leave around the TUN.
                    up.set_direct(direct.clone().unwrap_or_default());
                    router.set_direct(direct);
                    up.set_pinned(true);
                    let opts = TunOptions { ipv6: cfg.ipv6, block_dns_leak: cfg.block_dns_leak, fake_ip: cfg.fake_ip };
                    *tun = Some(TunHandle::start(local, up, router, opts, iface, cfg.jumper_node, stop));
                }
                status.set(Phase::Connected);
                tokio::select! {
                    _ = stop.cancelled() => return Ok(()),
                    e = tun_exited(tun) => { *tun = None; return Err(e) }
                    _ = up.lost() => {}
                }
                tracing::warn!("tunnel lost, reconnecting");
                status.set(Phase::Reconnecting(
                    match cfg.route {
                        RouteMode::Vpn => "koneksi ke server terputus, menyambung ulang…",
                        RouteMode::Jumper => "semua jumper mati, menunggu ada yang aktif…",
                        RouteMode::Mix => "VPN dan semua jumper tidak tersedia, menyambung ulang…",
                    }
                    .into(),
                ));
                // loop: retry immediately
            }
            Err(e) if tunnel::is_rejected(&e) => return Err(anyhow::Error::new(e)),
            Err(e) => {
                tracing::warn!("cannot connect: {e}");
                if fallback {
                    if let Some(t) = tun.take() {
                        tracing::info!("VPN unreachable: back to the normal network until it returns");
                        t.shutdown().await;
                        up.set_pinned(false);
                        router.set_direct(Some(DirectNet::plain()));
                        up.set_direct(DirectNet::plain());
                    }
                    status.set(Phase::Direct(e.to_string()));
                } else {
                    status.set(Phase::Reconnecting(e.to_string()));
                }
                tokio::select! {
                    _ = stop.cancelled() => return Ok(()),
                    e = tun_exited(tun) => { *tun = None; return Err(e) }
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(if fallback { Duration::from_secs(15) } else { Duration::from_secs(30) });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::{Inlet, MonitorQuery, Route};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// HTTP GET through the local SOCKS5 proxy; returns the bytes received.
    async fn get_via_socks(proxy: SocketAddr, host: &str) -> usize {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        let mut req = vec![5, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0, "SOCKS connect to {host} failed");
        s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut body = Vec::new();
        s.read_to_end(&mut body).await.unwrap();
        body.len()
    }

    /// Live: the monitor sees this test process, where it went, which way,
    /// and how much, while the proxy keeps working as before.
    /// `SWINGPRO_TEST_LINK=https://... cargo test -p swingproxy-core monitor_live -- --ignored`
    #[test]
    #[ignore = "needs SWINGPRO_TEST_LINK (a real server)"]
    fn monitor_live_proxy_mode() {
        let Ok(link) = std::env::var("SWINGPRO_TEST_LINK") else { return };
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let proxy = SocketAddr::from(([127, 0, 0, 1], port));
        let cfg = ClientConfig {
            link,
            mode: Mode::Proxy,
            listen: proxy.to_string(),
            fallback_direct: false,
            split_rules: vec!["example.org".into()],
            ..ClientConfig::default()
        };
        let t0 = std::time::Instant::now();
        let step = |what: &str| eprintln!("[{:>6.1} dtk] {what}", t0.elapsed().as_secs_f32());
        let mut engine = Engine::new(rt.handle().clone());
        engine.start(cfg);
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while engine.status().phase() != Phase::Connected {
            assert!(std::time::Instant::now() < until, "not connected: {:?}", engine.status().phase());
            std::thread::sleep(Duration::from_millis(100));
        }

        step("tersambung");
        let (via_vpn, direct) = rt.block_on(async { (get_via_socks(proxy, "example.com").await, get_via_socks(proxy, "example.org").await) });
        assert!(via_vpn > 100 && direct > 100);
        step("dua request HTTP selesai");
        std::thread::sleep(Duration::from_millis(400)); // app lookup runs in the background

        let me = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().into_owned();
        let v = engine.monitor().view(&MonitorQuery { app: Some(me.clone()) });
        let app = v.apps.iter().find(|a| a.name == me).unwrap_or_else(|| panic!("{me} not in {:?}", v.apps));
        assert_eq!(app.conns, 2);
        assert!(app.vpn > 100 && app.split > 100 && app.via_proxy == app.total(), "{app:?}");
        let d = v.detail.unwrap();
        assert!(d.path.ends_with(&me));
        let row = |dest: &str| d.dests.iter().find(|r| r.dest == dest).unwrap_or_else(|| panic!("{dest} missing: {:?}", d.dests)).clone();
        let (com, org) = (row("example.com:80"), row("example.org:80"));
        assert_eq!((com.route, com.inlet, com.down as usize), (Route::Vpn, Inlet::Proxy, via_vpn));
        assert_eq!((org.route, org.down as usize), (Route::Split, direct));
        assert!(com.up > 30 && com.active == 0 && com.idle_secs.is_some());

        step("monitor dicek");
        // "Cek status" goes the same way and reports what the server answered.
        let (https, refused) = rt.block_on(async {
            (crate::probe::check(proxy, "example.com:443").await, crate::probe::check(proxy, "127.0.0.1:9").await)
        });
        assert_eq!(https.verdict, crate::probe::Verdict::Ok, "{https:?}");
        assert!(https.summary.starts_with("HTTP "), "{https:?}");
        assert_eq!(refused.verdict, crate::probe::Verdict::Failed, "{refused:?}");
        step(&format!("cek status selesai ({} ms / {} ms)", https.millis, refused.millis));

        engine.shutdown(Duration::from_secs(5));
        step("engine berhenti");
    }

    /// Live: "cek status" of a bare IP (Google, as seen for QUIC traffic).
    #[test]
    #[ignore = "needs SWINGPRO_TEST_LINK (a real server)"]
    fn probe_live_ip() {
        let Ok(link) = std::env::var("SWINGPRO_TEST_LINK") else { return };
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let proxy = SocketAddr::from(([127, 0, 0, 1], port));
        let cfg = ClientConfig { link, mode: Mode::Proxy, listen: proxy.to_string(), fallback_direct: false, ..ClientConfig::default() };
        let mut engine = Engine::new(rt.handle().clone());
        engine.start(cfg);
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while engine.status().phase() != Phase::Connected {
            assert!(std::time::Instant::now() < until, "not connected");
            std::thread::sleep(Duration::from_millis(100));
        }
        // A real Google address (not looked up here: with SwingPRO's own VPN on,
        // this PC's DNS gives virtual 198.18.x.x addresses).
        let ip = rt.block_on(crate::probe::check(proxy, "142.251.12.102:443"));
        // Google answers a bare IP with a stand-in certificate: still reachable.
        assert_eq!(ip.verdict, crate::probe::Verdict::Ok, "{ip:?}");
        assert!(ip.summary.starts_with("server menjawab TLS"), "{ip:?}");
        // Cloudflare's certificate names its IP: the full HTTP check runs.
        let cf = rt.block_on(crate::probe::check(proxy, "1.1.1.1:443"));
        assert!(cf.summary.starts_with("HTTP "), "{cf:?}");
        // Nothing listens there: unreachable, never green.
        let dead = rt.block_on(crate::probe::check(proxy, "192.0.2.1:443"));
        assert_eq!(dead.verdict, crate::probe::Verdict::Failed, "{dead:?}");
        engine.shutdown(Duration::from_secs(5));
    }
}
