//! Starts / stops everything and reports status. Used by both the GUI and the CLI.
//!
//! Fallback (like WARP): with `fallback_direct` on, the machine keeps using
//! the normal network whenever the VPN server cannot be reached, and switches
//! to the VPN as soon as it can.
//! * proxy mode: the local proxy connects directly while the tunnel is down;
//! * TUN mode: the TUN interface is only up while the tunnel is connected;
//!   if the tunnel drops and a quick reconnect fails, the TUN is taken down
//!   (routes and DNS restored) and brought back once the server answers.

use crate::config::{ClientConfig, Mode};
use crate::link::Endpoint;
use crate::direct::{DirectNet, PhysIface};
use crate::router::Router;
use crate::rules::Rules;
use crate::tunnel::{self, Tunnel};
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
    }
}

pub struct Engine {
    rt: tokio::runtime::Handle,
    status: Arc<Status>,
    run: Option<(CancellationToken, JoinHandle<()>)>,
}

impl Engine {
    pub fn new(rt: tokio::runtime::Handle) -> Engine {
        Engine { rt, status: Arc::new(Status::default()), run: None }
    }

    pub fn status(&self) -> Arc<Status> {
        self.status.clone()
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
        let s2 = stop.clone();
        let handle = self.rt.spawn(async move {
            match run(cfg, status.clone(), s2).await {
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
    fn start(socks: SocketAddr, tunnel: &Arc<Tunnel>, router: &Arc<Router>, opts: TunOptions, phys: Option<PhysIface>, parent: &CancellationToken) -> TunHandle {
        let ips = tunnel.server_addrs().iter().map(|a| a.ip()).collect();
        let stop = parent.child_token();
        let on_event = net_event_handler(tunnel.clone(), router.clone());
        let task = tokio::spawn(tun_mode::run(socks, ips, router.rules.bypass_ranges(), opts, phys, on_event, stop.clone()));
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
fn net_event_handler(tunnel: Arc<Tunnel>, router: Arc<Router>) -> tun_mode::OnNetEvent {
    Arc::new(move |ev| {
        if let NetEvent::Changed(p) = ev {
            let direct = p.map(DirectNet::bound);
            tunnel.set_direct(direct.clone().unwrap_or_default());
            router.set_direct(direct);
        }
        let tunnel = tunnel.clone();
        tokio::spawn(async move { tunnel.close().await });
    })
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

async fn run(cfg: ClientConfig, status: Arc<Status>, stop: CancellationToken) -> Result<()> {
    let ep = Endpoint::parse(&cfg.link).context("link koneksi tidak valid")?;
    if cfg.mode == Mode::Tun {
        tun_mode::check_prerequisites()?;
    }
    let rules = Rules::parse(cfg.split_mode, &cfg.split_rules)
        .map_err(|errs| anyhow!("aturan split tunnel tidak valid:
{}", errs.join("
")))?;
    let tunnel = Arc::new(Tunnel::new(ep, status.counters.clone(), status.ech.clone()));
    // ECH that did not get through is tried again in the background.
    tokio::spawn(tunnel.clone().ech_upgrade_loop(stop.child_token()));

    // Without fallback the first connection must succeed (no silent direct traffic).
    if !cfg.fallback_direct {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            r = tunnel.mux() => { r.context("gagal terhubung ke server")?; }
        }
    }

    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("tidak bisa membuka proxy lokal di {} (port sudah dipakai?)", cfg.listen))?;
    let local = listener.local_addr()?;
    tracing::info!("local proxy (SOCKS5 + HTTP) on {local}");
    // In TUN mode the engine itself falls back by taking the TUN down.
    let router = Arc::new(Router::new(tunnel.clone(), cfg.fallback_direct && cfg.mode == Mode::Proxy, rules));
    tokio::spawn(inbound::serve(listener, router.clone(), stop.child_token()));

    let mut tun: Option<TunHandle> = None;
    let result = supervise(&cfg, &tunnel, &router, &status, &stop, local, &mut tun).await;
    if let Some(t) = tun.take() {
        t.shutdown().await;
    }
    stop.cancel();
    tunnel.close().await;
    result
}

/// Keeps the tunnel connected, brings the TUN up/down and updates the status.
async fn supervise(
    cfg: &ClientConfig,
    tunnel: &Arc<Tunnel>,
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
            r = tokio::time::timeout(limit, tunnel.mux()) => {
                r.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "server tidak menjawab")))
            }
        };
        match attempt {
            Ok(m) => {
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
                    tunnel.set_direct(direct.clone().unwrap_or_default());
                    router.set_direct(direct);
                    tunnel.set_pinned(true);
                    let opts = TunOptions { ipv6: cfg.ipv6, block_dns_leak: cfg.block_dns_leak };
                    *tun = Some(TunHandle::start(local, tunnel, router, opts, iface, stop));
                }
                status.set(Phase::Connected);
                tokio::select! {
                    _ = stop.cancelled() => return Ok(()),
                    e = tun_exited(tun) => { *tun = None; return Err(e) }
                    _ = m.closed() => {}
                }
                tracing::warn!("tunnel lost, reconnecting");
                status.set(Phase::Reconnecting("koneksi ke server terputus, menyambung ulang…".into()));
                // loop: retry immediately
            }
            Err(e) if tunnel::is_rejected(&e) => return Err(anyhow::Error::new(e)),
            Err(e) => {
                tracing::warn!("cannot connect: {e}");
                if fallback {
                    if let Some(t) = tun.take() {
                        tracing::info!("VPN unreachable: back to the normal network until it returns");
                        t.shutdown().await;
                        tunnel.set_pinned(false);
                        router.set_direct(Some(DirectNet::plain()));
                        tunnel.set_direct(DirectNet::plain());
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
