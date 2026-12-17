//! Full VPN mode: a TUN interface captures all traffic of the machine and
//! hands it to the local SOCKS5 proxy (via tun2proxy), which sends it through
//! the tunnel. DNS is answered locally with "fake" addresses so that host
//! names are resolved by the server, never by the local network.
//!
//! Routes and DNS: on Windows (`winnet.rs`: IPv6 captured, DNS leaks blocked)
//! and macOS (`macnet.rs`) SwingPRO sets them up itself, with /1 routes that
//! never touch the default route (crash-safe); on Linux tproxy-config does.
//! While the TUN is up the physical network is watched: another Wi-Fi, a cable
//! or waking from sleep moves the bypass routes and reconnects the tunnel.

use crate::direct::PhysIface;
use anyhow::{Result, bail};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio_util::sync::CancellationToken;

/// Name of the network interface we create (Windows / Linux).
pub const TUN_NAME: &str = "SwingPRO";

/// How often the physical network is checked while the TUN is up.
const WATCH_EVERY: Duration = Duration::from_secs(2);
/// The network counts as gone only after this many checks in a row without it.
/// One failed check proves nothing (macOS: looking it up runs `route`, which
/// can fail on a busy machine), and reacting drops every connection.
#[cfg(any(windows, target_os = "macos", test))]
const GONE_AFTER: u32 = 2;
/// A longer gap between two checks means the computer was asleep.
const SLEEP_GAP: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy)]
pub struct TunOptions {
    /// Let IPv6 through the tunnel (off: IPv6 is still captured, so it is blocked, not leaked).
    pub ipv6: bool,
    /// Windows: block DNS outside the VPN.
    pub block_dns_leak: bool,
    /// DNS answered with temporary 198.18.x.x addresses (tun2proxy's virtual
    /// DNS). Off: every query goes to the local proxy as DNS over TCP and
    /// `dns.rs` answers it with real addresses looked up through the tunnel.
    pub fake_ip: bool,
}

/// Something happened to the computer's own network while the TUN was up.
#[derive(Debug, Clone)]
pub enum NetEvent {
    /// Other network (or none): the tunnel must reconnect over it.
    Changed(Option<PhysIface>),
    /// The computer woke from sleep: the tunnel connection is probably dead.
    Resumed,
}

/// Decides when the physical network really changed.
#[cfg(any(windows, target_os = "macos", test))]
struct NetWatch<K> {
    last: Option<K>,
    missing: u32,
}

#[cfg(any(windows, target_os = "macos", test))]
impl<K: PartialEq> NetWatch<K> {
    fn new(last: Option<K>) -> Self {
        NetWatch { last, missing: 0 }
    }

    /// Takes the result of one check; true: the network is another one (at
    /// once) or gone (after [`GONE_AFTER`] checks).
    fn changed(&mut self, now: Option<K>) -> bool {
        self.missing = if now.is_none() { self.missing.saturating_add(1) } else { 0 };
        if now == self.last || (now.is_none() && self.missing < GONE_AFTER) {
            return false;
        }
        self.last = now;
        true
    }
}

pub type OnNetEvent = Arc<dyn Fn(NetEvent) + Send + Sync>;

#[cfg(windows)]
pub fn wintun_dll_path() -> Option<std::path::PathBuf> {
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidates = [exe_dir.join("wintun.dll"), std::env::current_dir().ok()?.join("wintun.dll")];
    candidates.into_iter().find(|p| p.is_file())
}

pub fn check_prerequisites() -> Result<()> {
    if !crate::privilege::is_elevated() {
        bail!("{}", crate::privilege::elevation_hint());
    }
    #[cfg(windows)]
    if wintun_dll_path().is_none() {
        bail!("wintun.dll tidak ditemukan. Letakkan wintun.dll (dari wintun.net, versi amd64/arm64 sesuai PC) di folder yang sama dengan aplikasi.");
    }
    Ok(())
}

/// Removes network settings left behind by a SwingPRO that crashed or was
/// killed. Needs administrator rights; does nothing otherwise.
pub fn cleanup_stale() {
    #[cfg(windows)]
    if crate::privilege::is_elevated() {
        crate::winnet::cleanup_stale();
    }
    #[cfg(target_os = "macos")]
    if crate::privilege::is_elevated() {
        crate::macnet::cleanup_stale();
    }
}

/// `ip/len` with the host bits cleared (the OS refuses routes with them set).
fn network(ip: IpAddr, len: u8) -> (IpAddr, u8) {
    match ip {
        IpAddr::V4(v4) => {
            let len = len.min(32);
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            (IpAddr::from((u32::from(v4) & mask).to_be_bytes()), len)
        }
        IpAddr::V6(v6) => {
            let len = len.min(128);
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
            (IpAddr::from((u128::from(v6) & mask).to_be_bytes()), len)
        }
    }
}

/// Runs until `stop` is cancelled, then restores routes and DNS.
/// `extra_bypass`: ranges (split tunnel rules) routed around the TUN by the OS.
/// `phys`: the physical interface when the TUN starts.
pub async fn run(
    socks: SocketAddr,
    server_ips: Vec<IpAddr>,
    extra_bypass: Vec<(IpAddr, u8)>,
    opts: TunOptions,
    phys: Option<PhysIface>,
    on_event: OnNetEvent,
    stop: CancellationToken,
) -> Result<()> {
    let mut args = tun2proxy::Args::default();
    args.proxy = tun2proxy::ProxyParameters::try_from(format!("socks5://{socks}").as_str())
        .map_err(|e| anyhow::anyhow!("proxy url: {e}"))?;
    if opts.fake_ip {
        args.dns = tun2proxy::ArgDns::Virtual;
    } else {
        args.dns = tun2proxy::ArgDns::OverTcp;
        // DNS queries to the TUN's DNS address are sent here; on Linux the
        // system DNS is set to it (it stays public there).
        #[cfg(any(windows, target_os = "macos"))]
        {
            args.dns_addr = IpAddr::V4(crate::dns::TUN_DNS);
        }
    }
    args.ipv6_enabled = opts.ipv6;
    // The tunnel's own connection must keep using the real network.
    let bypass: Vec<(IpAddr, u8)> = server_ips
        .into_iter()
        .map(|ip| (ip, if ip.is_ipv4() { 32 } else { 128 }))
        .chain(extra_bypass)
        .map(|(ip, len)| network(ip, len))
        .collect();
    #[cfg(any(windows, target_os = "linux"))]
    {
        args.tun = Some(TUN_NAME.to_string());
    }
    args.max_sessions = 4096;
    args.tcp_timeout = 600;
    args.udp_timeout = 30;

    // Windows / macOS: routes and DNS are ours (winnet / macnet). Linux: tproxy-config.
    #[cfg(windows)]
    {
        args.setup = false;
        crate::winnet::cleanup_stale();
    }
    #[cfg(target_os = "macos")]
    {
        args.setup = false;
        let _ = tokio::task::spawn_blocking(crate::macnet::cleanup_stale).await;
    }
    #[cfg(target_os = "linux")]
    {
        args.setup = true;
        // On this network itself: its own route already avoids the TUN.
        for &(ip, len) in bypass.iter().filter(|(ip, len)| !phys.as_ref().is_some_and(|p| p.on_link(*ip, *len))) {
            match tproxy_config::IpCidr::new(ip, len) {
                Ok(c) => args.bypass.push(c),
                Err(e) => tracing::warn!("skipping bypass range {ip}/{len}: {e}"),
            }
        }
    }

    tracing::info!("starting full VPN (TUN) mode");
    // macOS utun puts a 4-byte header before every packet. Without telling
    // tun2proxy, each packet is parsed with the header as IP and dropped:
    // connected, but nothing ever gets through (0 B up and down).
    let packet_information = cfg!(target_os = "macos");
    let mut task = tokio::spawn(tun2proxy::general_run_async(args, tun2proxy::DEFAULT_MTU, packet_information, stop.clone()));

    #[cfg(windows)]
    let mut net = {
        // Wait for the TUN interface to exist, then route into it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let (index, luid) = loop {
            if let Some(found) = crate::winnet::iface_by_alias(TUN_NAME) {
                break found;
            }
            if task.is_finished() || tokio::time::Instant::now() > deadline {
                stop.cancel();
                return Err(finish(task.await).err().unwrap_or_else(|| anyhow::anyhow!("antarmuka VPN (TUN) tidak muncul")));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        // The interface may need a moment before it accepts routes (longer the
        // first time after an install, while the adapter driver warms up), so
        // retry for a generous window rather than a fixed number of tries.
        let setup_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            match crate::winnet::NetSetup::apply(index, luid, bypass.clone(), phys.as_ref(), opts.block_dns_leak) {
                Ok(n) => break n,
                Err(e) if !task.is_finished() && tokio::time::Instant::now() < setup_deadline => {
                    tracing::debug!("TUN belum siap: {e}");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(e) => {
                    stop.cancel();
                    let _ = task.await;
                    return Err(anyhow::Error::new(e).context("tidak bisa mengatur rute VPN"));
                }
            }
        }
    };
    // macOS: DNS relay on 127.0.0.1:53 (dns_relay.rs), stopped after DNS is put back.
    #[cfg(target_os = "macos")]
    let relay_stop = stop.child_token();
    #[cfg(target_os = "macos")]
    let net = {
        // Wait for the utun to exist, then route into it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let tun = loop {
            if let Some(found) = crate::macnet::find_tun() {
                break found;
            }
            if task.is_finished() || tokio::time::Instant::now() > deadline {
                stop.cancel();
                return Err(finish(task.await).err().unwrap_or_else(|| anyhow::anyhow!("antarmuka VPN (TUN) tidak muncul")));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        // Before DNS is taken over: the system is pointed at the relay only if it runs.
        crate::macnet::set_relay(crate::dns_relay::start(relay_stop.clone()).await.is_some());
        let (b, p) = (bypass.clone(), phys.clone());
        match tokio::task::spawn_blocking(move || crate::macnet::NetSetup::apply(&tun, b, p.as_ref())).await {
            Ok(Ok(n)) => Arc::new(std::sync::Mutex::new(n)),
            r => {
                stop.cancel();
                let _ = task.await;
                let e = match r {
                    Ok(Err(e)) => anyhow::Error::new(e),
                    Err(e) => anyhow::anyhow!("{e}"),
                    Ok(Ok(_)) => unreachable!(),
                };
                return Err(e.context("tidak bisa mengatur rute VPN"));
            }
        }
    };
    #[cfg(target_os = "linux")]
    let _ = &bypass;

    #[cfg(any(windows, target_os = "macos"))]
    let mut watch = NetWatch::new(phys.as_ref().map(PhysIface::key));
    let mut tick = tokio::time::interval(WATCH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut wall = SystemTime::now();
    let result = loop {
        tokio::select! {
            r = &mut task => break finish(r),
            _ = tick.tick() => {}
        }
        let now = SystemTime::now();
        let gap = now.duration_since(wall).unwrap_or_default();
        wall = now;
        // Windows and macOS can tell the physical interface apart while the TUN is up.
        #[cfg(any(windows, target_os = "macos"))]
        {
            // macOS republishes DNS (DHCP renewal...): keep it pointed into the VPN.
            #[cfg(target_os = "macos")]
            let p = {
                let n = net.clone();
                tokio::task::spawn_blocking(move || {
                    n.lock().unwrap_or_else(|e| e.into_inner()).refresh_dns();
                    PhysIface::detect()
                })
                .await
                .unwrap_or(None)
            };
            #[cfg(windows)]
            let p = tokio::task::spawn_blocking(PhysIface::detect).await.unwrap_or(None);
            if watch.changed(p.as_ref().map(PhysIface::key)) {
                match &p {
                    Some(p) => tracing::info!(interface = %p.name, ip = ?p.ipv4, gateway = ?p.gateway, "jaringan berubah"),
                    None => tracing::warn!("jaringan fisik hilang"),
                }
                #[cfg(windows)]
                net.network_changed(p.as_ref());
                #[cfg(target_os = "macos")]
                {
                    let (n, p) = (net.clone(), p.clone());
                    let _ = tokio::task::spawn_blocking(move || n.lock().unwrap_or_else(|e| e.into_inner()).network_changed(p.as_ref())).await;
                }
                on_event(NetEvent::Changed(p));
                continue;
            }
        }
        if gap > SLEEP_GAP {
            tracing::info!(secs = gap.as_secs(), "komputer baru bangun dari sleep");
            on_event(NetEvent::Resumed);
        }
    };
    #[cfg(windows)]
    drop(net);
    // Last reference: routes and DNS are put back here.
    #[cfg(target_os = "macos")]
    {
        let _ = tokio::task::spawn_blocking(move || drop(net)).await;
        // DNS points at the network again: the relay can go.
        relay_stop.cancel();
        crate::macnet::set_relay(false);
    }
    result?;
    tracing::info!("TUN mode stopped, network settings restored");
    Ok(())
}

fn finish(r: Result<std::io::Result<usize>, tokio::task::JoinError>) -> Result<()> {
    match r {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context("TUN mode failed")),
        Err(e) => Err(anyhow::anyhow!("TUN mode crash: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_failed_check_is_not_a_lost_network() {
        let mut w = NetWatch::new(Some("wifi"));
        assert!(!w.changed(Some("wifi")));
        assert!(!w.changed(None), "one failed check");
        assert!(!w.changed(Some("wifi")), "back: nothing happened");
        assert!(!w.changed(None), "counting starts over");
        assert!(w.changed(None), "really gone");
        assert!(!w.changed(None), "told only once");
        assert!(w.changed(Some("wifi")), "back after a real loss");
        assert!(w.changed(Some("hotspot")), "another network: at once");
        assert!(!w.changed(None));
        assert!(w.changed(Some("wifi")), "changed while a check failed");
    }

    #[test]
    fn host_bits_cleared() {
        assert_eq!(network("10.175.4.4".parse().unwrap(), 16), ("10.175.0.0".parse().unwrap(), 16));
        assert_eq!(network("104.21.60.125".parse().unwrap(), 32), ("104.21.60.125".parse().unwrap(), 32));
        assert_eq!(network("2001:db8::1".parse().unwrap(), 32), ("2001:db8::".parse().unwrap(), 32));
        assert_eq!(network("1.2.3.4".parse().unwrap(), 0), ("0.0.0.0".parse().unwrap(), 0));
    }
}
