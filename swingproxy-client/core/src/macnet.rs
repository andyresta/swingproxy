//! macOS network plumbing for full VPN mode, the same design as `winnet.rs`
//! on Windows. Replaces tproxy-config there, which swapped the default route
//! and the service's DNS (also in the saved network preferences) and, when a
//! step failed, did not put them back: the Mac stayed offline.
//!
//! * Routes `0.0.0.0/1` + `128.0.0.0/1` into the utun. They are more specific
//!   than the default route, so they win without touching it, and macOS
//!   removes them with the utun, even after a crash or a forced kill.
//! * Bypass routes (VPN server, split tunnel ranges) via the physical
//!   gateway, moved when the network changes.
//! * DNS: the primary service's DNS in the dynamic store (`State:`, never the
//!   saved preferences) points at the TUN's virtual DNS. Put back on stop,
//!   and only if it is still ours (configd may have published newer values).
//! * What must be undone is written to /var/run (cleared at boot); a crash
//!   leaves it behind and the next start cleans up.
//!
//! IPv6 is not routed into the TUN (as before).

use std::net::{IpAddr, Ipv4Addr};

/// The utun's own address and its peer (tun2proxy sets them up).
pub const TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 33);
pub const TUN_PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// DNS server the system is pointed at while connected. A reserved
/// documentation address (RFC 5737), carried into the TUN by the /1 routes,
/// where tun2proxy answers every port 53 query (virtual DNS). Kept OUT of the
/// private ranges so it is not pushed off the VPN when this PC is a jumper
/// (`jumper::PRIVATE_RANGES`). Must match [`crate::dns::TUN_DNS`].
const TUN_DNS: &str = "192.0.2.53";
/// DNS server for the system while the loopback relay (dns_relay.rs) runs.
/// mDNSResponder asks a service's DNS through that service's interface
/// (en0), so 192.0.2.53 was asked on the real network and never answered;
/// loopback is reachable from any interface scope.
pub const RELAY_DNS: &str = "127.0.0.1";
static RELAY_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The relay on 127.0.0.1:53 is (not) running: DNS taken over from now on
/// points at it (or straight at the TUN).
pub fn set_relay(on: bool) {
    RELAY_ON.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub fn relay_on() -> bool {
    RELAY_ON.load(std::sync::atomic::Ordering::SeqCst)
}

/// The DNS server the system is pointed at while connected.
fn dns_server() -> &'static str {
    if relay_on() {
        RELAY_DNS
    } else {
        TUN_DNS
    }
}

fn tun_dns() -> String {
    TUN_DNS.to_string()
}
#[cfg(target_os = "macos")]
const STATE_FILE: &str = "/var/run/swingpro-netstate.toml";

// ------------------------------------------------------------ pure helpers

/// A route around the TUN through the physical gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct BypassRoute {
    dest: IpAddr,
    len: u8,
    gw: Ipv4Addr,
}

/// What a service's DNS looked like (the fields that matter for restoring).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct DnsConf {
    #[serde(default)]
    servers: Vec<String>,
    #[serde(default)]
    search: Vec<String>,
    #[serde(default)]
    domain: Option<String>,
}

impl DnsConf {
    fn is_ours(&self) -> bool {
        self.is_only(TUN_DNS) || (relay_on() && self.is_only(RELAY_DNS))
    }

    fn is_only(&self, server: &str) -> bool {
        self.servers.len() == 1 && self.servers[0] == server
    }
}

/// The DNS we took over: which service, and what to put back.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct DnsTaken {
    service: String,
    /// `State:` DNS (from DHCP).
    original: DnsConf,
    /// `Setup:` DNS, when the user typed DNS servers into System Settings:
    /// those win over `State:`, so they are pointed into the TUN as well.
    #[serde(default)]
    manual: Option<DnsConf>,
    /// The server we put in its place (relay or TUN). Records from 0.2.7
    /// and older have none: they used the TUN.
    #[serde(default = "tun_dns")]
    via: String,
}

impl DnsConf {
    /// Manual DNS that overrides DHCP's (only server addresses do).
    fn overrides(&self) -> bool {
        !self.servers.is_empty()
    }

    /// The same configuration, resolving through the TUN.
    fn via_tun(&self) -> DnsConf {
        DnsConf {
            servers: vec![dns_server().to_string()],
            ..self.clone()
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct State {
    #[serde(default)]
    routes: Vec<BypassRoute>,
    #[serde(default)]
    dns: Option<DnsTaken>,
}

/// `route` arguments for a bypass route (`gw` only when adding).
fn bypass_args(op: &str, dest: IpAddr, len: u8, gw: Option<Ipv4Addr>) -> Vec<String> {
    let mut v = vec![op.to_string()];
    if len == 32 {
        v.extend(["-host".to_string(), dest.to_string()]);
    } else {
        v.extend(["-net".to_string(), format!("{dest}/{len}")]);
    }
    if let Some(gw) = gw {
        v.push(gw.to_string());
    }
    v
}

/// Interface and gateway out of `route -n get default`.
fn parse_route_get(out: &str) -> Option<(String, Option<Ipv4Addr>)> {
    let mut gateway = None;
    let mut iface = None;
    for l in out.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("gateway:") {
            gateway = v.trim().parse().ok();
        } else if let Some(v) = l.strip_prefix("interface:") {
            iface = Some(v.trim().to_string());
        }
    }
    iface.map(|i| (i, gateway))
}

// ---------------------------------- leftovers of SwingPRO <= 0.2.5 (tproxy-config)

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefaultRoute {
    gateway: String,
    flags: String,
    netif: String,
}

impl DefaultRoute {
    /// `-ifscope` routes only serve sockets bound to that interface.
    fn scoped(&self) -> bool {
        self.flags.contains('I')
    }
    fn via_tun(&self) -> bool {
        self.netif.starts_with("utun")
    }
}

/// `default` rows of `netstat -rn -f inet`.
fn parse_defaults(netstat: &str) -> Vec<DefaultRoute> {
    netstat
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            if f.next()? != "default" {
                return None;
            }
            let gateway = f.next()?.to_string();
            let flags = f.next()?.to_string();
            let netif = f.next()?.to_string();
            Some(DefaultRoute {
                gateway,
                flags,
                netif,
            })
        })
        .collect()
}

/// The gateway to restore the default route to, or None if nothing is wrong
/// (or nothing is known to restore it to). tproxy-config replaced the default
/// route with one into its TUN; a failed restore left that (or no default
/// route at all, next to a scoped one on the real interface).
/// The network's own DNS servers, also while they point into the TUN:
/// manual (`Setup:`) wins over DHCP (`State:`), and what we recorded when
/// taking DNS over stands in for a value that is ours now.
fn pick_dns(setup: Option<DnsConf>, state: Option<DnsConf>, recorded: Option<&DnsTaken>) -> Vec<IpAddr> {
    let live = |c: Option<DnsConf>| c.filter(|c| c.overrides() && !c.is_ours());
    let conf = live(setup)
        .or_else(|| recorded.and_then(|d| d.manual.clone()))
        .or_else(|| live(state))
        .or_else(|| recorded.map(|d| d.original.clone()));
    conf.map(|c| c.servers.iter().filter_map(|s| s.parse().ok()).collect())
        .unwrap_or_default()
}

fn repair_target(routes: &[DefaultRoute], preferred: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    let tun_peer = TUN_PEER.to_string();
    let broken = routes
        .iter()
        .filter(|r| !r.scoped())
        .all(|r| r.via_tun() && r.gateway == tun_peer);
    if !broken {
        return None;
    }
    preferred.or_else(|| {
        routes
            .iter()
            .filter(|r| r.scoped() && !r.via_tun())
            .find_map(|r| r.gateway.parse::<Ipv4Addr>().ok())
    })
}

// ---------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
pub use imp::*;

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use crate::direct::PhysIface;
    use std::io;
    use std::process::Command;

    fn run(cmd: &str, args: &[&str]) -> io::Result<String> {
        let out = Command::new(cmd).args(args).output()?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            let err = String::from_utf8_lossy(if out.stderr.is_empty() {
                &out.stdout
            } else {
                &out.stderr
            })
            .trim()
            .to_string();
            Err(io::Error::other(format!("{cmd} {}: {err}", args.join(" "))))
        }
    }

    fn route(args: &[String]) -> io::Result<()> {
        let mut all: Vec<&str> = vec!["-n"];
        all.extend(args.iter().map(String::as_str));
        run("route", &all).map(drop)
    }

    fn flush_dns_cache() {
        let _ = run("dscacheutil", &["-flushcache"]);
        let _ = run("killall", &["-HUP", "mDNSResponder"]);
    }

    /// The real network's interface and gateway: the default route, which
    /// full VPN mode leaves alone (a probe would pick the TUN's /1 routes).
    /// None while the default route goes into a utun (another VPN, or one
    /// left by SwingPRO <= 0.2.5).
    pub fn default_route() -> Option<(String, Option<Ipv4Addr>)> {
        parse_route_get(&run("route", &["-n", "get", "default"]).ok()?)
            .filter(|(i, _)| !i.starts_with("utun"))
    }

    /// The utun tun2proxy created, found by its address.
    pub fn find_tun() -> Option<String> {
        netdev::get_interfaces()
            .into_iter()
            .find(|i| i.name.starts_with("utun") && i.ipv4.iter().any(|n| n.addr() == TUN_IP))
            .map(|i| i.name)
    }

    fn add_bypass(r: &BypassRoute) -> io::Result<()> {
        let add = bypass_args("add", r.dest, r.len, Some(r.gw));
        if route(&add).is_ok() {
            return Ok(());
        }
        // Left over from an earlier run: replace it.
        let _ = route(&bypass_args("delete", r.dest, r.len, None));
        route(&add)
    }

    fn del_bypass(r: &BypassRoute) {
        if let Err(e) = route(&bypass_args("delete", r.dest, r.len, None)) {
            tracing::debug!("{e}");
        }
    }

    // ------------------------------------------------ DNS (dynamic store)

    mod sc {
        use super::super::DnsConf;
        use system_configuration::core_foundation::array::CFArray;
        use system_configuration::core_foundation::base::{CFType, TCFType};
        use system_configuration::core_foundation::dictionary::CFDictionary;
        use system_configuration::core_foundation::propertylist::{
            CFPropertyList, CFPropertyListSubClass,
        };
        use system_configuration::core_foundation::string::CFString;
        use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

        fn store() -> Option<SCDynamicStore> {
            SCDynamicStoreBuilder::new("SwingPRO").build()
        }

        fn entry<T: CFPropertyListSubClass>(dict: &CFDictionary, key: &str) -> Option<T> {
            let key = CFString::new(key);
            let v = dict.find(key.as_CFTypeRef())?;
            if v.is_null() {
                return None;
            }
            unsafe { CFPropertyList::wrap_under_get_rule(*v) }.downcast::<T>()
        }

        fn strings(dict: &CFDictionary, key: &str) -> Vec<String> {
            let Some(arr) = entry::<CFArray>(dict, key) else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for item in arr.iter() {
                if item.is_null() {
                    continue;
                }
                if let Some(s) =
                    unsafe { CFPropertyList::wrap_under_get_rule(*item) }.downcast::<CFString>()
                {
                    out.push(s.to_string());
                }
            }
            out
        }

        /// DHCP's DNS, published by configd.
        pub const STATE: &str = "State:";
        /// DNS typed into System Settings; overrides `STATE`. Writing it in
        /// the dynamic store (not the preferences) is temporary: configd
        /// rebuilds it from the preferences on reboot or any settings change.
        pub const SETUP: &str = "Setup:";

        fn dns_key(prefix: &str, service: &str) -> CFString {
            format!("{prefix}/Network/Service/{service}/DNS")
                .as_str()
                .into()
        }

        /// The service the system routes and resolves through.
        pub fn primary_service() -> Option<String> {
            let plist = store()?.get("State:/Network/Global/IPv4")?;
            let dict = plist.downcast::<CFDictionary>()?;
            entry::<CFString>(&dict, "PrimaryService").map(|s| s.to_string())
        }

        pub fn get_dns(prefix: &str, service: &str) -> Option<DnsConf> {
            let plist = store()?.get(dns_key(prefix, service))?;
            let dict = plist.downcast::<CFDictionary>()?;
            Some(DnsConf {
                servers: strings(&dict, "ServerAddresses"),
                search: strings(&dict, "SearchDomains"),
                domain: entry::<CFString>(&dict, "DomainName").map(|s| s.to_string()),
            })
        }

        pub fn set_dns(prefix: &str, service: &str, conf: &DnsConf) -> bool {
            let Some(store) = store() else { return false };
            if conf == &DnsConf::default() {
                // There was no DNS entry before us.
                return store.remove(dns_key(prefix, service));
            }
            let array = |v: &[String]| {
                let items: Vec<CFString> = v.iter().map(|s| CFString::new(s)).collect();
                CFArray::from_CFTypes(&items).as_CFType()
            };
            let mut pairs: Vec<(CFString, CFType)> =
                vec![(CFString::new("ServerAddresses"), array(&conf.servers))];
            if !conf.search.is_empty() {
                pairs.push((CFString::new("SearchDomains"), array(&conf.search)));
            }
            if let Some(d) = &conf.domain {
                pairs.push((CFString::new("DomainName"), CFString::new(d).as_CFType()));
            }
            let dict = CFDictionary::from_CFType_pairs(&pairs);
            store.set::<CFString, CFDictionary>(dns_key(prefix, service), dict.to_untyped())
        }
    }

    /// Puts a service's DNS back, unless someone else changed it since.
    fn restore_dns(taken: &DnsTaken) {
        let mut ok = true;
        // What we put there, also when the relay is gone (crash cleanup).
        let ours = |c: &DnsConf| c.is_only(&taken.via) || c.is_ours();
        if sc::get_dns(sc::STATE, &taken.service).is_some_and(|c| ours(&c)) {
            ok &= sc::set_dns(sc::STATE, &taken.service, &taken.original);
        }
        if let Some(manual) = &taken.manual {
            if sc::get_dns(sc::SETUP, &taken.service).is_some_and(|c| ours(&c)) {
                ok &= sc::set_dns(sc::SETUP, &taken.service, manual);
            }
        }
        if !ok {
            tracing::warn!("DNS jaringan tidak bisa dikembalikan: matikan lalu nyalakan Wi-Fi");
        }
    }

    /// DNS servers of the real network (never the TUN's), for resolving
    /// split-tunnel names outside the VPN.
    pub fn physical_dns() -> Vec<IpAddr> {
        let Some(service) = sc::primary_service() else {
            return Vec::new();
        };
        let recorded = std::fs::read_to_string(STATE_FILE)
            .ok()
            .and_then(|t| toml::from_str::<State>(&t).ok())
            .and_then(|s| s.dns)
            .filter(|d| d.service == service);
        pick_dns(
            sc::get_dns(sc::SETUP, &service),
            sc::get_dns(sc::STATE, &service),
            recorded.as_ref(),
        )
    }

    // ------------------------------------------------ state file

    fn save_state(state: &State) {
        if state.routes.is_empty() && state.dns.is_none() {
            let _ = std::fs::remove_file(STATE_FILE);
            return;
        }
        if let Ok(text) = toml::to_string(state) {
            let _ = std::fs::write(STATE_FILE, text);
        }
    }

    /// Undoes what a run that did not end cleanly (crash, kill, power off
    /// while connected) left behind. Needs root; safe when not connected.
    pub fn cleanup_stale() {
        // SwingPRO <= 0.2.5 (tproxy-config) could leave the Mac without a
        // usable default route.
        repair_default_route(None);
        let Ok(text) = std::fs::read_to_string(STATE_FILE) else {
            return;
        };
        let state: State = toml::from_str(&text).unwrap_or_default();
        tracing::info!(
            routes = state.routes.len(),
            "membersihkan sisa pengaturan jaringan dari sesi sebelumnya"
        );
        for r in &state.routes {
            del_bypass(r);
        }
        if let Some(d) = &state.dns {
            restore_dns(d);
            flush_dns_cache();
        }
        let _ = std::fs::remove_file(STATE_FILE);
    }

    /// Puts the default route back on the real network if it is missing or
    /// still points into tproxy-config's TUN (from SwingPRO <= 0.2.5).
    pub fn repair_default_route(gateway: Option<Ipv4Addr>) {
        let Ok(out) = run("netstat", &["-rn", "-f", "inet"]) else {
            return;
        };
        let Some(gw) = repair_target(&parse_defaults(&out), gateway) else {
            return;
        };
        let gw = gw.to_string();
        let _ = route(&["delete".to_string(), "default".to_string()]);
        match route(&["add".to_string(), "default".to_string(), gw.clone()]) {
            Ok(()) => {
                tracing::warn!(gateway = %gw, "rute default jaringan dipulihkan (sisa versi lama)")
            }
            Err(e) => {
                tracing::warn!("gagal memulihkan rute default ({e}): matikan lalu nyalakan Wi-Fi")
            }
        }
    }

    // ------------------------------------------------ setup

    /// Everything SwingPRO changed in the network for one TUN session.
    pub struct NetSetup {
        tun: String,
        /// Destinations that must avoid the TUN.
        bypass: Vec<(IpAddr, u8)>,
        state: State,
    }

    impl NetSetup {
        /// Routes everything into `tun`, `bypass` around it via `phys`.
        pub fn apply(
            tun: &str,
            bypass: Vec<(IpAddr, u8)>,
            phys: Option<&PhysIface>,
        ) -> io::Result<NetSetup> {
            let mut me = NetSetup {
                tun: tun.to_string(),
                bypass,
                state: State::default(),
            };
            // Bypass routes first: the server must stay reachable once the TUN routes exist.
            me.route_bypass(phys);
            me.take_dns();
            for net in ["0.0.0.0/1", "128.0.0.0/1"] {
                route(&[
                    "add".into(),
                    "-inet".into(),
                    net.into(),
                    "-interface".into(),
                    me.tun.clone(),
                ])?;
            }
            Ok(me)
        }

        fn route_bypass(&mut self, phys: Option<&PhysIface>) {
            let Some(gw) = phys.and_then(|p| p.gateway) else {
                tracing::warn!(
                    "gateway jaringan fisik tidak ditemukan: rute pengecualian belum dipasang"
                );
                return;
            };
            for &(dest, len) in self.bypass.iter().filter(|(d, _)| d.is_ipv4()) {
                // On this network itself: its own route already avoids the TUN.
                if phys.is_some_and(|p| p.on_link(dest, len)) {
                    continue;
                }
                let r = BypassRoute { dest, len, gw };
                match add_bypass(&r) {
                    Ok(()) => self.state.routes.push(r),
                    Err(e) => tracing::warn!("{e}"),
                }
            }
            save_state(&self.state);
        }

        /// Points the primary service's DNS into the TUN, if it isn't already.
        /// Also called periodically: configd republishes DNS (DHCP renewal,
        /// another network), which would send queries around the VPN.
        fn take_dns(&mut self) {
            let Some(service) = sc::primary_service() else {
                tracing::warn!("layanan jaringan utama tidak ditemukan: DNS tidak lewat VPN");
                return;
            };
            let current = sc::get_dns(sc::STATE, &service).unwrap_or_default();
            let manual = sc::get_dns(sc::SETUP, &service).filter(DnsConf::overrides);
            let ours_now = current.is_ours() && manual.as_ref().is_none_or(DnsConf::is_ours);
            if ours_now
                && self
                    .state
                    .dns
                    .as_ref()
                    .is_some_and(|d| d.service == service)
            {
                return;
            }
            // Ours already but not on record (left by a crash): nothing to put back.
            let keep = |c: DnsConf| if c.is_ours() { DnsConf::default() } else { c };
            let (original, manual) = match self.state.dns.take() {
                // Same service, configd republished only part of it: keep
                // what we recorded for the part that is still ours.
                Some(old) if old.service == service => (
                    if current.is_ours() { old.original } else { current },
                    match manual {
                        Some(m) if m.is_ours() => old.manual,
                        m => m,
                    },
                ),
                old => {
                    if let Some(old) = old {
                        restore_dns(&old);
                    }
                    (keep(current), manual.map(keep).filter(DnsConf::overrides))
                }
            };
            let mut ok = sc::set_dns(sc::STATE, &service, &original.via_tun());
            if let Some(m) = &manual {
                ok &= sc::set_dns(sc::SETUP, &service, &m.via_tun());
                tracing::info!("DNS manual di pengaturan jaringan diarahkan ke VPN sementara");
            }
            self.state.dns = Some(DnsTaken {
                service,
                original,
                manual,
                via: dns_server().to_string(),
            });
            if ok {
                flush_dns_cache();
            } else {
                tracing::warn!("DNS sistem tidak bisa diarahkan ke VPN");
            }
            save_state(&self.state);
        }

        /// Keep DNS in the VPN (see `take_dns`). Cheap when nothing changed.
        pub fn refresh_dns(&mut self) {
            self.take_dns();
        }

        /// The physical network changed: move the bypass routes and DNS to it.
        pub fn network_changed(&mut self, phys: Option<&PhysIface>) {
            for r in std::mem::take(&mut self.state.routes) {
                del_bypass(&r);
            }
            self.route_bypass(phys);
            self.take_dns();
        }
    }

    impl Drop for NetSetup {
        fn drop(&mut self) {
            for r in &self.state.routes {
                del_bypass(r);
            }
            // Gone with the utun if it is already closed.
            for net in ["0.0.0.0/1", "128.0.0.0/1"] {
                let _ = route(&[
                    "delete".into(),
                    "-inet".into(),
                    net.into(),
                    "-interface".into(),
                    self.tun.clone(),
                ]);
            }
            if let Some(d) = self.state.dns.take() {
                restore_dns(&d);
                flush_dns_cache();
            }
            let _ = std::fs::remove_file(STATE_FILE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_get_default() {
        let out = "   route to: default
destination: default
       mask: default
    gateway: 172.20.10.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_route_get(out),
            Some(("en0".to_string(), Some(Ipv4Addr::new(172, 20, 10, 1))))
        );
        assert_eq!(
            parse_route_get("route: writing to routing socket: not in table"),
            None
        );
    }

    #[test]
    fn bypass_route_args() {
        let gw = Some(Ipv4Addr::new(192, 168, 1, 1));
        let host: IpAddr = "104.21.60.125".parse().unwrap();
        assert_eq!(
            bypass_args("add", host, 32, gw),
            ["add", "-host", "104.21.60.125", "192.168.1.1"]
        );
        let net: IpAddr = "10.20.0.0".parse().unwrap();
        assert_eq!(
            bypass_args("delete", net, 16, None),
            ["delete", "-net", "10.20.0.0/16"]
        );
    }

    #[test]
    fn dns_is_ours_only_when_it_is_exactly_the_tun() {
        assert!(
            DnsConf {
                servers: vec!["192.0.2.53".into()],
                ..Default::default()
            }
            .is_ours()
        );
        assert!(
            !DnsConf {
                servers: vec!["192.0.2.53".into(), "8.8.8.8".into()],
                ..Default::default()
            }
            .is_ours()
        );
        assert!(
            !DnsConf {
                servers: vec!["172.20.10.1".into()],
                ..Default::default()
            }
            .is_ours()
        );
        assert!(!DnsConf::default().is_ours());
    }

    #[test]
    fn physical_dns_never_the_tun() {
        let conf = |s: &str| DnsConf {
            servers: vec![s.into()],
            ..DnsConf::default()
        };
        let ip = |s: &str| vec![s.parse::<IpAddr>().unwrap()];
        let taken = DnsTaken {
            service: "S".into(),
            original: conf("192.168.1.1"),
            manual: Some(conf("10.175.4.4")),
            via: TUN_DNS.into(),
        };
        // Not connected: manual wins over DHCP.
        assert_eq!(pick_dns(Some(conf("10.175.4.4")), Some(conf("192.168.1.1")), None), ip("10.175.4.4"));
        assert_eq!(pick_dns(None, Some(conf("192.168.1.1")), None), ip("192.168.1.1"));
        // Connected: both point into the TUN, the record has the real ones.
        assert_eq!(pick_dns(Some(conf(TUN_DNS)), Some(conf(TUN_DNS)), Some(&taken)), ip("10.175.4.4"));
        let dhcp_only = DnsTaken { manual: None, ..taken.clone() };
        assert_eq!(pick_dns(None, Some(conf(TUN_DNS)), Some(&dhcp_only)), ip("192.168.1.1"));
        // DHCP renewed (not ours any more): the live value is newer.
        assert_eq!(pick_dns(None, Some(conf("192.168.1.254")), Some(&dhcp_only)), ip("192.168.1.254"));
        // Ours with no record (left by a crash): nothing rather than the TUN.
        assert!(pick_dns(None, Some(conf(TUN_DNS)), None).is_empty());
    }

    #[test]
    fn manual_dns_overrides_only_with_servers() {
        let manual = DnsConf {
            servers: vec!["10.175.4.4".into()],
            search: vec!["corp".into()],
            domain: None,
        };
        assert!(manual.overrides());
        let tun = manual.via_tun();
        assert!(tun.is_ours());
        assert_eq!(tun.search, manual.search);
        let search_only = DnsConf {
            search: vec!["corp".into()],
            ..DnsConf::default()
        };
        assert!(!search_only.overrides());
    }

    #[test]
    fn old_state_file_used_the_tun_dns() {
        // Written by 0.2.7 and older: no `via`.
        let text = "[dns]\nservice = \"S\"\n[dns.original]\nservers = [\"192.168.1.1\"]\n";
        let state: State = toml::from_str(text).unwrap();
        let dns = state.dns.unwrap();
        assert_eq!(dns.via, TUN_DNS);
        let left = DnsConf { servers: vec![TUN_DNS.into()], ..DnsConf::default() };
        assert!(left.is_only(&dns.via));
    }

    #[test]
    fn relay_address_is_ours_only_while_the_relay_runs() {
        // RELAY_ON stays false in tests: a user's own 127.0.0.1 is never taken for ours.
        let local = DnsConf { servers: vec![RELAY_DNS.into()], ..DnsConf::default() };
        assert!(!local.is_ours());
        assert!(local.is_only(RELAY_DNS));
    }

    #[test]
    fn state_file_round_trip() {
        let state = State {
            routes: vec![BypassRoute {
                dest: "104.21.60.125".parse().unwrap(),
                len: 32,
                gw: Ipv4Addr::new(172, 20, 10, 1),
            }],
            dns: Some(DnsTaken {
                service: "8D1A0B6E-0000-4C0F-9F1E-0123456789AB".into(),
                original: DnsConf {
                    servers: vec!["172.20.10.1".into()],
                    search: vec!["lan".into()],
                    domain: None,
                },
                manual: Some(DnsConf {
                    servers: vec!["10.175.4.4".into()],
                    ..DnsConf::default()
                }),
                via: RELAY_DNS.into(),
            }),
        };
        let text = toml::to_string(&state).unwrap();
        assert_eq!(toml::from_str::<State>(&text).unwrap(), state);
        assert_eq!(toml::from_str::<State>("").unwrap(), State::default());
        // State files from before manual DNS was handled still load.
        let old = "[dns]\nservice = \"X\"\n\n[dns.original]\nservers = [\"1.1.1.1\"]\n";
        assert_eq!(toml::from_str::<State>(old).unwrap().dns.unwrap().manual, None);
    }

    const ACTIVE: &str = "Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.0.0.1           UGScg               utun4
default            192.168.1.1        UGScIg                en0
10.0.0.1           10.0.0.33          UH                  utun4
104.21.60.125/32   192.168.1.1        UGSc                  en0
";
    const HEALTHY: &str = "Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
default            192.168.1.1        UGScIg                en0
default            link#22            UCSIg               utun3
";
    // After a failed tproxy-config restore the TUN (and its routes) are gone.
    const BROKEN: &str = "Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
104.21.60.125/32   192.168.1.1        UGSc                  en0
";

    #[test]
    fn parses_default_rows() {
        let r = parse_defaults(ACTIVE);
        assert_eq!(r.len(), 2);
        assert_eq!(
            r[0],
            DefaultRoute {
                gateway: "10.0.0.1".into(),
                flags: "UGScg".into(),
                netif: "utun4".into()
            }
        );
        assert!(r[1].scoped() && !r[1].via_tun());
    }

    #[test]
    fn healthy_network_is_left_alone() {
        // Another VPN's scoped utun route is not ours to touch.
        assert_eq!(repair_target(&parse_defaults(HEALTHY), None), None);
    }

    #[test]
    fn missing_default_goes_back_to_the_scoped_gateway() {
        let gw: Ipv4Addr = "192.168.1.1".parse().unwrap();
        assert_eq!(repair_target(&parse_defaults(BROKEN), None), Some(gw));
        let known: Ipv4Addr = "192.168.0.254".parse().unwrap();
        assert_eq!(
            repair_target(&parse_defaults(BROKEN), Some(known)),
            Some(known)
        );
    }

    #[test]
    fn leftover_default_into_dead_tun_is_replaced() {
        let gw: Ipv4Addr = "192.168.1.1".parse().unwrap();
        assert_eq!(repair_target(&parse_defaults(ACTIVE), None), Some(gw));
    }

    #[test]
    fn no_network_at_all_does_nothing() {
        assert_eq!(repair_target(&[], None), None);
    }
}
