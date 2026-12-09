//! macOS: keep the Mac online around the full VPN mode.
//!
//! tproxy-config swaps the default route for one into the TUN and puts it
//! back when the TUN stops, but it gives up half way (before restoring the
//! default route) if deleting any bypass route fails. The Mac is then left
//! without a default route ("Network is unreachable") until macOS repairs it,
//! which also made the next connect slow. So after the TUN stops, and on
//! start-up for whatever a crash left behind, check and repair it ourselves.

use std::net::Ipv4Addr;

/// Gateway tproxy-config gives the TUN.
const TUN_GATEWAY: &str = "10.0.0.1";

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
    fn into_tun(&self) -> bool {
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
            Some(DefaultRoute { gateway, flags, netif })
        })
        .collect()
}

/// The gateway to restore the default route to, or None if nothing is wrong
/// (or nothing is known to restore it to). Only call this while our TUN is
/// not running: then a default route into a TUN, or none at all next to a
/// scoped one on a real interface, is what a failed restore leaves behind.
fn repair_target(routes: &[DefaultRoute], preferred: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    let broken = routes
        .iter()
        .filter(|r| !r.scoped())
        .all(|r| r.into_tun() && r.gateway == TUN_GATEWAY);
    if !broken {
        return None;
    }
    preferred.or_else(|| {
        routes
            .iter()
            .filter(|r| r.scoped() && !r.into_tun())
            .find_map(|r| r.gateway.parse::<Ipv4Addr>().ok())
    })
}

#[cfg(target_os = "macos")]
fn route(args: &[&str]) -> bool {
    match std::process::Command::new("route").arg("-n").args(args).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            tracing::debug!("route {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
            false
        }
        Err(e) => {
            tracing::debug!("route {}: {e}", args.join(" "));
            false
        }
    }
}

/// Puts the default route back on the real network if it is missing or
/// still points into a TUN that is gone. `gateway`: the router the Mac used
/// before the TUN started, if known.
#[cfg(target_os = "macos")]
pub fn repair_default_route(gateway: Option<Ipv4Addr>) {
    let out = match std::process::Command::new("netstat").args(["-rn", "-f", "inet"]).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(e) => {
            tracing::debug!("netstat: {e}");
            return;
        }
    };
    let Some(gw) = repair_target(&parse_defaults(&out), gateway) else { return };
    let gw = gw.to_string();
    route(&["delete", "default"]);
    if route(&["add", "default", &gw]) {
        tracing::warn!(gateway = %gw, "rute default jaringan dipulihkan (sisa mode VPN)");
    } else {
        tracing::warn!(gateway = %gw, "gagal memulihkan rute default: matikan lalu nyalakan Wi-Fi");
    }
}

/// After the TUN stopped: remove bypass routes tproxy-config may have left
/// and make sure the Mac has its default route back.
#[cfg(target_os = "macos")]
pub fn after_tun(gateway: Option<Ipv4Addr>, bypass: &[(std::net::IpAddr, u8)]) {
    for (ip, len) in bypass.iter().filter(|(ip, _)| ip.is_ipv4()) {
        route(&["delete", &format!("{ip}/{len}")]);
    }
    repair_default_route(gateway);
}

#[cfg(test)]
mod tests {
    use super::*;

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
    // After a failed restore the TUN (and its routes) are gone.
    const BROKEN: &str = "Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
104.21.60.125/32   192.168.1.1        UGSc                  en0
";

    #[test]
    fn parses_default_rows() {
        let r = parse_defaults(ACTIVE);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], DefaultRoute { gateway: "10.0.0.1".into(), flags: "UGScg".into(), netif: "utun4".into() });
        assert!(r[1].scoped() && !r[1].into_tun());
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
        assert_eq!(repair_target(&parse_defaults(BROKEN), Some(known)), Some(known));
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
