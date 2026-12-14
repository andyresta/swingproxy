//! Split tunnel rules: which destinations skip the VPN.
//!
//! One rule per entry:
//!
//! | rule                | matches                                                |
//! |---------------------|--------------------------------------------------------|
//! | `example.com`       | example.com and every subdomain (www.example.com, …)   |
//! | `*.example.com`     | only subdomains of example.com                         |
//! | `*bank*`, `cdn?.x.id` | glob on the whole host name (`*` any, `?` one char)  |
//! | `1.2.3.4`, `::1`    | that single address                                    |
//! | `10.0.0.0/8`        | CIDR range (IPv4 or IPv6)                              |
//! | `192.168.*`         | glob on the address text (`192.168.*` = 192.168.0.0/16) |
//!
//! Matching ignores case; `#` starts a comment.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use swingproxy_protocol::Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SplitMode {
    /// Listed destinations use the normal network, everything else the VPN.
    #[default]
    Exclude,
    /// Only listed destinations use the VPN, everything else the normal network.
    Include,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    /// address + prefix length
    Cidr(IpAddr, u8),
    IpGlob(String),
    /// matches the name and all its subdomains
    Domain(String),
    DomainGlob(String),
}

#[derive(Debug, Clone, Default)]
pub struct Rules {
    mode: SplitMode,
    rules: Vec<Rule>,
}

/// `*` = any run of characters (also dots), `?` = exactly one character.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix as u32) };
            u128::from(a) & mask == u128::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V4(_)) => a.to_ipv4_mapped().is_some_and(|v4| in_cidr(IpAddr::V4(v4), net, prefix)),
        _ => false,
    }
}

/// Clears host bits: 10.1.2.3/8 → 10.0.0.0/8.
fn network(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            IpAddr::V4((u32::from(v) & mask).into())
        }
        IpAddr::V6(v) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            IpAddr::V6((u128::from(v) & mask).into())
        }
    }
}

/// `192.168.*` / `10.*.*.*` → CIDR, when the wildcards are whole trailing octets.
fn ipv4_glob_to_cidr(g: &str) -> Option<(IpAddr, u8)> {
    let parts: Vec<&str> = g.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let fixed: Vec<&str> = parts.iter().take_while(|p| **p != "*").copied().collect();
    if parts[fixed.len()..].iter().any(|p| *p != "*") || fixed.len() == parts.len() {
        return None;
    }
    let mut o = [0u8; 4];
    for (i, p) in fixed.iter().enumerate() {
        o[i] = p.parse().ok()?;
    }
    Some((IpAddr::from(o), (fixed.len() * 8) as u8))
}

fn parse_rule(raw: &str) -> Result<Option<Rule>, String> {
    let s = raw.split('#').next().unwrap_or("").trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() {
        return Ok(None);
    }
    if let Some((ip, len)) = s.split_once('/') {
        let ip: IpAddr = ip.parse().map_err(|_| format!("'{raw}': alamat CIDR tidak valid"))?;
        let len: u8 = len.parse().map_err(|_| format!("'{raw}': panjang prefix tidak valid"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if len > max {
            return Err(format!("'{raw}': prefix maksimal /{max}"));
        }
        return Ok(Some(Rule::Cidr(network(ip, len), len)));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        let len = if ip.is_ipv4() { 32 } else { 128 };
        return Ok(Some(Rule::Cidr(ip, len)));
    }
    let has_wild = s.contains('*') || s.contains('?');
    let ipv4ish = s.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '*' || c == '?');
    let ipv6ish = s.contains(':') && s.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '*' || c == '?');
    if has_wild && (ipv4ish || ipv6ish) {
        if let Some((ip, len)) = ipv4ish.then(|| ipv4_glob_to_cidr(&s)).flatten() {
            return Ok(Some(Rule::Cidr(ip, len)));
        }
        return Ok(Some(Rule::IpGlob(s)));
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*' | '?')) {
        return Err(format!("'{raw}': bukan domain atau IP yang valid"));
    }
    Ok(Some(if has_wild { Rule::DomainGlob(s) } else { Rule::Domain(s) }))
}

impl Rules {
    /// Parses every entry; returns all problems at once.
    pub fn parse(mode: SplitMode, entries: &[String]) -> Result<Rules, Vec<String>> {
        let mut rules = Vec::new();
        let mut errors = Vec::new();
        for e in entries.iter().flat_map(|e| e.split([',', '\n', ';'])) {
            match parse_rule(e) {
                Ok(Some(r)) => rules.push(r),
                Ok(None) => {}
                Err(msg) => errors.push(msg),
            }
        }
        if errors.is_empty() { Ok(Rules { mode, rules }) } else { Err(errors) }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn mode(&self) -> SplitMode {
        self.mode
    }

    fn matches_ip(&self, ip: IpAddr) -> bool {
        let text = ip.to_string();
        self.rules.iter().any(|r| match r {
            Rule::Cidr(net, len) => in_cidr(ip, *net, *len),
            Rule::IpGlob(g) => glob_match(g, &text),
            _ => false,
        })
    }

    fn matches_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.matches_ip(ip);
        }
        self.rules.iter().any(|r| match r {
            Rule::Domain(d) => host == *d || (host.len() > d.len() && host.ends_with(d.as_str()) && host.as_bytes()[host.len() - d.len() - 1] == b'.'),
            Rule::DomainGlob(g) => glob_match(g, &host),
            _ => false,
        })
    }

    pub fn matches(&self, a: &Addr) -> bool {
        match a {
            Addr::Socket(s) => self.matches_ip(s.ip()),
            Addr::Domain(h, _) => self.matches_host(h),
        }
    }

    /// Whether traffic to `a` should skip the VPN.
    pub fn go_direct(&self, a: &Addr) -> bool {
        self.go_direct_named(a, None)
    }

    /// [`Rules::go_direct`] for an address that is also known by a name (the
    /// one it was looked up for): a rule matching either of them counts.
    pub fn go_direct_named(&self, a: &Addr, name: Option<&Addr>) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let m = self.matches(a) || name.is_some_and(|n| self.matches(n));
        match self.mode {
            SplitMode::Exclude => m,
            SplitMode::Include => !m,
        }
    }

    /// Exclude-mode ranges that can be routed around the TUN by the OS itself.
    pub fn bypass_ranges(&self) -> Vec<(IpAddr, u8)> {
        if self.mode != SplitMode::Exclude {
            return Vec::new();
        }
        self.rules
            .iter()
            .filter_map(|r| match r {
                Rule::Cidr(ip, len) => Some((*ip, *len)),
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(h: &str) -> Addr {
        Addr::Domain(h.into(), 443)
    }
    fn ip(s: &str) -> Addr {
        Addr::Socket(std::net::SocketAddr::new(s.parse().unwrap(), 443))
    }
    fn rules(mode: SplitMode, list: &[&str]) -> Rules {
        Rules::parse(mode, &list.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn glob() {
        assert!(glob_match("*.example.com", "a.b.example.com"));
        assert!(!glob_match("*.example.com", "example.com"));
        assert!(glob_match("*bank*", "klikbca-bank.co.id"));
        assert!(glob_match("cdn?.x.id", "cdn1.x.id"));
        assert!(!glob_match("cdn?.x.id", "cdn12.x.id"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn domains() {
        let r = rules(SplitMode::Exclude, &["Example.com", "*.bank.co.id", "*klik*"]);
        assert!(r.go_direct(&d("example.com")));
        assert!(r.go_direct(&d("WWW.example.com.")));
        assert!(!r.go_direct(&d("notexample.com")));
        assert!(r.go_direct(&d("ib.bank.co.id")));
        assert!(!r.go_direct(&d("bank.co.id")));
        assert!(r.go_direct(&d("klikbca.com")));
        assert!(!r.go_direct(&d("github.com")));
    }

    #[test]
    fn ips() {
        let r = rules(SplitMode::Exclude, &["10.0.0.0/8", "192.168.*", "1.2.3.4", "172.16.*.1", "2001:db8::/32", "fe80:*"]);
        assert!(r.go_direct(&ip("10.200.1.1")));
        assert!(r.go_direct(&ip("192.168.55.2")));
        assert!(!r.go_direct(&ip("192.169.0.1")));
        assert!(r.go_direct(&ip("1.2.3.4")));
        assert!(!r.go_direct(&ip("1.2.3.5")));
        assert!(r.go_direct(&ip("172.16.9.1")));
        assert!(!r.go_direct(&ip("172.16.9.2")));
        assert!(r.go_direct(&ip("2001:db8:1::5")));
        assert!(r.go_direct(&ip("fe80::1")));
        assert!(r.go_direct(&d("10.1.1.1"))); // IP written as a host name
        let n = rules(SplitMode::Exclude, &["10.1.2.3/8"]);
        assert_eq!(n.bypass_ranges(), vec![("10.0.0.0".parse().unwrap(), 8)]);
        let ranges = r.bypass_ranges();
        assert!(ranges.contains(&("10.0.0.0".parse().unwrap(), 8)));
        assert!(ranges.contains(&("192.168.0.0".parse().unwrap(), 16)));
    }

    #[test]
    fn include_mode() {
        let r = rules(SplitMode::Include, &["github.com", "*.githubusercontent.com"]);
        assert!(!r.go_direct(&d("api.github.com")));
        assert!(!r.go_direct(&d("raw.githubusercontent.com")));
        assert!(r.go_direct(&d("google.com")));
        assert!(r.bypass_ranges().is_empty());
        // empty list: everything through the VPN
        assert!(!rules(SplitMode::Include, &[]).go_direct(&d("google.com")));
    }

    #[test]
    fn parsing() {
        let r = rules(SplitMode::Exclude, &["a.com, b.com", "# comment", "", "c.com # trailing"]);
        assert_eq!(r.rules.len(), 3);
        let e = Rules::parse(SplitMode::Exclude, &["10.0.0.0/40".into(), "bad host!".into()]).unwrap_err();
        assert_eq!(e.len(), 2);
    }
}
