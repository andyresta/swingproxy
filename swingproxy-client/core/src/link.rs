//! Connection links: `https://TOKEN@host[:port]/path`, or just
//! `https://host[:port]/path` when the server runs without keys.
//! `swingproxy-server device add` / `swingproxy-server link` print them.
//!
//! `http://` (no TLS) is accepted for local testing, and the older
//! `swingproxy://TOKEN@host/path[?tls=0]` form still works.

use anyhow::{Result, anyhow, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub tls: bool,
    /// Device key; empty when the server needs none.
    pub token: String,
}

impl Endpoint {
    pub fn parse(link: &str) -> Result<Endpoint> {
        let link = link.trim();
        let lower = link.to_ascii_lowercase();
        let (rest, scheme_tls) = if lower.starts_with("https://") {
            (&link[8..], Some(true))
        } else if lower.starts_with("http://") {
            (&link[7..], Some(false))
        } else if lower.starts_with("swingproxy://") {
            (&link[13..], None)
        } else {
            bail!("link must start with https://");
        };
        // The key is optional: `https://host/path` for servers without keys.
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (token, rest) = match rest[..authority_end].rfind('@') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => ("", rest),
        };
        if !token.is_empty() && !token.contains('.') {
            bail!("the key in the link looks wrong");
        }
        let (rest, query) = match rest.split_once('?') {
            Some((r, q)) => (r, q),
            None => (rest, ""),
        };
        let tls = scheme_tls.unwrap_or_else(|| !query.split('&').any(|kv| kv == "tls=0" || kv == "tls=false"));
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => bail!("link has no path"),
        };
        if path.len() < 2 {
            bail!("link has no path");
        }
        let default_port = if tls { 443 } else { 80 };
        let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
            // [ipv6]:port
            let (h, after) = h.split_once(']').ok_or_else(|| anyhow!("bad IPv6 host"))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| anyhow!("bad port"))?,
                None => default_port,
            };
            (h.to_string(), port)
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().map_err(|_| anyhow!("bad port"))?),
                None => (hostport.to_string(), default_port),
            }
        };
        if host.is_empty() {
            bail!("link has no host");
        }
        Ok(Endpoint { host, port, path: path.to_string(), tls, token: token.to_string() })
    }

    /// The WebSocket URL (without credentials).
    pub fn ws_url(&self) -> String {
        let scheme = if self.tls { "wss" } else { "ws" };
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        format!("{scheme}://{host}:{}{}", self.port, self.path)
    }

    /// Human readable server name, without the key.
    pub fn display(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        if self.port == default { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_https_links() {
        let e = Endpoint::parse("https://ab.cd@vpn.example.com/xyz").unwrap();
        assert_eq!(e, Endpoint { host: "vpn.example.com".into(), port: 443, path: "/xyz".into(), tls: true, token: "ab.cd".into() });
        assert_eq!(e.ws_url(), "wss://vpn.example.com:443/xyz");
        assert_eq!(e.display(), "vpn.example.com");

        let e = Endpoint::parse("HTTPS://ab.cd@vpn.example.com:8443/xyz").unwrap();
        assert_eq!((e.port, e.tls), (8443, true));

        let e = Endpoint::parse("http://ab.cd@127.0.0.1:9443/xyz").unwrap();
        assert_eq!((e.host.as_str(), e.port, e.tls), ("127.0.0.1", 9443, false));
        assert_eq!(e.ws_url(), "ws://127.0.0.1:9443/xyz");

        let e = Endpoint::parse("https://elearning.example.com/jalur-rahasia-saya").unwrap();
        assert_eq!((e.host.as_str(), e.port, e.path.as_str(), e.token.as_str()), ("elearning.example.com", 443, "/jalur-rahasia-saya", ""));
        assert!(Endpoint::parse("https://nokey@x/y").is_err(), "malformed key");
        assert!(Endpoint::parse("https://x/").is_err(), "no path");
        assert!(Endpoint::parse("ftp://ab.cd@x/y").is_err());
    }

    #[test]
    fn parse_legacy_links() {
        let e = Endpoint::parse("swingproxy://ab.cd@vpn.example.com/xyz").unwrap();
        assert_eq!(e, Endpoint { host: "vpn.example.com".into(), port: 443, path: "/xyz".into(), tls: true, token: "ab.cd".into() });
        assert_eq!(e.ws_url(), "wss://vpn.example.com:443/xyz");

        let e = Endpoint::parse(" swingproxy://ab.cd@127.0.0.1:9443/xyz?tls=0 ").unwrap();
        assert_eq!((e.host.as_str(), e.port, e.tls), ("127.0.0.1", 9443, false));

        let e = Endpoint::parse("swingproxy://ab.cd@[2001:db8::1]:8443/p").unwrap();
        assert_eq!(e.ws_url(), "wss://[2001:db8::1]:8443/p");

        assert!(Endpoint::parse("swingproxy://nokey@x/y").is_err());
        assert_eq!(Endpoint::parse("swingproxy://x/y").unwrap().token, "");
        assert!(Endpoint::parse("swingproxy://a.b@x").is_err());
    }
}
