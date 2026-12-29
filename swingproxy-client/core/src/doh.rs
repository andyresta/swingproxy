//! DNS over HTTPS (RFC 8484): finds the server's addresses and its ECH key
//! without asking the local network's DNS, which a café or office can block
//! or answer with fake addresses.
//!
//! Well-known public resolvers are contacted by IP address over HTTPS, so the
//! question cannot be read and the answer cannot be changed on the way. No
//! name is sent in the TLS handshake either (the resolver is addressed by IP).
//! The last good answer is kept on disk as a fallback for networks that block
//! every resolver.

use crate::direct::DirectNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use swingproxy_protocol::Addr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

/// Cloudflare, Google, AdGuard and OpenDNS, all asked at once. Networks often
/// block only the best-known addresses (1.1.1.1, 8.8.8.8), so each provider is
/// listed with its second address too. All of these accept HTTP/1.1 and have
/// certificates for their IP address (Quad9 needs HTTP/2, so it is not here).
const RESOLVERS: [Ipv4Addr; 8] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(94, 140, 14, 140),
    Ipv4Addr::new(94, 140, 14, 141),
    Ipv4Addr::new(208, 67, 222, 222),
    Ipv4Addr::new(208, 67, 220, 220),
];
/// Also the longest a lookup takes: the resolvers are raced, not tried in turn.
const PER_RESOLVER: Duration = Duration::from_secs(4);
const TYPE_A: u16 = 1;
const TYPE_HTTPS: u16 = 65;
const SVC_KEY_ECH: u16 = 5;
const MAX_RESPONSE: usize = 64 * 1024;

/// What we learned about a host name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// IPv4 addresses.
    pub ips: Vec<IpAddr>,
    /// ECHConfigList from the HTTPS record, if the host offers Encrypted Client Hello.
    pub ech: Option<Vec<u8>>,
}

/// Looks `host` up over DoH: asks every resolver at once and takes the first
/// answer, so blocked resolvers cost nothing while one of them works.
/// Sockets go through `net`, so this also works while the TUN is up.
pub async fn lookup(net: &DirectNet, host: &str) -> io::Result<Answer> {
    let mut tasks = tokio::task::JoinSet::new();
    for ip in RESOLVERS {
        let (net, host, resolver) = (net.clone(), host.to_string(), IpAddr::V4(ip));
        tasks.spawn(async move {
            let r = tokio::time::timeout(PER_RESOLVER, ask(&net, resolver, &host))
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")));
            (resolver, r)
        });
    }
    let mut failed = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        let Ok((resolver, r)) = joined else { continue };
        match r {
            // Dropping `tasks` cancels the lookups still running.
            Ok(a) => {
                tracing::debug!(%resolver, ips = a.ips.len(), ech = a.ech.is_some(), "DoH answer");
                return Ok(a);
            }
            // The name does not exist: another resolver will say the same.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
            Err(e) => failed.push(format!("{resolver}: {e}")),
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, format!("semua penyedia DoH gagal ({})", failed.join("; "))))
}

/// A and HTTPS records from one resolver. A missing HTTPS record is not an error.
async fn ask(net: &DirectNet, resolver: IpAddr, host: &str) -> io::Result<Answer> {
    let (a, https) = tokio::join!(query(net, resolver, host, TYPE_A), query(net, resolver, host, TYPE_HTTPS));
    let mut answer = a?;
    if answer.ips.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{host} tidak punya alamat IPv4")));
    }
    answer.ech = https.ok().and_then(|h| h.ech);
    Ok(answer)
}

pub(crate) fn tls() -> TlsConnector {
    static TLS: OnceLock<TlsConnector> = OnceLock::new();
    TLS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)] // ring: no post-quantum key exchange, fine for DNS lookups
        let provider = rustls::crypto::ring::default_provider();
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    })
    .clone()
}

async fn query(net: &DirectNet, resolver: IpAddr, host: &str, qtype: u16) -> io::Result<Answer> {
    let msg = build_query(host, qtype)?;
    let tcp = net.tcp(&Addr::Socket(SocketAddr::new(resolver, 443))).await?;
    // Addressed by IP: the certificate is checked against the IP, and no SNI is sent.
    let name = rustls::pki_types::ServerName::IpAddress(resolver.into());
    let mut s = tls().connect(name, tcp).await?;
    let req = format!(
        "GET /dns-query?dns={} HTTP/1.1\r\nHost: {resolver}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n",
        base64url(&msg)
    );
    s.write_all(req.as_bytes()).await?;
    let body = read_response(&mut s).await?;
    parse(&body)
}

fn build_query(host: &str, qtype: u16) -> io::Result<Vec<u8>> {
    // id 0 (RFC 8484 §4.1), recursion desired, one question.
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("nama host tidak valid: {host}")));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // class IN
    Ok(q)
}

fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Index just past the (possibly compressed) name at `i`.
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *b.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            b.get(i + 1)?;
            return Some(i + 2);
        }
        i += 1 + len as usize;
    }
}

fn parse(msg: &[u8]) -> io::Result<Answer> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "jawaban DNS rusak");
    if msg.len() < 12 {
        return Err(bad());
    }
    match msg[3] & 0x0f {
        0 => {}
        3 => return Err(io::Error::new(io::ErrorKind::NotFound, "nama domain tidak ditemukan")),
        rcode => return Err(io::Error::other(format!("DNS error {rcode}"))),
    }
    let questions = be16(msg, 4).ok_or_else(bad)?;
    let answers = be16(msg, 6).ok_or_else(bad)?;
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(msg, i).ok_or_else(bad)? + 4;
    }
    let mut out = Answer::default();
    for _ in 0..answers {
        i = skip_name(msg, i).ok_or_else(bad)?;
        let rtype = be16(msg, i).ok_or_else(bad)?;
        let rdlen = be16(msg, i + 8).ok_or_else(bad)? as usize;
        let rdata = msg.get(i + 10..i + 10 + rdlen).ok_or_else(bad)?;
        i += 10 + rdlen;
        match rtype {
            TYPE_A if rdlen == 4 => out.ips.push(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))),
            TYPE_HTTPS if out.ech.is_none() => out.ech = svcb_ech(rdata),
            _ => {} // CNAME etc.
        }
    }
    Ok(out)
}

/// The `ech` parameter of an HTTPS (SVCB) record (RFC 9460).
fn svcb_ech(rd: &[u8]) -> Option<Vec<u8>> {
    if be16(rd, 0)? == 0 {
        return None; // alias form: no parameters
    }
    let mut i = skip_name(rd, 2)?;
    while i + 4 <= rd.len() {
        let key = be16(rd, i)?;
        let len = be16(rd, i + 2)? as usize;
        let value = rd.get(i + 4..i + 4 + len)?;
        if key == SVC_KEY_ECH {
            return Some(value.to_vec());
        }
        i += 4 + len;
    }
    None
}

fn base64url(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len() * 4 / 3 + 3);
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (k, &b)| acc | (b as u32) << (16 - 8 * k));
        for k in 0..=chunk.len() {
            out.push(ABC[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
    }
    out
}

async fn read_response<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = match s.read(&mut tmp).await {
            Ok(n) => n,
            // Servers often close without a TLS close_notify.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(body) = http_body(&buf, n == 0)? {
            return Ok(body);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "jawaban DoH terpotong"));
        }
        if buf.len() > MAX_RESPONSE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "jawaban DoH terlalu besar"));
        }
    }
}

/// The body of an HTTP/1.1 response once it is complete (`eof`: the peer closed).
fn http_body(buf: &[u8], eof: bool) -> io::Result<Option<Vec<u8>>> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let code = status.split_whitespace().nth(1).unwrap_or_default();
    if code != "200" {
        return Err(io::Error::other(format!("DoH menjawab HTTP {code}")));
    }
    let (mut length, mut chunked) = (None, false);
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if k == "content-length" {
            length = v.parse::<usize>().ok();
        } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let body = &buf[end + 4..];
    Ok(if chunked {
        dechunk(body)
    } else if let Some(len) = length {
        (body.len() >= len).then(|| body[..len].to_vec())
    } else {
        eof.then(|| body.to_vec())
    })
}

/// Decodes a chunked body; None while incomplete.
pub(crate) fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let i = b.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&b[..i]).ok()?.split(';').next()?.trim();
        let size = usize::from_str_radix(size, 16).ok()?;
        b = &b[i + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

// ------------------------------------------------------------- disk cache

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    #[serde(default)]
    servers: BTreeMap<String, CacheEntry>,
    /// Networks where ECH did not get through: network id -> until when
    /// (unix seconds) to connect without trying ECH first.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ech_blocked: BTreeMap<String, u64>,
}

/// How long a network is remembered for blocking ECH (renewed each time it
/// blocks again, forgotten as soon as ECH works there).
const ECH_BLOCKED_FOR: u64 = 3 * 24 * 3600;

impl CacheFile {
    fn ech_blocked_at(&self, network: &str, now: u64) -> bool {
        self.ech_blocked.get(network).is_some_and(|&until| now < until)
    }

    fn set_ech_blocked_at(&mut self, network: &str, blocked: bool, now: u64) {
        self.ech_blocked.retain(|_, until| now < *until);
        if blocked {
            self.ech_blocked.insert(network.to_string(), now + ECH_BLOCKED_FOR);
        } else {
            self.ech_blocked.remove(network);
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// ECH did not get through on `network` recently.
pub fn ech_blocked(network: &str) -> bool {
    cache_path().is_some_and(|p| read_cache(&p).ech_blocked_at(network, unix_now()))
}

/// Remembers whether ECH gets through on `network` (best effort).
pub fn set_ech_blocked(network: &str, blocked: bool) {
    let Some(path) = cache_path() else { return };
    let mut file = read_cache(&path);
    let before = file.ech_blocked_at(network, unix_now());
    file.set_ech_blocked_at(network, blocked, unix_now());
    if before != blocked || blocked {
        write_cache(&path, &file);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    /// ECHConfigList, hex.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ech: String,
}

#[cfg(not(test))]
fn cache_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "SwingPRO").map(|d| d.config_dir().join("servers.toml"))
}

/// Tests (live ones connect for real) never touch the user's cache.
#[cfg(test)]
fn cache_path() -> Option<PathBuf> {
    Some(std::env::temp_dir().join(format!("swingpro-test-{}", std::process::id())).join("servers.toml"))
}

fn read_cache(path: &std::path::Path) -> CacheFile {
    std::fs::read_to_string(path).ok().and_then(|t| toml::from_str(&t).ok()).unwrap_or_default()
}

/// The last answer that worked for `host`, if any.
pub fn cached(host: &str) -> Option<Answer> {
    let e = read_cache(&cache_path()?).servers.remove(&host.to_ascii_lowercase())?;
    Some(Answer { ips: e.ips, ech: from_hex(&e.ech) }).filter(|a| !a.ips.is_empty())
}

/// Remembers `answer` for `host` (best effort).
pub fn remember(host: &str, answer: &Answer) {
    let Some(path) = cache_path() else { return };
    let mut file = read_cache(&path);
    let entry = CacheEntry { ips: answer.ips.clone(), ech: answer.ech.as_deref().map(to_hex).unwrap_or_default() };
    file.servers.insert(host.to_ascii_lowercase(), entry);
    write_cache(&path, &file);
}

fn write_cache(path: &std::path::Path, file: &CacheFile) {
    if let Some(dir) = path.parent() {
        let _ = crate::privilege::create_user_dir(dir);
    }
    if let Ok(text) = toml::to_string_pretty(file) {
        let _ = std::fs::write(path, text);
        crate::privilege::give_to_user(path);
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ech_blocked_networks_expire_and_clear() {
        let mut f = CacheFile::default();
        let net = "Wi-Fi|192.168.1.1";
        assert!(!f.ech_blocked_at(net, 1000));
        f.set_ech_blocked_at(net, true, 1000);
        assert!(f.ech_blocked_at(net, 1000));
        assert!(!f.ech_blocked_at("Wi-Fi|10.0.0.1", 1000), "only that network");
        assert!(!f.ech_blocked_at(net, 1000 + ECH_BLOCKED_FOR), "expires");
        // ECH worked there: forgotten.
        f.set_ech_blocked_at(net, false, 2000);
        assert!(!f.ech_blocked_at(net, 2000));
        // Expired entries are dropped on the next write.
        f.set_ech_blocked_at("a", true, 0);
        f.set_ech_blocked_at("b", true, ECH_BLOCKED_FOR + 1);
        assert_eq!(f.ech_blocked.keys().collect::<Vec<_>>(), vec!["b"]);
        // Old cache files (without the table) still load.
        let old: CacheFile = toml::from_str("[servers]\n").unwrap();
        assert!(old.ech_blocked.is_empty());
    }

    #[test]
    fn base64url_matches_rfc4648() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foob"), "Zm9vYg");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn query_and_answer() {
        let q = build_query("vpn.example.com", TYPE_A).unwrap();
        assert_eq!(&q[12..16], b"\x03vpn");
        assert!(build_query("bad..name", TYPE_A).is_err());

        // Response: the question, a CNAME (skipped), an A record, then an HTTPS record with ech.
        let mut m = q.clone();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 3; // 3 answers
        // CNAME: name pointer to the question, type 5
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        // A 104.21.60.125
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 21, 60, 125]);
        // HTTPS: priority 1, target ".", alpn=h2 (key 1), ech=[0xAB, 0xCD] (key 5)
        let rd = [0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 5, 0, 2, 0xab, 0xcd];
        m.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1, 0, 0, 0, 60, 0, rd.len() as u8]);
        m.extend_from_slice(&rd);
        let a = parse(&m).unwrap();
        assert_eq!(a.ips, vec!["104.21.60.125".parse::<IpAddr>().unwrap()]);
        assert_eq!(a.ech, Some(vec![0xab, 0xcd]));

        let mut nx = q.clone();
        nx[3] = 0x83;
        assert_eq!(parse(&nx).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn http_bodies() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef";
        assert_eq!(http_body(r, false).unwrap(), Some(b"abc".to_vec()));
        assert_eq!(http_body(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", false).unwrap(), None);
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(http_body(c, false).unwrap(), Some(b"abcde".to_vec()));
        assert_eq!(http_body(b"HTTP/1.1 200 OK\r\n\r\nxyz", true).unwrap(), Some(b"xyz".to_vec()));
        assert!(http_body(b"HTTP/1.1 400 Bad\r\n\r\n", true).is_err());
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(from_hex(&to_hex(&[0, 1, 0xfe])), Some(vec![0, 1, 0xfe]));
        assert_eq!(from_hex("abc"), None);
    }

    /// Real lookup through the public resolvers (needs internet).
    #[tokio::test]
    #[ignore]
    async fn live_lookup() {
        let a = lookup(&DirectNet::plain(), "crypto.cloudflare.com").await.unwrap();
        assert!(!a.ips.is_empty());
        assert!(a.ech.is_some(), "Cloudflare publishes ECH keys for crypto.cloudflare.com");
    }
}
