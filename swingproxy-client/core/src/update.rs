//! Updates: finds a newer SwingPRO release on GitHub, downloads its installer
//! and checks its Ed25519 signature before it may run.
//!
//! CI signs every release file with the release key (GitHub secret
//! `UPDATE_SIGNING_KEY`); the app only knows the public half,
//! `swingproxy-client/update-key.pub`. A file whose signature does not match
//! is never started, even if GitHub or the download were tampered with.

use serde::Deserialize;
use std::io;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// The newest releases of the repository (client `v*` and server `server-v*`).
const RELEASES: &str = "https://api.github.com/repos/andyresta/swingproxy/releases?per_page=20";
/// Public half of the release key (PEM, Ed25519).
const PUBLIC_KEY: &str = include_str!("../../update-key.pub");
const MAX_LIST: usize = 8 << 20;
const MAX_INSTALLER: usize = 300 << 20;
const MAX_SIG: usize = 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 5;

/// This SwingPRO's version.
pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// A release newer than this SwingPRO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Without the leading `v`, e.g. `0.3.0`.
    pub version: String,
    /// Its page on GitHub (release notes and downloads).
    pub page: String,
    /// The installer this computer can run itself (Windows); None: download it from `page`.
    pub installer: Option<Installer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installer {
    pub name: String,
    pub url: String,
    pub sig_url: String,
    pub size: u64,
}

/// A downloaded installer whose signature matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downloaded {
    pub path: PathBuf,
    sig: Vec<u8>,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// `0.2.8-4` (or `v0.2.8-4`) → `[0, 2, 8, 4]`, `0.3.0` → `[0, 3, 0, 0]`.
/// None for anything else (`server-v0.2.1`, `1.0.0-beta`).
pub fn parse_version(s: &str) -> Option<[u64; 4]> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let (base, build) = match s.split_once('-') {
        Some((b, n)) => (b, n.parse().ok()?),
        None => (s, 0),
    };
    let mut it = base.split('.');
    let v = [it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?, build];
    it.next().is_none().then_some(v)
}

/// Asks GitHub for the newest client release: Some if it is newer than this SwingPRO.
pub async fn check() -> io::Result<Option<Release>> {
    let list = get(RELEASES, MAX_LIST, &|_, _| {}).await?;
    newest(&list, current(), cfg!(windows))
}

/// The newest client release in GitHub's release list, if newer than `current`.
fn newest(json: &[u8], current: &str, windows: bool) -> io::Result<Option<Release>> {
    let list: Vec<GhRelease> = serde_json::from_slice(json)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("daftar rilis tidak terbaca: {e}")))?;
    let mine = parse_version(current).ok_or_else(|| io::Error::other(format!("versi aplikasi tidak dikenal: {current}")))?;
    let best = list
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease && r.tag_name.starts_with('v'))
        .filter_map(|r| Some((parse_version(&r.tag_name)?, r)))
        .max_by_key(|(v, _)| *v);
    let Some((_, r)) = best.filter(|(v, _)| *v > mine) else {
        return Ok(None);
    };
    Ok(Some(Release {
        version: r.tag_name.trim_start_matches('v').to_string(),
        installer: if windows { windows_installer(&r.assets) } else { None },
        page: r.html_url,
    }))
}

/// `SwingPRO-Setup-*.exe` together with its `.sig`; without a signature the
/// release can only be downloaded by hand.
fn windows_installer(assets: &[GhAsset]) -> Option<Installer> {
    let exe = assets.iter().find(|a| a.name.starts_with("SwingPRO-Setup-") && a.name.ends_with(".exe"))?;
    let sig_name = format!("{}.sig", exe.name);
    let sig = assets.iter().find(|a| a.name == sig_name)?;
    Some(Installer {
        name: exe.name.clone(),
        url: exe.browser_download_url.clone(),
        sig_url: sig.browser_download_url.clone(),
        size: exe.size,
    })
}

/// Downloads the installer and its signature, checks it and saves it in the
/// temp folder. `progress(done, total)` follows the download.
pub async fn download(inst: &Installer, progress: impl Fn(u64, u64) + Send + Sync) -> io::Result<Downloaded> {
    let sig = get(&inst.sig_url, MAX_SIG, &|_, _| {}).await?;
    let data = get(&inst.url, MAX_INSTALLER, &progress).await?;
    verify(&data, &sig)?;
    let dir = std::env::temp_dir().join("SwingPRO-update");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(file_name(&inst.name));
    std::fs::write(&path, &data)?;
    Ok(Downloaded { path, sig })
}

/// Asset names come from the network: only plain file names.
fn file_name(name: &str) -> String {
    let ok = !name.is_empty() && !name.starts_with('.') && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if ok { name.to_string() } else { "SwingPRO-Setup.exe".to_string() }
}

/// Starts the downloaded installer with administrator rights (Windows shows
/// the UAC prompt; blocks until it is answered). It runs without questions,
/// closes SwingPRO, updates it and opens it again, connecting if `reconnect`.
#[cfg(windows)]
pub fn install(d: &Downloaded, reconnect: bool) -> io::Result<()> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    // Nobody may change the file between this check and the start: it stays
    // open without write sharing until the installer runs (and then Windows
    // keeps a running program's file from being changed).
    let mut f = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&d.path)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    verify(&data, &d.sig)?;
    let relaunch = if reconnect { "connect" } else { "1" };
    let params = format!("/SILENT /SUPPRESSMSGBOXES /NORESTART /SP- /RELAUNCH={relaunch}");
    crate::privilege::run_elevated(&d.path, &params)?;
    drop(f);
    Ok(())
}

/// Opens a release page in the browser (only pages of github.com).
pub fn open_page(url: &str) -> io::Result<()> {
    if !url.starts_with("https://github.com/") || url.contains(['"', ' ', '\r', '\n']) {
        return Err(io::Error::other("alamat halaman rilis tidak dikenal"));
    }
    #[cfg(windows)]
    return crate::privilege::open_url(url);
    #[cfg(target_os = "macos")]
    return std::process::Command::new("/usr/bin/open").arg(url).spawn().map(|_| ());
    #[cfg(all(unix, not(target_os = "macos")))]
    return std::process::Command::new("xdg-open").arg(url).spawn().map(|_| ());
}

// ------------------------------------------------------------- signature

/// Checks `sig` (64 bytes, Ed25519) over `data` with the release key.
pub fn verify(data: &[u8], sig: &[u8]) -> io::Result<()> {
    let key = spki_key(PUBLIC_KEY).ok_or_else(|| io::Error::other("kunci pembaruan di aplikasi tidak valid"))?;
    verify_with(&key, data, sig)
}

fn verify_with(key: &[u8; 32], data: &[u8], sig: &[u8]) -> io::Result<()> {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(data, sig)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tanda tangan installer tidak cocok: pembaruan dibatalkan"))
}

/// The 32-byte Ed25519 key in a PEM `PUBLIC KEY` (as `openssl pkey -pubout` writes it).
fn spki_key(pem: &str) -> Option<[u8; 32]> {
    const PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let b64: String = pem.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
    let der = base64_decode(&b64)?;
    (der.len() == 44 && der[..12] == PREFIX).then(|| der[12..].try_into().expect("32 bytes"))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        acc = (acc << 6) | val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

// ------------------------------------------------------------------ HTTPS

enum Fetched {
    Body(Vec<u8>),
    Redirect(String),
}

/// GET over HTTPS (HTTP/1.1), following redirects; at most `limit` bytes.
async fn get(url: &str, limit: usize, progress: &(dyn Fn(u64, u64) + Send + Sync)) -> io::Result<Vec<u8>> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        match fetch(&url, limit, progress).await? {
            Fetched::Body(b) => return Ok(b),
            Fetched::Redirect(to) => url = to,
        }
    }
    Err(io::Error::other("terlalu banyak pengalihan"))
}

/// `https://host/path` → (host, path).
fn split_url(url: &str) -> io::Result<(String, String)> {
    let bad = || io::Error::other(format!("alamat unduhan tidak didukung: {url}"));
    let rest = url.strip_prefix("https://").ok_or_else(bad)?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host_ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    if !host_ok || path.chars().any(|c| c.is_ascii_whitespace() || c.is_ascii_control()) {
        return Err(bad());
    }
    Ok((host.to_string(), path.to_string()))
}

struct Head {
    /// Where the body starts.
    end: usize,
    code: u16,
    length: Option<usize>,
    chunked: bool,
    location: Option<String>,
}

fn parse_head(buf: &[u8]) -> io::Result<Option<Head>> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&buf[..end]);
    let mut lines = text.split("\r\n");
    let code = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "jawaban HTTP tidak dikenal"))?;
    let mut head = Head { end: end + 4, code, length: None, chunked: false, location: None };
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "content-length" => head.length = v.parse().ok(),
            "transfer-encoding" => head.chunked = v.to_ascii_lowercase().contains("chunked"),
            "location" => head.location = Some(v.to_string()),
            _ => {}
        }
    }
    Ok(Some(head))
}

fn timed_out(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "unduhan pembaruan timeout")
}

async fn fetch(url: &str, limit: usize, progress: &(dyn Fn(u64, u64) + Send + Sync)) -> io::Result<Fetched> {
    let (host, path) = split_url(url)?;
    let tcp = timeout(IO_TIMEOUT, TcpStream::connect((host.as_str(), 443))).await.map_err(timed_out)??;
    let _ = tcp.set_nodelay(true);
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut s = timeout(IO_TIMEOUT, crate::doh::tls().connect(name, tcp)).await.map_err(timed_out)??;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SwingPRO/{}\r\nAccept: application/vnd.github+json, */*\r\nConnection: close\r\n\r\n",
        current()
    );
    timeout(IO_TIMEOUT, s.write_all(req.as_bytes())).await.map_err(timed_out)??;

    let mut buf = Vec::new();
    let mut tmp = vec![0u8; 64 * 1024];
    let mut head: Option<Head> = None;
    loop {
        let n = match timeout(IO_TIMEOUT, s.read(&mut tmp)).await.map_err(timed_out)? {
            Ok(n) => n,
            // Servers often close without a TLS close_notify.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        buf.extend_from_slice(&tmp[..n]);
        if head.is_none()
            && let Some(h) = parse_head(&buf)?
        {
            if matches!(h.code, 301 | 302 | 303 | 307 | 308) {
                let to = h.location.ok_or_else(|| io::Error::other("pengalihan tanpa alamat"))?;
                return Ok(Fetched::Redirect(if to.starts_with('/') { format!("https://{host}{to}") } else { to }));
            }
            if h.code != 200 {
                return Err(io::Error::other(format!("{host} menjawab HTTP {}", h.code)));
            }
            if h.length.is_some_and(|l| l > limit) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "file pembaruan terlalu besar"));
            }
            head = Some(h);
        }
        if let Some(h) = &head {
            let got = buf.len() - h.end;
            if let Some(total) = h.length {
                progress(got.min(total) as u64, total as u64);
                if got >= total {
                    buf.drain(..h.end);
                    buf.truncate(total);
                    return Ok(Fetched::Body(buf));
                }
            } else if h.chunked {
                if let Some(body) = crate::doh::dechunk(&buf[h.end..]) {
                    return Ok(Fetched::Body(body));
                }
            } else if n == 0 {
                buf.drain(..h.end);
                return Ok(Fetched::Body(buf));
            }
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unduhan pembaruan terputus"));
        }
        if buf.len() > limit + 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "file pembaruan terlalu besar"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("0.2.9"), Some([0, 2, 9, 0]));
        assert_eq!(parse_version("v0.2.8-4"), Some([0, 2, 8, 4]));
        assert_eq!(parse_version("server-v0.2.1"), None);
        assert_eq!(parse_version("v1.0.0-beta"), None);
        assert_eq!(parse_version("v1.0"), None);
        assert_eq!(parse_version("v1.0.0.1"), None);
        assert!(parse_version("0.2.8-4") > parse_version("0.2.8"));
        assert!(parse_version("0.2.9") > parse_version("0.2.8-4"));
        assert!(parse_version("0.3.0") > parse_version("0.2.10"));
        assert!(parse_version(current()).is_some(), "own version parses");
    }

    const LIST: &str = r#"[
        {"tag_name":"server-v0.9.0","draft":false,"prerelease":false,"html_url":"https://github.com/a/b/releases/tag/server-v0.9.0","assets":[]},
        {"tag_name":"v0.4.0","draft":true,"prerelease":false,"html_url":"https://github.com/a/b/releases/tag/v0.4.0","assets":[]},
        {"tag_name":"v0.3.1","draft":false,"prerelease":true,"html_url":"https://github.com/a/b/releases/tag/v0.3.1","assets":[]},
        {"tag_name":"v0.3.0","draft":false,"prerelease":false,"html_url":"https://github.com/a/b/releases/tag/v0.3.0","body":"x","assets":[
            {"name":"SwingPRO-Setup-0.3.0.exe","browser_download_url":"https://github.com/a/b/releases/download/v0.3.0/SwingPRO-Setup-0.3.0.exe","size":123},
            {"name":"SwingPRO-Setup-0.3.0.exe.sig","browser_download_url":"https://github.com/a/b/releases/download/v0.3.0/SwingPRO-Setup-0.3.0.exe.sig","size":64},
            {"name":"SwingPRO-0.3.0.dmg","browser_download_url":"https://github.com/a/b/releases/download/v0.3.0/SwingPRO-0.3.0.dmg","size":9}
        ]},
        {"tag_name":"v0.2.9","draft":false,"prerelease":false,"html_url":"https://github.com/a/b/releases/tag/v0.2.9","assets":[]}
    ]"#;

    #[test]
    fn newest_client_release() {
        let r = newest(LIST.as_bytes(), "0.2.9", true).unwrap().unwrap();
        assert_eq!(r.version, "0.3.0", "not the server, draft or pre-release");
        assert_eq!(r.page, "https://github.com/a/b/releases/tag/v0.3.0");
        let i = r.installer.unwrap();
        assert_eq!((i.name.as_str(), i.size), ("SwingPRO-Setup-0.3.0.exe", 123));
        assert!(i.sig_url.ends_with(".exe.sig"));
        assert_eq!(newest(LIST.as_bytes(), "0.2.9", false).unwrap().unwrap().installer, None, "macOS / Linux: by hand");
        assert_eq!(newest(LIST.as_bytes(), "0.3.0", true).unwrap(), None, "up to date");
        assert_eq!(newest(LIST.as_bytes(), "0.3.0-1", true).unwrap(), None, "newer than the newest");
        // No signature: not installed automatically.
        let unsigned = LIST.replace("SwingPRO-Setup-0.3.0.exe.sig", "other.sig");
        assert_eq!(newest(unsigned.as_bytes(), "0.2.9", true).unwrap().unwrap().installer, None);
        assert!(newest(b"{}", "0.2.9", true).is_err());
    }

    /// A throwaway key made like the release key, and `openssl pkeyutl -sign
    /// -rawin` over "SwingPRO": what CI does to every release file.
    const TEST_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA715ZRAzsbGa/T3IBM7aDhNuwPw4khbeXPC4BfxD/XtU=\n-----END PUBLIC KEY-----\n";
    const TEST_SIG: &str = "c746e020e289ac01c16b2863589c7ab0aa8291b3422f6b175176018d4ecce4fb01844ca9bbb9b01d90c8dd11a4d6a5b698e12715d8ba394bae03f52812e99c05";

    #[test]
    fn openssl_signatures_verify() {
        let key = spki_key(TEST_PEM).unwrap();
        assert_eq!(key.to_vec(), hex("ef5e59440cec6c66bf4f720133b68384dbb03f0e2485b7973c2e017f10ff5ed5"));
        let sig = hex(TEST_SIG);
        verify_with(&key, b"SwingPRO", &sig).unwrap();
        assert!(verify_with(&key, b"SwingPRo", &sig).is_err(), "other data");
        assert!(verify_with(&key, b"SwingPRO", &sig[..63]).is_err(), "short signature");
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(verify_with(&key, b"SwingPRO", &bad).is_err(), "changed signature");
        // Not signed with the release key.
        assert!(verify(b"SwingPRO", &sig).is_err() || spki_key(PUBLIC_KEY) == Some(key));
    }

    #[test]
    fn public_key_from_pem() {
        let der = [
            [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00].as_slice(),
            &hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        ]
        .concat();
        // CRLF, as a PEM saved on Windows may be.
        let pem = format!("-----BEGIN PUBLIC KEY-----\r\n{}\r\n-----END PUBLIC KEY-----\r\n", base64_encode(&der));
        assert_eq!(spki_key(&pem).unwrap().to_vec(), der[12..].to_vec());
        assert_eq!(spki_key("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"), None);
        assert!(spki_key(PUBLIC_KEY).is_some(), "update-key.pub is an Ed25519 public key");
    }

    fn base64_encode(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                s.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
            }
        }
        s
    }

    #[test]
    fn base64_roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        }
        assert_eq!(base64_decode("Zm9v!"), None);
    }

    #[test]
    fn urls_and_names() {
        assert_eq!(split_url("https://github.com/a/b").unwrap(), ("github.com".into(), "/a/b".into()));
        assert_eq!(split_url("https://api.github.com").unwrap().1, "/");
        assert!(split_url("http://github.com/a").is_err());
        assert!(split_url("https://user@github.com/a").is_err());
        assert!(split_url("https://github.com/a b").is_err());
        assert!(split_url("https://github.com/a\r\nX: y").is_err());
        assert_eq!(file_name("SwingPRO-Setup-0.3.0.exe"), "SwingPRO-Setup-0.3.0.exe");
        assert_eq!(file_name("..\\evil.exe"), "SwingPRO-Setup.exe");
        assert_eq!(file_name("a/b.exe"), "SwingPRO-Setup.exe");
    }

    #[test]
    fn http_heads() {
        let h = parse_head(b"HTTP/1.1 302 Found\r\nLocation: https://x.y/z\r\nContent-Length: 0\r\n\r\n").unwrap().unwrap();
        assert_eq!((h.code, h.location.as_deref(), h.length), (302, Some("https://x.y/z"), Some(0)));
        let h = parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n").unwrap().unwrap();
        assert!(h.chunked && h.end == 47);
        assert!(parse_head(b"HTTP/1.1 200 OK\r\n").unwrap().is_none());
        assert!(parse_head(b"garbage\r\n\r\n").is_err());
    }

    #[test]
    fn open_page_only_github() {
        assert!(open_page("https://evil.example/x").is_err());
        assert!(open_page("https://github.com/a b").is_err());
    }

    /// Real request to GitHub: `cargo test -p swingproxy-core -- --ignored live_check`.
    #[tokio::test]
    #[ignore]
    async fn live_check() {
        let list = get(RELEASES, MAX_LIST, &|_, _| {}).await.unwrap();
        let r = newest(&list, "0.0.1", true).unwrap().expect("a client release");
        println!("{r:?}");
        // A release file: through GitHub's redirect to its download host.
        let gh: Vec<GhRelease> = serde_json::from_slice(&list).unwrap();
        let asset = gh.iter().flat_map(|r| &r.assets).find(|a| a.name.ends_with(".exe")).expect("an installer");
        let last = std::sync::Mutex::new((0, 0));
        let data = get(&asset.browser_download_url, MAX_INSTALLER, &|d, t| *last.lock().unwrap() = (d, t)).await.unwrap();
        assert_eq!(data.len() as u64, asset.size);
        assert_eq!(*last.lock().unwrap(), (asset.size, asset.size), "progress reaches the end");
    }
}
