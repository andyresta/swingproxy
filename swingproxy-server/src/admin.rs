//! The admin portal, at the secret path itself (what nginx already forwards).
//!
//! To everyone it is the same nginx 404 page as before. A browser that carries
//! the cookie `swingpro=administrator` also gets a small password field on
//! that page; the right password opens the portal: computers waiting for
//! approval, open tunnels with their traffic, all computers, and the keys.
//!
//! The cookie only hides the field; the password is the real lock. It is
//! stored as an Argon2id hash (`swingproxy-server admin password`), or given
//! in `SWINGPROXY_ADMIN_PASSWORD` (plain text, or an `$argon2...` hash), which
//! wins over the file and is hashed in memory at start. Wrong
//! guesses are rate limited per address and in total, and a session is a
//! random token in an HttpOnly, Secure, SameSite=Strict cookie. Every change
//! also needs the session's CSRF token.

use crate::approval::{Approvals, Status};
use crate::devices::DeviceStore;
use anyhow::{Context, Result, bail};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const GATE_COOKIE: &str = "swingpro";
pub const GATE_VALUE: &str = "administrator";
const SESSION_COOKIE: &str = "swingpro_sid";
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_SESSIONS: usize = 32;
/// Wrong passwords from one address before it has to wait.
const IP_FAILS: u32 = 5;
const IP_LOCK: Duration = Duration::from_secs(15 * 60);
/// Wrong passwords from everyone together within GLOBAL_WINDOW.
const GLOBAL_FAILS: usize = 20;
const GLOBAL_WINDOW: Duration = Duration::from_secs(10 * 60);
pub const MIN_PASSWORD: usize = 10;

pub const NOT_FOUND_BODY: &str =
    "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n";

const PORTAL_HTML: &str = include_str!("portal.html");

// ------------------------------------------------------------------ password

#[derive(Serialize, Deserialize)]
struct AdminFile {
    password_hash: String,
}

fn argon() -> Argon2<'static> {
    Argon2::default()
}

pub fn hash_password(pw: &str) -> Result<String> {
    if pw.chars().count() < MIN_PASSWORD {
        bail!("password must be at least {MIN_PASSWORD} characters");
    }
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("OS random generator unavailable");
    let salt = SaltString::encode_b64(&salt).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(argon().hash_password(pw.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

/// Writes the admin password hash (readable by the service's group only).
pub fn set_password(path: &Path, pw: &str) -> Result<()> {
    let text = toml::to_string(&AdminFile { password_hash: hash_password(pw)? })?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, format!("# Admin portal password (Argon2id). Change: swingproxy-server admin password\n{text}"))
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn has_password(path: &Path) -> bool {
    load_hash(path).is_some()
}

fn load_hash(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    toml::from_str::<AdminFile>(&text).ok().map(|f| f.password_hash).filter(|h| !h.is_empty())
}

fn check_password(path: &Path, pw: &str) -> bool {
    let Some(stored) = load_hash(path) else { return false };
    verify(&stored, pw, &path.display().to_string())
}

fn verify(stored: &str, pw: &str, source: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        tracing::warn!("{source} holds an invalid hash: set it again");
        return false;
    };
    argon().verify_password(pw.as_bytes(), &parsed).is_ok()
}

/// The password from `SWINGPROXY_ADMIN_PASSWORD`, as a hash: an `$argon2...`
/// value is used as it is, anything else is hashed now (min. MIN_PASSWORD
/// characters). Empty means none.
pub fn hash_from_env(value: Option<&str>) -> Result<Option<String>> {
    let Some(v) = value.map(|v| v.trim_end_matches(['\r', '\n'])).filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    if v.starts_with("$argon2") {
        let parsed = PasswordHash::new(v).map_err(|e| anyhow::anyhow!("SWINGPROXY_ADMIN_PASSWORD is not a valid Argon2 hash: {e}"))?;
        if parsed.hash.is_none() || parsed.salt.is_none() {
            bail!("SWINGPROXY_ADMIN_PASSWORD is not a complete Argon2 hash (no salt or hash)");
        }
        return Ok(Some(v.to_string()));
    }
    hash_password(v).map(Some).context("SWINGPROXY_ADMIN_PASSWORD")
}

// ------------------------------------------------------------------ http

/// A plain HTTP request to the secret path.
#[derive(Debug, Default)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub query: String,
    /// lower-case names
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The browser's address, for rate limiting (as nginx / Cloudflare report it).
    pub ip: String,
}

impl Req {
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k == "cookie")
            .flat_map(|(_, v)| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.trim())
    }

    fn query_has(&self, key: &str) -> Option<&str> {
        self.query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| v)
    }
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn not_found() -> Resp {
        Resp::html(404, NOT_FOUND_BODY.to_string())
    }

    fn html(status: u16, body: String) -> Resp {
        Resp { status, headers: vec![("Content-Type".into(), "text/html".into())], body: body.into_bytes() }
    }

    fn json(status: u16, v: &impl Serialize) -> Resp {
        let body = serde_json::to_vec(v).unwrap_or_default();
        let mut r = Resp { status, headers: vec![("Content-Type".into(), "application/json".into())], body };
        r.private();
        r
    }

    fn header(mut self, k: &str, v: String) -> Resp {
        self.headers.push((k.into(), v));
        self
    }

    /// Headers every portal page carries: no caching, no framing, no referrer.
    fn private(&mut self) {
        for (k, v) in [
            ("Cache-Control", "no-store"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        ] {
            self.headers.push((k.into(), v.into()));
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            303 => "See Other",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            _ => "OK",
        };
        let mut out = format!("HTTP/1.1 {} {reason}\r\nServer: nginx\r\n", self.status);
        for (k, v) in &self.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", self.body.len()));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

// ------------------------------------------------------------------ portal

struct Session {
    until: Instant,
    csrf: String,
}

#[derive(Default)]
struct Fails {
    per_ip: HashMap<String, (u32, Instant)>,
    recent: VecDeque<Instant>,
}

pub struct Admin {
    file: PathBuf,
    /// From SWINGPROXY_ADMIN_PASSWORD: wins over the file.
    env_hash: Option<String>,
    sessions: Mutex<HashMap<String, Session>>,
    fails: Mutex<Fails>,
}

/// What the portal needs from the server.
pub struct View<'a> {
    pub approvals: &'a Approvals,
    pub devices: &'a DeviceStore,
    pub key_mode: bool,
}

#[derive(Deserialize)]
struct Action {
    csrf: String,
    action: String,
    #[serde(default)]
    id: String,
}

#[derive(Serialize)]
struct KeyView {
    name: String,
    id: String,
    created: u64,
    /// disabled in devices.toml
    disabled: bool,
    /// revoked in the portal
    revoked: bool,
}

fn random_token() -> String {
    crate::config::random_hex(32)
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn form_value(body: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    text.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| url_decode(v))
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() => {
                let hex = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
                out.push(hex(b[i + 1]) * 16 + hex(b[i + 2]));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Admin {
    pub fn new(file: PathBuf) -> Admin {
        Admin { file, env_hash: None, sessions: Default::default(), fails: Default::default() }
    }

    /// Uses this hash (from SWINGPROXY_ADMIN_PASSWORD) instead of the file.
    pub fn with_env_hash(mut self, hash: Option<String>) -> Admin {
        self.env_hash = hash;
        self
    }

    pub fn password_from_env(&self) -> bool {
        self.env_hash.is_some()
    }

    pub fn has_password(&self) -> bool {
        self.env_hash.is_some() || has_password(&self.file)
    }

    fn check(&self, pw: &str) -> bool {
        match &self.env_hash {
            Some(h) => verify(h, pw, "SWINGPROXY_ADMIN_PASSWORD"),
            None => check_password(&self.file, pw),
        }
    }

    /// Drops expired sessions and old failures.
    pub fn prune(&self) {
        let now = Instant::now();
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, s| s.until > now);
        let mut f = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        f.per_ip.retain(|_, (_, last)| now.duration_since(*last) < IP_LOCK);
        while f.recent.front().is_some_and(|t| now.duration_since(*t) > GLOBAL_WINDOW) {
            f.recent.pop_front();
        }
    }

    fn session_csrf(&self, req: &Req) -> Option<(String, String)> {
        let sid = req.cookie(SESSION_COOKIE)?;
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let (k, s) = sessions.iter().find(|(k, _)| ct_eq(k, sid))?;
        (s.until > Instant::now()).then(|| (k.clone(), s.csrf.clone()))
    }

    fn locked(&self, ip: &str) -> bool {
        self.prune();
        let f = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        f.recent.len() >= GLOBAL_FAILS || f.per_ip.get(ip).is_some_and(|(n, _)| *n >= IP_FAILS)
    }

    fn failed(&self, ip: &str) {
        let now = Instant::now();
        let mut f = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        let e = f.per_ip.entry(ip.to_string()).or_insert((0, now));
        e.0 += 1;
        e.1 = now;
        f.recent.push_back(now);
    }

    fn login_page(&self, note: &str) -> Resp {
        let field = r#"<form method="post" autocomplete="off" style="text-align:center;margin-top:48px"><input type="password" name="password" autofocus aria-label="password" style="border:0;border-bottom:1px solid #ccc;outline:0;width:200px;font:inherit;background:transparent;color:#666"></form>"#;
        let note = if note.is_empty() { String::new() } else { format!(r#"<p style="text-align:center;color:#999;font-size:12px">{note}</p>"#) };
        let body = NOT_FOUND_BODY.replace("</body>", &format!("{field}{note}</body>"));
        let mut r = Resp::html(404, body);
        r.private();
        r.header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'".into())
    }

    /// Answers a plain HTTP request to the secret path.
    pub fn http(&self, req: &Req, view: &View) -> Resp {
        if let Some((sid, csrf)) = self.session_csrf(req) {
            return self.portal(req, view, &sid, &csrf);
        }
        if req.cookie(GATE_COOKIE) != Some(GATE_VALUE) {
            return Resp::not_found();
        }
        match req.method.as_str() {
            "GET" | "HEAD" => self.login_page(""),
            "POST" => self.login(req),
            _ => Resp::not_found(),
        }
    }

    fn login(&self, req: &Req) -> Resp {
        if self.locked(&req.ip) {
            tracing::warn!(client = %req.ip, "admin login locked (too many wrong passwords)");
            return self.login_page("coba lagi nanti");
        }
        let pw = form_value(&req.body, "password").unwrap_or_default();
        if !self.has_password() {
            return self.login_page("belum ada password admin: isi SWINGPROXY_ADMIN_PASSWORD di .env, atau swingproxy-server admin password");
        }
        if pw.is_empty() || !self.check(&pw) {
            self.failed(&req.ip);
            tracing::warn!(client = %req.ip, "admin login: wrong password");
            return self.login_page("salah");
        }
        let sid = random_token();
        {
            let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if s.len() >= MAX_SESSIONS {
                if let Some(oldest) = s.iter().min_by_key(|(_, v)| v.until).map(|(k, _)| k.clone()) {
                    s.remove(&oldest);
                }
            }
            s.insert(sid.clone(), Session { until: Instant::now() + SESSION_TTL, csrf: random_token() });
        }
        self.fails.lock().unwrap_or_else(|e| e.into_inner()).per_ip.remove(&req.ip);
        tracing::info!(client = %req.ip, "admin logged in");
        let mut r = Resp { status: 303, headers: vec![("Location".into(), req.path.clone())], body: Vec::new() };
        r.private();
        r.header(
            "Set-Cookie",
            format!("{SESSION_COOKIE}={sid}; Path={}; Max-Age={}; HttpOnly; Secure; SameSite=Strict", req.path, SESSION_TTL.as_secs()),
        )
    }

    fn portal(&self, req: &Req, view: &View, sid: &str, csrf: &str) -> Resp {
        match req.method.as_str() {
            "GET" | "HEAD" if req.query_has("api") == Some("state") => Resp::json(200, &self.state(view)),
            "GET" | "HEAD" => {
                let nonce = crate::config::random_hex(16);
                let html = PORTAL_HTML.replace("{{NONCE}}", &nonce).replace("{{CSRF}}", csrf).replace("{{VERSION}}", env!("CARGO_PKG_VERSION"));
                let mut r = Resp::html(200, html);
                r.private();
                r.header(
                    "Content-Security-Policy",
                    format!(
                        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; \
                         form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
                    ),
                )
            }
            "POST" => self.act(req, view, sid, csrf),
            _ => Resp::not_found(),
        }
    }

    fn act(&self, req: &Req, view: &View, sid: &str, csrf: &str) -> Resp {
        let Ok(a) = serde_json::from_slice::<Action>(&req.body) else {
            return Resp::json(400, &serde_json::json!({"ok": false, "error": "permintaan tidak valid"}));
        };
        if !ct_eq(&a.csrf, csrf) {
            return Resp::json(403, &serde_json::json!({"ok": false, "error": "sesi tidak valid, muat ulang halaman"}));
        }
        let a_ = view.approvals;
        let pc = a_.name_of(&a.id).unwrap_or_default();
        let ok = match a.action.as_str() {
            "allow" => a_.set_status_by(&a.id, Status::Allowed, &req.ip).is_some(),
            "disable" => a_.set_status_by(&a.id, Status::Disabled, &req.ip).is_some(),
            "delete" => a_.remove(&a.id),
            "revoke_key" | "restore_key" => {
                let known = view.devices.list().iter().any(|d| d.id == a.id);
                if known {
                    a_.set_key_revoked(&a.id, a.action == "revoke_key");
                }
                known
            }
            "logout" => {
                self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(sid);
                return Resp::json(200, &serde_json::json!({"ok": true})).header(
                    "Set-Cookie",
                    format!("{SESSION_COOKIE}=; Path={}; Max-Age=0; HttpOnly; Secure; SameSite=Strict", req.path),
                );
            }
            _ => false,
        };
        tracing::info!(client = %req.ip, action = %a.action, id = %a.id, pc = %pc, ok, "admin action");
        Resp::json(if ok { 200 } else { 400 }, &serde_json::json!({"ok": ok}))
    }

    fn state(&self, view: &View) -> serde_json::Value {
        let snap = view.approvals.snapshot();
        let keys: Vec<KeyView> = view
            .devices
            .list()
            .into_iter()
            .map(|d| KeyView { revoked: snap.revoked_keys.contains(&d.id), name: d.name, id: d.id, created: d.created, disabled: d.disabled })
            .collect();
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "now": crate::approval::now(),
            "require_approval": view.approvals.require(),
            "persistent": view.approvals.persistent(),
            "key_mode": view.key_mode,
            "pcs": snap.pcs,
            "live": snap.live,
            "keys": keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let dir = std::env::temp_dir().join(format!("swp-admin-{}", crate::config::random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("admin.toml");
        assert!(set_password(&f, "pendek").is_err(), "too short");
        assert!(!has_password(&f));
        set_password(&f, "kata-sandi-panjang").unwrap();
        assert!(check_password(&f, "kata-sandi-panjang"));
        assert!(!check_password(&f, "kata-sandi-salah!!"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn password_from_env() {
        assert_eq!(hash_from_env(None).unwrap(), None);
        assert_eq!(hash_from_env(Some("  ")).unwrap(), None);
        assert!(hash_from_env(Some("pendek")).is_err(), "too short");
        let h = hash_from_env(Some("kata-sandi-env-123\r\n")).unwrap().unwrap();
        assert!(h.starts_with("$argon2"));
        assert_eq!(hash_from_env(Some(&h)).unwrap().as_deref(), Some(h.as_str()), "a hash is used as it is");
        assert!(hash_from_env(Some("$argon2id$rusak")).is_err());
        // the env password wins over the file
        let dir = std::env::temp_dir().join(format!("swp-admin-env-{}", crate::config::random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("admin.toml");
        set_password(&f, "kata-sandi-file-1").unwrap();
        let a = Admin::new(f.clone()).with_env_hash(Some(h));
        assert!(a.has_password() && a.password_from_env());
        assert!(a.check("kata-sandi-env-123"));
        assert!(!a.check("kata-sandi-file-1"));
        assert!(Admin::new(f).check("kata-sandi-file-1"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn decode_form() {
        assert_eq!(form_value(b"password=a%2Bb+c%25&x=1", "password").as_deref(), Some("a+b c%"));
        assert_eq!(url_decode("%zz%4"), "%zz%4");
        assert_eq!(url_decode("%+1"), "% 1", "'+' is not a hex digit");
        assert_eq!(url_decode("%41"), "A");
    }

    #[test]
    fn cookies() {
        let r = Req { headers: vec![("cookie".into(), "a=1; swingpro=administrator; b=2".into())], ..Default::default() };
        assert_eq!(r.cookie("swingpro"), Some("administrator"));
        assert_eq!(r.cookie("c"), None);
    }
}
