use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// How clients prove they may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// Every device has its own key (`device add`), sent with the request.
    #[default]
    Key,
    /// No keys: knowing the secret path is enough. The path is the password.
    Path,
}

/// Shortest path accepted in `auth = "path"` mode ("/" + 12 characters).
pub const MIN_OPEN_PATH: usize = 13;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Address to listen on. Behind nginx keep it on 127.0.0.1.
    pub listen: String,
    /// Secret URL path of the tunnel endpoint, e.g. "/a1b2c3d4e5f6".
    /// Must match the nginx `location`.
    pub path: String,
    /// Public address clients use, e.g. "https://vpn.example.com".
    /// Only used to print connection links.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Certificate chain (PEM). Set together with `tls_key` to let the server
    /// terminate TLS itself instead of running behind nginx.
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    /// Allow clients to reach private / loopback addresses (your VPS's own
    /// services, LAN ranges). Off by default.
    #[serde(default)]
    pub allow_private: bool,
    /// `key` (default): per-device keys. `path`: no keys, the secret path is enough.
    #[serde(default)]
    pub auth: AuthMode,
    /// Device list, relative to the config file's directory.
    #[serde(default = "default_devices_file")]
    pub devices_file: PathBuf,
    /// A computer connecting for the first time waits until the admin allows
    /// it in the portal (the secret path, opened in a browser). On by default.
    #[serde(default = "default_true")]
    pub require_approval: bool,
    /// Admin password hash (`swingproxy-server admin password`), relative to
    /// the config file's directory.
    #[serde(default = "default_admin_file")]
    pub admin_file: PathBuf,
    /// Where the server writes its own state (approvals.toml). Default: the
    /// systemd state directory ($STATE_DIRECTORY) or else the config directory.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
}

fn default_devices_file() -> PathBuf {
    PathBuf::from("devices.toml")
}

fn default_admin_file() -> PathBuf {
    PathBuf::from("admin.toml")
}

fn default_true() -> bool {
    true
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config {} (run `swingproxy-server init` first)", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).with_context(|| format!("invalid config {}", path.display()))?;
        cfg.apply_env(|k| std::env::var(k).ok());
        cfg.validate()?;
        Ok(cfg)
    }

    /// Environment variables override the file (handy with Docker):
    /// `SWINGPROXY_PATH`, `SWINGPROXY_PUBLIC_URL`, `SWINGPROXY_LISTEN`,
    /// `SWINGPROXY_AUTH` (`key` or `path`; `none`/`open` mean `path`).
    /// Empty values are ignored.
    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) {
        let get = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        if let Some(p) = get("SWINGPROXY_PATH") {
            self.path = normalize_path(&p);
        }
        if let Some(u) = get("SWINGPROXY_PUBLIC_URL") {
            self.public_url = Some(u);
        }
        if let Some(l) = get("SWINGPROXY_LISTEN") {
            self.listen = l;
        }
        if let Some(a) = get("SWINGPROXY_AUTH") {
            self.auth = match a.to_ascii_lowercase().as_str() {
                "path" | "none" | "open" | "false" | "0" | "off" => AuthMode::Path,
                _ => AuthMode::Key,
            };
        }
        if let Some(a) = get("SWINGPROXY_APPROVAL") {
            self.require_approval = !matches!(a.to_ascii_lowercase().as_str(), "off" | "false" | "0" | "no" | "tidak");
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.path.starts_with('/') || self.path.len() < 2 {
            bail!("`path` must start with '/' and not be just '/'");
        }
        if !self.path[1..].chars().all(|c| c.is_ascii_alphanumeric() || "-._~/".contains(c)) || self.path.contains("//") {
            bail!("`path` may only contain letters, digits and - . _ ~ / (got {:?})", self.path);
        }
        if self.auth == AuthMode::Path && self.path.len() < MIN_OPEN_PATH {
            bail!(
                "without keys (auth = path) the path is the password: use at least {} characters after '/', e.g. /{} (got {:?})",
                MIN_OPEN_PATH - 1,
                random_hex(8),
                self.path
            );
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            bail!("set both `tls_cert` and `tls_key`, or neither");
        }
        Ok(())
    }

    pub fn devices_path(&self, config_path: &Path) -> PathBuf {
        if self.devices_file.is_absolute() {
            self.devices_file.clone()
        } else {
            config_dir(config_path).join(&self.devices_file)
        }
    }

    pub fn admin_path(&self, config_path: &Path) -> PathBuf {
        if self.admin_file.is_absolute() { self.admin_file.clone() } else { config_dir(config_path).join(&self.admin_file) }
    }

    /// The directory for approvals.toml: `state_dir`, else systemd's
    /// $STATE_DIRECTORY, else the config directory.
    pub fn state_path(&self, config_path: &Path, env_state_dir: Option<String>) -> PathBuf {
        let dir = self
            .state_dir
            .clone()
            .or_else(|| env_state_dir.filter(|s| !s.trim().is_empty()).map(|s| PathBuf::from(s.split(':').next().unwrap_or(&s))))
            .unwrap_or_else(|| config_dir(config_path));
        dir.join("approvals.toml")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)?;
        let header = "# SwingProxy server config. See README for all options.\n";
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, format!("{header}{text}"))?;
        Ok(())
    }

    /// Builds the link a client pastes in: `https://TOKEN@host[:port]/path`,
    /// or `https://host[:port]/path` without a token (`auth = path`).
    /// `http://` when the public URL has no TLS, for local testing.
    pub fn client_link(&self, token: Option<&str>) -> Option<String> {
        let url = self.public_url.as_deref()?.trim().trim_end_matches('/');
        let (rest, tls) = if let Some(r) = url.strip_prefix("wss://") {
            (r, true)
        } else if let Some(r) = url.strip_prefix("ws://") {
            (r, false)
        } else if let Some(r) = url.strip_prefix("https://") {
            (r, true)
        } else if let Some(r) = url.strip_prefix("http://") {
            (r, false)
        } else {
            (url, true)
        };
        let hostport = rest.split('/').next().unwrap_or(rest);
        let scheme = if tls { "https" } else { "http" };
        let cred = token.map(|t| format!("{t}@")).unwrap_or_default();
        Some(format!("{scheme}://{cred}{hostport}{}", self.path))
    }
}

/// "rahasia/" -> "/rahasia" (leading slash added, trailing slash removed).
pub fn normalize_path(raw: &str) -> String {
    let p = raw.trim().trim_end_matches('/');
    if p.starts_with('/') { p.to_string() } else { format!("/{p}") }
}

pub fn config_dir(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

pub fn default_config_path() -> PathBuf {
    if cfg!(unix) { PathBuf::from("/etc/swingproxy/server.toml") } else { PathBuf::from("server.toml") }
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("OS random generator unavailable");
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(url: &str) -> Config {
        Config {
            listen: "127.0.0.1:9443".into(),
            path: "/abc".into(),
            public_url: Some(url.into()),
            tls_cert: None,
            tls_key: None,
            allow_private: false,
            auth: AuthMode::Key,
            devices_file: default_devices_file(),
            require_approval: true,
            admin_file: default_admin_file(),
            state_dir: None,
        }
    }

    #[test]
    fn old_config_gets_new_defaults() {
        let c: Config = toml::from_str("listen = \"127.0.0.1:9443\"\npath = \"/abc\"\n").unwrap();
        assert!(c.require_approval);
        assert_eq!(c.admin_path(Path::new("/etc/swingproxy/server.toml")), Path::new("/etc/swingproxy/admin.toml"));
        let p = Path::new("/etc/swingproxy/server.toml");
        assert_eq!(c.state_path(p, Some("/var/lib/swingproxy".into())), Path::new("/var/lib/swingproxy/approvals.toml"));
        assert_eq!(c.state_path(p, None), Path::new("/etc/swingproxy/approvals.toml"));
        let mut c = c;
        c.apply_env(|k| (k == "SWINGPROXY_APPROVAL").then(|| "off".to_string()));
        assert!(!c.require_approval);
    }

    #[test]
    fn env_overrides() {
        let mut c = cfg("https://vpn.example.com");
        c.apply_env(|k| match k {
            "SWINGPROXY_PATH" => Some(" jalur-saya/ ".into()),
            "SWINGPROXY_PUBLIC_URL" => Some("https://elearning.example.com".into()),
            "SWINGPROXY_LISTEN" => Some("".into()),
            _ => None,
        });
        assert_eq!(c.path, "/jalur-saya");
        assert_eq!(c.listen, "127.0.0.1:9443", "empty value is ignored");
        assert_eq!(c.client_link(Some("t.k")).unwrap(), "https://t.k@elearning.example.com/jalur-saya");
        c.validate().unwrap();

        for bad in ["/a b", "/a;b", "/a{b", "//x", "/"] {
            let mut c = cfg("x");
            c.path = bad.into();
            assert!(c.validate().is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn open_mode() {
        let mut c = cfg("https://vpn.example.com");
        c.apply_env(|k| (k == "SWINGPROXY_AUTH").then(|| "path".to_string()));
        assert_eq!(c.auth, AuthMode::Path);
        assert!(c.validate().is_err(), "short path must be refused without keys");
        c.path = "/rahasia-panjang-123".into();
        c.validate().unwrap();
        assert_eq!(c.client_link(None).unwrap(), "https://vpn.example.com/rahasia-panjang-123");
    }

    #[test]
    fn links() {
        assert_eq!(cfg("wss://vpn.example.com/").client_link(Some("t.k")).unwrap(), "https://t.k@vpn.example.com/abc");
        assert_eq!(cfg("ws://127.0.0.1:9443").client_link(Some("t.k")).unwrap(), "http://t.k@127.0.0.1:9443/abc");
        assert_eq!(cfg("vpn.example.com:8443").client_link(Some("t.k")).unwrap(), "https://t.k@vpn.example.com:8443/abc");
    }
}
