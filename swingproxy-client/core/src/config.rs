use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Only apps configured to use the local proxy go through the tunnel.
    /// No admin rights needed.
    #[default]
    Proxy,
    /// Full VPN: all traffic of the machine goes through the tunnel
    /// (needs administrator / root).
    Tun,
}

/// Where tunnelled traffic leaves to the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RouteMode {
    /// Everything through the VPN server. Also what a saved "mix" (a route
    /// mode that no longer exists) becomes.
    #[default]
    #[serde(alias = "mix")]
    Vpn,
    /// Everything through jumpers (other PCs running SwingPRO).
    Jumper,
}

impl RouteMode {
    pub fn uses_vpn(self) -> bool {
        self == RouteMode::Vpn
    }

    pub fn uses_jumpers(self) -> bool {
        self == RouteMode::Jumper
    }
}

/// Desktop app: which layout the window uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UiStyle {
    /// One long settings page, every option explained in place.
    #[default]
    Classic,
    /// Tabs and a short settings menu; explanations open on demand.
    Compact,
}

/// Desktop app: light or dark colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

/// Desktop app: the main colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Tint {
    /// The layout's own colour.
    #[default]
    Default,
    // Pastels.
    Mint,
    Sky,
    Lavender,
    Rose,
    Peach,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    /// `https://KEY@host/path` from `swingproxy-server device add`.
    #[serde(default)]
    pub link: String,
    #[serde(default)]
    pub mode: Mode,
    /// Local SOCKS5 + HTTP proxy address.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Route IPv6 through the tunnel as well (TUN mode).
    #[serde(default)]
    pub ipv6: bool,
    /// Full VPN on Windows: block DNS that would leave outside the VPN
    /// (Windows also asks the Wi-Fi's DNS server, which sees every name).
    #[serde(default = "default_true")]
    pub block_dns_leak: bool,
    /// Full VPN: answer DNS at once with temporary 198.18.x.x addresses
    /// ("fake IP"). Off (the default): names are looked up through the tunnel
    /// and apps get the real addresses (see `dns.rs`). Both keep names away
    /// from the local network's DNS.
    #[serde(default)]
    pub fake_ip: bool,
    /// Drop QUIC (UDP 443) that would go through the VPN, so browsers use
    /// HTTPS over TCP: faster and steadier inside the tunnel.
    #[serde(default = "default_true")]
    pub block_quic: bool,
    /// If the VPN cannot connect (or drops), use the normal network until it
    /// is back, like WARP. Off = never send traffic outside the VPN.
    #[serde(default = "default_true")]
    pub fallback_direct: bool,
    /// How `split_rules` are used: exclude (listed = normal network) or
    /// include (only listed = VPN).
    #[serde(default)]
    pub split_mode: crate::rules::SplitMode,
    /// Domains / IPs with wildcards and CIDR, see `rules.rs`.
    #[serde(default)]
    pub split_rules: Vec<String>,
    /// Desktop app: closing the window hides it to the system tray and the
    /// connection keeps running. Off = closing the window quits.
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    /// Desktop app: layout of the window.
    #[serde(default)]
    pub ui_style: UiStyle,
    /// Desktop app: light, dark, or like the system.
    #[serde(default)]
    pub appearance: Appearance,
    /// Desktop app: main colour.
    #[serde(default)]
    pub tint: Tint,
    /// VPN server, or jumpers (other PCs running SwingPRO).
    #[serde(default)]
    pub route: RouteMode,
    /// The jumpers, checked when added (see `jumper.rs`).
    #[serde(default)]
    pub jumpers: Vec<crate::jumper::JumperEntry>,
    /// Address of the one jumper to use; empty = take turns between the active ones.
    #[serde(default)]
    pub jumper_use: String,
    /// This PC is a jumper for other PCs (listens on port 45445).
    #[serde(default)]
    pub jumper_node: bool,
    /// As a jumper: Jumper Cloud too, PCs paired with a code reach it over
    /// the internet through the SwingPRO server (same server link).
    #[serde(default)]
    pub jumper_node_cloud: bool,
}

fn default_true() -> bool {
    true
}

fn default_listen() -> String {
    "127.0.0.1:1080".into()
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig { link: String::new(), mode: Mode::Proxy, listen: default_listen(), ipv6: false, block_dns_leak: true, fake_ip: false, block_quic: true, fallback_direct: true, split_mode: Default::default(), split_rules: Vec::new(),
            close_to_tray: true,
            ui_style: UiStyle::Classic,
            appearance: Appearance::System,
            tint: Tint::Default,
            route: RouteMode::Vpn,
            jumpers: Vec::new(),
            jumper_use: String::new(),
            jumper_node: false,
            jumper_node_cloud: false,
        }
    }
}

pub fn default_config_path() -> PathBuf {
    let Some(dirs) = directories::ProjectDirs::from("", "", "SwingPRO") else {
        return PathBuf::from("swingpro.toml");
    };
    let path = dirs.config_dir().join("config.toml");
    // The app used to be called SwingProxy: carry its settings over once.
    if !path.exists() {
        if let Some(old) = directories::ProjectDirs::from("", "", "SwingProxy") {
            let old = old.config_dir().join("config.toml");
            if old.is_file() {
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                let _ = std::fs::copy(&old, &path);
            }
        }
    }
    path
}

impl ClientConfig {
    pub fn load(path: &std::path::Path) -> Result<ClientConfig> {
        match std::fs::read_to_string(path) {
            Ok(t) => toml::from_str(&t).with_context(|| format!("invalid config {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ClientConfig::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            crate::privilege::create_user_dir(dir)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        crate::privilege::give_to_user(path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_settings_default_and_round_trip() {
        let old: ClientConfig = toml::from_str("").unwrap();
        assert_eq!((old.ui_style, old.appearance, old.tint), (UiStyle::Classic, Appearance::System, Tint::Default));
        let cfg = ClientConfig { ui_style: UiStyle::Compact, appearance: Appearance::Dark, tint: Tint::Lavender, ..ClientConfig::default() };
        let back: ClientConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
        assert_eq!((back.ui_style, back.appearance, back.tint), (UiStyle::Compact, Appearance::Dark, Tint::Lavender));
    }

    /// Mix no longer exists: a config saved with it (or without a route) uses the VPN.
    #[test]
    fn old_mix_route_becomes_vpn() {
        assert_eq!(ClientConfig::default().route, RouteMode::Vpn);
        let cfg: ClientConfig = toml::from_str("route = \"mix\"").unwrap();
        assert_eq!(cfg.route, RouteMode::Vpn);
        let cfg: ClientConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.route, RouteMode::Vpn);
        assert_eq!(toml::to_string(&cfg).unwrap().lines().find(|l| l.starts_with("route")), Some("route = \"vpn\""));
    }
}
