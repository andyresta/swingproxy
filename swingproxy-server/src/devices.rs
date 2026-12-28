//! Per-device keys. Each device gets its own token `ID.SECRET`; the server only
//! stores SHA-256(SECRET), so a leaked devices.toml does not leak working keys.
//! The file is re-read when it changes, so `device remove` takes effect for new
//! connections without a restart.

use crate::config::random_hex;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    pub id: String,
    pub secret_sha256: String,
    /// unix seconds
    pub created: u64,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DevicesFile {
    #[serde(default, rename = "device")]
    devices: Vec<Device>,
}

fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn load(path: &Path) -> Result<Vec<Device>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(toml::from_str::<DevicesFile>(&text)?.devices),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

fn save(path: &Path, devices: Vec<Device>) -> Result<()> {
    let text = toml::to_string_pretty(&DevicesFile { devices })?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, format!("# Managed by `swingproxy-server device ...`\n{text}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Creates a device and returns its token (shown once, never stored).
pub fn add(path: &Path, name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        bail!("device name must be 1..64 characters");
    }
    let mut devices = load(path)?;
    if devices.iter().any(|d| d.name == name) {
        bail!("a device named '{name}' already exists (remove it first to issue a new key)");
    }
    let id = random_hex(6);
    let secret = random_hex(24);
    let created = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    devices.push(Device { name: name.to_string(), id: id.clone(), secret_sha256: hash_secret(&secret), created, disabled: false });
    save(path, devices)?;
    Ok(format!("{id}.{secret}"))
}

pub fn remove(path: &Path, name: &str) -> Result<()> {
    let mut devices = load(path)?;
    let before = devices.len();
    devices.retain(|d| d.name != name);
    if devices.len() == before {
        bail!("no device named '{name}'");
    }
    save(path, devices)
}

pub struct DeviceStore {
    path: PathBuf,
    cache: Mutex<(Option<SystemTime>, Vec<Device>)>,
}

impl DeviceStore {
    pub fn new(path: PathBuf) -> Self {
        DeviceStore { path, cache: Mutex::new((None, Vec::new())) }
    }

    fn fresh(&self) -> std::sync::MutexGuard<'_, (Option<SystemTime>, Vec<Device>)> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let mtime = std::fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        if mtime != cache.0 || cache.0.is_none() {
            match load(&self.path) {
                Ok(list) => *cache = (mtime, list),
                Err(e) => tracing::warn!("cannot read {}: {e}", self.path.display()),
            }
        }
        cache
    }

    /// Returns the device if `token` is valid.
    pub fn verify(&self, token: &str) -> Option<Device> {
        let (id, secret) = token.trim().split_once('.')?;
        let cache = self.fresh();
        let dev = cache.1.iter().find(|d| d.id == id && !d.disabled)?;
        let got = hash_secret(secret);
        ct_eq(got.as_bytes(), dev.secret_sha256.as_bytes()).then(|| dev.clone())
    }

    /// All devices (keys), as in devices.toml.
    pub fn list(&self) -> Vec<Device> {
        self.fresh().1.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_verify_remove() {
        let dir = std::env::temp_dir().join(format!("swingproxy-test-{}", random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("devices.toml");
        let token = add(&path, "laptop").unwrap();
        assert!(add(&path, "laptop").is_err());
        let store = DeviceStore::new(path.clone());
        assert_eq!(store.verify(&token).map(|d| d.name).as_deref(), Some("laptop"));
        assert_eq!(store.list().len(), 1);
        assert!(store.verify("bad.token").is_none());
        let (id, _) = token.split_once('.').unwrap();
        assert!(store.verify(&format!("{id}.wrong")).is_none());
        std::thread::sleep(std::time::Duration::from_millis(20));
        remove(&path, "laptop").unwrap();
        // Force mtime change detection even on coarse filesystems.
        store.cache.lock().unwrap().0 = None;
        assert!(store.verify(&token).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
