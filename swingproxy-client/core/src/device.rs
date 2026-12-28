//! Who this computer is, for the server admin: a stable id, its name and OS.
//! Sent with every tunnel handshake, so the admin can allow each PC once.
//!
//! The id is derived from the operating system's machine id (Windows
//! MachineGuid, Linux /etc/machine-id, macOS IOPlatformUUID) and hashed, so
//! the raw machine id never leaves the PC. The app and the Windows service see
//! the same id, and it survives reinstalling SwingPRO.

use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// 32 hex characters, the same on every run on this computer.
pub fn id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        let seed = machine_id().unwrap_or_else(|| {
            tracing::warn!("machine id not found: the device id comes from the computer name");
            format!("name:{}", crate::jumper::computer_name())
        });
        let digest = Sha256::digest(format!("swingpro-device-id:{}", seed.trim().to_ascii_lowercase()).as_bytes());
        digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
    })
}

/// The computer name as an HTTP header value (visible ASCII; others become '?').
pub fn name() -> String {
    ascii(&crate::jumper::computer_name(), 64)
}

/// e.g. "windows x86_64".
pub fn os() -> String {
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

fn ascii(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(max).collect::<String>().trim().to_string()
}

#[cfg(windows)]
fn machine_id() -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (key, value) = (wide(r"SOFTWARE\Microsoft\Cryptography"), wide("MachineGuid"));
    let mut buf = [0u16; 128];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: all pointers are valid for the given sizes; the value is a REG_SZ.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    let n = (size as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]).trim_end_matches('\0').trim().to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(target_os = "macos")]
fn machine_id() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let uuid = line.rsplit('"').nth(1)?.trim().to_string();
    (!uuid.is_empty()).then_some(uuid)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
}

#[cfg(not(any(windows, unix)))]
fn machine_id() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_hex_id() {
        let a = id();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(a, id());
        assert!(machine_id().is_some(), "this test machine should have a machine id");
    }

    #[test]
    fn header_safe_names() {
        assert_eq!(ascii("Kantor-PC", 64), "Kantor-PC");
        assert_eq!(ascii("Café\u{1}PC", 64), "Caf??PC");
        assert_eq!(ascii("abcdef", 3), "abc");
        assert!(!name().is_empty());
    }
}
