//! Administrator / root detection (needed for full VPN mode).

#[cfg(windows)]
pub fn is_elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(unix)]
pub fn is_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn elevation_hint() -> &'static str {
    if cfg!(windows) {
        "Mode VPN penuh butuh hak Administrator. Klik \"Jalankan sebagai Administrator\"."
    } else if cfg!(target_os = "macos") {
        "Mode VPN penuh butuh hak administrator. Klik \"Jalankan sebagai Administrator\", lalu masukkan password Mac (di Terminal: sudo)."
    } else {
        "Mode VPN penuh butuh hak root. Klik \"Jalankan sebagai Administrator\", lalu masukkan password (di Terminal: sudo)."
    }
}

/// The account that started SwingPRO when it now runs as root (relaunched
/// through the password prompt, or with `sudo`): (uid, gid).
#[cfg(unix)]
pub fn invoking_user() -> Option<(u32, u32)> {
    if !is_elevated() {
        return None;
    }
    let num = |k: &str| std::env::var(k).ok()?.parse::<u32>().ok();
    let uid = num("SWINGPRO_UID").or_else(|| num("SUDO_UID"))?;
    let gid = num("SWINGPRO_GID").or_else(|| num("SUDO_GID"))?;
    (uid != 0).then_some((uid, gid))
}

/// A file written while running as root stays the user's (config, caches),
/// so SwingPRO started normally later can still change it.
pub fn give_to_user(path: &std::path::Path) {
    #[cfg(unix)]
    if let Some((uid, gid)) = invoking_user() {
        let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Creates `dir` (and parents) like `create_dir_all`; folders it creates
/// while running as root are given to the user.
pub fn create_user_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut d = Some(dir);
    while let Some(p) = d.filter(|p| !p.as_os_str().is_empty() && !p.exists()) {
        missing.push(p.to_path_buf());
        d = p.parent();
    }
    std::fs::create_dir_all(dir)?;
    for p in missing {
        give_to_user(&p);
    }
    Ok(())
}

/// `'...'` for /bin/sh.
#[cfg(any(unix, test))]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The shell command that starts `exe` as root in the background with the
/// user's identity (`SWINGPRO_UID`/`GID`) and the variables in `env`.
#[cfg(any(unix, test))]
fn root_command(exe: &str, args: &[&str], uid: u32, gid: u32, env: &[(&str, String)]) -> String {
    let mut cmd = format!("SWINGPRO_UID={uid} SWINGPRO_GID={gid}");
    for (k, v) in env {
        cmd.push_str(&format!(" {k}={}", sh_quote(v)));
    }
    cmd.push(' ');
    cmd.push_str(&sh_quote(exe));
    for a in args {
        cmd.push(' ');
        cmd.push_str(&sh_quote(a));
    }
    // In the background, so the password prompt returns at once.
    cmd.push_str(" >/dev/null 2>&1 &");
    cmd
}

/// The AppleScript that runs `command` as root after macOS asks for the password.
#[cfg(any(target_os = "macos", test))]
fn admin_script(command: &str) -> String {
    let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!("do shell script \"{escaped}\" with prompt \"SwingPRO butuh izin administrator untuk mode VPN penuh.\" with administrator privileges")
}

/// What the relaunched SwingPRO needs from the user's session: home and name
/// (same config, same single-instance port) and, on Linux, the desktop
/// (window, tray) it must show up on.
#[cfg(unix)]
fn session_env() -> Vec<(&'static str, String)> {
    const KEYS: &[&str] = &[
        "HOME",
        "USER",
        "LANG",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "DBUS_SESSION_BUS_ADDRESS",
    ];
    KEYS.iter().filter_map(|k| std::env::var(k).ok().map(|v| (*k, v))).collect()
}

#[cfg(unix)]
fn command_for_root(extra_args: &[&str]) -> std::io::Result<String> {
    let exe = std::env::current_exe()?;
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    Ok(root_command(&exe.to_string_lossy(), extra_args, uid, gid, &session_env()))
}

/// Starts this program again as root: macOS shows its own password dialog.
/// Blocks until the user answers. The caller should exit afterwards.
#[cfg(target_os = "macos")]
pub fn relaunch_elevated(extra_args: &[&str]) -> std::io::Result<()> {
    let cmd = command_for_root(extra_args)?;
    let out = std::process::Command::new("/usr/bin/osascript").arg("-e").arg(admin_script(&cmd)).output()?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("-128") {
        Err(std::io::Error::other("Izin administrator dibatalkan"))
    } else {
        Err(std::io::Error::other(format!("Izin administrator gagal: {}", err.trim())))
    }
}

/// Starts this program again as root through pkexec: the desktop (GNOME,
/// KDE, XFCE...) shows its password dialog. Blocks until the user answers.
/// The caller should exit afterwards.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn relaunch_elevated(extra_args: &[&str]) -> std::io::Result<()> {
    let cmd = command_for_root(extra_args)?;
    let out = match std::process::Command::new("pkexec").arg("/bin/sh").arg("-c").arg(&cmd).output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(std::io::Error::other("pkexec tidak ada di sistem ini: jalankan SwingPRO dengan sudo"));
        }
        Err(e) => return Err(e),
    };
    match out.status.code() {
        Some(0) => Ok(()),
        // 126: the dialog was closed or the password refused.
        Some(126) => Err(std::io::Error::other("Izin administrator dibatalkan")),
        _ => {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(std::io::Error::other(format!("Izin administrator gagal: {} (atau jalankan dengan sudo)", err.trim())))
        }
    }
}

/// Starts this program again with administrator rights (shows the UAC
/// prompt). The caller should exit afterwards.
#[cfg(windows)]
pub fn relaunch_elevated(extra_args: &[&str]) -> std::io::Result<()> {
    let exe = std::env::current_exe()?;
    let params = extra_args.iter().map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(" ");
    run_elevated(&exe, &params)
}

/// Starts `exe` with administrator rights: Windows shows the UAC prompt.
/// Returns once the program started (or the prompt was refused).
#[cfg(windows)]
pub fn run_elevated(exe: &std::path::Path, params: &str) -> std::io::Result<()> {
    shell_execute("runas", exe.as_os_str(), Some(params)).map_err(|_| std::io::Error::other("Izin Administrator ditolak atau dibatalkan"))
}

/// Opens `url` in the default browser.
#[cfg(windows)]
pub fn open_url(url: &str) -> std::io::Result<()> {
    shell_execute("open", std::ffi::OsStr::new(url), None).map_err(|_| std::io::Error::other("browser tidak bisa dibuka"))
}

#[cfg(windows)]
fn shell_execute(verb: &str, file: &std::ffi::OsStr, params: Option<&str>) -> Result<(), ()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }
    let verb = wide(std::ffi::OsStr::new(verb));
    let file = wide(file);
    let params = params.map(|p| wide(std::ffi::OsStr::new(p)));
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (r as isize) <= 32 { Err(()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_and_applescript_quoting() {
        assert_eq!(sh_quote("/Applications/SwingPRO.app/Contents/MacOS/swingpro"), "'/Applications/SwingPRO.app/Contents/MacOS/swingpro'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        let s = admin_script("HOME='/Users/a \"b\"' x");
        assert!(s.starts_with("do shell script \"HOME='/Users/a \\\"b\\\"' x\" with prompt"));
        assert!(s.ends_with("with administrator privileges"));
        assert!(admin_script("a\\b").contains("a\\\\b"));
    }

    #[test]
    fn root_command_keeps_identity_and_quotes() {
        let env = [("HOME", "/home/budi".to_string()), ("DISPLAY", ":0".to_string())];
        let c = root_command("/opt/Swing PRO/swingpro", &["--autoconnect", "--config", "/home/budi/x.toml"], 1000, 1000, &env);
        assert_eq!(
            c,
            "SWINGPRO_UID=1000 SWINGPRO_GID=1000 HOME='/home/budi' DISPLAY=':0' '/opt/Swing PRO/swingpro' '--autoconnect' '--config' '/home/budi/x.toml' >/dev/null 2>&1 &"
        );
    }

    #[test]
    fn create_user_dir_creates_parents() {
        let base = std::env::temp_dir().join(format!("swingpro-dir-test-{}", std::process::id()));
        let deep = base.join("a").join("b");
        create_user_dir(&deep).unwrap();
        assert!(deep.is_dir());
        create_user_dir(&deep).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }
}
