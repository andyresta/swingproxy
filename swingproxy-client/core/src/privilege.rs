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
        "Mode VPN penuh butuh hak root. Jalankan dari Terminal: sudo ./swingpro"
    } else {
        "Mode VPN penuh butuh hak root. Jalankan dengan: sudo swingpro (atau pkexec swingpro)"
    }
}

/// Starts this program again with administrator rights (shows the UAC
/// prompt). The caller should exit afterwards.
#[cfg(windows)]
pub fn relaunch_elevated(extra_args: &[&str]) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }
    let exe = std::env::current_exe()?;
    let params = extra_args.iter().map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(" ");
    let verb = wide(std::ffi::OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let params = wide(std::ffi::OsStr::new(&params));
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (r as isize) <= 32 {
        return Err(std::io::Error::other("Izin Administrator ditolak atau dibatalkan"));
    }
    Ok(())
}
