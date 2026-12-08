//! Windows: the GUI app has no console, so every command the TUN setup runs
//! (`netsh`, `route`, ...) would pop up a cmd window of its own. Give the app
//! a console that has no window; child processes inherit it and stay hidden.

#[cfg(windows)]
pub fn hide_child_consoles() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Console::{AttachConsole, GetConsoleWindow};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // Started from a terminal (or a debug build): children already share that console.
    if unsafe { !GetConsoleWindow().is_null() } {
        return;
    }
    // A process started with CREATE_NO_WINDOW gets a console without a window.
    // Attach to that console; it stays alive while we are attached, so the
    // helper process can go right away.
    let mut child = match Command::new("cmd.exe")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("hidden console: cannot start helper: {e}");
            return;
        }
    };
    let mut attached = false;
    for _ in 0..20 {
        if unsafe { AttachConsole(child.id()) } != 0 {
            attached = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    if !attached {
        tracing::debug!("hidden console: attach failed, cmd windows may flash in VPN mode");
    }
}

#[cfg(not(windows))]
pub fn hide_child_consoles() {}
