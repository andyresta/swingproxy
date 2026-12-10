//! swingpro-svc: the SwingPRO background service (Windows).
//!
//! Runs full VPN mode as SYSTEM so the app does not need Administrator:
//! the installer installs it once (`install`), the app talks to it over a
//! named pipe (see `swingproxy_core::service`).
//!
//!   swingpro-svc install     install or update the service and start it (admin)
//!   swingpro-svc uninstall   stop it (disconnects, restores the network) and remove it (admin)
//!   swingpro-svc stop        stop it, e.g. before files are replaced (admin)
//!   swingpro-svc console     run in this console instead of as a service (admin, for debugging)
//!   swingpro-svc run         used by the service manager

#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    win::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("swingpro-svc hanya untuk Windows");
    std::process::exit(1);
}
