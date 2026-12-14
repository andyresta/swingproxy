//! SwingPRO patch: tells the application which app socket each proxy
//! connection belongs to, so it can show the app that made it.
//!
//! Called once per session, right after tun2proxy opened its socket to the
//! proxy and before any byte is sent: nothing on the data path changes, and
//! without a hook set this does nothing.

use std::net::SocketAddr;
use std::sync::OnceLock;

/// `(udp, proxy_side_local_addr, app_src_addr)`: `udp` = the session carries
/// UDP (through a SOCKS5 UDP ASSOCIATE), `proxy_side_local_addr` is
/// tun2proxy's own TCP socket towards the proxy (what the proxy sees as peer),
/// `app_src_addr` the original source of the app's packets on the TUN.
pub type SessionHook = fn(bool, SocketAddr, SocketAddr);

static HOOK: OnceLock<SessionHook> = OnceLock::new();

/// Sets the hook (once per process; later calls are ignored).
pub fn set_session_hook(hook: SessionHook) {
    let _ = HOOK.set(hook);
}

pub(crate) fn notify(udp: bool, local: std::io::Result<SocketAddr>, src: SocketAddr) {
    if let (Some(hook), Ok(local)) = (HOOK.get(), local) {
        hook(udp, local, src);
    }
}
