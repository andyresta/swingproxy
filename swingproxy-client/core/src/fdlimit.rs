//! Open file limit (macOS, Linux).
//!
//! In full VPN mode every connection of the machine goes through this process
//! and takes several sockets here (tun2proxy, the local proxy, DNS). macOS
//! starts programs with a limit of 256 open files: a browser alone can use
//! that up. Then nothing connects any more ("Too many open files") and even
//! looking up the network fails, which looks like the network is gone.

/// Enough for tun2proxy's session limit (4096) with a few sockets each. Also
/// below macOS's default `kern.maxfilesperproc`, which caps the soft limit.
#[cfg(unix)]
const WANTED: u64 = 32_768;

/// The soft limit to ask for. Never lowers it, never above the hard limit.
#[cfg(unix)]
fn target(soft: u64, hard: u64, per_process: Option<u64>) -> u64 {
    WANTED.min(hard).min(per_process.unwrap_or(u64::MAX)).max(soft)
}

/// macOS refuses a soft limit above this, whatever the hard limit says.
#[cfg(target_os = "macos")]
fn per_process_max() -> Option<u64> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&v);
    // SAFETY: `v` and `len` are valid for the call and `len` is the size of `v`.
    let r = unsafe { libc::sysctlbyname(c"kern.maxfilesperproc".as_ptr(), (&raw mut v).cast(), &mut len, std::ptr::null_mut(), 0) };
    (r == 0 && v > 0).then_some(v as u64)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn per_process_max() -> Option<u64> {
    None
}

/// Raises this process's open file limit; call it once at start, after
/// logging is set up. Failing is not fatal: the old limit stays.
#[cfg(unix)]
pub fn raise() {
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `lim` is a valid rlimit for both calls.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        tracing::warn!("batas file terbuka tidak bisa dibaca: {}", std::io::Error::last_os_error());
        return;
    }
    let before = lim.rlim_cur;
    let want = target(before, lim.rlim_max, per_process_max());
    if want == before {
        return;
    }
    lim.rlim_cur = want;
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } == 0 {
        tracing::info!("batas file terbuka dinaikkan: {before} -> {want}");
    } else {
        tracing::warn!("batas file terbuka tetap {before}: {}", std::io::Error::last_os_error());
    }
}

/// Windows has no such limit on sockets.
#[cfg(not(unix))]
pub fn raise() {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn target_limit() {
        assert_eq!(target(256, u64::MAX, Some(61_440)), WANTED, "macOS default");
        assert_eq!(target(256, u64::MAX, Some(10_240)), 10_240, "capped by the kernel");
        assert_eq!(target(256, 4096, None), 4096, "capped by the hard limit");
        assert_eq!(target(100_000, u64::MAX, None), 100_000, "never lowered");
    }

    #[test]
    fn raised_for_this_process() {
        raise();
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
        assert_eq!(lim.rlim_cur, target(lim.rlim_cur, lim.rlim_max, per_process_max()));
    }
}
