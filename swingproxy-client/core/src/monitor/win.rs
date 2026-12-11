//! Windows: which process owns a socket (the OS's TCP / UDP tables), its
//! program name, and the Windows services it hosts (for svchost.exe).

use super::{App, AppSock};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};

/// A process name is trusted this long (PIDs are reused, rarely that fast).
const PROC_TTL: Duration = Duration::from_secs(60);
/// The list of running services is read again after this.
const SERVICES_TTL: Duration = Duration::from_secs(30);
/// Services named in a group label; more show as "+N".
const SERVICES_SHOWN: usize = 2;

#[derive(Default)]
pub(super) struct Procs {
    names: HashMap<u32, (Instant, Arc<App>)>,
    services: Option<(Instant, HashMap<u32, Vec<String>>)>,
}

impl Procs {
    /// The app owning each socket (`None`: not found, or no socket given).
    pub(super) fn lookup(&mut self, socks: &[Option<AppSock>]) -> Vec<Option<App>> {
        let want_tcp = socks.iter().any(|s| s.is_some_and(|s| !s.udp));
        let want_udp = socks.iter().any(|s| s.is_some_and(|s| s.udp));
        let tcp = if want_tcp { tcp_owners() } else { HashMap::new() };
        let udp = if want_udp { udp_owners() } else { HashMap::new() };
        let now = Instant::now();
        self.names.retain(|_, (t, _)| now.duration_since(*t) < PROC_TTL);
        socks
            .iter()
            .map(|s| {
                let s = (*s)?;
                let pid = if s.udp { udp_owner(&udp, s.addr) } else { tcp.get(&s.addr).copied() }?;
                Some(self.app(pid).as_ref().clone())
            })
            .collect()
    }

    fn app(&mut self, pid: u32) -> Arc<App> {
        if let Some((_, a)) = self.names.get(&pid) {
            return a.clone();
        }
        let app = Arc::new(self.describe(pid));
        self.names.insert(pid, (Instant::now(), app.clone()));
        app
    }

    fn describe(&mut self, pid: u32) -> App {
        if pid == 4 {
            return App { name: "System".into(), path: String::new() };
        }
        let path = image_path(pid).unwrap_or_default();
        let exe = path.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()).map(str::to_string);
        let mut name = exe.unwrap_or_else(|| format!("PID {pid}"));
        let services = self.services_of(pid);
        if !services.is_empty() {
            let mut shown = services.iter().take(SERVICES_SHOWN).cloned().collect::<Vec<_>>().join(", ");
            if services.len() > SERVICES_SHOWN {
                shown.push_str(&format!(" +{}", services.len() - SERVICES_SHOWN));
            }
            name = format!("{name} · {shown}");
        }
        App { name, path }
    }

    fn services_of(&mut self, pid: u32) -> Vec<String> {
        let fresh = self.services.as_ref().is_some_and(|(t, _)| t.elapsed() < SERVICES_TTL);
        if !fresh {
            self.services = Some((Instant::now(), running_services()));
        }
        self.services.as_ref().and_then(|(_, m)| m.get(&pid).cloned()).unwrap_or_default()
    }
}

fn port_of(dw: u32) -> u16 {
    // The port sits in the low 16 bits, in network byte order.
    u16::from_be(dw as u16)
}

/// Calls a "fill this buffer" table API until the buffer is big enough.
fn read_table(call: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Option<Vec<u8>> {
    let mut buf: Vec<u64> = Vec::new(); // u64: aligned for the table structs
    for _ in 0..5 {
        let mut size = (buf.len() * 8) as u32;
        let r = call(buf.as_mut_ptr().cast(), &mut size);
        if r == NO_ERROR && !buf.is_empty() {
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 8) };
            return Some(bytes.to_vec());
        }
        if r != ERROR_INSUFFICIENT_BUFFER && !(r == NO_ERROR && buf.is_empty()) {
            return None;
        }
        // Connections come and go between the two calls: leave some room.
        buf = vec![0u64; (size as usize + 4096).div_ceil(8)];
    }
    None
}

/// The rows of a table that starts with a u32 entry count.
fn rows<T: Copy>(bytes: &[u8]) -> Vec<T> {
    if bytes.len() < 4 {
        return Vec::new();
    }
    let n = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
    // The rows start after the count, aligned for T.
    let start = 4usize.next_multiple_of(std::mem::align_of::<T>());
    let fit = bytes.len().saturating_sub(start) / std::mem::size_of::<T>();
    (0..n.min(fit))
        .map(|i| unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(start + i * std::mem::size_of::<T>()).cast::<T>()) })
        .collect()
}

/// Local address of each TCP socket -> owning process.
fn tcp_owners() -> HashMap<SocketAddr, u32> {
    let mut m = HashMap::new();
    let v4 = read_table(|p, s| unsafe { GetExtendedTcpTable(p, s, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) });
    for r in v4.as_deref().map(rows::<MIB_TCPROW_OWNER_PID>).unwrap_or_default() {
        if r.dwOwningPid != 0 {
            let ip = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
            m.insert(SocketAddr::new(ip.into(), port_of(r.dwLocalPort)), r.dwOwningPid);
        }
    }
    let v6 = read_table(|p, s| unsafe { GetExtendedTcpTable(p, s, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0) });
    for r in v6.as_deref().map(rows::<MIB_TCP6ROW_OWNER_PID>).unwrap_or_default() {
        if r.dwOwningPid != 0 {
            let ip = Ipv6Addr::from(r.ucLocalAddr);
            m.insert(SocketAddr::new(ip.into(), port_of(r.dwLocalPort)), r.dwOwningPid);
        }
    }
    m
}

/// Local address of each UDP socket -> owning process.
fn udp_owners() -> HashMap<SocketAddr, u32> {
    let mut m = HashMap::new();
    let v4 = read_table(|p, s| unsafe { GetExtendedUdpTable(p, s, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0) });
    for r in v4.as_deref().map(rows::<MIB_UDPROW_OWNER_PID>).unwrap_or_default() {
        let ip = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
        m.insert(SocketAddr::new(ip.into(), port_of(r.dwLocalPort)), r.dwOwningPid);
    }
    let v6 = read_table(|p, s| unsafe { GetExtendedUdpTable(p, s, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0) });
    for r in v6.as_deref().map(rows::<MIB_UDP6ROW_OWNER_PID>).unwrap_or_default() {
        let ip = Ipv6Addr::from(r.ucLocalAddr);
        m.insert(SocketAddr::new(ip.into(), port_of(r.dwLocalPort)), r.dwOwningPid);
    }
    m
}

/// UDP sockets are often bound to "any address": match those by port.
fn udp_owner(m: &HashMap<SocketAddr, u32>, a: SocketAddr) -> Option<u32> {
    let any: IpAddr = if a.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    m.get(&a).or_else(|| m.get(&SocketAddr::new(any, a.port()))).copied()
}

fn image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

unsafe fn wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

/// Process id -> display names of the services running in it.
fn running_services() -> HashMap<u32, Vec<String>> {
    let mut m: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return m;
        }
        let mut buf: Vec<u64> = vec![0; 64 * 1024 / 8];
        let mut resume = 0u32;
        loop {
            let (mut needed, mut count) = (0u32, 0u32);
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                std::ptr::null(),
            ) != 0;
            let err = if ok { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32 };
            if !ok && err != ERROR_MORE_DATA {
                break;
            }
            let list = std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize);
            for s in list {
                let pid = s.ServiceStatusProcess.dwProcessId;
                if pid != 0 {
                    let name = wide(s.lpDisplayName);
                    let name = if name.is_empty() { wide(s.lpServiceName) } else { name };
                    m.entry(pid).or_default().push(name);
                }
            }
            if ok {
                break;
            }
            if count == 0 {
                // Not even one entry fits: grow the buffer.
                buf = vec![0; (needed as usize).div_ceil(8) + buf.len()];
            }
        }
        CloseServiceHandle(scm);
    }
    for v in m.values_mut() {
        v.sort();
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_owner_of_a_tcp_socket() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_s, _) = l.accept().unwrap();
        let mut p = Procs::default();
        let found = p.lookup(&[Some(AppSock { addr: c.local_addr().unwrap(), udp: false }), None]);
        let me = found[0].clone().expect("own socket found");
        let exe = std::env::current_exe().unwrap();
        assert_eq!(me.name, exe.file_name().unwrap().to_string_lossy());
        assert!(found[1].is_none());
    }

    #[test]
    fn finds_the_owner_of_a_udp_socket_bound_to_any() {
        let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = u.local_addr().unwrap().port();
        // Asked by the address the packets came from, not the bound one.
        let from = SocketAddr::from(([10, 0, 0, 33], port));
        let found = Procs::default().lookup(&[Some(AppSock { addr: from, udp: true })]);
        assert!(found[0].as_ref().is_some_and(|a| !a.path.is_empty()));
    }

    #[test]
    fn services_are_listed() {
        // The service manager itself always runs services (e.g. in svchost).
        assert!(!running_services().is_empty());
    }
}
