//! Windows network plumbing for full VPN mode (used instead of tproxy-config,
//! which deletes every default route on exit and recreates one at metric 200).
//!
//! * Routes `0.0.0.0/1` + `128.0.0.0/1` and `::/1` + `8000::/1` into the TUN.
//!   They are more specific than any default route, so they win without
//!   touching the computer's own routes: nothing has to be restored later.
//!   IPv6 is captured too, so it can never leave outside the VPN.
//! * Bypass routes (VPN server, split tunnel ranges) via the physical gateway,
//!   moved when the network changes (other Wi-Fi, cable, waking from sleep).
//! * DNS: the TUN's DNS server is the virtual DNS, and a firewall (WFP) rule
//!   blocks DNS (port 53) on every other interface. The rule lives in a
//!   *dynamic* WFP session: Windows deletes it when the process ends, even
//!   after a crash or a forced kill.
//! * Every route added is written to `netstate.toml`; a crash leaves it
//!   behind and the next start removes those routes.

use serde::{Deserialize, Serialize};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, FWP_E_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, ADDRESS_FAMILY, IpDadStatePreferred, MIB_IPPROTO_NETMGMT, SOCKADDR_INET};

/// The TUN's DNS server: every DNS packet that enters the TUN is answered
/// (tun2proxy's virtual DNS, or `dns.rs`).
pub use crate::dns::TUN_DNS;
/// Private (ULA) IPv6 address of the TUN, so IPv6 traffic can be routed into it.
const TUN_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd53, 0x5750, 0x524f, 0, 0, 0, 0, 2);

/// One route we added. `gw = None`: on-link (straight into the interface).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub dest: IpAddr,
    pub len: u8,
    pub ifindex: u32,
    pub gw: Option<IpAddr>,
}

fn win_err(what: &str, code: u32) -> io::Error {
    io::Error::other(format!("{what}: kode {code} ({})", io::Error::from_raw_os_error(code as i32)))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    // Writing union fields is safe.
    match ip {
        IpAddr::V4(v4) => {
            s.Ipv4.sin_family = AF_INET;
            s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            s.Ipv6.sin6_family = AF_INET6;
            s.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    s
}

fn from_sockaddr(s: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match s.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(s.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(s.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn unspecified_like(ip: IpAddr) -> IpAddr {
    if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() }
}

/// Index and LUID of the interface called `alias` (e.g. the TUN).
pub fn iface_by_alias(alias: &str) -> Option<(u32, NET_LUID_LH)> {
    let name = wide(alias);
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) } != 0 {
        return None;
    }
    let mut index = 0u32;
    if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != 0 {
        return None;
    }
    Some((index, luid))
}

/// Interface metric, `None` if the interface is not connected.
fn iface_metric(index: u32, family: ADDRESS_FAMILY) -> Option<u32> {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceIndex = index;
    if unsafe { GetIpInterfaceEntry(&mut row) } != 0 || !row.Connected {
        return None;
    }
    Some(row.Metric)
}

/// The best default route that is not on `exclude` (the TUN): (interface, gateway).
pub fn best_default_route(family: ADDRESS_FAMILY, exclude: Option<u32>) -> Option<(u32, IpAddr)> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let mut best: Option<(u32, u32, IpAddr)> = None;
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for r in rows {
            if r.DestinationPrefix.PrefixLength != 0 || Some(r.InterfaceIndex) == exclude {
                continue;
            }
            let Some(gw) = from_sockaddr(&r.NextHop) else { continue };
            if gw.is_unspecified() {
                continue;
            }
            let Some(im) = iface_metric(r.InterfaceIndex, family) else { continue };
            let metric = r.Metric.saturating_add(im);
            if best.is_none_or(|(m, _, _)| metric < m) {
                best = Some((metric, r.InterfaceIndex, gw));
            }
        }
        FreeMibTable(table as *const _);
    }
    best.map(|(_, i, g)| (i, g))
}

fn route_row(r: &Route) -> MIB_IPFORWARD_ROW2 {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    // Prefer the interface LUID: it is valid the instant the adapter exists,
    // whereas the index can lag in the routing subsystem just after tun2proxy
    // creates the TUN, making CreateIpForwardEntry2 fail with ERROR_NOT_FOUND
    // (1168). Fall back to the index if the LUID cannot be resolved.
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceIndexToLuid(r.ifindex, &mut luid) } == 0 {
        row.InterfaceLuid = luid;
    } else {
        row.InterfaceIndex = r.ifindex;
    }
    row.DestinationPrefix.Prefix = sockaddr(r.dest);
    row.DestinationPrefix.PrefixLength = r.len;
    row.NextHop = sockaddr(r.gw.unwrap_or_else(|| unspecified_like(r.dest)));
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Adds a (non-persistent) route. Already there counts as success.
pub fn add_route(r: &Route) -> io::Result<()> {
    let row = route_row(r);
    match unsafe { CreateIpForwardEntry2(&row) } {
        0 | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        e => Err(win_err(&format!("rute {}/{}", r.dest, r.len), e)),
    }
}

/// Removes a route. Already gone counts as success.
pub fn del_route(r: &Route) -> io::Result<()> {
    let row = route_row(r);
    match unsafe { DeleteIpForwardEntry2(&row) } {
        0 | ERROR_NOT_FOUND => Ok(()),
        e => Err(win_err(&format!("hapus rute {}/{}", r.dest, r.len), e)),
    }
}

fn add_ipv6_address(luid: NET_LUID_LH) -> io::Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Address = sockaddr(TUN_IPV6.into());
    row.OnLinkPrefixLength = 64;
    row.DadState = IpDadStatePreferred;
    match unsafe { CreateUnicastIpAddressEntry(&row) } {
        0 | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        e => Err(win_err("alamat IPv6 TUN", e)),
    }
}

fn set_dns(luid: NET_LUID_LH, server: &str) -> io::Result<()> {
    let mut guid: windows_sys::core::GUID = unsafe { std::mem::zeroed() };
    let e = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if e != 0 {
        return Err(win_err("GUID TUN", e));
    }
    let mut name = wide(server);
    let mut s: DNS_INTERFACE_SETTINGS = unsafe { std::mem::zeroed() };
    s.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    s.Flags = DNS_SETTING_NAMESERVER as u64;
    s.NameServer = name.as_mut_ptr();
    match unsafe { SetInterfaceDnsSettings(guid, &s) } {
        0 => Ok(()),
        e => Err(win_err("DNS TUN", e)),
    }
}

// ---------------------------------------------------------------- state file

#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    routes: Vec<Route>,
}

fn state_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "SwingPRO").map(|d| d.config_dir().join("netstate.toml"))
}

fn save_state(routes: &[Route]) {
    let Some(path) = state_path() else { return };
    if routes.is_empty() {
        let _ = std::fs::remove_file(path);
        return;
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = toml::to_string(&State { routes: routes.to_vec() }) {
        let _ = std::fs::write(path, text);
    }
}

/// Removes routes left behind by a run that did not end cleanly (crash, kill,
/// power loss). Safe to call any time SwingPRO is not connected.
pub fn cleanup_stale() {
    let Some(path) = state_path() else { return };
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let state: State = toml::from_str(&text).unwrap_or_default();
    let mut left = 0;
    for r in &state.routes {
        if let Err(e) = del_route(r) {
            tracing::warn!("sisa rute tidak bisa dihapus: {e}");
            left += 1;
        }
    }
    tracing::info!(routes = state.routes.len(), "membersihkan sisa pengaturan jaringan dari sesi sebelumnya");
    if left == 0 {
        let _ = std::fs::remove_file(path);
    }
}

// ------------------------------------------------ conflicting VPN clients

/// Whether a Windows service is currently running (or starting).
fn service_running(name: &str) -> bool {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    };
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return false;
    }
    let svc_name = wide(name);
    let svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS) };
    let running = if svc.is_null() {
        false
    } else {
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        let ok = unsafe { QueryServiceStatus(svc, &mut status) } != 0;
        unsafe { CloseServiceHandle(svc) };
        ok && matches!(status.dwCurrentState, SERVICE_RUNNING | SERVICE_START_PENDING)
    };
    unsafe { CloseServiceHandle(scm) };
    running
}

/// Whether Cloudflare WARP / Cloudflare One (a system-wide VPN that filters via
/// WFP) is active. It can block our interface-pinned tunnel socket, which
/// Windows then reports as WSAEACCES (error 10013).
pub fn warp_active() -> bool {
    service_running("CloudflareWARP")
}

/// A human explanation for a connection the system blocked locally
/// (WSAEACCES / error 10013), naming Cloudflare WARP when it is running.
pub fn blocked_socket_hint() -> String {
    if warp_active() {
        "diblokir oleh Cloudflare WARP / Cloudflare One yang aktif (kode 10013). Dua VPN tidak bisa jalan bersamaan — matikan dulu Cloudflare WARP, lalu sambungkan lagi".to_string()
    } else {
        "ditolak oleh sistem (kode 10013): kemungkinan firewall, antivirus, atau klien VPN/keamanan lain memblokir SwingPRO. Nonaktifkan dulu, lalu coba lagi".to_string()
    }
}

// ---------------------------------------------------------------- WFP

/// Firewall rules that only allow DNS through the TUN (and for SwingPRO
/// itself). Dropping this (or the process dying) removes them.
struct DnsBlock {
    engine: HANDLE,
}

// The handle is only used to close the session.
unsafe impl Send for DnsBlock {}
unsafe impl Sync for DnsBlock {}

const SUBLAYER: windows_sys::core::GUID = windows_sys::core::GUID::from_u128(0x5357_5052_0d45_4f4c_8a1b_2c3d4e5f6071);

impl DnsBlock {
    fn new(tun_luid: NET_LUID_LH) -> io::Result<DnsBlock> {
        let mut name = wide("SwingPRO");
        let mut desc = wide("SwingPRO: DNS hanya lewat VPN");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_mut_ptr();
        session.displayData.description = desc.as_mut_ptr();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut engine: HANDLE = std::ptr::null_mut();
        // 10 = RPC_C_AUTHN_WINNT
        let e = unsafe { FwpmEngineOpen0(std::ptr::null(), 10, std::ptr::null(), &session, &mut engine) };
        if e != 0 {
            return Err(win_err("firewall (WFP) tidak bisa dibuka", e));
        }
        let me = DnsBlock { engine };

        let mut sub: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sub.subLayerKey = SUBLAYER;
        sub.displayData.name = name.as_mut_ptr();
        sub.displayData.description = desc.as_mut_ptr();
        sub.weight = 0xffff;
        let e = unsafe { FwpmSubLayerAdd0(engine, &sub, std::ptr::null_mut()) };
        if e != 0 && e != FWP_E_ALREADY_EXISTS as u32 {
            return Err(win_err("firewall sublayer", e));
        }

        // SwingPRO's own programs: this process (direct lookups for split
        // tunnel rules) and its siblings. The full VPN may run in the service
        // while the app (jumper: it looks up names for the PCs using it) does not.
        let me_exe = std::env::current_exe()?;
        let mut exes = vec![me_exe.clone()];
        if let Some(dir) = me_exe.parent() {
            for n in ["swingpro.exe", "swingpro-svc.exe"] {
                let p = dir.join(n);
                if p.is_file() && !exes.contains(&p) {
                    exes.push(p);
                }
            }
        }
        let mut app_ids: Vec<*mut FWP_BYTE_BLOB> = Vec::new();
        for exe in &exes {
            let w: Vec<u16> = exe.as_os_str().encode_wide_nul();
            let mut id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            match unsafe { FwpmGetAppIdFromFileName0(w.as_ptr(), &mut id) } {
                0 => app_ids.push(id),
                e if app_ids.is_empty() && exe == &me_exe => return Err(win_err("firewall app id", e)),
                e => tracing::debug!("firewall app id {}: {e}", exe.display()),
            }
        }
        let mut luid_value: u64 = unsafe { tun_luid.Value };

        let port = |c: &mut FWPM_FILTER_CONDITION0| {
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_UINT16;
            c.conditionValue.Anonymous.uint16 = 53;
        };
        let mut result = Ok(());
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            // 1. SwingPRO itself.
            for &app_id in &app_ids {
                let mut c: [FWPM_FILTER_CONDITION0; 2] = unsafe { std::mem::zeroed() };
                port(&mut c[0]);
                c[1].fieldKey = FWPM_CONDITION_ALE_APP_ID;
                c[1].matchType = FWP_MATCH_EQUAL;
                c[1].conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                c[1].conditionValue.Anonymous.byteBlob = app_id;
                result = result.and(me.add_filter(layer, &mut c, FWP_ACTION_PERMIT, 15, &mut name, &mut desc));
            }
            // 2. Anything sent into the TUN (to the virtual DNS).
            let mut c: [FWPM_FILTER_CONDITION0; 2] = unsafe { std::mem::zeroed() };
            port(&mut c[0]);
            c[1].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            c[1].matchType = FWP_MATCH_EQUAL;
            c[1].conditionValue.r#type = FWP_UINT64;
            c[1].conditionValue.Anonymous.uint64 = &mut luid_value;
            result = result.and(me.add_filter(layer, &mut c, FWP_ACTION_PERMIT, 14, &mut name, &mut desc));
            // 3. Every other DNS packet.
            let mut c: [FWPM_FILTER_CONDITION0; 1] = unsafe { std::mem::zeroed() };
            port(&mut c[0]);
            result = result.and(me.add_filter(layer, &mut c, FWP_ACTION_BLOCK, 10, &mut name, &mut desc));
        }
        for mut app_id in app_ids {
            unsafe { FwpmFreeMemory0(&mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut core::ffi::c_void) };
        }
        result.map(|_| me)
    }

    fn add_filter(&self, layer: windows_sys::core::GUID, conds: &mut [FWPM_FILTER_CONDITION0], action: FWP_ACTION_TYPE, weight: u8, name: &mut [u16], desc: &mut [u16]) -> io::Result<()> {
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.displayData.name = name.as_mut_ptr();
        f.displayData.description = desc.as_mut_ptr();
        f.layerKey = layer;
        f.subLayerKey = SUBLAYER;
        f.weight.r#type = FWP_UINT8;
        f.weight.Anonymous.uint8 = weight;
        f.numFilterConditions = conds.len() as u32;
        f.filterCondition = conds.as_mut_ptr();
        f.action.r#type = action;
        let mut id = 0u64;
        match unsafe { FwpmFilterAdd0(self.engine, &f, std::ptr::null_mut(), &mut id) } {
            0 => Ok(()),
            e => Err(win_err("firewall filter", e)),
        }
    }
}

impl Drop for DnsBlock {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

trait EncodeWideNul {
    fn encode_wide_nul(&self) -> Vec<u16>;
}

impl EncodeWideNul for std::ffi::OsStr {
    fn encode_wide_nul(&self) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        self.encode_wide().chain(std::iter::once(0)).collect()
    }
}

// ---------------------------------------------------------------- setup

/// Everything SwingPRO changed in the network for one TUN session.
pub struct NetSetup {
    tun_index: u32,
    /// Routes into the TUN (they vanish with the TUN anyway).
    tun_routes: Vec<Route>,
    /// Destinations that must avoid the TUN.
    bypass: Vec<(IpAddr, u8)>,
    /// Bypass routes currently installed.
    bypass_routes: Vec<Route>,
    _dns_block: Option<DnsBlock>,
}

impl NetSetup {
    /// Routes everything into the TUN, `bypass` around it via `phys`.
    pub fn apply(tun_index: u32, tun_luid: NET_LUID_LH, bypass: Vec<(IpAddr, u8)>, phys: Option<&crate::direct::PhysIface>, block_dns: bool) -> io::Result<NetSetup> {
        // The TUN's IPv4 stack can take a moment to come up after tun2proxy
        // creates the adapter. Adding routes before then fails with
        // ERROR_NOT_FOUND (1168); report a clean retryable error instead, so the
        // caller waits rather than giving up with a scary route error.
        if iface_metric(tun_index, AF_INET).is_none() {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "antarmuka TUN belum siap (IPv4)"));
        }
        let mut me = NetSetup { tun_index, tun_routes: Vec::new(), bypass, bypass_routes: Vec::new(), _dns_block: None };
        // Bypass routes first: the server must stay reachable once the TUN routes exist.
        me.route_bypass(phys);
        set_dns(tun_luid, &TUN_DNS.to_string())?;
        if let Err(e) = add_ipv6_address(tun_luid) {
            tracing::warn!("IPv6 TUN: {e}");
        }
        let on_link = [
            (IpAddr::from(Ipv4Addr::UNSPECIFIED), 1u8),
            (IpAddr::from(Ipv4Addr::new(128, 0, 0, 0)), 1),
            (IpAddr::from(Ipv6Addr::UNSPECIFIED), 1),
            (IpAddr::from(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
        ];
        for (dest, len) in on_link {
            let r = Route { dest, len, ifindex: tun_index, gw: None };
            match add_route(&r) {
                Ok(()) => me.tun_routes.push(r),
                Err(e) if dest.is_ipv6() => tracing::warn!("IPv6 tidak bisa diarahkan ke VPN: {e}"),
                Err(e) => return Err(e),
            }
        }
        me.save();
        if block_dns {
            match DnsBlock::new(tun_luid) {
                Ok(b) => {
                    me._dns_block = Some(b);
                    tracing::info!("DNS di luar VPN diblokir (anti bocor DNS)");
                }
                Err(e) => tracing::warn!("pemblokiran DNS di luar VPN gagal: {e}"),
            }
        }
        Ok(me)
    }

    pub fn tun_index(&self) -> u32 {
        self.tun_index
    }

    fn save(&self) {
        let all: Vec<Route> = self.tun_routes.iter().chain(&self.bypass_routes).copied().collect();
        save_state(&all);
    }

    fn route_bypass(&mut self, phys: Option<&crate::direct::PhysIface>) {
        let Some(p) = phys else {
            tracing::warn!("antarmuka jaringan fisik tidak ditemukan: rute pengecualian belum dipasang");
            return;
        };
        for &(dest, len) in &self.bypass {
            // On this network itself: its own route already avoids the TUN.
            if p.on_link(dest, len) {
                tracing::info!("{dest}/{len} ada di jaringan lokal: langsung, tidak lewat gateway");
                continue;
            }
            let gw: Option<IpAddr> = if dest.is_ipv4() { p.gateway.map(Into::into) } else { p.gateway6.map(Into::into) };
            let Some(gw) = gw else { continue };
            let r = Route { dest, len, ifindex: p.index, gw: Some(gw) };
            match add_route(&r) {
                Ok(()) => self.bypass_routes.push(r),
                Err(e) => tracing::warn!("{e}"),
            }
        }
    }

    /// The physical network changed: move the bypass routes to it.
    pub fn network_changed(&mut self, phys: Option<&crate::direct::PhysIface>) {
        for r in std::mem::take(&mut self.bypass_routes) {
            let _ = del_route(&r);
        }
        self.route_bypass(phys);
        self.save();
    }
}

impl Drop for NetSetup {
    fn drop(&mut self) {
        for r in self.bypass_routes.iter().chain(&self.tun_routes) {
            if let Err(e) = del_route(r) {
                tracing::debug!("{e}");
            }
        }
        save_state(&[]);
        // _dns_block closes its WFP session after this.
    }
}

