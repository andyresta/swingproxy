//! Full VPN without "fake IP": DNS with real addresses, looked up through the tunnel.
//!
//! tun2proxy (`ArgDns::OverTcp`) turns every DNS packet that enters the TUN
//! into DNS over TCP to the local proxy (port 53). [`Resolver`] answers it:
//!
//! * names that go through the VPN: the query is sent, unchanged, through the
//!   tunnel to a public resolver (1.1.1.1, then 8.8.8.8). The VPS asks it, so
//!   the local network's DNS never sees the name and cannot block or fake it.
//! * names that a split tunnel rule sends to the normal network: looked up
//!   there (like a direct connection by name in fake IP mode).
//!
//! Each answered address is remembered with its name ([`Names`]), so a
//! connection that later arrives by IP still matches the split tunnel rules
//! by domain and shows its name in the connection monitor.

use crate::router::Router;
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use swingproxy_protocol::{Addr, UdpSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

/// The TUN's DNS server (Windows, macOS): queries to it, or to any private
/// address, reach the local proxy as DNS over TCP to this address.
pub const TUN_DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// Public resolvers asked from the VPS, in order.
const UPSTREAM: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
];
/// How long one resolver gets before the next is asked.
const TRY_TIMEOUT: Duration = Duration::from_secs(2);
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// TTL of answers made here (split tunnel names looked up directly).
const LOCAL_TTL: u32 = 60;
/// Addresses remembered with their names.
const NAMES_MAX: usize = 16384;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;

/// Address → the name it was looked up for (the most recent one: a CDN
/// address shared by several names belongs to the last of them).
#[derive(Default)]
pub struct Names {
    map: HashMap<IpAddr, String>,
    order: VecDeque<IpAddr>,
}

impl Names {
    pub fn insert(&mut self, ip: IpAddr, name: &str) {
        if self.map.insert(ip, name.to_string()).is_none() {
            self.order.push_back(ip);
            while self.order.len() > NAMES_MAX {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }

    pub fn get(&self, ip: &IpAddr) -> Option<&str> {
        self.map.get(ip).map(String::as_str)
    }
}

/// The tunnel's UDP session to the resolvers, shared by all queries.
struct Link {
    tx: UdpSender,
    alive: Arc<AtomicBool>,
}

pub struct Resolver {
    names: Mutex<Names>,
    link: tokio::sync::Mutex<Option<Link>>,
    /// Queries waiting for an answer, by the ID sent upstream.
    pending: Arc<Mutex<HashMap<u16, oneshot::Sender<Bytes>>>>,
    next_id: AtomicU16,
}

impl Default for Resolver {
    fn default() -> Self {
        Resolver::new()
    }
}

impl Resolver {
    pub fn new() -> Resolver {
        let seed = (std::process::id() as u16) ^ 0x5350;
        Resolver { names: Mutex::default(), link: tokio::sync::Mutex::new(None), pending: Arc::default(), next_id: AtomicU16::new(seed) }
    }

    /// The name `ip` was looked up for, if it was answered here.
    pub fn name_of(&self, ip: &IpAddr) -> Option<String> {
        self.names.lock().unwrap().get(ip).map(str::to_string)
    }

    /// `target` with the name it was looked up for, when it is an address answered here.
    pub fn named(&self, target: &Addr) -> Option<Addr> {
        match target {
            Addr::Socket(s) => self.name_of(&s.ip()).map(|n| Addr::Domain(n, s.port())),
            Addr::Domain(..) => None,
        }
    }

    fn remember(&self, name: &str, ips: &[IpAddr]) {
        if ips.is_empty() {
            return;
        }
        let mut n = self.names.lock().unwrap();
        for ip in ips {
            n.insert(*ip, name);
        }
    }

    /// Serves one DNS over TCP connection (2-byte length, message), answering
    /// queries in parallel, in the order the answers come.
    pub async fn serve_tcp(self: Arc<Self>, s: TcpStream, router: Arc<Router>) -> io::Result<()> {
        let (mut rd, mut wr) = s.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                let mut out = Vec::with_capacity(m.len() + 2);
                out.extend_from_slice(&(m.len() as u16).to_be_bytes());
                out.extend_from_slice(&m);
                if wr.write_all(&out).await.is_err() {
                    break;
                }
            }
        });
        while let Ok(len) = rd.read_u16().await {
            let mut q = vec![0u8; len as usize];
            if rd.read_exact(&mut q).await.is_err() {
                break;
            }
            let (me, router, tx) = (self.clone(), router.clone(), tx.clone());
            tokio::spawn(async move {
                if let Some(a) = me.answer(&q, &router).await {
                    let _ = tx.send(a);
                }
            });
        }
        drop(tx);
        // Answers still on their way are sent before the connection closes.
        let _ = tokio::time::timeout(TRY_TIMEOUT * 3, writer).await;
        Ok(())
    }

    /// The answer to one query; `None` for something that is not a query.
    pub async fn answer(&self, q: &[u8], router: &Router) -> Option<Vec<u8>> {
        let Some(question) = Question::parse(q) else {
            return (q.len() >= 12 && q[2] & 0x80 == 0).then(|| error_reply(q, 1, None)); // FORMERR
        };
        if let Some(direct) = router.dns_direct(&question.name) {
            return Some(self.answer_direct(q, &question, direct).await);
        }
        match self.forward(q, router).await {
            Ok(resp) => {
                if let Some(ips) = answer_ips(&resp) {
                    self.remember(&question.name, &ips);
                }
                Some(resp)
            }
            Err(e) => {
                tracing::debug!(name = %question.name, "DNS lewat VPN gagal: {e}");
                Some(error_reply(q, RCODE_SERVFAIL, Some(&question)))
            }
        }
    }

    /// A split tunnel name: looked up on the normal network (IPv4 only, like
    /// direct connections; other types get an empty answer).
    async fn answer_direct(&self, q: &[u8], question: &Question, direct: crate::direct::DirectNet) -> Vec<u8> {
        if question.qtype != TYPE_A {
            return reply(q, question, 0, &[]);
        }
        match direct.resolve(&Addr::Domain(question.name.clone(), 0)).await {
            Ok(addrs) => {
                let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).filter(IpAddr::is_ipv4).collect();
                self.remember(&question.name, &ips);
                reply(q, question, 0, &ips)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => reply(q, question, RCODE_NXDOMAIN, &[]),
            Err(e) => {
                tracing::debug!(name = %question.name, "DNS jaringan biasa gagal: {e}");
                error_reply(q, RCODE_SERVFAIL, Some(question))
            }
        }
    }

    /// Sends `q` through the tunnel to the resolvers; the answer has `q`'s ID.
    async fn forward(&self, q: &[u8], router: &Router) -> io::Result<Vec<u8>> {
        let orig = [q[0], q[1]];
        let (id, mut rx) = self.wait_for_id();
        let mut msg = q.to_vec();
        msg[..2].copy_from_slice(&id.to_be_bytes());
        let result = async {
            for server in UPSTREAM {
                self.send(&msg, server, router).await?;
                match tokio::time::timeout(TRY_TIMEOUT, &mut rx).await {
                    Ok(Ok(resp)) => return Ok(resp),
                    Ok(Err(_)) => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "sesi DNS VPN tertutup")),
                    Err(_) => continue,
                }
            }
            Err(io::Error::new(io::ErrorKind::TimedOut, "server DNS tidak menjawab"))
        }
        .await;
        self.pending.lock().unwrap().remove(&id);
        let mut resp = result?.to_vec();
        resp[..2].copy_from_slice(&orig);
        Ok(resp)
    }

    /// A free upstream ID, registered for its answer.
    fn wait_for_id(&self) -> (u16, oneshot::Receiver<Bytes>) {
        let (tx, rx) = oneshot::channel();
        let mut p = self.pending.lock().unwrap();
        let id = loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if !p.contains_key(&id) {
                break id;
            }
        };
        p.insert(id, tx);
        (id, rx)
    }

    async fn send(&self, msg: &[u8], server: SocketAddr, router: &Router) -> io::Result<()> {
        let to = Addr::Socket(server);
        let tx = self.link(router).await?;
        if tx.send_to(&to, msg).is_ok() {
            return Ok(());
        }
        // The session died with its tunnel connection: one more try on a new one.
        self.drop_link().await;
        self.link(router).await?.send_to(&to, msg)
    }

    async fn drop_link(&self) {
        *self.link.lock().await = None;
    }

    /// The shared UDP session, opened (again) when needed.
    async fn link(&self, router: &Router) -> io::Result<UdpSender> {
        let mut link = self.link.lock().await;
        if let Some(l) = link.as_ref()
            && l.alive.load(Ordering::Relaxed)
        {
            return Ok(l.tx.clone());
        }
        let (mut sess, _route) = tokio::time::timeout(OPEN_TIMEOUT, router.open_udp())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sesi DNS VPN tidak terbuka"))??;
        let tx = sess.sender();
        let alive = Arc::new(AtomicBool::new(true));
        let (pending, flag) = (self.pending.clone(), alive.clone());
        tokio::spawn(async move {
            while let Some((_from, data)) = sess.recv_from().await {
                if data.len() < 12 {
                    continue;
                }
                let id = u16::from_be_bytes([data[0], data[1]]);
                if let Some(w) = pending.lock().unwrap().remove(&id) {
                    let _ = w.send(data);
                }
            }
            flag.store(false, Ordering::Relaxed);
        });
        *link = Some(Link { tx: tx.clone(), alive });
        Ok(tx)
    }
}

/// The (first) question of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Lowercase, without the final dot.
    pub name: String,
    pub qtype: u16,
    /// Where the question ends in the message.
    end: usize,
}

impl Question {
    /// `None` unless `m` is a standard query with exactly one question.
    pub fn parse(m: &[u8]) -> Option<Question> {
        if m.len() < 12 || m[2] & 0x80 != 0 || (m[2] >> 3) & 0x0f != 0 {
            return None;
        }
        if u16::from_be_bytes([m[4], m[5]]) != 1 {
            return None;
        }
        let mut i = 12;
        let mut labels: Vec<String> = Vec::new();
        loop {
            let len = *m.get(i)? as usize;
            i += 1;
            if len == 0 {
                break;
            }
            if len > 63 {
                return None; // compression or an invalid label: never in a query
            }
            let l = m.get(i..i + len)?;
            labels.push(String::from_utf8_lossy(l).to_ascii_lowercase());
            i += len;
        }
        let t = m.get(i..i + 4)?;
        Some(Question { name: labels.join("."), qtype: u16::from_be_bytes([t[0], t[1]]), end: i + 4 })
    }
}

/// An answer to `q` made here: its question, then one A/AAAA record per address.
fn reply(q: &[u8], question: &Question, rcode: u8, ips: &[IpAddr]) -> Vec<u8> {
    let mut r = Vec::with_capacity(question.end + ips.len() * 28);
    r.extend_from_slice(&q[..2]);
    // QR, opcode 0, RD as asked, RA; then the response code.
    r.push(0x80 | (q[2] & 0x01));
    r.push(0x80 | (rcode & 0x0f));
    let wanted: Vec<&IpAddr> = ips.iter().filter(|ip| ip.is_ipv4() == (question.qtype == TYPE_A) && matches!(question.qtype, TYPE_A | TYPE_AAAA)).collect();
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&(wanted.len() as u16).to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(&q[12..question.end]);
    for ip in wanted {
        r.extend_from_slice(&[0xc0, 0x0c]); // the name of the question
        let (typ, data): (u16, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (TYPE_A, v4.octets().to_vec()),
            IpAddr::V6(v6) => (TYPE_AAAA, v6.octets().to_vec()),
        };
        r.extend_from_slice(&typ.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes()); // class IN
        r.extend_from_slice(&LOCAL_TTL.to_be_bytes());
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(&data);
    }
    r
}

/// An error answer; with the question when it could be read.
fn error_reply(q: &[u8], rcode: u8, question: Option<&Question>) -> Vec<u8> {
    match question {
        Some(qu) => reply(q, qu, rcode, &[]),
        None => {
            let mut r = q[..12].to_vec();
            r[2] = 0x80 | (q[2] & 0x79);
            r[3] = 0x80 | (rcode & 0x0f);
            r[4..12].fill(0);
            r
        }
    }
}

fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *b.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + len;
    }
}

/// The A and AAAA addresses in a response (CNAME chains included: they all
/// belong to the name that was asked). `None` if it cannot be read.
pub fn answer_ips(b: &[u8]) -> Option<Vec<IpAddr>> {
    if b.len() < 12 || b[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
    let an = u16::from_be_bytes([b[6], b[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(b, i)?;
        let h = b.get(i..i + 10)?;
        let (typ, rdlen) = (u16::from_be_bytes([h[0], h[1]]), u16::from_be_bytes([h[8], h[9]]) as usize);
        let data = b.get(i + 10..i + 10 + rdlen)?;
        match (typ, rdlen) {
            (TYPE_A, 4) => out.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (TYPE_AAAA, 16) => out.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => {}
        }
        i += 10 + rdlen;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query as Windows sends it: RD set, one question, an EDNS record.
    fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]); // OPT
        q
    }

    #[test]
    fn parses_question() {
        let q = query(7, "WWW.YouTube.com", TYPE_A);
        let qu = Question::parse(&q).unwrap();
        assert_eq!(qu.name, "www.youtube.com");
        assert_eq!(qu.qtype, TYPE_A);
        assert_eq!(qu.end, 12 + 17 + 4);
        // A response, or two questions, is not a query.
        let mut r = q.clone();
        r[2] |= 0x80;
        assert!(Question::parse(&r).is_none());
        let mut two = q.clone();
        two[5] = 2;
        assert!(Question::parse(&two).is_none());
        assert!(Question::parse(&q[..20]).is_none());
    }

    #[test]
    fn reply_round_trip() {
        let q = query(0xbeef, "bank.co.id", TYPE_A);
        let qu = Question::parse(&q).unwrap();
        let ips: Vec<IpAddr> = vec!["10.1.2.3".parse().unwrap(), "2001:db8::1".parse().unwrap(), "10.1.2.4".parse().unwrap()];
        let r = reply(&q, &qu, 0, &ips);
        assert_eq!(&r[..2], &[0xbe, 0xef]);
        assert_eq!(r[2] & 0x81, 0x81, "QR and RD");
        assert_eq!(r[3] & 0x0f, 0);
        // Only the addresses of the asked type.
        assert_eq!(answer_ips(&r).unwrap(), vec![ips[0], ips[2]]);

        let q6 = query(1, "bank.co.id", TYPE_AAAA);
        let r6 = reply(&q6, &Question::parse(&q6).unwrap(), 0, &ips);
        assert_eq!(answer_ips(&r6).unwrap(), vec![ips[1]]);
    }

    #[test]
    fn error_replies() {
        let q = query(9, "nope.invalid", TYPE_A);
        let qu = Question::parse(&q).unwrap();
        let r = error_reply(&q, RCODE_NXDOMAIN, Some(&qu));
        assert_eq!(r[3] & 0x0f, RCODE_NXDOMAIN);
        assert_eq!(answer_ips(&r).unwrap(), Vec::<IpAddr>::new());
        let bare = error_reply(&q, RCODE_SERVFAIL, None);
        assert_eq!(bare.len(), 12);
        assert_eq!(bare[2] & 0x80, 0x80);
        assert_eq!(bare[3] & 0x0f, RCODE_SERVFAIL);
    }

    #[test]
    fn reads_cname_chain() {
        // youtube.com CNAME x.googlevideo, x A 142.250.1.1, AAAA 2a00::1
        let q = query(3, "youtube.com", TYPE_A);
        let qu = Question::parse(&q).unwrap();
        let mut r = reply(&q, &qu, 0, &[]);
        r[7] = 3;
        // CNAME pointing at "x" + pointer to the question name
        r.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, b'x', 0xc0, 0x0c]);
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 142, 250, 1, 1]);
        let mut aaaa = vec![0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16];
        aaaa.extend_from_slice(&"2a00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        r.extend_from_slice(&aaaa);
        assert_eq!(answer_ips(&r).unwrap(), vec!["142.250.1.1".parse::<IpAddr>().unwrap(), "2a00::1".parse().unwrap()]);
        assert!(answer_ips(&q).is_none(), "a query is not an answer");
    }

    /// Live, through the local proxy as tun2proxy uses it: SOCKS5 CONNECT to
    /// the TUN's DNS, then DNS over TCP. Pipelined queries come back with their
    /// own IDs; names go through the tunnel, a split tunnel name the normal network.
    #[tokio::test]
    #[ignore = "needs SWINGPRO_TEST_LINK (a real server)"]
    async fn live_dns_over_tcp_through_proxy() {
        use crate::router::Upstream;
        use crate::tunnel::Tunnel;
        let Ok(link) = std::env::var("SWINGPRO_TEST_LINK") else { return };
        let t = Arc::new(Tunnel::new(crate::link::Endpoint::parse(&link).unwrap(), Arc::default(), Arc::default()));
        let rules = crate::rules::Rules::parse(crate::rules::SplitMode::Exclude, &["example.org".to_string()]).unwrap();
        let dns = Arc::new(Resolver::new());
        let router = Arc::new(Router::new(Upstream::Vpn(t), false, rules, crate::monitor::Monitor::new()).with_dns(Some(dns.clone())));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        tokio::spawn(crate::inbound::serve(listener, router.clone(), stop.clone()));

        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&[5, 1, 0, 1, 10, 0, 0, 1, 0, 53]).await.unwrap();
        let mut r = [0u8; 10];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r[1], 0, "CONNECT accepted");

        let asks = [(0x1111, "example.com", TYPE_A), (0x2222, "one.one.one.one", TYPE_AAAA), (0x3333, "example.org", TYPE_A)];
        for (id, name, qtype) in asks {
            let q = query(id, name, qtype);
            s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
            s.write_all(&q).await.unwrap();
        }
        let mut got = HashMap::new();
        for _ in 0..asks.len() {
            let len = tokio::time::timeout(Duration::from_secs(10), s.read_u16()).await.expect("answer in time").unwrap();
            let mut m = vec![0u8; len as usize];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(m[3] & 0x0f, 0, "NOERROR");
            got.insert(u16::from_be_bytes([m[0], m[1]]), answer_ips(&m).unwrap());
        }
        for (id, name, qtype) in asks {
            let ips = &got[&id];
            if ips.is_empty() && own_vpn_on() {
                continue; // this PC's own fake IP DNS gives no IPv6
            }
            assert!(!ips.is_empty(), "{name}: no address");
            assert!(ips.iter().all(|ip| ip.is_ipv4() == (qtype == TYPE_A)), "{name}: {ips:?}");
            // A server on this PC while this PC's own SwingPRO VPN (fake IP) is on gets 198.18.x.x.
            let fake = ips.iter().any(|ip| matches!(ip, IpAddr::V4(v) if v.octets()[0] == 198 && v.octets()[1] & 0xfe == 18));
            assert!(!fake || own_vpn_on(), "{name}: fake address");
            assert_eq!(dns.name_of(&ips[0]).as_deref(), Some(name), "remembered");
        }
        // A connection by IP is routed by the name it was looked up for.
        let org = Addr::Socket(SocketAddr::new(got[&0x3333][0], 443));
        assert!(router.direct_for(&org).is_some(), "example.org address follows its split tunnel rule");
        let com = Addr::Socket(SocketAddr::new(got[&0x1111][0], 443));
        assert!(router.direct_for(&com).is_none() || got[&0x1111][0] == got[&0x3333][0]);
        assert_eq!(router.shown(&com).to_string(), "example.com:443");
        stop.cancel();
    }

    fn own_vpn_on() -> bool {
        #[cfg(windows)]
        return crate::winnet::iface_by_alias(crate::tun_mode::TUN_NAME).is_some();
        #[cfg(not(windows))]
        false
    }

    #[test]
    fn names_are_bounded() {
        let mut n = Names::default();
        for i in 0..(NAMES_MAX as u32 + 10) {
            n.insert(IpAddr::V4(Ipv4Addr::from(i)), "x.com");
        }
        assert_eq!(n.map.len(), NAMES_MAX);
        assert!(n.get(&IpAddr::V4(Ipv4Addr::from(0))).is_none(), "oldest forgotten");
        let last = IpAddr::V4(Ipv4Addr::from(NAMES_MAX as u32 + 9));
        n.insert(last, "y.com");
        assert_eq!(n.get(&last), Some("y.com"), "newest name wins");
        assert_eq!(n.map.len(), n.order.len());
    }
}
