//! Stream multiplexer: many TCP streams / UDP sessions over one ordered,
//! reliable message transport (a WebSocket).
//!
//! The transport is driven by [`crate::ws::spawn_mux`]; this module only deals
//! with frames (`Bytes`) going in ([`Mux::handle_frame`]) and out (the
//! receiver returned by [`Mux::new`]).

use crate::addr::Addr;
use crate::frame::{self, DATA, FIN, OPEN_ERR, OPEN_OK, OPEN_TCP, OPEN_UDP, RST, UDP_DATA, WINDOW};
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Bytes a sender may have in flight per TCP stream before the receiver
/// acknowledges them. 1 MiB keeps ~10 MB/s per stream at 100 ms RTT.
pub const INITIAL_WINDOW: u32 = 1 << 20;
/// Largest DATA payload in a single frame.
pub const MAX_DATA: usize = 16 * 1024;
/// How long [`Mux::open_tcp`] / [`Mux::open_udp`] wait for the server.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
const WINDOW_UPDATE_THRESHOLD: u32 = INITIAL_WINDOW / 4;

/// Traffic counters shared by everything that runs over a mux.
/// The client keeps one instance across reconnects for its statistics.
#[derive(Debug, Default)]
pub struct Counters {
    /// payload bytes sent to the peer
    pub tx: AtomicU64,
    /// payload bytes received from the peer
    pub rx: AtomicU64,
    /// currently open streams + UDP sessions
    pub active: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

enum Event {
    OpenOk,
    OpenErr(String),
    Data(Bytes),
    Fin,
    Udp(Addr, Bytes),
}

struct StreamState {
    credit: AtomicI64,
    write_waker: AtomicWaker,
    reset: AtomicBool,
}

struct Entry {
    tx: mpsc::UnboundedSender<Event>,
    state: Arc<StreamState>,
}

struct Shared {
    role: Role,
    out: mpsc::UnboundedSender<Bytes>,
    streams: Mutex<HashMap<u32, Entry>>,
    next_id: AtomicU32,
    inbound: Mutex<Option<mpsc::UnboundedSender<Inbound>>>,
    closed: CancellationToken,
    counters: Arc<Counters>,
    /// Stream data through this connection alone (the counters may be shared).
    moved: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn send(&self, f: Bytes) -> bool {
        !self.closed.is_cancelled() && self.out.send(f).is_ok()
    }

    fn deliver(&self, id: u32, ev: Event) {
        if let Some(e) = lock(&self.streams).get(&id) {
            let _ = e.tx.send(ev);
        }
    }

    fn register(&self, id: u32) -> io::Result<(mpsc::UnboundedReceiver<Event>, Arc<StreamState>)> {
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::new(StreamState {
            credit: AtomicI64::new(INITIAL_WINDOW as i64),
            write_waker: AtomicWaker::new(),
            reset: AtomicBool::new(false),
        });
        let mut map = lock(&self.streams);
        if self.closed.is_cancelled() {
            return Err(not_connected());
        }
        if map.contains_key(&id) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "duplicate stream id"));
        }
        map.insert(id, Entry { tx, state: state.clone() });
        self.counters.active.fetch_add(1, Ordering::Relaxed);
        Ok((rx, state))
    }

    /// Removes a stream on drop; returns whether it was still registered.
    fn unregister(&self, id: u32) -> bool {
        self.counters.active.fetch_sub(1, Ordering::Relaxed);
        lock(&self.streams).remove(&id).is_some()
    }
}

fn not_connected() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "tunnel is closed")
}

fn reset_err() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "stream reset by peer")
}

/// Handle to one multiplexed connection. Cheap to clone.
#[derive(Clone)]
pub struct Mux {
    shared: Arc<Shared>,
}

/// A stream or session the client asked the server to open.
pub enum Inbound {
    Tcp(PendingTcp),
    Udp(PendingUdp),
}

impl Mux {
    /// Creates a mux. Returns the handle, the queue of encoded frames that must
    /// be written to the transport, and (server role only) the queue of
    /// streams opened by the client.
    pub fn new(
        role: Role,
        counters: Arc<Counters>,
    ) -> (Mux, mpsc::UnboundedReceiver<Bytes>, Option<mpsc::UnboundedReceiver<Inbound>>) {
        let (out, out_rx) = mpsc::unbounded_channel();
        let (inbound_tx, inbound_rx) = match role {
            Role::Server => {
                let (t, r) = mpsc::unbounded_channel();
                (Some(t), Some(r))
            }
            Role::Client => (None, None),
        };
        let shared = Arc::new(Shared {
            role,
            out,
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            inbound: Mutex::new(inbound_tx),
            closed: CancellationToken::new(),
            counters,
            moved: AtomicU64::new(0),
        });
        (Mux { shared }, out_rx, inbound_rx)
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.is_cancelled()
    }

    /// Resolves once the mux has been closed (transport error, idle timeout
    /// or an explicit [`Mux::close`]).
    pub async fn closed(&self) {
        self.shared.closed.cancelled().await
    }

    pub fn counters(&self) -> &Arc<Counters> {
        &self.shared.counters
    }

    /// Bytes of stream data sent and received through this connection.
    pub fn bytes_moved(&self) -> u64 {
        self.shared.moved.load(Ordering::Relaxed)
    }

    /// Whether both handles are the same connection.
    pub fn same(&self, other: &Mux) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    pub fn stream_count(&self) -> usize {
        lock(&self.shared.streams).len()
    }

    /// Closes the mux; every stream gets a reset.
    pub fn close(&self) {
        self.shared.closed.cancel();
        let drained: Vec<Entry> = lock(&self.shared.streams).drain().map(|(_, e)| e).collect();
        for e in drained {
            e.state.reset.store(true, Ordering::Release);
            e.state.write_waker.wake();
        }
        lock(&self.shared.inbound).take();
    }

    fn alloc_id(&self) -> u32 {
        loop {
            let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Client: asks the server to connect to `target`.
    pub async fn open_tcp(&self, target: &Addr) -> io::Result<MuxStream> {
        let id = self.alloc_id();
        let (rx, state) = self.shared.register(id)?;
        let mut stream = MuxStream::new(id, self.shared.clone(), rx, state);
        if !self.shared.send(frame::encode(OPEN_TCP, id, &target.to_bytes())) {
            return Err(not_connected());
        }
        match tokio::time::timeout(OPEN_TIMEOUT, stream.rx.recv()).await {
            Ok(Some(Event::OpenOk)) => Ok(stream),
            Ok(Some(Event::OpenErr(reason))) => {
                stream.dead = true;
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason))
            }
            Ok(_) => Err(not_connected()),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "server did not answer in time")),
        }
    }

    /// Client: asks the server to connect to `target`, but returns the stream
    /// at once without waiting for the server to confirm it reached `target`.
    ///
    /// The `OPEN_TCP` request and the first bytes the caller writes then travel
    /// to the server together, saving one round trip on every new connection
    /// (big over a distant server). The server already registers the stream and
    /// buffers early `DATA` until it has connected, so no server change is
    /// needed. If the server cannot reach `target` it answers `OPEN_ERR`, which
    /// surfaces as a read/write error on the stream — the caller's connection is
    /// reset, as if the destination had dropped it.
    pub fn open_tcp_eager(&self, target: &Addr) -> io::Result<MuxStream> {
        let id = self.alloc_id();
        let (rx, state) = self.shared.register(id)?;
        let stream = MuxStream::new(id, self.shared.clone(), rx, state);
        // On failure `stream` drops, which unregisters the id.
        if !self.shared.send(frame::encode(OPEN_TCP, id, &target.to_bytes())) {
            return Err(not_connected());
        }
        Ok(stream)
    }

    /// Client: opens a UDP session (one session can talk to many peers).
    pub async fn open_udp(&self) -> io::Result<UdpSession> {
        let id = self.alloc_id();
        let (rx, _state) = self.shared.register(id)?;
        let mut sess = UdpSession { id, shared: self.shared.clone(), rx, dead: false };
        if !self.shared.send(frame::encode(OPEN_UDP, id, &[])) {
            return Err(not_connected());
        }
        match tokio::time::timeout(OPEN_TIMEOUT, sess.rx.recv()).await {
            Ok(Some(Event::OpenOk)) => Ok(sess),
            Ok(Some(Event::OpenErr(reason))) => {
                sess.dead = true;
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason))
            }
            Ok(_) => Err(not_connected()),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "server did not answer in time")),
        }
    }

    /// Feeds one frame received from the transport.
    pub fn handle_frame(&self, raw: Bytes) {
        let Some((kind, id, payload)) = frame::decode(raw) else {
            return;
        };
        let sh = &self.shared;
        match kind {
            DATA => {
                sh.counters.rx.fetch_add(payload.len() as u64, Ordering::Relaxed);
                sh.moved.fetch_add(payload.len() as u64, Ordering::Relaxed);
                sh.deliver(id, Event::Data(payload));
            }
            WINDOW => {
                if payload.len() >= 4 {
                    let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if let Some(e) = lock(&sh.streams).get(&id) {
                        e.state.credit.fetch_add(inc as i64, Ordering::AcqRel);
                        e.state.write_waker.wake();
                    }
                }
            }
            FIN => sh.deliver(id, Event::Fin),
            RST => {
                let removed = lock(&sh.streams).remove(&id);
                if let Some(e) = removed {
                    e.state.reset.store(true, Ordering::Release);
                    e.state.write_waker.wake();
                }
            }
            UDP_DATA => {
                if let Ok((addr, n)) = Addr::decode(&payload) {
                    let data = payload.slice(n..);
                    sh.counters.rx.fetch_add(data.len() as u64, Ordering::Relaxed);
                    sh.moved.fetch_add(data.len() as u64, Ordering::Relaxed);
                    sh.deliver(id, Event::Udp(addr, data));
                }
            }
            OPEN_OK if sh.role == Role::Client => sh.deliver(id, Event::OpenOk),
            OPEN_ERR if sh.role == Role::Client => {
                sh.deliver(id, Event::OpenErr(String::from_utf8_lossy(&payload).into_owned()))
            }
            OPEN_TCP if sh.role == Role::Server => {
                let target = match Addr::decode(&payload) {
                    Ok((a, _)) => a,
                    Err(e) => {
                        sh.send(frame::encode(OPEN_ERR, id, e.0.as_bytes()));
                        return;
                    }
                };
                let Ok((rx, state)) = sh.register(id) else {
                    sh.send(frame::encode(RST, id, &[]));
                    return;
                };
                let stream = MuxStream::new(id, sh.clone(), rx, state);
                self.push_inbound(Inbound::Tcp(PendingTcp { target, stream }));
            }
            OPEN_UDP if sh.role == Role::Server => {
                let Ok((rx, _state)) = sh.register(id) else {
                    sh.send(frame::encode(RST, id, &[]));
                    return;
                };
                let session = UdpSession { id, shared: sh.clone(), rx, dead: false };
                self.push_inbound(Inbound::Udp(PendingUdp { session }));
            }
            _ => {} // unknown / unexpected frames are ignored for forward compatibility
        }
    }

    fn push_inbound(&self, ib: Inbound) {
        let guard = lock(&self.shared.inbound);
        if let Some(tx) = guard.as_ref() {
            // If the receiver is gone the Inbound is dropped, which resets the stream.
            let _ = tx.send(ib);
        }
    }
}

/// Server side of a TCP stream the client asked for, not yet answered.
pub struct PendingTcp {
    pub target: Addr,
    stream: MuxStream,
}

impl PendingTcp {
    /// Tells the client the connection succeeded.
    pub fn accept(self) -> MuxStream {
        self.stream.shared.send(frame::encode(OPEN_OK, self.stream.id, &[]));
        self.stream
    }

    pub fn reject(mut self, reason: &str) {
        self.stream.shared.send(frame::encode(OPEN_ERR, self.stream.id, reason.as_bytes()));
        self.stream.dead = true;
    }
}

/// Server side of a UDP session the client asked for.
pub struct PendingUdp {
    session: UdpSession,
}

impl PendingUdp {
    pub fn accept(self) -> UdpSession {
        self.session.shared.send(frame::encode(OPEN_OK, self.session.id, &[]));
        self.session
    }

    pub fn reject(mut self, reason: &str) {
        self.session.shared.send(frame::encode(OPEN_ERR, self.session.id, reason.as_bytes()));
        self.session.dead = true;
    }
}

/// One multiplexed TCP stream. Implements [`AsyncRead`] + [`AsyncWrite`], so it
/// works with `tokio::io::copy_bidirectional`.
pub struct MuxStream {
    id: u32,
    shared: Arc<Shared>,
    rx: mpsc::UnboundedReceiver<Event>,
    state: Arc<StreamState>,
    buf: Bytes,
    fin_recv: bool,
    fin_sent: bool,
    /// reset seen, or the peer already knows the stream is gone
    dead: bool,
    unacked: u32,
}

impl MuxStream {
    fn new(id: u32, shared: Arc<Shared>, rx: mpsc::UnboundedReceiver<Event>, state: Arc<StreamState>) -> Self {
        MuxStream { id, shared, rx, state, buf: Bytes::new(), fin_recv: false, fin_sent: false, dead: false, unacked: 0 }
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    fn ack(&mut self, n: u32) {
        self.unacked += n;
        if self.unacked >= WINDOW_UPDATE_THRESHOLD {
            self.shared.send(frame::encode(WINDOW, self.id, &self.unacked.to_be_bytes()));
            self.unacked = 0;
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.buf.is_empty() {
                let n = this.buf.len().min(out.remaining());
                out.put_slice(&this.buf[..n]);
                this.buf.advance(n);
                this.ack(n as u32);
                return Poll::Ready(Ok(()));
            }
            if this.fin_recv {
                return Poll::Ready(Ok(()));
            }
            if this.dead {
                return Poll::Ready(Err(reset_err()));
            }
            match ready!(this.rx.poll_recv(cx)) {
                Some(Event::Data(b)) => this.buf = b,
                Some(Event::Fin) => this.fin_recv = true,
                // Eager open (open_tcp_eager): the server could not reach the target.
                Some(Event::OpenErr(reason)) => {
                    this.dead = true;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason)));
                }
                // OpenOk is the eager-open confirmation: nothing to do, data follows.
                Some(_) => {}
                None => this.dead = true,
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.fin_sent {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "write after shutdown")));
        }
        let mut registered = false;
        loop {
            if this.state.reset.load(Ordering::Acquire) || this.shared.closed.is_cancelled() {
                this.dead = true;
                return Poll::Ready(Err(reset_err()));
            }
            let avail = this.state.credit.load(Ordering::Acquire);
            if avail > 0 {
                let n = data.len().min(avail as usize).min(MAX_DATA);
                this.state.credit.fetch_sub(n as i64, Ordering::AcqRel);
                if !this.shared.send(frame::encode(DATA, this.id, &data[..n])) {
                    this.dead = true;
                    return Poll::Ready(Err(not_connected()));
                }
                this.shared.counters.tx.fetch_add(n as u64, Ordering::Relaxed);
                this.shared.moved.fetch_add(n as u64, Ordering::Relaxed);
                return Poll::Ready(Ok(n));
            }
            if registered {
                return Poll::Pending;
            }
            // Register first, then check again so a WINDOW that raced us is not lost.
            this.state.write_waker.register(cx.waker());
            registered = true;
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_sent && !this.dead {
            this.shared.send(frame::encode(FIN, this.id, &[]));
        }
        this.fin_sent = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let was_registered = self.shared.unregister(self.id);
        let clean = self.fin_sent && self.fin_recv;
        if was_registered && !self.dead && !clean {
            self.shared.send(frame::encode(RST, self.id, &[]));
        }
    }
}

/// A UDP session: datagrams to / from arbitrary addresses.
pub struct UdpSession {
    id: u32,
    shared: Arc<Shared>,
    rx: mpsc::UnboundedReceiver<Event>,
    dead: bool,
}

/// Cloneable sending half of a [`UdpSession`].
#[derive(Clone)]
pub struct UdpSender {
    id: u32,
    shared: Arc<Shared>,
}

impl UdpSession {
    pub fn sender(&self) -> UdpSender {
        UdpSender { id: self.id, shared: self.shared.clone() }
    }

    /// Next datagram; `None` once the session or the tunnel is closed.
    pub async fn recv_from(&mut self) -> Option<(Addr, Bytes)> {
        loop {
            match self.rx.recv().await {
                Some(Event::Udp(a, b)) => return Some((a, b)),
                Some(_) => continue,
                None => {
                    self.dead = true;
                    return None;
                }
            }
        }
    }
}

impl UdpSender {
    pub fn send_to(&self, addr: &Addr, data: &[u8]) -> io::Result<()> {
        if !self.shared.send(frame::encode2(UDP_DATA, self.id, &addr.to_bytes(), data)) {
            return Err(not_connected());
        }
        self.shared.counters.tx.fetch_add(data.len() as u64, Ordering::Relaxed);
        self.shared.moved.fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        let was_registered = self.shared.unregister(self.id);
        if was_registered && !self.dead {
            self.shared.send(frame::encode(RST, self.id, &[]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Wires two muxes back to back in memory.
    fn pair() -> (Mux, Mux, mpsc::UnboundedReceiver<Inbound>) {
        let (client, mut c_out, _) = Mux::new(Role::Client, Arc::default());
        let (server, mut s_out, inbound) = Mux::new(Role::Server, Arc::default());
        let (c2, s2) = (client.clone(), server.clone());
        tokio::spawn(async move {
            while let Some(f) = c_out.recv().await {
                s2.handle_frame(f);
            }
        });
        tokio::spawn(async move {
            while let Some(f) = s_out.recv().await {
                c2.handle_frame(f);
            }
        });
        (client, server, inbound.unwrap())
    }

    #[tokio::test]
    async fn tcp_echo_large_transfer() {
        let (client, _server, mut inbound) = pair();
        tokio::spawn(async move {
            while let Some(ib) = inbound.recv().await {
                if let Inbound::Tcp(p) = ib {
                    assert_eq!(p.target, Addr::Domain("example.com".into(), 80));
                    let s = p.accept();
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(s);
                        tokio::io::copy(&mut r, &mut w).await.unwrap();
                        w.shutdown().await.unwrap();
                    });
                }
            }
        });
        let s = client.open_tcp(&Addr::Domain("example.com".into(), 80)).await.unwrap();
        let (mut r, mut w) = tokio::io::split(s);
        // 8 MiB: far beyond one window, so flow control must work.
        let payload: Vec<u8> = (0..8 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert!(got == expected);
    }

    #[tokio::test]
    async fn open_rejected() {
        let (client, _server, mut inbound) = pair();
        tokio::spawn(async move {
            while let Some(Inbound::Tcp(p)) = inbound.recv().await {
                p.reject("nope");
            }
        });
        let err = client.open_tcp(&Addr::Domain("x".into(), 1)).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(client.stream_count(), 0);
    }

    #[tokio::test]
    async fn eager_open_carries_early_data() {
        let (client, _server, mut inbound) = pair();
        tokio::spawn(async move {
            while let Some(Inbound::Tcp(p)) = inbound.recv().await {
                // Accept only after a delay: the client must be able to send
                // before OPEN_OK arrives, and the server must buffer it.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let s = p.accept();
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(s);
                    tokio::io::copy(&mut r, &mut w).await.unwrap();
                    w.shutdown().await.unwrap();
                });
            }
        });
        // Returns at once, before the server has accepted.
        let s = client.open_tcp_eager(&Addr::Domain("example.com".into(), 80)).unwrap();
        let (mut r, mut w) = tokio::io::split(s);
        w.write_all(b"hello before open_ok").await.unwrap();
        w.shutdown().await.unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got, b"hello before open_ok");
    }

    #[tokio::test]
    async fn eager_open_reject_surfaces_as_error() {
        let (client, _server, mut inbound) = pair();
        tokio::spawn(async move {
            while let Some(Inbound::Tcp(p)) = inbound.recv().await {
                p.reject("nope");
            }
        });
        let mut s = client.open_tcp_eager(&Addr::Domain("x".into(), 1)).unwrap();
        // The failure arrives as a read error, not up front.
        let mut buf = [0u8; 4];
        let err = s.read(&mut buf).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn udp_roundtrip() {
        let (client, _server, mut inbound) = pair();
        tokio::spawn(async move {
            while let Some(Inbound::Udp(p)) = inbound.recv().await {
                let mut s = p.accept();
                let tx = s.sender();
                tokio::spawn(async move {
                    while let Some((a, b)) = s.recv_from().await {
                        tx.send_to(&a, &b).unwrap();
                    }
                });
            }
        });
        let mut s = client.open_udp().await.unwrap();
        let a = Addr::Socket("8.8.8.8:53".parse().unwrap());
        s.sender().send_to(&a, b"ping").unwrap();
        let (from, data) = s.recv_from().await.unwrap();
        assert_eq!(from, a);
        assert_eq!(&data[..], b"ping");
    }

    #[tokio::test]
    async fn close_resets_streams() {
        let (client, _server, mut inbound) = pair();
        let keep = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(Inbound::Tcp(p)) = inbound.recv().await {
                held.push(p.accept());
            }
            held
        });
        let mut s = client.open_tcp(&Addr::Domain("x".into(), 1)).await.unwrap();
        client.close();
        let mut buf = [0u8; 4];
        assert!(s.read(&mut buf).await.is_err());
        assert!(s.write(b"abc").await.is_err());
        drop(keep);
    }
}
