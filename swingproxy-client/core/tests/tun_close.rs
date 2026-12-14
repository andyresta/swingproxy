//! Full VPN mode: when a destination closes the connection, the app must see
//! the close right away (a FIN), also when the last data is still being
//! acknowledged. ipstack 1.0.1 (tun2proxy's TCP stack) never sent that FIN,
//! so apps hung until the session timeout; fixed in vendor/ipstack.
//!
//! Runs ipstack on an in-memory "device": no TUN, no Administrator needed.

use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use ipstack::{IpStack, IpStackConfig, IpStackStream};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const APP: [u8; 4] = [10, 0, 0, 2];
const DEST: [u8; 4] = [93, 184, 216, 34];
const APP_PORT: u16 = 40000;
const DEST_PORT: u16 = 80;

/// One TCP segment from the app side (what the OS would put on the TUN).
async fn send(net: &mut DuplexStream, seq: u32, ack: Option<u32>, syn: bool, payload: &[u8]) {
    let mut b = PacketBuilder::ipv4(APP, DEST, 64).tcp(APP_PORT, DEST_PORT, seq, 64240);
    if syn {
        b = b.syn();
    }
    if let Some(a) = ack {
        b = b.ack(a);
    }
    let mut pkt = Vec::new();
    b.write(&mut pkt, payload).unwrap();
    net.write_all(&pkt).await.unwrap();
    // Let ipstack read it as one packet before the next one is written.
    tokio::time::sleep(Duration::from_millis(30)).await;
}

#[derive(Debug)]
struct Seg {
    seq: u32,
    ack: u32,
    syn: bool,
    fin: bool,
    len: usize,
}

/// Next TCP segment ipstack sent to the app, or None within `wait`.
async fn recv(net: &mut DuplexStream, pending: &mut Vec<u8>, wait: Duration) -> Option<Seg> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if pending.len() >= 4 {
            let total = u16::from_be_bytes([pending[2], pending[3]]) as usize;
            if pending.len() >= total {
                let pkt: Vec<u8> = pending.drain(..total).collect();
                let s = SlicedPacket::from_ip(&pkt).unwrap();
                let Some(TransportSlice::Tcp(t)) = s.transport else { continue };
                return Some(Seg {
                    seq: t.sequence_number(),
                    ack: t.acknowledgment_number(),
                    syn: t.syn(),
                    fin: t.fin(),
                    len: t.payload().len(),
                });
            }
        }
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout_at(deadline, net.read(&mut buf)).await.ok()?.unwrap();
        pending.extend_from_slice(&buf[..n]);
    }
}

// Multi-thread: ipstack waits for its session task with `block_in_place` on drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fin_after_unacked_data() {
    let (dev, mut net) = tokio::io::duplex(1 << 16);
    let mut cfg = IpStackConfig::default();
    cfg.mtu(1500).unwrap();
    let mut stack = IpStack::new(cfg, dev);
    let mut pending = Vec::new();

    // Handshake: SYN -> SYN|ACK -> ACK.
    send(&mut net, 1000, None, true, &[]).await;
    let accepted = tokio::time::timeout(Duration::from_secs(2), stack.accept()).await.expect("SYN not accepted");
    let IpStackStream::Tcp(mut tcp) = accepted.unwrap() else { panic!("not TCP") };
    let synack = recv(&mut net, &mut pending, Duration::from_secs(2)).await.expect("SYN|ACK");
    assert!(synack.syn && synack.ack == 1001, "{synack:?}");
    let mut ours = synack.seq.wrapping_add(1);
    send(&mut net, 1001, Some(ours), false, &[]).await;

    // The destination answers and closes at once (HTTP with Connection: close).
    let server = tokio::spawn(async move {
        tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\nbye").await.unwrap();
        // Returns once the app acknowledged the FIN (or never, with the bug).
        tokio::time::timeout(Duration::from_secs(5), tcp.shutdown()).await
    });

    let data = recv(&mut net, &mut pending, Duration::from_secs(2)).await.expect("data");
    assert_eq!(data.len, 22, "{data:?}");
    assert_eq!(data.seq, ours);
    ours = ours.wrapping_add(data.len as u32);
    // The app acknowledges a little later: shutdown is already waiting by then.
    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&mut net, 1001, Some(ours), false, &[]).await;

    let fin = recv(&mut net, &mut pending, Duration::from_secs(2)).await;
    let fin = fin.expect("no FIN: the app would wait for the session timeout");
    assert!(fin.fin && fin.seq == ours, "{fin:?}");
    // The app closes too; the stream's shutdown then completes.
    send(&mut net, 1001, Some(ours.wrapping_add(1)), false, &[]).await;
    drop(server);
}
