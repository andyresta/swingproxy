//! Full VPN mode: segments ipstack sends to an app must respect the MSS the
//! app announced in its SYN. The Windows TUN has an MTU of 65535, but WSL,
//! Docker and other VMs sit behind a 1500-byte virtual adapter: bigger
//! segments (sent with "don't fragment") are dropped there, so e.g.
//! `docker pull` hung after the TLS Client Hello. Fixed in vendor/ipstack.
//!
//! Runs ipstack on an in-memory "device": no TUN, no Administrator needed.

use etherparse::{PacketBuilder, SlicedPacket, TcpOptionElement, TransportSlice};
use ipstack::{IpStack, IpStackConfig, IpStackStream};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const APP: [u8; 4] = [172, 23, 234, 40];
const DEST: [u8; 4] = [3, 226, 45, 204];
const APP_PORT: u16 = 40001;
const DEST_PORT: u16 = 443;

/// One TCP segment from the app side (what the OS would put on the TUN).
async fn send(net: &mut DuplexStream, seq: u32, ack: Option<u32>, syn_mss: Option<Option<u16>>) {
    let mut b = PacketBuilder::ipv4(APP, DEST, 64).tcp(APP_PORT, DEST_PORT, seq, 64240);
    if let Some(mss) = syn_mss {
        b = b.syn();
        if let Some(mss) = mss {
            b = b.options(&[TcpOptionElement::MaximumSegmentSize(mss)]).unwrap();
        }
    }
    if let Some(a) = ack {
        b = b.ack(a);
    }
    let mut pkt = Vec::new();
    b.write(&mut pkt, &[]).unwrap();
    net.write_all(&pkt).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
}

/// Next TCP segment ipstack sent: (seq, payload length, syn), or None within `wait`.
async fn recv(net: &mut DuplexStream, pending: &mut Vec<u8>, wait: Duration) -> Option<(u32, usize, bool)> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if pending.len() >= 4 {
            let total = u16::from_be_bytes([pending[2], pending[3]]) as usize;
            if pending.len() >= total {
                let pkt: Vec<u8> = pending.drain(..total).collect();
                let s = SlicedPacket::from_ip(&pkt).unwrap();
                let Some(TransportSlice::Tcp(t)) = s.transport else { continue };
                return Some((t.sequence_number(), t.payload().len(), t.syn()));
            }
        }
        let mut buf = [0u8; 8192];
        let n = tokio::time::timeout_at(deadline, net.read(&mut buf)).await.ok()?.unwrap();
        pending.extend_from_slice(&buf[..n]);
    }
}

/// Handshake with `mss` in the SYN on a 65535-MTU stack, the destination
/// sends 5000 bytes: returns the payload size of each segment the app gets.
async fn segments_for(mss: Option<u16>) -> Vec<usize> {
    let (dev, mut net) = tokio::io::duplex(1 << 18);
    let mut cfg = IpStackConfig::default();
    cfg.mtu(u16::MAX).unwrap();
    let mut stack = IpStack::new(cfg, dev);
    let mut pending = Vec::new();

    send(&mut net, 1000, None, Some(mss)).await;
    let accepted = tokio::time::timeout(Duration::from_secs(2), stack.accept()).await.expect("SYN not accepted");
    let IpStackStream::Tcp(mut tcp) = accepted.unwrap() else { panic!("not TCP") };
    let (seq, _, syn) = recv(&mut net, &mut pending, Duration::from_secs(2)).await.expect("SYN|ACK");
    assert!(syn);
    let mut ours = seq.wrapping_add(1);
    send(&mut net, 1001, Some(ours), None).await;

    let server = tokio::spawn(async move {
        tcp.write_all(&[7u8; 5000]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
    });
    let mut sizes = Vec::new();
    let mut got = 0;
    while got < 5000 {
        let (seq, len, _) = recv(&mut net, &mut pending, Duration::from_secs(2)).await.expect("data stopped");
        if len == 0 {
            continue;
        }
        assert_eq!(seq, ours, "in order");
        ours = ours.wrapping_add(len as u32);
        got += len;
        sizes.push(len);
        send(&mut net, 1001, Some(ours), None).await;
    }
    server.abort();
    sizes
}

// Multi-thread: ipstack waits for its session task with `block_in_place` on drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn segments_respect_the_apps_mss() {
    let sizes = segments_for(Some(1460)).await;
    assert!(sizes.iter().all(|&n| n <= 1460), "{sizes:?}");
    assert_eq!(sizes.iter().sum::<usize>(), 5000);
    assert!(sizes.len() >= 4, "{sizes:?}");
}

/// Without an MSS option the TUN's MTU decides, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_mss_the_mtu_decides() {
    let sizes = segments_for(None).await;
    assert_eq!(sizes, [5000]);
}
