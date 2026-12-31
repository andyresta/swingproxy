//! Speed test between a PC and its server, opened as tunnel streams to
//! reserved names (the `.swingpro` top-level domain does not exist):
//!
//! * `ping.speed.swingpro`: echoes every byte back, until the PC closes.
//! * `down.speed.swingpro`: the PC sends how many bytes it wants (u64, big
//!   endian, at most [`MAX_BYTES`]); the server sends that many.
//! * `up.speed.swingpro`: the PC sends bytes and then closes its side; the
//!   server answers with how many it got and how long that took, in
//!   microseconds from the first byte to the last (two u64, big endian).
//! * `net.speed.swingpro`: the server measures its own internet connection
//!   and answers with one JSON line (see the server).
//!
//! Only PCs allowed on the server can open streams, so these need no other
//! check. An older server does not know the names and refuses the stream.

use crate::{Addr, MuxStream, PendingTcp};
use std::io;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SUFFIX: &str = ".speed.swingpro";
pub const PING: &str = "ping.speed.swingpro";
pub const DOWN: &str = "down.speed.swingpro";
pub const UP: &str = "up.speed.swingpro";
pub const NET: &str = "net.speed.swingpro";
/// The most one download asks for.
pub const MAX_BYTES: u64 = 100_000_000;
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Test {
    Ping,
    Down,
    Up,
    Net,
}

/// Which test `target` names, if any.
pub fn test_of(target: &Addr) -> Option<Test> {
    let Addr::Domain(h, _) = target else { return None };
    match h.as_str() {
        PING => Some(Test::Ping),
        DOWN => Some(Test::Down),
        UP => Some(Test::Up),
        NET => Some(Test::Net),
        _ => None,
    }
}

/// Whether `target` is one of the speed test names (also unknown ones,
/// which must never be looked up in DNS).
pub fn is_speed(target: &Addr) -> bool {
    matches!(target, Addr::Domain(h, _) if h.ends_with(SUFFIX))
}

/// Server side of the PC to server tests (`Net` is the caller's).
pub async fn serve(p: PendingTcp) {
    match test_of(&p.target) {
        Some(Test::Ping) => {
            let _ = ping(p.accept()).await;
        }
        Some(Test::Down) => {
            let _ = down(p.accept()).await;
        }
        Some(Test::Up) => {
            let _ = up(p.accept()).await;
        }
        _ => p.reject("speed: tes tidak dikenal"),
    }
}

async fn ping(mut s: MuxStream) -> std::io::Result<()> {
    let mut buf = [0u8; 64];
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        s.write_all(&buf[..n]).await?;
    }
}

async fn down(mut s: MuxStream) -> std::io::Result<()> {
    let want = s.read_u64().await?.min(MAX_BYTES);
    let chunk = filler();
    let mut left = want;
    while left > 0 {
        let n = left.min(CHUNK as u64) as usize;
        s.write_all(&chunk[..n]).await?;
        left -= n as u64;
    }
    s.shutdown().await
}

async fn up(mut s: MuxStream) -> std::io::Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let (mut got, mut first, mut last) = (0u64, None, Instant::now());
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        first.get_or_insert_with(Instant::now);
        last = Instant::now();
        got += n as u64;
    }
    let micros = first.map(|f| last.duration_since(f).as_micros() as u64).unwrap_or(0);
    s.write_u64(got).await?;
    s.write_u64(micros).await?;
    s.shutdown().await
}

/// Cloudflare's speed test host, used for "server to internet" (measured on
/// the server) and "PC to internet" (measured on the PC, through the VPN).
pub const CF_HOST: &str = "speed.cloudflare.com";
const MAX_HEAD: usize = 16 * 1024;

/// The quickest of `tries` HTTP round trips to [`CF_HOST`] on one kept-alive
/// connection (`s` is already TLS): one round trip end to end.
pub async fn http_rtt<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, tries: usize) -> io::Result<Duration> {
    let mut best = Duration::MAX;
    for _ in 0..tries.max(1) {
        let started = Instant::now();
        s.write_all(request(0, true).as_bytes()).await?;
        let (len, rest) = read_head(s).await?;
        best = best.min(started.elapsed());
        // Skip a body, if any (normally none for 0 bytes).
        let mut left = len.unwrap_or(0).saturating_sub(rest.len() as u64);
        let mut buf = [0u8; 4096];
        while left > 0 {
            let n = s.read(&mut buf[..left.min(4096) as usize]).await?;
            if n == 0 {
                break;
            }
            left -= n as u64;
        }
    }
    Ok(best)
}

/// Downloads up to `bytes` from [`CF_HOST`] (over `s`, already TLS) for at
/// most `limit`; returns the body bytes read and the time they took.
pub async fn http_download<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, bytes: u64, limit: Duration) -> io::Result<(u64, Duration)> {
    s.write_all(request(bytes, false).as_bytes()).await?;
    let (_, rest) = read_head(&mut s).await?;
    let started = Instant::now();
    let mut got = rest.len() as u64;
    let mut buf = vec![0u8; CHUNK];
    while got < bytes {
        let left = limit.saturating_sub(started.elapsed());
        match tokio::time::timeout(left, s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => got += n as u64,
            Ok(Err(e)) if got > 0 => {
                tracing::debug!("speed download ended: {e}");
                break;
            }
            Ok(Err(e)) => return Err(e),
        }
    }
    Ok((got, started.elapsed()))
}

fn request(bytes: u64, keep_alive: bool) -> String {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    format!("GET /__down?bytes={bytes} HTTP/1.1\r\nHost: {CF_HOST}\r\nUser-Agent: SwingPRO-speedtest\r\nAccept-Encoding: identity\r\nConnection: {conn}\r\n\r\n")
}

/// Reads a response head; fails unless it is 200. Returns its Content-Length
/// and the bytes read past the head.
async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<(Option<u64>, Vec<u8>)> {
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let end = loop {
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if head.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "jawaban HTTP terlalu panjang"));
        }
        let n = s.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "koneksi ditutup sebelum jawaban HTTP"));
        }
        head.extend_from_slice(&buf[..n]);
    };
    let text = String::from_utf8_lossy(&head[..end]);
    let status = text.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        return Err(io::Error::other(format!("{CF_HOST} menjawab HTTP {status}")));
    }
    let len = text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
    });
    Ok((len, head[end..].to_vec()))
}

/// Megabits per second.
pub fn mbps(bytes: u64, took: Duration) -> f64 {
    let secs = took.as_secs_f64();
    if secs <= 0.0 { 0.0 } else { bytes as f64 * 8.0 / secs / 1e6 }
}

/// Data that does not compress (so a compressing link cannot flatter it).
pub fn filler() -> Vec<u8> {
    let mut x: u32 = 0x9E37_79B9;
    (0..CHUNK)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_helpers_against_a_fake_server() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            // Two keep-alive round trips, then a download.
            for _ in 0..2 {
                let n = b.read(&mut buf).await.unwrap();
                assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /__down?bytes=0 HTTP/1.1"));
                b.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            }
            b
        });
        assert!(http_rtt(&mut a, 2).await.unwrap() < Duration::from_secs(2));
        let mut b = server.await.unwrap();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let _ = b.read(&mut buf).await.unwrap();
            b.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n").await.unwrap();
            b.write_all(&vec![7u8; 300_000]).await.unwrap();
        });
        let (got, _) = http_download(&mut a, 300_000, Duration::from_secs(5)).await.unwrap();
        assert_eq!(got, 300_000);
        server.await.unwrap();

        let (mut a, mut b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let _ = b.read(&mut buf).await;
            let _ = b.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        });
        assert!(http_rtt(&mut a, 1).await.is_err());
        assert!((mbps(1_000_000, Duration::from_secs(1)) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn names() {
        assert_eq!(test_of(&Addr::Domain(PING.into(), 1)), Some(Test::Ping));
        assert_eq!(test_of(&Addr::Domain(NET.into(), 1)), Some(Test::Net));
        assert_eq!(test_of(&Addr::Domain("x.speed.swingpro".into(), 1)), None);
        assert!(is_speed(&Addr::Domain("x.speed.swingpro".into(), 1)));
        assert!(!is_speed(&Addr::Domain("speed.cloudflare.com".into(), 443)));
        assert!(!is_speed(&Addr::Socket("1.1.1.1:443".parse().unwrap())));
        let f = filler();
        assert_eq!(f.len(), CHUNK);
        assert!(f.iter().filter(|&&b| b == 0).count() < CHUNK / 100);
    }
}
