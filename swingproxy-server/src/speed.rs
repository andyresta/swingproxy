//! Speed test, server side: the PC to server tests are in the protocol crate
//! ([`swingproxy_protocol::speed`]); here is "server to internet", measured
//! against Cloudflare's speed test.

use serde::Serialize;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use swingproxy_protocol::speed::{self, CF_HOST, Test};
use swingproxy_protocol::{MuxStream, PendingTcp};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls;

/// How much the server downloads, at most, and for how long.
const NET_BYTES: u64 = 25_000_000;
const NET_LIMIT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Internet tests running at once (each one uses the server's bandwidth).
const NET_AT_ONCE: usize = 2;

/// The answer to `net.speed.swingpro`: one JSON line.
#[derive(Serialize, Default, Debug)]
pub struct NetResult {
    pub ping_ms: Option<f64>,
    pub down_mbps: Option<f64>,
    pub error: Option<String>,
}

pub async fn handle(p: PendingTcp, device: &str) {
    if speed::test_of(&p.target) != Some(Test::Net) {
        return speed::serve(p).await;
    }
    tracing::info!(%device, "speed test: server to internet");
    let s = p.accept();
    net(s).await;
}

async fn net(mut s: MuxStream) {
    static AT_ONCE: Semaphore = Semaphore::const_new(NET_AT_ONCE);
    let r = match AT_ONCE.try_acquire() {
        Ok(_permit) => measure().await,
        Err(_) => NetResult { error: Some("server sedang menjalankan speed test lain, coba sebentar lagi".into()), ..Default::default() },
    };
    let mut line = serde_json::to_string(&r).unwrap_or_default();
    line.push('\n');
    let _ = s.write_all(line.as_bytes()).await;
    let _ = s.shutdown().await;
}

async fn measure() -> NetResult {
    let mut r = NetResult::default();
    match connect().await {
        Ok(mut tls) => match speed::http_rtt(&mut tls, 3).await {
            Ok(rtt) => r.ping_ms = Some(rtt.as_secs_f64() * 1000.0),
            Err(e) => r.error = Some(format!("ping ke {CF_HOST}: {e}")),
        },
        Err(e) => {
            r.error = Some(format!("tidak bisa menghubungi {CF_HOST}: {e}"));
            return r;
        }
    }
    match connect().await {
        Ok(tls) => match speed::http_download(tls, NET_BYTES, NET_LIMIT).await {
            Ok((bytes, took)) => r.down_mbps = Some(speed::mbps(bytes, took)),
            Err(e) => r.error = Some(format!("unduh dari {CF_HOST}: {e}")),
        },
        Err(e) => r.error = Some(format!("tidak bisa menghubungi {CF_HOST}: {e}")),
    }
    r
}

async fn connect() -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((CF_HOST, 443)))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "waktu habis"))??;
    let _ = tcp.set_nodelay(true);
    let name = rustls::pki_types::ServerName::try_from(CF_HOST).map_err(std::io::Error::other)?;
    tokio::time::timeout(CONNECT_TIMEOUT, tls().connect(name, tcp))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "waktu habis (TLS)"))?
}

fn tls() -> TlsConnector {
    static TLS: OnceLock<TlsConnector> = OnceLock::new();
    TLS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    })
    .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real network: `cargo test -- --ignored live_net`.
    #[tokio::test]
    #[ignore]
    async fn live_net() {
        let r = measure().await;
        println!("{r:?}");
        assert!(r.error.is_none(), "{r:?}");
        assert!(r.ping_ms.unwrap() > 0.0 && r.down_mbps.unwrap() > 0.0);
    }
}
