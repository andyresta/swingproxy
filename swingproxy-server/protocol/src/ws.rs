//! Runs a [`Mux`] over a WebSocket connection.

use crate::mux::{Counters, Inbound, Mux, Role};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

/// Keep-alive ping interval. Also keeps NAT / proxy mappings fresh.
pub const PING_INTERVAL: Duration = Duration::from_secs(10);
/// The connection is considered dead if nothing arrives for this long.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How often to ping, and how long a silent connection may stay before it
/// counts as dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
    pub ping: Duration,
    pub idle: Duration,
}

impl Default for Keepalive {
    fn default() -> Self {
        Keepalive { ping: PING_INTERVAL, idle: IDLE_TIMEOUT }
    }
}

/// WebSocket settings used by both sides.
pub fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(1 << 20))
        .max_frame_size(Some(1 << 20))
}

/// Starts the reader and writer tasks for `ws` and returns the mux.
/// For [`Role::Server`] the second value yields streams opened by the client.
pub fn spawn_mux<S>(ws: WebSocketStream<S>, role: Role, counters: Arc<Counters>) -> (Mux, Option<mpsc::UnboundedReceiver<Inbound>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    spawn_mux_with(ws, role, counters, Keepalive::default())
}

/// [`spawn_mux`] with its own keep-alive timing (the other side keeps its
/// own: each side's pings are answered, so either side may ping faster).
pub fn spawn_mux_with<S>(
    ws: WebSocketStream<S>,
    role: Role,
    counters: Arc<Counters>,
    keepalive: Keepalive,
) -> (Mux, Option<mpsc::UnboundedReceiver<Inbound>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Keepalive { ping: ping_every, idle } = keepalive;
    let (mux, mut out_rx, inbound) = Mux::new(role, counters);
    let (mut sink, mut stream) = ws.split();

    let m = mux.clone();
    tokio::spawn(async move {
        let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
        'outer: loop {
            tokio::select! {
                _ = m.closed() => break,
                f = out_rx.recv() => {
                    let Some(f) = f else { break };
                    if sink.feed(Message::Binary(f)).await.is_err() { break }
                    // Batch whatever else is queued into one flush.
                    for _ in 0..256 {
                        match out_rx.try_recv() {
                            Ok(f) => if sink.feed(Message::Binary(f)).await.is_err() { break 'outer },
                            Err(_) => break,
                        }
                    }
                    if sink.flush().await.is_err() { break }
                }
                _ = ping.tick() => {
                    if sink.send(Message::Ping(Bytes::new())).await.is_err() { break }
                }
            }
        }
        m.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), sink.close()).await;
    });

    let m = mux.clone();
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                _ = m.closed() => break,
                r = tokio::time::timeout(idle, stream.next()) => r,
            };
            match next {
                Err(_) => {
                    tracing::debug!("tunnel idle timeout");
                    break;
                }
                Ok(None) => break,
                Ok(Some(Err(e))) => {
                    tracing::debug!("tunnel read error: {e}");
                    break;
                }
                Ok(Some(Ok(Message::Binary(b)))) => m.handle_frame(b),
                Ok(Some(Ok(Message::Close(_)))) => break,
                Ok(Some(Ok(_))) => {} // ping / pong / text: only keep-alive
            }
        }
        m.close();
    });

    (mux, inbound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

    /// The other side goes silent (no pong, nothing): the mux closes after
    /// `idle`, not later. With answers it stays open.
    #[tokio::test]
    async fn silent_peer_counts_as_dead_after_idle() {
        let ka = Keepalive { ping: Duration::from_millis(50), idle: Duration::from_millis(300) };

        let (a, _silent) = tokio::io::duplex(1 << 16);
        let ws = WebSocketStream::from_raw_socket(a, WsRole::Client, Some(ws_config())).await;
        let started = Instant::now();
        let (mux, _) = spawn_mux_with(ws, Role::Client, Arc::default(), ka);
        tokio::time::timeout(Duration::from_secs(5), mux.closed()).await.expect("closed");
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(2), "{took:?}");

        // A peer that answers pings keeps it open.
        let (a, b) = tokio::io::duplex(1 << 16);
        let ws_a = WebSocketStream::from_raw_socket(a, WsRole::Client, Some(ws_config())).await;
        let ws_b = WebSocketStream::from_raw_socket(b, WsRole::Server, Some(ws_config())).await;
        let (client, _) = spawn_mux_with(ws_a, Role::Client, Arc::default(), ka);
        let (_server, _) = spawn_mux_with(ws_b, Role::Server, Arc::default(), Keepalive::default());
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(!client.is_closed(), "pongs keep it alive");
    }
}
