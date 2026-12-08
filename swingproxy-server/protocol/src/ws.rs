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
    let (mux, mut out_rx, inbound) = Mux::new(role, counters);
    let (mut sink, mut stream) = ws.split();

    let m = mux.clone();
    tokio::spawn(async move {
        let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_INTERVAL, PING_INTERVAL);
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
                r = tokio::time::timeout(IDLE_TIMEOUT, stream.next()) => r,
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
