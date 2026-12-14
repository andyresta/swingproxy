//! Jumper Cloud: a PC lends its connection to the user's other PCs over the
//! internet, through this server. Both PCs are ordinary devices of this
//! server; they meet by opening tunnel streams to reserved names (the
//! `.swingpro` top-level domain does not exist, so nothing else uses them):
//!
//! * `host.<id>.relay.swingpro`: a jumper is online as `<id>`. The stream
//!   stays open; the server writes one line per PC that wants to use it:
//!   the session to answer.
//! * `accept.<session>.relay.swingpro`: the jumper answers a session.
//! * `join.<id>.relay.swingpro`: a PC wants jumper `<id>`; once the jumper
//!   answers, the two streams are joined byte for byte.
//! * `ping.<id>.relay.swingpro`: accepted if jumper `<id>` is online.
//!
//! The server only passes bytes: the two PCs speak TLS to each other inside
//! (their own keys, paired between them), so it cannot read or alter them.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use crate::{Addr, MuxStream, PendingTcp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

const SUFFIX: &str = ".relay.swingpro";
/// How long a PC waits for the jumper to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// Sessions waiting for an answer, at most (whatever the number of jumpers).
const PENDING_MAX: usize = 4096;
/// Keeps NATs and proxies between the jumper and this server from dropping
/// an idle host stream.
const HOST_KEEPALIVE: Duration = Duration::from_secs(25);

struct Host {
    serial: u64,
    sessions: mpsc::UnboundedSender<String>,
}

#[derive(Default)]
pub struct Hub {
    hosts: Mutex<HashMap<String, Host>>,
    pending: Mutex<HashMap<String, oneshot::Sender<MuxStream>>>,
    serial: AtomicU64,
}

/// What a stream target asks of the hub, if anything.
#[derive(Debug, PartialEq, Eq)]
enum Ask<'a> {
    Host(&'a str),
    Accept(&'a str),
    Join(&'a str),
    Ping(&'a str),
}

fn ask(target: &Addr) -> Option<Ask<'_>> {
    let Addr::Domain(h, _) = target else { return None };
    let rest = h.strip_suffix(SUFFIX)?;
    let (verb, id) = rest.split_once('.')?;
    // Ids and sessions: 8..64 of [a-z0-9].
    if !(8..=64).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return None;
    }
    match verb {
        "host" => Some(Ask::Host(id)),
        "accept" => Some(Ask::Accept(id)),
        "join" => Some(Ask::Join(id)),
        "ping" => Some(Ask::Ping(id)),
        _ => None,
    }
}

/// Whether `target` is one of the hub's names (also the malformed ones,
/// which must never be looked up in DNS).
pub fn is_hub(target: &Addr) -> bool {
    matches!(target, Addr::Domain(h, _) if h.ends_with(SUFFIX))
}

impl Hub {
    pub async fn handle(&self, p: PendingTcp, device: &str) {
        match ask(&p.target) {
            Some(Ask::Host(id)) => {
                let id = id.to_string();
                self.host(p, id, device).await
            }
            Some(Ask::Accept(s)) => {
                let tx = self.pending.lock().unwrap().remove(s);
                match tx {
                    Some(tx) => {
                        let _ = tx.send(p.accept());
                    }
                    None => p.reject("relay: sesi sudah tidak ada"),
                }
            }
            Some(Ask::Join(id)) => {
                let id = id.to_string();
                self.join(p, &id).await
            }
            Some(Ask::Ping(id)) => {
                if self.hosts.lock().unwrap().contains_key(id) {
                    drop(p.accept());
                } else {
                    p.reject("relay: jumper tidak online");
                }
            }
            None => p.reject("relay: permintaan tidak dikenal"),
        }
    }

    async fn host(&self, p: PendingTcp, id: String, device: &str) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        // A newer registration wins: the same jumper reconnecting after a network change.
        self.hosts.lock().unwrap().insert(id.clone(), Host { serial, sessions: tx });
        tracing::info!(jumper = %id, %device, "jumper cloud online");
        let (mut r, mut w) = tokio::io::split(p.accept());
        let mut buf = [0u8; 64];
        let mut keepalive = tokio::time::interval(HOST_KEEPALIVE);
        keepalive.tick().await;
        loop {
            tokio::select! {
                s = rx.recv() => match s {
                    Some(s) => if w.write_all(format!("{s}\n").as_bytes()).await.is_err() { break },
                    None => break, // replaced by a newer registration
                },
                n = r.read(&mut buf) => if !matches!(n, Ok(n) if n > 0) { break },
                _ = keepalive.tick() => if w.write_all(b"\n").await.is_err() { break },
            }
        }
        let mut hosts = self.hosts.lock().unwrap();
        if hosts.get(&id).is_some_and(|h| h.serial == serial) {
            hosts.remove(&id);
            tracing::info!(jumper = %id, %device, "jumper cloud offline");
        }
    }

    async fn join(&self, p: PendingTcp, id: &str) {
        let session = random_id();
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            if pending.len() >= PENDING_MAX {
                drop(pending);
                return p.reject("relay: server sibuk");
            }
            pending.insert(session.clone(), tx);
        }
        let told = self.hosts.lock().unwrap().get(id).is_some_and(|h| h.sessions.send(session.clone()).is_ok());
        let answer = if told { tokio::time::timeout(ANSWER_TIMEOUT, rx).await.ok().and_then(Result::ok) } else { None };
        self.pending.lock().unwrap().remove(&session);
        let Some(mut jumper) = answer else {
            return p.reject(if told { "relay: jumper tidak menjawab" } else { "relay: jumper tidak online" });
        };
        let mut pc = p.accept();
        let _ = tokio::io::copy_bidirectional_with_sizes(&mut pc, &mut jumper, 64 * 1024, 64 * 1024).await;
    }
}

fn random_id() -> String {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).expect("OS random generator unavailable");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(h: &str) -> Addr {
        Addr::Domain(h.into(), 0)
    }

    #[test]
    fn names() {
        assert_eq!(ask(&d("host.ab12cd34.relay.swingpro")), Some(Ask::Host("ab12cd34")));
        assert_eq!(ask(&d("join.ab12cd34.relay.swingpro")), Some(Ask::Join("ab12cd34")));
        assert_eq!(ask(&d("accept.0123456789abcdef01234567.relay.swingpro")), Some(Ask::Accept("0123456789abcdef01234567")));
        assert_eq!(ask(&d("ping.ab12cd34.relay.swingpro")), Some(Ask::Ping("ab12cd34")));
        for bad in ["host.AB12CD34.relay.swingpro", "host.short.relay.swingpro", "host.a.b.c.d.e.f.g.relay.swingpro", "x.ab12cd34.relay.swingpro", "ab12cd34.relay.swingpro"] {
            assert_eq!(ask(&d(bad)), None, "{bad}");
            assert!(is_hub(&d(bad)), "{bad} must never reach DNS");
        }
        assert!(!is_hub(&d("example.com")));
    }
}
