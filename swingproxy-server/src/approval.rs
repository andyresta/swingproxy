//! Which computers may use this server, and who is connected right now.
//!
//! Every computer that connects (with a valid key, or the secret path in
//! `auth = path` mode) gets a record, keyed by the id its client sends. With
//! `require_approval` (the default) a new computer waits as `pending` until the
//! admin allows it in the portal. The admin can also disable or delete it, and
//! revoke a whole key. Traffic totals per computer are kept here too.
//!
//! The records live in `approvals.toml` in the state directory, written by the
//! server itself (the config directory may be read-only for the service).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use swingproxy_protocol::{Counters, Mux};

/// At most this many computer records; the oldest pending one makes room.
const MAX_PCS: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Allowed,
    Disabled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pc {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub client: String,
    /// Name of the device key it used last ("" without keys).
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub key_id: String,
    pub status: Status,
    /// unix seconds
    pub first_seen: u64,
    pub last_seen: u64,
    #[serde(default)]
    pub last_ip: String,
    /// Bytes the computer sent (its upload) and received (its download), all sessions.
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub down: u64,
    /// When the status was last set in the portal (unix seconds, 0 = never:
    /// a computer recorded before 0.2.2, or allowed because approval was off).
    #[serde(default)]
    pub status_at: u64,
    /// The browser address that set it.
    #[serde(default)]
    pub status_by: String,
}

#[derive(Default, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    revoked_keys: Vec<String>,
    #[serde(default, rename = "pc")]
    pcs: Vec<Pc>,
}

/// What a connecting client says about itself.
#[derive(Clone, Debug, Default)]
pub struct Hello {
    pub id: String,
    pub name: String,
    pub os: String,
    pub client: String,
    pub key: String,
    pub key_id: String,
    pub ip: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Pending,
    Refuse,
}

/// One open tunnel.
#[derive(Clone)]
struct Live {
    pc: String,
    key_id: String,
    ip: String,
    since: u64,
    counters: Arc<Counters>,
    mux: Mux,
    /// Counter values already added to the computer's totals.
    flushed: (u64, u64),
}

#[derive(Default)]
struct State {
    pcs: BTreeMap<String, Pc>,
    revoked: BTreeSet<String>,
}

pub struct Approvals {
    path: Option<PathBuf>,
    require: bool,
    state: Mutex<State>,
    live: Mutex<BTreeMap<u64, Live>>,
    next: AtomicU64,
    dirty: AtomicBool,
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Keeps header text printable and short.
pub fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

impl Approvals {
    /// `path`: the state file, or None to keep everything in memory only.
    pub fn load(path: Option<PathBuf>, require: bool) -> Approvals {
        let mut st = State::default();
        if let Some(p) = &path {
            match std::fs::read_to_string(p) {
                Ok(text) => match toml::from_str::<StateFile>(&text) {
                    Ok(f) => {
                        st.revoked = f.revoked_keys.into_iter().collect();
                        st.pcs = f.pcs.into_iter().map(|pc| (pc.id.clone(), pc)).collect();
                    }
                    Err(e) => tracing::warn!("{} is invalid, starting empty: {e}", p.display()),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!("cannot read {}: {e}", p.display()),
            }
        }
        Approvals { path, require, state: Mutex::new(st), live: Default::default(), next: AtomicU64::new(1), dirty: AtomicBool::new(false) }
    }

    pub fn require(&self) -> bool {
        self.require
    }

    pub fn persistent(&self) -> bool {
        self.path.is_some()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lives(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Live>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn key_revoked(&self, key_id: &str) -> bool {
        !key_id.is_empty() && self.state().revoked.contains(key_id)
    }

    /// Tells apart computers that send the same id. The id comes from the
    /// operating system's machine id, and laptops installed from one disk
    /// image (common in offices) can share it: without this, a second laptop
    /// would ride on the first one's approval. A known id that arrives with a
    /// different computer name becomes its own computer (`<id>-<name hash>`),
    /// which waits for approval like any new one. Renaming a computer also
    /// makes it ask again.
    pub fn identify(&self, h: &mut Hello) {
        let st = self.state();
        let Some(pc) = st.pcs.get(&h.id) else { return };
        if pc.name.is_empty() || pc.name.eq_ignore_ascii_case(&h.name) {
            return;
        }
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(h.name.to_ascii_lowercase().as_bytes());
        let own = format!("{}-{}", h.id, digest.iter().take(4).map(|b| format!("{b:02x}")).collect::<String>());
        if !st.pcs.contains_key(&own) {
            tracing::warn!(pc = %h.name, id = %h.id, same_as = %pc.name, "computer id already used by another computer: this one asks for its own approval");
        }
        h.id = own;
    }

    /// Records the computer and says whether it may connect now.
    pub fn check(&self, h: &Hello) -> Decision {
        let t = now();
        let mut st = self.state();
        if !st.pcs.contains_key(&h.id) && st.pcs.len() >= MAX_PCS {
            let oldest = st.pcs.values().filter(|p| p.status == Status::Pending).min_by_key(|p| p.last_seen).map(|p| p.id.clone());
            match oldest {
                Some(id) => {
                    st.pcs.remove(&id);
                }
                None => return Decision::Refuse,
            }
        }
        let pc = st.pcs.entry(h.id.clone()).or_insert_with(|| {
            tracing::info!(pc = %h.name, id = %h.id, ip = %h.ip, "new computer");
            Pc {
                id: h.id.clone(),
                name: String::new(),
                os: String::new(),
                client: String::new(),
                key: String::new(),
                key_id: String::new(),
                status: if self.require { Status::Pending } else { Status::Allowed },
                first_seen: t,
                last_seen: t,
                last_ip: String::new(),
                up: 0,
                down: 0,
                status_at: 0,
                status_by: String::new(),
            }
        });
        pc.name = h.name.clone();
        pc.os = h.os.clone();
        pc.client = h.client.clone();
        pc.key = h.key.clone();
        pc.key_id = h.key_id.clone();
        pc.last_ip = h.ip.clone();
        pc.last_seen = t;
        let status = pc.status;
        drop(st);
        self.dirty.store(true, Ordering::Relaxed);
        match status {
            Status::Allowed => Decision::Allow,
            Status::Pending => Decision::Pending,
            Status::Disabled => Decision::Refuse,
        }
    }

    /// Registers an open tunnel; dropping the guard unregisters it.
    pub fn connected(self: &Arc<Self>, h: &Hello, counters: Arc<Counters>, mux: Mux) -> LiveGuard {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let live = Live { pc: h.id.clone(), key_id: h.key_id.clone(), ip: h.ip.clone(), since: now(), counters, mux, flushed: (0, 0) };
        self.lives().insert(n, live);
        LiveGuard { owner: self.clone(), n }
    }

    /// Adds the traffic of open tunnels to the totals.
    pub fn flush_traffic(&self) {
        let mut lives = self.lives();
        let mut st = self.state();
        for l in lives.values_mut() {
            let (up, down) = (l.counters.rx.load(Ordering::Relaxed), l.counters.tx.load(Ordering::Relaxed));
            let (du, dd) = (up.saturating_sub(l.flushed.0), down.saturating_sub(l.flushed.1));
            if du + dd == 0 {
                continue;
            }
            l.flushed = (up, down);
            if let Some(pc) = st.pcs.get_mut(&l.pc) {
                pc.up += du;
                pc.down += dd;
                pc.last_seen = now();
                self.dirty.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Closes the open tunnels that match.
    fn drop_live(&self, pick: impl Fn(&Live) -> bool) -> usize {
        let lives = self.lives();
        let mut n = 0;
        for l in lives.values().filter(|l| pick(l)) {
            l.mux.close();
            n += 1;
        }
        n
    }

    #[cfg(test)]
    pub fn set_status(&self, id: &str, status: Status) -> bool {
        self.set_status_by(id, status, "").is_some()
    }

    /// Sets the status from the portal, remembering when and from where.
    /// Returns the computer's name, `None` if it is unknown.
    pub fn set_status_by(&self, id: &str, status: Status, by: &str) -> Option<String> {
        let name = match self.state().pcs.get_mut(id) {
            Some(pc) => {
                pc.status = status;
                pc.status_at = now();
                pc.status_by = by.to_string();
                Some(pc.name.clone())
            }
            None => None,
        };
        if name.is_some() {
            if status != Status::Allowed {
                self.drop_live(|l| l.pc == id);
            }
            self.dirty.store(true, Ordering::Relaxed);
            self.save();
        }
        name
    }

    /// The computer's name, if it is known.
    pub fn name_of(&self, id: &str) -> Option<String> {
        self.state().pcs.get(id).map(|p| p.name.clone())
    }

    /// Forgets the computer: if it connects again it waits for approval anew.
    pub fn remove(&self, id: &str) -> bool {
        let ok = self.state().pcs.remove(id).is_some();
        if ok {
            self.drop_live(|l| l.pc == id);
            self.dirty.store(true, Ordering::Relaxed);
            self.save();
        }
        ok
    }

    pub fn set_key_revoked(&self, key_id: &str, revoked: bool) {
        {
            let mut st = self.state();
            if revoked {
                st.revoked.insert(key_id.to_string());
            } else {
                st.revoked.remove(key_id);
            }
        }
        if revoked {
            self.drop_live(|l| l.key_id == key_id);
        }
        self.dirty.store(true, Ordering::Relaxed);
        self.save();
    }

    /// Writes the state file if something changed.
    pub fn save(&self) {
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let Some(path) = &self.path else { return };
        let file = {
            let st = self.state();
            StateFile { revoked_keys: st.revoked.iter().cloned().collect(), pcs: st.pcs.values().cloned().collect() }
        };
        if let Err(e) = write_atomic(path, &file) {
            tracing::warn!("cannot save {}: {e}", path.display());
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    /// Everything the portal shows.
    pub fn snapshot(&self) -> Snapshot {
        self.flush_traffic();
        let lives = self.lives();
        let st = self.state();
        let live = lives
            .iter()
            .map(|(n, l)| LiveView {
                conn: *n,
                pc: l.pc.clone(),
                ip: l.ip.clone(),
                since: l.since,
                up: l.counters.rx.load(Ordering::Relaxed),
                down: l.counters.tx.load(Ordering::Relaxed),
            })
            .collect();
        let mut pcs: Vec<Pc> = st.pcs.values().cloned().collect();
        pcs.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        Snapshot { pcs, live, revoked_keys: st.revoked.iter().cloned().collect() }
    }
}

#[derive(Serialize)]
pub struct LiveView {
    pub conn: u64,
    pub pc: String,
    pub ip: String,
    pub since: u64,
    /// This session only.
    pub up: u64,
    pub down: u64,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub pcs: Vec<Pc>,
    pub live: Vec<LiveView>,
    pub revoked_keys: Vec<String>,
}

pub struct LiveGuard {
    owner: Arc<Approvals>,
    n: u64,
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.owner.flush_traffic();
        self.owner.lives().remove(&self.n);
    }
}

fn write_atomic(path: &Path, file: &StateFile) -> anyhow::Result<()> {
    let text = toml::to_string_pretty(file)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, format!("# Managed by swingproxy-server (admin portal). Do not edit while it runs.\n{text}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(id: &str) -> Hello {
        Hello { id: id.into(), name: format!("PC-{id}"), key: "laptop".into(), key_id: "k1".into(), ip: "1.2.3.4".into(), ..Default::default() }
    }

    /// Two laptops from one disk image send the same id: the second one does
    /// not get the first one's approval.
    #[test]
    fn same_id_other_name_asks_again() {
        let a = Approvals::load(None, true);
        let mut first = hello("aaa");
        a.identify(&mut first);
        assert_eq!(first.id, "aaa");
        a.check(&first);
        a.set_status("aaa", Status::Allowed);

        let mut again = hello("aaa");
        again.name = again.name.to_lowercase();
        a.identify(&mut again);
        assert_eq!((again.id.as_str(), a.check(&again)), ("aaa", Decision::Allow), "same computer");

        let mut clone = Hello { name: "OTHER-PC".into(), ..hello("aaa") };
        a.identify(&mut clone);
        assert!(clone.id.starts_with("aaa-") && clone.id.len() == 12, "{}", clone.id);
        assert_eq!(a.check(&clone), Decision::Pending);
        // Stable, and the first computer is unaffected.
        let mut clone2 = Hello { name: "OTHER-PC".into(), ..hello("aaa") };
        a.identify(&mut clone2);
        assert_eq!(clone2.id, clone.id);
        assert_eq!(a.state().pcs["aaa"].name, "pc-aaa");
        let mut first = hello("aaa");
        a.identify(&mut first);
        assert_eq!(a.check(&first), Decision::Allow);
    }

    #[test]
    fn new_pc_waits_until_allowed() {
        let dir = std::env::temp_dir().join(format!("swp-appr-{}", crate::config::random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("approvals.toml");
        let a = Approvals::load(Some(path.clone()), true);
        assert_eq!(a.check(&hello("aaa")), Decision::Pending);
        assert_eq!(a.check(&hello("aaa")), Decision::Pending, "still pending");
        assert!(a.set_status("aaa", Status::Allowed));
        assert_eq!(a.check(&hello("aaa")), Decision::Allow);
        a.set_status("aaa", Status::Disabled);
        assert_eq!(a.check(&hello("aaa")), Decision::Refuse);
        assert!(!a.set_status("nope", Status::Allowed));
        assert_eq!(a.set_status_by("aaa", Status::Allowed, "203.0.113.9").as_deref(), Some(a.state().pcs["aaa"].name.as_str()));
        let pc = a.state().pcs["aaa"].clone();
        assert!(pc.status_at > 0);
        assert_eq!(pc.status_by, "203.0.113.9");

        // Survives a restart.
        a.set_status("aaa", Status::Allowed);
        a.set_key_revoked("k1", true);
        let b = Approvals::load(Some(path), true);
        assert_eq!(b.check(&hello("aaa")), Decision::Allow);
        assert!(b.key_revoked("k1"));
        assert_eq!(b.snapshot().pcs[0].name, "PC-aaa");

        // Deleted: asks again.
        assert!(b.remove("aaa"));
        assert_eq!(b.check(&hello("aaa")), Decision::Pending);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn approval_off_allows_but_disabled_stays_out() {
        let a = Approvals::load(None, false);
        assert_eq!(a.check(&hello("x")), Decision::Allow);
        a.set_status("x", Status::Disabled);
        assert_eq!(a.check(&hello("x")), Decision::Refuse);
    }

    #[test]
    fn record_count_is_bounded() {
        let a = Approvals::load(None, true);
        for i in 0..MAX_PCS + 20 {
            a.check(&hello(&format!("pc{i}")));
        }
        assert_eq!(a.snapshot().pcs.len(), MAX_PCS);
    }

    #[test]
    fn clean_header_text() {
        assert_eq!(clean(" PC\u{7}-1 \n", 64), "PC-1");
        assert_eq!(clean("abcdef", 3), "abc");
    }
}
