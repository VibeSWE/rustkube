//! F-340: durable container history (`container_history_state`) backed by
//! [`CheckpointDir`].
//!
//! When the kubelet re-creates a dead pod sandbox, rustkube-rt's
//! `RemoveSandbox` removes the sandbox's container records with it. Before
//! that, the pod worker keeps each container's newest exited attempt (its
//! real exit) and decides from it: a successful `OnFailure` container and a
//! `Never` container are not run again, the next attempt is `previous + 1`
//! (upstream `computePodActions`).
//!
//! Why the kubelet keeps this, not the runtime: after an in-place binary
//! swap the kubelet adopts the previous release's runtime, which keeps
//! running (and removing records with the sandbox) until it is itself
//! restarted. History kept by the kubelet holds from the swap on, with no
//! runtime wire change.
//!
//! State invariants:
//!
//! * **When persisted:** [`PriorCheckpoint::record`] runs **before** the
//!   stale sandbox's records are removed; if it fails, the teardown does not
//!   start (retried with back-off), so history is never lost to a kubelet
//!   crash between the removal and the next start. The published status may
//!   lag (an exit 0 that was never published) and cannot stand in for it.
//! * **When re-read:** at kubelet start ([`PriorCheckpoint::new`]); a pod
//!   worker takes its entry when it starts. Precedence: this checkpoint,
//!   then the runtime's own records, then the published status.
//! * **When released:** once the pod is gone ([`PriorCheckpoint::release`],
//!   next to the other per-pod checkpoints); an entry shrinks as the runtime
//!   holds older incarnations of its own again.
//! * **Corrupt file:** never applied in part and never fatal to the kubelet:
//!   [`PriorCheckpoint::corrupt`] is reported, and the workers fail safe (a
//!   container whose history then rests only on the published status is not
//!   run again unless `restartPolicy: Always`).
//! * **Bounded:** at most [`MAX_RECORDS_PER_POD`] records per pod, reasons
//!   cut to [`MAX_REASON`] bytes, and the whole file at most [`MAX_FILE`]
//!   bytes (a larger one is refused, so the teardown waits).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::checkpoint::CheckpointDir;
use crate::error::{ErrorKind, Result, err};
use crate::eviction_checkpoint::{escape_field, unescape_field};

/// Checkpoint file name.
pub const PRIOR_FILE: &str = "container_history_state";
/// Records kept per pod (one per container name).
pub const MAX_RECORDS_PER_POD: usize = 256;
/// Bytes of an exit reason kept.
pub const MAX_REASON: usize = 256;
/// Largest encoded checkpoint.
pub const MAX_FILE: usize = 4 << 20;

/// One container's newest exited attempt.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PriorRecord {
    /// Container name.
    pub name: String,
    /// Runtime container id.
    pub id: String,
    /// Attempt (`restartCount`).
    pub attempt: u32,
    /// Start time (ns since the epoch, `0` unknown).
    pub started_ns: u64,
    /// `exitCode`.
    pub code: i32,
    /// Terminating signal.
    pub signal: i32,
    /// Exit reason.
    pub reason: String,
    /// Exit time (ns since the epoch).
    pub finished_ns: u64,
    /// It was running when the kubelet released its sandbox (restarted
    /// unless `Never`, even after a clean exit on `SIGTERM`).
    pub killed: bool,
    /// Rebuilt from the published status while this checkpoint was corrupt:
    /// held (not run again unless `Always`) for good.
    pub held: bool,
}

/// The durable container history of every pod on the node.
#[derive(Debug)]
pub struct PriorCheckpoint {
    store: Arc<CheckpointDir>,
    entries: Mutex<BTreeMap<String, Vec<PriorRecord>>>,
    corrupt: AtomicBool,
}

fn encode(entries: &BTreeMap<String, Vec<PriorRecord>>) -> String {
    let mut out = String::from("v1\n");
    for (uid, recs) in entries {
        for r in recs {
            let line = format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                escape_field(uid),
                escape_field(&r.name),
                escape_field(&r.id),
                r.attempt,
                r.started_ns,
                r.code,
                r.signal,
                r.finished_ns,
                u8::from(r.killed),
                u8::from(r.held),
                escape_field(&r.reason),
            );
            out.push_str(&line);
        }
    }
    out
}

fn flag(s: &str) -> Option<bool> {
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn decode(raw: &[u8]) -> Option<BTreeMap<String, Vec<PriorRecord>>> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "v1" {
        return None;
    }
    let mut out: BTreeMap<String, Vec<PriorRecord>> = BTreeMap::new();
    for line in lines {
        let mut p = line.splitn(11, '\t');
        let uid = unescape_field(p.next()?)?;
        let r = PriorRecord {
            name: unescape_field(p.next()?)?,
            id: unescape_field(p.next()?)?,
            attempt: p.next()?.parse().ok()?,
            started_ns: p.next()?.parse().ok()?,
            code: p.next()?.parse().ok()?,
            signal: p.next()?.parse().ok()?,
            finished_ns: p.next()?.parse().ok()?,
            killed: flag(p.next()?)?,
            held: flag(p.next()?)?,
            reason: unescape_field(p.next()?)?,
        };
        if uid.is_empty() || r.name.is_empty() {
            return None;
        }
        let recs = out.entry(uid).or_default();
        if recs.iter().any(|x| x.name == r.name) || recs.len() >= MAX_RECORDS_PER_POD {
            return None;
        }
        recs.push(r);
    }
    Some(out)
}

/// `s` cut to at most [`MAX_REASON`] bytes on a character boundary.
fn bounded_reason(s: &str) -> String {
    let mut end = s.len().min(MAX_REASON);
    while !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_owned()
}

impl PriorCheckpoint {
    /// Opens the checkpoint. Never fails: an unreadable or corrupt file is
    /// reported by [`Self::corrupt`] and left in place until the first
    /// successful [`Self::record`] replaces it.
    #[must_use]
    pub fn new(store: Arc<CheckpointDir>) -> Self {
        let (entries, corrupt) = match store.load(PRIOR_FILE) {
            Ok(None) => (BTreeMap::new(), false),
            Ok(Some(raw)) => decode(&raw).map_or_else(|| (BTreeMap::new(), true), |e| (e, false)),
            Err(_) => (BTreeMap::new(), true),
        };
        Self {
            store,
            entries: Mutex::new(entries),
            corrupt: AtomicBool::new(corrupt),
        }
    }

    /// The checkpoint could not be read at kubelet start: the history of
    /// containers whose records the runtime removed before is unknown.
    #[must_use]
    pub fn corrupt(&self) -> bool {
        self.corrupt.load(Ordering::Acquire)
    }

    /// The recorded history of pod `uid`.
    #[must_use]
    pub fn get(&self, uid: &str) -> Vec<PriorRecord> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .cloned()
            .unwrap_or_default()
    }

    /// Pods with recorded history (orphan cleanup).
    #[must_use]
    pub fn uids(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Durably replaces pod `uid`'s history with `recs` (none: removes it).
    /// Unchanged history writes nothing.
    ///
    /// # Errors
    /// Too many records or too large a file, or a storage error (including
    /// the directory `fsync`); the previous history then stays in place,
    /// in memory and on disk.
    pub fn record(&self, uid: &str, recs: &[PriorRecord]) -> Result<()> {
        if recs.len() > MAX_RECORDS_PER_POD {
            return Err(err(
                ErrorKind::Invalid,
                format!("container history of pod {uid}: {} records", recs.len()),
            ));
        }
        let recs: Vec<PriorRecord> = recs
            .iter()
            .map(|r| PriorRecord {
                reason: bounded_reason(&r.reason),
                ..r.clone()
            })
            .collect();
        let mut g = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if g.get(uid).map_or(recs.is_empty(), |old| *old == recs) {
            return Ok(());
        }
        let mut next = g.clone();
        if recs.is_empty() {
            next.remove(uid);
        } else {
            next.insert(uid.to_owned(), recs);
        }
        let body = encode(&next);
        if body.len() > MAX_FILE {
            return Err(err(
                ErrorKind::Invalid,
                format!("container history checkpoint would be {} bytes", body.len()),
            ));
        }
        self.store.store_synced(PRIOR_FILE, body.as_bytes())?;
        *g = next;
        Ok(())
    }

    /// Removes pod `uid`'s history once the pod is gone.
    ///
    /// # Errors
    /// Storage error; the entry then stays recorded.
    pub fn release(&self, uid: &str) -> Result<()> {
        self.record(uid, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, code: i32) -> PriorRecord {
        PriorRecord {
            name: name.to_owned(),
            id: format!("k1-{name}-0"),
            attempt: 0,
            started_ns: 5,
            code,
            signal: 0,
            reason: "tab\there\nline".to_owned(),
            finished_ns: 9,
            killed: code != 0,
            held: false,
        }
    }

    #[test]
    fn records_reload_and_release() {
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        assert!(!c.corrupt());
        c.record("u1", &[rec("a", 0), rec("b", 137)]).unwrap();
        c.record("u2", &[rec("x", 1)]).unwrap();
        let again = PriorCheckpoint::new(Arc::clone(&store));
        assert_eq!(again.get("u1"), [rec("a", 0), rec("b", 137)]);
        assert_eq!(again.uids(), ["u1", "u2"]);
        again.release("u1").unwrap();
        let third = PriorCheckpoint::new(Arc::clone(&store));
        assert!(third.get("u1").is_empty());
        assert_eq!(third.get("u2"), [rec("x", 1)]);
    }

    #[test]
    fn a_failed_write_keeps_the_previous_history() {
        let store = Arc::new(CheckpointDir::in_memory());
        let c = PriorCheckpoint::new(Arc::clone(&store));
        c.record("u1", &[rec("a", 0)]).unwrap();
        store.set_fail_writes(true);
        assert!(c.record("u1", &[rec("a", 1)]).is_err());
        assert!(c.release("u1").is_err());
        assert_eq!(c.get("u1"), [rec("a", 0)]);
        store.set_fail_writes(false);
        assert_eq!(PriorCheckpoint::new(store).get("u1"), [rec("a", 0)]);
    }

    #[test]
    fn corrupt_or_foreign_content_is_reported_never_applied() {
        let bodies: [&[u8]; 5] = [
            b"v2\n",
            b"v1\nu1\ta\n",
            b"v1\nu1\ta\tid\t0\t0\t0\t0\t0\t2\t0\tr\n",
            b"v1\nu1\ta\tid\t0\t0\t0\t0\t0\t0\t0\tr\nu1\ta\tid\t1\t0\t0\t0\t0\t0\t0\tr\n",
            b"\xff",
        ];
        for body in bodies {
            let store = Arc::new(CheckpointDir::in_memory());
            store.store(PRIOR_FILE, body).unwrap();
            let c = PriorCheckpoint::new(store);
            assert!(c.corrupt(), "{body:?}");
            assert!(c.uids().is_empty());
        }
    }

    #[test]
    fn bounded() {
        let c = PriorCheckpoint::new(Arc::new(CheckpointDir::in_memory()));
        let many: Vec<PriorRecord> = (0..=MAX_RECORDS_PER_POD)
            .map(|i| rec(&format!("c{i}"), 0))
            .collect();
        assert!(c.record("u", &many).is_err());
        let mut long = rec("a", 0);
        long.reason = "é".repeat(MAX_REASON);
        c.record("u", &[long]).unwrap();
        let kept = c.get("u");
        let reason = &kept.first().unwrap().reason;
        assert!(reason.len() <= MAX_REASON && reason.chars().all(|ch| ch == 'é'));
    }
}
