//! Durable per-pod eviction checkpoint (`evicted_pods_state`) backed by
//! [`CheckpointDir`].
//!
//! State invariants:
//!
//! * **When persisted:** a pod worker persists its [`EvictionRequest`]
//!   ([`EvictionCheckpoint::record`]) **before** consuming the request or
//!   performing any destructive teardown (stopping containers, detaching CNI,
//!   removing the sandbox). If persistence fails, the worker does not start
//!   teardown so an eviction can never leave half-torn-down containers without
//!   durable intent.
//! * **When re-read:** on kubelet restart, [`EvictionCheckpoint::new`] reloads
//!   the checkpoint (failing closed on corrupt/unreadable data), and every
//!   worker checks [`EvictionCheckpoint::get`] before admission and before
//!   `sync_pod`. A pod evicted before a crash between container teardown and
//!   the terminal `pods/status` write resumes termination directly and writes
//!   `phase: Failed`, `reason: Evicted`, `DisruptionTarget` — never starting
//!   new containers under `restartPolicy: Always`.
//! * **When released:** [`EvictionCheckpoint::release`] removes the pod's
//!   entry only **after** termination cleanup has completed (containers
//!   stopped, terminal status written or pod gone from the API, sandbox and
//!   volumes removed).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::checkpoint::CheckpointDir;
use crate::error::{ErrorKind, Result, err};
use crate::eviction::{EvictionRequest, Signal};

/// Checkpoint file name inside [`CheckpointDir`].
pub const EVICTION_FILE: &str = "evicted_pods_state";

/// Crash-safe store of active eviction decisions (keyed by pod UID).
#[derive(Debug)]
pub struct EvictionCheckpoint {
    store: Arc<CheckpointDir>,
    /// Serialises checkpoint writers so `entries` is never held across blocking `fsync`.
    io_lock: Mutex<()>,
    entries: Mutex<BTreeMap<String, EvictionRequest>>,
}

pub(crate) fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn unescape_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn signal_from_name(name: &str) -> Option<Signal> {
    Signal::ALL.into_iter().find(|s| s.name() == name)
}

fn encode(entries: &BTreeMap<String, EvictionRequest>) -> String {
    let mut out = String::from("v1\n");
    for req in entries.values() {
        let line = format!(
            "{}\t{}\t{}\t{}\t{}\n",
            escape_field(&req.uid),
            req.signal.name(),
            req.grace.as_secs(),
            req.grace.subsec_nanos(),
            escape_field(&req.message),
        );
        out.push_str(&line);
    }
    out
}

fn decode(raw: &[u8]) -> Option<BTreeMap<String, EvictionRequest>> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "v1" {
        return None;
    }
    let mut out = BTreeMap::new();
    for line in lines {
        let mut parts = line.splitn(5, '\t');
        let uid = unescape_field(parts.next()?)?;
        let signal = signal_from_name(parts.next()?)?;
        let secs: u64 = parts.next()?.parse().ok()?;
        let nanos: u32 = parts.next()?.parse().ok()?;
        if nanos >= 1_000_000_000 || uid.is_empty() {
            return None;
        }
        let message = unescape_field(parts.next()?)?;
        let req = EvictionRequest {
            uid: uid.clone(),
            message,
            grace: Duration::new(secs, nanos),
            signal,
        };
        if out.insert(uid, req).is_some() {
            return None;
        }
    }
    Some(out)
}

impl EvictionCheckpoint {
    /// Opens the eviction checkpoint, restoring any decisions persisted before
    /// a kubelet restart.
    ///
    /// # Errors
    /// Unreadable or corrupt checkpoint file (fails closed so a restart never
    /// silently drops in-flight evictions).
    pub fn new(store: Arc<CheckpointDir>) -> Result<Self> {
        let entries = match store.load(EVICTION_FILE)? {
            Some(raw) => decode(&raw).ok_or_else(|| {
                err(
                    ErrorKind::Invalid,
                    "eviction checkpoint is corrupt or has an unsupported version",
                )
            })?,
            None => BTreeMap::new(),
        };
        Ok(Self {
            store,
            io_lock: Mutex::new(()),
            entries: Mutex::new(entries),
        })
    }

    /// Persists `req` durably before destructive pod teardown starts.
    ///
    /// # Errors
    /// Storage error; on failure the in-memory state is unchanged so memory
    /// and disk never diverge.
    pub fn record(&self, req: &EvictionRequest) -> Result<()> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let body = {
            let g = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = g.clone();
            next.insert(req.uid.clone(), req.clone());
            encode(&next)
        };
        self.store.store_synced(EVICTION_FILE, body.as_bytes())?;
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(req.uid.clone(), req.clone());
        Ok(())
    }

    /// Looks up a persisted eviction decision for `uid` (called on worker
    /// startup / restart adoption).
    #[must_use]
    pub fn get(&self, uid: &str) -> Option<EvictionRequest> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .cloned()
    }

    /// Removes `uid` after termination and terminal status reporting have
    /// completed.
    ///
    /// # Errors
    /// Storage error; on failure the entry stays recorded (fail-safe).
    pub fn release(&self, uid: &str) -> Result<()> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let body = {
            let g = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if !g.contains_key(uid) {
                return Ok(());
            }
            let mut next = g.clone();
            next.remove(uid);
            encode(&next)
        };
        self.store.store_synced(EVICTION_FILE, body.as_bytes())?;
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(uid);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(uid: &str, msg: &str) -> EvictionRequest {
        EvictionRequest {
            uid: uid.to_owned(),
            message: msg.to_owned(),
            grace: Duration::new(5, 250_000_000),
            signal: Signal::MemoryAvailable,
        }
    }

    #[test]
    fn round_trips_across_reopen_and_escapes_special_chars() {
        let dir = Arc::new(CheckpointDir::in_memory());
        let ckpt = EvictionCheckpoint::new(Arc::clone(&dir)).unwrap();
        let r = req("uid-1", "low memory:\tline1\nline2\\end");
        ckpt.record(&r).unwrap();
        assert_eq!(ckpt.get("uid-1"), Some(r.clone()));

        // Reopen (simulates kubelet restart over the same checkpoint dir).
        let ckpt2 = EvictionCheckpoint::new(Arc::clone(&dir)).unwrap();
        assert_eq!(ckpt2.get("uid-1"), Some(r));

        ckpt2.release("uid-1").unwrap();
        let ckpt3 = EvictionCheckpoint::new(dir).unwrap();
        assert_eq!(ckpt3.get("uid-1"), None);
    }

    #[test]
    fn corrupt_checkpoint_fails_closed() {
        let dir = Arc::new(CheckpointDir::in_memory());
        dir.store(EVICTION_FILE, b"v99\nbad\n").unwrap();
        assert!(EvictionCheckpoint::new(Arc::clone(&dir)).is_err());

        dir.store(EVICTION_FILE, b"v1\nuid\tunknown.sig\t1\t0\tmsg\n")
            .unwrap();
        assert!(EvictionCheckpoint::new(dir).is_err());
    }
}
