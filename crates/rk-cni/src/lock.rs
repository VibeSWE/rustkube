//! Per-sandbox concurrency locking with an exclusive GC barrier.
//!
//! Unrelated sandboxes execute CNI plugin chains completely in parallel (no
//! global mutex is held across plugin subprocesses), while concurrent operations
//! on the same `(container_id, ifname)` attachment serialize strictly. CNI 1.1.0
//! `GC` acquires the write side of the GC gate so no `ADD`/`DEL` races with
//! `cni.dev/valid-attachments`.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

/// Key identifying one sandbox network attachment lock.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct LockKey {
    container_id: String,
    ifname: String,
}

/// Owned, fair-enough per-key mutex built on `Mutex<bool> + Condvar` so guards
/// can own an `Arc<Slot>` without self-referential lifetimes or `unsafe`.
#[derive(Debug, Default)]
struct Slot {
    locked: Mutex<bool>,
    cv: Condvar,
}

impl Slot {
    fn acquire(&self) {
        let mut locked = self.locked.lock().unwrap_or_else(|e| e.into_inner());
        while *locked {
            locked = self.cv.wait(locked).unwrap_or_else(|e| e.into_inner());
        }
        *locked = true;
    }

    fn release(&self) {
        let mut locked = self.locked.lock().unwrap_or_else(|e| e.into_inner());
        *locked = false;
        self.cv.notify_one();
    }
}

/// Manages fine-grained per-sandbox mutexes and a coarse GC read/write gate.
#[derive(Debug, Default)]
pub(crate) struct SandboxLocker {
    gc_gate: RwLock<()>,
    slots: Mutex<HashMap<LockKey, Weak<Slot>>>,
}

impl SandboxLocker {
    /// Create a new locker.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Acquire the read side of the GC gate and the exclusive lock for `(container_id, ifname)`.
    pub(crate) fn lock_attachment<'a>(
        &'a self,
        container_id: &str,
        ifname: &str,
    ) -> AttachmentLockGuard<'a> {
        let gc_read = self.gc_gate.read().unwrap_or_else(|e| e.into_inner());
        let key = LockKey { container_id: container_id.to_string(), ifname: ifname.to_string() };

        // Map mutex is held ONLY for the HashMap lookup/insert, never across plugin execution.
        let slot = {
            let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                let arc = Arc::new(Slot::default());
                map.insert(key.clone(), Arc::downgrade(&arc));
                arc
            }
        };

        slot.acquire();
        AttachmentLockGuard { locker: self, key, slot, _gc_read: gc_read }
    }

    /// Acquire an exclusive GC barrier that waits for all in-flight attachment
    /// operations to finish and blocks new ones until GC completes.
    pub(crate) fn lock_gc(&self) -> RwLockWriteGuard<'_, ()> {
        self.gc_gate.write().unwrap_or_else(|e| e.into_inner())
    }
}

/// RAII guard holding the per-attachment exclusive lock and the GC read lock.
pub(crate) struct AttachmentLockGuard<'a> {
    locker: &'a SandboxLocker,
    key: LockKey,
    slot: Arc<Slot>,
    _gc_read: RwLockReadGuard<'a, ()>,
}

impl Drop for AttachmentLockGuard<'_> {
    fn drop(&mut self) {
        self.slot.release();
        // Best-effort map cleanup when no other waiter holds a strong ref.
        if Arc::strong_count(&self.slot) == 1
            && let Ok(mut map) = self.locker.slots.lock()
            && map.get(&self.key).is_some_and(|w| w.strong_count() == 1)
        {
            map.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn unrelated_sandboxes_run_in_parallel_same_sandbox_serializes() {
        let locker = Arc::new(SandboxLocker::new());
        let active_parallel = Arc::new(AtomicUsize::new(0));
        let max_parallel = Arc::new(AtomicUsize::new(0));

        let start = Instant::now();
        let handles: Vec<_> = ["sb-a", "sb-b"]
            .into_iter()
            .map(|sb| {
                let l = Arc::clone(&locker);
                let active = Arc::clone(&active_parallel);
                let max_p = Arc::clone(&max_parallel);
                thread::spawn(move || {
                    let _g = l.lock_attachment(sb, "eth0");
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_p.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(80));
                    active.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(max_parallel.load(Ordering::SeqCst), 2, "different sandboxes must overlap");
        assert!(start.elapsed() < Duration::from_millis(150), "unrelated sandboxes should not serialize");

        // Same sandbox MUST serialize.
        let same_active = Arc::new(AtomicUsize::new(0));
        let same_max = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let l = Arc::clone(&locker);
                let active = Arc::clone(&same_active);
                let max_p = Arc::clone(&same_max);
                thread::spawn(move || {
                    let _g = l.lock_attachment("sb-same", "eth0");
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_p.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(40));
                    active.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(same_max.load(Ordering::SeqCst), 1, "same sandbox must serialize");
    }
}
