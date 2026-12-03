//! Per-sandbox concurrency locking with a writer-preferring exclusive GC barrier.
//!
//! Unrelated sandboxes execute CNI plugin chains completely in parallel (no
//! global mutex is held across plugin subprocesses), while concurrent operations
//! across **all** interfaces (`eth0`, `net1`, ...) of the same `container_id`
//! serialize strictly. CNI 1.1.0 `GC` acquires the writer-preferring exclusive
//! side of the GC gate so high pod churn cannot starve GC and no `ADD`/`DEL`
//! races with `cni.dev/valid-attachments`.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, Weak};

/// Owned per-sandbox mutex built on `Mutex<bool> + Condvar` so guards can own
/// an `Arc<Slot>` without self-referential lifetimes or `unsafe`.
#[derive(Debug, Default)]
struct Slot {
    locked: Mutex<bool>,
    cv: Condvar,
}

impl Slot {
    fn acquire(&self) {
        let mut locked = self
            .locked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *locked {
            locked = self
                .cv
                .wait(locked)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *locked = true;
    }

    fn release(&self) {
        let mut locked = self
            .locked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *locked = false;
        self.cv.notify_one();
    }
}

#[derive(Debug, Default)]
struct GcGateState {
    active_readers: usize,
    waiting_writers: usize,
    writer_active: bool,
}

/// Writer-preferring read/write barrier: once a GC writer is waiting, new
/// attachment readers block until GC finishes so high pod churn cannot starve GC.
#[derive(Debug, Default)]
struct GcGate {
    state: Mutex<GcGateState>,
    cv: Condvar,
}

impl GcGate {
    fn read_lock(&self) -> GcReadGuard<'_> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.writer_active || st.waiting_writers > 0 {
            st = self
                .cv
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        st.active_readers += 1;
        GcReadGuard { gate: self }
    }

    fn write_lock(&self) -> GcWriteGuard<'_> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.waiting_writers += 1;
        while st.writer_active || st.active_readers > 0 {
            st = self
                .cv
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        st.waiting_writers -= 1;
        st.writer_active = true;
        GcWriteGuard { gate: self }
    }
}

/// RAII guard for a reader on the writer-preferring [`GcGate`].
pub(crate) struct GcReadGuard<'a> {
    gate: &'a GcGate,
}

impl Drop for GcReadGuard<'_> {
    fn drop(&mut self) {
        let mut st = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.active_readers -= 1;
        if st.active_readers == 0 && st.waiting_writers > 0 {
            self.gate.cv.notify_all();
        }
    }
}

/// RAII guard holding the exclusive GC barrier on [`GcGate`].
pub(crate) struct GcWriteGuard<'a> {
    gate: &'a GcGate,
}

impl Drop for GcWriteGuard<'_> {
    fn drop(&mut self) {
        let mut st = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.writer_active = false;
        self.gate.cv.notify_all();
    }
}

/// Manages fine-grained per-sandbox mutexes (keyed by `container_id`) and a
/// writer-preferring coarse GC barrier.
#[derive(Debug, Default)]
pub(crate) struct SandboxLocker {
    gc_gate: GcGate,
    slots: Mutex<HashMap<String, Weak<Slot>>>,
}

impl SandboxLocker {
    /// Create a new locker.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Acquire the read side of the GC gate and the exclusive per-sandbox lock
    /// for `container_id` (serializing all interfaces `eth0`, `net1`, ... of
    /// that container).
    pub(crate) fn lock_sandbox<'a>(&'a self, container_id: &str) -> SandboxLockGuard<'a> {
        let gc_read = self.gc_gate.read_lock();
        let key = container_id.to_string();

        // Map mutex is held ONLY for the HashMap lookup/insert, never across plugin execution.
        let slot = {
            let mut map = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                let arc = Arc::new(Slot::default());
                map.insert(key.clone(), Arc::downgrade(&arc));
                arc
            }
        };

        slot.acquire();
        SandboxLockGuard {
            locker: self,
            key,
            slot,
            _gc_read: gc_read,
        }
    }

    /// Acquire an exclusive writer-preferring GC barrier that blocks new
    /// sandbox operations immediately and waits for all in-flight ones to finish.
    pub(crate) fn lock_gc(&self) -> GcWriteGuard<'_> {
        self.gc_gate.write_lock()
    }
}

/// RAII guard holding the per-sandbox exclusive lock and the GC read lock.
pub(crate) struct SandboxLockGuard<'a> {
    locker: &'a SandboxLocker,
    key: String,
    slot: Arc<Slot>,
    _gc_read: GcReadGuard<'a>,
}

impl Drop for SandboxLockGuard<'_> {
    fn drop(&mut self) {
        self.slot.release();
        // Best-effort map cleanup when no other waiter holds a strong ref.
        if Arc::strong_count(&self.slot) == 1 {
            if let Ok(mut map) = self.locker.slots.lock() {
                if map.get(&self.key).is_some_and(|w| w.strong_count() == 1) {
                    map.remove(&self.key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn unrelated_sandboxes_run_in_parallel_same_container_serializes() {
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
                    let _g = l.lock_sandbox(sb);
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
        assert_eq!(
            max_parallel.load(Ordering::SeqCst),
            2,
            "different sandboxes must overlap"
        );
        assert!(
            start.elapsed() < Duration::from_millis(150),
            "unrelated sandboxes should not serialize"
        );

        // Same container MUST serialize across all attachments.
        let same_active = Arc::new(AtomicUsize::new(0));
        let same_max = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let l = Arc::clone(&locker);
                let active = Arc::clone(&same_active);
                let max_p = Arc::clone(&same_max);
                thread::spawn(move || {
                    let _g = l.lock_sandbox("sb-same");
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
        assert_eq!(
            same_max.load(Ordering::SeqCst),
            1,
            "same container must serialize"
        );
    }

    #[test]
    fn gc_barrier_is_writer_preferring_and_blocks_new_readers() {
        let locker = Arc::new(SandboxLocker::new());
        let first_reader = locker.lock_sandbox("sb-1");

        let gc_entered = Arc::new(AtomicBool::new(false));
        let reader2_entered_before_gc = Arc::new(AtomicBool::new(false));

        let l_gc = Arc::clone(&locker);
        let gc_flag = Arc::clone(&gc_entered);
        let gc_thread = thread::spawn(move || {
            let _gc = l_gc.lock_gc();
            gc_flag.store(true, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(40));
        });

        // Wait until GC thread is parked in `waiting_writers`.
        loop {
            let waiting = locker.gc_gate.state.lock().unwrap().waiting_writers;
            if waiting > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }

        let l_r2 = Arc::clone(&locker);
        let gc_flag2 = Arc::clone(&gc_entered);
        let r2_flag = Arc::clone(&reader2_entered_before_gc);
        let r2_thread = thread::spawn(move || {
            let _r2 = l_r2.lock_sandbox("sb-2");
            if !gc_flag2.load(Ordering::SeqCst) {
                r2_flag.store(true, Ordering::SeqCst);
            }
        });

        thread::sleep(Duration::from_millis(20));
        // Release the first reader so GC can run ahead of reader 2!
        drop(first_reader);

        gc_thread.join().unwrap();
        r2_thread.join().unwrap();

        assert!(gc_entered.load(Ordering::SeqCst));
        assert!(
            !reader2_entered_before_gc.load(Ordering::SeqCst),
            "new reader must wait until queued GC finishes"
        );
    }
}
