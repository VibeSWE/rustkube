//! Deadline-bounded single-flight coordination for blocking KMS calls.
//!
//! One caller (the *leader*) performs the call with no lock held; every caller that
//! arrives while it is in flight (a *follower*) waits for that call's result, bounded
//! by **its own** absolute deadline. A follower never queues behind more than one call
//! and never pays another caller's full timeout on top of its own: N concurrent callers
//! during a stalled plugin all return within ~1× the deadline (the leader when the
//! plugin's own RPC deadline fires, followers no later than theirs), instead of N× as
//! with a call serialized behind a blocking mutex.
//!
//! **Per-flight slots.** Every call owns its own [`FlightSlot`] (result + condvar). A
//! follower clones the slot of the exact call it joined and waits on *that* slot only,
//! so it always receives that call's result — never the result of a later call that
//! happened to finish first (Astra R3 P2-9). [`Flight::discard`] detaches the in-flight
//! slot: callers arriving afterwards start a brand-new call instead of joining one that
//! was issued before a cache reset / status invalidation (P2-7, P2-8); the detached
//! leader still delivers to the followers that had already joined it, and its *owner*
//! (the transformer) re-validates the result against its generation counters before
//! publishing or using it.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::error::{KmsError, KmsErrorKind, err};

/// The result cell of one call.
struct FlightSlot<T> {
    result: Mutex<Option<Result<T, KmsError>>>,
    cv: Condvar,
}

/// A single-flight slot for calls returning `T`.
pub(crate) struct Flight<T> {
    current: Mutex<Option<Arc<FlightSlot<T>>>>,
}

fn dup<T: Clone>(r: &Result<T, KmsError>) -> Result<T, KmsError> {
    match r {
        Ok(v) => Ok(v.clone()),
        Err(e) => Err(e.duplicate()),
    }
}

fn lock<U>(m: &Mutex<U>) -> MutexGuard<'_, U> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cold]
#[inline(never)]
fn wait_timeout() -> KmsError {
    err(
        KmsErrorKind::Timeout,
        "deadline expired waiting for an in-flight kms call",
    )
}

impl<T: Clone> Flight<T> {
    pub(crate) fn new() -> Self {
        Self {
            current: Mutex::new(None),
        }
    }

    /// Joins the in-flight call (waiting until the absolute `deadline`, `None` =
    /// unbounded) or leads a new one running `f`. The leader itself is bounded only by
    /// `f` (the plugin's own RPC deadline).
    pub(crate) fn run(
        &self,
        deadline: Option<Instant>,
        f: impl FnOnce() -> Result<T, KmsError>,
    ) -> Result<T, KmsError> {
        let slot = {
            let mut cur = lock(&self.current);
            if let Some(slot) = cur.as_ref() {
                let slot = Arc::clone(slot);
                drop(cur);
                return Self::follow(&slot, deadline);
            }
            let slot = Arc::new(FlightSlot {
                result: Mutex::new(None),
                cv: Condvar::new(),
            });
            *cur = Some(Arc::clone(&slot));
            slot
        };
        let mut lead = Lead {
            flight: self,
            slot,
            done: false,
        };
        let r = f();
        lead.finish(dup(&r));
        r
    }

    /// Waits for exactly `slot`'s call to finish, until `deadline`.
    fn follow(slot: &FlightSlot<T>, deadline: Option<Instant>) -> Result<T, KmsError> {
        let mut st = lock(&slot.result);
        loop {
            if let Some(r) = st.as_ref() {
                return dup(r);
            }
            let left = deadline.map_or(Duration::MAX, |d| {
                d.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                return Err(wait_timeout());
            }
            st = slot
                .cv
                .wait_timeout(st, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Detaches the in-flight call (if any): every caller arriving afterwards starts a
    /// new call instead of joining it.
    pub(crate) fn discard(&self) {
        *lock(&self.current) = None;
    }
}

/// The leader's obligation to publish a result, wake its followers and detach its
/// slot, even on panic.
struct Lead<'a, T: Clone> {
    flight: &'a Flight<T>,
    slot: Arc<FlightSlot<T>>,
    done: bool,
}

impl<T: Clone> Lead<'_, T> {
    fn finish(&mut self, r: Result<T, KmsError>) {
        self.done = true;
        {
            let mut cur = lock(&self.flight.current);
            if cur.as_ref().is_some_and(|c| Arc::ptr_eq(c, &self.slot)) {
                *cur = None;
            }
        }
        *lock(&self.slot.result) = Some(r);
        self.slot.cv.notify_all();
    }
}

impl<T: Clone> Drop for Lead<'_, T> {
    fn drop(&mut self) {
        if !self.done {
            self.finish(Err(err(
                KmsErrorKind::ProviderUnavailable,
                "in-flight kms call panicked",
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, mpsc};
    use std::thread;

    use super::*;

    fn after(d: Duration) -> Option<Instant> {
        Instant::now().checked_add(d)
    }

    #[test]
    fn followers_share_the_leader_result_and_are_bounded_by_their_own_deadline() {
        let f = Arc::new(Flight::<u32>::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(3));
        let t0 = Instant::now();
        let mut hs = Vec::new();
        for _ in 0..3 {
            let (f, calls, start) = (Arc::clone(&f), Arc::clone(&calls), Arc::clone(&start));
            hs.push(thread::spawn(move || {
                start.wait();
                f.run(after(Duration::from_millis(100)), || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(400));
                    Ok(7)
                })
            }));
        }
        let mut rs = Vec::new();
        for h in hs {
            rs.push(h.join().unwrap());
        }
        assert!(t0.elapsed() < Duration::from_millis(1000));
        // One leader ran the call; the followers gave up after their own 100 ms.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(rs.iter().filter(|r| matches!(r, Ok(7))).count(), 1);
        assert!(
            rs.iter()
                .filter_map(|r| r.as_ref().err())
                .all(|e| e.kind() == KmsErrorKind::Timeout)
        );
        // Not running any more: the next caller leads a fresh call.
        assert_eq!(f.run(Some(Instant::now()), || Ok(9)).unwrap(), 9);
    }

    /// Astra R3 P2-9 + P2-7: a follower of flight 1 receives flight 1's result even
    /// when flight 1 was detached and a later flight 2 finished first; a caller
    /// arriving after `discard` never joins the detached flight.
    #[test]
    fn follower_receives_exactly_its_own_flights_result() {
        let f = Arc::new(Flight::<u32>::new());
        let (go1, wait1) = mpsc::sync_channel::<()>(1);
        let (entered1, entered1_rx) = mpsc::sync_channel::<()>(1);
        let leader1 = {
            let f = Arc::clone(&f);
            thread::spawn(move || {
                f.run(None, || {
                    entered1.send(()).unwrap();
                    wait1.recv().unwrap();
                    Ok(1)
                })
            })
        };
        entered1_rx.recv().unwrap();
        // Follower of flight 1 (joins while flight 1 is current).
        let (joined_tx, joined_rx) = mpsc::sync_channel::<()>(1);
        let follower1 = {
            let f = Arc::clone(&f);
            thread::spawn(move || {
                joined_tx.send(()).unwrap();
                f.run(None, || Ok(100))
            })
        };
        joined_rx.recv().unwrap();
        // Wait (bounded) until the follower holds flight 1's slot: the slot is then
        // referenced by `current`, the leader, the follower and this probe.
        let slot = f.current.lock().unwrap().clone().unwrap();
        let t0 = Instant::now();
        while Arc::strong_count(&slot) < 4 {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "follower never joined"
            );
            thread::yield_now();
        }
        drop(slot);
        // A cache reset detaches flight 1; the next caller leads flight 2, which
        // finishes first.
        f.discard();
        assert_eq!(f.run(None, || Ok(2)).unwrap(), 2);
        go1.send(()).unwrap();
        assert_eq!(leader1.join().unwrap().unwrap(), 1);
        assert_eq!(
            follower1.join().unwrap().unwrap(),
            1,
            "a follower must receive exactly its own flight's result"
        );
    }

    #[test]
    fn caller_after_discard_starts_a_new_flight() {
        let f = Arc::new(Flight::<u32>::new());
        let (go1, wait1) = mpsc::sync_channel::<()>(1);
        let (entered1, entered1_rx) = mpsc::sync_channel::<()>(1);
        let leader1 = {
            let f = Arc::clone(&f);
            thread::spawn(move || {
                f.run(None, || {
                    entered1.send(()).unwrap();
                    wait1.recv().unwrap();
                    Ok(1)
                })
            })
        };
        entered1_rx.recv().unwrap();
        f.discard();
        // Not blocked behind the detached flight 1: leads (and returns) its own call.
        assert_eq!(
            f.run(after(Duration::from_millis(10)), || Ok(2)).unwrap(),
            2
        );
        go1.send(()).unwrap();
        assert_eq!(leader1.join().unwrap().unwrap(), 1);
    }
}
