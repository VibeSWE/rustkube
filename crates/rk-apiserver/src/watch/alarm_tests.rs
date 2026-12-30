use super::*;
use std::sync::atomic::AtomicUsize;

struct OrderWaker {
    id: usize,
    log: Arc<(Mutex<Vec<usize>>, Condvar)>,
    count: Arc<AtomicUsize>,
}

impl std::task::Wake for OrderWaker {
    fn wake(self: Arc<Self>) {
        let (lock, cv) = &*self.log;
        let mut v = lock.lock().unwrap();
        v.push(self.id);
        self.count.fetch_add(1, Ordering::SeqCst);
        cv.notify_all();
    }
}

/// Concurrent `ThreadAlarm` handles share a single global timer hub/thread,
/// wake in deadline order, and cancel cleanly when dropped.
#[test]
fn shared_thread_alarm_multiplexes_concurrent_waiters_and_cancels_on_drop() {
    let a_late = ThreadAlarm::spawn().unwrap();
    let a_early = ThreadAlarm::spawn().unwrap();
    let a_cancelled = ThreadAlarm::spawn().unwrap();
    assert!(Arc::ptr_eq(a_late.hub, a_early.hub));
    assert!(Arc::ptr_eq(a_early.hub, a_cancelled.hub));

    let log = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
    let count = Arc::new(AtomicUsize::new(0));
    let mk = |id| {
        Waker::from(Arc::new(OrderWaker {
            id,
            log: Arc::clone(&log),
            count: Arc::clone(&count),
        }))
    };
    let now = Instant::now();
    // Arm later timer first, then earlier timer (must preempt sleep), plus a
    // cancelled timer that must never fire.
    a_late.arm(now + Duration::from_millis(80), &mk(2));
    a_cancelled.arm(now + Duration::from_millis(20), &mk(99));
    drop(a_cancelled);
    a_early.arm(now + Duration::from_millis(30), &mk(1));

    let (lock, cv) = &*log;
    let g = lock.lock().unwrap();
    let (g, timeout) = cv
        .wait_timeout_while(g, Duration::from_secs(3), |v| v.len() < 2)
        .unwrap();
    assert!(!timeout.timed_out(), "alarms did not fire in time: {g:?}");
    assert_eq!(
        *g,
        vec![1, 2],
        "alarms must fire in deadline order without cancelled id"
    );
}
