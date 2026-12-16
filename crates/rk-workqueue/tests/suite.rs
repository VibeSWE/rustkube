//! Consolidated integration test suite for `rk-workqueue`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use proptest::prelude::*;
use rk_metrics::WorkqueueMetrics;
use rk_workqueue::{
    DEFAULT_EXP_BASE_DELAY, DEFAULT_EXP_MAX_DELAY, DelayingQueue, DelayingQueueConfig,
    MAX_BUCKET_WAIT, ManualClock, QueueClock, QueueConfig, QueueInstant, QueueMetricsSink,
    RateLimiter, RateLimitingQueue, WorkQueue, WorkqueueErrorKind,
};

#[tokio::test]
async fn fifo_and_dirty_coalescing() {
    let q = WorkQueue::<&'static str>::new();
    q.add("a");
    q.add("b");
    q.add("a"); // duplicate in dirty set -> coalesced
    q.add("c");
    q.add("b"); // duplicate in dirty set -> coalesced

    assert_eq!(q.len(), 3);
    assert_eq!(q.stats().adds, 3);

    let g1 = q.get().await.expect("a");
    assert_eq!(*g1, "a");
    g1.done();

    let g2 = q.get().await.expect("b");
    assert_eq!(*g2, "b");
    g2.done();

    let g3 = q.get().await.expect("c");
    assert_eq!(*g3, "c");
    g3.done();

    assert!(q.is_empty());
    assert_eq!(q.processing_len(), 0);
}

#[tokio::test]
async fn dirty_while_processing_defers_reenqueue_until_done() {
    let q = WorkQueue::<String>::new();
    q.add("ns/pod-1".to_owned());

    let guard = q.get().await.expect("first pop");
    assert_eq!(guard.key(), "ns/pod-1");
    assert_eq!(q.len(), 0);
    assert_eq!(q.processing_len(), 1);

    // Re-add multiple times while in-flight: must NOT become visible in ready queue yet.
    for _ in 0..5 {
        q.add("ns/pod-1".to_owned());
    }
    assert_eq!(q.len(), 0);
    assert!(q.try_get().is_none());

    // Dropping/completing guard re-enqueues the key exactly once.
    guard.done();
    assert_eq!(q.len(), 1);
    assert_eq!(q.processing_len(), 0);

    let second = q.get().await.expect("re-enqueued pop");
    assert_eq!(second.key(), "ns/pod-1");
    second.done();

    assert!(q.try_get().is_none());
    assert_eq!(q.stats().adds, 2);
    assert_eq!(q.stats().gets, 2);
    assert_eq!(q.stats().dones, 2);
}

#[tokio::test]
async fn concurrent_workers_never_process_same_key_simultaneously() {
    let q = WorkQueue::<usize>::new();
    let active: Arc<Mutex<HashMap<usize, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let max_overlap = Arc::new(AtomicUsize::new(0));
    let processed = Arc::new(AtomicUsize::new(0));

    let mut workers = Vec::new();
    for _ in 0..8 {
        let q = q.clone();
        let active = Arc::clone(&active);
        let max_overlap = Arc::clone(&max_overlap);
        let processed = Arc::clone(&processed);
        workers.push(tokio::spawn(async move {
            while let Some(guard) = q.get().await {
                let k = *guard;
                {
                    let mut map = active.lock().unwrap();
                    let cnt = map.entry(k).or_insert(0);
                    *cnt += 1;
                    max_overlap.fetch_max(*cnt, Ordering::SeqCst);
                }
                tokio::task::yield_now().await;
                {
                    let mut map = active.lock().unwrap();
                    let cnt = map.get_mut(&k).expect("present");
                    *cnt -= 1;
                }
                processed.fetch_add(1, Ordering::Relaxed);
                drop(guard);
            }
        }));
    }

    // Flood 12 keys with hundreds of concurrent updates.
    for round in 0..200 {
        for key in 0..12 {
            q.add((key + round) % 12);
        }
        if round % 10 == 0 {
            tokio::task::yield_now().await;
        }
    }

    q.shut_down_with_drain().await;
    for w in workers {
        w.await.expect("worker clean exit");
    }

    assert_eq!(max_overlap.load(Ordering::SeqCst), 1);
    assert!(processed.load(Ordering::Relaxed) >= 12);
    assert_eq!(q.processing_len(), 0);
    assert!(q.is_empty());
}

#[tokio::test]
async fn queue_guard_calls_done_on_early_return_and_panic() {
    let q = WorkQueue::<&'static str>::new();
    q.add("k1");

    // Simulate a panicking worker task holding a QueueGuard while key is dirtied again.
    let q_task = q.clone();
    let handle = tokio::spawn(async move {
        let guard = q_task.get().await.expect("item");
        assert_eq!(*guard, "k1");
        q_task.add("k1"); // mark dirty while processing
        panic!("simulated reconciler panic");
    });
    assert!(handle.await.is_err(), "worker should have panicked");

    // Guard's Drop must have called done(), releasing processing and re-enqueueing k1.
    assert_eq!(q.processing_len(), 0);
    assert_eq!(q.len(), 1);
    let recovered = q.try_get().expect("k1 re-enqueued after panic");
    assert_eq!(*recovered, "k1");
    drop(recovered);
    assert_eq!(q.processing_len(), 0);
}

#[tokio::test]
async fn shutdown_vs_shutdown_with_drain_and_abort() {
    // 1. shut_down(): ignores new adds, drains already-queued items, returns None after.
    let q = WorkQueue::<u32>::new();
    q.add(1);
    q.add(2);
    q.shut_down();
    assert!(q.shutting_down());
    q.add(3); // ignored
    assert_eq!(q.len(), 2);

    assert_eq!(*q.get().await.expect("1"), 1);
    assert_eq!(*q.get().await.expect("2"), 2);
    assert!(q.get().await.is_none());

    // 2. shut_down_with_drain(): waits until in-flight item completes.
    let q2 = WorkQueue::<u32>::new();
    q2.add(10);
    let in_flight = q2.get().await.expect("10");

    let q2_drain = q2.clone();
    let drain_task = tokio::spawn(async move {
        q2_drain.shut_down_with_drain().await;
    });

    tokio::task::yield_now().await;
    assert!(!drain_task.is_finished());
    assert!(q2.shutting_down());

    in_flight.done();
    drain_task.await.expect("drain completed after done");

    // 3. Calling shut_down() unblocks a blocked shut_down_with_drain().
    let q3 = WorkQueue::<u32>::new();
    q3.add(99);
    let _stuck = q3.get().await.expect("99");

    let q3_drain = q3.clone();
    let drain_task = tokio::spawn(async move {
        q3_drain.shut_down_with_drain().await;
    });
    tokio::task::yield_now().await;
    assert!(!drain_task.is_finished());

    q3.shut_down();
    drain_task.await.expect("force shut_down unblocks drain");
}

#[tokio::test]
async fn delaying_queue_min_heap_dedup_earliest_deadline_and_capacity() {
    let clock = ManualClock::paused();
    let cfg = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(2);
    let q = DelayingQueue::<&'static str>::with_config(cfg).expect("valid config");

    // Zero delay bypasses heap and lands in ready queue immediately.
    q.add_after("immediate", Duration::ZERO);
    assert_eq!(q.delayed_len(), 0);
    assert_eq!(*q.try_get().expect("immediate"), "immediate");

    // Schedule "a" at +10s, then earlier at +3s -> must fire at +3s.
    q.try_add_after("a", Duration::from_secs(10))
        .expect("a 10s");
    q.try_add_after("a", Duration::from_secs(3)).expect("a 3s");
    // Scheduling "a" later at +8s must NOT push back its +3s deadline.
    q.try_add_after("a", Duration::from_secs(8)).expect("a 8s");

    // Schedule "b" at +5s -> fills capacity (2).
    q.try_add_after("b", Duration::from_secs(5)).expect("b 5s");
    assert_eq!(q.delayed_len(), 2);

    // Updating an existing key when at capacity still succeeds.
    q.try_add_after("b", Duration::from_secs(4)).expect("b 4s");

    // Third distinct key rejected by bounded capacity.
    let err = q
        .try_add_after("c", Duration::from_secs(1))
        .expect_err("capacity full");
    assert_eq!(err.kind(), WorkqueueErrorKind::CapacityExceeded);
    assert_eq!(q.stats().dropped_delayed, 1);

    // Advance 2s -> nothing ready yet.
    clock.advance(Duration::from_secs(2));
    tokio::task::yield_now().await;
    assert!(q.try_get().is_none());

    // Advance +1s (total 3s) -> "a" becomes ready!
    clock.advance(Duration::from_secs(1));
    let item_a = tokio::time::timeout(Duration::from_secs(1), q.get())
        .await
        .expect("no hang")
        .expect("a");
    assert_eq!(*item_a, "a");
    item_a.done();

    // Advance +1s (total 4s) -> "b" becomes ready!
    clock.advance(Duration::from_secs(1));
    let item_b = tokio::time::timeout(Duration::from_secs(1), q.get())
        .await
        .expect("no hang")
        .expect("b");
    assert_eq!(*item_b, "b");
    item_b.done();

    assert_eq!(q.delayed_len(), 0);
    q.shut_down();
}

#[tokio::test]
async fn rate_limiters_and_rate_limiting_queue() {
    // Exponential limiter: exact doubling and overflow clamping.
    let exp =
        RateLimiter::<&'static str>::exponential(DEFAULT_EXP_BASE_DELAY, DEFAULT_EXP_MAX_DELAY)
            .expect("exp");
    assert_eq!(exp.when(&"k"), Duration::from_millis(5));
    assert_eq!(exp.when(&"k"), Duration::from_millis(10));
    assert_eq!(exp.when(&"k"), Duration::from_millis(20));
    assert_eq!(exp.num_requeues(&"k"), 3);
    for _ in 0..80 {
        assert!(exp.when(&"k") <= DEFAULT_EXP_MAX_DELAY);
    }
    assert_eq!(exp.when(&"k"), DEFAULT_EXP_MAX_DELAY);
    exp.forget(&"k");
    assert_eq!(exp.num_requeues(&"k"), 0);
    assert_eq!(exp.when(&"k"), Duration::from_millis(5));

    // Token bucket limiter with deterministic ManualClock.
    let clock = ManualClock::paused();
    let bucket = RateLimiter::<&'static str>::bucket_with_clock(
        10.0,
        2,
        QueueClock::Manual(Arc::clone(&clock)),
    )
    .expect("bucket");
    assert_eq!(bucket.when(&"x"), Duration::ZERO);
    assert_eq!(bucket.when(&"x"), Duration::ZERO);
    let d1 = bucket.when(&"x");
    let d2 = bucket.when(&"x");
    assert_eq!(d1, Duration::from_millis(100));
    assert_eq!(d2, Duration::from_millis(200));
    // Refill after 1s -> burst restored.
    clock.advance(Duration::from_secs(1));
    assert_eq!(bucket.when(&"x"), Duration::ZERO);

    // Fast/slow + WithMaxWait.
    let fs = RateLimiter::fast_slow(Duration::from_millis(5), Duration::from_secs(10), 2)
        .with_max_wait(Duration::from_secs(2));
    assert_eq!(fs.when(&"m"), Duration::from_millis(5));
    assert_eq!(fs.when(&"m"), Duration::from_millis(5));
    assert_eq!(fs.when(&"m"), Duration::from_secs(2));

    // RateLimitingQueue with default controller limiter on ManualClock.
    let qclock = ManualClock::paused();
    let limiter =
        RateLimiter::default_controller_with_clock(QueueClock::Manual(Arc::clone(&qclock)));
    let cfg = DelayingQueueConfig::new()
        .with_name("replicaset")
        .with_clock(QueueClock::Manual(Arc::clone(&qclock)));
    let rlq = RateLimitingQueue::with_config(limiter, cfg).expect("rlq");

    rlq.add_rate_limited("default/rs-1");
    assert_eq!(rlq.num_requeues(&"default/rs-1"), 1);
    assert_eq!(rlq.delayed_len(), 1);

    qclock.advance(Duration::from_millis(5));
    let g = tokio::time::timeout(Duration::from_secs(1), rlq.get())
        .await
        .expect("woke")
        .expect("item");
    assert_eq!(*g, "default/rs-1");
    g.done();

    rlq.add_rate_limited("default/rs-1");
    assert_eq!(rlq.num_requeues(&"default/rs-1"), 2);
    qclock.advance(Duration::from_millis(5));
    tokio::task::yield_now().await;
    assert!(rlq.try_get().is_none(), "second retry needs 10ms total");
    qclock.advance(Duration::from_millis(5));
    let g2 = tokio::time::timeout(Duration::from_secs(1), rlq.get())
        .await
        .expect("woke 2")
        .expect("item 2");
    rlq.forget(g2.key());
    assert_eq!(rlq.num_requeues(g2.key()), 0);
    g2.done();
    rlq.shut_down();
}

#[tokio::test]
async fn metrics_sink_updates_rk_metrics_registry() {
    let clock = ManualClock::paused();
    let registry = Arc::new(WorkqueueMetrics::new());
    let sink = QueueMetricsSink::with_registry(Arc::clone(&registry), "deployment");
    let cfg = DelayingQueueConfig::new()
        .with_name("deployment")
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_metrics(sink);
    let q = DelayingQueue::<&'static str>::with_config(cfg).expect("queue");

    q.add("default/web");
    clock.advance(Duration::from_millis(25));
    let guard = q.get().await.expect("item");
    clock.advance(Duration::from_millis(75));
    guard.done();

    q.add_after("default/web", Duration::from_millis(10));
    clock.advance(Duration::from_millis(10));
    let _g2 = tokio::time::timeout(Duration::from_secs(1), q.get())
        .await
        .expect("woke")
        .expect("retried");

    // Verify metric values directly and ensure valid Prometheus exposition via MetricsEncoder.
    let handle = registry
        .register_queue("deployment")
        .expect("existing series");
    assert_eq!(registry.adds_total.get_by_id(handle.adds).unwrap().get(), 2);
    assert_eq!(
        registry
            .retries_total
            .get_by_id(handle.retries)
            .unwrap()
            .get(),
        1
    );
    assert_eq!(registry.depth.get_by_id(handle.depth).unwrap().get(), 0);
    assert_eq!(
        registry
            .queue_duration_seconds
            .get_by_id(handle.queue_duration)
            .unwrap()
            .snapshot()
            .count,
        2
    );
    assert_eq!(
        registry
            .work_duration_seconds
            .get_by_id(handle.work_duration)
            .unwrap()
            .snapshot()
            .count,
        1
    );

    q.shut_down();
}

#[derive(Clone, Debug)]
enum Op {
    Add(u8),
    TryGet,
    Done(u8),
}

fn op_strategy() -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(
        prop_oneof![
            (0u8..6).prop_map(Op::Add),
            Just(Op::TryGet),
            (0u8..6).prop_map(Op::Done),
        ],
        1..120,
    )
}

proptest! {
    #[test]
    fn model_matches_upstream_dirty_processing_invariants(ops in op_strategy()) {
        let q = WorkQueue::<u8>::with_config(QueueConfig::new()).expect("queue");
        // Same ops on heap-allocated `String` keys with metrics enabled, so the
        // owned-key moves (dirty -> processing -> ready deque) and the
        // `queued_at`/`started_at` paths are checked against the same model.
        let registry = Arc::new(WorkqueueMetrics::new());
        let sink = QueueMetricsSink::with_registry(Arc::clone(&registry), "model");
        let qs = WorkQueue::<String>::with_config(QueueConfig::new().with_metrics(sink))
            .expect("string queue");
        let mut held_strings: HashMap<u8, rk_workqueue::QueueGuard<String>> = HashMap::new();
        let mut model_queue: std::collections::VecDeque<u8> = std::collections::VecDeque::new();
        let mut model_dirty: HashSet<u8> = HashSet::new();
        let mut model_processing: HashSet<u8> = HashSet::new();
        let mut held_guards: HashMap<u8, rk_workqueue::QueueGuard<u8>> = HashMap::new();

        for op in ops {
            match op {
                Op::Add(k) => {
                    q.add(k);
                    qs.add(k.to_string());
                    if !model_dirty.contains(&k) {
                        model_dirty.insert(k);
                        if !model_processing.contains(&k) {
                            model_queue.push_back(k);
                        }
                    }
                }
                Op::TryGet => {
                    let got = q.try_get();
                    let got_string = qs.try_get();
                    let expected = model_queue.pop_front();
                    prop_assert_eq!(
                        got_string.as_ref().map(|g| g.key().clone()),
                        expected.as_ref().map(ToString::to_string)
                    );
                    if let (Some(g), Some(exp)) = (got_string, expected) {
                        held_strings.insert(exp, g);
                    }
                    match (got, expected) {
                        (Some(guard), Some(exp)) => {
                            prop_assert_eq!(*guard, exp);
                            model_dirty.remove(&exp);
                            prop_assert!(model_processing.insert(exp));
                            held_guards.insert(exp, guard);
                        }
                        (None, None) => {}
                        (g, e) => prop_assert!(false, "mismatch: got={g:?} expected={e:?}"),
                    }
                }
                Op::Done(k) => {
                    if let Some(guard) = held_strings.remove(&k) {
                        guard.done();
                    }
                    if let Some(guard) = held_guards.remove(&k) {
                        guard.done();
                        prop_assert!(model_processing.remove(&k));
                        if model_dirty.contains(&k) {
                            model_queue.push_back(k);
                        }
                    }
                }
            }

            prop_assert_eq!(q.len(), model_queue.len());
            prop_assert_eq!(q.processing_len(), model_processing.len());
            prop_assert_eq!(qs.len(), model_queue.len());
            prop_assert_eq!(qs.processing_len(), model_processing.len());
            prop_assert_eq!(qs.stats(), q.stats());
        }

        // Dropping remaining guards releases all processing keys cleanly.
        held_guards.clear();
        held_strings.clear();
        prop_assert_eq!(q.processing_len(), 0);
        prop_assert_eq!(qs.processing_len(), 0);
        prop_assert_eq!(qs.stats(), q.stats());
    }
}

#[tokio::test]
async fn shut_down_and_discard_clears_ready_backlog_immediately() {
    let q = WorkQueue::<u32>::new();
    for k in 1..=5 {
        q.add(k);
    }
    let in_flight = q.get().await.expect("item 1");
    assert_eq!(q.len(), 4);

    let q_drain = q.clone();
    let drain_task = tokio::spawn(async move { q_drain.shut_down_with_drain().await });
    tokio::task::yield_now().await;
    assert!(!drain_task.is_finished());

    // Immediate abort discards remaining 4 ready keys and unblocks drain.
    q.shut_down_and_discard();
    assert_eq!(q.len(), 0);
    assert!(q.get().await.is_none());
    drain_task
        .await
        .expect("shut_down_and_discard unblocks drain");

    // Re-adding during processing was cleared too; dropping guard must not re-enqueue.
    in_flight.done();
    assert_eq!(q.len(), 0);
    assert_eq!(q.processing_len(), 0);
}

#[tokio::test]
async fn rate_limiting_queue_capacity_exceeded_does_not_increment_failure_counter() {
    let clock = ManualClock::paused();
    let limiter = RateLimiter::<&'static str>::exponential(
        Duration::from_millis(10),
        Duration::from_secs(10),
    )
    .expect("exp");
    let cfg = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(1);
    let q = RateLimitingQueue::with_config(limiter, cfg).expect("rlq");

    // Fill the single delayed slot with "a".
    q.try_add_rate_limited("a").expect("a accepted");
    assert_eq!(q.num_requeues(&"a"), 1);
    assert_eq!(q.delayed_len(), 1);
    let retries_before = q.stats().retries;

    // "b" hits max_delayed capacity -> MUST fail without incrementing num_requeues or retries!
    let err = q.try_add_rate_limited("b").expect_err("capacity full");
    assert_eq!(err.kind(), WorkqueueErrorKind::CapacityExceeded);
    assert_eq!(q.num_requeues(&"b"), 0);
    assert_eq!(q.stats().retries, retries_before);
    assert_eq!(q.stats().dropped_delayed, 1);

    // fresh_clone resets shutdown + rate-limiter state cleanly.
    q.shut_down_and_discard();
    assert!(q.shutting_down());
    let fresh = q.fresh_clone();
    assert!(!fresh.shutting_down());
    assert_eq!(fresh.num_requeues(&"a"), 0);
    fresh.add("fresh-key");
    assert_eq!(*fresh.get().await.expect("fresh item"), "fresh-key");
    fresh.shut_down_and_discard();
}

#[test]
fn delaying_queue_pre_runtime_add_after_starts_driver_inside_tokio_get() {
    // Construct DelayingQueue and enqueue delayed item BEFORE any Tokio runtime exists.
    let clock = ManualClock::paused();
    let cfg = DelayingQueueConfig::new().with_clock(QueueClock::Manual(Arc::clone(&clock)));
    let q = DelayingQueue::<&'static str>::with_config(cfg).expect("delaying queue");
    q.try_add_after("pre-runtime-key", Duration::from_secs(5))
        .expect("queued outside runtime");
    assert_eq!(q.delayed_len(), 1);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async move {
        let q_get = q.clone();
        let getter = tokio::spawn(async move { q_get.get().await.map(|g| *g) });

        // Let get() spawn the delay driver and park on the manual clock.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        clock.advance(Duration::from_secs(5));

        let got = tokio::time::timeout(Duration::from_secs(1), getter)
            .await
            .expect("driver must wake and deliver pre-runtime item")
            .expect("join ok");
        assert_eq!(got, Some("pre-runtime-key"));
        q.shut_down();
    });
}

#[tokio::test]
async fn bucket_rate_limiter_clamps_extreme_wait_and_clock_overflow_stays_in_future() {
    // Tiny positive QPS must clamp to MAX_BUCKET_WAIT instead of overflowing to Duration::MAX.
    let clock = ManualClock::paused();
    let bucket = RateLimiter::<&'static str>::bucket_with_clock(
        1e-300,
        1,
        QueueClock::Manual(Arc::clone(&clock)),
    )
    .expect("tiny qps valid");
    assert_eq!(bucket.when(&"k"), Duration::ZERO);
    let wait = bucket.when(&"k");
    assert_eq!(wait, MAX_BUCKET_WAIT);
    assert!(wait < Duration::MAX);

    // QueueInstant::Tokio saturating_add(Duration::MAX) must stay strictly in the future,
    // never collapsing back to `now`.
    let now = QueueClock::Tokio.now();
    let future_inst = now.saturating_add(Duration::MAX);
    assert!(
        future_inst > now,
        "saturating_add(Duration::MAX) must not collapse to immediate deadline"
    );
    assert!(matches!(future_inst, QueueInstant::Tokio(_)));

    // Concurrent BucketRateLimiter::when() calls across threads never panic or underflow.
    let shared_bucket = Arc::new(RateLimiter::<u32>::bucket(100.0, 10).expect("concurrent bucket"));
    let mut handles = Vec::new();
    for t in 0..8u32 {
        let b = Arc::clone(&shared_bucket);
        handles.push(tokio::spawn(async move {
            for i in 0..50u32 {
                let d = b.when(&(t * 100 + i));
                assert!(d <= MAX_BUCKET_WAIT);
            }
        }));
    }
    for h in handles {
        h.await.expect("bucket task ok");
    }
}

#[tokio::test]
async fn shut_down_and_discard_is_terminal_for_concurrent_and_subsequent_drains() {
    use core::future::Future;
    use core::task::{Context, Poll};

    let q = WorkQueue::<&'static str>::new();
    q.add("in-flight");
    let guard = q.get().await.expect("pop in-flight");
    assert_eq!(q.processing_len(), 1);

    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);

    // Start drain A while guard is held -> must park Pending.
    let mut drain_a = Box::pin(q.shut_down_with_drain());
    assert!(
        matches!(drain_a.as_mut().poll(&mut cx), Poll::Pending),
        "drain A must wait while guard is held"
    );

    // Trigger terminal shut_down_and_discard().
    q.shut_down_and_discard();

    // Start drain B BEFORE drain A polls again -> drain B MUST NOT re-enable
    // drain mode and MUST complete immediately while guard is still held!
    let mut drain_b = Box::pin(q.shut_down_with_drain());
    assert!(
        matches!(drain_b.as_mut().poll(&mut cx), Poll::Ready(())),
        "drain B after shut_down_and_discard must complete immediately"
    );

    // Now poll drain A -> MUST ALSO complete immediately while guard is still held!
    assert!(
        matches!(drain_a.as_mut().poll(&mut cx), Poll::Ready(())),
        "drain A must complete immediately even after subsequent drain B"
    );

    drop(guard);
}

#[tokio::test]
async fn zero_delay_rate_limited_add_bypasses_full_delay_heap_while_nonzero_preserves_limiter() {
    let clock = ManualClock::paused();

    // 1. Bucket limiter with available burst tokens returns Duration::ZERO and
    //    MUST bypass a full delay heap into the ready queue immediately.
    let cfg = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(1);
    let bucket_q = RateLimitingQueue::<&'static str>::with_config(
        RateLimiter::bucket_with_clock(10.0, 2, QueueClock::Manual(Arc::clone(&clock)))
            .expect("bucket"),
        cfg,
    )
    .expect("bucket_q");

    bucket_q
        .try_add_after("occupying-slot", Duration::from_secs(60))
        .expect("fill delay slot");
    assert_eq!(bucket_q.delayed_len(), 1);

    bucket_q
        .try_add_rate_limited("fast-1")
        .expect("zero-delay bucket item must bypass full delay heap");
    bucket_q
        .try_add_rate_limited("fast-2")
        .expect("second burst token must also bypass full delay heap");
    assert_eq!(bucket_q.len(), 2);
    assert_eq!(bucket_q.delayed_len(), 1);

    // Burst is now exhausted -> next rate-limited add requires non-zero wait and
    // MUST fail with CapacityExceeded while leaving the ready queue unchanged.
    let err = bucket_q
        .try_add_rate_limited("throttled")
        .expect_err("non-zero delay on full heap must return CapacityExceeded");
    assert_eq!(err.kind(), WorkqueueErrorKind::CapacityExceeded);
    assert_eq!(bucket_q.len(), 2);

    // After 100ms refill (1 token at 10 qps), a zero-delay add succeeds again,
    // proving the rejected call did not drive token debt negative.
    clock.advance(Duration::from_millis(100));
    bucket_q
        .try_add_rate_limited("refilled-fast")
        .expect("rejected call must not have leaked bucket tokens");
    assert_eq!(bucket_q.len(), 3);
    bucket_q.shut_down();

    // 2. Composite MaxOf(Exponential(5ms..10s), Bucket(10, 10)) rejected by full
    //    heap must NOT inflate per-item failure count.
    let cfg2 = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(1);
    let exp_q = RateLimitingQueue::<&'static str>::with_config(
        RateLimiter::default_controller_with_clock(QueueClock::Manual(Arc::clone(&clock))),
        cfg2,
    )
    .expect("exp_q");
    exp_q
        .try_add_after("slot-holder", Duration::from_secs(60))
        .expect("fill delay slot");
    let err2 = exp_q
        .try_add_rate_limited("exp-key")
        .expect_err("non-zero exponential delay on full heap must fail");
    assert_eq!(err2.kind(), WorkqueueErrorKind::CapacityExceeded);
    assert_eq!(
        exp_q.num_requeues(&"exp-key"),
        0,
        "rejected non-zero rate-limited add must not inflate failure count"
    );
    exp_q.shut_down();
}

#[test]
fn queue_instant_saturating_add_is_strictly_monotonic_across_overflow() {
    let now = QueueClock::Tokio.now();
    let durations = [
        Duration::ZERO,
        Duration::from_secs(1),
        Duration::from_secs(365 * 86_400),
        Duration::from_secs(100 * 365 * 86_400),
        Duration::from_secs(200 * 365 * 86_400),
        Duration::from_secs(1_000 * 365 * 86_400),
        Duration::from_secs(u64::MAX / 2),
        Duration::MAX,
    ];
    let results: Vec<QueueInstant> = durations.iter().map(|&d| now.saturating_add(d)).collect();
    for pair in results.windows(2) {
        assert!(
            pair[0] <= pair[1],
            "QueueInstant::saturating_add must be monotonic: {:?} > {:?}",
            pair[0],
            pair[1]
        );
    }
    assert!(
        now.saturating_add(Duration::from_secs(200 * 365 * 86_400))
            <= now.saturating_add(Duration::MAX),
        "200y must never exceed Duration::MAX saturation"
    );
}

#[tokio::test]
async fn tokio_clock_sleep_until_duration_max_and_delaying_queue_never_panic() {
    // 1. Directly sleeping until `now.saturating_add(Duration::MAX)` must NOT
    //    overflow Tokio's internal `+999_999 ns` timer rounding and must cancel cleanly.
    let clock = QueueClock::Tokio;
    let far_deadline = clock.now().saturating_add(Duration::MAX);
    let timed_out =
        tokio::time::timeout(Duration::from_millis(20), clock.sleep_until(far_deadline)).await;
    assert!(
        timed_out.is_err(),
        "sleep_until(now + Duration::MAX) must stay parked until cancelled, never panic or fire immediately"
    );

    // 2. Enqueueing a `Duration::MAX` delayed item into a real Tokio DelayingQueue
    //    must NOT crash the background delay driver; shorter items added afterwards
    //    must still fire and deliver cleanly.
    let q = DelayingQueue::<&'static str>::new();
    q.try_add_after("forever", Duration::MAX)
        .expect("Duration::MAX delayed item accepted");
    tokio::time::sleep(Duration::from_millis(10)).await;
    q.try_add_after("soon", Duration::from_millis(15))
        .expect("shorter delayed item accepted");

    let item = tokio::time::timeout(Duration::from_secs(1), q.get())
        .await
        .expect("delay driver must remain alive after Duration::MAX entry")
        .expect("item delivered");
    assert_eq!(*item, "soon");
    q.shut_down_and_discard();
}

#[tokio::test]
async fn wait_for_delay_capacity_wakes_immediately_on_underlying_workqueue_shut_down() {
    let clock = ManualClock::paused();
    let cfg = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(1);
    let q = DelayingQueue::<&'static str>::with_config(cfg).expect("delaying queue");

    q.try_add_after("slot-holder", Duration::from_secs(60))
        .expect("fill delay heap");
    assert_eq!(q.delayed_len(), 1);

    let q_wait = q.clone();
    let waiter = tokio::spawn(async move {
        q_wait.wait_for_delay_capacity().await;
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !waiter.is_finished(),
        "waiter must remain parked while delay heap is full"
    );

    // Shut down via the public underlying `WorkQueue` handle directly.
    q.workqueue().shut_down();

    tokio::time::timeout(Duration::from_millis(500), waiter)
        .await
        .expect("wait_for_delay_capacity must unblock immediately on workqueue().shut_down()")
        .expect("waiter join ok");
}

#[tokio::test]
async fn bucket_sub_nanosecond_rounding_to_zero_matches_on_full_delay_heap() {
    let clock = ManualClock::paused();
    let qps = 4e9_f64; // 1 token debt = 0.25ns -> rounds to Duration::ZERO!
    let cfg = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(1);
    let q = RateLimitingQueue::<&'static str>::with_config(
        RateLimiter::bucket_with_clock(qps, 1, QueueClock::Manual(Arc::clone(&clock)))
            .expect("bucket"),
        cfg,
    )
    .expect("rlq");

    // Fill the sole delay slot.
    q.try_add_after("slot-holder", Duration::from_secs(60))
        .expect("fill delay slot");
    assert_eq!(q.delayed_len(), 1);

    // 1st call consumes burst=1 (remaining=0.0 -> 0ns).
    q.try_add_rate_limited("burst-0")
        .expect("initial burst token must bypass full delay heap");

    // 2nd call goes to remaining=-1.0 -> 0.25ns wait, which `Duration::try_from_secs_f64`
    // rounds to `Duration::ZERO`. Both `when()` and `try_when_zero()` MUST agree and
    // accept it straight into the ready queue even though the delay heap is full!
    let probe = RateLimiter::<&'static str>::bucket_with_clock(
        qps,
        1,
        QueueClock::Manual(Arc::clone(&clock)),
    )
    .expect("probe");
    assert_eq!(probe.when(&"p1"), Duration::ZERO);
    assert_eq!(
        probe.when(&"p2"),
        Duration::ZERO,
        "sanity: 0.25ns reservation rounds to Duration::ZERO"
    );

    q.try_add_rate_limited("rounded-zero")
        .expect("0.25ns reservation rounding to Duration::ZERO must bypass full delay heap");
    assert_eq!(q.len(), 2);

    // Push past sub-nanosecond rounding until effective delay becomes >= 1ns -> must
    // reject with CapacityExceeded once the delay heap is full.
    let mut rejected = false;
    for i in 0..8usize {
        let key = match i {
            0 => "k0",
            1 => "k1",
            2 => "k2",
            3 => "k3",
            4 => "k4",
            5 => "k5",
            6 => "k6",
            _ => "k7",
        };
        if let Err(err) = q.try_add_rate_limited(key) {
            assert_eq!(err.kind(), WorkqueueErrorKind::CapacityExceeded);
            rejected = true;
            break;
        }
    }
    assert!(
        rejected,
        "once rounded wait becomes non-zero, full delay heap must return CapacityExceeded"
    );
    q.shut_down_and_discard();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_of_rate_limiter_concurrent_forget_never_resurrects_failure_history() {
    let clock = ManualClock::paused();
    let limiter = RateLimiter::max_of(vec![
        RateLimiter::exponential(Duration::ZERO, Duration::ZERO).expect("zero exp"),
        RateLimiter::bucket_with_clock(10.0, 1, QueueClock::Manual(Arc::clone(&clock)))
            .expect("bucket"),
    ]);
    let cfg = DelayingQueueConfig::new()
        .with_clock(QueueClock::Manual(Arc::clone(&clock)))
        .with_max_delayed(1);
    let q = RateLimitingQueue::<&'static str>::with_config(limiter, cfg).expect("rlq");

    // Occupy the sole delay slot permanently so every `try_add_rate_limited` hits the
    // `try_when_zero` rollback path whenever the bucket token is unavailable.
    q.try_add_after("slot-holder", Duration::from_secs(3_600))
        .expect("fill delay slot");

    for _round in 0..150usize {
        // Seed 5 consecutive failures for "target" by advancing clock 100ms per token.
        q.forget(&"target");
        for _ in 0..5 {
            clock.advance(Duration::from_millis(100));
            q.try_add_rate_limited("target").expect("seed failure");
            while q.try_get().is_some() {}
        }
        assert_eq!(q.num_requeues(&"target"), 5);

        // Refill exactly 1 bucket token, then race:
        //   - Task A: try_add_rate_limited("target")
        //   - Task B: try_add_rate_limited("competitor") (steals the 1 token!)
        //   - Task C: forget("target")
        // In every valid atomic serialization:
        //   - forget after A  => num_requeues("target") == 0
        //   - forget before A => num_requeues("target") is 0 (if A lost token) or 1 (if A won)
        // Resurrected history (>= 2, e.g. rolling back to 5 after forget) is impossible!
        clock.advance(Duration::from_millis(100));
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let qa = q.clone();
        let qb = q.clone();
        let qc = q.clone();
        let ba = Arc::clone(&barrier);
        let bb = Arc::clone(&barrier);
        let bc = Arc::clone(&barrier);

        let ta = tokio::spawn(async move {
            ba.wait().await;
            let _res = qa.try_add_rate_limited("target");
        });
        let tb = tokio::spawn(async move {
            bb.wait().await;
            let _res = qb.try_add_rate_limited("competitor");
        });
        let tc = tokio::spawn(async move {
            bc.wait().await;
            qc.forget(&"target");
        });
        ta.await.expect("ta ok");
        tb.await.expect("tb ok");
        tc.await.expect("tc ok");
        while q.try_get().is_some() {}

        let after = q.num_requeues(&"target");
        assert!(
            after <= 1,
            "concurrent forget must never be undone by try_when_zero rollback (num_requeues={after})"
        );
    }

    q.shut_down_and_discard();
}

#[test]
fn delaying_queue_restarts_driver_on_new_runtime_after_previous_runtime_dropped() {
    let q = DelayingQueue::<&'static str>::new();

    // Runtime A: enqueue a delayed item so the driver spawns on Runtime A, then
    // drop Runtime A completely before the item fires.
    let rt_a = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt_a");
    rt_a.block_on(async {
        q.try_add_after("across-runtimes", Duration::from_millis(30))
            .expect("enqueue on rt_a");
        tokio::task::yield_now().await;
    });
    drop(rt_a);

    // Runtime B: driver_started must have been reset by the drop guard when rt_a
    // shut down, so Runtime B spawns a fresh driver and delivers the delayed item.
    let rt_b = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt_b");
    rt_b.block_on(async {
        let guard = tokio::time::timeout(Duration::from_secs(1), q.get())
            .await
            .expect("fresh driver on rt_b must fire delayed item")
            .expect("item delivered");
        assert_eq!(*guard, "across-runtimes");
        q.shut_down_and_discard();
    });
}

#[test]
fn get_waiter_on_runtime_b_restarts_driver_immediately_when_runtime_a_drops() {
    let q = DelayingQueue::<&'static str>::new();

    // 1. Runtime A enqueues a delayed key so Runtime A owns the delay driver.
    let rt_a = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt_a");
    rt_a.block_on(async {
        q.try_add_after("handover-get-key", Duration::from_millis(80))
            .expect("enqueue delayed on rt_a");
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    });

    // 2. While Runtime A is STILL ALIVE, start `q.get()` on Runtime B and wait
    //    until Runtime B is parked inside `q.get()`.
    let (parked_tx, parked_rx) = std::sync::mpsc::sync_channel(1);
    let q_b = q.clone();
    let thread_b = std::thread::spawn(move || {
        let rt_b = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt_b");
        rt_b.block_on(async move {
            let getter = tokio::spawn({
                let q = q_b.clone();
                async move { q.get().await }
            });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                !getter.is_finished(),
                "Runtime B getter must be parked waiting while Runtime A is still alive"
            );
            parked_tx.send(()).expect("signal parked");

            let guard = tokio::time::timeout(Duration::from_secs(2), getter)
                .await
                .expect("Runtime B must wake on DriverExitGuard::drop, restart driver, and deliver delayed key")
                .expect("getter join ok")
                .expect("item delivered");
            assert_eq!(*guard, "handover-get-key");
            drop(guard);
        });
    });

    // 3. Once Runtime B is parked inside `q.get()`, drop Runtime A with NO further
    //    queue calls! Runtime B MUST automatically restart the driver and receive the key.
    parked_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("Runtime B parked");
    drop(rt_a);

    thread_b.join().expect("Runtime B thread completed cleanly");
    q.shut_down_and_discard();
}

#[test]
fn capacity_waiter_on_runtime_b_restarts_driver_immediately_when_runtime_a_drops() {
    let cfg = DelayingQueueConfig::new().with_max_delayed(1);
    let q = DelayingQueue::<&'static str>::with_config(cfg).expect("delaying queue");

    // 1. Runtime A fills the sole delay slot so Runtime A owns the delay driver.
    let rt_a = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt_a");
    rt_a.block_on(async {
        q.try_add_after("sole-slot-key", Duration::from_millis(80))
            .expect("fill delay heap on rt_a");
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(q.delayed_len(), 1);

    // 2. While Runtime A is STILL ALIVE, start `q.wait_for_delay_capacity()` on
    //    Runtime B and wait until Runtime B is parked inside it.
    let (parked_tx, parked_rx) = std::sync::mpsc::sync_channel(1);
    let q_b = q.clone();
    let thread_b = std::thread::spawn(move || {
        let rt_b = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt_b");
        rt_b.block_on(async move {
            let waiter = tokio::spawn({
                let q = q_b.clone();
                async move { q.wait_for_delay_capacity().await }
            });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                !waiter.is_finished(),
                "Runtime B capacity waiter must be parked while Runtime A holds the sole slot"
            );
            parked_tx.send(()).expect("signal parked");

            tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .expect("Runtime B capacity waiter must wake on DriverExitGuard::drop, restart driver, and observe freed slot")
                .expect("waiter join ok");
            assert_eq!(q_b.delayed_len(), 0);
            assert_eq!(q_b.len(), 1);
            let item = q_b.try_get().expect("sole-slot-key moved to ready queue");
            assert_eq!(*item, "sole-slot-key");
        });
    });

    // 3. Once Runtime B is parked in `wait_for_delay_capacity()`, drop Runtime A
    //    with NO further queue calls!
    parked_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("Runtime B parked");
    drop(rt_a);

    thread_b.join().expect("Runtime B thread completed cleanly");
    q.shut_down_and_discard();
}

/// Reference copy of `compute_exponential_delay` + `duration_from_nanos_sat`
/// as they were when the per-item limiters still cloned the key on every
/// `when` (`entry(item.clone()).or_insert(0)`).
fn ref_exponential_delay(base_delay: Duration, max_delay: Duration, exp: u32) -> Duration {
    if base_delay.is_zero() || max_delay.is_zero() {
        return Duration::ZERO;
    }
    let base_nanos = base_delay.as_nanos();
    let max_nanos = max_delay.as_nanos();
    if exp >= 64 {
        return max_delay;
    }
    let factor = 1u128 << exp;
    let scaled = base_nanos.saturating_mul(factor).min(max_nanos);
    let secs = scaled / 1_000_000_000;
    let sub_nanos = u32::try_from(scaled % 1_000_000_000).unwrap_or(0);
    match u64::try_from(secs) {
        Ok(s) => Duration::new(s, sub_nanos),
        Err(_) => Duration::MAX,
    }
}

/// Old `ItemExponentialFailureRateLimiter` failure bookkeeping, verbatim.
struct RefExponential {
    base_delay: Duration,
    max_delay: Duration,
    failures: HashMap<String, u32>,
}

impl RefExponential {
    fn when(&mut self, item: &str) -> Duration {
        let exp = {
            let entry = self.failures.entry(item.to_owned()).or_insert(0);
            let current = *entry;
            *entry = current.saturating_add(1);
            current
        };
        ref_exponential_delay(self.base_delay, self.max_delay, exp)
    }

    fn num_requeues(&self, item: &str) -> usize {
        usize::try_from(self.failures.get(item).copied().unwrap_or(0)).unwrap_or(usize::MAX)
    }
}

/// Old `ItemFastSlowRateLimiter` failure bookkeeping, verbatim.
struct RefFastSlow {
    fast_delay: Duration,
    slow_delay: Duration,
    max_fast_attempts: u32,
    failures: HashMap<String, u32>,
}

impl RefFastSlow {
    fn when(&mut self, item: &str) -> Duration {
        let count = {
            let entry = self.failures.entry(item.to_owned()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        if count <= self.max_fast_attempts {
            self.fast_delay
        } else {
            self.slow_delay
        }
    }

    fn num_requeues(&self, item: &str) -> usize {
        usize::try_from(self.failures.get(item).copied().unwrap_or(0)).unwrap_or(usize::MAX)
    }
}

#[derive(Clone, Debug)]
enum LimiterOp {
    When(u8),
    Forget(u8),
    NumRequeues(u8),
}

fn limiter_op_strategy() -> impl Strategy<Value = Vec<LimiterOp>> {
    prop::collection::vec(
        prop_oneof![
            6 => (0u8..4).prop_map(LimiterOp::When),
            1 => (0u8..4).prop_map(LimiterOp::Forget),
            2 => (0u8..4).prop_map(LimiterOp::NumRequeues),
        ],
        1..300,
    )
}

proptest! {
    /// `when` / `forget` / `num_requeues` on `Exponential`, `FastSlow` and
    /// `MaxOf(Exponential, WithMaxWait(FastSlow))` return exactly the
    /// durations and counts of the pre-change reference implementation.
    #[test]
    fn per_item_limiters_match_reference_implementation(
        ops in limiter_op_strategy(),
        base_ns in 0u64..20_000_000,
        extra_ns in 0u64..2_000_000_000_000,
        fast_ns in 0u64..10_000_000,
        slow_ns in 0u64..10_000_000_000,
        max_fast_attempts in 0u32..6,
        cap_ns in 0u64..5_000_000_000,
    ) {
        let base_delay = Duration::from_nanos(base_ns);
        let max_delay = Duration::from_nanos(base_ns.saturating_add(extra_ns));
        let fast_delay = Duration::from_nanos(fast_ns);
        let slow_delay = Duration::from_nanos(slow_ns);
        let cap = Duration::from_nanos(cap_ns);

        let exp = RateLimiter::<String>::exponential(base_delay, max_delay).expect("exp");
        let fast_slow = RateLimiter::<String>::fast_slow(fast_delay, slow_delay, max_fast_attempts);
        let combo = RateLimiter::<String>::max_of(vec![
            RateLimiter::exponential(base_delay, max_delay).expect("combo exp"),
            RateLimiter::fast_slow(fast_delay, slow_delay, max_fast_attempts).with_max_wait(cap),
        ]);

        let new_exp = || RefExponential { base_delay, max_delay, failures: HashMap::new() };
        let new_fast_slow = || RefFastSlow {
            fast_delay,
            slow_delay,
            max_fast_attempts,
            failures: HashMap::new(),
        };
        let mut ref_exp = new_exp();
        let mut ref_fast_slow = new_fast_slow();
        let mut ref_combo_exp = new_exp();
        let mut ref_combo_fast_slow = new_fast_slow();

        for op in ops {
            match op {
                LimiterOp::When(k) => {
                    let key = format!("default/obj-{k}");
                    prop_assert_eq!(exp.when(&key), ref_exp.when(&key));
                    prop_assert_eq!(fast_slow.when(&key), ref_fast_slow.when(&key));
                    let want = ref_combo_exp
                        .when(&key)
                        .max(ref_combo_fast_slow.when(&key).min(cap));
                    prop_assert_eq!(combo.when(&key), want);
                }
                LimiterOp::Forget(k) => {
                    let key = format!("default/obj-{k}");
                    exp.forget(&key);
                    fast_slow.forget(&key);
                    combo.forget(&key);
                    ref_exp.failures.remove(&key);
                    ref_fast_slow.failures.remove(&key);
                    ref_combo_exp.failures.remove(&key);
                    ref_combo_fast_slow.failures.remove(&key);
                }
                LimiterOp::NumRequeues(k) => {
                    let key = format!("default/obj-{k}");
                    prop_assert_eq!(exp.num_requeues(&key), ref_exp.num_requeues(&key));
                    prop_assert_eq!(
                        fast_slow.num_requeues(&key),
                        ref_fast_slow.num_requeues(&key)
                    );
                    let want = ref_combo_exp
                        .num_requeues(&key)
                        .max(ref_combo_fast_slow.num_requeues(&key));
                    prop_assert_eq!(combo.num_requeues(&key), want);
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
enum FullHeapOp {
    AddRateLimited(u8),
    Forget(u8),
    NumRequeues(u8),
    Pop,
}

fn full_heap_op_strategy() -> impl Strategy<Value = Vec<FullHeapOp>> {
    prop::collection::vec(
        prop_oneof![
            6 => (0u8..4).prop_map(FullHeapOp::AddRateLimited),
            1 => (0u8..4).prop_map(FullHeapOp::Forget),
            2 => (0u8..4).prop_map(FullHeapOp::NumRequeues),
            3 => Just(FullHeapOp::Pop),
        ],
        1..200,
    )
}

proptest! {
    /// Zero-delay bypass of a full delay heap (`try_when_zero` /
    /// `commit_any_with_undo` -> `record_one_with_prev` and
    /// `ItemFastSlowRateLimiter::try_when_zero`) matches the pre-change
    /// semantics: admit iff every child's next delay is zero, then bump every
    /// per-item child's count by one; otherwise reject with
    /// `CapacityExceeded` and leave every count untouched.
    #[test]
    fn full_heap_zero_delay_bypass_matches_reference_counts(
        ops in full_heap_op_strategy(),
        exp_zero in any::<bool>(),
        fast_zero in any::<bool>(),
        slow_zero in any::<bool>(),
        max_fast_attempts in 0u32..4,
    ) {
        let (exp_base, exp_max) = if exp_zero {
            (Duration::ZERO, Duration::ZERO)
        } else {
            (Duration::from_millis(1), Duration::from_secs(1))
        };
        let fast = if fast_zero { Duration::ZERO } else { Duration::from_millis(3) };
        let slow = if slow_zero { Duration::ZERO } else { Duration::from_secs(7) };
        let limiter = RateLimiter::<String>::max_of(vec![
            RateLimiter::exponential(exp_base, exp_max).expect("exp"),
            RateLimiter::fast_slow(fast, slow, max_fast_attempts),
            RateLimiter::fast_slow(Duration::from_secs(1), Duration::from_secs(2), 1)
                .with_max_wait(Duration::ZERO),
        ]);
        let clock = ManualClock::paused();
        let cfg = DelayingQueueConfig::new()
            .with_clock(QueueClock::Manual(Arc::clone(&clock)))
            .with_max_delayed(1);
        let rlq = RateLimitingQueue::with_config(limiter, cfg).expect("rlq");
        rlq.try_add_after("filler".to_owned(), Duration::from_secs(3_600))
            .expect("filler");

        // Pre-change reference: one failure count per key (all three per-item
        // children move in lockstep), plus the ready deque and counters.
        let mut counts: HashMap<String, u32> = HashMap::new();
        let mut ready: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        let mut retries = 1u64;
        let mut dropped = 0u64;

        for op in ops {
            match op {
                FullHeapOp::AddRateLimited(k) => {
                    let key = format!("default/obj-{k}");
                    let c = counts.get(&key).copied().unwrap_or(0);
                    let next = c.saturating_add(1);
                    let fast_slow_zero =
                        if next <= max_fast_attempts { fast_zero } else { slow_zero };
                    let admit = exp_zero && fast_slow_zero;
                    let res = rlq.try_add_rate_limited(key.clone());
                    if admit {
                        prop_assert!(res.is_ok(), "{res:?}");
                        counts.insert(key.clone(), next);
                        retries += 1;
                        if !ready.contains(&key) {
                            ready.push_back(key);
                        }
                    } else {
                        let err = res.expect_err("rejected");
                        prop_assert_eq!(err.kind(), WorkqueueErrorKind::CapacityExceeded);
                        dropped += 1;
                    }
                }
                FullHeapOp::Forget(k) => {
                    let key = format!("default/obj-{k}");
                    rlq.forget(&key);
                    counts.remove(&key);
                }
                FullHeapOp::NumRequeues(k) => {
                    let key = format!("default/obj-{k}");
                    let want = usize::try_from(counts.get(&key).copied().unwrap_or(0))
                        .unwrap_or(usize::MAX);
                    prop_assert_eq!(rlq.num_requeues(&key), want);
                }
                FullHeapOp::Pop => {
                    let got = rlq.try_get().map(|g| g.key().clone());
                    prop_assert_eq!(got, ready.pop_front());
                }
            }
            let stats = rlq.stats();
            prop_assert_eq!(stats.retries, retries);
            prop_assert_eq!(stats.dropped_delayed, dropped);
            prop_assert_eq!(stats.delayed, 1);
            prop_assert_eq!(rlq.len(), ready.len());
        }
        for (key, &c) in &counts {
            prop_assert_eq!(
                rlq.num_requeues(key),
                usize::try_from(c).unwrap_or(usize::MAX)
            );
        }
    }
}
