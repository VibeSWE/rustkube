//! Property tests for [`CniAddGate`] and [`PodNetwork`] readiness wakeups:
//!
//! * `CniAddGate::epoch` bumps by exactly 1 on every open/close state flip and
//!   never bumps on idempotent calls; `wait_changed(seen)` resolves immediately
//!   iff `epoch() != seen`.
//! * `FakeNetwork::ready_epoch` is strictly monotonic across arbitrary
//!   interleavings of `set_ready`, gate flips, and replacing the attached gate
//!   (including replacing a high-epoch gate with a fresh 0-epoch gate).
//! * Under a real `Kubelet<FakeEnv>` with a 600 s `node_status_update_frequency`,
//!   arbitrary bursts and ABA flaps of `CniAddGate` always converge the
//!   published `Node` `Ready` condition to the final gate state in `< 2 s` of
//!   virtual time — proving `node_status_loop` never misses a wakeup or falls
//!   back to the 10 s periodic poll timer.
//! * Multiple concurrent waiters on `CniAddGate::wait_changed` under a
//!   multi-threaded Tokio runtime never miss a transition.

use std::sync::Arc;
use std::time::Duration;

use proptest::prelude::*;
use rk_api_core::core_v1 as v1;
use rk_kubelet::adapters::CniAddGate;
use rk_kubelet::fake::FakeNetwork;
use rk_kubelet::runtime::PodNetwork;

use crate::harness::{Harness, NODE, config, wait_until};

fn node_cond(n: &v1::Node, ty: &str) -> Option<v1::NodeCondition> {
    n.status.conditions.iter().find(|c| c.type_ == ty).cloned()
}

fn cases() -> u32 {
    std::env::var("RK_PROP_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(128)
}

fn async_cases() -> u32 {
    std::env::var("RK_PROP_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24)
}

#[derive(Clone, Copy, Debug)]
enum GateOp {
    Set(bool),
    Open,
    Close,
}

fn gate_op_strategy() -> impl Strategy<Value = GateOp> {
    prop_oneof![
        any::<bool>().prop_map(GateOp::Set),
        Just(GateOp::Open),
        Just(GateOp::Close),
    ]
}

#[derive(Clone, Copy, Debug)]
enum NetOp {
    SetReady(bool),
    FlipGate(bool),
    AttachFreshGate(bool),
    AttachPrebumpedGate(u8, bool),
}

fn net_op_strategy() -> impl Strategy<Value = NetOp> {
    prop_oneof![
        any::<bool>().prop_map(NetOp::SetReady),
        any::<bool>().prop_map(NetOp::FlipGate),
        any::<bool>().prop_map(NetOp::AttachFreshGate),
        (1u8..=8, any::<bool>()).prop_map(|(flips, end)| NetOp::AttachPrebumpedGate(flips, end)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn prop_cni_add_gate_epoch_tracks_exact_transitions(
        ops in prop::collection::vec(gate_op_strategy(), 1..64),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        rt.block_on(async move {
            let gate = CniAddGate::closed();
            let mut model_open = false;
            let mut model_epoch = 0u64;
            assert!(!gate.is_open());
            assert_eq!(gate.epoch(), 0);

            for op in ops {
                let prev_epoch = gate.epoch();
                let next = match op {
                    GateOp::Set(b) => {
                        gate.set(b);
                        b
                    }
                    GateOp::Open => {
                        gate.open();
                        true
                    }
                    GateOp::Close => {
                        gate.close();
                        false
                    }
                };
                if next != model_open {
                    model_open = next;
                    model_epoch += 1;
                }
                assert_eq!(gate.is_open(), model_open);
                assert_eq!(gate.epoch(), model_epoch);

                // If the epoch advanced, wait_changed(prev_epoch) must resolve
                // immediately without waiting.
                if model_epoch != prev_epoch {
                    tokio::time::timeout(
                        Duration::from_millis(50),
                        gate.wait_changed(prev_epoch),
                    )
                    .await
                    .expect("wait_changed must resolve immediately after transition");
                }
            }
        });
    }

    #[test]
    fn prop_fake_network_ready_epoch_is_strictly_monotonic_across_ops(
        ops in prop::collection::vec(net_op_strategy(), 1..48),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        rt.block_on(async move {
            let net = FakeNetwork::default();
            let mut gate: Option<CniAddGate> = None;
            let mut model_ready = true;
            let mut model_gate_open = true;
            let mut prev_epoch = net.ready_epoch();

            for op in ops {
                let mut expect_bump = false;
                match op {
                    NetOp::SetReady(r) => {
                        if r != model_ready {
                            model_ready = r;
                            expect_bump = true;
                        }
                        net.set_ready(r);
                    }
                    NetOp::FlipGate(open) => {
                        if let Some(g) = &gate {
                            if open != model_gate_open {
                                model_gate_open = open;
                                expect_bump = true;
                            }
                            g.set(open);
                        }
                    }
                    NetOp::AttachFreshGate(open) => {
                        let g = CniAddGate::closed();
                        g.set(open);
                        net.set_add_gate(g.clone());
                        gate = Some(g);
                        model_gate_open = open;
                        expect_bump = true;
                    }
                    NetOp::AttachPrebumpedGate(flips, end_open) => {
                        let g = CniAddGate::closed();
                        let mut cur = false;
                        for _ in 0..flips {
                            cur = !cur;
                            g.set(cur);
                        }
                        g.set(end_open);
                        net.set_add_gate(g.clone());
                        gate = Some(g);
                        model_gate_open = end_open;
                        expect_bump = true;
                    }
                }

                let cur_epoch = net.ready_epoch();
                if expect_bump {
                    assert!(
                        cur_epoch > prev_epoch,
                        "ready_epoch must strictly increase on {op:?}: prev={prev_epoch} cur={cur_epoch}"
                    );
                    tokio::time::timeout(
                        Duration::from_millis(50),
                        net.wait_ready_changed(prev_epoch),
                    )
                    .await
                    .expect("wait_ready_changed must resolve immediately after epoch bump");
                } else {
                    assert_eq!(cur_epoch, prev_epoch);
                }
                assert_eq!(net.ready().await, model_ready && model_gate_open);
                prev_epoch = cur_epoch;
            }
        });
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: async_cases(), ..ProptestConfig::default() })]

    #[test]
    fn prop_kubelet_converges_to_final_gate_state_without_poll_timer(
        // Sequence of (target_open, virtual_delay_ms) transitions, including
        // 0 ms back-to-back bursts and ABA flaps.
        steps in prop::collection::vec((any::<bool>(), prop_oneof![Just(0u64), Just(5u64), Just(25u64)]), 1..12),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("rt");
        rt.block_on(async move {
            let mut cfg = config();
            // 10-minute poll interval guarantees the periodic timer can NEVER
            // rescue a missed CniAddGate wakeup within our 2 s budget.
            cfg.node_status_update_frequency = Duration::from_secs(600);
            let h = Harness::build(cfg);
            let gate = CniAddGate::closed();
            h.net.set_add_gate(gate.clone());
            h.kubelet.start().await.expect("start");

            let ready_status = || {
                h.api
                    .get::<v1::Node>("", NODE)
                    .and_then(|n| node_cond(&n, "Ready"))
                    .map(|c| c.status)
            };
            assert_eq!(ready_status().as_deref(), Some("False"));

            let mut final_open = false;
            for (open, delay_ms) in steps {
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                gate.set(open);
                final_open = open;
            }

            let want = if final_open { "True" } else { "False" };
            let t0 = tokio::time::Instant::now();
            wait_until("node Ready converges without poll timer", Duration::from_secs(2), || {
                ready_status().as_deref() == Some(want)
            })
            .await;
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "converged via poll timer instead of gate wakeup: elapsed={:?}",
                t0.elapsed()
            );
            h.kubelet.shutdown().await;
        });
    }

    #[test]
    fn prop_concurrent_multi_waiter_never_loses_wakeup(
        waiters in 1usize..=5,
        flips in prop::collection::vec(any::<bool>(), 2..20),
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_time()
            .build()
            .expect("rt");
        rt.block_on(async move {
            let gate = CniAddGate::closed();
            // Ensure at least one actual state flip occurs so target_epoch > 0.
            let mut effective = flips;
            if !effective.iter().any(|&b| b) {
                effective.insert(0, true);
            }
            let mut target_epoch = 0u64;
            let mut final_open = false;
            for &b in &effective {
                if b != final_open {
                    final_open = b;
                    target_epoch += 1;
                }
            }
            let barrier = Arc::new(tokio::sync::Barrier::new(waiters + 1));

            let mut handles = Vec::with_capacity(waiters);
            for _ in 0..waiters {
                let g = gate.clone();
                let b = Arc::clone(&barrier);
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    loop {
                        let cur_epoch = g.epoch();
                        if cur_epoch == target_epoch {
                            return (cur_epoch, g.is_open());
                        }
                        g.wait_changed(cur_epoch).await;
                    }
                }));
            }

            barrier.wait().await;
            for open in effective {
                gate.set(open);
                tokio::task::yield_now().await;
            }
            assert_eq!(gate.epoch(), target_epoch);

            for h in handles {
                let (observed_epoch, observed_open) =
                    tokio::time::timeout(Duration::from_secs(3), h)
                        .await
                        .expect("waiter must not hang on missed wakeup")
                        .expect("join");
                assert_eq!(observed_epoch, target_epoch);
                assert_eq!(observed_open, final_open);
            }
        });
    }
}
