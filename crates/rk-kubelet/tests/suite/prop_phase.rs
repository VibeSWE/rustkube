//! W5b property test: the kubelet's pod `phase` against a reference model of
//! upstream `getPhase` (`pkg/kubelet/kubelet_pods.go`) plus the status
//! manager's `TerminatePod` rule and sticky terminal phases — the node-side
//! invariants behind upstream `test/integration/{job,podgc,evictions}`
//! (a Job / eviction / GC decision is only as good as the phase it reads):
//!
//! * a recorded `Succeeded` / `Failed` never changes again (a pod-level
//!   failure only ever yields `Failed`);
//! * `restartPolicy: Always` never reports a terminal phase for a pod that
//!   is not terminating;
//! * a terminating pod always reports a terminal phase;
//! * a container the kubelet is restarting (`restart_pending`) is running,
//!   never a final exit;
//! * otherwise: any waiting (never-started) container → `Pending`, any
//!   running one → `Running`, all exited → `Succeeded` when every exit was 0,
//!   else `Failed` under `Never` and `Running` (restart) under `OnFailure`.
//!
//! App containers only (init containers and sidecars are covered by the
//! example-based suites). `RK_PROP_CASES` raises the case count.

use proptest::prelude::*;
use rk_api_core::core_v1 as v1;
use rk_kubelet::runtime::{ContainerExit, ContainerInfo, ContainerRunState};
use rk_kubelet::status::{ContainerView, PodStatusInput, compute_phase};

#[derive(Clone, Copy, Debug)]
enum C {
    /// Never started: waiting `ContainerCreating`.
    NotStarted,
    Running,
    /// Exited with `code`; `backoff` = waiting in `CrashLoopBackOff` with
    /// this exit as `lastState`; `pending` = the kubelet is restarting it.
    Exited {
        code: i32,
        backoff: bool,
        pending: bool,
    },
}

fn c_strategy() -> impl Strategy<Value = C> {
    prop_oneof![
        1 => Just(C::NotStarted),
        2 => Just(C::Running),
        4 => (prop_oneof![Just(0), Just(1), Just(137)], any::<bool>(), prop::bool::weighted(0.2))
            .prop_map(|(code, backoff, pending)| C::Exited { code, backoff, pending }),
    ]
}

fn view(i: usize, c: C) -> ContainerView {
    let info = |state, exit: Option<i32>| ContainerInfo {
        id: format!("c{i}"),
        pod_uid: "uid".to_owned(),
        name: format!("c{i}"),
        attempt: 0,
        state,
        created_ns: 1,
        started_ns: 2,
        exit: exit.map(|code| ContainerExit {
            code,
            signal: 0,
            reason: if code == 0 { "Completed" } else { "Error" }.to_owned(),
            finished_ns: 3,
        }),
        logs_drained: None,
    };
    let mut v = ContainerView {
        name: format!("c{i}"),
        image: "img".to_owned(),
        ..ContainerView::default()
    };
    match c {
        C::NotStarted => {}
        C::Running => {
            v.current = Some(info(ContainerRunState::Running, None));
            v.started = true;
        }
        C::Exited {
            code,
            backoff,
            pending,
        } => {
            v.current = Some(info(ContainerRunState::Exited, Some(code)));
            if backoff {
                v.waiting = Some(("CrashLoopBackOff".to_owned(), String::new()));
            }
            v.restart_pending = pending;
        }
    }
    v
}

/// Reference phase (see the module docs), including the always-on
/// `ContainerRestartRules` semantics (`ContainerShouldRestart`).
fn reference(policy: &str, prior: &str, cs: &[C], terminating: bool, failed: bool) -> &'static str {
    if failed {
        return "Failed";
    }
    match prior {
        "Succeeded" => return "Succeeded",
        "Failed" => return "Failed",
        _ => {}
    }
    let restartable = |code: i32| match policy {
        "Never" => false,
        "OnFailure" => code != 0,
        _ => true,
    };
    let mut waiting = 0u32;
    let mut running = 0u32;
    let mut stopped = 0u32;
    let mut stopped_not_restartable = 0u32;
    let mut succeeded = 0u32;
    for c in cs {
        match c {
            C::NotStarted => waiting += 1,
            C::Running => running += 1,
            C::Exited {
                code,
                backoff,
                pending,
            } => {
                if *pending && !terminating {
                    running += 1;
                } else if *backoff {
                    // Waiting (CrashLoopBackOff) with lastState.terminated.
                    stopped += 1;
                    if !restartable(*code) {
                        stopped_not_restartable += 1;
                    }
                } else {
                    stopped += 1;
                    if *code == 0 {
                        succeeded += 1;
                    }
                    if !restartable(*code) {
                        stopped_not_restartable += 1;
                    }
                }
            }
        }
    }
    let phase = if waiting > 0 {
        "Pending"
    } else if running > 0 {
        "Running"
    } else if stopped > 0 {
        if terminating {
            if stopped == succeeded {
                "Succeeded"
            } else {
                "Failed"
            }
        } else if stopped != stopped_not_restartable {
            "Running"
        } else if stopped == succeeded {
            "Succeeded"
        } else {
            "Failed"
        }
    } else {
        "Pending"
    };
    if terminating && phase != "Succeeded" && phase != "Failed" {
        return "Failed";
    }
    phase
}

fn cases() -> u32 {
    std::env::var("RK_PROP_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn prop_w5b_pod_phase_matches_get_phase_and_terminal_phases_stick(
        policy in prop_oneof![Just(""), Just("Always"), Just("OnFailure"), Just("Never")],
        prior in prop_oneof![Just(""), Just("Pending"), Just("Running"), Just("Succeeded"), Just("Failed")],
        cs in prop::collection::vec(c_strategy(), 1..4),
        terminating in prop::bool::weighted(0.25),
        failed in prop::bool::weighted(0.1),
    ) {
        let mut pod = v1::Pod::default();
        policy.clone_into(&mut pod.spec.restart_policy);
        prior.clone_into(&mut pod.status.phase);
        pod.spec.containers = Some(
            (0..cs.len())
                .map(|i| v1::Container { name: format!("c{i}"), image: "img".to_owned(), ..v1::Container::default() })
                .collect(),
        );
        let input = PodStatusInput {
            app: cs.iter().enumerate().map(|(i, c)| view(i, *c)).collect(),
            sandbox_ready: true,
            terminating,
            failed: failed.then(|| ("DeadlineExceeded".to_owned(), "deadline".to_owned())),
            ..PodStatusInput::default()
        };
        let effective = if policy.is_empty() { "Always" } else { policy };
        let got = compute_phase(&pod, &input);
        let want = reference(effective, prior, &cs, terminating, failed);
        prop_assert_eq!(got, want, "policy={:?} prior={:?} cs={:?} terminating={} failed={}",
            policy, prior, cs, terminating, failed);
        if effective == "Always" && !terminating && !failed && prior != "Succeeded" && prior != "Failed" {
            prop_assert!(got != "Succeeded" && got != "Failed");
        }
        if terminating {
            prop_assert!(got == "Succeeded" || got == "Failed");
        }
    }
}
