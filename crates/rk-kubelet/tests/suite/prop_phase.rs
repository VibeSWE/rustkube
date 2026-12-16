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
use rk_kubelet::status::{ContainerView, PodStatusInput, compute_phase, compute_pod_status};

#[derive(Clone, Copy, Debug)]
enum C {
    /// Never started: waiting `ContainerCreating`.
    NotStarted,
    Running,
    /// Exited with `code`. The cached `backoff` can be stale. Only
    /// `pending` means the worker has selected a replacement.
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
    let running = |c: &C| match c {
        C::Running => true,
        C::Exited { pending, .. } => *pending && !terminating,
        C::NotStarted => false,
    };
    let waiting = cs.iter().any(|c| matches!(c, C::NotStarted));
    let any_running = cs.iter().any(running);
    // With no restart in flight, a cached backoff cannot change the
    // result of a completed attempt (kubelet_pods.go:2777-2800).
    let all_zero = cs
        .iter()
        .all(|c| matches!(c, C::Exited { code: 0, .. }) && !running(c));
    let phase = if waiting {
        "Pending"
    } else if any_running {
        "Running"
    } else if cs.is_empty() {
        "Pending"
    } else if terminating {
        if all_zero { "Succeeded" } else { "Failed" }
    } else if cs.iter().any(|c| match c {
        // `ContainerRestartRules` (Beta, on in v1.37): the pod is Running
        // while any stopped container is restartable after its exit.
        C::Exited { code, .. } => policy == "Always" || (policy == "OnFailure" && *code != 0),
        _ => false,
    }) {
        "Running"
    } else if all_zero {
        "Succeeded"
    } else {
        "Failed"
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
        let published = compute_pod_status(&pod, &input, std::time::UNIX_EPOCH);
        prop_assert_eq!(published.container_statuses.len(), cs.len());
        for (c, s) in cs.iter().zip(&published.container_statuses) {
            if let C::Exited { code, backoff, pending } = *c {
                let waiting = backoff && pending && !terminating;
                prop_assert_eq!(s.state.waiting.is_some(), waiting);
                let exit = if waiting { &s.last_state.terminated } else { &s.state.terminated };
                prop_assert_eq!(exit.as_ref().map(|t| t.exit_code), Some(code));
            }
        }
        if effective == "Always" && !terminating && !failed && prior != "Succeeded" && prior != "Failed" {
            prop_assert!(got != "Succeeded" && got != "Failed");
        }
        if terminating {
            prop_assert!(got == "Succeeded" || got == "Failed");
        }
    }
}
