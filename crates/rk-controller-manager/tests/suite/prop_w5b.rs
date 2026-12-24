//! W5b property tests over the controllers' pure decision kernels, checked
//! against reference models written from the upstream sources the
//! integration suites (`test/integration/{node,deployment,daemonset,job,
//! statefulset}`) exercise end to end.
//!
//! | upstream test | property |
//! | :--- | :--- |
//! | `TestTaintBasedEvictions`, `TestEvictionForNoExecuteTaintAddedByUser`, `defaulttolerationseconds/TestAdmission` | [`prop_w5b_taint_eviction_respects_toleration_seconds`]: an untolerated `NoExecute` taint evicts now; otherwise eviction waits exactly the minimum `tolerationSeconds` of the first matching tolerations (negative = 0, unset = forever), `DefaultTolerationSeconds` fills in only untolerated not-ready / unreachable taints, non-`NoExecute` taints never evict, and the decision is monotone in time |
//! | `TestDeploymentRollingUpdate`, `TestScaledRolloutDeployment` | [`prop_w5b_rollout_fenceposts_and_new_rs_scale_up_respect_max_surge`]: `maxSurge` rounds up, `maxUnavailable` rounds down, never both zero, and a new ReplicaSet scale-up never pushes the total past `replicas + maxSurge` nor the new set past `replicas` |
//! | `TestDaemonSetRollingUpdateWithTolerations` | [`prop_w5b_daemonset_surge_and_unavailable`]: both round up, `maxUnavailable` defaults to 1, never both zero |
//! | `TestJobPodsCreatedWithExponentialBackoff` | [`prop_w5b_job_backoff_doubles_from_ten_seconds_capped_at_ten_minutes`] |
//! | `TestStatefulSetStartOrdinal`, `TestDeletingPodForRollingUpdatePartition` | [`prop_w5b_statefulset_identity_and_max_unavailable`]: `<parent>-<ordinal>` round-trips, claim names are `<template>-<set>-<ordinal>`, `maxUnavailable` rounds down to at least 1 |
//!
//! Case counts are CI-bounded; `RK_PROP_CASES` raises them.

use proptest::prelude::*;
use rk_api_apps::{
    DaemonSet, Deployment, ReplicaSet, RollingUpdateDaemonSet, RollingUpdateDeployment,
    RollingUpdateStatefulSetStrategy, StatefulSet,
};
use rk_api_core::{Pod, Taint, Toleration};
use rk_api_meta::{IntOrString, Time};
use rk_controller_manager::deployment::util::{
    max_unavailable, new_rs_new_replicas, resolve_fenceposts,
};
use rk_controller_manager::workloads::common::{NO_EXECUTE, TAINT_NOT_READY, TAINT_UNREACHABLE};
use rk_controller_manager::workloads::daemonset::surge_and_unavailable;
use rk_controller_manager::workloads::job::failure_backoff;
use rk_controller_manager::workloads::nodelifecycle::{
    Eviction, TolerationBound, eviction_for, toleration_bound,
};
use rk_controller_manager::workloads::statefulset::{claim_name, parent_and_ordinal};

fn cases(default: u32) -> u32 {
    std::env::var("RK_PROP_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------
// Taint-based eviction
// ---------------------------------------------------------------------------

const KEYS: [&str; 4] = ["k1", "k2", TAINT_NOT_READY, TAINT_UNREACHABLE];
const EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", NO_EXECUTE];

fn taint_strategy() -> impl Strategy<Value = Taint> {
    (0usize..4, 0usize..2, 0usize..3).prop_map(|(k, v, e)| Taint {
        key: KEYS[k].to_owned(),
        value: ["a", "b"][v].to_owned(),
        effect: EFFECTS[e].to_owned(),
        ..Taint::default()
    })
}

fn toleration_strategy() -> impl Strategy<Value = Toleration> {
    (
        0usize..5,
        any::<bool>(),
        0usize..2,
        0usize..4,
        // Non-positive seconds (evict now; negative clamps to 0) get a
        // quarter of the draws so the clamp is exercised every run.
        prop::option::of(prop_oneof![1 => -5i64..=0, 3 => 1i64..400]),
    )
        .prop_map(|(k, exists, v, e, secs)| {
            let key = if k == 4 { "" } else { KEYS[k] };
            let exists = exists || key.is_empty();
            Toleration {
                key: key.to_owned(),
                operator: if exists { "Exists" } else { "Equal" }.to_owned(),
                value: if exists { "" } else { ["a", "b"][v] }.to_owned(),
                effect: if e == 3 { "" } else { EFFECTS[e] }.to_owned(),
                toleration_seconds: secs,
            }
        })
}

/// Upstream `Toleration.ToleratesTaint`.
fn tolerates(t: &Toleration, taint: &Taint) -> bool {
    (t.effect.is_empty() || t.effect == taint.effect)
        && (t.key.is_empty() || t.key == taint.key)
        && match t.operator.as_str() {
            "Exists" => true,
            "" | "Equal" => t.value == taint.value,
            _ => false,
        }
}

/// Reference: `DefaultTolerationSeconds` admission + upstream
/// `GetMatchingTolerations` (first match per taint) + `getMinTolerationTime`.
fn reference_bound(
    pod_tols: &[Toleration],
    taints: &[Taint],
    default: Option<i64>,
) -> TolerationBound {
    let mut tols = pod_tols.to_vec();
    if let Some(secs) = default {
        for key in [TAINT_NOT_READY, TAINT_UNREACHABLE] {
            let probe = Taint {
                key: key.to_owned(),
                effect: NO_EXECUTE.to_owned(),
                ..Taint::default()
            };
            if !pod_tols.iter().any(|t| tolerates(t, &probe)) {
                tols.push(Toleration {
                    key: key.to_owned(),
                    operator: "Exists".to_owned(),
                    effect: NO_EXECUTE.to_owned(),
                    toleration_seconds: Some(secs),
                    ..Toleration::default()
                });
            }
        }
    }
    let mut min: Option<i64> = None;
    let mut any = false;
    for taint in taints.iter().filter(|t| t.effect == NO_EXECUTE) {
        any = true;
        let Some(t) = tols.iter().find(|t| tolerates(t, taint)) else {
            return TolerationBound::Untolerated;
        };
        if let Some(s) = t.toleration_seconds {
            min = Some(min.map_or(s.max(0), |m| m.min(s.max(0))));
        }
    }
    match (any, min) {
        (false, _) | (true, None) => TolerationBound::Forever,
        (true, Some(s)) => TolerationBound::Seconds(s),
    }
}

fn check_taint_eviction(
    tols: Vec<Toleration>,
    taints: &[Taint],
    default: Option<i64>,
    start: i64,
    dt: (i64, i64),
) -> Result<(), TestCaseError> {
    let mut pod = Pod::default();
    pod.spec.tolerations = tols;
    let bound = toleration_bound(&pod, taints, default);
    prop_assert_eq!(
        bound,
        reference_bound(&pod.spec.tolerations, taints, default)
    );
    // Non-NoExecute taints never matter.
    let no_exec: Vec<Taint> = taints
        .iter()
        .filter(|t| t.effect == NO_EXECUTE)
        .cloned()
        .collect();
    prop_assert_eq!(toleration_bound(&pod, &no_exec, default), bound);
    let t0 = Time::from_unix_seconds(start);
    let (a, b) = (dt.0.min(dt.1), dt.0.max(dt.1));
    let at = |d: i64| {
        eviction_for(
            &pod,
            taints,
            default,
            t0,
            Time::from_unix_seconds(start + d),
        )
    };
    let (early, late) = (at(a), at(b));
    match bound {
        TolerationBound::Forever => prop_assert_eq!(early, Eviction::Never),
        TolerationBound::Untolerated => prop_assert_eq!(early, Eviction::Now),
        TolerationBound::Seconds(s) => {
            let want = if s == 0 || s <= a {
                Eviction::Now
            } else {
                Eviction::At(Time::from_unix_seconds(start + s))
            };
            prop_assert_eq!(early, want);
        }
    }
    // Monotone in time: once due, a pod stays due.
    if early == Eviction::Now {
        prop_assert_eq!(late, Eviction::Now);
    }
    if let Eviction::At(due) = early {
        prop_assert!(due > Time::from_unix_seconds(start + a));
        if Time::from_unix_seconds(start + b) >= due {
            prop_assert_eq!(late, Eviction::Now);
        } else {
            prop_assert_eq!(late, Eviction::At(due));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rollout fenceposts
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Fence {
    Int(i32),
    Pct(i32),
}

impl Fence {
    fn value(&self) -> IntOrString {
        match self {
            Self::Int(n) => IntOrString::from(*n),
            Self::Pct(p) => IntOrString::from(format!("{p}%")),
        }
    }

    fn scaled(&self, total: i32, round_up: bool) -> i32 {
        match self {
            Self::Int(n) => *n,
            Self::Pct(p) if round_up => (p * total + 99) / 100,
            Self::Pct(p) => p * total / 100,
        }
    }
}

fn fence_strategy() -> impl Strategy<Value = Fence> {
    prop_oneof![
        (0i32..6).prop_map(Fence::Int),
        (0i32..=20).prop_map(|p| Fence::Pct(p * 5)),
    ]
}

fn rs(replicas: i32) -> ReplicaSet {
    let mut r = ReplicaSet::default();
    r.spec.replicas = Some(replicas);
    r
}

fn check_deployment_fences(
    replicas: i32,
    surge: &Fence,
    unavailable: &Fence,
    new_spec: i32,
    old_specs: &[i32],
) -> Result<(), TestCaseError> {
    let mut d = Deployment::default();
    d.spec.replicas = Some(replicas);
    d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment {
        max_surge: Some(surge.value()),
        max_unavailable: Some(unavailable.value()),
    }));
    let (s, u) = resolve_fenceposts(&d);
    let (ws, mut wu) = (
        surge.scaled(replicas, true),
        unavailable.scaled(replicas, false),
    );
    if ws == 0 && wu == 0 {
        wu = 1;
    }
    prop_assert_eq!((s, u), (ws, wu));
    prop_assert!(s > 0 || u > 0);
    prop_assert!(max_unavailable(&d) <= replicas);
    let new_rs = rs(new_spec);
    let olds: Vec<ReplicaSet> = old_specs.iter().map(|&n| rs(n)).collect();
    let mut all: Vec<&ReplicaSet> = olds.iter().collect();
    all.push(&new_rs);
    let current: i32 = old_specs.iter().sum::<i32>() + new_spec;
    let next = new_rs_new_replicas(&d, &all, &new_rs);
    if new_spec <= replicas {
        prop_assert!(
            next >= new_spec,
            "the new ReplicaSet never shrinks: {next} < {new_spec}"
        );
        prop_assert!(
            next <= replicas,
            "new ReplicaSet {next} > replicas {replicas}"
        );
        if current <= replicas + s {
            prop_assert!(
                current - new_spec + next <= replicas + s,
                "total {} > replicas {replicas} + maxSurge {s}",
                current - new_spec + next
            );
        } else {
            prop_assert_eq!(
                next,
                new_spec,
                "scaled up while already over the surge bound"
            );
        }
    }
    Ok(())
}

fn check_daemonset_fences(
    desired: i32,
    surge: Option<&Fence>,
    unavailable: Option<&Fence>,
) -> Result<(), TestCaseError> {
    let mut ds = DaemonSet::default();
    ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
        max_surge: surge.map(Fence::value),
        max_unavailable: unavailable.map(Fence::value),
    }));
    let (s, u) = surge_and_unavailable(&ds, desired);
    let ws = surge.map_or(0, |f| f.scaled(desired, true));
    let wu = unavailable.map_or(1, |f| f.scaled(desired, true));
    let want = if ws == 0 && wu == 0 { (0, 1) } else { (ws, wu) };
    prop_assert_eq!((s, u), want);
    Ok(())
}

// ---------------------------------------------------------------------------
// StatefulSet identity
// ---------------------------------------------------------------------------

fn check_statefulset(
    parent: &str,
    ordinal: i32,
    replicas: i32,
    partition: i32,
    mu: Option<&Fence>,
) -> Result<(), TestCaseError> {
    let name = format!("{parent}-{ordinal}");
    prop_assert_eq!(parent_and_ordinal(&name), Some((parent, ordinal)));
    prop_assert_eq!(
        claim_name("data", parent, ordinal),
        format!("data-{parent}-{ordinal}")
    );
    let mut set = StatefulSet::default();
    if let Some(f) = mu {
        set.spec.update_strategy.rolling_update =
            Some(Box::new(RollingUpdateStatefulSetStrategy {
                partition: Some(partition),
                max_unavailable: Some(f.value()),
            }));
    }
    let got = rk_controller_manager::workloads::statefulset::max_unavailable(&set, replicas);
    // v1.38: a percentage counts only the ordinals an update may touch.
    let range = (replicas - partition).max(0);
    let want = mu.map_or(1, |f| f.scaled(range, false)).max(1);
    prop_assert_eq!(got, usize::try_from(want).unwrap());
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(256), ..ProptestConfig::default() })]

    #[test]
    fn prop_w5b_taint_eviction_respects_toleration_seconds(
        tols in prop::collection::vec(toleration_strategy(), 0..4),
        taints in prop::collection::vec(taint_strategy(), 0..4),
        default in prop::option::of(0i64..400),
        start in 1_000_000i64..2_000_000,
        dt in (0i64..500, 0i64..500),
    ) {
        check_taint_eviction(tols, &taints, default, start, dt)?;
    }

    #[test]
    fn prop_w5b_rollout_fenceposts_and_new_rs_scale_up_respect_max_surge(
        replicas in 0i32..40,
        surge in fence_strategy(),
        unavailable in fence_strategy(),
        new_spec in 0i32..45,
        old_specs in prop::collection::vec(0i32..20, 0..4),
    ) {
        check_deployment_fences(replicas, &surge, &unavailable, new_spec, &old_specs)?;
    }

    #[test]
    fn prop_w5b_daemonset_surge_and_unavailable(
        desired in 0i32..60,
        surge in prop::option::of(fence_strategy()),
        unavailable in prop::option::of(fence_strategy()),
    ) {
        check_daemonset_fences(desired, surge.as_ref(), unavailable.as_ref())?;
    }

    #[test]
    fn prop_w5b_job_backoff_doubles_from_ten_seconds_capped_at_ten_minutes(failures in 0u32..64) {
        let got = failure_backoff(failures);
        let want = if failures == 0 {
            0
        } else {
            10u64.saturating_mul(1u64 << (failures - 1).min(40)).min(600)
        };
        prop_assert_eq!(got.as_secs(), want);
        prop_assert!(failure_backoff(failures + 1) >= got);
    }

    #[test]
    fn prop_w5b_statefulset_identity_and_max_unavailable(
        parent in "[a-z]([a-z0-9-]{0,20}[a-z0-9])?",
        ordinal in 0i32..1_000_000,
        replicas in 0i32..50,
        partition in 0i32..60,
        mu in prop::option::of(fence_strategy()),
    ) {
        check_statefulset(&parent, ordinal, replicas, partition, mu.as_ref())?;
    }
}
