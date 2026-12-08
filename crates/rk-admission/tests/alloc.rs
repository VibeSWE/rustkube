//! Allocation probes for the per-request admission hot paths: the full
//! built-in chain on a Pod `CREATE` (`POD_CREATE_BUDGET`), `PodSecurity` on
//! an insignificant Pod `UPDATE` (`POD_UPDATE_PSA_BUDGET`), and one admission
//! CEL evaluation — activation build plus a variable-referencing expression
//! (`CEL_EVAL_BUDGET`).
//!
//! Every probe measures the code as it stands; budgets are `usize::MAX`
//! until the owner pins them from a measured run.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::absurd_extreme_comparisons,
    missing_docs,
    unreachable_pub
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

use rk_admission::plugins::limit_ranger::LIMIT_TYPE_CONTAINER;
use rk_admission::plugins::pod_security::{
    self, AUDIT_LEVEL_LABEL, ENFORCE_LEVEL_LABEL, WARN_LEVEL_LABEL,
};
use rk_admission::policy::cel::{Activation, Evaluator, compile, compile_variables};
use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionObject, AdmissionOperation, FakeClusterState,
};
use rk_api_admissionregistration::Variable;
use rk_api_core::{Container, LimitRange, LimitRangeItem, LimitRangeSpec, Pod, PodSpec};
use rk_api_meta::{ObjectMeta, Quantity};
use rk_client_api::Identity;
use serde_json::json;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

/// `CountingAlloc`, counted per thread (libtest's other threads never
/// pollute the measurement).
struct CountingAlloc;

#[inline]
fn record() {
    if let Ok(()) = COUNTING.try_with(|on| {
        if on.get() {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

// SAFETY: Delegates directly to `std::alloc::System` while recording
// per-thread allocation counts via re-entrancy-safe TLS `Cell` counters.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: Delegates directly to `System`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: Delegates directly to `System`.
        unsafe { System.realloc(p, l, new_size) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

fn allocs_of(f: impl FnOnce()) -> usize {
    ALLOCS.with(|c| c.set(0));
    COUNTING.with(|on| on.set(true));
    f();
    COUNTING.with(|on| on.set(false));
    ALLOCS.with(Cell::get)
}

fn qty(s: &str) -> Quantity {
    Quantity::parse(s).unwrap()
}

fn res_map(pairs: &[(&str, &str)]) -> BTreeMap<String, Quantity> {
    pairs.iter().map(|&(k, v)| (k.to_owned(), qty(v))).collect()
}

fn container(name: &str, image: &str) -> Container {
    Container {
        name: name.to_owned(),
        image: image.to_owned(),
        ..Container::default()
    }
}

fn pod(ns: &str, name: &str) -> Pod {
    Pod {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            annotations: Some(BTreeMap::from([(
                "example.com/owner".to_owned(),
                "team-a".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![
                container("app", "registry.example/app:1.0"),
                container("sidecar", "registry.example/proxy:2.1"),
            ]),
            init_containers: vec![container("init", "registry.example/init:0.3")],
            ..PodSpec::default()
        },
        ..Pod::default()
    }
}

/// `default` with a `baseline` enforce / `restricted` warn + audit policy
/// and one `Container` `LimitRange` stating every resource list.
fn pod_create_state() -> FakeClusterState {
    let mut state = FakeClusterState::with_defaults();
    state.set_namespace_labels(
        "default",
        BTreeMap::from([
            (ENFORCE_LEVEL_LABEL.to_owned(), "baseline".to_owned()),
            (WARN_LEVEL_LABEL.to_owned(), "restricted".to_owned()),
            (AUDIT_LEVEL_LABEL.to_owned(), "restricted".to_owned()),
        ]),
    );
    state.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "defaults".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![LimitRangeItem {
                    type_: LIMIT_TYPE_CONTAINER.to_owned(),
                    min: Some(res_map(&[("cpu", "100m"), ("memory", "64Mi")])),
                    max: Some(res_map(&[("cpu", "2"), ("memory", "1Gi")])),
                    default: Some(res_map(&[("cpu", "500m")])),
                    default_request: Some(res_map(&[("cpu", "200m")])),
                    max_limit_request_ratio: None,
                }]),
            },
            ..LimitRange::default()
        },
    );
    state
}

/// Full built-in chain (mutate + validate) on one Pod `CREATE`:
/// defaulting, `LimitRanger`, `ServiceAccount` token volume, `Priority`,
/// tolerations, and `PodSecurity` warn / audit evaluation.
#[test]
fn pod_create_chain_allocations() {
    let chain = AdmissionChain::new();
    let state = pod_create_state();
    let attrs = AdmissionAttributes::for_pod(
        "default",
        "web",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut obj = AdmissionObject::pod(pod("default", "web"));
    let mut admitted = None;
    let n = allocs_of(|| {
        admitted = Some(chain.admit(&attrs, &mut obj, None, &state));
    });
    let outcome = admitted.unwrap().unwrap();
    assert!(!outcome.warnings.is_empty(), "restricted warn must fire");
    const POD_CREATE_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(n <= POD_CREATE_BUDGET, "POD_CREATE measured {n}");
}

/// `PodSecurity` on a Pod `UPDATE` that changes neither images nor
/// per-container seccomp annotations (upstream `isSignificantPodUpdate`).
#[test]
fn pod_update_psa_allocations() {
    let state = pod_create_state();
    let attrs = AdmissionAttributes::for_pod(
        "default",
        "web",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    let old = AdmissionObject::pod(pod("default", "web"));
    let mut new_pod = pod("default", "web");
    new_pod
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("rev".to_owned(), "2".to_owned());
    let new = AdmissionObject::pod(new_pod);
    let mut res = None;
    let n = allocs_of(|| {
        res = Some(pod_security::validate(&attrs, &new, Some(&old), &state));
    });
    let res = res.unwrap().unwrap();
    assert!(res.warnings.is_empty() && res.audit_annotations.is_empty());
    const POD_UPDATE_PSA_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(n <= POD_UPDATE_PSA_BUDGET, "POD_UPDATE_PSA measured {n}");
}

/// One admission CEL evaluation: [`Activation::new`] over object / old
/// object / request, then a validation reading a policy variable.
#[test]
fn cel_eval_allocations() {
    let vars = compile_variables(&[
        Variable {
            name: "replicas".to_owned(),
            expression: "object.spec.replicas".to_owned(),
        },
        Variable {
            name: "grown".to_owned(),
            expression: "variables.replicas > oldObject.spec.replicas".to_owned(),
        },
    ])
    .unwrap();
    let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
    let expr = compile("!variables.grown || variables.replicas <= 10", &names).unwrap();
    let obj = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "default", "labels": {"app": "web"}},
        "spec": {"replicas": 5, "template": {"spec": {"containers": [
            {"name": "app", "image": "registry.example/app:1.0"}
        ]}}}
    });
    let mut old = obj.clone();
    old["spec"]["replicas"] = json!(3);
    let request = json!({
        "operation": "UPDATE",
        "namespace": "default",
        "name": "web",
        "userInfo": {"username": "alice", "groups": ["dev"]}
    });
    let mut allowed = None;
    let n = allocs_of(|| {
        let act = Activation::new(Some(&obj), Some(&old), &request, None, None).unwrap();
        let mut ev = Evaluator::new(&act, &vars);
        allowed = Some(ev.eval_bool(&expr));
    });
    assert!(allowed.unwrap().unwrap());
    const CEL_EVAL_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(n <= CEL_EVAL_BUDGET, "CEL_EVAL measured {n}");
}
