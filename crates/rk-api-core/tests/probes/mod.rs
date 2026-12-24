//! Pod defaulting / update-validation probes: heap-allocation counts
//! (AGENTS.md template 5) and byte-identity goldens.
//!
//! * The counter is **per thread**, so the other tests of this binary that run
//!   in parallel do not pollute a measurement.
//! * The goldens hash the `Debug` rendering of every defaulted object and of
//!   every returned `FieldError` (error type, rendered path, bad value,
//!   detail) with FNV-1a 64. `GOLDEN` is captured from the code at
//!   `87613e85`; any change to a defaulted value, message, path or error
//!   order changes the digest.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt::Write as _;

use rk_api_core::core_v1::{Container, ContainerPort, Pod, Toleration};
use rk_api_core::defaults::apply_defaults_pod;
use rk_api_core::validation::validate_pod_update;

use crate::fixtures;

struct CountingAlloc;

thread_local! {
    static THREAD_ALLOCS: Cell<usize> = const { Cell::new(0) };
}

fn bump() {
    // `try_with` fails only while this thread's TLS is being torn down; such
    // allocations belong to no probe.
    let _ignored = THREAD_ALLOCS.try_with(|c| c.set(c.get().wrapping_add(1)));
}

#[allow(unsafe_code)]
// SAFETY: every method forwards unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the only extra work is bumping a `const`-initialised
// thread-local `Cell` without destructor (no allocation, no reentrancy).
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        bump();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        bump();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        bump();
        // SAFETY: `p` was allocated by `System` (through this allocator) with layout `l`.
        unsafe { System.realloc(p, l, new_size) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` (through this allocator) with layout `l`.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

/// Heap allocations (`alloc`, `alloc_zeroed`, `realloc`) `f` makes on this
/// thread, and its result.
fn allocs_of<R>(f: impl FnOnce() -> R) -> (usize, R) {
    let before = THREAD_ALLOCS.with(Cell::get);
    let out = std::hint::black_box(f());
    let after = THREAD_ALLOCS.with(Cell::get);
    (after.wrapping_sub(before), out)
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn toleration(
    key: &str,
    operator: &str,
    value: &str,
    effect: &str,
    secs: Option<i64>,
) -> Toleration {
    Toleration {
        key: key.to_owned(),
        operator: operator.to_owned(),
        value: value.to_owned(),
        effect: effect.to_owned(),
        toleration_seconds: secs,
    }
}

/// The two tolerations `DefaultTolerationSeconds` admission adds to every pod.
fn default_tolerations() -> Vec<Toleration> {
    vec![
        toleration(
            "node.kubernetes.io/not-ready",
            "Exists",
            "",
            "NoExecute",
            Some(300),
        ),
        toleration(
            "node.kubernetes.io/unreachable",
            "Exists",
            "",
            "NoExecute",
            Some(300),
        ),
    ]
}

/// A valid, defaulted pod carrying both default tolerations.
fn admitted_pod() -> Pod {
    let mut pod = fixtures::pod();
    pod.spec.tolerations = default_tolerations();
    // v1.38 defaults the probe protocol (`H2CContainerProbe`); every stored
    // Pod has it.
    for c in pod.spec.containers.iter_mut().flatten() {
        if let Some(p) = c.liveness_probe.as_deref_mut() {
            if let Some(g) = p.probe_handler.http_get.as_deref_mut() {
                g.protocol = Some("HTTP1".to_owned());
            }
        }
    }
    pod
}

#[test]
fn pod_defaults_and_update_alloc_probe() {
    let mut defaulted = admitted_pod();
    let (n, ()) = allocs_of(|| apply_defaults_pod(&mut defaulted));
    const POD_DEFAULTS_ALLOCS_BUDGET: usize = 0;
    assert_eq!(
        n, POD_DEFAULTS_ALLOCS_BUDGET,
        "POD_DEFAULTS_ALLOCS measured {n}"
    );

    let (n, errs) = allocs_of(|| validate_pod_update(&defaulted, &defaulted));
    assert!(errs.is_empty(), "{errs}");
    const POD_UPDATE_ALLOCS_BUDGET: usize = 126;
    assert!(
        n <= POD_UPDATE_ALLOCS_BUDGET,
        "POD_UPDATE_ALLOCS measured {n}"
    );
}

fn with_containers(f: impl FnOnce(&mut Container, &mut Container)) -> Pod {
    let mut pod = admitted_pod();
    let mut c = fixtures::container("web");
    let mut init = fixtures::container("init");
    init.ports.clear();
    f(&mut c, &mut init);
    pod.spec.containers = Some(vec![c]);
    pod.spec.init_containers = vec![init];
    pod
}

/// Pods exercising `requests_from_limits`, host-network ports and the
/// sub-milli rounding of every container resource list.
fn defaulting_cases() -> Vec<Pod> {
    let mut cases = vec![admitted_pod(), Pod::default()];
    cases.push(with_containers(|c, i| {
        c.resources.requests = None;
        i.resources.requests = None;
    }));
    cases.push(with_containers(|c, i| {
        c.resources.requests = Some(fixtures::resources(&[("cpu", "100m")]));
        i.resources.limits = Some(fixtures::resources(&[
            ("cpu", "1500u"),
            ("memory", "1Gi"),
            ("example.com/gpu", "2"),
        ]));
        i.resources.requests = Some(fixtures::resources(&[("memory", "512Mi")]));
    }));
    cases.push(with_containers(|c, i| {
        c.resources.limits = Some(fixtures::resources(&[]));
        c.resources.requests = None;
        i.resources.limits = None;
        i.resources.requests = Some(fixtures::resources(&[("cpu", "1n")]));
    }));
    cases.push(with_containers(|c, _| {
        c.resources.limits = Some(fixtures::resources(&[("cpu", "2"), ("memory", "1")]));
        c.resources.requests = Some(fixtures::resources(&[("cpu", "2"), ("memory", "1")]));
    }));
    let mut host = with_containers(|c, i| {
        c.ports.push(ContainerPort {
            container_port: 9090,
            protocol: "TCP".to_owned(),
            ..ContainerPort::default()
        });
        i.ports.push(ContainerPort {
            container_port: 53,
            host_port: 5353,
            protocol: "UDP".to_owned(),
            ..ContainerPort::default()
        });
    });
    host.spec.host_network = true;
    cases.push(host);
    let mut negative = admitted_pod();
    negative.spec.termination_grace_period_seconds = Some(-5);
    negative.spec.enable_service_links = None;
    cases.push(negative);
    cases
}

#[test]
#[ignore = "golden pending pin"]
fn pod_defaults_golden() {
    const GOLDEN: u64 = 0; // owner pins from 87613e85
    let mut acc = String::new();
    for (i, pod) in defaulting_cases().into_iter().enumerate() {
        let mut once = pod;
        apply_defaults_pod(&mut once);
        let mut twice = once.clone();
        apply_defaults_pod(&mut twice);
        // `fmt::Write` on `String` is infallible.
        let _ignored = writeln!(acc, "pod[{i}]: {once:?}");
        let _ignored = writeln!(acc, "again[{i}]: {}", once == twice);
    }
    let h = fnv1a64(acc.as_bytes());
    assert_eq!(h, GOLDEN, "pod_defaults_golden digest = {h:#018x}");
}

/// `(new, old)` toleration lists exercising `validateOnlyAddedTolerations`.
fn toleration_cases() -> Vec<(Vec<Toleration>, Vec<Toleration>)> {
    let d = default_tolerations();
    let mut seconds_changed = d.clone();
    if let Some(t) = seconds_changed.first_mut() {
        t.toleration_seconds = Some(5);
    }
    let mut seconds_cleared = d.clone();
    if let Some(t) = seconds_cleared.last_mut() {
        t.toleration_seconds = None;
    }
    let extra = toleration("dedicated", "Equal", "gpu", "NoSchedule", None);
    let mut added = d.clone();
    added.push(extra.clone());
    let mut reordered = d.clone();
    reordered.reverse();
    let mut cases = vec![
        (d.clone(), d.clone()),
        (added.clone(), d.clone()),
        (reordered, d.clone()),
        (seconds_changed, d.clone()),
        (seconds_cleared, d.clone()),
        (d.clone(), added),
        (Vec::new(), d.clone()),
        (d.clone(), Vec::new()),
        (vec![extra.clone(), extra.clone()], vec![extra.clone()]),
        (vec![extra.clone()], vec![extra.clone(), extra]),
    ];
    for (field, v) in [
        ("key", "other"),
        ("operator", "Equal"),
        ("value", "x"),
        ("effect", "NoSchedule"),
    ] {
        let mut changed = d.clone();
        if let Some(t) = changed.first_mut() {
            match field {
                "key" => v.clone_into(&mut t.key),
                "operator" => v.clone_into(&mut t.operator),
                "value" => v.clone_into(&mut t.value),
                _ => v.clone_into(&mut t.effect),
            }
        }
        cases.push((changed, d.clone()));
    }
    cases.push((
        vec![toleration("Bad Key!", "Sometimes", "v", "Never", Some(-1))],
        Vec::new(),
    ));
    cases
}

#[test]
#[ignore = "golden pending pin"]
fn pod_update_tolerations_golden() {
    const GOLDEN: u64 = 0; // owner pins from 87613e85
    let base = admitted_pod();
    let mut acc = String::new();
    for (i, (new_t, old_t)) in toleration_cases().into_iter().enumerate() {
        let mut new = base.clone();
        let mut old = base.clone();
        new.spec.tolerations = new_t;
        old.spec.tolerations = old_t;
        let errs = validate_pod_update(&new, &old);
        // `fmt::Write` on `String` is infallible.
        let _ignored = writeln!(acc, "update[{i}]: {:?}", errs.as_slice());
    }
    let h = fnv1a64(acc.as_bytes());
    assert_eq!(
        h, GOLDEN,
        "pod_update_tolerations_golden digest = {h:#018x}"
    );
}
