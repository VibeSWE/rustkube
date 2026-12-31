//! `ObjectMeta` validation probes: heap-allocation counts (AGENTS.md
//! template 5) and byte-identity goldens.
//!
//! * The counter is **per thread**, so the other tests of this binary that run
//!   in parallel do not pollute a measurement.
//! * The goldens hash the `Debug` rendering of every returned `FieldError`
//!   (error type, rendered path, bad value, detail) with FNV-1a 64. `GOLDEN`
//!   is captured from the code at `87613e85`; any change to a message, path,
//!   value rendering or error order changes the digest.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use rk_api_meta::validation::{
    ErrorList, FieldPath, invalid_each, name_is_dns_label, name_is_dns_subdomain,
    name_is_dns1035_label, validate_annotations, validate_finalizers, validate_generic_object_meta,
    validate_generic_object_meta_update, validate_label_selector, validate_labels,
    validate_object_meta, validate_object_meta_update, validate_owner_references,
};
use rk_api_meta::{LabelSelector, LabelSelectorRequirement, ObjectMeta, OwnerReference, Time};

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

fn s(v: &str) -> String {
    v.to_owned()
}

fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
    kv.iter().map(|(k, v)| (s(k), s(v))).collect()
}

fn owner(api_version: &str, kind: &str, name: &str, uid: &str, controller: bool) -> OwnerReference {
    OwnerReference {
        api_version: s(api_version),
        kind: s(kind),
        name: s(name),
        uid: s(uid),
        controller: controller.then_some(true),
        block_owner_deletion: controller.then_some(true),
    }
}

/// The metadata of a ReplicaSet-owned pod, as the apiserver validates it on
/// every create and update.
fn rs_pod_meta() -> ObjectMeta {
    ObjectMeta {
        name: s("web-7d4b9c6f8-x2k8p"),
        generate_name: s("web-7d4b9c6f8-"),
        namespace: s("default"),
        uid: s("5f1c3a8e-0000-4000-8000-000000000001"),
        resource_version: s("42"),
        generation: 1,
        creation_timestamp: Time::from_unix(1_700_000_000, 0),
        labels: Some(map(&[("app", "web"), ("pod-template-hash", "7d4b9c6f8")])),
        annotations: Some(map(&[
            ("kubectl.kubernetes.io/restartedAt", "2026-12-07T10:00:00Z"),
            ("prometheus.io/scrape", "true"),
        ])),
        owner_references: vec![owner(
            "apps/v1",
            "ReplicaSet",
            "web-7d4b9c6f8",
            "5f1c3a8e-0000-4000-8000-000000000002",
            true,
        )],
        ..ObjectMeta::default()
    }
}

#[test]
fn object_meta_validation_alloc_probe() {
    let meta = rs_pod_meta();
    let path = FieldPath::new("metadata");

    let (n, errs) = allocs_of(|| validate_object_meta(&meta, true, name_is_dns_subdomain, &path));
    assert!(errs.is_empty(), "{errs}");
    const OBJECT_META_CREATE_ALLOCS_BUDGET: usize = 0;
    assert_eq!(
        n, OBJECT_META_CREATE_ALLOCS_BUDGET,
        "OBJECT_META_CREATE_ALLOCS measured {n}"
    );

    let (n, errs) = allocs_of(|| validate_object_meta_update(&meta, &meta, &path));
    assert!(errs.is_empty(), "{errs}");
    const OBJECT_META_UPDATE_ALLOCS_BUDGET: usize = 0;
    assert_eq!(
        n, OBJECT_META_UPDATE_ALLOCS_BUDGET,
        "OBJECT_META_UPDATE_ALLOCS measured {n}"
    );

    let selector = LabelSelector {
        match_labels: Some(map(&[("app", "web")])),
        match_expressions: vec![LabelSelectorRequirement {
            key: s("tier"),
            operator: s("In"),
            values: vec![s("frontend"), s("edge")],
        }],
    };
    let sp = FieldPath::new("spec").child("selector");
    let (n, errs) = allocs_of(|| validate_label_selector(Some(&selector), &sp));
    assert!(errs.is_empty(), "{errs}");
    const LABEL_SELECTOR_ALLOCS_BUDGET: usize = 0;
    assert_eq!(
        n, LABEL_SELECTOR_ALLOCS_BUDGET,
        "LABEL_SELECTOR_ALLOCS measured {n}"
    );
}

/// Appends the full `Debug` rendering of `errs` (one case per line).
fn record(acc: &mut String, case: &str, errs: &ErrorList) {
    // `fmt::Write` on `String` is infallible.
    let _ignored = writeln!(acc, "{case}: {:?}", errs.as_slice());
}

fn with(f: impl FnOnce(&mut ObjectMeta)) -> ObjectMeta {
    let mut m = rs_pod_meta();
    f(&mut m);
    m
}

/// Metadata inputs exercising every branch of create validation.
fn create_cases() -> Vec<ObjectMeta> {
    let mut cases = vec![rs_pod_meta(), ObjectMeta::default()];
    let long_dash = format!("{}-", "a".repeat(300));
    for g in [
        "web-", "-", "x_-", "Web-", "é-", "a-b-", "web", ".", "1-", "a.-", "--", "a",
    ]
    .into_iter()
    .chain([long_dash.as_str()])
    {
        cases.push(with(|m| m.generate_name = s(g)));
    }
    let long_name = "a".repeat(260);
    for n in [
        "",
        "Bad_Name",
        "-x",
        "x.",
        "UPPER",
        "a.b",
        long_name.as_str(),
    ] {
        cases.push(with(|m| m.name = s(n)));
    }
    let long_ns = "n".repeat(64);
    for ns in ["", "Bad_NS", "a.b", long_ns.as_str()] {
        cases.push(with(|m| m.namespace = s(ns)));
    }
    cases.push(with(|m| m.generation = -1));
    let long_value = "v".repeat(64);
    for (k, v) in [
        ("Bad Key", "v"),
        ("k", "bad value!"),
        ("example.com/ok", ""),
        ("Example.com/k", "v"),
        ("/x", "v"),
        ("a/b/c", "v"),
        ("k", long_value.as_str()),
        ("é", "v"),
    ] {
        cases.push(with(|m| m.labels = Some(map(&[(k, v), ("app", "web")]))));
    }
    cases.push(with(|m| m.labels = Some(BTreeMap::new())));
    cases.push(with(|m| m.labels = None));
    let huge = "x".repeat(256 * 1024);
    for (k, v) in [
        ("Example.COM/Key", "v"),
        ("kubectl.kubernetes.io/restartedAt", "x"),
        ("ÄBC/x", "v"),
        ("İ/x", "v"),
        ("bad key", "v"),
        ("K", huge.as_str()),
        ("UPPER_PREFIX.COM/name", ""),
        ("a/b/c", "v"),
        ("Ab", "v"),
        ("x.Y.z/", "v"),
        ("/", "v"),
        ("ǅ.example/x", "v"),
    ] {
        cases.push(with(|m| m.annotations = Some(map(&[(k, v), ("zz", "1")]))));
    }
    for refs in [
        vec![owner("", "ReplicaSet", "web", "u1", true)],
        vec![owner("a/b/c", "ReplicaSet", "web", "u1", false)],
        vec![owner("apps/", "ReplicaSet", "web", "u1", false)],
        vec![owner("v1", "Event", "e", "u1", false)],
        vec![owner("/v1", "Event", "e", "u1", false)],
        vec![owner("v1", "Pod", "", "", false)],
        vec![owner("v1", "", "p", "u1", false)],
        vec![
            owner("apps/v1", "ReplicaSet", "a", "u1", true),
            owner("apps/v1", "ReplicaSet", "b", "u2", false),
            owner("apps/v1", "StatefulSet", "c", "u3", true),
        ],
        vec![
            owner("apps/v1", "ReplicaSet", "a", "u1", true),
            owner("v1", "Event", "", "", true),
            owner("apps/v1", "DaemonSet", "c\"<", "u3", true),
        ],
    ] {
        cases.push(with(|m| m.owner_references = refs));
    }
    for fins in [
        vec!["foo"],
        vec!["kubernetes"],
        vec!["orphan", "foregroundDeletion"],
        vec!["Bad Name"],
        vec!["example.com/x", "bar", "orphan"],
        vec!["a/b/c"],
    ] {
        cases.push(with(|m| m.finalizers = fins.into_iter().map(s).collect()));
    }
    cases
}

/// `(new, old)` metadata pairs exercising every branch of update validation.
fn update_cases() -> Vec<(ObjectMeta, ObjectMeta)> {
    let base = rs_pod_meta();
    let deleting = with(|m| {
        m.deletion_timestamp = Some(Time::from_unix(1_700_000_100, 0));
        m.finalizers = vec![s("a.io/x")];
    });
    let mut cases = vec![
        (base.clone(), base.clone()),
        (with(|m| m.resource_version.clear()), base.clone()),
        (with(|m| m.generation = 0), base.clone()),
        (with(|m| m.name = s("other")), base.clone()),
        (with(|m| m.namespace = s("kube-system")), base.clone()),
        (with(|m| m.uid = s("u-other")), base.clone()),
        (
            with(|m| m.creation_timestamp = Time::from_unix(1, 0)),
            base.clone(),
        ),
        (deleting.clone(), base.clone()),
        (base.clone(), deleting.clone()),
        (
            with(|m| m.deletion_grace_period_seconds = Some(30)),
            base.clone(),
        ),
        (
            with(|m| {
                m.deletion_timestamp = Some(Time::from_unix(1_700_000_100, 0));
                m.finalizers = vec![s("b.io/y"), s("a.io/x"), s("b.io/y"), s("c.io/z")];
            }),
            deleting,
        ),
    ];
    for m in create_cases().into_iter().skip(2) {
        cases.push((m, base.clone()));
    }
    cases
}

#[test]
#[ignore = "golden pending pin"]
fn object_meta_validation_golden() {
    const GOLDEN: u64 = 0; // owner pins from 87613e85
    let path = FieldPath::new("metadata");
    let mut acc = String::new();
    for (i, m) in create_cases().iter().enumerate() {
        let c = format!("create[{i}]");
        record(
            &mut acc,
            &c,
            &validate_object_meta(m, true, name_is_dns_subdomain, &path),
        );
        record(
            &mut acc,
            &c,
            &validate_generic_object_meta(m, false, name_is_dns_label, &path),
        );
        record(
            &mut acc,
            &c,
            &validate_generic_object_meta(m, true, name_is_dns1035_label, &FieldPath::new("")),
        );
    }
    for (i, (new, old)) in update_cases().iter().enumerate() {
        let c = format!("update[{i}]");
        record(&mut acc, &c, &validate_object_meta_update(new, old, &path));
        record(
            &mut acc,
            &c,
            &validate_generic_object_meta_update(new, old, &path),
        );
    }
    // The shared building blocks, called directly with a caller-built path.
    let p = FieldPath::new("spec").child("template").child("metadata");
    for m in &create_cases() {
        record(&mut acc, "labels", &validate_labels(m.labels.as_ref(), &p));
        record(
            &mut acc,
            "annotations",
            &validate_annotations(m.annotations.as_ref(), &p),
        );
        record(
            &mut acc,
            "owners",
            &validate_owner_references(&m.owner_references, &p),
        );
        record(
            &mut acc,
            "finalizers",
            &validate_finalizers(&m.finalizers, &p),
        );
        let sel = LabelSelector {
            match_labels: m.labels.clone(),
            match_expressions: vec![LabelSelectorRequirement {
                key: m.name.clone(),
                operator: s("In"),
                values: vec![m.namespace.clone()],
            }],
        };
        record(
            &mut acc,
            "selector",
            &validate_label_selector(Some(&sel), &p),
        );
        let _ignored = writeln!(
            acc,
            "names {:?} {:?} {:?} {:?}",
            name_is_dns_subdomain(&m.generate_name, true),
            name_is_dns_label(&m.generate_name, true),
            name_is_dns1035_label(&m.generate_name, true),
            name_is_dns_subdomain(&m.generate_name, false),
        );
    }
    record(&mut acc, "each0", &invalid_each(&p, "v", Vec::new()));
    record(
        &mut acc,
        "each2",
        &invalid_each(&p, "v", vec![s("m1"), s("m2")]),
    );
    let h = fnv1a64(acc.as_bytes());
    assert_eq!(
        h, GOLDEN,
        "object_meta_validation_golden digest = {h:#018x}"
    );
}

/// Identical large values must not build arbitrary-precision temporaries.
#[test]
fn quantity_equal_text_avoids_numeric_fallback_allocations() {
    for input in ["100m", "256Mi", "1e40", "-1e40"] {
        let request = rk_api_meta::Quantity::parse(input).unwrap();
        let limit = request.clone();
        let (count, order) = allocs_of(|| request.cmp(&limit));
        assert_eq!(order, std::cmp::Ordering::Equal);
        assert_eq!(count, 0, "{input}");
    }
}
