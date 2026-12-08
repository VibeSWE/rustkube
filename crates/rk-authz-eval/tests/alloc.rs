//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** for steady-state [`RbacSnapshot::authorize`] across every
//! matching path (concrete `VerbMask` index, wildcard / `*/sub` /
//! `resourceNames` residual rules, custom verbs, exact / prefix / `*`
//! non-resource URLs, ServiceAccount + group subjects, cluster and namespace
//! scopes, `system:masters` (not special in RBAC) and `NoOpinion` misses),
//! plus [`escalation::covers`] and the public
//! [`escalation::confirm_no_escalation`] happy path.
//!
//! Counting is thread-isolated via `const`-initialised native TLS, so allocations
//! made by libtest's other threads never pollute the measurement. Also reports
//! the per-decision latency against the Track 04 `< 2 µs` budget.

#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::time::Instant;

use rk_authz_eval::escalation::{confirm_no_escalation, covers};
use rk_authz_eval::{
    AuthzRequest, BindingSpec, Decision, RbacSnapshot, ResourceAttrs, RoleRefSpec, Rule,
    SnapshotBuilder, SubjectSpec, UserInfo,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    bytes: usize,
    /// Bytes released (`dealloc`, and the old block of a `realloc`), so
    /// `bytes - freed` over a window is the live-heap delta it left behind.
    freed: usize,
}

thread_local! {
    /// Per-thread counter in `const`-initialised native TLS (no destructor, no
    /// lazy heap allocation).
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState { tracking: false, calls: 0, bytes: 0, freed: 0 })
    };
}

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.bytes = state.bytes.saturating_add(size);
            cell.set(state);
        }
    }) {}
}

#[inline]
fn record_free(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.freed = state.freed.saturating_add(size);
            cell.set(state);
        }
    }) {}
}

// SAFETY: Delegates every allocator operation directly to `std::alloc::System`
// while counting only the measuring thread's calls via `const` native TLS.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_free(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        record_free(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let set_tracking = |on: bool| {
        THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            state.tracking = on;
            cell.set(state);
        });
    };
    let before = THREAD_ALLOC.with(Cell::get);
    set_tracking(true);
    let result = f();
    set_tracking(false);
    let after = THREAD_ALLOC.with(Cell::get);
    (
        result,
        after.calls.saturating_sub(before.calls),
        after.bytes.saturating_sub(before.bytes),
    )
}

/// Live heap bytes `f` leaves behind on this thread (allocated minus freed
/// inside the window) plus its allocation-call count: for `f` = build a
/// snapshot from scratch, every temporary is freed again, so the delta is the
/// heap retained by the returned snapshot.
fn measure_retained<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let set_tracking = |on: bool| {
        THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            state.tracking = on;
            cell.set(state);
        });
    };
    let before = THREAD_ALLOC.with(Cell::get);
    set_tracking(true);
    let result = f();
    set_tracking(false);
    let after = THREAD_ALLOC.with(Cell::get);
    let allocated = after.bytes.saturating_sub(before.bytes);
    let freed = after.freed.saturating_sub(before.freed);
    (
        result,
        after.calls.saturating_sub(before.calls),
        allocated.saturating_sub(freed),
    )
}

fn corpus() -> RbacSnapshot {
    corpus_builder().build()
}

fn corpus_builder() -> SnapshotBuilder {
    let mut b = SnapshotBuilder::new();
    b.add_cluster_role(
        "cluster-admin",
        vec![
            Rule::new(["*"]).groups(["*"]).resources(["*"]),
            Rule::new(["*"]).urls(["*"]),
        ],
    );
    b.add_cluster_role(
        "view",
        vec![
            Rule::new(["get", "list", "watch"])
                .groups(["", "apps", "batch"])
                .resources([
                    "pods",
                    "pods/log",
                    "services",
                    "deployments",
                    "jobs",
                    "configmaps",
                ]),
            Rule::new(["get"]).groups([""]).resources(["*/status"]),
        ],
    );
    b.add_cluster_role(
        "discovery",
        vec![
            Rule::new(["get"]).urls(["/healthz", "/version", "/api", "/api/*", "/apis", "/apis/*"]),
        ],
    );
    b.add_cluster_role(
        "crd-runner",
        vec![
            Rule::new(["run", "get"])
                .groups(["example.com"])
                .resources(["widgets"]),
        ],
    );
    b.add_cluster_role(
        "webhook-poster",
        vec![Rule::new(["post"]).urls(["/hooks/*"])],
    );
    b.add_namespaced_role(
        "team-a",
        "secret-reader",
        vec![
            Rule::new(["get", "update"])
                .groups([""])
                .resources(["secrets"])
                .names(["db", "tls"]),
        ],
    );
    b.add_binding(BindingSpec::cluster(
        "admins",
        RoleRefSpec::cluster_role("cluster-admin"),
        vec![SubjectSpec::user("root")],
    ));
    b.add_binding(BindingSpec::cluster(
        "discovery",
        RoleRefSpec::cluster_role("discovery"),
        vec![SubjectSpec::group("system:authenticated")],
    ));
    b.add_binding(BindingSpec::cluster(
        "hooks",
        RoleRefSpec::cluster_role("webhook-poster"),
        vec![SubjectSpec::group("hookers")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "team-a",
        "viewers",
        RoleRefSpec::cluster_role("view"),
        vec![
            SubjectSpec::group("team-a-devs"),
            SubjectSpec::user("carol"),
        ],
    ));
    b.add_binding(BindingSpec::namespaced(
        "team-a",
        "runner",
        RoleRefSpec::cluster_role("crd-runner"),
        vec![SubjectSpec::service_account("", "ci")],
    ));
    b.add_binding(BindingSpec::namespaced(
        "team-a",
        "secrets",
        RoleRefSpec::role("secret-reader"),
        vec![SubjectSpec::service_account("team-a", "app")],
    ));
    // Many unrelated tenants so lookups probe realistically sized tables.
    for i in 0..200 {
        let ns = format!("tenant-{i}");
        b.add_namespaced_role(
            &ns,
            "edit",
            vec![
                Rule::new(["*"])
                    .groups(["", "apps"])
                    .resources(["pods", "deployments"]),
            ],
        );
        b.add_binding(BindingSpec::namespaced(
            ns.as_str(),
            "edit",
            RoleRefSpec::role("edit"),
            vec![
                SubjectSpec::user(format!("user-{i}")),
                SubjectSpec::group(format!("group-{i}")),
            ],
        ));
    }
    b
}

#[test]
fn snapshot_build_allocation_budget() {
    let (snapshot, calls, bytes) = measure_allocs(corpus);
    eprintln!("rk-authz-eval build: {calls} allocations / {bytes} bytes");
    assert_eq!(snapshot.stats().bindings, 206);
    // Measured 5467 before the clone-free bound set and dense role table and
    // 4591 after (on c14cc1c1); 4800 (~4.5% headroom) absorbs toolchain
    // (stable vs MSRV) `Vec` growth differences while still failing a regression
    // to the old 5467.
    assert!(
        calls <= 4800,
        "snapshot build allocated {calls} times / {bytes} bytes"
    );
}

/// Measurement probe: allocations of `SnapshotBuilder::build` alone (inputs
/// built beforehand) and the heap bytes a built snapshot retains (the
/// `KeyMap` transient vectors, `BindingRecord.target` and role-key string
/// work in round 2 move these numbers).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn snapshot_build_only_allocs_and_retained_bytes_probe() {
    let builder = corpus_builder();
    let (snapshot, n, bytes) = measure_allocs(|| builder.build());
    assert_eq!(snapshot.stats().bindings, 206);
    eprintln!("rk-authz-eval build-only: {n} allocations / {bytes} bytes");
    const SNAPSHOT_BUILD_ONLY_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= SNAPSHOT_BUILD_ONLY_ALLOCS_BUDGET,
        "SNAPSHOT_BUILD_ONLY_ALLOCS_BUDGET measured {n}"
    );
    drop(snapshot);

    let (snapshot, calls, n) = measure_retained(corpus);
    assert_eq!(snapshot.stats().bindings, 206);
    eprintln!("rk-authz-eval snapshot retains {n} heap bytes ({calls} allocations incl. inputs)");
    const SNAPSHOT_RETAINED_BYTES_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= SNAPSHOT_RETAINED_BYTES_BUDGET,
        "SNAPSHOT_RETAINED_BYTES_BUDGET measured {n}"
    );
}

#[test]
fn steady_state_authorize_is_allocation_free_and_fast() {
    let snapshot = corpus();
    let devs = vec!["system:authenticated".to_owned(), "team-a-devs".to_owned()];
    let masters = vec!["system:masters".to_owned()];
    let hookers = vec!["system:authenticated".to_owned(), "hookers".to_owned()];
    let none: Vec<String> = Vec::new();
    let dev = UserInfo::new("dave", &devs);
    let ci = UserInfo::new("system:serviceaccount:team-a:ci", &none);
    let app = UserInfo::new("system:serviceaccount:team-a:app", &devs);
    let cases: Vec<(AuthzRequest<'_>, Decision)> = vec![
        (
            AuthzRequest::resource(
                UserInfo::new("x", &masters),
                "delete",
                "kube-system",
                ResourceAttrs::new("", "secrets"),
            ),
            Decision::NoOpinion,
        ),
        (
            AuthzRequest::resource(
                UserInfo::new("root", &none),
                "escalate",
                "",
                ResourceAttrs::new("rbac.authorization.k8s.io", "clusterroles"),
            ),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(
                dev,
                "list",
                "team-a",
                ResourceAttrs::new("apps", "deployments"),
            ),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(
                dev,
                "get",
                "team-a",
                ResourceAttrs::new("", "pods")
                    .subresource("log")
                    .name("web-0"),
            ),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(
                dev,
                "get",
                "team-a",
                ResourceAttrs::new("", "pods")
                    .subresource("status")
                    .name("web-0"),
            ),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(
                dev,
                "create",
                "team-a",
                ResourceAttrs::new("", "pods")
                    .subresource("exec")
                    .name("web-0"),
            ),
            Decision::NoOpinion,
        ),
        (
            AuthzRequest::resource(
                dev,
                "list",
                "team-b",
                ResourceAttrs::new("apps", "deployments"),
            ),
            Decision::NoOpinion,
        ),
        (
            AuthzRequest::resource(
                ci,
                "run",
                "team-a",
                ResourceAttrs::new("example.com", "widgets"),
            ),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(
                ci,
                "delete",
                "team-a",
                ResourceAttrs::new("example.com", "widgets"),
            ),
            Decision::NoOpinion,
        ),
        (
            AuthzRequest::resource(
                app,
                "get",
                "team-a",
                ResourceAttrs::new("", "secrets").name("db"),
            ),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(app, "list", "team-a", ResourceAttrs::new("", "secrets")),
            Decision::NoOpinion,
        ),
        (
            AuthzRequest::non_resource(dev, "get", "/apis/apps/v1"),
            Decision::Allow,
        ),
        (
            AuthzRequest::non_resource(dev, "get", "/healthz"),
            Decision::Allow,
        ),
        (
            AuthzRequest::non_resource(dev, "get", "/metrics"),
            Decision::NoOpinion,
        ),
        (
            AuthzRequest::non_resource(UserInfo::new("hook", &hookers), "post", "/hooks/build"),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(
                UserInfo::new("user-137", &none),
                "patch",
                "tenant-137",
                ResourceAttrs::new("apps", "deployments").name("d"),
            ),
            Decision::Allow,
        ),
        (
            AuthzRequest::resource(
                UserInfo::new("user-137", &none),
                "patch",
                "tenant-138",
                ResourceAttrs::new("apps", "deployments").name("d"),
            ),
            Decision::NoOpinion,
        ),
        (
            AuthzRequest::resource(
                UserInfo::new("stranger", &none),
                "get",
                "nowhere",
                ResourceAttrs::new("unknown.io", "things"),
            ),
            Decision::NoOpinion,
        ),
    ];

    // Warm-up (and correctness).
    for (req, want) in &cases {
        assert_eq!(snapshot.authorize(req), *want, "{req:?}");
    }

    let (allowed, calls, bytes) = measure_allocs(|| {
        let mut allowed = 0usize;
        for _ in 0..2_000 {
            for (req, _) in &cases {
                if black_box(&snapshot).authorize(black_box(req)) == Decision::Allow {
                    allowed += 1;
                }
            }
        }
        allowed
    });
    assert_eq!(
        calls, 0,
        "steady-state authorize allocated {calls} time(s) / {bytes} byte(s)"
    );
    assert!(allowed > 0);

    // Escalation coverage checks are allocation-free on the success path too.
    let owner_rules = [
        Rule::new(["*"]).groups(["*"]).resources(["*"]),
        Rule::new(["get"]).urls(["/apis/*"]),
    ];
    let owner: Vec<&Rule> = owner_rules.iter().collect();
    let servant = [
        Rule::new(["get", "list"])
            .groups(["", "apps"])
            .resources(["pods", "pods/log"])
            .names(["a"]),
        Rule::new(["get"]).urls(["/apis/apps"]),
    ];
    let (ok, calls, _) = measure_allocs(|| covers(black_box(&owner), black_box(&servant)));
    assert!(ok);
    assert_eq!(calls, 0, "escalation::covers allocated {calls} time(s)");

    // The public `confirm_no_escalation` (owner rules resolved from the
    // snapshot's grant index) is allocation-free whenever the rules are held:
    // cluster-wide `*`, namespaced RoleBinding grants, groups, ServiceAccounts,
    // `resourceNames` and non-resource URLs.
    let root = UserInfo::new("root", &none);
    let held = [
        (root, "team-a", &servant[..]),
        (root, "", &servant[..]),
        (
            dev,
            "team-a",
            &[
                Rule::new(["get", "list"])
                    .groups(["apps"])
                    .resources(["deployments"]),
                Rule::new(["get"]).urls(["/apis/apps", "/healthz"]),
            ][..],
        ),
        (
            app,
            "team-a",
            &[Rule::new(["get"])
                .groups([""])
                .resources(["secrets"])
                .names(["db"])][..],
        ),
        (dev, "team-a", &[][..]),
    ];
    for (user, ns, rules) in &held {
        assert!(confirm_no_escalation(&snapshot, *user, ns, rules).is_ok());
    }
    let ((), calls, bytes) = measure_allocs(|| {
        for _ in 0..500 {
            for (user, ns, rules) in &held {
                let r = confirm_no_escalation(black_box(&snapshot), *user, black_box(ns), rules);
                assert!(r.is_ok());
            }
        }
    });
    assert_eq!(
        calls, 0,
        "steady-state confirm_no_escalation allocated {calls} time(s) / {bytes} byte(s)"
    );
    eprintln!(
        "rk-authz-eval confirm_no_escalation: 0 allocations over {} held-rule checks",
        500 * held.len()
    );
    assert!(
        confirm_no_escalation(&snapshot, dev, "team-b", &held[2].2[..1]).is_err(),
        "denials still work (cold path may allocate)"
    );

    // Latency report (release-relevant budget: < 2 µs per decision).
    let iters = 50_000usize;
    let start = Instant::now();
    let mut sink = 0usize;
    for i in 0..iters {
        let (req, _) = &cases[i % cases.len()];
        sink += usize::from(black_box(&snapshot).authorize(black_box(req)) == Decision::Allow);
    }
    let per = start.elapsed().as_nanos() / iters as u128;
    black_box(sink);
    eprintln!(
        "rk-authz-eval authorize: {} cases, 0 allocations over {} decisions, {per} ns/decision (stats: {:?})",
        cases.len(),
        2_000 * cases.len(),
        snapshot.stats()
    );
    assert!(
        per < 20_000,
        "authorize took {per} ns/decision even unoptimised"
    );
}
