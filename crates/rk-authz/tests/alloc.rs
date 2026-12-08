//! Checked-in `#[global_allocator]` (`CountingAlloc`) probes measuring the
//! heap allocations of the per-request authorization paths: the hot
//! [`AuthorizerChain`] decision (`system:masters` privileged group first,
//! then RBAC), and `SubjectAccessReview` evaluation (kubelet webhook
//! authorization issues one per kubelet API request) for an allowed and a
//! denied review.
//!
//! Counting is thread-isolated via `const`-initialised native TLS, so
//! allocations made by libtest's other threads never pollute the measurement.
//! Every fixture is built BEFORE the counter is armed.
//!
//! Budgets are `usize::MAX` until the owner pins them from a measured run.

#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Arc;

use rk_api_authorization::{ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec};
use rk_authz::sar::subject_access_review;
use rk_authz::{
    Attributes, Authorizer, AuthorizerChain, AuthzRequest, Decision, RbacObjectCache,
    ResourceAttrs, UserInfo,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
}

thread_local! {
    /// Per-thread counter in `const`-initialised native TLS (no destructor, no
    /// lazy heap allocation).
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState { tracking: false, calls: 0 })
    };
}

#[inline]
fn record_alloc() {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            cell.set(state);
        }
    }) {}
}

// SAFETY: Delegates every allocator operation directly to `std::alloc::System`
// while counting only the measuring thread's calls via `const` native TLS.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Runs `f` with this thread's allocation counter armed and returns its
/// result plus the number of `alloc` / `alloc_zeroed` / `realloc` calls.
fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let set_tracking = |on: bool| {
        THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            state.tracking = on;
            cell.set(state);
        });
    };
    let before = THREAD_ALLOC.with(Cell::get).calls;
    set_tracking(true);
    let result = f();
    set_tracking(false);
    let after = THREAD_ALLOC.with(Cell::get).calls;
    (result, after.saturating_sub(before))
}

/// Upstream reload layout: `system:masters` privileged group first, then a
/// named RBAC authorizer over the bootstrap policy.
fn chain() -> AuthorizerChain {
    let rbac: Arc<dyn Authorizer> = Arc::new(RbacObjectCache::with_bootstrap_policy().compile());
    AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain")
}

fn sar(verb: &str, group: &str, resource: &str, namespace: &str) -> SubjectAccessReview {
    SubjectAccessReview {
        spec: SubjectAccessReviewSpec {
            resource_attributes: Some(Box::new(ResourceAttributes {
                namespace: namespace.to_owned(),
                verb: verb.to_owned(),
                group: group.to_owned(),
                resource: resource.to_owned(),
                ..ResourceAttributes::default()
            })),
            user: "alice".to_owned(),
            groups: vec!["system:authenticated".to_owned()],
            ..SubjectAccessReviewSpec::default()
        },
        ..SubjectAccessReview::default()
    }
}

/// Allocations of the hot [`AuthorizerChain`] decision for an RBAC-allowed
/// request (expected to be zero).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_chain_decide_allocs() {
    let chain = chain();
    let groups = vec!["system:authenticated".to_owned()];
    let req = AuthzRequest::resource(
        UserInfo::new("alice", &groups),
        "create",
        "",
        ResourceAttrs {
            group: "authorization.k8s.io",
            resource: "selfsubjectaccessreviews",
            subresource: "",
            name: "",
        },
    );
    let attrs = Attributes::new(req);
    assert_eq!(chain.decide(&attrs), Decision::Allow);

    let (decision, n) = count_allocs(|| chain.decide(black_box(&attrs)));
    assert_eq!(decision, Decision::Allow);

    const CHAIN_DECIDE_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= CHAIN_DECIDE_ALLOCS_BUDGET,
        "CHAIN_DECIDE_ALLOCS measured {n}"
    );
}

/// Allocations of one allowed `SubjectAccessReview` evaluation.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_sar_allowed_allocs() {
    let chain = chain();
    drop(
        subject_access_review(
            &chain,
            sar(
                "create",
                "authorization.k8s.io",
                "selfsubjectaccessreviews",
                "",
            ),
        )
        .expect("warm-up"),
    );
    let review = sar(
        "create",
        "authorization.k8s.io",
        "selfsubjectaccessreviews",
        "",
    );

    let (out, n) = count_allocs(|| subject_access_review(&chain, black_box(review)));
    let out = out.expect("valid review");
    assert!(out.status.allowed);

    const SAR_ALLOWED_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= SAR_ALLOWED_ALLOCS_BUDGET,
        "SAR_ALLOWED_ALLOCS measured {n}"
    );
}

/// Allocations of one denied `SubjectAccessReview` evaluation (no authorizer
/// has an opinion).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_sar_denied_allocs() {
    let chain = chain();
    drop(subject_access_review(&chain, sar("get", "", "secrets", "default")).expect("warm-up"));
    let review = sar("get", "", "secrets", "default");

    let (out, n) = count_allocs(|| subject_access_review(&chain, black_box(review)));
    let out = out.expect("valid review");
    assert!(!out.status.allowed);
    assert!(!out.status.denied);

    const SAR_DENIED_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= SAR_DENIED_ALLOCS_BUDGET,
        "SAR_DENIED_ALLOCS measured {n}"
    );
}
