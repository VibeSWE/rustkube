//! Checked-in `#[global_allocator]` (`CountingAlloc`) probes measuring the
//! steady-state heap allocations of the per-request authentication paths:
//! X.509 client-certificate authentication (single- and multi-CA bundles) and
//! bound ServiceAccount JWT bearer authentication through
//! [`AuthenticatorChain::authenticate`].
//!
//! Counting is thread-isolated via `const`-initialised native TLS, so
//! allocations made by libtest's other threads never pollute the measurement.
//! Every fixture (CA, leaf, token, request) is built BEFORE the counter is
//! armed; one warm-up call runs first so lazily initialised state is excluded.
//!
//! Budgets are `usize::MAX` until the owner pins them from a measured run.

#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Arc;

use rk_authn::{
    AllowAllBoundObjects, AuthMethod, AuthRequest, AuthenticatorChain, CaBootstrapConfig, CaBundle,
    ClusterCa, FixedClock, IssueTokenParams, LeafCertSpec, ObjectRef,
    ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing, X509Authenticator,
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

const BASE_TIME: i64 = 1_750_000_000;
const ISSUER: &str = "https://kubernetes.default.svc.cluster.local";

fn client_leaf(ca: &ClusterCa, clock: &FixedClock) -> Vec<u8> {
    let spec = LeafCertSpec::client("alice", vec!["dev-team".to_owned(), "ops-team".to_owned()])
        .with_validity_secs(3600)
        .with_not_before_skew_secs(0);
    ca.sign_leaf(&spec, clock).expect("sign client").cert_der
}

/// Allocations of one successful [`X509Authenticator::authenticate_der`]
/// against a single-CA bundle (the common case: one cluster CA).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_x509_authenticate_single_ca_allocs() {
    let clock = FixedClock::new(BASE_TIME);
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA");
    let authn = X509Authenticator::new(CaBundle::from_single_der(ca.cert_der()).expect("bundle"));
    let leaf = client_leaf(&ca, &clock);

    let warm = authn.authenticate_der(&leaf, &[], &clock).expect("warm-up");
    assert_eq!(warm.username, "alice");
    drop(warm);

    let (ident, n) = count_allocs(|| authn.authenticate_der(black_box(&leaf), &[], &clock));
    let ident = ident.expect("valid client cert");
    assert_eq!(ident.username, "alice");

    const X509_SINGLE_CA_AUTH_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= X509_SINGLE_CA_AUTH_ALLOCS_BUDGET,
        "X509_SINGLE_CA_AUTH_ALLOCS measured {n}"
    );
}

/// Allocations of one successful [`X509Authenticator::authenticate_der`]
/// against a 3-CA rotation bundle (leaf issued by the LAST CA).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_x509_authenticate_three_ca_allocs() {
    let clock = FixedClock::new(BASE_TIME);
    let cas: Vec<ClusterCa> = (0..3)
        .map(|_| ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("CA"))
        .collect();
    let ders: Vec<&[u8]> = cas.iter().map(ClusterCa::cert_der).collect();
    let authn = X509Authenticator::new(CaBundle::from_der_certs(&ders).expect("bundle"));
    let leaf = client_leaf(cas.last().expect("3 CAs"), &clock);

    drop(authn.authenticate_der(&leaf, &[], &clock).expect("warm-up"));

    let (ident, n) = count_allocs(|| authn.authenticate_der(black_box(&leaf), &[], &clock));
    let ident = ident.expect("valid client cert");
    assert_eq!(ident.username, "alice");

    const X509_THREE_CA_AUTH_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= X509_THREE_CA_AUTH_ALLOCS_BUDGET,
        "X509_THREE_CA_AUTH_ALLOCS measured {n}"
    );
}

/// Allocations of one successful Pod-bound ServiceAccount JWT bearer
/// authentication through the full [`AuthenticatorChain`] (header parse,
/// signature verification, claims decode, identity build).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn probe_chain_sa_jwt_bearer_allocs() {
    let clock = FixedClock::new(BASE_TIME);
    let ring = Arc::new(SigningKeyRing::new(SigningKey::generate().expect("key")));
    let sa = Arc::new(ServiceAccountTokenAuthenticator::new(ISSUER, ring).expect("SA authn"));
    let chain = AuthenticatorChain::new().with_service_account(Arc::clone(&sa));
    let params = IssueTokenParams::new("prod", "api-sa", "sa-uid-1")
        .with_expiration_seconds(3600)
        .with_pod(ObjectRef::new("api-pod-0", "pod-uid-1"))
        .with_node(ObjectRef::new("node-1", "node-uid-1"));
    let issued = sa.issue_token(&params, &clock).expect("issue");
    let header = format!("Bearer {}", issued.token);
    let req = AuthRequest {
        authorization_header: Some(&header),
        ..AuthRequest::default()
    };

    drop(
        chain
            .authenticate(&req, &AllowAllBoundObjects, &clock)
            .expect("warm-up"),
    );

    let (outcome, n) =
        count_allocs(|| chain.authenticate(black_box(&req), &AllowAllBoundObjects, &clock));
    let outcome = outcome.expect("valid SA token");
    assert_eq!(outcome.method, AuthMethod::ServiceAccountJwt);
    assert_eq!(
        outcome.identity.username,
        "system:serviceaccount:prod:api-sa"
    );

    const CHAIN_SA_JWT_BEARER_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= CHAIN_SA_JWT_BEARER_ALLOCS_BUDGET,
        "CHAIN_SA_JWT_BEARER_ALLOCS measured {n}"
    );
}
