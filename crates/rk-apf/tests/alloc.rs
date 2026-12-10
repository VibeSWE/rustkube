//! Thread-isolated TLS `CountingAlloc` probes for the `rk-apf` request path
//! (`AGENTS.md` §3(5)).
//!
//! Measures, per request:
//! 1. heap allocations for classify + seat acquisition + APF response headers on
//!    the `Exempt` and limited lock-free fast paths;
//! 2. heap allocations for a seat borrowed from an idle donor level on the
//!    slow path;
//! 3. heap allocations for a `limitResponse=Reject` rejection plus its `429`
//!    Kubernetes `Status` JSON response;
//! 4. `ApfSnapshot` references pinned by a queued waiter;
//! 5. the size of the `ApfController::acquire` / `admit_request` futures.
//!
//! Every budget starts at `usize::MAX`; the owner pins the measured values.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use http::{HeaderMap, StatusCode};
use rk_apf::{
    ApfConfig, ApfController, DISTINGUISHER_BY_USER, LIMIT_RESPONSE_QUEUE, LIMIT_RESPONSE_REJECT,
    PL_CATCH_ALL, PRIORITY_LEVEL_TYPE_LIMITED, RequestInfo, WorkEstimate, flow_schema_uid,
    priority_level_uid,
};
use rk_api_flowcontrol::{
    FlowDistinguisherMethod, FlowSchema, FlowSchemaSpec, LimitResponse,
    LimitedPriorityLevelConfiguration, NonResourcePolicyRule, PolicyRulesWithSubjects,
    PriorityLevelConfiguration, PriorityLevelConfigurationReference,
    PriorityLevelConfigurationSpec, QueuingConfiguration, ResourcePolicyRule, Subject, UserSubject,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{
    GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_SERVICE_ACCOUNTS,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static TLS_ALLOC_CALLS: Cell<usize> = const { Cell::new(0) };
}

struct TlsCountingAlloc;

#[inline]
fn record_alloc() {
    if let Ok(()) = COUNTING.try_with(|flag| {
        if flag.get() {
            if let Ok(()) = TLS_ALLOC_CALLS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

// SAFETY: Delegates directly to `std::alloc::System` while recording per-thread
// allocation counts via re-entrancy-safe const-initialized TLS `Cell` counters.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for TlsCountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to `System` with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to `System`, which allocated `ptr`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to `System` with the caller's layout.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to `System`, which allocated `ptr`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: TlsCountingAlloc = TlsCountingAlloc;

/// Runs `f` and returns its output plus the number of heap allocations
/// (`alloc` / `alloc_zeroed` / `realloc`) made on THIS thread while it ran.
fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    TLS_ALLOC_CALLS.with(|c| c.set(0));
    COUNTING.with(|flag| flag.set(true));
    let out = f();
    COUNTING.with(|flag| flag.set(false));
    (out, TLS_ALLOC_CALLS.with(Cell::get))
}

/// Polls `fut` exactly once on the stack. Every probed `acquire` path below
/// completes without suspending (nothing queues), so no runtime is needed.
fn poll_once_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("probed APF path unexpectedly suspended"),
    }
}

fn config(total_seats: u32) -> ApfConfig {
    ApfConfig {
        max_requests_inflight: total_seats,
        max_mutating_requests_inflight: 0,
        request_wait_limit: Duration::from_secs(5),
        default_retry_after_secs: 1,
        apiserver_metrics: None,
    }
}

fn limited_pl(
    name: &str,
    shares: i32,
    lendable_pct: i32,
    borrow_limit_pct: i32,
    queuing: Option<QueuingConfiguration>,
) -> PriorityLevelConfiguration {
    let limit_type = if queuing.is_some() {
        LIMIT_RESPONSE_QUEUE
    } else {
        LIMIT_RESPONSE_REJECT
    };
    PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: priority_level_uid(name),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(shares),
                limit_response: LimitResponse {
                    type_: limit_type.to_owned(),
                    queuing: queuing.map(Box::new),
                },
                lendable_percent: Some(lendable_pct),
                borrowing_limit_percent: Some(borrow_limit_pct),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    }
}

const fn queue_cfg(queues: i32, hand_size: i32, queue_length_limit: i32) -> QueuingConfiguration {
    QueuingConfiguration {
        queues,
        hand_size,
        queue_length_limit,
    }
}

fn by_user_fs(name: &str, pl_name: &str, precedence: i32, user_name: &str) -> FlowSchema {
    FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: flow_schema_uid(name),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: pl_name.to_owned(),
            },
            matching_precedence: precedence,
            distinguisher_method: Some(Box::new(FlowDistinguisherMethod {
                type_: DISTINGUISHER_BY_USER.to_owned(),
            })),
            rules: vec![PolicyRulesWithSubjects {
                subjects: Some(vec![Subject {
                    kind: "User".to_owned(),
                    user: Some(Box::new(UserSubject {
                        name: user_name.to_owned(),
                    })),
                    group: None,
                    service_account: None,
                }]),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["*".to_owned()]),
                    api_groups: Some(vec!["*".to_owned()]),
                    resources: Some(vec!["*".to_owned()]),
                    cluster_scope: true,
                    namespaces: Some(vec!["*".to_owned()]),
                }],
                non_resource_rules: vec![NonResourcePolicyRule {
                    verbs: Some(vec!["*".to_owned()]),
                    non_resource_urls: Some(vec!["*".to_owned()]),
                }],
            }],
        },
        ..FlowSchema::default()
    }
}

/// One admitted request as the API server runs it: classify + acquire, write
/// both PF UID response headers, release. Returns `is_exempt`.
fn admit_once(ctrl: &ApfController, req: &RequestInfo, headers: &mut HeaderMap) -> bool {
    headers.clear();
    let permit = poll_once_ready(ctrl.acquire(req, WorkEstimate::single()))
        .expect("probed request must be admitted");
    permit.write_http_headers(headers);
    let is_exempt = permit.classification().is_exempt;
    drop(black_box(permit));
    is_exempt
}

/// Steady-state allocations of [`admit_once`] (after one warm-up request).
fn admitted_request_allocs(
    ctrl: &ApfController,
    req: &RequestInfo,
    headers: &mut HeaderMap,
) -> (bool, usize) {
    let warm_exempt = admit_once(ctrl, req, headers);
    let (is_exempt, n) = count_allocs(|| admit_once(ctrl, req, headers));
    assert_eq!(warm_exempt, is_exempt);
    assert_eq!(headers.len(), 2, "both PF UID headers must be written");
    (is_exempt, n)
}

#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn request_path_allocs_exempt_and_limited_fast_path() {
    // Sanity-check the TLS counter itself.
    let (boxed, sanity) = count_allocs(|| black_box(Box::new([7u8; 64])));
    drop(boxed);
    assert!(sanity >= 1);

    let ctrl = ApfController::with_bootstrap(ApfConfig::default());
    let mut headers = HeaderMap::new();

    // `exempt` FlowSchema (group `system:masters`) -> lock-free `exempt` level.
    let exempt_req = RequestInfo::resource("admin", "get", "", "pods")
        .with_namespace("default")
        .with_group(GROUP_SYSTEM_MASTERS)
        .with_group(GROUP_SYSTEM_AUTHENTICATED);
    let (is_exempt, n) = admitted_request_allocs(&ctrl, &exempt_req, &mut headers);
    assert!(is_exempt);
    const EXEMPT_REQUEST_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= EXEMPT_REQUEST_ALLOCS_BUDGET,
        "EXEMPT_REQUEST_ALLOCS measured {n}"
    );

    // `service-accounts` FlowSchema (`ByUser`) -> limited level, CAS fast path.
    let sa_req = RequestInfo::resource("system:serviceaccount:default:app", "list", "", "pods")
        .with_namespace("default")
        .with_group(GROUP_SYSTEM_SERVICE_ACCOUNTS)
        .with_group("system:serviceaccounts:default")
        .with_group(GROUP_SYSTEM_AUTHENTICATED);
    let (is_exempt, n) = admitted_request_allocs(&ctrl, &sa_req, &mut headers);
    assert!(!is_exempt);
    const LIMITED_FAST_REQUEST_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= LIMITED_FAST_REQUEST_ALLOCS_BUDGET,
        "LIMITED_FAST_REQUEST_ALLOCS measured {n}"
    );
}

#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn borrowing_slow_path_allocs() {
    //   owner:    nominal=6, lendable=50% => min=3 (idle donor)
    //   borrower: nominal=6, lendable=0%, borrowing_limit=50% => max=9
    let pls = vec![
        limited_pl("owner", 10, 50, 0, Some(queue_cfg(8, 2, 16))),
        limited_pl("borrower", 10, 0, 50, Some(queue_cfg(8, 2, 16))),
        limited_pl(PL_CATCH_ALL, 0, 0, 0, None),
    ];
    let fss = vec![
        by_user_fs("fs-owner", "owner", 10, "owner-user"),
        by_user_fs("fs-borrower", "borrower", 20, "borrower-user"),
    ];
    let ctrl = ApfController::new(config(12), &fss, &pls);
    let nominal = ctrl.level_stats("borrower").expect("borrower").nominal_cl;
    assert!(nominal >= 1);
    let req = RequestInfo::resource("borrower-user", "get", "", "pods").with_namespace("ns");

    // Fill the borrower's own nominal seats on the CAS fast path (also warms
    // classification for this user).
    let mut held = Vec::new();
    for _ in 0..nominal {
        held.push(
            poll_once_ready(ctrl.acquire(&req, WorkEstimate::single())).expect("nominal seat"),
        );
    }
    assert_eq!(
        ctrl.level_stats("borrower").expect("borrower").seats_in_use,
        nominal
    );

    // The next seat is borrowed from the idle `owner` level on the slow path.
    let (permit, n) = count_allocs(|| poll_once_ready(ctrl.acquire(&req, WorkEstimate::single())));
    let permit = permit.expect("seat borrowed from the idle owner level");
    assert_eq!(
        ctrl.level_stats("borrower")
            .expect("borrower")
            .borrowed_seats,
        1
    );
    const BORROW_SLOW_PATH_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= BORROW_SLOW_PATH_ALLOCS_BUDGET,
        "BORROW_SLOW_PATH_ALLOCS measured {n}"
    );
    drop(permit);
    drop(held);
}

#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn reject_429_path_allocs() {
    let pls = vec![
        limited_pl("rej", 10, 0, 0, None),
        limited_pl(PL_CATCH_ALL, 0, 0, 0, None),
    ];
    let fss = vec![by_user_fs("fs-rej", "rej", 10, "rej-user")];
    let ctrl = ApfController::new(config(4), &fss, &pls);
    let nominal = ctrl.level_stats("rej").expect("rej").nominal_cl;
    assert!(nominal >= 1);
    let req = RequestInfo::resource("rej-user", "get", "", "pods").with_namespace("ns");

    let mut held = Vec::new();
    for _ in 0..nominal {
        held.push(
            poll_once_ready(ctrl.acquire(&req, WorkEstimate::single())).expect("nominal seat"),
        );
    }

    // Warm the reject path once, then count one rejection + its `429` response.
    let warm = poll_once_ready(ctrl.acquire(&req, WorkEstimate::single()))
        .expect_err("over-limit request must be rejected");
    drop(warm.to_status_json_response());
    let (resp, n) = count_allocs(|| {
        let err = poll_once_ready(ctrl.acquire(&req, WorkEstimate::single()))
            .expect_err("over-limit request must be rejected");
        err.to_status_json_response()
    });
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers().len(), 4);
    const REJECT_429_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= REJECT_429_ALLOCS_BUDGET,
        "REJECT_429_ALLOCS measured {n}"
    );
    drop(resp);
    drop(held);
}

#[tokio::test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
async fn queued_waiter_snapshot_pins() {
    let pls = vec![
        limited_pl("q", 10, 0, 0, Some(queue_cfg(4, 1, 8))),
        limited_pl(PL_CATCH_ALL, 0, 0, 0, None),
    ];
    let fss = vec![by_user_fs("fs-q", "q", 10, "q-user")];
    let ctrl = Arc::new(ApfController::new(config(1), &fss, &pls));
    let req = RequestInfo::resource("q-user", "get", "", "pods").with_namespace("ns");
    assert_eq!(ctrl.level_stats("q").expect("q").nominal_cl, 1);

    let holder = ctrl
        .acquire(&req, WorkEstimate::single())
        .await
        .expect("first seat");
    let waiter_ctrl = Arc::clone(&ctrl);
    let waiter_req = req.clone();
    let waiter = tokio::spawn(async move {
        waiter_ctrl
            .acquire(&waiter_req, WorkEstimate::single())
            .await
    });
    for _ in 0..1_000 {
        if ctrl.level_stats("q").expect("q").queued_requests == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(ctrl.level_stats("q").expect("q").queued_requests, 1);

    // One strong reference is the store's and one is `snap`; every other one
    // is pinned by an in-flight `acquire` future (here: the queued waiter).
    let snap = ctrl.snapshot();
    let pins = Arc::strong_count(&snap) - 2;
    drop(snap);
    const QUEUED_WAITER_SNAPSHOT_PINS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        pins <= QUEUED_WAITER_SNAPSHOT_PINS_BUDGET,
        "QUEUED_WAITER_SNAPSHOT_PINS measured {pins}"
    );

    drop(holder);
    let permit = waiter
        .await
        .expect("waiter task join")
        .expect("waiter dispatched after the holder released");
    drop(permit);
}

#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn acquire_future_sizes() {
    let ctrl = ApfController::with_bootstrap(ApfConfig::default());
    let req = RequestInfo::resource("admin", "get", "", "pods");

    let n = core::mem::size_of_val(&ctrl.acquire(&req, WorkEstimate::single()));
    const ACQUIRE_FUTURE_BYTES_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= ACQUIRE_FUTURE_BYTES_BUDGET,
        "ACQUIRE_FUTURE_BYTES measured {n}"
    );

    let n = core::mem::size_of_val(&ctrl.admit_request(&req, WorkEstimate::single()));
    const ADMIT_REQUEST_FUTURE_BYTES_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= ADMIT_REQUEST_FUTURE_BYTES_BUDGET,
        "ADMIT_REQUEST_FUTURE_BYTES measured {n}"
    );
}
