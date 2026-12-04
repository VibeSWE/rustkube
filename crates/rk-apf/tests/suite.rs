//! Consolidated integration & property test suite for `rk-apf`.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use http::{HeaderMap, StatusCode};
use proptest::prelude::*;
use rk_apf::{
    ApfConfig, ApfController, CONDITION_DANGLING, CONDITION_FLOW_SCHEMA_REFERENCE,
    CONDITION_STATUS_FALSE, CONDITION_STATUS_TRUE, DISTINGUISHER_BY_USER, Dealer, FS_CATCH_ALL,
    FS_ENDPOINT_CONTROLLER, FS_EXEMPT, FS_GLOBAL_DEFAULT, FS_KUBE_CONTROLLER_MANAGER,
    FS_KUBE_SCHEDULER, FS_KUBE_SYSTEM_SERVICE_ACCOUNTS, FS_PROBES, FS_SERVICE_ACCOUNTS,
    FS_SYSTEM_LEADER_ELECTION, FS_SYSTEM_NODE_HIGH, FS_SYSTEM_NODES, FS_WORKLOAD_LEADER_ELECTION,
    HEADER_FLOW_SCHEMA_UID, HEADER_PRIORITY_LEVEL_UID, HEADER_RETRY_AFTER, LIMIT_RESPONSE_QUEUE,
    LIMIT_RESPONSE_REJECT, PL_CATCH_ALL, PL_EXEMPT, PL_GLOBAL_DEFAULT, PL_LEADER_ELECTION,
    PL_NODE_HIGH, PL_SYSTEM, PL_WORKLOAD_HIGH, PL_WORKLOAD_LOW, PRIORITY_LEVEL_TYPE_LIMITED,
    REASON_FOUND, REASON_NOT_FOUND, REASON_REFERENCED, REASON_UNREFERENCED, RejectReason,
    RequestInfo, WorkEstimate, bootstrap_flow_schemas, bootstrap_priority_level_configurations,
    flow_hash, flow_schema_uid, priority_level_uid,
};
use rk_api_flowcontrol::{
    FlowDistinguisherMethod, FlowSchema, FlowSchemaSpec, GroupSubject, LimitResponse,
    LimitedPriorityLevelConfiguration, NonResourcePolicyRule, PolicyRulesWithSubjects,
    PriorityLevelConfiguration, PriorityLevelConfigurationReference,
    PriorityLevelConfigurationSpec, QueuingConfiguration, ResourcePolicyRule, Subject, UserSubject,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{
    GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_NODES,
    GROUP_SYSTEM_UNAUTHENTICATED, Identity, USER_ANONYMOUS, USER_KUBE_CONTROLLER_MANAGER,
    USER_KUBE_SCHEDULER,
};
use rk_metrics::{ApiserverMetrics, FlowControlRejectReason};
use tokio::sync::{Barrier, watch};

// ---------------------------------------------------------------------------
// Helpers for custom PriorityLevelConfiguration & FlowSchema test fixtures
// ---------------------------------------------------------------------------

fn custom_limited_queue_pl(
    name: &str,
    shares: i32,
    lendable_pct: i32,
    borrow_limit_pct: Option<i32>,
    queues: i32,
    hand_size: i32,
    queue_length_limit: i32,
) -> PriorityLevelConfiguration {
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
                    type_: LIMIT_RESPONSE_QUEUE.to_owned(),
                    queuing: Some(Box::new(QueuingConfiguration {
                        queues,
                        hand_size,
                        queue_length_limit,
                    })),
                },
                lendable_percent: Some(lendable_pct),
                borrowing_limit_percent: borrow_limit_pct,
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    }
}

fn custom_limited_reject_pl(name: &str, shares: i32) -> PriorityLevelConfiguration {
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
                    type_: LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(0),
                borrowing_limit_percent: Some(0),
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    }
}

fn custom_user_fs(
    name: &str,
    pl_name: &str,
    precedence: i32,
    user_name: &str,
    distinguisher: Option<&str>,
) -> FlowSchema {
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
            distinguisher_method: distinguisher.map(|t| {
                Box::new(FlowDistinguisherMethod {
                    type_: t.to_owned(),
                })
            }),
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

// ---------------------------------------------------------------------------
// 1. Bootstrap FlowSchemas & PriorityLevelConfigurations + Status Conditions
// ---------------------------------------------------------------------------

#[test]
fn bootstrap_completeness_ordering_uids_and_status_conditions() {
    let pls = bootstrap_priority_level_configurations();
    let fss = bootstrap_flow_schemas();

    assert_eq!(pls.len(), 8);
    assert_eq!(fss.len(), 13);

    let expected_pls: BTreeSet<&str> = [
        PL_EXEMPT,
        PL_CATCH_ALL,
        PL_SYSTEM,
        PL_NODE_HIGH,
        PL_LEADER_ELECTION,
        PL_WORKLOAD_HIGH,
        PL_WORKLOAD_LOW,
        PL_GLOBAL_DEFAULT,
    ]
    .into_iter()
    .collect();
    let actual_pls: BTreeSet<&str> = pls.iter().map(|p| p.metadata.name.as_str()).collect();
    assert_eq!(actual_pls, expected_pls);

    // Deterministic RFC 4122 UUIDs (unique across all 21 bootstrap objects).
    let mut all_uids = BTreeSet::new();
    for pl in &pls {
        assert_eq!(pl.metadata.uid.len(), 36);
        assert_eq!(pl.metadata.uid, priority_level_uid(&pl.metadata.name));
        assert!(all_uids.insert(pl.metadata.uid.clone()));
    }
    for fs in &fss {
        assert_eq!(fs.metadata.uid.len(), 36);
        assert_eq!(fs.metadata.uid, flow_schema_uid(&fs.metadata.name));
        assert!(all_uids.insert(fs.metadata.uid.clone()));
    }
    assert_eq!(all_uids.len(), 21);

    let ctrl = ApfController::with_bootstrap(ApfConfig::default());
    let snap = ctrl.snapshot();

    // Active schemas must be sorted by `(matchingPrecedence, name)` ascending.
    let ordered_names: Vec<&str> = snap
        .classifier()
        .flow_schemas()
        .iter()
        .map(|s| s.name.as_ref())
        .collect();
    assert_eq!(
        ordered_names,
        vec![
            FS_EXEMPT,
            FS_PROBES,
            FS_SYSTEM_LEADER_ELECTION,
            FS_ENDPOINT_CONTROLLER,
            FS_WORKLOAD_LEADER_ELECTION,
            FS_SYSTEM_NODE_HIGH,
            FS_SYSTEM_NODES,
            FS_KUBE_CONTROLLER_MANAGER,
            FS_KUBE_SCHEDULER,
            FS_KUBE_SYSTEM_SERVICE_ACCOUNTS,
            FS_SERVICE_ACCOUNTS,
            FS_GLOBAL_DEFAULT,
            FS_CATCH_ALL,
        ]
    );

    // Every bootstrap FlowSchema has `Dangling=False (Found)`.
    let fs_statuses = ctrl.flow_schema_statuses();
    assert_eq!(fs_statuses.len(), 13);
    for (name, status) in &fs_statuses {
        let cond = status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_DANGLING)
            .unwrap_or_else(|| panic!("missing Dangling condition on {name}"));
        assert_eq!(cond.status, CONDITION_STATUS_FALSE);
        assert_eq!(cond.reason, REASON_FOUND);
    }

    // Every bootstrap PriorityLevelConfiguration has `FlowSchemaReference=True (Referenced)`.
    let pl_statuses = ctrl.priority_level_statuses();
    assert_eq!(pl_statuses.len(), 8);
    for (name, status) in &pl_statuses {
        let cond = status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_FLOW_SCHEMA_REFERENCE)
            .unwrap_or_else(|| panic!("missing FlowSchemaReference condition on {name}"));
        assert_eq!(cond.status, CONDITION_STATUS_TRUE);
        assert_eq!(cond.reason, REASON_REFERENCED);
    }
}

#[test]
fn dangling_flow_schema_and_unreferenced_priority_level_conditions() {
    let mut fss = bootstrap_flow_schemas();
    let mut pls = bootstrap_priority_level_configurations();

    // High-precedence schema pointing at a nonexistent priority level.
    fss.push(custom_user_fs(
        "broken-schema",
        "does-not-exist",
        5,
        "alice",
        Some(DISTINGUISHER_BY_USER),
    ));
    // Unused priority level referenced by no FlowSchema.
    pls.push(custom_limited_queue_pl("orphan-pl", 10, 0, None, 8, 2, 10));

    let ctrl = ApfController::new(ApfConfig::default(), &fss, &pls);

    let fs_statuses = ctrl.flow_schema_statuses();
    let broken_cond = fs_statuses["broken-schema"]
        .conditions
        .iter()
        .find(|c| c.type_ == CONDITION_DANGLING)
        .expect("Dangling condition");
    assert_eq!(broken_cond.status, CONDITION_STATUS_TRUE);
    assert_eq!(broken_cond.reason, REASON_NOT_FOUND);

    let pl_statuses = ctrl.priority_level_statuses();
    let orphan_cond = pl_statuses["orphan-pl"]
        .conditions
        .iter()
        .find(|c| c.type_ == CONDITION_FLOW_SCHEMA_REFERENCE)
        .expect("FlowSchemaReference condition");
    assert_eq!(orphan_cond.status, CONDITION_STATUS_FALSE);
    assert_eq!(orphan_cond.reason, REASON_UNREFERENCED);

    // Dangling schema is skipped during classification; alice falls through to global-default.
    let req = RequestInfo::resource("alice", "get", "", "pods")
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("default");
    let cls = ctrl.classify(&req);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_GLOBAL_DEFAULT);
    assert_eq!(cls.priority_level_name.as_ref(), PL_GLOBAL_DEFAULT);
}

// ---------------------------------------------------------------------------
// 2. Classification tests (bootstrap rules, wildcards, subresources, catch-all)
// ---------------------------------------------------------------------------

#[test]
fn bootstrap_classification_covers_all_core_flows() {
    let ctrl = ApfController::with_bootstrap(ApfConfig::default());

    // 1. exempt (`system:masters`)
    let admin = RequestInfo::resource("kubernetes-admin", "delete", "", "pods")
        .with_groups([GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_AUTHENTICATED])
        .with_namespace("default");
    let cls = ctrl.classify(&admin);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_EXEMPT);
    assert_eq!(cls.priority_level_name.as_ref(), PL_EXEMPT);
    assert!(cls.is_exempt);
    assert_eq!(cls.distinguisher, "");

    // 2. probes (`/healthz`, `/readyz`, `/livez` GET only)
    for path in ["/healthz", "/readyz", "/livez"] {
        let probe = RequestInfo::non_resource(USER_ANONYMOUS, "get", path)
            .with_group(GROUP_SYSTEM_UNAUTHENTICATED);
        let cls = ctrl.classify(&probe);
        assert_eq!(cls.flow_schema_name.as_ref(), FS_PROBES);
        assert_eq!(cls.priority_level_name.as_ref(), PL_EXEMPT);
        assert!(cls.is_exempt);
    }
    // POST /healthz must NOT match `probes`; falls through to `global-default`.
    let post_probe = RequestInfo::non_resource(USER_ANONYMOUS, "post", "/healthz")
        .with_group(GROUP_SYSTEM_UNAUTHENTICATED);
    assert_eq!(
        ctrl.classify(&post_probe).flow_schema_name.as_ref(),
        FS_GLOBAL_DEFAULT
    );

    // 3. system-leader-election
    let kcm_lease = RequestInfo::resource(
        USER_KUBE_CONTROLLER_MANAGER,
        "update",
        "coordination.k8s.io",
        "leases",
    )
    .with_group(GROUP_SYSTEM_AUTHENTICATED)
    .with_namespace("kube-system")
    .with_name("kube-controller-manager");
    let cls = ctrl.classify(&kcm_lease);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_SYSTEM_LEADER_ELECTION);
    assert_eq!(cls.priority_level_name.as_ref(), PL_LEADER_ELECTION);
    assert!(!cls.is_exempt);
    assert_eq!(cls.distinguisher, USER_KUBE_CONTROLLER_MANAGER);

    // 4. endpoint-controller
    let ep_update = RequestInfo::resource(
        USER_KUBE_CONTROLLER_MANAGER,
        "update",
        "discovery.k8s.io",
        "endpointslices",
    )
    .with_group(GROUP_SYSTEM_AUTHENTICATED)
    .with_namespace("default");
    let cls = ctrl.classify(&ep_update);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_ENDPOINT_CONTROLLER);
    assert_eq!(cls.priority_level_name.as_ref(), PL_WORKLOAD_HIGH);

    // 5. workload-leader-election (non-kube-system SA updating leases)
    let tenant_lease = RequestInfo::resource(
        "system:serviceaccount:payments:operator",
        "update",
        "coordination.k8s.io",
        "leases",
    )
    .with_group(GROUP_SYSTEM_AUTHENTICATED)
    .with_namespace("payments");
    let cls = ctrl.classify(&tenant_lease);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_WORKLOAD_LEADER_ELECTION);
    assert_eq!(cls.priority_level_name.as_ref(), PL_LEADER_ELECTION);
    assert_eq!(cls.distinguisher, "system:serviceaccount:payments:operator");

    // 6. system-node-high (node updating its own node/status & kube-node-lease)
    let node_status = RequestInfo::resource("system:node:worker-1", "patch", "", "nodes")
        .with_groups([GROUP_SYSTEM_NODES, GROUP_SYSTEM_AUTHENTICATED])
        .with_subresource("status")
        .with_name("worker-1");
    let cls = ctrl.classify(&node_status);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_SYSTEM_NODE_HIGH);
    assert_eq!(cls.priority_level_name.as_ref(), PL_NODE_HIGH);

    let node_lease = RequestInfo::resource(
        "system:node:worker-1",
        "update",
        "coordination.k8s.io",
        "leases",
    )
    .with_groups([GROUP_SYSTEM_NODES, GROUP_SYSTEM_AUTHENTICATED])
    .with_namespace("kube-node-lease");
    assert_eq!(
        ctrl.classify(&node_lease).flow_schema_name.as_ref(),
        FS_SYSTEM_NODE_HIGH
    );

    // 7. system-nodes (node reading a secret falls past system-node-high -> system-nodes)
    let node_secret = RequestInfo::resource("system:node:worker-1", "get", "", "secrets")
        .with_groups([GROUP_SYSTEM_NODES, GROUP_SYSTEM_AUTHENTICATED])
        .with_namespace("default");
    let cls = ctrl.classify(&node_secret);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_SYSTEM_NODES);
    assert_eq!(cls.priority_level_name.as_ref(), PL_SYSTEM);

    // 8. kube-scheduler (ByNamespace distinguisher)
    let sched_pods = RequestInfo::resource(USER_KUBE_SCHEDULER, "list", "", "pods")
        .with_identity(&Identity::kube_scheduler())
        .with_namespace("prod");
    let cls = ctrl.classify(&sched_pods);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_KUBE_SCHEDULER);
    assert_eq!(cls.priority_level_name.as_ref(), PL_WORKLOAD_HIGH);
    assert_eq!(cls.distinguisher, "prod");

    // 9. kube-system-service-accounts vs service-accounts
    let coredns = RequestInfo::resource(
        "system:serviceaccount:kube-system:coredns",
        "list",
        "discovery.k8s.io",
        "endpointslices",
    )
    .with_group(GROUP_SYSTEM_AUTHENTICATED)
    .with_namespace("default");
    assert_eq!(
        ctrl.classify(&coredns).flow_schema_name.as_ref(),
        FS_KUBE_SYSTEM_SERVICE_ACCOUNTS
    );

    let app_sa = RequestInfo::resource("system:serviceaccount:app:web", "list", "", "pods")
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("app");
    let cls = ctrl.classify(&app_sa);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_SERVICE_ACCOUNTS);
    assert_eq!(cls.priority_level_name.as_ref(), PL_WORKLOAD_LOW);
    assert_eq!(cls.distinguisher, "system:serviceaccount:app:web");

    // 10. global-default
    let human = RequestInfo::resource("dev-alice", "get", "apps", "deployments")
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("staging");
    let cls = ctrl.classify(&human);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_GLOBAL_DEFAULT);
    assert_eq!(cls.priority_level_name.as_ref(), PL_GLOBAL_DEFAULT);
    assert_eq!(cls.distinguisher, "dev-alice");

    // 11. catch-all fallback when user has no groups at all
    let ungrouped = RequestInfo::resource("ghost", "get", "", "pods").with_namespace("default");
    let cls = ctrl.classify(&ungrouped);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_CATCH_ALL);
    assert_eq!(cls.priority_level_name.as_ref(), PL_CATCH_ALL);
}

#[test]
fn custom_non_resource_wildcards_subresources_and_cluster_scope() {
    let pls = vec![custom_limited_queue_pl("custom-pl", 10, 0, None, 8, 2, 10)];
    let fs = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "custom-rules".to_owned(),
            uid: flow_schema_uid("custom-rules"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "custom-pl".to_owned(),
            },
            matching_precedence: 50,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: Some(vec![Subject {
                    kind: "Group".to_owned(),
                    user: None,
                    group: Some(Box::new(GroupSubject {
                        name: "*".to_owned(),
                    })),
                    service_account: None,
                }]),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["get".to_owned()]),
                    api_groups: Some(vec!["".to_owned()]),
                    resources: Some(vec!["pods/log".to_owned(), "*/scale".to_owned()]),
                    cluster_scope: false,
                    namespaces: Some(vec!["team-*".to_owned(), "prod".to_owned()]),
                }],
                non_resource_rules: vec![NonResourcePolicyRule {
                    verbs: Some(vec!["get".to_owned()]),
                    non_resource_urls: Some(vec!["/apis/*".to_owned(), "/metrics".to_owned()]),
                }],
            }],
        },
        ..FlowSchema::default()
    };

    // Note: intentionally omit `catch-all` from input to prove total fallback.
    let ctrl = ApfController::new(ApfConfig::default(), &[fs], &pls);

    // Exact subresource `pods/log` in `prod` matches.
    let pod_log = RequestInfo::resource("bob", "get", "", "pods")
        .with_subresource("log")
        .with_namespace("prod");
    assert_eq!(
        ctrl.classify(&pod_log).flow_schema_name.as_ref(),
        "custom-rules"
    );

    // `pods` without subresource must NOT match `pods/log` -> falls back to `catch-all`.
    let pod_plain = RequestInfo::resource("bob", "get", "", "pods").with_namespace("prod");
    assert_eq!(
        ctrl.classify(&pod_plain).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );

    // `*/scale` matches `replicationcontrollers/scale`.
    let rc_scale = RequestInfo::resource("bob", "get", "", "replicationcontrollers")
        .with_subresource("scale")
        .with_namespace("prod");
    assert_eq!(
        ctrl.classify(&rc_scale).flow_schema_name.as_ref(),
        "custom-rules"
    );

    // Cluster-scoped request must NOT match when `clusterScope == false`.
    let cluster_req = RequestInfo::resource("bob", "get", "", "pods").with_subresource("log");
    assert_eq!(
        ctrl.classify(&cluster_req).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );

    // Non-resource prefix wildcard `/apis/*` matches `/apis/v1`, NOT `/apis2`.
    let apis_v1 = RequestInfo::non_resource("bob", "GET", "/apis/v1");
    assert_eq!(
        ctrl.classify(&apis_v1).flow_schema_name.as_ref(),
        "custom-rules"
    );

    let apis2 = RequestInfo::non_resource("bob", "get", "/apis2");
    assert_eq!(
        ctrl.classify(&apis2).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );

    let metrics = RequestInfo::non_resource("bob", "get", "/metrics");
    assert_eq!(
        ctrl.classify(&metrics).flow_schema_name.as_ref(),
        "custom-rules"
    );
}

// ---------------------------------------------------------------------------
// 3. HTTP Header Emission on Exempt, Limited, and 429 Rejected Responses
// ---------------------------------------------------------------------------

#[tokio::test]
async fn emits_pf_headers_on_exempt_limited_and_429_responses() {
    let api_metrics = Arc::new(ApiserverMetrics::new());
    let pls = vec![custom_limited_reject_pl("tight-reject", 1)];
    let fss = vec![custom_user_fs("tight-fs", "tight-reject", 10, "bob", None)];

    let mut all_pls = bootstrap_priority_level_configurations();
    all_pls.extend(pls);
    let mut all_fss = bootstrap_flow_schemas();
    all_fss.extend(fss);

    let ctrl = ApfController::new(
        ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_millis(50),
            default_retry_after_secs: 3,
            apiserver_metrics: Some(Arc::clone(&api_metrics)),
        },
        &all_fss,
        &all_pls,
    );

    // Exempt request via `handle()`
    let admin = RequestInfo::resource("admin", "get", "", "pods")
        .with_group(GROUP_SYSTEM_MASTERS)
        .with_namespace("default");
    let handled = ctrl
        .handle(&admin, WorkEstimate::single(), async |permit| {
            assert!(permit.classification().is_exempt);
            "ok-exempt"
        })
        .await
        .expect("exempt dispatch");
    assert_eq!(handled.value, "ok-exempt");
    let mut exempt_headers = HeaderMap::new();
    handled.write_http_headers(&mut exempt_headers);
    assert_eq!(
        exempt_headers
            .get(HEADER_FLOW_SCHEMA_UID)
            .and_then(|v| v.to_str().ok()),
        Some(flow_schema_uid(FS_EXEMPT).as_str())
    );
    assert_eq!(
        exempt_headers
            .get(HEADER_PRIORITY_LEVEL_UID)
            .and_then(|v| v.to_str().ok()),
        Some(priority_level_uid(PL_EXEMPT).as_str())
    );

    // Limited request holding the sole seat on `tight-reject`
    let bob = RequestInfo::resource("bob", "get", "", "pods").with_namespace("default");
    let permit = ctrl
        .acquire(&bob, WorkEstimate::single())
        .await
        .expect("first seat succeeds");
    let mut ok_headers = HeaderMap::new();
    permit.write_http_headers(&mut ok_headers);
    assert_eq!(
        ok_headers
            .get(HEADER_FLOW_SCHEMA_UID)
            .and_then(|v| v.to_str().ok()),
        Some(flow_schema_uid("tight-fs").as_str())
    );
    assert_eq!(
        ok_headers
            .get(HEADER_PRIORITY_LEVEL_UID)
            .and_then(|v| v.to_str().ok()),
        Some(priority_level_uid("tight-reject").as_str())
    );

    // Second concurrent request rejects with 429 + Retry-After + PF UID headers.
    let err = ctrl
        .acquire(&bob, WorkEstimate::single())
        .await
        .expect_err("second request must be rejected");
    assert_eq!(err.http_status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err.reason(), RejectReason::ConcurrencyLimit);
    assert_eq!(err.retry_after_secs(), 3);

    let mut err_headers = HeaderMap::new();
    err.write_http_headers(&mut err_headers);
    assert_eq!(
        err_headers
            .get(HEADER_FLOW_SCHEMA_UID)
            .and_then(|v| v.to_str().ok()),
        Some(flow_schema_uid("tight-fs").as_str())
    );
    assert_eq!(
        err_headers
            .get(HEADER_PRIORITY_LEVEL_UID)
            .and_then(|v| v.to_str().ok()),
        Some(priority_level_uid("tight-reject").as_str())
    );
    assert_eq!(
        err_headers
            .get(HEADER_RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );
    assert_eq!(
        api_metrics
            .flowcontrol_rejected_total
            .get(FlowControlRejectReason::ConcurrencyLimit)
            .get(),
        1
    );

    drop(permit);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
}

// ---------------------------------------------------------------------------
// 4. Shuffle-sharding distribution & no-duplicate hand property tests
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_shuffle_sharding_hands_are_distinct_sorted_and_in_bounds(
        deck_size in 1usize..=128,
        hand_frac in 1usize..=48,
        seed in any::<u64>(),
    ) {
        let hand_size = hand_frac.min(deck_size);
        let dealer = Dealer::try_new(deck_size, hand_size).expect("valid dealer");
        let hand = dealer.deal(seed);
        let hand2 = dealer.deal(seed);
        let slice = hand.as_slice();

        prop_assert_eq!(slice.len(), hand_size);
        prop_assert_eq!(hand2.as_slice(), slice);

        for pair in slice.windows(2) {
            prop_assert!(pair[0] < pair[1], "hand must be strictly ascending (no duplicates)");
        }
        for &idx in slice {
            prop_assert!(idx < deck_size);
        }
    }
}

#[test]
fn shuffle_sharding_uniform_distribution_across_deck() {
    let deck = 64usize;
    let hand_size = 6usize;
    let dealer = Dealer::try_new(deck, hand_size).expect("valid dealer");
    let mut counts = vec![0usize; deck];
    let samples = 10_000usize;
    let uid = flow_schema_uid(FS_SERVICE_ACCOUNTS);

    for i in 0..samples {
        let h = flow_hash(&uid, &format!("system:serviceaccount:ns-{i}:worker"));
        for &q in dealer.deal(h).as_slice() {
            counts[q] += 1;
        }
    }

    let expected = (samples * hand_size) / deck; // 937
    for (q, &c) in counts.iter().enumerate() {
        assert!(
            c > expected * 7 / 10 && c < expected * 13 / 10,
            "queue {q} skewed: got {c}, expected ~{expected}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Fair Queuing, Seat Borrowing, Cap Enforcement & Owner-First Reclamation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn seat_lending_borrowing_cap_and_owner_first_reclamation() {
    // Two equal levels:
    //   owner:    nominal=6, lendable=50% => min=3, max_lend=3
    //   borrower: nominal=6, lendable=0%, borrowing_limit=50% => max_borrow=3, max=9
    let pls = vec![
        custom_limited_queue_pl("owner", 10, 50, Some(0), 8, 2, 16),
        custom_limited_queue_pl("borrower", 10, 0, Some(50), 8, 2, 16),
    ];
    let fss = vec![
        custom_user_fs(
            "fs-owner",
            "owner",
            10,
            "owner-user",
            Some(DISTINGUISHER_BY_USER),
        ),
        custom_user_fs(
            "fs-borrower",
            "borrower",
            20,
            "borrower-user",
            Some(DISTINGUISHER_BY_USER),
        ),
    ];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 12,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    let owner_stats = ctrl.level_stats("owner").expect("owner stats");
    let borrower_stats = ctrl.level_stats("borrower").expect("borrower stats");
    assert_eq!(owner_stats.nominal_cl, 6);
    assert_eq!(owner_stats.min_cl, 3);
    assert_eq!(borrower_stats.nominal_cl, 6);
    assert_eq!(borrower_stats.max_cl, 9);

    let owner_req = RequestInfo::resource("owner-user", "get", "", "pods").with_namespace("ns");
    let borrower_req =
        RequestInfo::resource("borrower-user", "get", "", "pods").with_namespace("ns");

    // 1. While `owner` is idle, `borrower` claims its 6 nominal + 3 borrowed = 9 seats.
    let mut borrower_permits = Vec::new();
    for _ in 0..9 {
        let p = ctrl
            .acquire(&borrower_req, WorkEstimate::single())
            .await
            .expect("borrower should acquire up to max_cl=9");
        borrower_permits.push(p);
    }
    let b_stats = ctrl.level_stats("borrower").expect("borrower stats");
    assert_eq!(b_stats.seats_in_use, 9);
    assert_eq!(b_stats.borrowed_seats, 3);
    assert!(ctrl.metrics().borrowed_events_total >= 3);

    // 2. A 10th `borrower` request exceeds `borrowingLimitPercent=50%` (max=9) and must queue.
    let ctrl_b10 = Arc::clone(&ctrl);
    let b_req_10 = borrower_req.clone();
    let b10_dispatched = Arc::new(AtomicUsize::new(0));
    let b10_flag = Arc::clone(&b10_dispatched);
    let b10_task = tokio::spawn(async move {
        let p = ctrl_b10
            .acquire(&b_req_10, WorkEstimate::single())
            .await
            .expect("b10 eventually acquires");
        b10_flag.store(1, Ordering::SeqCst);
        p
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(b10_dispatched.load(Ordering::SeqCst), 0);
    assert_eq!(ctrl.level_stats("borrower").unwrap().queued_requests, 1);

    // 3. `owner` immediately gets its 3 protected `min_cl` seats even while `borrower` holds 9!
    let mut owner_permits = Vec::new();
    for _ in 0..3 {
        let p = ctrl
            .acquire(&owner_req, WorkEstimate::single())
            .await
            .expect("owner min_cl seats are always immediately available");
        owner_permits.push(p);
    }
    assert_eq!(ctrl.level_stats("owner").unwrap().seats_in_use, 3);

    // 4. `owner` now requests its 4th seat (reclaiming from `borrower`); total pool is 12/12,
    //    so `owner` queues briefly.
    let ctrl_o4 = Arc::clone(&ctrl);
    let o_req_4 = owner_req.clone();
    let o4_dispatched = Arc::new(AtomicUsize::new(0));
    let o4_flag = Arc::clone(&o4_dispatched);
    let o4_task = tokio::spawn(async move {
        let p = ctrl_o4
            .acquire(&o_req_4, WorkEstimate::single())
            .await
            .expect("owner reclaims seat");
        o4_flag.store(1, Ordering::SeqCst);
        p
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(o4_dispatched.load(Ordering::SeqCst), 0);
    assert_eq!(ctrl.level_stats("owner").unwrap().queued_requests, 1);

    // 5. Release ONE seat from `borrower`: `owner` MUST reclaim it FIRST (not `b10`)!
    drop(borrower_permits.pop());
    let o4_permit = tokio::time::timeout(Duration::from_millis(500), o4_task)
        .await
        .expect("owner must reclaim promptly")
        .expect("o4 join");
    assert_eq!(o4_dispatched.load(Ordering::SeqCst), 1);
    assert_eq!(
        b10_dispatched.load(Ordering::SeqCst),
        0,
        "borrower must not steal a seat needed by reclaiming owner"
    );
    assert_eq!(ctrl.level_stats("owner").unwrap().seats_in_use, 4);
    assert_eq!(ctrl.level_stats("borrower").unwrap().seats_in_use, 8);

    // Release remaining permits so `b10` completes cleanly.
    drop(o4_permit);
    drop(owner_permits);
    drop(borrower_permits);

    let b10_permit = tokio::time::timeout(Duration::from_millis(500), b10_task)
        .await
        .expect("b10 finishes once pool drains")
        .expect("b10 join");
    drop(b10_permit);

    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_borrowed_seats, 0);
    assert_eq!(m.current_queued, 0);
}

#[tokio::test]
async fn queue_full_and_timeout_rejections_and_fqsr_isolation() {
    let api_metrics = Arc::new(ApiserverMetrics::new());
    let pls = vec![custom_limited_queue_pl("small-q", 10, 0, Some(0), 16, 2, 1)];
    let fss = vec![custom_user_fs(
        "small-fs",
        "small-q",
        10,
        "*",
        Some(DISTINGUISHER_BY_USER),
    )];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_millis(80),
            default_retry_after_secs: 2,
            apiserver_metrics: Some(Arc::clone(&api_metrics)),
        },
        &fss,
        &pls,
    ));

    let flooder = RequestInfo::resource("flooder", "get", "", "pods").with_namespace("default");
    let blocker = ctrl
        .acquire(&flooder, WorkEstimate::single())
        .await
        .expect("sole seat");

    // With `hand_size = 2` and `queue_length_limit = 1`, `flooder` can enqueue at
    // most 2 waiting requests across its 2-queue hand; the 3rd must hit QueueFull.
    let mut waiters = Vec::new();
    for _ in 0..2 {
        let c = Arc::clone(&ctrl);
        let r = flooder.clone();
        waiters.push(tokio::spawn(async move {
            c.acquire(&r, WorkEstimate::single()).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(ctrl.level_stats("small-q").unwrap().queued_requests, 2);

    let overflow_err = ctrl
        .acquire(&flooder, WorkEstimate::single())
        .await
        .expect_err("3rd queued request for same hand must fail QueueFull");
    assert_eq!(overflow_err.reason(), RejectReason::QueueFull);
    assert_eq!(overflow_err.http_status(), StatusCode::TOO_MANY_REQUESTS);

    // Meanwhile an independent user gets a different shuffle-sharded hand and
    // is NOT rejected with QueueFull even though flooder's hand is 100% full!
    let good_user = RequestInfo::resource("good-user", "get", "", "pods").with_namespace("default");
    let c_good = Arc::clone(&ctrl);
    let r_good = good_user.clone();
    let good_task =
        tokio::spawn(async move { c_good.acquire(&r_good, WorkEstimate::single()).await });

    // Let the flooder waiters time out (80ms wait limit).
    for w in waiters {
        let res = w.await.expect("join waiter");
        let err = res.expect_err("waiter must time out while blocker holds seat");
        assert_eq!(err.reason(), RejectReason::Timeout);
    }
    let good_res = good_task.await.expect("join good");
    assert_eq!(
        good_res.expect_err("timed out").reason(),
        RejectReason::Timeout
    );

    drop(blocker);

    let m = ctrl.metrics();
    assert_eq!(m.rejected_queue_full, 1);
    assert_eq!(m.rejected_timeout, 3);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(
        api_metrics
            .flowcontrol_rejected_total
            .get(FlowControlRejectReason::QueueFull)
            .get(),
        1
    );
    assert_eq!(
        api_metrics
            .flowcontrol_rejected_total
            .get(FlowControlRejectReason::Timeout)
            .get(),
        3
    );
}

// ---------------------------------------------------------------------------
// 6. Watch-Init Seat Accounting, Tail Latency & Cancellation/Drop Safety
// ---------------------------------------------------------------------------

#[tokio::test]
async fn watch_init_seats_and_tail_latency_and_cancellation_safety() {
    // Verify WorkEstimate formulas.
    assert_eq!(WorkEstimate::for_list(0).initial_seats, 1);
    assert_eq!(WorkEstimate::for_list(100).initial_seats, 1);
    assert_eq!(WorkEstimate::for_list(101).initial_seats, 2);
    assert_eq!(WorkEstimate::for_list(450).initial_seats, 5);
    assert_eq!(WorkEstimate::for_list(50_000).initial_seats, 10);
    assert_eq!(WorkEstimate::for_watch_init(400).initial_seats, 4);

    let pls = vec![custom_limited_queue_pl(
        "watch-pl",
        10,
        0,
        Some(0),
        8,
        2,
        64,
    )];
    let fss = vec![custom_user_fs(
        "watch-fs",
        "watch-pl",
        10,
        "*",
        Some(DISTINGUISHER_BY_USER),
    )];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 4,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    let watch_req = RequestInfo::resource("watcher", "watch", "", "pods").with_namespace("default");
    let get_req = RequestInfo::resource("reader", "get", "", "pods").with_namespace("default");

    // Watch-init occupies all 4 seats while streaming initial snapshot.
    let watch_permit = ctrl
        .acquire(&watch_req, WorkEstimate::for_watch_init(400))
        .await
        .expect("watch init acquires 4 seats");
    assert_eq!(watch_permit.seats_held(), 4);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 4);

    // Reader blocks while watch init holds all 4 seats.
    let c_reader = Arc::clone(&ctrl);
    let r_reader = get_req.clone();
    let reader_task =
        tokio::spawn(async move { c_reader.acquire(&r_reader, WorkEstimate::single()).await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().queued_requests, 1);

    // Transition watch to streaming mode: immediately drops seats 4 -> 0 and wakes reader!
    watch_permit.finish_watch_init();
    assert_eq!(watch_permit.seats_held(), 0);
    assert_eq!(
        watch_permit.classification().flow_schema_name.as_ref(),
        "watch-fs"
    );

    let reader_permit = tokio::time::timeout(Duration::from_millis(500), reader_task)
        .await
        .expect("reader wakes immediately on finish_watch_init")
        .expect("reader join")
        .expect("reader permit");
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 1);

    // Dropping `watch_permit` after `finish_watch_init` must be a safe no-op (no underflow!).
    drop(watch_permit);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 1);
    drop(reader_permit);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 0);

    // Mutating request tail latency (`final_seats = 2`, `additional_latency = 40ms`).
    let mut_work = WorkEstimate::new(3, 2, Duration::from_millis(40));
    let handled = ctrl
        .handle(&get_req, mut_work, async |p| {
            assert_eq!(p.seats_held(), 3);
            42u32
        })
        .await
        .expect("mutating handle");
    assert_eq!(handled.value, 42);
    // Immediately after `handle()` returns, 2 tail seats remain held.
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 2);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 0);

    // Cancellation / drop safety: hold all 4 seats, queue 40 futures, then abort/drop ALL of them!
    let mut holders = Vec::new();
    for _ in 0..4 {
        holders.push(
            ctrl.acquire(&get_req, WorkEstimate::single())
                .await
                .expect("holder"),
        );
    }

    let mut aborted_tasks = Vec::new();
    for i in 0..40 {
        let c = Arc::clone(&ctrl);
        let req = RequestInfo::resource(format!("cancel-user-{i}"), "get", "", "pods")
            .with_namespace("default");
        aborted_tasks.push(tokio::spawn(async move {
            drop(c.acquire(&req, WorkEstimate::single()).await);
        }));
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(ctrl.level_stats("watch-pl").unwrap().queued_requests > 0);

    for task in &aborted_tasks {
        task.abort();
    }
    for task in aborted_tasks {
        drop(task.await);
    }

    // Release holders and verify ZERO leaked seats and ZERO phantom queue entries.
    drop(holders);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 0);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().queued_requests, 0);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_queued, 0);
}

// ---------------------------------------------------------------------------
// 7. Starvation Resistance: Leader Election Never Starved Under Floods
// ---------------------------------------------------------------------------

#[tokio::test]
async fn leader_election_is_never_starved_under_global_default_and_workload_low_floods() {
    let ctrl = Arc::new(ApfController::with_bootstrap(ApfConfig {
        max_requests_inflight: 60,
        max_mutating_requests_inflight: 20,
        request_wait_limit: Duration::from_millis(200),
        default_retry_after_secs: 1,
        apiserver_metrics: None,
    }));

    // Verify `leader-election` has `lendablePercent == 0` => `min_cl == nominal_cl >= 1`.
    let le_stats = ctrl
        .level_stats(PL_LEADER_ELECTION)
        .expect("leader-election stats");
    assert!(le_stats.nominal_cl >= 1);
    assert_eq!(le_stats.min_cl, le_stats.nominal_cl);

    let (stop_tx, stop_rx) = watch::channel(false);
    let flood_started = Arc::new(Barrier::new(65)); // 64 flooders + test main

    // Spawn 64 concurrent flooding clients saturating `global-default` and
    // `workload-low` (including multi-seat watch-init requests!).
    let mut flood_tasks = Vec::new();
    for i in 0..64 {
        let c = Arc::clone(&ctrl);
        let mut rx = stop_rx.clone();
        let barrier = Arc::clone(&flood_started);
        flood_tasks.push(tokio::spawn(async move {
            let req = if i % 2 == 0 {
                RequestInfo::resource(format!("flood-human-{i}"), "list", "", "pods")
                    .with_group(GROUP_SYSTEM_AUTHENTICATED)
                    .with_namespace("default")
            } else {
                RequestInfo::resource(
                    format!("system:serviceaccount:noisy:bot-{i}"),
                    "watch",
                    "",
                    "pods",
                )
                .with_group(GROUP_SYSTEM_AUTHENTICATED)
                .with_namespace("noisy")
            };
            let work = if i % 3 == 0 {
                WorkEstimate::for_watch_init(500)
            } else {
                WorkEstimate::for_list(300)
            };
            let permit = c.acquire(&req, work).await;
            barrier.wait().await;
            if let Ok(p) = permit {
                drop(rx.wait_for(|&stopped| stopped).await);
                drop(p);
            }
        }));
    }

    // Wait until the flood has grabbed seats / filled queues.
    tokio::time::timeout(Duration::from_secs(2), flood_started.wait())
        .await
        .expect("flooders reach saturation barrier");

    // Now run 20 system-leader-election + 20 workload-leader-election requests
    // concurrently while the flood holds everything it can!
    let start = Instant::now();
    for i in 0..20 {
        let sys_le = RequestInfo::resource(
            USER_KUBE_CONTROLLER_MANAGER,
            "update",
            "coordination.k8s.io",
            "leases",
        )
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("kube-system")
        .with_name("kube-controller-manager");
        let h1 = ctrl
            .handle(&sys_le, WorkEstimate::single(), async |_| i)
            .await
            .expect("system-leader-election must NEVER starve");
        assert_eq!(
            h1.classification.flow_schema_name.as_ref(),
            FS_SYSTEM_LEADER_ELECTION
        );
        assert_eq!(
            h1.classification.priority_level_name.as_ref(),
            PL_LEADER_ELECTION
        );

        let wl_le = RequestInfo::resource(
            format!("system:serviceaccount:app:ctrl-{i}"),
            "update",
            "coordination.k8s.io",
            "leases",
        )
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("app");
        let h2 = ctrl
            .handle(&wl_le, WorkEstimate::single(), async |_| i)
            .await
            .expect("workload-leader-election must NEVER starve");
        assert_eq!(
            h2.classification.flow_schema_name.as_ref(),
            FS_WORKLOAD_LEADER_ELECTION
        );
        assert_eq!(
            h2.classification.priority_level_name.as_ref(),
            PL_LEADER_ELECTION
        );
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "40 leader-election renewals should complete promptly under flood, took {elapsed:?}"
    );

    // Tear down flood cleanly and assert zero leaked seats.
    stop_tx.send_replace(true);
    for task in flood_tasks {
        task.await.expect("flood task join");
    }
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_borrowed_seats, 0);
    assert_eq!(m.current_queued, 0);
}

// ---------------------------------------------------------------------------
// 8. Dynamic Hot-Reload (`SnapshotStore` atomic swap with in-flight requests)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dynamic_hot_reload_swaps_snapshot_safely_with_inflight_requests() {
    let ctrl = Arc::new(ApfController::with_bootstrap(ApfConfig {
        max_requests_inflight: 40,
        max_mutating_requests_inflight: 20,
        request_wait_limit: Duration::from_secs(2),
        default_retry_after_secs: 1,
        apiserver_metrics: None,
    }));
    assert_eq!(ctrl.generation(), 1);

    let canary = RequestInfo::resource("canary-bot", "get", "", "pods")
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("default");

    // Before reload: `canary-bot` classifies to `global-default`.
    let p_old = ctrl
        .acquire(&canary, WorkEstimate::single())
        .await
        .expect("old snapshot permit");
    assert_eq!(
        p_old.classification().flow_schema_name.as_ref(),
        FS_GLOBAL_DEFAULT
    );
    assert!(!p_old.classification().is_exempt);
    assert_eq!(ctrl.metrics().current_seats_in_use, 1);

    // Hot-reload while `p_old` is still in flight: promote `canary-bot` to `exempt`.
    let mut updated_fss = bootstrap_flow_schemas();
    updated_fss.push(custom_user_fs(
        "canary-exempt",
        PL_EXEMPT,
        3,
        "canary-bot",
        None,
    ));
    let pls = bootstrap_priority_level_configurations();
    let next_gen = ctrl.reload(&updated_fss, &pls);
    assert_eq!(next_gen, 2);
    assert_eq!(ctrl.generation(), 2);
    assert_eq!(ctrl.metrics().config_reloads_total, 1);

    // New requests immediately see generation 2 (`canary-exempt` / `exempt`).
    let handled_new = ctrl
        .handle(&canary, WorkEstimate::single(), async |p| {
            assert!(p.classification().is_exempt);
            "reloaded"
        })
        .await
        .expect("new snapshot dispatch");
    assert_eq!(handled_new.value, "reloaded");
    assert_eq!(
        handled_new.classification.flow_schema_name.as_ref(),
        "canary-exempt"
    );
    assert_eq!(
        handled_new.classification.priority_level_name.as_ref(),
        PL_EXEMPT
    );

    // Releasing the generation-1 in-flight permit releases its seat cleanly with zero leaks.
    drop(p_old);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_exempt_inflight, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_race_under_heavy_contention_never_leaks_seats() {
    let pls = vec![custom_limited_queue_pl("race-pl", 10, 0, Some(0), 8, 2, 32)];
    let fss = vec![custom_user_fs(
        "race-fs",
        "race-pl",
        10,
        "*",
        Some(DISTINGUISHER_BY_USER),
    )];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_millis(25),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    let mut tasks = Vec::new();
    for i in 0..80 {
        let c = Arc::clone(&ctrl);
        tasks.push(tokio::spawn(async move {
            let req = RequestInfo::resource(format!("racer-{i}"), "get", "", "pods")
                .with_namespace("default");
            let outer = tokio::time::timeout(
                Duration::from_millis((i % 15) + 1),
                c.acquire(&req, WorkEstimate::single()),
            )
            .await;
            if let Ok(Ok(permit)) = outer {
                tokio::time::sleep(Duration::from_millis(2)).await;
                drop(permit);
            }
        }));
    }
    for task in tasks {
        task.await.expect("racer task join");
    }

    let stats = ctrl.level_stats("race-pl").expect("race-pl stats");
    assert_eq!(stats.seats_in_use, 0);
    assert_eq!(stats.queued_requests, 0);
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);
}
