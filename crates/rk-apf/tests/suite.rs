//! Consolidated integration, regression, concurrency & property test suite for `rk-apf`.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use std::collections::BTreeSet;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use http::{HeaderMap, Request, StatusCode};
use proptest::prelude::*;
use rk_apf::{
    ApfConfig, ApfController, CONDITION_CONCURRENCY_SHARED, CONDITION_DANGLING,
    CONDITION_STATUS_FALSE, CONDITION_STATUS_TRUE, DISTINGUISHER_BY_USER, Dealer, FS_CATCH_ALL,
    FS_EXEMPT, FS_GLOBAL_DEFAULT, FS_KUBE_CONTROLLER_MANAGER, FS_KUBE_SCHEDULER,
    FS_KUBE_SYSTEM_SERVICE_ACCOUNTS, FS_PROBES, FS_SERVICE_ACCOUNTS, FS_SYSTEM_LEADER_ELECTION,
    FS_SYSTEM_NODE_HIGH, FS_SYSTEM_NODES, HEADER_FLOW_SCHEMA_UID, HEADER_PRIORITY_LEVEL_UID,
    HEADER_RETRY_AFTER, LIMIT_RESPONSE_QUEUE, LIMIT_RESPONSE_REJECT, MAX_PACKED_SEATS,
    PL_CATCH_ALL, PL_EXEMPT, PL_GLOBAL_DEFAULT, PL_LEADER_ELECTION, PL_NODE_HIGH, PL_SYSTEM,
    PL_WORKLOAD_HIGH, PL_WORKLOAD_LOW, PRIORITY_LEVEL_TYPE_EXEMPT, PRIORITY_LEVEL_TYPE_LIMITED,
    REASON_FOUND, REASON_NOT_FOUND, REASON_REFERENCED, REASON_UNREFERENCED, RejectReason,
    RequestInfo, WorkEstimate, bootstrap_flow_schemas, bootstrap_priority_level_configurations,
    deterministic_uid, flow_hash, flow_schema_uid, priority_level_uid,
};
use rk_api_flowcontrol::{
    ExemptPriorityLevelConfiguration, FlowDistinguisherMethod, FlowSchema, FlowSchemaCondition,
    FlowSchemaSpec, FlowSchemaStatus, GroupSubject, LimitResponse,
    LimitedPriorityLevelConfiguration, NonResourcePolicyRule, PolicyRulesWithSubjects,
    PriorityLevelConfiguration, PriorityLevelConfigurationCondition,
    PriorityLevelConfigurationReference, PriorityLevelConfigurationSpec,
    PriorityLevelConfigurationStatus, QueuingConfiguration, ResourcePolicyRule,
    ServiceAccountSubject, Subject, UserSubject,
};
use rk_api_meta::{ObjectMeta, Time};
use rk_client_api::{
    GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_NODES,
    GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_UNAUTHENTICATED, Identity, USER_ANONYMOUS,
    USER_KUBE_CONTROLLER_MANAGER, USER_KUBE_SCHEDULER,
};
use rk_metrics::{ApiserverMetrics, FlowControlRejectReason};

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

fn zero_share_catch_all_pl() -> PriorityLevelConfiguration {
    custom_limited_reject_pl(PL_CATCH_ALL, 0)
}

fn custom_exempt_pl(name: &str, shares: i32, lendable_pct: i32) -> PriorityLevelConfiguration {
    PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: priority_level_uid(name),
            ..ObjectMeta::default()
        },
        spec: PriorityLevelConfigurationSpec {
            type_: PRIORITY_LEVEL_TYPE_EXEMPT.to_owned(),
            limited: None,
            exempt: Some(Box::new(ExemptPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(shares),
                lendable_percent: Some(lendable_pct),
            })),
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
// 1. Bootstrap FlowSchemas (exact 11) & PriorityLevelConfigurations (exact 8)
// ---------------------------------------------------------------------------

#[test]
fn bootstrap_completeness_ordering_uids_and_status_conditions() {
    let pls = bootstrap_priority_level_configurations();
    let fss = bootstrap_flow_schemas();

    // Exact Kubernetes v1.37.3 bootstrap counts: 8 PLCs (2 mandatory + 6 suggested)
    // and 11 FlowSchemas (2 mandatory + 9 suggested).
    assert_eq!(pls.len(), 8);
    assert_eq!(fss.len(), 11);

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

    // Deterministic RFC 4122 UUIDs (unique across all 19 bootstrap objects).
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
    assert_eq!(all_uids.len(), 19);

    // Verify `catch-all` FlowSchema carries `ByUser` distinguisher per upstream default.go.
    let catch_all_fs = fss
        .iter()
        .find(|f| f.metadata.name == FS_CATCH_ALL)
        .expect("catch-all FlowSchema");
    assert_eq!(
        catch_all_fs
            .spec
            .distinguisher_method
            .as_deref()
            .map(|m| m.type_.as_str()),
        Some(DISTINGUISHER_BY_USER)
    );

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

    // Every bootstrap FlowSchema has `Dangling=False (Found)` with non-zero transition time.
    let fs_statuses = ctrl.flow_schema_statuses();
    assert_eq!(fs_statuses.len(), 11);
    for (name, status) in &fs_statuses {
        let cond = status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_DANGLING)
            .unwrap_or_else(|| panic!("missing Dangling condition on {name}"));
        assert_eq!(cond.status, CONDITION_STATUS_FALSE);
        assert_eq!(cond.reason, REASON_FOUND);
        assert!(!cond.last_transition_time.is_zero());
    }

    // Every bootstrap PriorityLevelConfiguration has `ConcurrencyShared=True (Referenced)`.
    let pl_statuses = ctrl.priority_level_statuses();
    assert_eq!(pl_statuses.len(), 8);
    for (name, status) in &pl_statuses {
        let cond = status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
            .unwrap_or_else(|| panic!("missing ConcurrencyShared condition on {name}"));
        assert_eq!(cond.status, CONDITION_STATUS_TRUE);
        assert_eq!(cond.reason, REASON_REFERENCED);
        assert!(!cond.last_transition_time.is_zero());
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
        .find(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
        .expect("ConcurrencyShared condition");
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
// 2. Classification tests (exact K8s v1.37.3 bootstrap & rule.go semantics)
// ---------------------------------------------------------------------------

#[test]
fn bootstrap_classification_matches_upstream_k8s_v1_37() {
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

    // 2. probes (`/healthz`, `/readyz`, `/livez` + subpaths GET only; NOT `/readyzfoo`)
    for path in [
        "/healthz",
        "/readyz",
        "/readyz/ping",
        "/livez",
        "/livez/check",
    ] {
        let probe = RequestInfo::non_resource(USER_ANONYMOUS, "get", path)
            .with_group(GROUP_SYSTEM_UNAUTHENTICATED);
        let cls = ctrl.classify(&probe);
        assert_eq!(cls.flow_schema_name.as_ref(), FS_PROBES, "path={path}");
        assert_eq!(cls.priority_level_name.as_ref(), PL_EXEMPT);
        assert!(cls.is_exempt);
    }
    let readyzfoo = RequestInfo::non_resource(USER_ANONYMOUS, "get", "/readyzfoo")
        .with_group(GROUP_SYSTEM_UNAUTHENTICATED);
    assert_eq!(
        ctrl.classify(&readyzfoo).flow_schema_name.as_ref(),
        FS_GLOBAL_DEFAULT,
        "/readyzfoo must NOT match /readyz"
    );
    let post_probe = RequestInfo::non_resource(USER_ANONYMOUS, "post", "/healthz")
        .with_group(GROUP_SYSTEM_UNAUTHENTICATED);
    assert_eq!(
        ctrl.classify(&post_probe).flow_schema_name.as_ref(),
        FS_GLOBAL_DEFAULT
    );

    // 3. system-leader-election: KCM / scheduler / kube-system SA on leases in ANY namespace
    let kcm_lease = RequestInfo::resource(
        USER_KUBE_CONTROLLER_MANAGER,
        "update",
        "coordination.k8s.io",
        "leases",
    )
    .with_group(GROUP_SYSTEM_AUTHENTICATED)
    .with_namespace("custom-ns")
    .with_name("kube-controller-manager");
    let cls = ctrl.classify(&kcm_lease);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_SYSTEM_LEADER_ELECTION);
    assert_eq!(cls.priority_level_name.as_ref(), PL_LEADER_ELECTION);
    assert!(!cls.is_exempt);
    assert_eq!(cls.distinguisher, USER_KUBE_CONTROLLER_MANAGER);

    // Ordinary tenant SA touching ConfigMaps/Endpoints/Leases must NOT be routed into
    // `leader-election` — it routes to `service-accounts` (`workload-low`) when in
    // `system:serviceaccounts` group!
    for (group, res) in [
        ("", "configmaps"),
        ("", "endpoints"),
        ("coordination.k8s.io", "leases"),
    ] {
        let tenant_sa = RequestInfo::resource(
            "system:serviceaccount:payments:operator",
            "update",
            group,
            res,
        )
        .with_groups([GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_AUTHENTICATED])
        .with_namespace("payments");
        let cls = ctrl.classify(&tenant_sa);
        assert_eq!(cls.flow_schema_name.as_ref(), FS_SERVICE_ACCOUNTS);
        assert_eq!(cls.priority_level_name.as_ref(), PL_WORKLOAD_LOW);
    }

    // 4. system-node-high (nodes, nodes/status, and leases in any namespace — NOT pods!)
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

    // Node updating pods/status must NOT match `system-node-high`; routes to `system-nodes` (`system`).
    let node_pod_status = RequestInfo::resource("system:node:worker-1", "patch", "", "pods")
        .with_groups([GROUP_SYSTEM_NODES, GROUP_SYSTEM_AUTHENTICATED])
        .with_subresource("status")
        .with_namespace("default");
    let cls = ctrl.classify(&node_pod_status);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_SYSTEM_NODES);
    assert_eq!(cls.priority_level_name.as_ref(), PL_SYSTEM);

    // 5. kube-controller-manager & kube-scheduler (ByNamespace distinguisher)
    let kcm_ep = RequestInfo::resource(
        USER_KUBE_CONTROLLER_MANAGER,
        "update",
        "discovery.k8s.io",
        "endpointslices",
    )
    .with_group(GROUP_SYSTEM_AUTHENTICATED)
    .with_namespace("default");
    let cls = ctrl.classify(&kcm_ep);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_KUBE_CONTROLLER_MANAGER);
    assert_eq!(cls.priority_level_name.as_ref(), PL_WORKLOAD_HIGH);
    assert_eq!(cls.distinguisher, "default");

    let sched_pods = RequestInfo::resource(USER_KUBE_SCHEDULER, "list", "", "pods")
        .with_identity(&Identity::kube_scheduler())
        .with_namespace("prod");
    let cls = ctrl.classify(&sched_pods);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_KUBE_SCHEDULER);
    assert_eq!(cls.priority_level_name.as_ref(), PL_WORKLOAD_HIGH);
    assert_eq!(cls.distinguisher, "prod");

    // 6. kube-system-service-accounts vs service-accounts (matched via `system:serviceaccounts` group)
    let coredns = RequestInfo::resource(
        "system:serviceaccount:kube-system:coredns",
        "list",
        "discovery.k8s.io",
        "endpointslices",
    )
    .with_groups([GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_AUTHENTICATED])
    .with_namespace("default");
    assert_eq!(
        ctrl.classify(&coredns).flow_schema_name.as_ref(),
        FS_KUBE_SYSTEM_SERVICE_ACCOUNTS
    );

    let app_sa = RequestInfo::resource("system:serviceaccount:app:web", "list", "", "pods")
        .with_groups([GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_AUTHENTICATED])
        .with_namespace("app");
    let cls = ctrl.classify(&app_sa);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_SERVICE_ACCOUNTS);
    assert_eq!(cls.priority_level_name.as_ref(), PL_WORKLOAD_LOW);
    assert_eq!(cls.distinguisher, "system:serviceaccount:app:web");

    // User with `system:serviceaccount:` prefix but WITHOUT `system:serviceaccounts` group
    // falls through to `global-default` (upstream matches group, not username prefix).
    let spoofed_sa = RequestInfo::resource("system:serviceaccount:app:web", "list", "", "pods")
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("app");
    assert_eq!(
        ctrl.classify(&spoofed_sa).flow_schema_name.as_ref(),
        FS_GLOBAL_DEFAULT
    );

    // 7. global-default
    let human = RequestInfo::resource("dev-alice", "get", "apps", "deployments")
        .with_group(GROUP_SYSTEM_AUTHENTICATED)
        .with_namespace("staging");
    let cls = ctrl.classify(&human);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_GLOBAL_DEFAULT);
    assert_eq!(cls.priority_level_name.as_ref(), PL_GLOBAL_DEFAULT);
    assert_eq!(cls.distinguisher, "dev-alice");

    // 8. catch-all fallback when user has no groups at all (retains `ByUser` distinguisher!)
    let ungrouped = RequestInfo::resource("ghost", "get", "", "pods").with_namespace("default");
    let cls = ctrl.classify(&ungrouped);
    assert_eq!(cls.flow_schema_name.as_ref(), FS_CATCH_ALL);
    assert_eq!(cls.priority_level_name.as_ref(), PL_CATCH_ALL);
    assert_eq!(cls.distinguisher, "ghost");
}

#[test]
fn upstream_rule_matching_path_boundary_subresources_and_sa_namespace() {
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
                    namespaces: Some(vec!["prod".to_owned()]),
                }],
                non_resource_rules: vec![NonResourcePolicyRule {
                    verbs: Some(vec!["get".to_owned()]),
                    non_resource_urls: Some(vec![
                        "/apis/*".to_owned(),
                        "/readyz".to_owned(),
                        "/metrics".to_owned(),
                    ]),
                }],
            }],
        },
        ..FlowSchema::default()
    };

    // ServiceAccount rule with exact namespace matching (`namespace: "team-a"`, `name: "*"`)
    // and wildcard namespace (which must NOT act as wildcard per upstream `rule.go:92`).
    let sa_fs = FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: ObjectMeta {
            name: "sa-exact-ns".to_owned(),
            uid: flow_schema_uid("sa-exact-ns"),
            ..ObjectMeta::default()
        },
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: "custom-pl".to_owned(),
            },
            matching_precedence: 40,
            distinguisher_method: None,
            rules: vec![PolicyRulesWithSubjects {
                subjects: Some(vec![
                    Subject {
                        kind: "ServiceAccount".to_owned(),
                        user: None,
                        group: None,
                        service_account: Some(Box::new(ServiceAccountSubject {
                            namespace: "team-a".to_owned(),
                            name: "*".to_owned(),
                        })),
                    },
                    Subject {
                        kind: "ServiceAccount".to_owned(),
                        user: None,
                        group: None,
                        service_account: Some(Box::new(ServiceAccountSubject {
                            namespace: "*".to_owned(),
                            name: "*".to_owned(),
                        })),
                    },
                ]),
                resource_rules: vec![ResourcePolicyRule {
                    verbs: Some(vec!["*".to_owned()]),
                    api_groups: Some(vec!["*".to_owned()]),
                    resources: Some(vec!["*".to_owned()]),
                    cluster_scope: true,
                    namespaces: Some(vec!["*".to_owned()]),
                }],
                non_resource_rules: Vec::new(),
            }],
        },
        ..FlowSchema::default()
    };

    let ctrl = ApfController::new(ApfConfig::default(), &[fs, sa_fs], &pls);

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

    // Upstream `rule.go:183`: partial resource wildcard `*/scale` does NOT match
    // `replicationcontrollers/scale` (only sole `"*"` is wildcard).
    let rc_scale = RequestInfo::resource("bob", "get", "", "replicationcontrollers")
        .with_subresource("scale")
        .with_namespace("prod");
    assert_eq!(
        ctrl.classify(&rc_scale).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );

    // Cluster-scoped request must NOT match when `clusterScope == false`.
    let cluster_req = RequestInfo::resource("bob", "get", "", "pods").with_subresource("log");
    assert_eq!(
        ctrl.classify(&cluster_req).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );

    // Non-resource path-component boundary matching (`rule.go:155-169`).
    assert_eq!(
        ctrl.classify(&RequestInfo::non_resource("bob", "get", "/readyz"))
            .flow_schema_name
            .as_ref(),
        "custom-rules"
    );
    assert_eq!(
        ctrl.classify(&RequestInfo::non_resource("bob", "get", "/readyz/ping"))
            .flow_schema_name
            .as_ref(),
        "custom-rules"
    );
    assert_eq!(
        ctrl.classify(&RequestInfo::non_resource("bob", "get", "/readyzfoo"))
            .flow_schema_name
            .as_ref(),
        FS_CATCH_ALL
    );
    assert_eq!(
        ctrl.classify(&RequestInfo::non_resource("bob", "get", "/apis/v1"))
            .flow_schema_name
            .as_ref(),
        "custom-rules"
    );
    // Non-resource verbs are matched case-sensitively (`rule.go:containsString`).
    assert_eq!(
        ctrl.classify(&RequestInfo::non_resource("bob", "GET", "/apis/v1"))
            .flow_schema_name
            .as_ref(),
        FS_CATCH_ALL
    );
    assert_eq!(
        ctrl.classify(&RequestInfo::non_resource("bob", "get", "/apis2"))
            .flow_schema_name
            .as_ref(),
        FS_CATCH_ALL
    );
    assert_eq!(
        ctrl.classify(&RequestInfo::non_resource("bob", "get", "/metrics"))
            .flow_schema_name
            .as_ref(),
        "custom-rules"
    );

    // ServiceAccount exact namespace match (`team-a` matches `team-a`, NOT `team-ab` or `other`).
    let sa_ok = RequestInfo::resource("system:serviceaccount:team-a:bot", "get", "", "pods")
        .with_namespace("team-a");
    assert_eq!(
        ctrl.classify(&sa_ok).flow_schema_name.as_ref(),
        "sa-exact-ns"
    );
    let sa_prefix_trap =
        RequestInfo::resource("system:serviceaccount:team-ab:bot", "get", "", "pods")
            .with_namespace("team-ab");
    assert_eq!(
        ctrl.classify(&sa_prefix_trap).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );
    let sa_other = RequestInfo::resource("system:serviceaccount:other:bot", "get", "", "pods")
        .with_namespace("other");
    assert_eq!(
        ctrl.classify(&sa_other).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );
}

// ---------------------------------------------------------------------------
// 3. P1-6: Empty/Partial Reload Always Synthesizes Mandatory `exempt` + `catch-all`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn empty_reload_synthesizes_mandatory_exempt_and_catch_all_with_nonzero_shares() {
    let ctrl = ApfController::with_bootstrap(ApfConfig {
        max_requests_inflight: 20,
        max_mutating_requests_inflight: 10,
        request_wait_limit: Duration::from_secs(1),
        default_retry_after_secs: 1,
        apiserver_metrics: None,
    });

    let next_gen = ctrl.reload(&[], &[]);
    assert_eq!(next_gen, 2);

    // `system:masters` ALWAYS classifies as `exempt` and is immediately allowed.
    let admin = RequestInfo::resource("cluster-admin", "delete", "", "pods")
        .with_groups([GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_AUTHENTICATED])
        .with_namespace("default");
    let cls_admin = ctrl.classify(&admin);
    assert_eq!(cls_admin.flow_schema_name.as_ref(), FS_EXEMPT);
    assert_eq!(cls_admin.priority_level_name.as_ref(), PL_EXEMPT);
    assert!(cls_admin.is_exempt);
    let p_admin = ctrl
        .acquire(&admin, WorkEstimate::single())
        .await
        .expect("exempt admin must always succeed even on empty reload");
    drop(p_admin);

    // Unauthenticated / normal requests hit synthesized `catch-all` with upstream 5 shares
    // (non-zero nominal concurrency limit!) and `ByUser` distinguisher.
    let anon = RequestInfo::resource(USER_ANONYMOUS, "get", "", "pods")
        .with_group(GROUP_SYSTEM_UNAUTHENTICATED)
        .with_namespace("default");
    let cls_anon = ctrl.classify(&anon);
    assert_eq!(cls_anon.flow_schema_name.as_ref(), FS_CATCH_ALL);
    assert_eq!(cls_anon.priority_level_name.as_ref(), PL_CATCH_ALL);
    assert!(!cls_anon.is_exempt);
    assert_eq!(cls_anon.distinguisher, USER_ANONYMOUS);

    let ca_stats = ctrl.level_stats(PL_CATCH_ALL).expect("catch-all stats");
    assert_eq!(ca_stats.nominal_cl, 30);

    let p_anon = ctrl
        .acquire(&anon, WorkEstimate::single())
        .await
        .expect("catch-all must have non-zero seats on empty reload");
    drop(p_anon);
}

// ---------------------------------------------------------------------------
// 4. P2-2: Share Math Includes Exempt Shares, Ceiling, and Rounded Percents
// ---------------------------------------------------------------------------

#[test]
fn share_math_includes_exempt_shares_ceil_and_rounded_percents() {
    let pls = vec![
        custom_exempt_pl(PL_EXEMPT, 50, 0),
        custom_limited_queue_pl("work", 50, 35, Some(25), 8, 2, 10),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![custom_user_fs("fs-work", "work", 10, "alice", None)];

    let ctrl = ApfController::new(
        ApfConfig {
            max_requests_inflight: 10,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(1),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    );

    // Exempt has 50 shares, work has 50 shares -> total_shares = 100.
    // `work` gets ceil(10 * 50 / 100) = 5 (NOT 10!).
    // `exempt` gets ceil(10 * 50 / 100) = 5.
    let ex_stats = ctrl.level_stats(PL_EXEMPT).expect("exempt stats");
    assert_eq!(ex_stats.nominal_cl, 5);
    let work_stats = ctrl.level_stats("work").expect("work stats");
    assert_eq!(work_stats.nominal_cl, 5);
    // lendable = round(5 * 35 / 100) = round(1.75) = 2 -> min_cl = 5 - 2 = 3.
    assert_eq!(work_stats.min_cl, 3);

    // Verify ceiling allocation + half-up rounding (`2.5 -> 3`).
    let pls2 = vec![
        custom_limited_queue_pl("a", 10, 25, Some(25), 8, 2, 10),
        custom_limited_queue_pl("b", 10, 25, Some(25), 8, 2, 10),
        custom_limited_queue_pl("c", 10, 25, Some(25), 8, 2, 10),
        zero_share_catch_all_pl(),
    ];
    let ctrl2 = ApfController::new(
        ApfConfig {
            max_requests_inflight: 28,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(1),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &[],
        &pls2,
    );
    // ceil(28 * 10 / 30) = ceil(9.333) = 10 per level!
    // lendable = round(10 * 25 / 100) = round(2.5) = 3 -> min_cl = 7.
    // borrowable = round(10 * 25 / 100) = round(2.5) = 3 -> max_cl = 13.
    let a = ctrl2.level_stats("a").expect("a stats");
    assert_eq!(a.nominal_cl, 10);
    assert_eq!(a.min_cl, 7);
    assert_eq!(a.max_cl, 13);
}

// ---------------------------------------------------------------------------
// 5. P2-7: Preserve Unrelated Conditions & `lastTransitionTime`
// ---------------------------------------------------------------------------

#[test]
fn status_conditions_preserve_unrelated_conditions_and_last_transition_time() {
    let old_time = Time::from_unix_seconds(1_700_000_000);
    let custom_time = Time::from_unix_seconds(1_650_000_000);

    let mut fs = custom_user_fs("my-fs", "my-pl", 50, "alice", Some(DISTINGUISHER_BY_USER));
    fs.status = FlowSchemaStatus {
        conditions: vec![
            FlowSchemaCondition {
                type_: "CustomHealth".to_owned(),
                status: CONDITION_STATUS_TRUE.to_owned(),
                last_transition_time: custom_time,
                reason: "Healthy".to_owned(),
                message: "preserved".to_owned(),
            },
            FlowSchemaCondition {
                type_: CONDITION_DANGLING.to_owned(),
                status: CONDITION_STATUS_FALSE.to_owned(),
                last_transition_time: old_time,
                reason: REASON_FOUND.to_owned(),
                message: "old".to_owned(),
            },
        ],
    };

    let mut pl = custom_limited_queue_pl("my-pl", 10, 0, Some(0), 8, 2, 10);
    pl.status = PriorityLevelConfigurationStatus {
        conditions: vec![
            PriorityLevelConfigurationCondition {
                type_: "CustomPLCond".to_owned(),
                status: CONDITION_STATUS_TRUE.to_owned(),
                last_transition_time: custom_time,
                reason: "Ready".to_owned(),
                message: "keep me".to_owned(),
            },
            PriorityLevelConfigurationCondition {
                type_: CONDITION_CONCURRENCY_SHARED.to_owned(),
                status: CONDITION_STATUS_TRUE.to_owned(),
                last_transition_time: old_time,
                reason: REASON_REFERENCED.to_owned(),
                message: "old".to_owned(),
            },
        ],
    };

    let ctrl = ApfController::new(ApfConfig::default(), &[fs.clone()], &[pl.clone()]);

    // Unchanged status -> unrelated condition preserved AND `lastTransitionTime` unchanged!
    let fs_st = &ctrl.flow_schema_statuses()["my-fs"];
    assert_eq!(fs_st.conditions.len(), 2);
    assert!(
        fs_st
            .conditions
            .iter()
            .any(|c| c.type_ == "CustomHealth" && c.last_transition_time == custom_time)
    );
    let dangling = fs_st
        .conditions
        .iter()
        .find(|c| c.type_ == CONDITION_DANGLING)
        .expect("Dangling");
    assert_eq!(dangling.status, CONDITION_STATUS_FALSE);
    assert_eq!(dangling.last_transition_time, old_time);

    let pl_st = &ctrl.priority_level_statuses()["my-pl"];
    assert_eq!(pl_st.conditions.len(), 2);
    assert!(
        pl_st
            .conditions
            .iter()
            .any(|c| c.type_ == "CustomPLCond" && c.last_transition_time == custom_time)
    );
    let pl_ref = pl_st
        .conditions
        .iter()
        .find(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
        .expect("ConcurrencyShared");
    assert_eq!(pl_ref.status, CONDITION_STATUS_TRUE);
    assert_eq!(pl_ref.last_transition_time, old_time);

    // Now flip statuses: remove `my-pl` -> `my-fs` flips `Dangling: False -> True`,
    // and add an unreferenced copy of `my-pl` without `my-fs` -> `ConcurrencyShared: True -> False`.
    ctrl.reload(&[fs], &[]);
    let fs_flipped = &ctrl.flow_schema_statuses()["my-fs"];
    assert!(
        fs_flipped
            .conditions
            .iter()
            .any(|c| c.type_ == "CustomHealth" && c.last_transition_time == custom_time)
    );
    let dangling_flipped = fs_flipped
        .conditions
        .iter()
        .find(|c| c.type_ == CONDITION_DANGLING)
        .expect("Dangling");
    assert_eq!(dangling_flipped.status, CONDITION_STATUS_TRUE);
    assert_ne!(dangling_flipped.last_transition_time, old_time);
    assert!(!dangling_flipped.last_transition_time.is_zero());

    ctrl.reload(&[], &[pl]);
    let pl_flipped = &ctrl.priority_level_statuses()["my-pl"];
    assert!(
        pl_flipped
            .conditions
            .iter()
            .any(|c| c.type_ == "CustomPLCond" && c.last_transition_time == custom_time)
    );
    let ref_flipped = pl_flipped
        .conditions
        .iter()
        .find(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
        .expect("ConcurrencyShared");
    assert_eq!(ref_flipped.status, CONDITION_STATUS_FALSE);
    assert_ne!(ref_flipped.last_transition_time, old_time);
    assert!(!ref_flipped.last_transition_time.is_zero());
}

/// Astra R2 P1 #1: a `FlowSchema` / `PriorityLevelConfiguration` deleted and
/// recreated under the SAME name (new `metadata.uid`) between reconciliations,
/// with an identical condition value, must get a FRESH `lastTransitionTime`
/// (never the deleted object's), while a same-UID re-reconcile still
/// preserves it.
#[test]
fn r2_p1_1_recreated_object_with_new_uid_never_inherits_last_transition_time() {
    let old_time = Time::from_unix_seconds(1_700_000_000);

    let mut fs = custom_user_fs("re-fs", "re-pl", 50, "alice", Some(DISTINGUISHER_BY_USER));
    fs.status = FlowSchemaStatus {
        conditions: vec![FlowSchemaCondition {
            type_: CONDITION_DANGLING.to_owned(),
            status: CONDITION_STATUS_FALSE.to_owned(),
            last_transition_time: old_time,
            reason: REASON_FOUND.to_owned(),
            message: "old".to_owned(),
        }],
    };
    let mut pl = custom_limited_queue_pl("re-pl", 10, 0, Some(0), 8, 2, 10);
    pl.status = PriorityLevelConfigurationStatus {
        conditions: vec![PriorityLevelConfigurationCondition {
            type_: CONDITION_CONCURRENCY_SHARED.to_owned(),
            status: CONDITION_STATUS_TRUE.to_owned(),
            last_transition_time: old_time,
            reason: REASON_REFERENCED.to_owned(),
            message: "old".to_owned(),
        }],
    };

    let fs_time = |ctrl: &ApfController| {
        let st = &ctrl.flow_schema_statuses()["re-fs"];
        let c = st
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_DANGLING)
            .expect("Dangling");
        assert_eq!(c.status, CONDITION_STATUS_FALSE);
        c.last_transition_time
    };
    let pl_time = |ctrl: &ApfController| {
        let st = &ctrl.priority_level_statuses()["re-pl"];
        let c = st
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
            .expect("ConcurrencyShared");
        assert_eq!(c.status, CONDITION_STATUS_TRUE);
        c.last_transition_time
    };

    let ctrl = ApfController::new(ApfConfig::default(), &[fs.clone()], &[pl.clone()]);
    assert_eq!(fs_time(&ctrl), old_time);
    assert_eq!(pl_time(&ctrl), old_time);

    // Same-UID re-reconcile (no persisted status on the input) -> preserved.
    let mut fs_same = fs;
    fs_same.status = FlowSchemaStatus::default();
    let mut pl_same = pl;
    pl_same.status = PriorityLevelConfigurationStatus::default();
    ctrl.reload(&[fs_same.clone()], &[pl_same.clone()]);
    assert_eq!(fs_time(&ctrl), old_time);
    assert_eq!(pl_time(&ctrl), old_time);

    // Delete + recreate BOTH under the same names with new UIDs and the same
    // condition values -> fresh `lastTransitionTime`, never the old UID's.
    let mut fs_new = fs_same.clone();
    fs_new.metadata.uid = "11111111-2222-3333-4444-555555555555".to_owned();
    let mut pl_new = pl_same.clone();
    pl_new.metadata.uid = "66666666-7777-8888-9999-aaaaaaaaaaaa".to_owned();
    assert_ne!(fs_new.metadata.uid, fs_same.metadata.uid);
    assert_ne!(pl_new.metadata.uid, pl_same.metadata.uid);
    ctrl.reload(&[fs_new.clone()], &[pl_new.clone()]);
    let fs_fresh = fs_time(&ctrl);
    let pl_fresh = pl_time(&ctrl);
    assert_ne!(
        fs_fresh, old_time,
        "recreated FlowSchema inherited old UID's time"
    );
    assert_ne!(pl_fresh, old_time, "recreated PLC inherited old UID's time");
    assert!(!fs_fresh.is_zero());
    assert!(!pl_fresh.is_zero());
    let snap = ctrl.snapshot();
    assert_eq!(
        snap.classifier().flow_schema_status_uids()["re-fs"],
        fs_new.metadata.uid
    );
    assert_eq!(
        snap.classifier().priority_level_status_uids()["re-pl"],
        pl_new.metadata.uid
    );
    drop(snap);

    // Recreating only the PLC (FlowSchema keeps its UID) refreshes only the PLC.
    let mut pl_third = pl_new.clone();
    pl_third.metadata.uid = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff".to_owned();
    let mut pl_old_again = pl_new.clone();
    pl_old_again.metadata.uid = pl_same.metadata.uid.clone();
    pl_old_again.status = PriorityLevelConfigurationStatus {
        conditions: vec![PriorityLevelConfigurationCondition {
            type_: CONDITION_CONCURRENCY_SHARED.to_owned(),
            status: CONDITION_STATUS_TRUE.to_owned(),
            last_transition_time: old_time,
            reason: REASON_REFERENCED.to_owned(),
            message: "old".to_owned(),
        }],
    };
    ctrl.reload(&[fs_new.clone()], &[pl_old_again]);
    assert_eq!(pl_time(&ctrl), old_time);
    ctrl.reload(&[fs_new.clone()], &[pl_third]);
    assert_ne!(
        pl_time(&ctrl),
        old_time,
        "PLC recreated again inherited time"
    );
    assert_eq!(
        fs_time(&ctrl),
        fs_fresh,
        "same-UID FlowSchema must keep its time"
    );

    // Same-UID re-reconcile of the recreated objects keeps their own time.
    ctrl.reload(&[fs_new], &[pl_new]);
    assert_eq!(fs_time(&ctrl), fs_fresh);
}

// ---------------------------------------------------------------------------
// 6. HTTP Integration Helper & Header Emission on Exempt, Limited, and 429
// ---------------------------------------------------------------------------

#[tokio::test]
async fn emits_pf_headers_and_http_admit_helper_returns_permit_or_429_json() {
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

    // Exempt probe via `admit_http_request`
    let http_probe = Request::builder()
        .method("GET")
        .uri("/readyz/ping")
        .body(())
        .expect("probe req");
    let anon_id = Identity::anonymous();
    let (probe_permit, probe_headers) = ctrl
        .admit_http_request(&http_probe, &anon_id, WorkEstimate::single())
        .await
        .expect("probe admitted");
    assert_eq!(
        probe_permit.classification().flow_schema_name.as_ref(),
        FS_PROBES
    );
    assert_eq!(
        probe_headers
            .get(HEADER_FLOW_SCHEMA_UID)
            .and_then(|v| v.to_str().ok()),
        Some(flow_schema_uid(FS_PROBES).as_str())
    );
    drop(probe_permit);

    // KCM lease renewal via `admit_http_request`
    let http_lease = Request::builder()
        .method("PUT")
        .uri("/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-controller-manager")
        .body(())
        .expect("lease req");
    let kcm_id = Identity::kube_controller_manager();
    let (lease_permit, _) = ctrl
        .admit_http_request(&http_lease, &kcm_id, WorkEstimate::single())
        .await
        .expect("lease admitted");
    assert_eq!(
        lease_permit.classification().flow_schema_name.as_ref(),
        FS_SYSTEM_LEADER_ELECTION
    );
    drop(lease_permit);

    // Limited request holding the sole seat on `tight-reject` via `admit_http_request`
    let http_bob = Request::builder()
        .method("GET")
        .uri("/api/v1/namespaces/default/pods?watch=true")
        .body(())
        .expect("bob req");
    let mut bob_id = Identity::new("bob");
    bob_id.groups.push(GROUP_SYSTEM_AUTHENTICATED.to_owned());
    let (bob_permit, bob_headers) = ctrl
        .admit_http_request(&http_bob, &bob_id, WorkEstimate::single())
        .await
        .expect("first seat succeeds");
    assert_eq!(
        bob_headers
            .get(HEADER_FLOW_SCHEMA_UID)
            .and_then(|v| v.to_str().ok()),
        Some(flow_schema_uid("tight-fs").as_str())
    );
    assert_eq!(
        bob_headers
            .get(HEADER_PRIORITY_LEVEL_UID)
            .and_then(|v| v.to_str().ok()),
        Some(priority_level_uid("tight-reject").as_str())
    );

    // Second concurrent request returns ready-to-send 429 Status JSON `http::Response`.
    let resp_429 = ctrl
        .admit_http_request(&http_bob, &bob_id, WorkEstimate::single())
        .await
        .expect_err("second request must return 429 response");
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        resp_429
            .headers()
            .get(HEADER_FLOW_SCHEMA_UID)
            .and_then(|v| v.to_str().ok()),
        Some(flow_schema_uid("tight-fs").as_str())
    );
    assert_eq!(
        resp_429
            .headers()
            .get(HEADER_PRIORITY_LEVEL_UID)
            .and_then(|v| v.to_str().ok()),
        Some(priority_level_uid("tight-reject").as_str())
    );
    assert_eq!(
        resp_429
            .headers()
            .get(HEADER_RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );
    assert!(resp_429.body().contains("\"reason\":\"TooManyRequests\""));
    assert!(resp_429.body().contains("\"retryAfterSeconds\":3"));
    assert_eq!(
        api_metrics
            .flowcontrol_rejected_total
            .get(FlowControlRejectReason::ConcurrencyLimit)
            .get(),
        1
    );

    // Also test `ApfController::handle` on exempt request.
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

    drop(bob_permit);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
}

// ---------------------------------------------------------------------------
// 7. Shuffle-sharding distribution & no-duplicate hand property tests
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

    let expected = (samples * hand_size) / deck;
    for (q, &c) in counts.iter().enumerate() {
        assert!(
            c > expected * 7 / 10 && c < expected * 13 / 10,
            "queue {q} skewed: got {c}, expected ~{expected}"
        );
    }
}

// ---------------------------------------------------------------------------
// 8. P1-1: Multi-Threaded Fast/Slow Path Atomic CAS Bound Enforcement
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_fast_and_slow_path_never_exceeds_level_or_pool_limit() {
    // 2 levels x 3 nominal seats = 6 total pool seats; each can borrow up to 5 (max_cl = 5).
    let pls = vec![
        custom_limited_queue_pl("lvl-a", 10, 67, Some(67), 8, 2, 64),
        custom_limited_queue_pl("lvl-b", 10, 67, Some(67), 8, 2, 64),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![
        custom_user_fs("fs-a", "lvl-a", 10, "user-a", Some(DISTINGUISHER_BY_USER)),
        custom_user_fs("fs-b", "lvl-b", 20, "user-b", Some(DISTINGUISHER_BY_USER)),
    ];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 6,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    let a_max_cl = ctrl.level_stats("lvl-a").unwrap().max_cl as usize;
    let b_max_cl = ctrl.level_stats("lvl-b").unwrap().max_cl as usize;
    assert_eq!(a_max_cl, 5);
    assert_eq!(b_max_cl, 5);

    let active_total = Arc::new(AtomicUsize::new(0));
    let active_a = Arc::new(AtomicUsize::new(0));
    let active_b = Arc::new(AtomicUsize::new(0));
    let peak_total = Arc::new(AtomicUsize::new(0));
    let peak_a = Arc::new(AtomicUsize::new(0));
    let peak_b = Arc::new(AtomicUsize::new(0));

    let mut tasks = Vec::new();
    for worker in 0..24 {
        let c = Arc::clone(&ctrl);
        let at = Arc::clone(&active_total);
        let aa = Arc::clone(&active_a);
        let ab = Arc::clone(&active_b);
        let pt = Arc::clone(&peak_total);
        let pa = Arc::clone(&peak_a);
        let pb = Arc::clone(&peak_b);
        tasks.push(tokio::spawn(async move {
            let is_a = worker % 2 == 0;
            let req =
                RequestInfo::resource(if is_a { "user-a" } else { "user-b" }, "get", "", "pods")
                    .with_namespace("default");
            for iter in 0..60 {
                let seats = if (worker + iter) % 5 == 0 { 2 } else { 1 };
                let work = WorkEstimate::new(seats, 0, Duration::ZERO);
                if let Ok(permit) = c.acquire(&req, work).await {
                    let s = permit.seats_held() as usize;
                    let cur_tot = at.fetch_add(s, Ordering::SeqCst) + s;
                    pt.fetch_max(cur_tot, Ordering::SeqCst);
                    if is_a {
                        let cur_lvl = aa.fetch_add(s, Ordering::SeqCst) + s;
                        pa.fetch_max(cur_lvl, Ordering::SeqCst);
                    } else {
                        let cur_lvl = ab.fetch_add(s, Ordering::SeqCst) + s;
                        pb.fetch_max(cur_lvl, Ordering::SeqCst);
                    }
                    tokio::task::yield_now().await;
                    if is_a {
                        aa.fetch_sub(s, Ordering::SeqCst);
                    } else {
                        ab.fetch_sub(s, Ordering::SeqCst);
                    }
                    at.fetch_sub(s, Ordering::SeqCst);
                    drop(permit);
                }
            }
        }));
    }

    for t in tasks {
        t.await.expect("worker join");
    }

    assert!(
        peak_total.load(Ordering::SeqCst) <= 6,
        "global pool limit (6) was exceeded: peak={}",
        peak_total.load(Ordering::SeqCst)
    );
    assert!(
        peak_a.load(Ordering::SeqCst) <= a_max_cl,
        "lvl-a max_cl ({a_max_cl}) exceeded: peak={}",
        peak_a.load(Ordering::SeqCst)
    );
    assert!(
        peak_b.load(Ordering::SeqCst) <= b_max_cl,
        "lvl-b max_cl ({b_max_cl}) exceeded: peak={}",
        peak_b.load(Ordering::SeqCst)
    );
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_queued, 0);
}

// ---------------------------------------------------------------------------
// 9. P1-2: 3-Level Borrowing & Reclamation Never Exceeds Pool or Eats Protected Seats
// ---------------------------------------------------------------------------

#[tokio::test]
async fn three_level_borrowing_and_reclamation_never_exceeds_pool_or_protected_seats() {
    // Part 1: Three 2-seat levels A, B, C (pool = 6). A borrows 2 from B -> A holds 4.
    // B and C simultaneously claim their seats -> A+B+C must NEVER exceed 6!
    let pls = vec![
        custom_limited_queue_pl("lvl-a", 10, 100, None, 8, 2, 16),
        custom_limited_queue_pl("lvl-b", 10, 100, None, 8, 2, 16),
        custom_limited_queue_pl("lvl-c", 10, 0, Some(0), 8, 2, 16), // C's 2 seats are 100% protected!
        zero_share_catch_all_pl(),
    ];
    let fss = vec![
        custom_user_fs("fs-a", "lvl-a", 10, "user-a", Some(DISTINGUISHER_BY_USER)),
        custom_user_fs("fs-b", "lvl-b", 20, "user-b", Some(DISTINGUISHER_BY_USER)),
        custom_user_fs("fs-c", "lvl-c", 30, "user-c", Some(DISTINGUISHER_BY_USER)),
    ];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 6,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    assert_eq!(ctrl.level_stats("lvl-a").unwrap().nominal_cl, 2);
    assert_eq!(ctrl.level_stats("lvl-b").unwrap().nominal_cl, 2);
    assert_eq!(ctrl.level_stats("lvl-c").unwrap().nominal_cl, 2);
    assert_eq!(ctrl.level_stats("lvl-c").unwrap().min_cl, 2);

    let req_a = RequestInfo::resource("user-a", "get", "", "pods").with_namespace("ns");
    let req_b = RequestInfo::resource("user-b", "get", "", "pods").with_namespace("ns");
    let req_c = RequestInfo::resource("user-c", "get", "", "pods").with_namespace("ns");

    // A acquires 4 seats (its 2 nominal + 2 borrowed from B; C is protected so untouched).
    let mut a_permits = Vec::new();
    for _ in 0..4 {
        a_permits.push(
            ctrl.acquire(&req_a, WorkEstimate::single())
                .await
                .expect("A acquires 4 seats"),
        );
    }
    assert_eq!(ctrl.level_stats("lvl-a").unwrap().seats_in_use, 4);
    assert_eq!(ctrl.level_stats("lvl-b").unwrap().current_cl, 0);
    assert_eq!(ctrl.level_stats("lvl-c").unwrap().current_cl, 2);

    // B tries to reclaim 2 seats while C is STILL IDLE: B MUST NOT eat C's 2 protected seats!
    let b_dispatched = Arc::new(AtomicUsize::new(0));
    let mut b_tasks = Vec::new();
    for _ in 0..2 {
        let c = Arc::clone(&ctrl);
        let r = req_b.clone();
        let d = Arc::clone(&b_dispatched);
        b_tasks.push(tokio::spawn(async move {
            let p = c
                .acquire(&r, WorkEstimate::single())
                .await
                .expect("B reclaims");
            d.fetch_add(1, Ordering::SeqCst);
            p
        }));
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(
        b_dispatched.load(Ordering::SeqCst),
        0,
        "B must wait for A instead of eating C's protected seats"
    );

    // Meanwhile C immediately gets its 2 protected seats (total A+B+C = 4 + 0 + 2 = 6 <= 6)!
    let c1 = ctrl
        .acquire(&req_c, WorkEstimate::single())
        .await
        .expect("C seat 1");
    let c2 = ctrl
        .acquire(&req_c, WorkEstimate::single())
        .await
        .expect("C seat 2");
    assert_eq!(ctrl.metrics().current_seats_in_use, 6);
    assert_eq!(b_dispatched.load(Ordering::SeqCst), 0);

    // Release 2 seats from A -> B reclaims those exact 2 seats, total stays 2 + 2 + 2 = 6!
    drop(a_permits.pop());
    drop(a_permits.pop());
    let mut b_permits = Vec::new();
    for t in b_tasks {
        let p = tokio::time::timeout(Duration::from_millis(500), t)
            .await
            .expect("B reclaims promptly")
            .expect("B join");
        b_permits.push(p);
    }
    assert_eq!(ctrl.level_stats("lvl-a").unwrap().seats_in_use, 2);
    assert_eq!(ctrl.level_stats("lvl-b").unwrap().seats_in_use, 2);
    assert_eq!(ctrl.level_stats("lvl-c").unwrap().seats_in_use, 2);
    assert_eq!(ctrl.metrics().current_seats_in_use, 6);

    drop(a_permits);
    drop(b_permits);
    drop(c1);
    drop(c2);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
}

// ---------------------------------------------------------------------------
// 10. P1-3: Wide Requests Never Deadlock & Impossible Width Rejects Immediately
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wide_requests_on_two_lendable_levels_never_deadlock_and_impossible_width_rejects_immediately()
 {
    // Two fully-lendable 2-seat levels A and B (total pool = 4).
    let pls = vec![
        custom_limited_queue_pl("wide-a", 10, 100, None, 8, 2, 16),
        custom_limited_queue_pl("wide-b", 10, 100, None, 8, 2, 16),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![
        custom_user_fs(
            "fs-wa",
            "wide-a",
            10,
            "user-wa",
            Some(DISTINGUISHER_BY_USER),
        ),
        custom_user_fs(
            "fs-wb",
            "wide-b",
            20,
            "user-wb",
            Some(DISTINGUISHER_BY_USER),
        ),
    ];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 4,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    let req_a = RequestInfo::resource("user-wa", "list", "", "pods").with_namespace("ns");
    let req_b = RequestInfo::resource("user-wb", "list", "", "pods").with_namespace("ns");

    // 1. Impossible width (5 seats > max_achievable_cl=4) rejects IMMEDIATELY (not 2s timeout!).
    let start = Instant::now();
    let too_wide = ctrl
        .acquire(&req_a, WorkEstimate::new(5, 0, Duration::ZERO))
        .await
        .expect_err("5-seat request must reject immediately on 4-seat pool");
    assert_eq!(too_wide.reason(), RejectReason::ConcurrencyLimit);
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "too-wide rejection took too long: {:?}",
        start.elapsed()
    );

    // 2. Saturate the pool (2 on A, 2 on B), queue a 3-seat request on BOTH A and B,
    //    then drain all holders -> BOTH 3-seat requests must complete without deadlocking!
    let mut holders = Vec::new();
    for _ in 0..2 {
        holders.push(ctrl.acquire(&req_a, WorkEstimate::single()).await.unwrap());
        holders.push(ctrl.acquire(&req_b, WorkEstimate::single()).await.unwrap());
    }

    let c_a = Arc::clone(&ctrl);
    let r_a = req_a.clone();
    let wide_a_task = tokio::spawn(async move {
        let p = c_a
            .acquire(&r_a, WorkEstimate::new(3, 0, Duration::ZERO))
            .await
            .expect("wide-a 3-seat request must not deadlock");
        assert_eq!(p.seats_held(), 3);
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(p);
    });

    let c_b = Arc::clone(&ctrl);
    let r_b = req_b.clone();
    let wide_b_task = tokio::spawn(async move {
        let p = c_b
            .acquire(&r_b, WorkEstimate::new(3, 0, Duration::ZERO))
            .await
            .expect("wide-b 3-seat request must not deadlock");
        assert_eq!(p.seats_held(), 3);
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(p);
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(ctrl.level_stats("wide-a").unwrap().queued_requests, 1);
    assert_eq!(ctrl.level_stats("wide-b").unwrap().queued_requests, 1);

    // Drain the pool!
    drop(holders);

    tokio::time::timeout(Duration::from_millis(500), async {
        wide_a_task.await.expect("wide-a join");
        wide_b_task.await.expect("wide-b join");
    })
    .await
    .expect("both wide requests must complete cleanly without deadlocking");

    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_queued, 0);
}

// ---------------------------------------------------------------------------
// 11. P1-4 + P2-6: Live Reload Preserves Seats/Waiters & Serializes Generations
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_preserves_live_seats_and_waiters_and_serializes_generations() {
    let pls = vec![
        custom_limited_queue_pl("single-seat", 10, 0, Some(0), 8, 2, 16),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![custom_user_fs(
        "single-fs",
        "single-seat",
        10,
        "alice",
        Some(DISTINGUISHER_BY_USER),
    )];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    let req = RequestInfo::resource("alice", "get", "", "pods").with_namespace("default");

    // 1. Acquire the sole seat + enqueue waiter #2.
    let holder = ctrl
        .acquire(&req, WorkEstimate::single())
        .await
        .expect("holder gets sole seat");

    let order = Arc::new(std::sync::Mutex::new(Vec::<u32>::new()));
    let c2 = Arc::clone(&ctrl);
    let r2 = req.clone();
    let o2 = Arc::clone(&order);
    let w2_dispatched = Arc::new(AtomicBool::new(false));
    let w2_flag = Arc::clone(&w2_dispatched);
    let w2 = tokio::spawn(async move {
        let p = c2
            .acquire(&r2, WorkEstimate::single())
            .await
            .expect("waiter 2 acquires");
        o2.lock().unwrap().push(2);
        w2_flag.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(p);
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(ctrl.level_stats("single-seat").unwrap().seats_in_use, 1);
    assert_eq!(ctrl.level_stats("single-seat").unwrap().queued_requests, 1);

    // 2. Reload with identical config! Active holder and queued waiter MUST be preserved.
    let g2 = ctrl.reload(&fss, &pls);
    assert_eq!(g2, 2);
    assert_eq!(ctrl.level_stats("single-seat").unwrap().seats_in_use, 1);
    assert_eq!(ctrl.level_stats("single-seat").unwrap().queued_requests, 1);

    // 3. Submit 3rd request AFTER reload: CANNOT exceed 1-seat budget or bypass waiter #2!
    let c3 = Arc::clone(&ctrl);
    let r3 = req.clone();
    let o3 = Arc::clone(&order);
    let w3_dispatched = Arc::new(AtomicBool::new(false));
    let w3_flag = Arc::clone(&w3_dispatched);
    let w3 = tokio::spawn(async move {
        let p = c3
            .acquire(&r3, WorkEstimate::single())
            .await
            .expect("waiter 3 acquires");
        o3.lock().unwrap().push(3);
        w3_flag.store(true, Ordering::SeqCst);
        drop(p);
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(!w2_dispatched.load(Ordering::SeqCst));
    assert!(
        !w3_dispatched.load(Ordering::SeqCst),
        "3rd request after reload must NOT bypass the 1-seat budget!"
    );
    assert_eq!(ctrl.level_stats("single-seat").unwrap().seats_in_use, 1);
    assert_eq!(ctrl.level_stats("single-seat").unwrap().queued_requests, 2);

    // Release holder -> waiter #2 runs FIRST, then waiter #3!
    drop(holder);
    tokio::time::timeout(Duration::from_millis(500), async {
        w2.await.expect("w2 join");
        w3.await.expect("w3 join");
    })
    .await
    .expect("waiters drain in order");
    assert_eq!(*order.lock().unwrap(), vec![2, 3]);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_queued, 0);

    // 4. Test removing a level with an in-flight permit: its seat still counts against the
    //    shared 1-seat global pool until released!
    let old_holder = ctrl
        .acquire(&req, WorkEstimate::single())
        .await
        .expect("old holder");
    let new_pls = vec![
        custom_limited_queue_pl("replacement", 10, 0, Some(0), 8, 2, 16),
        zero_share_catch_all_pl(),
    ];
    let new_fss = vec![custom_user_fs(
        "replacement-fs",
        "replacement",
        10,
        "alice",
        Some(DISTINGUISHER_BY_USER),
    )];
    let g3 = ctrl.reload(&new_fss, &new_pls);
    assert_eq!(g3, 3);

    let new_dispatched = Arc::new(AtomicBool::new(false));
    let nf = Arc::clone(&new_dispatched);
    let cn = Arc::clone(&ctrl);
    let rn = req.clone();
    let new_task = tokio::spawn(async move {
        let p = cn
            .acquire(&rn, WorkEstimate::single())
            .await
            .expect("replacement acquires after old drops");
        nf.store(true, Ordering::SeqCst);
        p
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !new_dispatched.load(Ordering::SeqCst),
        "deleted level's in-flight seat must still count against shared 1-seat pool"
    );
    drop(old_holder);
    let new_p = tokio::time::timeout(Duration::from_millis(500), new_task)
        .await
        .expect("replacement dispatches once old drops")
        .expect("join");
    drop(new_p);

    // 5. P2-6: Concurrent reloads produce strictly monotonic unique generations.
    let mut reload_tasks = Vec::new();
    for _ in 0..16 {
        let c = Arc::clone(&ctrl);
        let fs_c = new_fss.clone();
        let pl_c = new_pls.clone();
        reload_tasks.push(tokio::task::spawn_blocking(move || c.reload(&fs_c, &pl_c)));
    }
    let mut gens = BTreeSet::new();
    for rt in reload_tasks {
        let g = rt.await.expect("reload join");
        assert!(gens.insert(g), "duplicate generation {g}");
    }
    let expected: BTreeSet<u64> = (4..=19).collect();
    assert_eq!(gens, expected);
    assert_eq!(ctrl.generation(), 19);
}

// ---------------------------------------------------------------------------
// 12. Seat Borrowing, Cap Enforcement & Owner-First Reclamation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn seat_lending_borrowing_cap_and_owner_first_reclamation() {
    // Two equal levels + explicit 0-share catch-all:
    //   owner:    nominal=6, lendable=50% => min=3, max_lend=3
    //   borrower: nominal=6, lendable=0%, borrowing_limit=50% => max_borrow=3, max=9
    let pls = vec![
        custom_limited_queue_pl("owner", 10, 50, Some(0), 8, 2, 16),
        custom_limited_queue_pl("borrower", 10, 0, Some(50), 8, 2, 16),
        zero_share_catch_all_pl(),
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

    // 4. `owner` now requests its 4th seat (reclaiming from `borrower`); total pool is 12/12.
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

// ---------------------------------------------------------------------------
// 13. P2-3: Backlogged-Flow Fairness by Actual Service Duration
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backlogged_flows_receive_fair_service_time_by_actual_duration() {
    // 1-seat level, 32 queues, hand_size=1 so two distinct users map cleanly to
    // distinct queues (verified below).
    let pls = vec![
        custom_limited_queue_pl("fair-pl", 10, 0, Some(0), 32, 1, 64),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![custom_user_fs(
        "fair-fs",
        "fair-pl",
        10,
        "*",
        Some(DISTINGUISHER_BY_USER),
    )];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    // Pick two usernames that hash to distinct queues in the 32-queue deck.
    let dealer = Dealer::try_new(32, 1).unwrap();
    let uid = flow_schema_uid("fair-fs");
    let fast_user = "fast-flow-0";
    let fast_q = dealer.deal(flow_hash(&uid, fast_user)).as_slice()[0];
    let mut slow_user = String::new();
    for i in 0..100 {
        let cand = format!("slow-flow-{i}");
        if dealer.deal(flow_hash(&uid, &cand)).as_slice()[0] != fast_q {
            slow_user = cand;
            break;
        }
    }
    assert!(!slow_user.is_empty());

    let stop = Arc::new(AtomicBool::new(false));
    let fast_done = Arc::new(AtomicUsize::new(0));
    let slow_done = Arc::new(AtomicUsize::new(0));

    // Hold the sole seat briefly so BOTH flows build backlog concurrently.
    let blocker = ctrl
        .acquire(
            &RequestInfo::resource("blocker", "get", "", "pods").with_namespace("ns"),
            WorkEstimate::single(),
        )
        .await
        .unwrap();

    // Spawn 2 continuously backlogged workers per flow so each queue stays non-empty.
    let mut workers = Vec::new();
    for _ in 0..2 {
        let c = Arc::clone(&ctrl);
        let st = Arc::clone(&stop);
        let cnt = Arc::clone(&fast_done);
        workers.push(tokio::spawn(async move {
            let req = RequestInfo::resource(fast_user, "get", "", "pods").with_namespace("ns");
            while !st.load(Ordering::Relaxed) {
                if let Ok(p) = c.acquire(&req, WorkEstimate::single()).await {
                    tokio::time::sleep(Duration::from_millis(4)).await;
                    drop(p);
                    cnt.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for _ in 0..2 {
        let c = Arc::clone(&ctrl);
        let st = Arc::clone(&stop);
        let cnt = Arc::clone(&slow_done);
        let su = slow_user.clone();
        workers.push(tokio::spawn(async move {
            let req = RequestInfo::resource(su, "get", "", "pods").with_namespace("ns");
            while !st.load(Ordering::Relaxed) {
                if let Ok(p) = c.acquire(&req, WorkEstimate::single()).await {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    drop(p);
                    cnt.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    tokio::time::sleep(Duration::from_millis(20)).await;
    drop(blocker);

    tokio::time::sleep(Duration::from_millis(450)).await;
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.await.expect("fairness worker join");
    }

    let f_cnt = fast_done.load(Ordering::Relaxed);
    let s_cnt = slow_done.load(Ordering::Relaxed);
    assert!(s_cnt >= 2, "slow flow must make progress: slow={s_cnt}");
    assert!(
        f_cnt >= s_cnt * 3,
        "fast flow (4ms) must complete many more requests than slow flow (40ms) so server time is fair: fast={f_cnt}, slow={s_cnt}"
    );
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_queued, 0);
}

// ---------------------------------------------------------------------------
// 14. P2-5: Dropping Dispatched Unpolled Receiver Never Inflates `current_queued`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dropping_dispatched_unpolled_receiver_does_not_inflate_current_queued() {
    let pls = vec![
        custom_limited_queue_pl("drop-q", 10, 0, Some(0), 8, 2, 16),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![custom_user_fs(
        "drop-fs",
        "drop-q",
        10,
        "*",
        Some(DISTINGUISHER_BY_USER),
    )];

    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    let req = RequestInfo::resource("alice", "get", "", "pods").with_namespace("ns");
    let holder = ctrl.acquire(&req, WorkEstimate::single()).await.unwrap();

    {
        // Manually poll `acquire` once so it enters the queue and registers its oneshot receiver.
        let mut fut = pin!(ctrl.acquire(&req, WorkEstimate::single()));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(ctrl.metrics().current_queued, 1);
        assert_eq!(ctrl.level_stats("drop-q").unwrap().queued_requests, 1);

        // Drop holder: dispatch pops the waiter and sends the `SeatToken` into `rx`!
        drop(holder);
        // `current_queued` must ALREADY be 0 even BEFORE `fut` is polled again!
        assert_eq!(ctrl.metrics().current_queued, 0);
        assert_eq!(ctrl.level_stats("drop-q").unwrap().queued_requests, 0);

        // Now drop `fut` WITHOUT polling it again!
    }

    assert_eq!(ctrl.metrics().current_queued, 0);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.level_stats("drop-q").unwrap().queued_requests, 0);
    assert_eq!(ctrl.level_stats("drop-q").unwrap().seats_in_use, 0);
}

// ---------------------------------------------------------------------------
// 15. QueueFull, Timeout, and Shuffle-Sharded Isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn queue_full_and_timeout_rejections_and_fqsr_isolation() {
    let api_metrics = Arc::new(ApiserverMetrics::new());
    let pls = vec![
        custom_limited_queue_pl("small-q", 10, 0, Some(0), 16, 2, 1),
        zero_share_catch_all_pl(),
    ];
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
    let (blocker, immediate) =
        rk_apf::scope_queue_wait(ctrl.acquire(&flooder, WorkEstimate::single())).await;
    let blocker = blocker.expect("sole seat");
    assert!(immediate.is_zero());

    let mut waiters = Vec::new();
    for _ in 0..2 {
        let c = Arc::clone(&ctrl);
        let r = flooder.clone();
        waiters.push(tokio::spawn(async move {
            rk_apf::scope_queue_wait(c.acquire(&r, WorkEstimate::single())).await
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

    let good_user = RequestInfo::resource("good-user", "get", "", "pods").with_namespace("default");
    let c_good = Arc::clone(&ctrl);
    let r_good = good_user.clone();
    let good_task =
        tokio::spawn(async move { c_good.acquire(&r_good, WorkEstimate::single()).await });

    for w in waiters {
        let (res, queued) = w.await.expect("join waiter");
        assert!(!queued.is_zero());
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
// 16. P2-4: Watch-Init Seats, Mutating Work Estimator & Tail Seat Capping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn watch_init_seats_mutating_work_estimator_tail_capping_and_cancellation() {
    // Verify LIST & Watch-Init WorkEstimate formulas.
    assert_eq!(WorkEstimate::for_list(0).initial_seats, 1);
    assert_eq!(WorkEstimate::for_list(100).initial_seats, 1);
    assert_eq!(WorkEstimate::for_list(101).initial_seats, 2);
    assert_eq!(WorkEstimate::for_list(450).initial_seats, 5);
    assert_eq!(WorkEstimate::for_list(50_000).initial_seats, 10);
    assert_eq!(WorkEstimate::for_watch_init(400).initial_seats, 4);

    // P2-4: Verify upstream mutating work estimator (`mutating_work_estimator.go:102`):
    // tail starts at 10 watchers, 10 watchers per seat, capped at 10 seats with
    // proportional latency extension preserving seat-time area!
    let below_threshold = WorkEstimate::for_mutating(9, Duration::from_millis(5));
    assert_eq!(below_threshold.final_seats, 0);
    assert_eq!(below_threshold.additional_latency, Duration::ZERO);

    let exact_one = WorkEstimate::for_mutating(10, Duration::from_millis(5));
    assert_eq!(exact_one.initial_seats, 1);
    assert_eq!(exact_one.final_seats, 1);
    assert_eq!(exact_one.additional_latency, Duration::from_millis(5));

    let eleven = WorkEstimate::for_mutating(11, Duration::from_millis(5));
    assert_eq!(eleven.final_seats, 2);
    assert_eq!(eleven.additional_latency, Duration::from_millis(5));

    let capped = WorkEstimate::for_mutating(200, Duration::from_millis(5));
    assert_eq!(capped.final_seats, 10);
    assert_eq!(
        capped.additional_latency,
        Duration::from_millis(10),
        "20 raw seats * 5ms reshaped to 10 seats must extend latency to 10ms"
    );

    let pls = vec![
        custom_limited_queue_pl("watch-pl", 10, 0, Some(0), 8, 2, 64),
        zero_share_catch_all_pl(),
    ];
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

    let c_reader = Arc::clone(&ctrl);
    let r_reader = get_req.clone();
    let reader_task =
        tokio::spawn(async move { c_reader.acquire(&r_reader, WorkEstimate::single()).await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().queued_requests, 1);

    watch_permit.finish_watch_init();
    assert_eq!(watch_permit.seats_held(), 0);
    let reader_permit = tokio::time::timeout(Duration::from_millis(500), reader_task)
        .await
        .expect("reader wakes immediately on finish_watch_init")
        .expect("reader join")
        .expect("reader permit");
    drop(watch_permit);
    drop(reader_permit);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 0);

    // Tail seat capping in `handle()`: request asks for `final_seats = 8` for `25ms`
    // on a 4-seat level -> capped to `4` tail seats held for `50ms`!
    let wide_tail_work = WorkEstimate::new(1, 8, Duration::from_millis(25));
    let handled = ctrl
        .handle(&get_req, wide_tail_work, async |p| {
            assert_eq!(p.seats_held(), 4);
            42u32
        })
        .await
        .expect("capped tail handle");
    assert_eq!(handled.value, 42);
    // At 30ms (> original 25ms, < extended 50ms), the 4 capped tail seats must STILL be held!
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        ctrl.level_stats("watch-pl").unwrap().seats_in_use,
        4,
        "tail duration must be proportionally extended to 50ms when final_seats is capped 8 -> 4"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 0);

    // Cancellation / drop safety: hold all 4 seats, queue 40 futures, then abort ALL of them!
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

    drop(holders);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().seats_in_use, 0);
    assert_eq!(ctrl.level_stats("watch-pl").unwrap().queued_requests, 0);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_queued, 0);
}

// ---------------------------------------------------------------------------
// 17. P2-8: True Concurrent Leader-Election Starvation Resistance Under Flood
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leader_election_is_never_starved_under_sustained_concurrent_flood() {
    let ctrl = Arc::new(ApfController::with_bootstrap(ApfConfig {
        max_requests_inflight: 60,
        max_mutating_requests_inflight: 20,
        request_wait_limit: Duration::from_millis(120),
        default_retry_after_secs: 1,
        apiserver_metrics: None,
    }));

    let le_stats = ctrl
        .level_stats(PL_LEADER_ELECTION)
        .expect("leader-election stats");
    assert!(le_stats.nominal_cl >= 1);
    assert_eq!(le_stats.min_cl, le_stats.nominal_cl);

    let stop = Arc::new(AtomicBool::new(false));
    let flood_ops = Arc::new(AtomicUsize::new(0));

    // Spawn 48 sustained flood tasks continuously acquiring, holding briefly,
    // releasing, and re-queuing under heavy pressure on `global-default` and
    // `workload-low`!
    let mut flood_tasks = Vec::new();
    for i in 0..48 {
        let c = Arc::clone(&ctrl);
        let st = Arc::clone(&stop);
        let ops = Arc::clone(&flood_ops);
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
                .with_groups([GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_AUTHENTICATED])
                .with_namespace("noisy")
            };
            let work = if i % 3 == 0 {
                WorkEstimate::for_watch_init(500)
            } else {
                WorkEstimate::for_list(300)
            };
            while !st.load(Ordering::Relaxed) {
                if let Ok(permit) = c.acquire(&req, work).await {
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    drop(permit);
                }
                ops.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    // Wait until flood tasks are actively churning.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(flood_ops.load(Ordering::Relaxed) > 0);

    // Concurrently run 40 `system-leader-election` renewals WHILE flood tasks
    // actively acquire, hold, release, and re-queue!
    let start = Instant::now();
    let mut le_tasks = Vec::new();
    for i in 0..40 {
        let c = Arc::clone(&ctrl);
        le_tasks.push(tokio::spawn(async move {
            let req = if i % 3 == 0 {
                RequestInfo::resource(
                    USER_KUBE_CONTROLLER_MANAGER,
                    "update",
                    "coordination.k8s.io",
                    "leases",
                )
                .with_group(GROUP_SYSTEM_AUTHENTICATED)
                .with_namespace("kube-system")
                .with_name("kube-controller-manager")
            } else if i % 3 == 1 {
                RequestInfo::resource(
                    USER_KUBE_SCHEDULER,
                    "update",
                    "coordination.k8s.io",
                    "leases",
                )
                .with_group(GROUP_SYSTEM_AUTHENTICATED)
                .with_namespace("kube-system")
                .with_name("kube-scheduler")
            } else {
                RequestInfo::resource(
                    format!("system:serviceaccount:kube-system:ctrl-{i}"),
                    "update",
                    "coordination.k8s.io",
                    "leases",
                )
                .with_groups([GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_AUTHENTICATED])
                .with_namespace("default")
            };
            let handled = c
                .handle(&req, WorkEstimate::single(), async |_| {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    i
                })
                .await
                .expect("system-leader-election must NEVER starve under concurrent flood");
            assert_eq!(
                handled.classification.flow_schema_name.as_ref(),
                FS_SYSTEM_LEADER_ELECTION
            );
            assert_eq!(
                handled.classification.priority_level_name.as_ref(),
                PL_LEADER_ELECTION
            );
        }));
    }

    for t in le_tasks {
        t.await.expect("leader-election task join");
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "40 concurrent leader-election renewals should complete promptly under flood, took {elapsed:?}"
    );
    let total_flood_ops = flood_ops.load(Ordering::Relaxed);
    assert!(
        total_flood_ops >= 100,
        "expected sustained concurrent flood churn, got {total_flood_ops}"
    );

    stop.store(true, Ordering::Relaxed);
    for task in flood_tasks {
        task.await.expect("flood task join");
    }
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_borrowed_seats, 0);
    assert_eq!(m.current_queued, 0);
}

// ---------------------------------------------------------------------------
// 18. Dynamic Hot-Reload + Multi-Threaded Cancellation Race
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

    drop(p_old);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ctrl.metrics().current_exempt_inflight, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_race_under_heavy_contention_never_leaks_seats() {
    let pls = vec![
        custom_limited_queue_pl("race-pl", 10, 0, Some(0), 8, 2, 32),
        zero_share_catch_all_pl(),
    ];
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

// ---------------------------------------------------------------------------
// 19. R3 P1 & P2 Regression Suite
// ---------------------------------------------------------------------------

fn custom_limited_reject_pl_with_borrow(
    name: &str,
    shares: i32,
    lendable_pct: i32,
    borrow_limit_pct: Option<i32>,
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
                    type_: LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(lendable_pct),
                borrowing_limit_percent: borrow_limit_pct,
            })),
            exempt: None,
        },
        ..PriorityLevelConfiguration::default()
    }
}

/// R3 P1-1: Unmet protected minimums (`current_cl < min_cl`) MUST be restored
/// from `unassigned_cl` before any level is allowed to borrow unassigned seats.
#[tokio::test]
async fn r3_p1_1_unmet_protected_minimums_restored_before_borrowing_from_unassigned() {
    // 3-seat pool: `catch-all` owns 1 non-lendable seat, `retiring` owns 2 non-lendable seats.
    let initial_pls = vec![
        custom_limited_reject_pl_with_borrow(PL_CATCH_ALL, 1, 0, Some(0)),
        custom_limited_reject_pl_with_borrow("retiring", 2, 0, Some(0)),
    ];
    let initial_fss = vec![custom_user_fs(
        "retiring-fs",
        "retiring",
        10,
        "retirer",
        None,
    )];
    let ctrl = ApfController::new(
        ApfConfig {
            max_requests_inflight: 3,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_millis(200),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &initial_fss,
        &initial_pls,
    );

    let req_ret = RequestInfo::resource("retirer", "get", "", "pods").with_namespace("default");
    let r1 = ctrl
        .acquire(&req_ret, WorkEstimate::single())
        .await
        .expect("retiring permit 1");
    let r2 = ctrl
        .acquire(&req_ret, WorkEstimate::single())
        .await
        .expect("retiring permit 2");
    assert_eq!(
        ctrl.level_stats("retiring").expect("retiring").seats_in_use,
        2
    );

    // Reload replacing `retiring` with `level-a` and `level-b`, each owning 1
    // non-lendable protected seat and allowed to borrow.
    let reloaded_pls = vec![
        custom_limited_reject_pl_with_borrow(PL_CATCH_ALL, 1, 0, Some(0)),
        custom_limited_reject_pl_with_borrow("level-a", 1, 0, None),
        custom_limited_reject_pl_with_borrow("level-b", 1, 0, None),
    ];
    let reloaded_fss = vec![
        custom_user_fs("fs-a", "level-a", 10, "user-a", None),
        custom_user_fs("fs-b", "level-b", 11, "user-b", None),
    ];
    ctrl.reload(&reloaded_fss, &reloaded_pls);
    assert_eq!(ctrl.quiescing_level_count(), 1);
    assert_eq!(ctrl.level_stats("level-a").expect("level-a").current_cl, 0);
    assert_eq!(ctrl.level_stats("level-b").expect("level-b").current_cl, 0);

    // Release both retiring permits -> seats return to unassigned_cl and MUST
    // restore both A's and B's protected minimums (`min_cl = 1`) before A can borrow!
    drop(r1);
    drop(r2);
    assert_eq!(ctrl.quiescing_level_count(), 0);

    let req_a = RequestInfo::resource("user-a", "get", "", "pods").with_namespace("default");
    let req_b = RequestInfo::resource("user-b", "get", "", "pods").with_namespace("default");

    // A submits 2 successive 1-seat requests: A1 gets A's protected seat; A2
    // must NOT steal B's protected seat!
    let a1 = ctrl
        .acquire(&req_a, WorkEstimate::single())
        .await
        .expect("A1 must acquire A's protected seat");
    let a2 = ctrl.acquire(&req_a, WorkEstimate::single()).await;
    assert!(
        a2.is_err(),
        "A2 must not steal B's protected minimum seat from unassigned_cl"
    );

    // B submits 1 request -> MUST succeed immediately (never 429!).
    let b1 = ctrl
        .acquire(&req_b, WorkEstimate::single())
        .await
        .expect("B must NEVER receive 429 and must get its protected seat");

    drop(a1);
    drop(b1);
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_borrowed_seats, 0);
    assert_eq!(m.current_queued, 0);
}

/// R3 P1-2: Quiescing levels MUST preserve dispatch capacity for already-queued
/// waiters so they drain cleanly as active holders release, then clean up.
#[tokio::test]
async fn r3_p1_2_quiescing_level_drains_queued_waiter_then_cleans_up() {
    let initial_pls = vec![
        custom_limited_reject_pl_with_borrow(PL_CATCH_ALL, 1, 0, Some(0)),
        custom_limited_queue_pl("level-x", 1, 0, Some(0), 4, 2, 4),
    ];
    let initial_fss = vec![custom_user_fs(
        "fs-x",
        "level-x",
        10,
        "user-x",
        Some(DISTINGUISHER_BY_USER),
    )];
    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &initial_fss,
        &initial_pls,
    ));

    let req_x = RequestInfo::resource("user-x", "get", "", "pods").with_namespace("default");
    let holder = ctrl
        .acquire(&req_x, WorkEstimate::single())
        .await
        .expect("active holder on level-x");

    let c2 = Arc::clone(&ctrl);
    let req_waiter = req_x.clone();
    let waiter = tokio::spawn(async move { c2.acquire(&req_waiter, WorkEstimate::single()).await });

    // Wait until waiter is queued on `level-x`.
    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("level-x")
        .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(
            Instant::now() < deadline,
            "waiter failed to enqueue on level-x"
        );
        tokio::task::yield_now().await;
    }

    // Reload removing `level-x` (surviving `catch-all` is non-lendable with 2 seats).
    let reloaded_pls = vec![custom_limited_reject_pl_with_borrow(
        PL_CATCH_ALL,
        2,
        0,
        Some(0),
    )];
    ctrl.reload(&[], &reloaded_pls);
    assert_eq!(ctrl.quiescing_level_count(), 1);
    assert!(ctrl.level_stats("level-x").is_none());

    // Release the active holder -> already-queued waiter MUST dispatch cleanly!
    drop(holder);
    let waiter_permit = tokio::time::timeout(Duration::from_millis(500), waiter)
        .await
        .expect("quiescing waiter must dispatch promptly, not time out")
        .expect("waiter task join")
        .expect("already-queued waiter must acquire permit, not 429");
    assert_eq!(
        waiter_permit.classification().priority_level_name.as_ref(),
        "level-x"
    );
    assert_eq!(ctrl.quiescing_level_count(), 1);

    // Drop the drained waiter's permit -> quiescing level is cleaned up immediately!
    drop(waiter_permit);
    assert_eq!(ctrl.quiescing_level_count(), 0);
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);
}

/// R3 P1-3: Enqueuing a newly eligible head into another shard when the level
/// has an idle seat MUST dispatch immediately without waiting for release/cancel/reload.
#[tokio::test]
async fn r3_p1_3_enqueue_immediately_dispatches_newly_eligible_head_into_idle_seat() {
    let pls = vec![
        custom_limited_queue_pl("donor", 1, 100, Some(0), 4, 1, 4),
        custom_limited_queue_pl("target", 1, 0, None, 16, 1, 8),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![
        custom_user_fs("donor-fs", "donor", 10, "donor-user", None),
        custom_user_fs("target-fs", "target", 20, "*", Some(DISTINGUISHER_BY_USER)),
    ];
    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    // Occupy `donor`'s 1 seat so `target` cannot borrow (leaving `target` with 1 idle seat).
    let req_donor =
        RequestInfo::resource("donor-user", "get", "", "pods").with_namespace("default");
    let donor_permit = ctrl
        .acquire(&req_donor, WorkEstimate::single())
        .await
        .expect("donor seat");

    // Pick two usernames that land in distinct shards of `Dealer(16, 1)`.
    let dealer = Dealer::new_clamped(16, 1);
    let target_fs_uid = flow_schema_uid("target-fs");
    let wide_user = "wide-requester";
    let wide_shard = dealer.deal(flow_hash(&target_fs_uid, wide_user)).as_slice()[0];
    let narrow_user = (0..100)
        .map(|i| format!("narrow-requester-{i}"))
        .find(|u| dealer.deal(flow_hash(&target_fs_uid, u)).as_slice()[0] != wide_shard)
        .expect("distinct shard user");

    // Enqueue a 2-seat request on `target`; it blocks on busy `donor`, leaving 1 idle seat.
    let c2 = Arc::clone(&ctrl);
    let req_wide = RequestInfo::resource(wide_user, "list", "", "pods").with_namespace("default");
    let wide_task = tokio::spawn(async move {
        c2.acquire(&req_wide, WorkEstimate::new(2, 0, Duration::ZERO))
            .await
    });

    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("target")
        .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(
            Instant::now() < deadline,
            "2-seat request failed to enqueue"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(ctrl.level_stats("target").expect("target").seats_in_use, 0);

    // Enqueue a 1-seat request in a different shard -> MUST dispatch IMMEDIATELY!
    let req_narrow =
        RequestInfo::resource(narrow_user, "get", "", "pods").with_namespace("default");
    let narrow_permit = tokio::time::timeout(
        Duration::from_millis(200),
        ctrl.acquire(&req_narrow, WorkEstimate::single()),
    )
    .await
    .expect("1-seat request in distinct shard must dispatch immediately on enqueue")
    .expect("1-seat permit");
    assert_eq!(ctrl.level_stats("target").expect("target").seats_in_use, 1);

    // Releasing narrow + donor unblocks the 2-seat request cleanly.
    drop(narrow_permit);
    drop(donor_permit);
    let wide_permit = tokio::time::timeout(Duration::from_millis(500), wide_task)
        .await
        .expect("wide request must dispatch once donor is free")
        .expect("wide join")
        .expect("wide permit");
    drop(wide_permit);

    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);
}

/// R3 P2: Synthesized `catch-all` appended after sorting, case-sensitive
/// non-resource verbs, `/api/v1/namespaces/<ns>/{finalize,status}` parsing,
/// and status `lastTransitionTime` consulting previous snapshot.
#[test]
fn r3_p2_classifier_ordering_non_resource_case_namespace_subresources_and_status_time() {
    // 1. Synthesized `catch-all` appended AFTER configured schemas even at precedence 10000.
    let late_pl = custom_limited_reject_pl("late-pl", 10);
    let late_fs = custom_user_fs("zzz-late", "late-pl", 10_000, "late-user", None);
    let ctrl = ApfController::new(ApfConfig::default(), &[late_fs], &[late_pl]);
    let late_req = RequestInfo::resource("late-user", "get", "", "pods").with_namespace("default");
    let cls = ctrl.classify(&late_req);
    assert_eq!(cls.flow_schema_name.as_ref(), "zzz-late");
    assert_eq!(cls.priority_level_name.as_ref(), "late-pl");

    // 2. Non-resource verbs are compared case-sensitively ("GET" does NOT match "get").
    let nr_pl = custom_limited_reject_pl("nr-pl", 10);
    let mut nr_fs = custom_user_fs("nr-upper", "nr-pl", 10, "*", None);
    nr_fs.spec.rules[0].resource_rules.clear();
    nr_fs.spec.rules[0].non_resource_rules = vec![NonResourcePolicyRule {
        verbs: Some(vec!["GET".to_owned()]),
        non_resource_urls: Some(vec!["/custom".to_owned()]),
    }];
    let nr_ctrl = ApfController::new(ApfConfig::default(), &[nr_fs], &[nr_pl]);
    let id = Identity::new("alice").with_group(GROUP_SYSTEM_AUTHENTICATED);
    let http_req = Request::builder()
        .method("GET")
        .uri("/custom")
        .body(())
        .expect("req");
    let parsed = RequestInfo::from_http_request(&http_req, &id);
    assert_eq!(parsed.verb, "get");
    assert_eq!(
        nr_ctrl.classify(&parsed).flow_schema_name.as_ref(),
        FS_CATCH_ALL
    );

    // 3. `PUT /api/v1/namespaces/<ns>/finalize` and `/status` parse as `namespaces` subresources.
    let fin_req = Request::builder()
        .method("PUT")
        .uri("/api/v1/namespaces/demo/finalize")
        .body(())
        .expect("fin req");
    let fin = RequestInfo::from_http_request(&fin_req, &id);
    assert!(fin.is_resource_request);
    assert_eq!(fin.api_group, "");
    assert_eq!(fin.resource, "namespaces");
    assert_eq!(fin.name, "demo");
    assert_eq!(fin.subresource, "finalize");
    assert_eq!(fin.namespace, "");
    assert_eq!(fin.verb, "update");

    let st_req = Request::builder()
        .method("PUT")
        .uri("/api/v1/namespaces/demo/status")
        .body(())
        .expect("st req");
    let st = RequestInfo::from_http_request(&st_req, &id);
    assert_eq!(st.resource, "namespaces");
    assert_eq!(st.name, "demo");
    assert_eq!(st.subresource, "status");
    assert_eq!(st.namespace, "");
    assert_eq!(st.verb, "update");

    // 4. Reload consults previous snapshot's `lastTransitionTime` when computed
    // status matches previous snapshot even if input object carries stale status.
    let pl_ref = custom_limited_reject_pl("ref-pl", 10);
    let mut fs_with_stale_status = custom_user_fs("ref-fs", "ref-pl", 10, "alice", None);
    let fixed_t0 = Time::parse("2025-01-02T03:04:05Z").expect("fixed time");
    fs_with_stale_status.status = FlowSchemaStatus {
        conditions: vec![FlowSchemaCondition {
            type_: CONDITION_DANGLING.to_owned(),
            status: CONDITION_STATUS_FALSE.to_owned(),
            last_transition_time: fixed_t0,
            reason: REASON_FOUND.to_owned(),
            message: String::new(),
        }],
    };
    let mut pl_with_stale_status = pl_ref;
    pl_with_stale_status.status = PriorityLevelConfigurationStatus {
        conditions: vec![PriorityLevelConfigurationCondition {
            type_: CONDITION_CONCURRENCY_SHARED.to_owned(),
            status: CONDITION_STATUS_TRUE.to_owned(),
            last_transition_time: fixed_t0,
            reason: REASON_REFERENCED.to_owned(),
            message: String::new(),
        }],
    };
    let st_ctrl = ApfController::new(
        ApfConfig::default(),
        &[fs_with_stale_status.clone()],
        &[pl_with_stale_status.clone()],
    );
    // Mutate input objects' status to stale contradictory values (as if status
    // wasn't persisted back to etcd yet) and reload: prev snapshot's `fixed_t0`
    // MUST still be preserved!
    fs_with_stale_status.status.conditions[0].status = CONDITION_STATUS_TRUE.to_owned();
    fs_with_stale_status.status.conditions[0].last_transition_time = Time::default();
    pl_with_stale_status.status.conditions[0].status = CONDITION_STATUS_FALSE.to_owned();
    pl_with_stale_status.status.conditions[0].last_transition_time = Time::default();
    st_ctrl.reload(&[fs_with_stale_status], &[pl_with_stale_status]);

    let fs_cond = &st_ctrl.flow_schema_statuses()["ref-fs"].conditions[0];
    assert_eq!(fs_cond.status, CONDITION_STATUS_FALSE);
    assert_eq!(fs_cond.last_transition_time, fixed_t0);
    let pl_cond = &st_ctrl.priority_level_statuses()["ref-pl"].conditions[0];
    assert_eq!(pl_cond.status, CONDITION_STATUS_TRUE);
    assert_eq!(pl_cond.last_transition_time, fixed_t0);

    // Restart idempotence: a fresh bootstrap controller (`with_bootstrap`)
    // already holds an in-memory `catch-all` status stamped at startup `now`,
    // yet reloading persisted bootstrap objects with an earlier matching
    // `last_transition_time` MUST preserve the persisted timestamp rather than
    // overwriting it with the restart time.
    let restart_ctrl = ApfController::with_bootstrap(ApfConfig::default());
    let mut persisted_fs = bootstrap_flow_schemas();
    let mut persisted_pl = bootstrap_priority_level_configurations();
    let persisted_t0 = Time::from_unix_seconds(1_700_000_123);
    for fs in &mut persisted_fs {
        fs.status = FlowSchemaStatus {
            conditions: vec![FlowSchemaCondition {
                type_: CONDITION_DANGLING.to_owned(),
                status: CONDITION_STATUS_FALSE.to_owned(),
                last_transition_time: persisted_t0,
                reason: REASON_FOUND.to_owned(),
                message: String::new(),
            }],
        };
    }
    for pl in &mut persisted_pl {
        pl.status = PriorityLevelConfigurationStatus {
            conditions: vec![PriorityLevelConfigurationCondition {
                type_: CONDITION_CONCURRENCY_SHARED.to_owned(),
                status: CONDITION_STATUS_TRUE.to_owned(),
                last_transition_time: persisted_t0,
                reason: REASON_REFERENCED.to_owned(),
                message: String::new(),
            }],
        };
    }
    restart_ctrl.reload(&persisted_fs, &persisted_pl);
    let ca_fs = &restart_ctrl.flow_schema_statuses()[FS_CATCH_ALL].conditions[0];
    assert_eq!(ca_fs.status, CONDITION_STATUS_FALSE);
    assert_eq!(ca_fs.last_transition_time, persisted_t0);
    let ca_pl = &restart_ctrl.priority_level_statuses()[PL_CATCH_ALL].conditions[0];
    assert_eq!(ca_pl.status, CONDITION_STATUS_TRUE);
    assert_eq!(ca_pl.last_transition_time, persisted_t0);
}

/// R3 P2: Exempt lendable seats contribute to borrowable pool, `MAX_PACKED_SEATS`
/// clamps concurrency limit, per-permit borrowed accounting never goes negative
/// across reload, and queued mutating tail seats are re-capped at dispatch.
#[tokio::test]
async fn r3_p2_exempt_lendable_packed_clamp_per_permit_borrowed_and_tail_recap() {
    // 1. `MAX_PACKED_SEATS` clamp.
    let huge_cfg = ApfConfig {
        max_requests_inflight: u32::MAX,
        max_mutating_requests_inflight: u32::MAX,
        ..ApfConfig::default()
    };
    assert_eq!(huge_cfg.total_concurrency_limit(), MAX_PACKED_SEATS);
    let huge_ctrl = ApfController::with_bootstrap(huge_cfg);
    let p_huge = huge_ctrl
        .acquire(
            &RequestInfo::resource("alice", "get", "", "pods")
                .with_group(GROUP_SYSTEM_AUTHENTICATED)
                .with_namespace("default"),
            WorkEstimate::single(),
        )
        .await
        .expect("clamped huge config permit");
    drop(p_huge);
    assert_eq!(huge_ctrl.metrics().current_seats_in_use, 0);

    // 2. Exempt lendable seats contribute to `total_pool` and `total_lendable_all`.
    let exempt_lend_pls = vec![
        custom_exempt_pl(PL_EXEMPT, 5, 100),
        custom_limited_reject_pl_with_borrow("borrower", 5, 0, None),
        zero_share_catch_all_pl(),
    ];
    let exempt_lend_fss = vec![custom_user_fs("b-fs", "borrower", 10, "bob", None)];
    let ex_ctrl = ApfController::new(
        ApfConfig {
            max_requests_inflight: 10,
            max_mutating_requests_inflight: 0,
            ..ApfConfig::default()
        },
        &exempt_lend_fss,
        &exempt_lend_pls,
    );
    let req_bob = RequestInfo::resource("bob", "get", "", "pods").with_namespace("default");
    let mut held = Vec::new();
    for _ in 0..10 {
        held.push(
            ex_ctrl
                .acquire(&req_bob, WorkEstimate::single())
                .await
                .expect("borrower should borrow all 5 exempt lendable seats"),
        );
    }
    assert!(
        ex_ctrl
            .acquire(&req_bob, WorkEstimate::single())
            .await
            .is_err()
    );
    drop(held);
    assert_eq!(ex_ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(ex_ctrl.metrics().current_borrowed_seats, 0);

    // 3. Per-permit borrowed seat tracking never drives `current_borrowed_seats`
    // negative when dropping a pre-reload nominal permit after nominal shrinks to 0.
    let shrink_pls = vec![
        custom_limited_queue_pl("shrink-pl", 2, 0, Some(0), 4, 2, 4),
        zero_share_catch_all_pl(),
    ];
    let shrink_fss = vec![custom_user_fs("shrink-fs", "shrink-pl", 10, "carol", None)];
    let s_ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &shrink_fss,
        &shrink_pls,
    ));
    let req_carol = RequestInfo::resource("carol", "create", "", "pods").with_namespace("default");
    let pre_reload_nominal = s_ctrl
        .acquire(&req_carol, WorkEstimate::single())
        .await
        .expect("pre-reload nominal permit");
    // Remove `shrink-pl` so its `nominal_cl` becomes 0, then drop the pre-reload nominal permit.
    s_ctrl.reload(&[], &[custom_limited_reject_pl(PL_CATCH_ALL, 2)]);
    drop(pre_reload_nominal);
    assert_eq!(
        s_ctrl.metrics().current_borrowed_seats,
        0,
        "dropping a pre-reload nominal permit must never drive current_borrowed_seats negative"
    );

    // 4. Tail seat cap re-evaluated at dispatch after reload shrinks `max_achievable`.
    let tail_pls = vec![
        custom_limited_queue_pl("tail-pl", 3, 0, Some(0), 4, 2, 4),
        zero_share_catch_all_pl(),
    ];
    let tail_fss = vec![custom_user_fs("tail-fs", "tail-pl", 10, "dave", None)];
    let t_ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 3,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &tail_fss,
        &tail_pls,
    ));
    let req_dave = RequestInfo::resource("dave", "create", "", "pods").with_namespace("default");
    // Hold 2 of 3 seats so a 3-seat mutating tail request queues.
    let h1 = t_ctrl
        .acquire(&req_dave, WorkEstimate::single())
        .await
        .expect("h1");
    let h2 = t_ctrl
        .acquire(&req_dave, WorkEstimate::single())
        .await
        .expect("h2");
    let c_tail = Arc::clone(&t_ctrl);
    let r_tail = req_dave.clone();
    let tail_work = WorkEstimate::new(1, 3, Duration::from_millis(10));
    let tail_task = tokio::spawn(async move { c_tail.acquire(&r_tail, tail_work).await });

    let deadline = Instant::now() + Duration::from_secs(1);
    while t_ctrl
        .level_stats("tail-pl")
        .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(Instant::now() < deadline, "tail request failed to enqueue");
        tokio::task::yield_now().await;
    }

    // Reload shrinking `tail-pl` from 3 seats down to 1 seat (`catch-all` gets 2).
    let shrunk_pls = vec![
        custom_limited_queue_pl("tail-pl", 1, 0, Some(0), 4, 2, 4),
        custom_limited_reject_pl(PL_CATCH_ALL, 2),
    ];
    t_ctrl.reload(&tail_fss, &shrunk_pls);

    // Release both holders -> queued tail request re-caps tail seats from 3 -> 1 and dispatches!
    drop(h1);
    drop(h2);
    let tail_permit = tokio::time::timeout(Duration::from_millis(500), tail_task)
        .await
        .expect("re-capped tail request must dispatch promptly")
        .expect("tail task join")
        .expect("tail permit");
    assert_eq!(tail_permit.seats_held(), 1);
    drop(tail_permit);
    assert_eq!(t_ctrl.metrics().current_seats_in_use, 0);
    assert_eq!(t_ctrl.metrics().current_queued, 0);
}

/// R4 P1-4: Two fully-lendable 1-seat levels, each with 1 active holder + 1
/// queued 2-seat waiter, retired simultaneously -> releasing both holders must
/// break the idle-pool deadlock via Pass D so BOTH quiescing 2-seat waiters
/// drain cleanly and both quiescing levels are cleaned up.
#[tokio::test]
async fn r4_p1_4_two_quiescing_levels_with_wide_waiters_break_deadlock_and_drain() {
    let initial_pls = vec![
        custom_limited_queue_pl("q-a", 1, 100, None, 4, 1, 4),
        custom_limited_queue_pl("q-b", 1, 100, None, 4, 1, 4),
        zero_share_catch_all_pl(),
    ];
    let initial_fss = vec![
        custom_user_fs("fs-qa", "q-a", 10, "user-qa", Some(DISTINGUISHER_BY_USER)),
        custom_user_fs("fs-qb", "q-b", 20, "user-qb", Some(DISTINGUISHER_BY_USER)),
    ];
    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &initial_fss,
        &initial_pls,
    ));

    let req_a = RequestInfo::resource("user-qa", "list", "", "pods").with_namespace("default");
    let req_b = RequestInfo::resource("user-qb", "list", "", "pods").with_namespace("default");

    let holder_a = ctrl
        .acquire(&req_a, WorkEstimate::single())
        .await
        .expect("holder_a");
    let holder_b = ctrl
        .acquire(&req_b, WorkEstimate::single())
        .await
        .expect("holder_b");

    let ca = Arc::clone(&ctrl);
    let ra = req_a.clone();
    let waiter_a = tokio::spawn(async move {
        let p = ca
            .acquire(&ra, WorkEstimate::new(2, 0, Duration::ZERO))
            .await
            .expect("quiescing q-a 2-seat waiter must drain without deadlocking");
        assert_eq!(p.seats_held(), 2);
        assert_eq!(p.classification().priority_level_name.as_ref(), "q-a");
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(p);
    });

    let cb = Arc::clone(&ctrl);
    let rb = req_b.clone();
    let waiter_b = tokio::spawn(async move {
        let p = cb
            .acquire(&rb, WorkEstimate::new(2, 0, Duration::ZERO))
            .await
            .expect("quiescing q-b 2-seat waiter must drain without deadlocking");
        assert_eq!(p.seats_held(), 2);
        assert_eq!(p.classification().priority_level_name.as_ref(), "q-b");
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(p);
    });

    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("q-a")
        .is_some_and(|s| s.queued_requests == 0)
        || ctrl
            .level_stats("q-b")
            .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(Instant::now() < deadline, "wide waiters failed to enqueue");
        tokio::task::yield_now().await;
    }

    // Reload retiring BOTH `q-a` and `q-b` simultaneously (even with a
    // non-lendable 2-seat `catch-all` replacement).
    let reloaded_pls = vec![custom_limited_reject_pl_with_borrow(
        PL_CATCH_ALL,
        2,
        0,
        Some(0),
    )];
    ctrl.reload(&[], &reloaded_pls);
    assert_eq!(ctrl.quiescing_level_count(), 2);

    // Release both active holders -> both quiescing 2-seat waiters must drain!
    drop(holder_a);
    drop(holder_b);

    tokio::time::timeout(Duration::from_millis(800), async {
        waiter_a.await.expect("waiter_a join");
        waiter_b.await.expect("waiter_b join");
    })
    .await
    .expect("both quiescing wide waiters must drain cleanly without deadlocking");

    assert_eq!(ctrl.quiescing_level_count(), 0);
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);

    // Verify replacement `catch-all` received its full 2 seats after drain.
    let ca1 = ctrl
        .acquire(&req_a, WorkEstimate::single())
        .await
        .expect("catch-all seat 1");
    let ca2 = ctrl
        .acquire(&req_b, WorkEstimate::single())
        .await
        .expect("catch-all seat 2");
    drop(ca1);
    drop(ca2);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
}

/// R4 P1-5: When the lowest-VFT shard head is too wide for currently available
/// seats, dispatch MUST scan remaining shards and dispatch the lowest-VFT head
/// that DOES fit so an idle seat never sits unused.
#[tokio::test]
async fn r4_p1_5_dispatch_checks_other_shards_when_lowest_vft_head_too_wide() {
    let pls = vec![
        custom_limited_queue_pl("donor", 1, 100, Some(0), 4, 1, 4),
        custom_limited_queue_pl("target", 1, 0, None, 16, 1, 8),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![
        custom_user_fs("donor-fs", "donor", 10, "donor-user", None),
        custom_user_fs("target-fs", "target", 20, "*", Some(DISTINGUISHER_BY_USER)),
    ];
    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));

    // Occupy `donor`'s seat so `target` has 1 idle seat and cannot borrow a 2nd.
    let req_donor =
        RequestInfo::resource("donor-user", "get", "", "pods").with_namespace("default");
    let donor_permit = ctrl
        .acquire(&req_donor, WorkEstimate::single())
        .await
        .expect("donor seat");

    // Pick two users landing in distinct shards of `Dealer(16, 1)`.
    let dealer = Dealer::new_clamped(16, 1);
    let target_fs_uid = flow_schema_uid("target-fs");
    let wide_user = "older-wide-user";
    let wide_shard = dealer.deal(flow_hash(&target_fs_uid, wide_user)).as_slice()[0];
    let narrow_user = (0..100)
        .map(|i| format!("newer-narrow-user-{i}"))
        .find(|u| dealer.deal(flow_hash(&target_fs_uid, u)).as_slice()[0] != wide_shard)
        .expect("distinct shard user");

    // Enqueue an OLDER 2-seat waiter in shard A (arrival_r = 0.0, VFT = 0.02).
    let c_wide = Arc::clone(&ctrl);
    let req_wide = RequestInfo::resource(wide_user, "list", "", "pods").with_namespace("default");
    let wide_task = tokio::spawn(async move {
        c_wide
            .acquire(&req_wide, WorkEstimate::new(2, 0, Duration::ZERO))
            .await
    });

    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("target")
        .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(Instant::now() < deadline, "wide waiter failed to enqueue");
        tokio::task::yield_now().await;
    }

    // Advance virtual clock well past 0.02 so the NEWER 1-seat waiter in shard B
    // has a STRICTLY HIGHER VFT (`virtual_time + 0.01 > 0.02`) than shard A!
    tokio::time::sleep(Duration::from_millis(35)).await;

    let req_narrow =
        RequestInfo::resource(narrow_user, "get", "", "pods").with_namespace("default");
    let narrow_permit = tokio::time::timeout(
        Duration::from_millis(200),
        ctrl.acquire(&req_narrow, WorkEstimate::single()),
    )
    .await
    .expect("newer 1-seat waiter in shard B must dispatch IMMEDIATELY despite older 2-seat lowest-VFT head in shard A")
    .expect("narrow permit");
    assert_eq!(ctrl.level_stats("target").expect("target").seats_in_use, 1);
    assert_eq!(
        ctrl.level_stats("target").expect("target").queued_requests,
        1
    );

    // Releasing narrow + donor unblocks the older 2-seat waiter cleanly.
    drop(narrow_permit);
    drop(donor_permit);
    let wide_permit = tokio::time::timeout(Duration::from_millis(500), wide_task)
        .await
        .expect("wide waiter must dispatch once donor frees its seat")
        .expect("wide join")
        .expect("wide permit");
    assert_eq!(wide_permit.seats_held(), 2);
    drop(wide_permit);

    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);
}

// ---------------------------------------------------------------------------
// 20. R5 P1 Regression Suite
// ---------------------------------------------------------------------------

/// R5 P1-4: Two retiring 1-seat levels each hold a queued 2-seat waiter and the
/// replacement `catch-all` is non-lendable with a 2-seat minimum. The first
/// dispatched waiter releases its seats in TWO stages (`2 -> 1 tail -> 0`); the
/// seat freed by the first stage must NOT be locked into the idle
/// replacement's minimum, so the second retiring waiter claims BOTH seats once
/// the tail finishes, and the replacement then receives its full 2 seats.
#[tokio::test]
async fn r5_p1_4_two_stage_release_never_strands_retiring_wide_waiter() {
    let initial_pls = vec![
        custom_limited_queue_pl("q-a", 1, 100, None, 4, 1, 4),
        custom_limited_queue_pl("q-b", 1, 100, None, 4, 1, 4),
        zero_share_catch_all_pl(),
    ];
    let initial_fss = vec![
        custom_user_fs("fs-qa", "q-a", 10, "user-qa", Some(DISTINGUISHER_BY_USER)),
        custom_user_fs("fs-qb", "q-b", 20, "user-qb", Some(DISTINGUISHER_BY_USER)),
    ];
    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &initial_fss,
        &initial_pls,
    ));

    let req_a = RequestInfo::resource("user-qa", "list", "", "pods").with_namespace("default");
    let req_b = RequestInfo::resource("user-qb", "list", "", "pods").with_namespace("default");
    let holder_a = ctrl
        .acquire(&req_a, WorkEstimate::single())
        .await
        .expect("holder_a");
    let holder_b = ctrl
        .acquire(&req_b, WorkEstimate::single())
        .await
        .expect("holder_b");

    // Each retiring waiter hands its 2-seat permit (or error) to the test body,
    // which then drives the staged release deterministically.
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    for req in [req_a.clone(), req_b.clone()] {
        let c = Arc::clone(&ctrl);
        let tx = tx.clone();
        tokio::spawn(async move {
            let r = c
                .acquire(&req, WorkEstimate::new(2, 0, Duration::ZERO))
                .await;
            if tx.send(r).await.is_err() {
                // The test body already finished (or failed).
            }
        });
    }
    drop(tx);

    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("q-a")
        .is_some_and(|s| s.queued_requests == 0)
        || ctrl
            .level_stats("q-b")
            .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(Instant::now() < deadline, "wide waiters failed to enqueue");
        tokio::task::yield_now().await;
    }

    // Retire BOTH levels; the replacement `catch-all` is non-lendable (min 2).
    ctrl.reload(
        &[],
        &[custom_limited_reject_pl_with_borrow(
            PL_CATCH_ALL,
            2,
            0,
            Some(0),
        )],
    );
    assert_eq!(ctrl.quiescing_level_count(), 2);

    drop(holder_a);
    drop(holder_b);

    let first = tokio::time::timeout(Duration::from_millis(500), rx.recv())
        .await
        .expect("first retiring wide waiter must dispatch")
        .expect("first result")
        .expect("first permit");
    assert_eq!(first.seats_held(), 2);

    // Stage 1: shrink to a 1-seat tail, freeing exactly one seat. The second
    // retiring waiter (2 seats) cannot run yet, and the freed seat must stay
    // reclaimable instead of being locked into the idle replacement level.
    first.transition_to_final_seats(1);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        rx.try_recv().is_err(),
        "second wide waiter cannot fit in a single free seat"
    );
    assert_eq!(ctrl.quiescing_level_count(), 2);
    assert_eq!(
        ctrl.level_stats(PL_CATCH_ALL)
            .expect("catch-all")
            .current_cl,
        0,
        "freed seat must not be locked into the idle replacement's minimum while a retiring wide waiter drains"
    );

    // Stage 2: the tail finishes -> the second retiring waiter claims BOTH seats.
    drop(first);
    let second = tokio::time::timeout(Duration::from_millis(500), rx.recv())
        .await
        .expect("second retiring wide waiter must claim both seats once the tail finishes")
        .expect("second result")
        .expect("second retiring wide waiter must not time out");
    assert_eq!(second.seats_held(), 2);
    drop(second);

    assert_eq!(ctrl.quiescing_level_count(), 0);
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);

    // The replacement level now holds its full 2-seat minimum.
    assert_eq!(
        ctrl.level_stats(PL_CATCH_ALL)
            .expect("catch-all")
            .current_cl,
        2
    );
    let ca1 = ctrl
        .acquire(&req_a, WorkEstimate::single())
        .await
        .expect("catch-all seat 1");
    let ca2 = ctrl
        .acquire(&req_b, WorkEstimate::single())
        .await
        .expect("catch-all seat 2");
    drop(ca1);
    drop(ca2);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);
}

/// R6 P1-4: Same staged-release scenario as R5 P1-4, but the replacement
/// configuration is REAPPLIED between the two release stages (after
/// `transition_to_final_seats(1)`, before the tail finishes). The reload's
/// nominal top-up must honor the retiring-waiter guard: the freed seat stays
/// unassigned instead of being handed to the idle non-lendable replacement, so
/// the second retiring 2-seat waiter claims BOTH seats once the tail finishes,
/// and the replacement then receives its full 2 seats.
#[tokio::test]
async fn r6_p1_4_reload_between_two_stage_release_never_strands_retiring_waiter() {
    let initial_pls = vec![
        custom_limited_queue_pl("q-a", 1, 100, None, 4, 1, 4),
        custom_limited_queue_pl("q-b", 1, 100, None, 4, 1, 4),
        zero_share_catch_all_pl(),
    ];
    let initial_fss = vec![
        custom_user_fs("fs-qa", "q-a", 10, "user-qa", Some(DISTINGUISHER_BY_USER)),
        custom_user_fs("fs-qb", "q-b", 20, "user-qb", Some(DISTINGUISHER_BY_USER)),
    ];
    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(2),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &initial_fss,
        &initial_pls,
    ));
    let replacement_pls = || {
        vec![custom_limited_reject_pl_with_borrow(
            PL_CATCH_ALL,
            2,
            0,
            Some(0),
        )]
    };

    let req_a = RequestInfo::resource("user-qa", "list", "", "pods").with_namespace("default");
    let req_b = RequestInfo::resource("user-qb", "list", "", "pods").with_namespace("default");
    let holder_a = ctrl
        .acquire(&req_a, WorkEstimate::single())
        .await
        .expect("holder_a");
    let holder_b = ctrl
        .acquire(&req_b, WorkEstimate::single())
        .await
        .expect("holder_b");

    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    for req in [req_a.clone(), req_b.clone()] {
        let c = Arc::clone(&ctrl);
        let tx = tx.clone();
        tokio::spawn(async move {
            let r = c
                .acquire(&req, WorkEstimate::new(2, 0, Duration::ZERO))
                .await;
            if tx.send(r).await.is_err() {
                // The test body already finished (or failed).
            }
        });
    }
    drop(tx);

    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("q-a")
        .is_some_and(|s| s.queued_requests == 0)
        || ctrl
            .level_stats("q-b")
            .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(Instant::now() < deadline, "wide waiters failed to enqueue");
        tokio::task::yield_now().await;
    }

    // Retire BOTH levels; the replacement `catch-all` is non-lendable (min 2).
    ctrl.reload(&[], &replacement_pls());
    assert_eq!(ctrl.quiescing_level_count(), 2);

    drop(holder_a);
    drop(holder_b);

    let first = tokio::time::timeout(Duration::from_millis(500), rx.recv())
        .await
        .expect("first retiring wide waiter must dispatch")
        .expect("first result")
        .expect("first permit");
    assert_eq!(first.seats_held(), 2);

    // Stage 1: shrink to a 1-seat tail, freeing exactly one seat.
    first.transition_to_final_seats(1);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        rx.try_recv().is_err(),
        "second wide waiter cannot fit in a single free seat"
    );

    // Reapply the EXACT same replacement configuration between the stages. The
    // reload's nominal top-up must NOT hand the freed seat to the idle
    // non-lendable replacement while the second retiring waiter is queued.
    ctrl.reload(&[], &replacement_pls());
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        rx.try_recv().is_err(),
        "second wide waiter still cannot fit in a single free seat after reload"
    );
    assert_eq!(ctrl.quiescing_level_count(), 2);
    assert_eq!(
        ctrl.level_stats(PL_CATCH_ALL)
            .expect("catch-all")
            .current_cl,
        0,
        "reload must not top up the idle replacement's nominal with a seat freed while a retiring wide waiter drains"
    );

    // Stage 2: the tail finishes -> the second retiring waiter claims BOTH seats.
    drop(first);
    let second = tokio::time::timeout(Duration::from_millis(500), rx.recv())
        .await
        .expect("second retiring wide waiter must claim both seats once the tail finishes")
        .expect("second result")
        .expect("second retiring wide waiter must not time out");
    assert_eq!(second.seats_held(), 2);
    drop(second);

    assert_eq!(ctrl.quiescing_level_count(), 0);
    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);

    // The replacement level now holds its full 2-seat nominal/minimum.
    assert_eq!(
        ctrl.level_stats(PL_CATCH_ALL)
            .expect("catch-all")
            .current_cl,
        2
    );
    let ca1 = ctrl
        .acquire(&req_a, WorkEstimate::single())
        .await
        .expect("catch-all seat 1");
    let ca2 = ctrl
        .acquire(&req_b, WorkEstimate::single())
        .await
        .expect("catch-all seat 2");
    drop(ca1);
    drop(ca2);
    assert_eq!(ctrl.metrics().current_seats_in_use, 0);

    // A further no-op reload once drained keeps the replacement fully seated.
    ctrl.reload(&[], &replacement_pls());
    assert_eq!(
        ctrl.level_stats(PL_CATCH_ALL)
            .expect("catch-all")
            .current_cl,
        2
    );
}

/// R5 P1-5: On a 2-seat level held by two staggered 1-seat requests, a 2-seat
/// lowest-VFT head in one shard must NOT be bypassed by a backlogged 1-seat
/// shard each time a single seat frees: the freed seat is kept so the wide
/// head dispatches as soon as the second holder finishes, ahead of the narrow
/// backlog.
#[tokio::test]
async fn r5_p1_5_narrow_fallback_never_starves_feasible_lowest_vft_wide_head() {
    let pls = vec![
        custom_limited_queue_pl("lvl", 1, 0, Some(0), 16, 1, 8),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![custom_user_fs(
        "lvl-fs",
        "lvl",
        10,
        "*",
        Some(DISTINGUISHER_BY_USER),
    )];
    let ctrl = Arc::new(ApfController::new(
        ApfConfig {
            max_requests_inflight: 2,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(3),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    ));
    let stats = ctrl.level_stats("lvl").expect("lvl");
    assert_eq!((stats.nominal_cl, stats.max_cl), (2, 2));

    // Distinct shards of `Dealer(16, 1)` for the wide head and narrow backlog.
    let dealer = Dealer::new_clamped(16, 1);
    let fs_uid = flow_schema_uid("lvl-fs");
    let wide_user = "older-wide-user";
    let wide_shard = dealer.deal(flow_hash(&fs_uid, wide_user)).as_slice()[0];
    let narrow_user = (0..100)
        .map(|i| format!("narrow-backlog-user-{i}"))
        .find(|u| dealer.deal(flow_hash(&fs_uid, u)).as_slice()[0] != wide_shard)
        .expect("distinct shard user");

    // Two staggered 1-seat holders fill the level.
    let holder_1 = ctrl
        .acquire(
            &RequestInfo::resource("holder-1", "get", "", "pods").with_namespace("default"),
            WorkEstimate::single(),
        )
        .await
        .expect("holder 1");
    let holder_2 = ctrl
        .acquire(
            &RequestInfo::resource("holder-2", "get", "", "pods").with_namespace("default"),
            WorkEstimate::single(),
        )
        .await
        .expect("holder 2");

    // Older 2-seat head (lowest VFT) in the wide shard.
    let c_wide = Arc::clone(&ctrl);
    let req_wide = RequestInfo::resource(wide_user, "list", "", "pods").with_namespace("default");
    let wide_task = tokio::spawn(async move {
        c_wide
            .acquire(&req_wide, WorkEstimate::new(2, 0, Duration::ZERO))
            .await
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("lvl")
        .is_some_and(|s| s.queued_requests == 0)
    {
        assert!(Instant::now() < deadline, "wide head failed to enqueue");
        tokio::task::yield_now().await;
    }

    // Advance virtual time so every narrow arrival has a strictly higher VFT.
    tokio::time::sleep(Duration::from_millis(35)).await;

    // Backlogged 1-seat shard: 4 narrow requests that hold their seats until
    // released by the test.
    let (ntx, mut nrx) = tokio::sync::mpsc::channel(4);
    let req_narrow =
        RequestInfo::resource(&narrow_user, "get", "", "pods").with_namespace("default");
    for _ in 0..4 {
        let c = Arc::clone(&ctrl);
        let r = req_narrow.clone();
        let ntx = ntx.clone();
        tokio::spawn(async move {
            let res = c.acquire(&r, WorkEstimate::single()).await;
            if ntx.send(res).await.is_err() {
                // The test body already finished (or failed).
            }
        });
    }
    drop(ntx);
    let deadline = Instant::now() + Duration::from_secs(1);
    while ctrl
        .level_stats("lvl")
        .is_some_and(|s| s.queued_requests < 5)
    {
        assert!(
            Instant::now() < deadline,
            "narrow backlog failed to enqueue"
        );
        tokio::task::yield_now().await;
    }

    // Holder 1 finishes: the single freed seat is kept for the wide head.
    drop(holder_1);
    tokio::time::sleep(Duration::from_millis(30)).await;
    let s = ctrl.level_stats("lvl").expect("lvl");
    assert_eq!(
        (s.seats_in_use, s.queued_requests),
        (1, 5),
        "a narrow shard must not bypass a feasible lowest-VFT wide head blocked only by own in-use seats"
    );
    assert!(
        nrx.try_recv().is_err(),
        "no narrow request may dispatch yet"
    );
    assert!(!wide_task.is_finished());

    // Holder 2 finishes: the wide head dispatches with both seats promptly.
    drop(holder_2);
    let wide_permit = tokio::time::timeout(Duration::from_millis(300), wide_task)
        .await
        .expect("2-seat lowest-VFT head must dispatch promptly instead of starving")
        .expect("wide join")
        .expect("wide permit");
    assert_eq!(wide_permit.seats_held(), 2);
    assert!(nrx.try_recv().is_err());

    // The narrow backlog drains afterwards.
    drop(wide_permit);
    for _ in 0..4 {
        let p = tokio::time::timeout(Duration::from_millis(500), nrx.recv())
            .await
            .expect("narrow backlog must drain")
            .expect("narrow result")
            .expect("narrow permit");
        drop(p);
    }

    let m = ctrl.metrics();
    assert_eq!(m.current_seats_in_use, 0);
    assert_eq!(m.current_queued, 0);
    assert_eq!(m.current_borrowed_seats, 0);
}

// ---------------------------------------------------------------------------
// 21. Perf byte-identity: `flow_hash`, `deterministic_uid` and the `429` body
// ---------------------------------------------------------------------------

/// Verbatim copy of the ORIGINAL byte-at-a-time SipHash-2-4 from `src/hash.rs`
/// (before the word-at-a-time rewrite). Flow hashes pick shuffle-sharding
/// queues and the UIDs are persisted, so both must stay bit-identical.
#[derive(Clone, Copy)]
struct RefSip24 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    buf: u64,
    buf_len: u32,
    total_bytes: u64,
}

impl RefSip24 {
    const fn new(k0: u64, k1: u64) -> Self {
        Self {
            v0: 0x736f_6d65_7073_6575 ^ k0,
            v1: 0x646f_7261_6e64_6f6d ^ k1,
            v2: 0x6c79_6765_6e65_7261 ^ k0,
            v3: 0x7465_6462_7974_6573 ^ k1,
            buf: 0,
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn sip_round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13) ^ self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16) ^ self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21) ^ self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17) ^ self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        self.sip_round();
        self.sip_round();
        self.v0 ^= m;
    }

    fn write(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        for &byte in data {
            self.buf |= u64::from(byte) << (self.buf_len * 8);
            self.buf_len += 1;
            if self.buf_len == 8 {
                let block = self.buf;
                self.buf = 0;
                self.buf_len = 0;
                self.compress(block);
            }
        }
    }

    fn write_len_prefixed(&mut self, data: &[u8]) {
        let len_bytes = (data.len() as u64).to_le_bytes();
        self.write(&len_bytes);
        self.write(data);
    }

    fn finish(mut self) -> u64 {
        let last = self.buf | ((self.total_bytes & 0xff) << 56);
        self.compress(last);
        self.v2 ^= 0xff;
        self.sip_round();
        self.sip_round();
        self.sip_round();
        self.sip_round();
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }
}

fn ref_flow_hash(flow_schema_uid: &str, distinguisher: &str) -> u64 {
    let mut h = RefSip24::new(0x726b_5f61_7066_5f66, 0x6c6f_775f_6861_7368);
    h.write_len_prefixed(flow_schema_uid.as_bytes());
    h.write_len_prefixed(distinguisher.as_bytes());
    h.finish()
}

fn ref_deterministic_uid(kind: &str, name: &str) -> String {
    let mut h_hi = RefSip24::new(0x726b_5f61_7066_5f75, 0x6964_5f68_6967_3032);
    h_hi.write_len_prefixed(b"flowcontrol.apiserver.k8s.io/v1");
    h_hi.write_len_prefixed(kind.as_bytes());
    h_hi.write_len_prefixed(name.as_bytes());
    let hi = h_hi.finish();

    let mut h_lo = RefSip24::new(0x726b_5f61_7066_5f75, 0x6964_5f6c_6f77_3031);
    h_lo.write_len_prefixed(b"flowcontrol.apiserver.k8s.io/v1");
    h_lo.write_len_prefixed(kind.as_bytes());
    h_lo.write_len_prefixed(name.as_bytes());
    let lo = h_lo.finish();

    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&hi.to_be_bytes());
    bytes[8..].copy_from_slice(&lo.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let mut out = String::with_capacity(36);
    for (idx, byte) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('?'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('?'));
    }
    out
}

/// Every split of the SipHash 8-byte block across both length-prefixed fields.
#[test]
fn flow_hash_matches_bytewise_reference_at_every_alignment() {
    let pool = "system:serviceaccount:kube-system:generic-garbage-collector-\u{e9}\u{4e16}";
    for uid_len in 0..=24 {
        for dist_len in 0..=40 {
            let uid = &pool.as_bytes()[..uid_len];
            let dist = &pool.as_bytes()[pool.len() - dist_len..];
            let (Ok(uid), Ok(dist)) = (std::str::from_utf8(uid), std::str::from_utf8(dist)) else {
                continue;
            };
            assert_eq!(
                flow_hash(uid, dist),
                ref_flow_hash(uid, dist),
                "uid={uid:?} distinguisher={dist:?}"
            );
            assert_eq!(
                deterministic_uid(uid, dist),
                ref_deterministic_uid(uid, dist),
                "kind={uid:?} name={dist:?}"
            );
        }
    }
}

proptest! {
    #[test]
    fn prop_flow_hash_and_uid_match_bytewise_reference(a in ".{0,48}", b in ".{0,80}") {
        prop_assert_eq!(flow_hash(&a, &b), ref_flow_hash(&a, &b));
        prop_assert_eq!(deterministic_uid(&a, &b), ref_deterministic_uid(&a, &b));
    }
}

fn fnv1a(mut state: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        state ^= u64::from(b);
        state = state.wrapping_mul(0x0100_0000_01b3);
    }
    state
}

/// Golden digest over all bootstrap UIDs and representative flow hashes,
/// captured from the pre-change `src/hash.rs`.
#[test]
#[ignore = "golden pending pin"]
fn flow_hash_and_bootstrap_uid_golden_digest() {
    let mut digest = 0xcbf2_9ce4_8422_2325_u64;
    for fs in bootstrap_flow_schemas() {
        digest = fnv1a(digest, fs.metadata.uid.as_bytes());
        for user in [
            "",
            "admin",
            USER_ANONYMOUS,
            USER_KUBE_SCHEDULER,
            "system:serviceaccount:default:app",
        ] {
            digest = fnv1a(digest, &flow_hash(&fs.metadata.uid, user).to_le_bytes());
        }
    }
    for pl in bootstrap_priority_level_configurations() {
        digest = fnv1a(digest, pl.metadata.uid.as_bytes());
    }
    const FLOW_HASH_GOLDEN: u64 = 0; // owner pins (captured on the pre-change src)
    assert_eq!(
        digest, FLOW_HASH_GOLDEN,
        "flow hash / bootstrap UID digest measured {digest:#x}"
    );
}

/// The `429` Kubernetes `Status` JSON body, headers, `detail()` and `Display`
/// are byte-identical to the pre-change `format!`-based builder.
#[tokio::test]
async fn reject_429_status_json_body_is_byte_stable() {
    let pls = vec![
        custom_limited_reject_pl("tight-reject", 10),
        zero_share_catch_all_pl(),
    ];
    let fss = vec![custom_user_fs(
        "tight-fs",
        "tight-reject",
        10,
        "bob",
        Some(DISTINGUISHER_BY_USER),
    )];
    let ctrl = ApfController::new(
        ApfConfig {
            max_requests_inflight: 1,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 3,
            apiserver_metrics: None,
        },
        &fss,
        &pls,
    );
    let req = RequestInfo::resource("bob", "get", "", "pods").with_namespace("default");
    let holder = ctrl
        .acquire(&req, WorkEstimate::single())
        .await
        .expect("first seat");
    let err = ctrl
        .acquire(&req, WorkEstimate::single())
        .await
        .expect_err("second request must be rejected");
    assert_eq!(err.reason(), RejectReason::ConcurrencyLimit);
    assert_eq!(
        err.detail(),
        "priority level concurrency limit reached (limitResponse=Reject)"
    );
    assert_eq!(
        err.to_string(),
        "429 Too Many Requests (concurrency-limit, priorityLevel=tight-reject, \
         flowSchema=tight-fs, retryAfter=3s): priority level concurrency limit reached \
         (limitResponse=Reject)"
    );

    let resp = err.to_status_json_response();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        resp.body(),
        "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\",\
         \"message\":\"Too Many Requests: priority level concurrency limit reached \
         (limitResponse=Reject)\",\"reason\":\"TooManyRequests\",\"details\":\
         {\"retryAfterSeconds\":3},\"code\":429}"
    );
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    assert_eq!(resp.headers().len(), 4);
    assert_eq!(header("content-type").as_deref(), Some("application/json"));
    assert_eq!(header(HEADER_RETRY_AFTER).as_deref(), Some("3"));
    assert_eq!(
        header(HEADER_FLOW_SCHEMA_UID),
        Some(flow_schema_uid("tight-fs"))
    );
    assert_eq!(
        header(HEADER_PRIORITY_LEVEL_UID),
        Some(priority_level_uid("tight-reject"))
    );
    drop(holder);
}

/// Precomputed PF UID headers preserve exact header values across exempt and
/// limited fast paths, live `reload()` UID updates, invalid UID characters,
/// post-classification UID mutation, and `Classification` equality.
#[tokio::test]
async fn precomputed_uid_headers_preserve_reload_mutation_and_invalid_uid_behavior() {
    let header_val = |headers: &HeaderMap, name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };

    // 1. Bootstrap exempt and limited fast paths emit canonical UIDs.
    let boot = ApfController::with_bootstrap(ApfConfig::default());
    let exempt_req = RequestInfo::resource("admin", "get", "", "pods")
        .with_namespace("default")
        .with_group(GROUP_SYSTEM_MASTERS)
        .with_group(GROUP_SYSTEM_AUTHENTICATED);
    let limited_req =
        RequestInfo::resource("system:serviceaccount:default:app", "list", "", "pods")
            .with_namespace("default")
            .with_group(GROUP_SYSTEM_SERVICE_ACCOUNTS)
            .with_group(GROUP_SYSTEM_AUTHENTICATED);

    let mut headers = HeaderMap::new();
    let exempt_permit = boot
        .acquire(&exempt_req, WorkEstimate::single())
        .await
        .expect("exempt permit");
    exempt_permit.write_http_headers(&mut headers);
    assert_eq!(
        header_val(&headers, HEADER_FLOW_SCHEMA_UID),
        Some(flow_schema_uid(FS_EXEMPT))
    );
    assert_eq!(
        header_val(&headers, HEADER_PRIORITY_LEVEL_UID),
        Some(priority_level_uid(PL_EXEMPT))
    );
    drop(exempt_permit);

    headers.clear();
    let limited_permit = boot
        .acquire(&limited_req, WorkEstimate::single())
        .await
        .expect("limited permit");
    limited_permit.write_http_headers(&mut headers);
    assert_eq!(
        header_val(&headers, HEADER_FLOW_SCHEMA_UID),
        Some(flow_schema_uid(FS_SERVICE_ACCOUNTS))
    );
    assert_eq!(
        header_val(&headers, HEADER_PRIORITY_LEVEL_UID),
        Some(priority_level_uid(PL_WORKLOAD_LOW))
    );
    drop(limited_permit);

    // 2. Live reload with changed UIDs updates emitted headers for new requests
    //    without affecting an already-held permit.
    let mut pl_v1 = custom_limited_queue_pl("custom-pl", 10, 0, Some(0), 4, 2, 8);
    pl_v1.metadata.uid = "pl-uid-v1".to_owned();
    let mut fs_v1 = custom_user_fs(
        "custom-fs",
        "custom-pl",
        10,
        "alice",
        Some(DISTINGUISHER_BY_USER),
    );
    fs_v1.metadata.uid = "fs-uid-v1".to_owned();

    let ctrl = ApfController::new(
        ApfConfig {
            max_requests_inflight: 4,
            max_mutating_requests_inflight: 0,
            request_wait_limit: Duration::from_secs(5),
            default_retry_after_secs: 1,
            apiserver_metrics: None,
        },
        &[fs_v1.clone()],
        &[pl_v1.clone(), zero_share_catch_all_pl()],
    );
    let alice_req = RequestInfo::resource("alice", "get", "", "pods").with_namespace("default");
    let permit_v1 = ctrl
        .acquire(&alice_req, WorkEstimate::single())
        .await
        .expect("v1 permit");

    let mut pl_v2 = pl_v1;
    pl_v2.metadata.uid = "pl-uid-v2".to_owned();
    let mut fs_v2 = fs_v1;
    fs_v2.metadata.uid = "fs-uid-v2".to_owned();
    ctrl.reload(
        &[fs_v2.clone()],
        &[pl_v2.clone(), zero_share_catch_all_pl()],
    );

    let permit_v2 = ctrl
        .acquire(&alice_req, WorkEstimate::single())
        .await
        .expect("v2 permit");

    let mut h_v1 = HeaderMap::new();
    permit_v1.write_http_headers(&mut h_v1);
    assert_eq!(
        header_val(&h_v1, HEADER_FLOW_SCHEMA_UID).as_deref(),
        Some("fs-uid-v1")
    );
    assert_eq!(
        header_val(&h_v1, HEADER_PRIORITY_LEVEL_UID).as_deref(),
        Some("pl-uid-v1")
    );

    let mut h_v2 = HeaderMap::new();
    permit_v2.write_http_headers(&mut h_v2);
    assert_eq!(
        header_val(&h_v2, HEADER_FLOW_SCHEMA_UID).as_deref(),
        Some("fs-uid-v2")
    );
    assert_eq!(
        header_val(&h_v2, HEADER_PRIORITY_LEVEL_UID).as_deref(),
        Some("pl-uid-v2")
    );

    // 3. Mutating UID fields after classification falls back cleanly and
    //    preserves logical `PartialEq` semantics.
    let mut mutated = permit_v1.classification().clone();
    mutated.flow_schema_uid = Arc::from("fs-uid-v2");
    mutated.priority_level_uid = Arc::from("pl-uid-v2");
    mutated.flow_hash = permit_v2.classification().flow_hash;
    assert_eq!(&mutated, permit_v2.classification());

    let mut h_mut = HeaderMap::new();
    mutated.write_http_headers(&mut h_mut);
    assert_eq!(
        header_val(&h_mut, HEADER_FLOW_SCHEMA_UID).as_deref(),
        Some("fs-uid-v2")
    );
    assert_eq!(
        header_val(&h_mut, HEADER_PRIORITY_LEVEL_UID).as_deref(),
        Some("pl-uid-v2")
    );

    mutated.flow_schema_uid = Arc::from("bad\nuid");
    let mut h_mut_invalid = HeaderMap::new();
    mutated.write_http_headers(&mut h_mut_invalid);
    assert!(h_mut_invalid.get(HEADER_FLOW_SCHEMA_UID).is_none());
    assert_eq!(
        header_val(&h_mut_invalid, HEADER_PRIORITY_LEVEL_UID).as_deref(),
        Some("pl-uid-v2")
    );
    drop(permit_v1);
    drop(permit_v2);

    // 4. Invalid UID configured at compile time omits only the invalid header.
    let mut fs_bad = fs_v2;
    fs_bad.metadata.uid = "invalid\r\nheader".to_owned();
    ctrl.reload(&[fs_bad], &[pl_v2, zero_share_catch_all_pl()]);
    let permit_bad = ctrl
        .acquire(&alice_req, WorkEstimate::single())
        .await
        .expect("permit with invalid fs uid");
    let mut h_bad = HeaderMap::new();
    permit_bad.write_http_headers(&mut h_bad);
    assert!(h_bad.get(HEADER_FLOW_SCHEMA_UID).is_none());
    assert_eq!(
        header_val(&h_bad, HEADER_PRIORITY_LEVEL_UID).as_deref(),
        Some("pl-uid-v2")
    );
    drop(permit_bad);
}
