//! Kubernetes v1.37 mandatory & suggested bootstrap `PriorityLevelConfiguration`
//! and `FlowSchema` objects (parity with upstream
//! `staging/src/k8s.io/apiserver/pkg/apis/flowcontrol/bootstrap/default.go`).
//!
//! Every bootstrap object carries a deterministic RFC 4122 UID computed from
//! `(kind, name)` plus the standard `apf.kubernetes.io/autoupdate-spec: "true"`
//! annotation on suggested configurations.

use std::collections::BTreeMap;

use rk_api_flowcontrol::{
    ExemptPriorityLevelConfiguration, FlowDistinguisherMethod, FlowSchema, FlowSchemaSpec,
    FlowSchemaStatus, GroupSubject, LimitResponse, LimitedPriorityLevelConfiguration,
    NonResourcePolicyRule, PolicyRulesWithSubjects, PriorityLevelConfiguration,
    PriorityLevelConfigurationReference, PriorityLevelConfigurationSpec,
    PriorityLevelConfigurationStatus, QueuingConfiguration, ResourcePolicyRule,
    ServiceAccountSubject, Subject, UserSubject,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{
    GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_NODES,
    GROUP_SYSTEM_UNAUTHENTICATED, USER_KUBE_CONTROLLER_MANAGER, USER_KUBE_SCHEDULER,
};

use crate::hash::deterministic_uid;

/// Annotation marking APF objects whose spec is automatically reconciled.
pub const AUTOUPDATE_ANNOTATION: &str = "apf.kubernetes.io/autoupdate-spec";

/// `PriorityLevelConfiguration.spec.type` for exempt levels.
pub const PRIORITY_LEVEL_TYPE_EXEMPT: &str = "Exempt";
/// `PriorityLevelConfiguration.spec.type` for limited levels.
pub const PRIORITY_LEVEL_TYPE_LIMITED: &str = "Limited";

/// `LimitResponse.type` for queuing.
pub const LIMIT_RESPONSE_QUEUE: &str = "Queue";
/// `LimitResponse.type` for immediate rejection.
pub const LIMIT_RESPONSE_REJECT: &str = "Reject";

/// `FlowDistinguisherMethod.type` for per-user isolation.
pub const DISTINGUISHER_BY_USER: &str = "ByUser";
/// `FlowDistinguisherMethod.type` for per-namespace isolation.
pub const DISTINGUISHER_BY_NAMESPACE: &str = "ByNamespace";

/// `FlowSchema` condition type indicating whether its referenced priority level exists.
pub const CONDITION_DANGLING: &str = "Dangling";
/// `PriorityLevelConfiguration` condition type indicating whether any `FlowSchema` references it.
pub const CONDITION_FLOW_SCHEMA_REFERENCE: &str = "FlowSchemaReference";
/// Condition status `"True"`.
pub const CONDITION_STATUS_TRUE: &str = "True";
/// Condition status `"False"`.
pub const CONDITION_STATUS_FALSE: &str = "False";
/// `Dangling=False` reason when the referenced priority level exists.
pub const REASON_FOUND: &str = "Found";
/// `Dangling=True` reason when the referenced priority level is missing.
pub const REASON_NOT_FOUND: &str = "NotFound";
/// `FlowSchemaReference=True` reason when at least one `FlowSchema` targets this level.
pub const REASON_REFERENCED: &str = "Referenced";
/// `FlowSchemaReference=False` reason when no `FlowSchema` targets this level.
pub const REASON_UNREFERENCED: &str = "Unreferenced";

/// Mandatory bootstrap priority level `exempt`.
pub const PL_EXEMPT: &str = "exempt";
/// Mandatory bootstrap priority level `catch-all`.
pub const PL_CATCH_ALL: &str = "catch-all";
/// Suggested bootstrap priority level `system`.
pub const PL_SYSTEM: &str = "system";
/// Suggested bootstrap priority level `node-high`.
pub const PL_NODE_HIGH: &str = "node-high";
/// Suggested bootstrap priority level `leader-election`.
pub const PL_LEADER_ELECTION: &str = "leader-election";
/// Suggested bootstrap priority level `workload-high`.
pub const PL_WORKLOAD_HIGH: &str = "workload-high";
/// Suggested bootstrap priority level `workload-low`.
pub const PL_WORKLOAD_LOW: &str = "workload-low";
/// Suggested bootstrap priority level `global-default`.
pub const PL_GLOBAL_DEFAULT: &str = "global-default";

/// Mandatory bootstrap `FlowSchema` `exempt`.
pub const FS_EXEMPT: &str = "exempt";
/// Suggested bootstrap `FlowSchema` `probes`.
pub const FS_PROBES: &str = "probes";
/// Suggested bootstrap `FlowSchema` `system-leader-election`.
pub const FS_SYSTEM_LEADER_ELECTION: &str = "system-leader-election";
/// Suggested bootstrap `FlowSchema` `endpoint-controller`.
pub const FS_ENDPOINT_CONTROLLER: &str = "endpoint-controller";
/// Suggested bootstrap `FlowSchema` `workload-leader-election`.
pub const FS_WORKLOAD_LEADER_ELECTION: &str = "workload-leader-election";
/// Suggested bootstrap `FlowSchema` `system-node-high`.
pub const FS_SYSTEM_NODE_HIGH: &str = "system-node-high";
/// Suggested bootstrap `FlowSchema` `system-nodes`.
pub const FS_SYSTEM_NODES: &str = "system-nodes";
/// Suggested bootstrap `FlowSchema` `kube-controller-manager`.
pub const FS_KUBE_CONTROLLER_MANAGER: &str = "kube-controller-manager";
/// Suggested bootstrap `FlowSchema` `kube-scheduler`.
pub const FS_KUBE_SCHEDULER: &str = "kube-scheduler";
/// Suggested bootstrap `FlowSchema` `kube-system-service-accounts`.
pub const FS_KUBE_SYSTEM_SERVICE_ACCOUNTS: &str = "kube-system-service-accounts";
/// Suggested bootstrap `FlowSchema` `service-accounts`.
pub const FS_SERVICE_ACCOUNTS: &str = "service-accounts";
/// Suggested bootstrap `FlowSchema` `global-default`.
pub const FS_GLOBAL_DEFAULT: &str = "global-default";
/// Mandatory bootstrap `FlowSchema` `catch-all`.
pub const FS_CATCH_ALL: &str = "catch-all";

/// Returns the deterministic UID assigned to a bootstrap `FlowSchema` by name.
#[must_use]
pub fn flow_schema_uid(name: &str) -> String {
    deterministic_uid("FlowSchema", name)
}

/// Returns the deterministic UID assigned to a bootstrap `PriorityLevelConfiguration` by name.
#[must_use]
pub fn priority_level_uid(name: &str) -> String {
    deterministic_uid("PriorityLevelConfiguration", name)
}

/// Returns the 2 mandatory bootstrap `PriorityLevelConfiguration` objects
/// (`exempt`, `catch-all`).
#[must_use]
pub fn mandatory_priority_level_configurations() -> Vec<PriorityLevelConfiguration> {
    vec![
        exempt_plc(PL_EXEMPT, 0, 0, false),
        limited_reject_plc(PL_CATCH_ALL, 5, 0, None, false),
    ]
}

/// Returns the 6 suggested bootstrap `PriorityLevelConfiguration` objects
/// (`system`, `node-high`, `leader-election`, `workload-high`, `workload-low`,
/// `global-default`).
#[must_use]
pub fn suggested_priority_level_configurations() -> Vec<PriorityLevelConfiguration> {
    vec![
        limited_queue_plc(PL_SYSTEM, 30, 33, None, 64, 6, 50, true),
        limited_queue_plc(PL_NODE_HIGH, 40, 25, None, 64, 6, 50, true),
        limited_queue_plc(PL_LEADER_ELECTION, 10, 0, None, 16, 4, 50, true),
        limited_queue_plc(PL_WORKLOAD_HIGH, 40, 50, None, 128, 6, 50, true),
        limited_queue_plc(PL_WORKLOAD_LOW, 100, 90, None, 128, 6, 50, true),
        limited_queue_plc(PL_GLOBAL_DEFAULT, 20, 50, None, 128, 6, 50, true),
    ]
}

/// Returns all 8 mandatory + suggested bootstrap `PriorityLevelConfiguration` objects.
#[must_use]
pub fn bootstrap_priority_level_configurations() -> Vec<PriorityLevelConfiguration> {
    let mut all = mandatory_priority_level_configurations();
    all.extend(suggested_priority_level_configurations());
    all
}

/// Returns the 2 mandatory bootstrap `FlowSchema` objects (`exempt`, `catch-all`).
#[must_use]
pub fn mandatory_flow_schemas() -> Vec<FlowSchema> {
    vec![
        flow_schema(
            FS_EXEMPT,
            PL_EXEMPT,
            1,
            None,
            vec![match_all_rules(vec![group_subject(GROUP_SYSTEM_MASTERS)])],
            false,
        ),
        flow_schema(
            FS_CATCH_ALL,
            PL_CATCH_ALL,
            10_000,
            None,
            vec![match_all_rules(all_authenticated_and_unauthenticated())],
            false,
        ),
    ]
}

/// Returns the 11 suggested bootstrap `FlowSchema` objects.
#[must_use]
pub fn suggested_flow_schemas() -> Vec<FlowSchema> {
    vec![
        fs_probes(),
        fs_system_leader_election(),
        fs_endpoint_controller(),
        fs_workload_leader_election(),
        fs_system_node_high(),
        fs_system_nodes(),
        fs_kube_controller_manager(),
        fs_kube_scheduler(),
        fs_kube_system_service_accounts(),
        fs_service_accounts(),
        fs_global_default(),
    ]
}

fn fs_probes() -> FlowSchema {
    flow_schema(
        FS_PROBES,
        PL_EXEMPT,
        2,
        None,
        vec![PolicyRulesWithSubjects {
            subjects: Some(all_authenticated_and_unauthenticated()),
            resource_rules: Vec::new(),
            non_resource_rules: vec![non_resource_rule(
                &["get"],
                &["/healthz", "/readyz", "/livez"],
            )],
        }],
        true,
    )
}

fn fs_system_leader_election() -> FlowSchema {
    flow_schema(
        FS_SYSTEM_LEADER_ELECTION,
        PL_LEADER_ELECTION,
        100,
        Some(DISTINGUISHER_BY_USER),
        vec![PolicyRulesWithSubjects {
            subjects: Some(vec![
                user_subject(USER_KUBE_CONTROLLER_MANAGER),
                user_subject(USER_KUBE_SCHEDULER),
                sa_subject("kube-system", "*"),
            ]),
            resource_rules: vec![
                resource_rule(
                    &["get", "create", "update"],
                    &["coordination.k8s.io"],
                    &["leases"],
                    false,
                    &["kube-system"],
                ),
                resource_rule(
                    &["get", "create", "update"],
                    &[""],
                    &["endpoints", "configmaps"],
                    false,
                    &["kube-system"],
                ),
            ],
            non_resource_rules: Vec::new(),
        }],
        true,
    )
}

fn fs_endpoint_controller() -> FlowSchema {
    flow_schema(
        FS_ENDPOINT_CONTROLLER,
        PL_WORKLOAD_HIGH,
        150,
        Some(DISTINGUISHER_BY_USER),
        vec![PolicyRulesWithSubjects {
            subjects: Some(vec![
                user_subject(USER_KUBE_CONTROLLER_MANAGER),
                sa_subject("kube-system", "endpoint-controller"),
                sa_subject("kube-system", "endpointslice-controller"),
            ]),
            resource_rules: vec![
                resource_rule(
                    &["get", "create", "update"],
                    &[""],
                    &["endpoints"],
                    false,
                    &["*"],
                ),
                resource_rule(
                    &["get", "create", "update", "delete"],
                    &["discovery.k8s.io"],
                    &["endpointslices"],
                    false,
                    &["*"],
                ),
            ],
            non_resource_rules: Vec::new(),
        }],
        true,
    )
}

fn fs_workload_leader_election() -> FlowSchema {
    flow_schema(
        FS_WORKLOAD_LEADER_ELECTION,
        PL_LEADER_ELECTION,
        200,
        Some(DISTINGUISHER_BY_USER),
        vec![PolicyRulesWithSubjects {
            subjects: Some(vec![sa_subject("*", "*")]),
            resource_rules: vec![
                resource_rule(
                    &["get", "create", "update"],
                    &["coordination.k8s.io"],
                    &["leases"],
                    false,
                    &["*"],
                ),
                resource_rule(
                    &["get", "create", "update"],
                    &[""],
                    &["endpoints", "configmaps"],
                    false,
                    &["*"],
                ),
            ],
            non_resource_rules: Vec::new(),
        }],
        true,
    )
}

fn fs_system_node_high() -> FlowSchema {
    flow_schema(
        FS_SYSTEM_NODE_HIGH,
        PL_NODE_HIGH,
        400,
        Some(DISTINGUISHER_BY_USER),
        vec![PolicyRulesWithSubjects {
            subjects: Some(vec![group_subject(GROUP_SYSTEM_NODES)]),
            resource_rules: vec![
                resource_rule(&["*"], &[""], &["nodes", "nodes/status"], true, &[]),
                resource_rule(&["*"], &[""], &["pods", "pods/status"], false, &["*"]),
                resource_rule(
                    &["*"],
                    &["coordination.k8s.io"],
                    &["leases"],
                    false,
                    &["kube-node-lease"],
                ),
            ],
            non_resource_rules: Vec::new(),
        }],
        true,
    )
}

fn fs_system_nodes() -> FlowSchema {
    flow_schema(
        FS_SYSTEM_NODES,
        PL_SYSTEM,
        500,
        Some(DISTINGUISHER_BY_USER),
        vec![match_all_rules(vec![group_subject(GROUP_SYSTEM_NODES)])],
        true,
    )
}

fn fs_kube_controller_manager() -> FlowSchema {
    flow_schema(
        FS_KUBE_CONTROLLER_MANAGER,
        PL_WORKLOAD_HIGH,
        800,
        Some(DISTINGUISHER_BY_NAMESPACE),
        vec![match_all_rules(vec![user_subject(
            USER_KUBE_CONTROLLER_MANAGER,
        )])],
        true,
    )
}

fn fs_kube_scheduler() -> FlowSchema {
    flow_schema(
        FS_KUBE_SCHEDULER,
        PL_WORKLOAD_HIGH,
        800,
        Some(DISTINGUISHER_BY_NAMESPACE),
        vec![match_all_rules(vec![user_subject(USER_KUBE_SCHEDULER)])],
        true,
    )
}

fn fs_kube_system_service_accounts() -> FlowSchema {
    flow_schema(
        FS_KUBE_SYSTEM_SERVICE_ACCOUNTS,
        PL_WORKLOAD_HIGH,
        900,
        Some(DISTINGUISHER_BY_NAMESPACE),
        vec![match_all_rules(vec![sa_subject("kube-system", "*")])],
        true,
    )
}

fn fs_service_accounts() -> FlowSchema {
    flow_schema(
        FS_SERVICE_ACCOUNTS,
        PL_WORKLOAD_LOW,
        9_000,
        Some(DISTINGUISHER_BY_USER),
        vec![match_all_rules(vec![sa_subject("*", "*")])],
        true,
    )
}

fn fs_global_default() -> FlowSchema {
    flow_schema(
        FS_GLOBAL_DEFAULT,
        PL_GLOBAL_DEFAULT,
        9_900,
        Some(DISTINGUISHER_BY_USER),
        vec![match_all_rules(all_authenticated_and_unauthenticated())],
        true,
    )
}

/// Returns all 13 mandatory + suggested bootstrap `FlowSchema` objects.
#[must_use]
pub fn bootstrap_flow_schemas() -> Vec<FlowSchema> {
    let mut all = mandatory_flow_schemas();
    all.extend(suggested_flow_schemas());
    all
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|&s| s.to_owned()).collect()
}

fn meta(kind: &str, name: &str, autoupdate: bool) -> ObjectMeta {
    let annotations = if autoupdate {
        let mut map = BTreeMap::new();
        map.insert(AUTOUPDATE_ANNOTATION.to_owned(), "true".to_owned());
        Some(map)
    } else {
        None
    };
    ObjectMeta {
        name: name.to_owned(),
        uid: deterministic_uid(kind, name),
        annotations,
        ..ObjectMeta::default()
    }
}

fn exempt_plc(
    name: &str,
    nominal_shares: i32,
    lendable_percent: i32,
    autoupdate: bool,
) -> PriorityLevelConfiguration {
    PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: meta("PriorityLevelConfiguration", name, autoupdate),
        spec: PriorityLevelConfigurationSpec {
            type_: PRIORITY_LEVEL_TYPE_EXEMPT.to_owned(),
            limited: None,
            exempt: Some(Box::new(ExemptPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(nominal_shares),
                lendable_percent: Some(lendable_percent),
            })),
        },
        status: PriorityLevelConfigurationStatus::default(),
    }
}

fn limited_reject_plc(
    name: &str,
    nominal_shares: i32,
    lendable_percent: i32,
    borrowing_limit_percent: Option<i32>,
    autoupdate: bool,
) -> PriorityLevelConfiguration {
    PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: meta("PriorityLevelConfiguration", name, autoupdate),
        spec: PriorityLevelConfigurationSpec {
            type_: PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(nominal_shares),
                limit_response: LimitResponse {
                    type_: LIMIT_RESPONSE_REJECT.to_owned(),
                    queuing: None,
                },
                lendable_percent: Some(lendable_percent),
                borrowing_limit_percent,
            })),
            exempt: None,
        },
        status: PriorityLevelConfigurationStatus::default(),
    }
}

#[allow(clippy::too_many_arguments)]
fn limited_queue_plc(
    name: &str,
    nominal_shares: i32,
    lendable_percent: i32,
    borrowing_limit_percent: Option<i32>,
    queues: i32,
    hand_size: i32,
    queue_length_limit: i32,
    autoupdate: bool,
) -> PriorityLevelConfiguration {
    PriorityLevelConfiguration {
        type_meta: PriorityLevelConfiguration::type_meta(),
        metadata: meta("PriorityLevelConfiguration", name, autoupdate),
        spec: PriorityLevelConfigurationSpec {
            type_: PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
            limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                nominal_concurrency_shares: Some(nominal_shares),
                limit_response: LimitResponse {
                    type_: LIMIT_RESPONSE_QUEUE.to_owned(),
                    queuing: Some(Box::new(QueuingConfiguration {
                        queues,
                        hand_size,
                        queue_length_limit,
                    })),
                },
                lendable_percent: Some(lendable_percent),
                borrowing_limit_percent,
            })),
            exempt: None,
        },
        status: PriorityLevelConfigurationStatus::default(),
    }
}

fn flow_schema(
    name: &str,
    priority_level: &str,
    matching_precedence: i32,
    distinguisher: Option<&str>,
    rules: Vec<PolicyRulesWithSubjects>,
    autoupdate: bool,
) -> FlowSchema {
    FlowSchema {
        type_meta: FlowSchema::type_meta(),
        metadata: meta("FlowSchema", name, autoupdate),
        spec: FlowSchemaSpec {
            priority_level_configuration: PriorityLevelConfigurationReference {
                name: priority_level.to_owned(),
            },
            matching_precedence,
            distinguisher_method: distinguisher.map(|t| {
                Box::new(FlowDistinguisherMethod {
                    type_: t.to_owned(),
                })
            }),
            rules,
        },
        status: FlowSchemaStatus::default(),
    }
}

fn user_subject(name: &str) -> Subject {
    Subject {
        kind: "User".to_owned(),
        user: Some(Box::new(UserSubject {
            name: name.to_owned(),
        })),
        group: None,
        service_account: None,
    }
}

fn group_subject(name: &str) -> Subject {
    Subject {
        kind: "Group".to_owned(),
        user: None,
        group: Some(Box::new(GroupSubject {
            name: name.to_owned(),
        })),
        service_account: None,
    }
}

fn sa_subject(namespace: &str, name: &str) -> Subject {
    Subject {
        kind: "ServiceAccount".to_owned(),
        user: None,
        group: None,
        service_account: Some(Box::new(ServiceAccountSubject {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        })),
    }
}

fn all_authenticated_and_unauthenticated() -> Vec<Subject> {
    vec![
        group_subject(GROUP_SYSTEM_UNAUTHENTICATED),
        group_subject(GROUP_SYSTEM_AUTHENTICATED),
    ]
}

fn resource_rule(
    verbs: &[&str],
    api_groups: &[&str],
    resources: &[&str],
    cluster_scope: bool,
    namespaces: &[&str],
) -> ResourcePolicyRule {
    ResourcePolicyRule {
        verbs: Some(strings(verbs)),
        api_groups: Some(strings(api_groups)),
        resources: Some(strings(resources)),
        cluster_scope,
        namespaces: if namespaces.is_empty() {
            None
        } else {
            Some(strings(namespaces))
        },
    }
}

fn non_resource_rule(verbs: &[&str], urls: &[&str]) -> NonResourcePolicyRule {
    NonResourcePolicyRule {
        verbs: Some(strings(verbs)),
        non_resource_urls: Some(strings(urls)),
    }
}

fn match_all_rules(subjects: Vec<Subject>) -> PolicyRulesWithSubjects {
    PolicyRulesWithSubjects {
        subjects: Some(subjects),
        resource_rules: vec![resource_rule(&["*"], &["*"], &["*"], true, &["*"])],
        non_resource_rules: vec![non_resource_rule(&["*"], &["*"])],
    }
}
