//! Upstream bootstrap RBAC policy (port of
//! `plugin/pkg/auth/authorizer/rbac/bootstrappolicy/policy.go` /
//! `namespace_policy.go`): the default `ClusterRole`s, `ClusterRoleBinding`s,
//! `Role`s and `RoleBinding`s reconciled by `kube-apiserver` at startup.
//!
//! Every object carries the `kubernetes.io/bootstrapping: rbac-defaults` label
//! and the `rbac.authorization.kubernetes.io/autoupdate: "true"` annotation.
//! `admin` / `edit` / `view` are aggregated (`aggregate-to-*` labels) exactly
//! as upstream, so they only gain rules once [`crate::aggregation`] runs.
//! The per-controller `system:controller:*` roles and their `ServiceAccount`
//! bindings (`controller_policy.go`) live in [`controller_roles`] /
//! [`controller_role_bindings`].

mod controller;

use std::collections::BTreeMap;

use rk_api_meta::{LabelSelector, ObjectMeta};
use rk_api_rbac::{
    AggregationRule, ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef,
    Subject,
};

const LEGACY: &str = "";
const APPS: &str = "apps";
const AUTHENTICATION: &str = "authentication.k8s.io";
const AUTHORIZATION: &str = "authorization.k8s.io";
const AUTOSCALING: &str = "autoscaling";
const BATCH: &str = "batch";
const CERTIFICATES: &str = "certificates.k8s.io";
const COORDINATION: &str = "coordination.k8s.io";
const DISCOVERY: &str = "discovery.k8s.io";
const EVENTS: &str = "events.k8s.io";
const EXTENSIONS: &str = "extensions";
const NETWORKING: &str = "networking.k8s.io";
const NODE: &str = "node.k8s.io";
const POLICY: &str = "policy";
const RBAC: &str = "rbac.authorization.k8s.io";
const RESOURCE: &str = "resource.k8s.io";
const STORAGE: &str = "storage.k8s.io";

pub use controller::{CONTROLLER_ROLE_PREFIX, controller_role_bindings, controller_roles};

const READ: &[&str] = &["get", "list", "watch"];
const READ_UPDATE: &[&str] = &["get", "list", "watch", "update", "patch"];
const WRITE: &[&str] = &["create", "update", "patch", "delete", "deletecollection"];
const READ_WRITE: &[&str] = &[
    "get",
    "list",
    "watch",
    "create",
    "update",
    "patch",
    "delete",
    "deletecollection",
];

/// `kubernetes.io/bootstrapping` label key.
pub const BOOTSTRAPPING_LABEL: &str = "kubernetes.io/bootstrapping";
/// `rbac.authorization.kubernetes.io/autoupdate` annotation key.
pub const AUTOUPDATE_ANNOTATION: &str = "rbac.authorization.kubernetes.io/autoupdate";
/// `admin` aggregation label.
pub const AGGREGATE_TO_ADMIN: &str = "rbac.authorization.k8s.io/aggregate-to-admin";
/// `edit` aggregation label.
pub const AGGREGATE_TO_EDIT: &str = "rbac.authorization.k8s.io/aggregate-to-edit";
/// `view` aggregation label.
pub const AGGREGATE_TO_VIEW: &str = "rbac.authorization.k8s.io/aggregate-to-view";

/// Upstream `rbacv1helpers` builders store every list as a sorted, de-duplicated
/// set (`sets.NewString(...).List()`), so do the same for byte-exact parity
/// with the golden `testdata/*.yaml`.
fn set(items: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = items.iter().map(|s| String::from(*s)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn rule(verbs: &[&str], groups: &[&str], resources: &[&str]) -> PolicyRule {
    PolicyRule {
        verbs: Some(set(verbs)),
        api_groups: set(groups),
        resources: set(resources),
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    }
}

fn named(verbs: &[&str], groups: &[&str], resources: &[&str], names: &[&str]) -> PolicyRule {
    PolicyRule {
        resource_names: set(names),
        ..rule(verbs, groups, resources)
    }
}

fn urls(verbs: &[&str], paths: &[&str]) -> PolicyRule {
    PolicyRule {
        verbs: Some(set(verbs)),
        non_resource_urls: set(paths),
        ..PolicyRule::default()
    }
}

/// Upstream `eventsRule()`.
fn events_rule() -> PolicyRule {
    rule(
        &["create", "update", "patch"],
        &[LEGACY, EVENTS],
        &["events"],
    )
}

fn meta(name: &str, namespace: &str, extra_labels: &[(&str, &str)]) -> ObjectMeta {
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    labels.insert(BOOTSTRAPPING_LABEL.into(), "rbac-defaults".into());
    for (k, v) in extra_labels {
        labels.insert((*k).into(), (*v).into());
    }
    let mut annotations = BTreeMap::new();
    annotations.insert(AUTOUPDATE_ANNOTATION.to_owned(), "true".to_owned());
    ObjectMeta {
        name: name.into(),
        namespace: namespace.into(),
        labels: Some(labels),
        annotations: Some(annotations),
        ..ObjectMeta::default()
    }
}

fn cluster_role(name: &str, labels: &[(&str, &str)], rules: Vec<PolicyRule>) -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: meta(name, "", labels),
        rules: Some(rules),
        aggregation_rule: None,
    }
}

fn aggregated(name: &str, labels: &[(&str, &str)], selector_label: &str) -> ClusterRole {
    let mut match_labels = BTreeMap::new();
    match_labels.insert(selector_label.to_owned(), "true".to_owned());
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: meta(name, "", labels),
        rules: None,
        aggregation_rule: Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![LabelSelector {
                match_labels: Some(match_labels),
                match_expressions: Vec::new(),
            }],
        })),
    }
}

/// A `User` subject.
#[must_use]
pub fn user(name: &str) -> Subject {
    Subject {
        kind: "User".into(),
        api_group: RBAC.into(),
        name: name.into(),
        namespace: String::new(),
    }
}

/// A `Group` subject.
#[must_use]
pub fn group(name: &str) -> Subject {
    Subject {
        kind: "Group".into(),
        api_group: RBAC.into(),
        name: name.into(),
        namespace: String::new(),
    }
}

/// A `ServiceAccount` subject.
#[must_use]
pub fn service_account(namespace: &str, name: &str) -> Subject {
    Subject {
        kind: "ServiceAccount".into(),
        api_group: String::new(),
        name: name.into(),
        namespace: namespace.into(),
    }
}

fn role_ref(kind: &str, name: &str) -> RoleRef {
    RoleRef {
        api_group: RBAC.into(),
        kind: kind.into(),
        name: name.into(),
    }
}

fn cluster_binding(name: &str, subjects: Vec<Subject>) -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: meta(name, "", &[]),
        subjects,
        role_ref: role_ref("ClusterRole", name),
    }
}

/// Upstream `NodeRules()` (`system:node`).
#[must_use]
pub fn node_rules() -> Vec<PolicyRule> {
    vec![
        rule(&["create"], &[AUTHENTICATION], &["tokenreviews"]),
        rule(
            &["create"],
            &[AUTHORIZATION],
            &["subjectaccessreviews", "localsubjectaccessreviews"],
        ),
        rule(READ, &[LEGACY], &["services"]),
        rule(&["create", "get", "list", "watch"], &[LEGACY], &["nodes"]),
        rule(&["update", "patch"], &[LEGACY], &["nodes/status"]),
        rule(&["update", "patch"], &[LEGACY], &["nodes"]),
        events_rule(),
        rule(READ, &[LEGACY], &["pods"]),
        rule(&["create", "delete"], &[LEGACY], &["pods"]),
        rule(&["update", "patch"], &[LEGACY], &["pods/status"]),
        rule(&["create"], &[LEGACY], &["pods/eviction"]),
        rule(READ, &[LEGACY], &["secrets", "configmaps"]),
        rule(
            &["get"],
            &[LEGACY],
            &["persistentvolumeclaims", "persistentvolumes"],
        ),
        rule(&["get"], &[LEGACY], &["endpoints"]),
        rule(
            &["create", "get", "list", "watch"],
            &[CERTIFICATES],
            &["certificatesigningrequests"],
        ),
        rule(
            &["get", "create", "update", "patch", "delete"],
            &[COORDINATION],
            &["leases"],
        ),
        rule(&["get"], &[STORAGE], &["volumeattachments"]),
        rule(&["create"], &[LEGACY], &["serviceaccounts/token"]),
        rule(
            &["get", "update", "patch"],
            &[LEGACY],
            &["persistentvolumeclaims/status"],
        ),
        rule(&["get", "watch", "list"], &[STORAGE], &["csidrivers"]),
        rule(
            &["get", "create", "update", "patch", "delete"],
            &[STORAGE],
            &["csinodes"],
        ),
        // `CSIVolumeHealth` (csinodes/status) is default-off in v1.37.
        rule(READ, &[NODE], &["runtimeclasses"]),
        // DynamicResourceAllocation (default-on).
        rule(&["get"], &[RESOURCE], &["resourceclaims"]),
        rule(&["deletecollection"], &[RESOURCE], &["resourceslices"]),
        // ClusterTrustBundle (default-on).
        rule(READ, &[CERTIFICATES], &["clustertrustbundles"]),
        // KubeletServiceAccountTokenForCredentialProviders (default-on).
        rule(&["get"], &[LEGACY], &["serviceaccounts"]),
        // PodCertificateRequest (default-on).
        rule(
            &["get", "list", "watch", "create"],
            &[CERTIFICATES],
            &["podcertificaterequests"],
        ),
    ]
}

fn aggregate_to_edit_rules() -> Vec<PolicyRule> {
    vec![
        // Allow read on escalating resources.
        rule(
            READ,
            &[LEGACY],
            &[
                "pods/attach",
                "pods/proxy",
                "pods/exec",
                "pods/portforward",
                "secrets",
                "services/proxy",
            ],
        ),
        rule(&["impersonate"], &[LEGACY], &["serviceaccounts"]),
        rule(
            WRITE,
            &[LEGACY],
            &[
                "pods",
                "pods/attach",
                "pods/proxy",
                "pods/exec",
                "pods/portforward",
            ],
        ),
        rule(&["create"], &[LEGACY], &["pods/eviction"]),
        rule(
            WRITE,
            &[LEGACY],
            &[
                "replicationcontrollers",
                "replicationcontrollers/scale",
                "serviceaccounts",
                "services",
                "services/proxy",
                "persistentvolumeclaims",
                "configmaps",
                "secrets",
            ],
        ),
        rule(&["create"], &[LEGACY], &["serviceaccounts/token"]),
        rule(WRITE, &[LEGACY, EVENTS], &["events"]),
        rule(
            WRITE,
            &[APPS],
            &[
                "statefulsets",
                "statefulsets/scale",
                "daemonsets",
                "deployments",
                "deployments/scale",
                "deployments/rollback",
                "replicasets",
                "replicasets/scale",
            ],
        ),
        rule(WRITE, &[AUTOSCALING], &["horizontalpodautoscalers"]),
        rule(WRITE, &[BATCH], &["jobs", "cronjobs"]),
        rule(
            WRITE,
            &[EXTENSIONS],
            &[
                "daemonsets",
                "deployments",
                "deployments/scale",
                "deployments/rollback",
                "ingresses",
                "replicasets",
                "replicasets/scale",
                "replicationcontrollers/scale",
                "networkpolicies",
            ],
        ),
        rule(WRITE, &[POLICY], &["poddisruptionbudgets"]),
        rule(WRITE, &[NETWORKING], &["networkpolicies", "ingresses"]),
        rule(READ_WRITE, &[COORDINATION], &["leases"]),
        // DynamicResourceAllocation (default-on); GenericWorkload,
        // CompositePodGroup and EvictionRequestAPI are default-off in v1.37.
        rule(
            WRITE,
            &[RESOURCE],
            &["resourceclaims", "resourceclaimtemplates"],
        ),
    ]
}

fn aggregate_to_view_rules() -> Vec<PolicyRule> {
    vec![
        rule(
            READ,
            &[LEGACY],
            &[
                "pods",
                "replicationcontrollers",
                "replicationcontrollers/scale",
                "serviceaccounts",
                "services",
                "services/status",
                "endpoints",
                "persistentvolumeclaims",
                "persistentvolumeclaims/status",
                "configmaps",
            ],
        ),
        rule(
            READ,
            &[LEGACY],
            &[
                "limitranges",
                "resourcequotas",
                "bindings",
                "pods/status",
                "resourcequotas/status",
                "namespaces/status",
                "replicationcontrollers/status",
                "pods/log",
            ],
        ),
        rule(READ, &[LEGACY], &["namespaces"]),
        rule(READ, &[LEGACY, EVENTS], &["events"]),
        rule(READ, &[DISCOVERY], &["endpointslices"]),
        rule(
            READ,
            &[APPS],
            &[
                "controllerrevisions",
                "statefulsets",
                "statefulsets/status",
                "statefulsets/scale",
                "daemonsets",
                "daemonsets/status",
                "deployments",
                "deployments/status",
                "deployments/scale",
                "replicasets",
                "replicasets/status",
                "replicasets/scale",
            ],
        ),
        rule(
            READ,
            &[AUTOSCALING],
            &[
                "horizontalpodautoscalers",
                "horizontalpodautoscalers/status",
            ],
        ),
        rule(
            READ,
            &[BATCH],
            &["jobs", "cronjobs", "cronjobs/status", "jobs/status"],
        ),
        rule(
            READ,
            &[EXTENSIONS],
            &[
                "daemonsets",
                "daemonsets/status",
                "deployments",
                "deployments/scale",
                "deployments/status",
                "ingresses",
                "ingresses/status",
                "replicasets",
                "replicasets/scale",
                "replicasets/status",
                "replicationcontrollers/scale",
                "networkpolicies",
            ],
        ),
        rule(
            READ,
            &[POLICY],
            &["poddisruptionbudgets", "poddisruptionbudgets/status"],
        ),
        rule(
            READ,
            &[NETWORKING],
            &["networkpolicies", "ingresses", "ingresses/status"],
        ),
        // DynamicResourceAllocation (default-on); GenericWorkload,
        // CompositePodGroup and EvictionRequestAPI are default-off in v1.37.
        rule(
            READ,
            &[RESOURCE],
            &[
                "resourceclaims",
                "resourceclaims/status",
                "resourceclaimtemplates",
            ],
        ),
    ]
}

fn scheduler_rules() -> Vec<PolicyRule> {
    vec![
        events_rule(),
        rule(&["create"], &[COORDINATION], &["leases"]),
        named(
            &["get", "update", "list", "watch"],
            &[COORDINATION],
            &["leases"],
            &["kube-scheduler"],
        ),
        rule(READ_WRITE, &[COORDINATION], &["leasecandidates"]),
        rule(READ, &[LEGACY], &["nodes"]),
        rule(&["get", "list", "watch", "delete"], &[LEGACY], &["pods"]),
        rule(&["create"], &[LEGACY], &["pods/binding", "bindings"]),
        rule(&["patch", "update"], &[LEGACY], &["pods/status"]),
        rule(READ, &[LEGACY], &["services", "replicationcontrollers"]),
        rule(READ, &[APPS, EXTENSIONS], &["replicasets"]),
        rule(READ, &[APPS], &["statefulsets"]),
        rule(READ, &[POLICY], &["poddisruptionbudgets"]),
        rule(
            READ,
            &[LEGACY],
            &["persistentvolumeclaims", "persistentvolumes"],
        ),
        rule(&["create"], &[AUTHENTICATION], &["tokenreviews"]),
        rule(&["create"], &[AUTHORIZATION], &["subjectaccessreviews"]),
        rule(READ, &[STORAGE], &["csinodes"]),
        rule(READ, &[STORAGE], &["volumeattachments"]),
        rule(READ, &[LEGACY], &["namespaces"]),
        rule(READ, &[STORAGE], &["csidrivers"]),
        rule(READ, &[STORAGE], &["csistoragecapacities"]),
        // DynamicResourceAllocation (default-on) and its default-on sub-gates
        // DRAExtendedResource, DRADeviceTaintRules,
        // DRAResourceClaimGranularStatusAuthorization. GenericWorkload and
        // CompositePodGroup are default-off in v1.37.
        rule(READ, &[RESOURCE], &["deviceclasses"]),
        rule(READ_UPDATE, &[RESOURCE], &["resourceclaims"]),
        rule(READ_UPDATE, &[RESOURCE], &["resourceclaims/status"]),
        rule(&["update"], &[LEGACY], &["pods/finalizers"]),
        rule(READ, &[RESOURCE], &["resourceslices"]),
        rule(&["create", "delete"], &[RESOURCE], &["resourceclaims"]),
        rule(READ, &[RESOURCE], &["devicetaintrules"]),
        rule(
            &["update", "patch"],
            &[RESOURCE],
            &["resourceclaims/binding"],
        ),
    ]
}

fn controller_manager_rules() -> Vec<PolicyRule> {
    vec![
        events_rule(),
        rule(&["create"], &[COORDINATION], &["leases"]),
        named(
            &["get", "update"],
            &[COORDINATION],
            &["leases"],
            &["kube-controller-manager"],
        ),
        rule(&["create"], &[LEGACY], &["secrets", "serviceaccounts"]),
        rule(&["delete"], &[LEGACY], &["secrets"]),
        rule(
            &["get"],
            &[LEGACY],
            &["configmaps", "namespaces", "secrets", "serviceaccounts"],
        ),
        rule(&["update"], &[LEGACY], &["secrets", "serviceaccounts"]),
        rule(&["create"], &[AUTHENTICATION], &["tokenreviews"]),
        rule(&["create"], &[AUTHORIZATION], &["subjectaccessreviews"]),
        rule(&["list", "watch"], &["*"], &["*"]),
        rule(&["create"], &[LEGACY], &["serviceaccounts/token"]),
    ]
}

/// Upstream bootstrap `ClusterRole`s (`ClusterRoles()`), in upstream order,
/// with the v1.37 default feature-gate state (`testdata/cluster-roles.yaml`).
#[must_use]
pub fn cluster_roles() -> Vec<ClusterRole> {
    let mut out = vec![
        cluster_role(
            "cluster-admin",
            &[],
            vec![rule(&["*"], &["*"], &["*"]), urls(&["*"], &["*"])],
        ),
        cluster_role(
            "system:discovery",
            &[],
            vec![urls(
                &["get"],
                &[
                    "/livez",
                    "/readyz",
                    "/healthz",
                    "/version",
                    "/version/",
                    "/openapi",
                    "/openapi/*",
                    "/api",
                    "/api/*",
                    "/apis",
                    "/apis/*",
                ],
            )],
        ),
        cluster_role(
            "system:monitoring",
            &[],
            vec![
                // `/flagz` (ComponentFlagz) and `/statusz` (ComponentStatusz)
                // are default-on in v1.37.
                urls(
                    &["get"],
                    &[
                        "/metrics",
                        "/metrics/slis",
                        "/livez",
                        "/readyz",
                        "/healthz",
                        "/livez/*",
                        "/readyz/*",
                        "/healthz/*",
                        "/flagz",
                        "/statusz",
                    ],
                ),
                // Needed for kubelet metrics.
                rule(&["get"], &[LEGACY], &["nodes/metrics"]),
            ],
        ),
        cluster_role(
            "system:basic-user",
            &[],
            vec![
                rule(
                    &["create"],
                    &[AUTHORIZATION],
                    &["selfsubjectaccessreviews", "selfsubjectrulesreviews"],
                ),
                rule(&["create"], &[AUTHENTICATION], &["selfsubjectreviews"]),
            ],
        ),
        cluster_role(
            "system:public-info-viewer",
            &[],
            vec![urls(
                &["get"],
                &["/livez", "/readyz", "/healthz", "/version", "/version/"],
            )],
        ),
        aggregated("admin", &[], AGGREGATE_TO_ADMIN),
        aggregated("edit", &[(AGGREGATE_TO_ADMIN, "true")], AGGREGATE_TO_EDIT),
        aggregated("view", &[(AGGREGATE_TO_EDIT, "true")], AGGREGATE_TO_VIEW),
        cluster_role(
            "system:aggregate-to-admin",
            &[(AGGREGATE_TO_ADMIN, "true")],
            vec![
                rule(
                    &["create"],
                    &[AUTHORIZATION],
                    &["localsubjectaccessreviews"],
                ),
                rule(READ_WRITE, &[RBAC], &["roles", "rolebindings"]),
            ],
        ),
        cluster_role(
            "system:aggregate-to-edit",
            &[(AGGREGATE_TO_EDIT, "true")],
            aggregate_to_edit_rules(),
        ),
        cluster_role(
            "system:aggregate-to-view",
            &[(AGGREGATE_TO_VIEW, "true")],
            aggregate_to_view_rules(),
        ),
    ];
    out.extend(system_cluster_roles());
    out.extend(system_component_roles());
    out
}

fn system_cluster_roles() -> Vec<ClusterRole> {
    vec![
        cluster_role(
            "system:heapster",
            &[],
            vec![
                rule(READ, &[LEGACY], &["events", "pods", "nodes", "namespaces"]),
                rule(READ, &[EXTENSIONS], &["deployments"]),
            ],
        ),
        cluster_role("system:node", &[], node_rules()),
        cluster_role(
            "system:node-problem-detector",
            &[],
            vec![
                rule(&["get"], &[LEGACY], &["nodes"]),
                rule(&["patch"], &[LEGACY], &["nodes/status"]),
                events_rule(),
            ],
        ),
        cluster_role(
            "system:node-bootstrapper",
            &[],
            vec![rule(
                &["create", "get", "list", "watch"],
                &[CERTIFICATES],
                &["certificatesigningrequests"],
            )],
        ),
        cluster_role(
            "system:auth-delegator",
            &[],
            vec![
                rule(&["create"], &[AUTHENTICATION], &["tokenreviews"]),
                rule(&["create"], &[AUTHORIZATION], &["subjectaccessreviews"]),
            ],
        ),
        cluster_role(
            "system:kube-aggregator",
            &[],
            vec![rule(READ, &[LEGACY], &["services", "endpoints"])],
        ),
        cluster_role(
            "system:kube-controller-manager",
            &[],
            controller_manager_rules(),
        ),
        cluster_role(
            "system:kube-dns",
            &[],
            vec![rule(
                &["list", "watch"],
                &[LEGACY],
                &["endpoints", "services"],
            )],
        ),
        cluster_role(
            "system:persistent-volume-provisioner",
            &[],
            vec![
                rule(
                    &["get", "list", "watch", "create", "delete"],
                    &[LEGACY],
                    &["persistentvolumes"],
                ),
                rule(
                    &["get", "list", "watch", "update"],
                    &[LEGACY],
                    &["persistentvolumeclaims"],
                ),
                rule(READ, &[STORAGE], &["storageclasses"]),
                rule(&["watch"], &[LEGACY], &["events"]),
                events_rule(),
            ],
        ),
        cluster_role(
            "system:certificates.k8s.io:certificatesigningrequests:nodeclient",
            &[],
            vec![rule(
                &["create"],
                &[CERTIFICATES],
                &["certificatesigningrequests/nodeclient"],
            )],
        ),
        cluster_role(
            "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient",
            &[],
            vec![rule(
                &["create"],
                &[CERTIFICATES],
                &["certificatesigningrequests/selfnodeclient"],
            )],
        ),
        cluster_role(
            "system:volume-scheduler",
            &[],
            vec![
                rule(READ_UPDATE, &[LEGACY], &["persistentvolumes"]),
                rule(READ, &[STORAGE], &["storageclasses"]),
                rule(READ_UPDATE, &[LEGACY], &["persistentvolumeclaims"]),
            ],
        ),
        signer_approver(
            "system:certificates.k8s.io:legacy-unknown-approver",
            "kubernetes.io/legacy-unknown",
        ),
        signer_approver(
            "system:certificates.k8s.io:kubelet-serving-approver",
            "kubernetes.io/kubelet-serving",
        ),
        signer_approver(
            "system:certificates.k8s.io:kube-apiserver-client-approver",
            "kubernetes.io/kube-apiserver-client",
        ),
        signer_approver(
            "system:certificates.k8s.io:kube-apiserver-client-kubelet-approver",
            "kubernetes.io/kube-apiserver-client-kubelet",
        ),
    ]
}

fn signer_approver(name: &str, signer: &str) -> ClusterRole {
    cluster_role(
        name,
        &[],
        vec![named(
            &["approve"],
            &[CERTIFICATES],
            &["signers"],
            &[signer],
        )],
    )
}

/// Issuer-discovery, kubelet-api, proxy, scheduler and trust-bundle roles
/// (the tail of upstream `ClusterRoles()`).
fn system_component_roles() -> Vec<ClusterRole> {
    vec![
        cluster_role(
            "system:service-account-issuer-discovery",
            &[],
            vec![urls(
                &["get"],
                &[
                    "/.well-known/openid-configuration",
                    "/.well-known/openid-configuration/",
                    "/openid/v1/jwks",
                    "/openid/v1/jwks/",
                ],
            )],
        ),
        cluster_role(
            "system:kubelet-api-admin",
            &[],
            vec![
                rule(READ, &[LEGACY], &["nodes"]),
                rule(&["proxy"], &[LEGACY], &["nodes"]),
                rule(
                    &["*"],
                    &[LEGACY],
                    &["nodes/proxy", "nodes/metrics", "nodes/stats", "nodes/log"],
                ),
                // KubeletFineGrainedAuthz (default-on).
                rule(
                    &["*"],
                    &[LEGACY],
                    &["nodes/pods", "nodes/healthz", "nodes/configz"],
                ),
            ],
        ),
        cluster_role(
            "system:node-proxier",
            &[],
            vec![
                rule(&["list", "watch"], &[LEGACY], &["services", "endpoints"]),
                rule(READ, &[LEGACY], &["nodes"]),
                events_rule(),
                // MultiCIDRServiceAllocator (default-on).
                rule(&["list", "watch"], &[NETWORKING], &["servicecidrs"]),
                rule(&["list", "watch"], &[DISCOVERY], &["endpointslices"]),
            ],
        ),
        cluster_role("system:kube-scheduler", &[], scheduler_rules()),
        // ClusterTrustBundle (default-on).
        cluster_role(
            "system:cluster-trust-bundle-discovery",
            &[],
            vec![rule(READ, &[CERTIFICATES], &["clustertrustbundles"])],
        ),
    ]
}

/// Upstream bootstrap `ClusterRoleBinding`s (`ClusterRoleBindings()`).
#[must_use]
pub fn cluster_role_bindings() -> Vec<ClusterRoleBinding> {
    vec![
        cluster_binding("cluster-admin", vec![group("system:masters")]),
        cluster_binding("system:monitoring", vec![group("system:monitoring")]),
        cluster_binding("system:discovery", vec![group("system:authenticated")]),
        cluster_binding("system:basic-user", vec![group("system:authenticated")]),
        cluster_binding(
            "system:public-info-viewer",
            vec![
                group("system:authenticated"),
                group("system:unauthenticated"),
            ],
        ),
        cluster_binding("system:node-proxier", vec![user("system:kube-proxy")]),
        cluster_binding(
            "system:kube-controller-manager",
            vec![user("system:kube-controller-manager")],
        ),
        cluster_binding(
            "system:kube-dns",
            vec![service_account("kube-system", "kube-dns")],
        ),
        cluster_binding("system:kube-scheduler", vec![user("system:kube-scheduler")]),
        cluster_binding(
            "system:volume-scheduler",
            vec![user("system:kube-scheduler")],
        ),
        // Deprecated binding kept with no subjects so reconciliation can
        // tighten it (the Node authorizer handles nodes).
        cluster_binding("system:node", Vec::new()),
        cluster_binding(
            "system:service-account-issuer-discovery",
            vec![group("system:serviceaccounts")],
        ),
        // ClusterTrustBundle (default-on).
        cluster_binding(
            "system:cluster-trust-bundle-discovery",
            vec![group("system:serviceaccounts")],
        ),
    ]
}

fn ns_role(namespace: &str, name: &str, rules: Vec<PolicyRule>) -> Role {
    Role {
        type_meta: Role::type_meta(),
        metadata: meta(name, namespace, &[]),
        rules: Some(rules),
    }
}

/// Upstream `system::leader-locking-*` rules: lease-based leader election
/// (plus coordinated-leader-election `leasecandidates`) in `kube-system`.
fn leader_locking_rules() -> Vec<PolicyRule> {
    let verbs = &["get", "watch", "list", "create", "update"];
    vec![
        rule(verbs, &[COORDINATION], &["leases"]),
        rule(verbs, &[COORDINATION], &["leasecandidates"]),
    ]
}

/// Upstream bootstrap namespaced `Role`s (`NamespaceRoles()`): `kube-system`
/// in upstream registration order, then `kube-public`.
#[must_use]
pub fn roles() -> Vec<Role> {
    vec![
        ns_role(
            "kube-system",
            "extension-apiserver-authentication-reader",
            vec![named(
                READ,
                &[LEGACY],
                &["configmaps"],
                &["extension-apiserver-authentication"],
            )],
        ),
        ns_role(
            "kube-system",
            "system:controller:bootstrap-signer",
            vec![rule(READ, &[LEGACY], &["secrets"])],
        ),
        // Deprecated since 1.10 but still bootstrapped upstream.
        ns_role(
            "kube-system",
            "system:controller:cloud-provider",
            vec![rule(
                &["create", "get", "list", "watch"],
                &[LEGACY],
                &["configmaps"],
            )],
        ),
        ns_role(
            "kube-system",
            "system:controller:token-cleaner",
            vec![
                rule(&["get", "list", "watch", "delete"], &[LEGACY], &["secrets"]),
                events_rule(),
            ],
        ),
        ns_role(
            "kube-system",
            "system::leader-locking-kube-controller-manager",
            leader_locking_rules(),
        ),
        ns_role(
            "kube-system",
            "system::leader-locking-kube-scheduler",
            leader_locking_rules(),
        ),
        ns_role(
            "kube-public",
            "system:controller:bootstrap-signer",
            vec![
                rule(READ, &[LEGACY], &["configmaps"]),
                named(&["update"], &[LEGACY], &["configmaps"], &["cluster-info"]),
                events_rule(),
            ],
        ),
    ]
}

fn ns_binding(namespace: &str, name: &str, role: &str, subjects: Vec<Subject>) -> RoleBinding {
    RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: meta(name, namespace, &[]),
        subjects,
        role_ref: role_ref("Role", role),
    }
}

/// Upstream bootstrap namespaced `RoleBinding`s (`NamespaceRoleBindings()`):
/// `kube-system` in upstream registration order, then `kube-public`.
#[must_use]
pub fn role_bindings() -> Vec<RoleBinding> {
    vec![
        ns_binding(
            "kube-system",
            "system::extension-apiserver-authentication-reader",
            "extension-apiserver-authentication-reader",
            vec![
                user("system:kube-controller-manager"),
                user("system:kube-scheduler"),
            ],
        ),
        ns_binding(
            "kube-system",
            "system::leader-locking-kube-controller-manager",
            "system::leader-locking-kube-controller-manager",
            vec![
                user("system:kube-controller-manager"),
                service_account("kube-system", "kube-controller-manager"),
                service_account("kube-system", "leader-election-controller"),
            ],
        ),
        ns_binding(
            "kube-system",
            "system::leader-locking-kube-scheduler",
            "system::leader-locking-kube-scheduler",
            vec![
                user("system:kube-scheduler"),
                service_account("kube-system", "kube-scheduler"),
            ],
        ),
        ns_binding(
            "kube-system",
            "system:controller:bootstrap-signer",
            "system:controller:bootstrap-signer",
            vec![service_account("kube-system", "bootstrap-signer")],
        ),
        ns_binding(
            "kube-system",
            "system:controller:cloud-provider",
            "system:controller:cloud-provider",
            vec![service_account("kube-system", "cloud-provider")],
        ),
        ns_binding(
            "kube-system",
            "system:controller:token-cleaner",
            "system:controller:token-cleaner",
            vec![service_account("kube-system", "token-cleaner")],
        ),
        ns_binding(
            "kube-public",
            "system:controller:bootstrap-signer",
            "system:controller:bootstrap-signer",
            vec![service_account("kube-system", "bootstrap-signer")],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cluster_role_rules(name: &str) -> Vec<PolicyRule> {
        cluster_roles()
            .into_iter()
            .find(|c| c.metadata.name == name)
            .unwrap()
            .rules
            .unwrap_or_default()
    }

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| String::from(*s)).collect()
    }

    #[test]
    fn bootstrap_objects_are_labelled_and_unique() {
        let crs = cluster_roles();
        let mut names: Vec<&str> = crs.iter().map(|c| c.metadata.name.as_str()).collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total);
        for cr in &crs {
            let labels = cr.metadata.labels.as_ref().unwrap();
            assert_eq!(
                labels.get(BOOTSTRAPPING_LABEL).map(String::as_str),
                Some("rbac-defaults")
            );
        }
        for crb in cluster_role_bindings() {
            assert!(
                names.binary_search(&crb.role_ref.name.as_str()).is_ok(),
                "{}",
                crb.role_ref.name
            );
        }
        let roles = roles();
        for rb in role_bindings() {
            assert!(
                roles
                    .iter()
                    .any(|r| r.metadata.namespace == rb.metadata.namespace
                        && r.metadata.name == rb.role_ref.name),
                "{}",
                rb.metadata.name
            );
        }
    }

    /// Object counts of upstream v1.37.3 `bootstrappolicy/testdata/*.yaml`
    /// (default feature gates), and upstream's sorted-set rule lists.
    #[test]
    fn matches_upstream_golden_shape() {
        assert_eq!(cluster_roles().len(), 32);
        assert_eq!(cluster_role_bindings().len(), 13);
        assert_eq!(roles().len(), 7);
        assert_eq!(role_bindings().len(), 7);
        let sorted = |v: &[String]| v.windows(2).all(|w| matches!(w, [a, b] if a < b));
        let all_rules = cluster_roles()
            .into_iter()
            .flat_map(|c| c.rules.unwrap_or_default())
            .chain(
                roles()
                    .into_iter()
                    .flat_map(|r| r.rules.unwrap_or_default()),
            );
        for r in all_rules {
            assert!(sorted(r.verbs.as_deref().unwrap_or_default()), "{r:?}");
            assert!(sorted(&r.api_groups), "{r:?}");
            assert!(sorted(&r.resources), "{r:?}");
            assert!(sorted(&r.resource_names), "{r:?}");
            assert!(sorted(&r.non_resource_urls), "{r:?}");
        }
    }

    fn yaml_scalar(s: &str) -> String {
        if s.is_empty() {
            "\"\"".to_owned()
        } else if matches!(s, "true" | "false") {
            format!("\"{s}\"")
        } else if s.starts_with('*') {
            format!("'{s}'")
        } else {
            s.to_owned()
        }
    }

    fn write_meta_yaml(out: &mut String, meta: &ObjectMeta) {
        use core::fmt::Write as _;
        out.push_str("  metadata:\n");
        if let Some(anns) = &meta.annotations {
            if !anns.is_empty() {
                out.push_str("    annotations:\n");
                for (k, v) in anns {
                    writeln!(out, "      {k}: {}", yaml_scalar(v)).unwrap();
                }
            }
        }
        if let Some(labels) = &meta.labels {
            if !labels.is_empty() {
                out.push_str("    labels:\n");
                for (k, v) in labels {
                    writeln!(out, "      {k}: {}", yaml_scalar(v)).unwrap();
                }
            }
        }
        writeln!(out, "    name: {}", yaml_scalar(&meta.name)).unwrap();
    }

    fn render_controller_roles_yaml(mut roles: Vec<ClusterRole>) -> String {
        use core::fmt::Write as _;
        roles.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        let mut out = String::from("apiVersion: v1\nitems:\n");
        for cr in &roles {
            writeln!(out, "- apiVersion: {}", cr.type_meta.api_version).unwrap();
            writeln!(out, "  kind: {}", cr.type_meta.kind).unwrap();
            write_meta_yaml(&mut out, &cr.metadata);
            out.push_str("  rules:\n");
            for r in cr.rules.as_deref().unwrap_or_default() {
                let mut first = true;
                let mut write_list = |key: &str, items: &[String]| {
                    if items.is_empty() {
                        return;
                    }
                    let prefix = if first { "  - " } else { "    " };
                    first = false;
                    writeln!(out, "{prefix}{key}:").unwrap();
                    for item in items {
                        writeln!(out, "    - {}", yaml_scalar(item)).unwrap();
                    }
                };
                write_list("apiGroups", &r.api_groups);
                write_list("nonResourceURLs", &r.non_resource_urls);
                write_list("resourceNames", &r.resource_names);
                write_list("resources", &r.resources);
                write_list("verbs", r.verbs.as_deref().unwrap_or_default());
            }
        }
        out.push_str("kind: List\nmetadata: {}\n");
        out
    }

    fn render_controller_role_bindings_yaml(mut bindings: Vec<ClusterRoleBinding>) -> String {
        use core::fmt::Write as _;
        bindings.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        let mut out = String::from("apiVersion: v1\nitems:\n");
        for crb in &bindings {
            writeln!(out, "- apiVersion: {}", crb.type_meta.api_version).unwrap();
            writeln!(out, "  kind: {}", crb.type_meta.kind).unwrap();
            write_meta_yaml(&mut out, &crb.metadata);
            out.push_str("  roleRef:\n");
            writeln!(
                out,
                "    apiGroup: {}",
                yaml_scalar(&crb.role_ref.api_group)
            )
            .unwrap();
            writeln!(out, "    kind: {}", yaml_scalar(&crb.role_ref.kind)).unwrap();
            writeln!(out, "    name: {}", yaml_scalar(&crb.role_ref.name)).unwrap();
            out.push_str("  subjects:\n");
            for s in &crb.subjects {
                let mut first = true;
                let mut write_field = |key: &str, val: &str| {
                    if val.is_empty() {
                        return;
                    }
                    let prefix = if first { "  - " } else { "    " };
                    first = false;
                    writeln!(out, "{prefix}{key}: {}", yaml_scalar(val)).unwrap();
                };
                write_field("apiGroup", &s.api_group);
                write_field("kind", &s.kind);
                write_field("name", &s.name);
                write_field("namespace", &s.namespace);
            }
        }
        out.push_str("kind: List\nmetadata: {}\n");
        out
    }

    /// RB1 (P2-b): byte-for-byte golden comparison of `ControllerRoles()` and
    /// `ControllerRoleBindings()` against upstream v1.37.3
    /// `plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata/controller-roles.yaml`
    /// and `controller-role-bindings.yaml` (`policy_test.go:218-248`).
    #[test]
    fn controller_roles_match_upstream_golden() {
        let crs = controller_roles();
        let crbs = controller_role_bindings();
        assert!(
            crs.windows(2)
                .all(|w| matches!(w, [a, b] if a.metadata.name < b.metadata.name)),
            "sorted by name, unique"
        );
        assert!(
            cluster_roles()
                .iter()
                .all(|c| !c.metadata.name.starts_with(CONTROLLER_ROLE_PREFIX)),
            "controller roles are not part of ClusterRoles()"
        );
        let got_roles = render_controller_roles_yaml(crs);
        let want_roles = include_str!("bootstrap/testdata/controller-roles.yaml");
        if got_roles != want_roles {
            for (i, (g, w)) in got_roles.lines().zip(want_roles.lines()).enumerate() {
                assert_eq!(g, w, "controller-roles.yaml mismatch at line {}", i + 1);
            }
            assert_eq!(got_roles, want_roles);
        }
        let got_bindings = render_controller_role_bindings_yaml(crbs);
        let want_bindings = include_str!("bootstrap/testdata/controller-role-bindings.yaml");
        if got_bindings != want_bindings {
            for (i, (g, w)) in got_bindings.lines().zip(want_bindings.lines()).enumerate() {
                assert_eq!(
                    g,
                    w,
                    "controller-role-bindings.yaml mismatch at line {}",
                    i + 1
                );
            }
            assert_eq!(got_bindings, want_bindings);
        }
    }

    #[test]
    fn leader_locking_roles_use_leases_not_configmaps() {
        for name in [
            "system::leader-locking-kube-controller-manager",
            "system::leader-locking-kube-scheduler",
        ] {
            let role = roles()
                .into_iter()
                .find(|r| r.metadata.namespace == "kube-system" && r.metadata.name == name)
                .unwrap();
            let rules = role.rules.unwrap();
            let verbs = sv(&["create", "get", "list", "update", "watch"]);
            for res in ["leases", "leasecandidates"] {
                assert!(
                    rules.iter().any(|r| r.api_groups == [COORDINATION]
                        && r.resources == [res]
                        && r.verbs.as_ref() == Some(&verbs)),
                    "{name} {res}"
                );
            }
            assert!(
                rules
                    .iter()
                    .all(|r| !r.resources.iter().any(|x| x == "configmaps"))
            );
        }
        let sched = cluster_role_rules("system:kube-scheduler");
        assert!(sched.iter().any(|r| r.resources == ["leases"]
            && r.resource_names == ["kube-scheduler"]
            && r.verbs.as_ref() == Some(&sv(&["get", "list", "update", "watch"]))));
        assert!(
            sched
                .iter()
                .any(|r| r.resources == ["leasecandidates"] && r.resource_names.is_empty())
        );
    }

    #[test]
    fn controller_manager_leader_binding_includes_leader_election_controller() {
        let rb = role_bindings()
            .into_iter()
            .find(|b| b.metadata.name == "system::leader-locking-kube-controller-manager")
            .unwrap();
        assert_eq!(
            rb.subjects,
            vec![
                user("system:kube-controller-manager"),
                service_account("kube-system", "kube-controller-manager"),
                service_account("kube-system", "leader-election-controller"),
            ]
        );
    }

    #[test]
    fn view_edit_events_include_events_k8s_io() {
        let groups = sv(&[LEGACY, EVENTS]);
        let view = cluster_role_rules("system:aggregate-to-view");
        assert!(view.iter().any(|r| r.api_groups == groups
            && r.resources == ["events"]
            && r.verbs.as_deref() == Some(&sv(READ)[..])));
        let edit = cluster_role_rules("system:aggregate-to-edit");
        assert!(edit.iter().any(|r| r.api_groups == groups
            && r.resources == ["events"]
            && r.verbs.as_ref()
                == Some(&sv(&[
                    "create",
                    "delete",
                    "deletecollection",
                    "patch",
                    "update"
                ]))));
        // Legacy-only `events` no longer appears in a mixed resource list.
        for r in view.iter().chain(&edit) {
            if r.resources.iter().any(|x| x == "events") {
                assert_eq!(r.resources, ["events"]);
                assert_eq!(r.api_groups, groups);
            }
        }
    }

    #[test]
    fn monitoring_dns_and_misc_parity() {
        let mon = cluster_role_rules("system:monitoring");
        assert!(mon.iter().any(|r| r.api_groups == [LEGACY]
            && r.resources == ["nodes/metrics"]
            && r.verbs.as_ref() == Some(&sv(&["get"]))));
        let dns = cluster_role_rules("system:kube-dns");
        assert_eq!(dns.len(), 1);
        assert!(dns.iter().all(|r| r.api_groups == [LEGACY]));
        let heapster = cluster_role_rules("system:heapster");
        assert!(
            heapster
                .iter()
                .all(|r| !r.resources.iter().any(|x| x == "nodes/stats"))
        );
        assert!(
            cluster_role_bindings()
                .iter()
                .any(|b| b.metadata.name == "system:cluster-trust-bundle-discovery")
        );
    }

    #[test]
    fn unauthenticated_bootstrap_bindings_match_upstream() {
        let bindings = cluster_role_bindings();
        let unauth_bound: Vec<&str> = bindings
            .iter()
            .filter(|b| {
                b.subjects
                    .iter()
                    .any(|s| s.name == "system:unauthenticated" || s.name == "system:anonymous")
            })
            .map(|b| b.metadata.name.as_str())
            .collect();
        assert_eq!(
            unauth_bound,
            vec!["system:public-info-viewer"],
            "only system:public-info-viewer may bind system:unauthenticated"
        );
        let pub_binding = bindings
            .iter()
            .find(|b| b.metadata.name == "system:public-info-viewer")
            .unwrap();
        assert_eq!(
            pub_binding.subjects,
            vec![
                group("system:authenticated"),
                group("system:unauthenticated"),
            ]
        );
        for auth_only in ["system:discovery", "system:basic-user"] {
            let b = bindings
                .iter()
                .find(|b| b.metadata.name == auth_only)
                .unwrap();
            assert_eq!(
                b.subjects,
                vec![group("system:authenticated")],
                "{auth_only}"
            );
        }
        let pub_rules = cluster_role_rules("system:public-info-viewer");
        let [pub_rule] = pub_rules.as_slice() else {
            panic!("expected 1 rule on system:public-info-viewer, got {pub_rules:?}");
        };
        assert_eq!(pub_rule.verbs.as_deref(), Some(&sv(&["get"])[..]));
        assert!(pub_rule.resources.is_empty());
        assert!(pub_rule.api_groups.is_empty());
        assert_eq!(
            pub_rule.non_resource_urls,
            sv(&["/healthz", "/livez", "/readyz", "/version", "/version/"])
        );
    }
}
