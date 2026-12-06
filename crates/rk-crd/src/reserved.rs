//! Names reserved by the built-in (non-CRD) APIs.
//!
//! A CustomResourceDefinition may live in a built-in group (e.g.
//! `coordination.k8s.io`), but it may never claim a resource name (plural,
//! singular, short name) or a kind (`kind`, `listKind`) that a built-in
//! resource of that group already serves in **any** version: the naming
//! controller treats those exactly like the accepted names of another CRD
//! (`NamesAccepted=False`, `PluralConflict` / `KindConflict` / …), so such a
//! CRD is never established and never routed.
//!
//! [`UPSTREAM`] is the upstream Kubernetes built-in catalog (every group,
//! every resource, all versions collapsed); servers add the resources they
//! actually serve on top ([`reserved_in_group`] takes both).

/// One built-in resource's names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinNames {
    /// API group (`""` = core).
    pub group: &'static str,
    /// Resource (plural).
    pub plural: &'static str,
    /// Singular resource name.
    pub singular: &'static str,
    /// Kind (`listKind` is `<kind>List`).
    pub kind: &'static str,
    /// Short names.
    pub short_names: &'static [&'static str],
}

const fn b(
    group: &'static str,
    plural: &'static str,
    singular: &'static str,
    kind: &'static str,
    short_names: &'static [&'static str],
) -> BuiltinNames {
    BuiltinNames {
        group,
        plural,
        singular,
        kind,
        short_names,
    }
}

/// The upstream Kubernetes built-in resources (all served versions).
pub static UPSTREAM: &[BuiltinNames] = &[
    // core
    b("", "bindings", "binding", "Binding", &[]),
    b(
        "",
        "componentstatuses",
        "componentstatus",
        "ComponentStatus",
        &["cs"],
    ),
    b("", "configmaps", "configmap", "ConfigMap", &["cm"]),
    b("", "endpoints", "endpoints", "Endpoints", &["ep"]),
    b("", "events", "event", "Event", &["ev"]),
    b("", "limitranges", "limitrange", "LimitRange", &["limits"]),
    b("", "namespaces", "namespace", "Namespace", &["ns"]),
    b("", "nodes", "node", "Node", &["no"]),
    b(
        "",
        "persistentvolumeclaims",
        "persistentvolumeclaim",
        "PersistentVolumeClaim",
        &["pvc"],
    ),
    b(
        "",
        "persistentvolumes",
        "persistentvolume",
        "PersistentVolume",
        &["pv"],
    ),
    b("", "pods", "pod", "Pod", &["po"]),
    b("", "podtemplates", "podtemplate", "PodTemplate", &[]),
    b(
        "",
        "replicationcontrollers",
        "replicationcontroller",
        "ReplicationController",
        &["rc"],
    ),
    b(
        "",
        "resourcequotas",
        "resourcequota",
        "ResourceQuota",
        &["quota"],
    ),
    b("", "secrets", "secret", "Secret", &[]),
    b(
        "",
        "serviceaccounts",
        "serviceaccount",
        "ServiceAccount",
        &["sa"],
    ),
    b("", "services", "service", "Service", &["svc"]),
    // admissionregistration.k8s.io
    b(
        "admissionregistration.k8s.io",
        "mutatingwebhookconfigurations",
        "mutatingwebhookconfiguration",
        "MutatingWebhookConfiguration",
        &[],
    ),
    b(
        "admissionregistration.k8s.io",
        "validatingwebhookconfigurations",
        "validatingwebhookconfiguration",
        "ValidatingWebhookConfiguration",
        &[],
    ),
    b(
        "admissionregistration.k8s.io",
        "validatingadmissionpolicies",
        "validatingadmissionpolicy",
        "ValidatingAdmissionPolicy",
        &[],
    ),
    b(
        "admissionregistration.k8s.io",
        "validatingadmissionpolicybindings",
        "validatingadmissionpolicybinding",
        "ValidatingAdmissionPolicyBinding",
        &[],
    ),
    b(
        "admissionregistration.k8s.io",
        "mutatingadmissionpolicies",
        "mutatingadmissionpolicy",
        "MutatingAdmissionPolicy",
        &[],
    ),
    b(
        "admissionregistration.k8s.io",
        "mutatingadmissionpolicybindings",
        "mutatingadmissionpolicybinding",
        "MutatingAdmissionPolicyBinding",
        &[],
    ),
    // apiextensions.k8s.io
    b(
        "apiextensions.k8s.io",
        "customresourcedefinitions",
        "customresourcedefinition",
        "CustomResourceDefinition",
        &["crd", "crds"],
    ),
    // apiregistration.k8s.io
    b(
        "apiregistration.k8s.io",
        "apiservices",
        "apiservice",
        "APIService",
        &[],
    ),
    // apps
    b(
        "apps",
        "controllerrevisions",
        "controllerrevision",
        "ControllerRevision",
        &[],
    ),
    b("apps", "daemonsets", "daemonset", "DaemonSet", &["ds"]),
    b(
        "apps",
        "deployments",
        "deployment",
        "Deployment",
        &["deploy"],
    ),
    b("apps", "replicasets", "replicaset", "ReplicaSet", &["rs"]),
    b(
        "apps",
        "statefulsets",
        "statefulset",
        "StatefulSet",
        &["sts"],
    ),
    // authentication.k8s.io
    b(
        "authentication.k8s.io",
        "selfsubjectreviews",
        "selfsubjectreview",
        "SelfSubjectReview",
        &[],
    ),
    b(
        "authentication.k8s.io",
        "tokenreviews",
        "tokenreview",
        "TokenReview",
        &[],
    ),
    // authorization.k8s.io
    b(
        "authorization.k8s.io",
        "localsubjectaccessreviews",
        "localsubjectaccessreview",
        "LocalSubjectAccessReview",
        &[],
    ),
    b(
        "authorization.k8s.io",
        "selfsubjectaccessreviews",
        "selfsubjectaccessreview",
        "SelfSubjectAccessReview",
        &[],
    ),
    b(
        "authorization.k8s.io",
        "selfsubjectrulesreviews",
        "selfsubjectrulesreview",
        "SelfSubjectRulesReview",
        &[],
    ),
    b(
        "authorization.k8s.io",
        "subjectaccessreviews",
        "subjectaccessreview",
        "SubjectAccessReview",
        &[],
    ),
    // autoscaling
    b(
        "autoscaling",
        "horizontalpodautoscalers",
        "horizontalpodautoscaler",
        "HorizontalPodAutoscaler",
        &["hpa"],
    ),
    // batch
    b("batch", "cronjobs", "cronjob", "CronJob", &["cj"]),
    b("batch", "jobs", "job", "Job", &[]),
    // certificates.k8s.io
    b(
        "certificates.k8s.io",
        "certificatesigningrequests",
        "certificatesigningrequest",
        "CertificateSigningRequest",
        &["csr"],
    ),
    b(
        "certificates.k8s.io",
        "clustertrustbundles",
        "clustertrustbundle",
        "ClusterTrustBundle",
        &[],
    ),
    b(
        "certificates.k8s.io",
        "podcertificaterequests",
        "podcertificaterequest",
        "PodCertificateRequest",
        &[],
    ),
    // coordination.k8s.io
    b("coordination.k8s.io", "leases", "lease", "Lease", &[]),
    b(
        "coordination.k8s.io",
        "leasecandidates",
        "leasecandidate",
        "LeaseCandidate",
        &[],
    ),
    // discovery.k8s.io
    b(
        "discovery.k8s.io",
        "endpointslices",
        "endpointslice",
        "EndpointSlice",
        &[],
    ),
    // events.k8s.io
    b("events.k8s.io", "events", "event", "Event", &["ev"]),
    // flowcontrol.apiserver.k8s.io
    b(
        "flowcontrol.apiserver.k8s.io",
        "flowschemas",
        "flowschema",
        "FlowSchema",
        &[],
    ),
    b(
        "flowcontrol.apiserver.k8s.io",
        "prioritylevelconfigurations",
        "prioritylevelconfiguration",
        "PriorityLevelConfiguration",
        &[],
    ),
    // internal.apiserver.k8s.io
    b(
        "internal.apiserver.k8s.io",
        "storageversions",
        "storageversion",
        "StorageVersion",
        &[],
    ),
    // lifecycle.k8s.io
    b(
        "lifecycle.k8s.io",
        "evictionrequests",
        "evictionrequest",
        "EvictionRequest",
        &[],
    ),
    b("lifecycle.k8s.io", "evictions", "eviction", "Eviction", &[]),
    // networking.k8s.io
    b(
        "networking.k8s.io",
        "ingressclasses",
        "ingressclass",
        "IngressClass",
        &[],
    ),
    b(
        "networking.k8s.io",
        "ingresses",
        "ingress",
        "Ingress",
        &["ing"],
    ),
    b(
        "networking.k8s.io",
        "ipaddresses",
        "ipaddress",
        "IPAddress",
        &["ip"],
    ),
    b(
        "networking.k8s.io",
        "networkpolicies",
        "networkpolicy",
        "NetworkPolicy",
        &["netpol"],
    ),
    b(
        "networking.k8s.io",
        "servicecidrs",
        "servicecidr",
        "ServiceCIDR",
        &[],
    ),
    // node.k8s.io
    b(
        "node.k8s.io",
        "runtimeclasses",
        "runtimeclass",
        "RuntimeClass",
        &[],
    ),
    // policy
    b(
        "policy",
        "poddisruptionbudgets",
        "poddisruptionbudget",
        "PodDisruptionBudget",
        &["pdb"],
    ),
    // rbac.authorization.k8s.io
    b(
        "rbac.authorization.k8s.io",
        "clusterrolebindings",
        "clusterrolebinding",
        "ClusterRoleBinding",
        &[],
    ),
    b(
        "rbac.authorization.k8s.io",
        "clusterroles",
        "clusterrole",
        "ClusterRole",
        &[],
    ),
    b(
        "rbac.authorization.k8s.io",
        "rolebindings",
        "rolebinding",
        "RoleBinding",
        &[],
    ),
    b("rbac.authorization.k8s.io", "roles", "role", "Role", &[]),
    // resource.k8s.io
    b(
        "resource.k8s.io",
        "deviceclasses",
        "deviceclass",
        "DeviceClass",
        &[],
    ),
    b(
        "resource.k8s.io",
        "devicetaintrules",
        "devicetaintrule",
        "DeviceTaintRule",
        &[],
    ),
    b(
        "resource.k8s.io",
        "resourceclaims",
        "resourceclaim",
        "ResourceClaim",
        &[],
    ),
    b(
        "resource.k8s.io",
        "resourceclaimtemplates",
        "resourceclaimtemplate",
        "ResourceClaimTemplate",
        &[],
    ),
    b(
        "resource.k8s.io",
        "resourcepoolstatusrequests",
        "resourcepoolstatusrequest",
        "ResourcePoolStatusRequest",
        &[],
    ),
    b(
        "resource.k8s.io",
        "resourceslices",
        "resourceslice",
        "ResourceSlice",
        &[],
    ),
    // scheduling.k8s.io
    b(
        "scheduling.k8s.io",
        "compositepodgroups",
        "compositepodgroup",
        "CompositePodGroup",
        &[],
    ),
    b(
        "scheduling.k8s.io",
        "podgroups",
        "podgroup",
        "PodGroup",
        &[],
    ),
    b(
        "scheduling.k8s.io",
        "priorityclasses",
        "priorityclass",
        "PriorityClass",
        &["pc"],
    ),
    b(
        "scheduling.k8s.io",
        "workloads",
        "workload",
        "Workload",
        &[],
    ),
    // storage.k8s.io
    b(
        "storage.k8s.io",
        "csidrivers",
        "csidriver",
        "CSIDriver",
        &[],
    ),
    b("storage.k8s.io", "csinodes", "csinode", "CSINode", &[]),
    b(
        "storage.k8s.io",
        "csistoragecapacities",
        "csistoragecapacity",
        "CSIStorageCapacity",
        &[],
    ),
    b(
        "storage.k8s.io",
        "storageclasses",
        "storageclass",
        "StorageClass",
        &["sc"],
    ),
    b(
        "storage.k8s.io",
        "volumeattachments",
        "volumeattachment",
        "VolumeAttachment",
        &[],
    ),
    b(
        "storage.k8s.io",
        "volumeattributesclasses",
        "volumeattributesclass",
        "VolumeAttributesClass",
        &["vac"],
    ),
    // storagemigration.k8s.io
    b(
        "storagemigration.k8s.io",
        "storageversionmigrations",
        "storageversionmigration",
        "StorageVersionMigration",
        &[],
    ),
];

/// The reserved resource names (plural / singular / short names) and kinds
/// (`Kind`, `KindList`) of `group`, from [`UPSTREAM`] plus `extra` (the
/// resources a server serves itself).
#[must_use]
pub fn reserved_in_group(group: &str, extra: &[BuiltinNames]) -> (Vec<&'static str>, Vec<String>) {
    let mut resources = Vec::new();
    let mut kinds = Vec::new();
    for n in UPSTREAM.iter().chain(extra).filter(|n| n.group == group) {
        resources.push(n.plural);
        resources.push(n.singular);
        resources.extend_from_slice(n.short_names);
        kinds.push(n.kind.to_owned());
        kinds.push(format!("{}List", n.kind));
    }
    (resources, kinds)
}

/// Whether any served name of a CRD in `group` (`plural`, `singular`,
/// short names, `kind`, `listKind`) is reserved by a built-in resource
/// ([`UPSTREAM`] plus `extra`): such a CRD must never be established, routed
/// or published, whatever its stored conditions say (an `Established=True`
/// written before the reservation existed included).
#[must_use]
pub fn names_reserved(
    group: &str,
    names: &rk_api_apiextensions::CustomResourceDefinitionNames,
    extra: &[BuiltinNames],
) -> bool {
    UPSTREAM
        .iter()
        .chain(extra)
        .filter(|n| n.group == group)
        .any(|n| {
            let res = |s: &str| {
                !s.is_empty() && (s == n.plural || s == n.singular || n.short_names.contains(&s))
            };
            let kind = |s: &str| {
                !s.is_empty()
                    && (s == n.kind || s.strip_suffix("List").is_some_and(|k| k == n.kind))
            };
            res(&names.plural)
                || res(&names.singular)
                || names.short_names.iter().any(|s| res(s))
                || kind(&names.kind)
                || kind(&names.list_kind)
        })
}

/// `group` / `plural` names a built-in resource.
#[must_use]
pub fn is_builtin_resource(group: &str, plural: &str, extra: &[BuiltinNames]) -> bool {
    UPSTREAM
        .iter()
        .chain(extra)
        .any(|n| n.group == group && n.plural == plural)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserves_every_group_of_the_upstream_catalog() {
        let (res, kinds) = reserved_in_group("events.k8s.io", &[]);
        assert!(res.contains(&"events") && res.contains(&"ev"));
        assert!(kinds.iter().any(|k| k == "Event") && kinds.iter().any(|k| k == "EventList"));
        let (res, _) = reserved_in_group("apiextensions.k8s.io", &[]);
        assert!(res.contains(&"customresourcedefinitions") && res.contains(&"crds"));
        assert!(is_builtin_resource("coordination.k8s.io", "leases", &[]));
        assert!(!is_builtin_resource("coordination.k8s.io", "widgets", &[]));
        assert!(reserved_in_group("example.com", &[]).0.is_empty());
        let extra = [b("example.com", "things", "thing", "Thing", &["th"])];
        assert!(reserved_in_group("example.com", &extra).0.contains(&"th"));
    }

    #[test]
    fn names_reserved_matches_every_served_name() {
        use rk_api_apiextensions::CustomResourceDefinitionNames as N;
        let names = |plural: &str, kind: &str| N {
            plural: plural.to_owned(),
            singular: plural.trim_end_matches('s').to_owned(),
            kind: kind.to_owned(),
            list_kind: format!("{kind}List"),
            ..N::default()
        };
        for (g, p, k) in [
            ("resource.k8s.io", "devicetaintrules", "Widget"),
            ("scheduling.k8s.io", "widgets", "PodGroup"),
            ("scheduling.k8s.io", "workloads", "Thing"),
            ("lifecycle.k8s.io", "evictions", "Gadget"),
        ] {
            assert!(names_reserved(g, &names(p, k), &[]), "{g}/{p}/{k}");
        }
        assert!(!names_reserved(
            "scheduling.k8s.io",
            &names("widgets", "Widget"),
            &[]
        ));
        let mut short = names("widgets", "Widget");
        short.short_names = vec!["pc".to_owned()];
        assert!(names_reserved("scheduling.k8s.io", &short, &[]));
        let mut list = names("widgets", "Widget");
        list.list_kind = "PodGroupList".to_owned();
        assert!(names_reserved("scheduling.k8s.io", &list, &[]));
        let extra = [b("example.com", "things", "thing", "Thing", &[])];
        assert!(names_reserved("example.com", &names("things", "X"), &extra));
    }
}
