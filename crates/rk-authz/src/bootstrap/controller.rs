//! Upstream per-controller bootstrap RBAC (port of
//! `plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go`
//! at v1.37.3): the `system:controller:<name>` `ClusterRole`s
//! (`ControllerRoles()`, `controller_policy.go:610`) and their
//! `ClusterRoleBinding`s to `ServiceAccount kube-system/<name>`
//! (`ControllerRoleBindings()`, `controller_policy.go:616`;
//! `addControllerRole`, `controller_policy.go:36-53`), which
//! `kube-apiserver` reconciles at every start
//! (`pkg/registry/rbac/rest/storage_rbac.go:133-134`).
//!
//! The rule lists are transcribed from the default-feature-gate golden
//! fixture `bootstrappolicy/testdata/controller-roles.yaml` (sorted by
//! name, sorted-set lists), so they are byte-for-byte what a v1.37.3
//! `kube-apiserver` stores. Each role cites its `addControllerRole` call.

use rk_api_rbac::{ClusterRole, ClusterRoleBinding};

use super::{cluster_binding, cluster_role, named, rule, service_account};

/// Name prefix of every upstream controller role (`saRolePrefix`,
/// `controller_policy.go:34`).
pub const CONTROLLER_ROLE_PREFIX: &str = "system:controller:";

/// Upstream `ControllerRoles()` with the v1.37.3 default feature gates
/// (41 roles, `testdata/controller-roles.yaml`), sorted by name.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn controller_roles() -> Vec<ClusterRole> {
    vec![
        // controller_policy.go:67
        cluster_role(
            "system:controller:attachdetach-controller",
            &[],
            vec![
                rule(
                    &["list", "watch"],
                    &[""],
                    &["persistentvolumeclaims", "persistentvolumes"],
                ),
                rule(&["get", "list", "watch"], &[""], &["nodes"]),
                rule(&["patch", "update"], &[""], &["nodes/status"]),
                rule(&["list", "watch"], &[""], &["pods"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
                rule(
                    &["create", "delete", "get", "list", "watch"],
                    &["storage.k8s.io"],
                    &["volumeattachments"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["storage.k8s.io"],
                    &["csidrivers"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["storage.k8s.io"],
                    &["csinodes"],
                ),
            ],
        ),
        // controller_policy.go:457
        cluster_role(
            "system:controller:certificate-controller",
            &[],
            vec![
                rule(
                    &["delete", "get", "list", "watch"],
                    &["certificates.k8s.io"],
                    &["certificatesigningrequests"],
                ),
                rule(
                    &["update"],
                    &["certificates.k8s.io"],
                    &[
                        "certificatesigningrequests/approval",
                        "certificatesigningrequests/status",
                    ],
                ),
                named(
                    &["approve"],
                    &["certificates.k8s.io"],
                    &["signers"],
                    &["kubernetes.io/kube-apiserver-client-kubelet"],
                ),
                named(
                    &["sign"],
                    &["certificates.k8s.io"],
                    &["signers"],
                    &[
                        "kubernetes.io/kube-apiserver-client",
                        "kubernetes.io/kube-apiserver-client-kubelet",
                        "kubernetes.io/kubelet-serving",
                        "kubernetes.io/legacy-unknown",
                    ],
                ),
                rule(
                    &["create"],
                    &["authorization.k8s.io"],
                    &["subjectaccessreviews"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:85
        cluster_role(
            "system:controller:clusterrole-aggregation-controller",
            &[],
            vec![rule(
                &["escalate", "get", "list", "patch", "update", "watch"],
                &["rbac.authorization.k8s.io"],
                &["clusterroles"],
            )],
        ),
        // controller_policy.go:92
        cluster_role(
            "system:controller:cronjob-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "update", "watch"],
                    &["batch"],
                    &["cronjobs"],
                ),
                rule(
                    &[
                        "create", "delete", "get", "list", "patch", "update", "watch",
                    ],
                    &["batch"],
                    &["jobs"],
                ),
                rule(&["update"], &["batch"], &["cronjobs/status"]),
                rule(&["update"], &["batch"], &["cronjobs/finalizers"]),
                rule(&["delete", "list", "watch"], &[""], &["pods"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:103
        cluster_role(
            "system:controller:daemon-set-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "watch"],
                    &["apps", "extensions"],
                    &["daemonsets"],
                ),
                rule(&["update"], &["apps", "extensions"], &["daemonsets/status"]),
                rule(
                    &["update"],
                    &["apps", "extensions"],
                    &["daemonsets/finalizers"],
                ),
                rule(&["list", "watch"], &[""], &["nodes"]),
                rule(
                    &["create", "delete", "list", "patch", "watch"],
                    &[""],
                    &["pods"],
                ),
                rule(&["create"], &[""], &["pods/binding"]),
                rule(
                    &[
                        "create", "delete", "get", "list", "patch", "update", "watch",
                    ],
                    &["apps"],
                    &["controllerrevisions"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:116
        cluster_role(
            "system:controller:deployment-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "update", "watch"],
                    &["apps", "extensions"],
                    &["deployments"],
                ),
                rule(
                    &["update"],
                    &["apps", "extensions"],
                    &["deployments/status"],
                ),
                rule(
                    &["update"],
                    &["apps", "extensions"],
                    &["deployments/finalizers"],
                ),
                rule(
                    &[
                        "create", "delete", "get", "list", "patch", "update", "watch",
                    ],
                    &["apps", "extensions"],
                    &["replicasets"],
                ),
                rule(&["get", "list", "update", "watch"], &[""], &["pods"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:251
        cluster_role(
            "system:controller:device-taint-eviction-controller",
            &[],
            vec![
                rule(&["delete", "get", "list", "watch"], &[""], &["pods"]),
                rule(&["patch", "update"], &[""], &["pods/status"]),
                rule(
                    &["get", "list", "watch"],
                    &["resource.k8s.io"],
                    &["resourceclaims"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["resource.k8s.io"],
                    &["resourceslices"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["resource.k8s.io"],
                    &["deviceclasses"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
                rule(
                    &["patch", "update"],
                    &["resource.k8s.io"],
                    &["devicetaintrules/status"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["resource.k8s.io"],
                    &["devicetaintrules"],
                ),
            ],
        ),
        // controller_policy.go:130
        cluster_role(
            "system:controller:disruption-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "watch"],
                    &["apps", "extensions"],
                    &["deployments"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["apps", "extensions"],
                    &["replicasets"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &[""],
                    &["replicationcontrollers"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["policy"],
                    &["poddisruptionbudgets"],
                ),
                rule(&["get", "list", "watch"], &["apps"], &["statefulsets"]),
                rule(&["update"], &["policy"], &["poddisruptionbudgets/status"]),
                rule(&["patch", "update"], &[""], &["pods/status"]),
                rule(&["get"], &["*"], &["*/scale"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:146
        cluster_role(
            "system:controller:endpoint-controller",
            &[],
            vec![
                rule(&["get", "list", "watch"], &[""], &["pods", "services"]),
                rule(
                    &["create", "delete", "get", "list", "update", "watch"],
                    &[""],
                    &["endpoints"],
                ),
                rule(&["create"], &[""], &["endpoints/restricted"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:156
        cluster_role(
            "system:controller:endpointslice-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "watch"],
                    &[""],
                    &["nodes", "pods", "services"],
                ),
                rule(&["update"], &[""], &["services/finalizers"]),
                rule(
                    &["create", "delete", "get", "list", "update", "watch"],
                    &["discovery.k8s.io"],
                    &["endpointslices"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:168
        cluster_role(
            "system:controller:endpointslicemirroring-controller",
            &[],
            vec![
                rule(&["get", "list", "watch"], &[""], &["endpoints", "services"]),
                rule(&["update"], &[""], &["services/finalizers"]),
                rule(&["update"], &[""], &["endpoints/finalizers"]),
                rule(
                    &["create", "delete", "get", "list", "update", "watch"],
                    &["discovery.k8s.io"],
                    &["endpointslices"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:194
        cluster_role(
            "system:controller:ephemeral-volume-controller",
            &[],
            vec![
                rule(&["get", "list", "watch"], &[""], &["pods"]),
                rule(&["update"], &[""], &["pods/finalizers"]),
                rule(
                    &["create", "get", "list", "watch"],
                    &[""],
                    &["persistentvolumeclaims"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:184
        cluster_role(
            "system:controller:expand-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "patch", "update", "watch"],
                    &[""],
                    &["persistentvolumes"],
                ),
                rule(
                    &["patch", "update"],
                    &[""],
                    &["persistentvolumeclaims/status"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &[""],
                    &["persistentvolumeclaims"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:277
        cluster_role(
            "system:controller:generic-garbage-collector",
            &[],
            vec![
                rule(
                    &["delete", "get", "list", "patch", "update", "watch"],
                    &["*"],
                    &["*"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:285
        cluster_role(
            "system:controller:horizontal-pod-autoscaler",
            &[],
            vec![
                rule(
                    &["get", "list", "watch"],
                    &["autoscaling"],
                    &["horizontalpodautoscalers"],
                ),
                rule(
                    &["update"],
                    &["autoscaling"],
                    &["horizontalpodautoscalers/status"],
                ),
                rule(&["get", "update"], &["*"], &["*/scale"]),
                rule(&["list", "watch"], &[""], &["pods"]),
                rule(&["list", "watch"], &["metrics.k8s.io"], &["pods"]),
                rule(
                    &["get", "list", "watch"],
                    &["custom.metrics.k8s.io"],
                    &["*"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["external.metrics.k8s.io"],
                    &["*"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:311
        cluster_role(
            "system:controller:job-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "patch", "update", "watch"],
                    &["batch"],
                    &["jobs"],
                ),
                rule(&["update"], &["batch"], &["jobs/status"]),
                rule(&["update"], &["batch"], &["jobs/finalizers"]),
                rule(
                    &["create", "delete", "list", "patch", "watch"],
                    &[""],
                    &["pods"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:535
        cluster_role(
            "system:controller:kube-apiserver-serving-clustertrustbundle-publisher",
            &[],
            vec![
                named(
                    &["attest"],
                    &["certificates.k8s.io"],
                    &["signers"],
                    &["kubernetes.io/kube-apiserver-serving"],
                ),
                rule(
                    &["create", "delete", "list", "update", "watch"],
                    &["certificates.k8s.io"],
                    &["clustertrustbundles"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:570
        cluster_role(
            "system:controller:legacy-service-account-token-cleaner",
            &[],
            vec![
                named(
                    &["get"],
                    &[""],
                    &["configmaps"],
                    &["kube-apiserver-legacy-service-account-token-tracking"],
                ),
                rule(&["delete", "patch"], &[""], &["secrets"]),
            ],
        ),
        // controller_policy.go:315
        cluster_role(
            "system:controller:namespace-controller",
            &[],
            vec![
                rule(&["delete", "get", "list", "watch"], &[""], &["namespaces"]),
                rule(
                    &["update"],
                    &[""],
                    &["namespaces/finalize", "namespaces/status"],
                ),
                rule(
                    &["delete", "deletecollection", "get", "list", "watch"],
                    &["*"],
                    &["*"],
                ),
            ],
        ),
        // controller_policy.go:324
        cluster_role(
            "system:controller:node-controller",
            &[],
            vec![
                rule(
                    &["delete", "get", "list", "patch", "update", "watch"],
                    &[""],
                    &["nodes"],
                ),
                rule(&["patch", "update"], &[""], &["nodes/status"]),
                rule(&["patch", "update"], &[""], &["pods/status"]),
                rule(&["delete", "get", "list", "watch"], &[""], &["pods"]),
                rule(
                    &["get", "list", "watch"],
                    &["coordination.k8s.io"],
                    &["leases"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:338
        cluster_role(
            "system:controller:persistent-volume-binder",
            &[],
            vec![
                rule(
                    &["create", "delete", "get", "list", "update", "watch"],
                    &[""],
                    &["persistentvolumes"],
                ),
                rule(&["update"], &[""], &["persistentvolumes/status"]),
                rule(
                    &["get", "list", "update", "watch"],
                    &[""],
                    &["persistentvolumeclaims"],
                ),
                rule(&["update"], &[""], &["persistentvolumeclaims/status"]),
                rule(
                    &["create", "delete", "get", "list", "watch"],
                    &[""],
                    &["pods"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["storage.k8s.io"],
                    &["storageclasses"],
                ),
                rule(&["list", "watch"], &[""], &["nodes"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
                rule(&["watch"], &[""], &["events"]),
            ],
        ),
        // controller_policy.go:355
        cluster_role(
            "system:controller:pod-garbage-collector",
            &[],
            vec![
                rule(&["delete", "list", "watch"], &[""], &["pods"]),
                rule(&["get", "list", "watch"], &[""], &["nodes"]),
                rule(&["patch"], &[""], &["pods/status"]),
            ],
        ),
        // controller_policy.go:474
        cluster_role(
            "system:controller:podcertificaterequestcleaner",
            &[],
            vec![rule(
                &["delete", "get", "list", "watch"],
                &["certificates.k8s.io"],
                &["podcertificaterequests"],
            )],
        ),
        // controller_policy.go:490
        cluster_role(
            "system:controller:pv-protection-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "update", "watch"],
                    &[""],
                    &["persistentvolumes"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:481
        cluster_role(
            "system:controller:pvc-protection-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "update", "watch"],
                    &[""],
                    &["persistentvolumeclaims"],
                ),
                rule(&["update"], &[""], &["persistentvolumeclaims/status"]),
                rule(&["get", "list", "watch"], &[""], &["pods"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:365
        cluster_role(
            "system:controller:replicaset-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "update", "watch"],
                    &["apps", "extensions"],
                    &["replicasets"],
                ),
                rule(
                    &["update"],
                    &["apps", "extensions"],
                    &["replicasets/status"],
                ),
                rule(
                    &["update"],
                    &["apps", "extensions"],
                    &["replicasets/finalizers"],
                ),
                rule(
                    &["create", "delete", "list", "patch", "watch"],
                    &[""],
                    &["pods"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:375
        cluster_role(
            "system:controller:replication-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "update", "watch"],
                    &[""],
                    &["replicationcontrollers"],
                ),
                rule(&["update"], &[""], &["replicationcontrollers/status"]),
                rule(&["update"], &[""], &["replicationcontrollers/finalizers"]),
                rule(
                    &["create", "delete", "list", "patch", "watch"],
                    &[""],
                    &["pods"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:224
        cluster_role(
            "system:controller:resource-claim-controller",
            &[],
            vec![
                rule(&["get", "list", "watch"], &[""], &["pods"]),
                rule(&["update"], &[""], &["pods/finalizers"]),
                rule(
                    &["create", "delete", "get", "list", "watch"],
                    &["resource.k8s.io"],
                    &["resourceclaims"],
                ),
                rule(
                    &["patch", "update"],
                    &["resource.k8s.io"],
                    &["resourceclaims", "resourceclaims/status"],
                ),
                rule(&["patch", "update"], &[""], &["pods/status"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
                rule(
                    &["patch", "update"],
                    &["resource.k8s.io"],
                    &["resourceclaims/binding"],
                ),
            ],
        ),
        // controller_policy.go:386
        cluster_role(
            "system:controller:resourcequota-controller",
            &[],
            vec![
                rule(&["list", "watch"], &["*"], &["*"]),
                rule(&["update"], &[""], &["resourcequotas/status"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:526
        cluster_role(
            "system:controller:root-ca-cert-publisher",
            &[],
            vec![
                rule(&["create", "update"], &[""], &["configmaps"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:395
        cluster_role(
            "system:controller:route-controller",
            &[],
            vec![
                rule(&["list", "watch"], &[""], &["nodes"]),
                rule(&["patch"], &[""], &["nodes/status"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:595
        cluster_role(
            "system:controller:selinux-warning-controller",
            &[],
            vec![
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
                rule(&["get", "list", "watch"], &[""], &["persistentvolumes"]),
                rule(
                    &["get", "list", "watch"],
                    &[""],
                    &["persistentvolumeclaims"],
                ),
                rule(&["get", "list", "watch"], &[""], &["pods"]),
                rule(
                    &["get", "list", "watch"],
                    &["storage.k8s.io"],
                    &["csidrivers"],
                ),
            ],
        ),
        // controller_policy.go:403
        cluster_role(
            "system:controller:service-account-controller",
            &[],
            vec![
                rule(&["create"], &[""], &["serviceaccounts"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:420
        cluster_role(
            "system:controller:service-cidrs-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "patch", "update", "watch"],
                    &["networking.k8s.io"],
                    &["servicecidrs"],
                ),
                rule(
                    &["patch", "update"],
                    &["networking.k8s.io"],
                    &["servicecidrs/finalizers"],
                ),
                rule(
                    &["patch", "update"],
                    &["networking.k8s.io"],
                    &["servicecidrs/status"],
                ),
                rule(
                    &["get", "list", "watch"],
                    &["networking.k8s.io"],
                    &["ipaddresses"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:410
        cluster_role(
            "system:controller:service-controller",
            &[],
            vec![
                rule(&["get", "list", "watch"], &[""], &["services"]),
                rule(&["patch", "update"], &[""], &["services/status"]),
                rule(&["list", "watch"], &[""], &["nodes"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:432
        cluster_role(
            "system:controller:statefulset-controller",
            &[],
            vec![
                rule(&["list", "watch"], &[""], &["pods"]),
                rule(&["get", "list", "watch"], &["apps"], &["statefulsets"]),
                rule(&["update"], &["apps"], &["statefulsets/status"]),
                rule(&["update"], &["apps"], &["statefulsets/finalizers"]),
                rule(
                    &["create", "delete", "get", "patch", "update"],
                    &[""],
                    &["pods"],
                ),
                rule(
                    &[
                        "create", "delete", "get", "list", "patch", "update", "watch",
                    ],
                    &["apps"],
                    &["controllerrevisions"],
                ),
                rule(
                    &["create", "get", "list", "watch"],
                    &[""],
                    &["persistentvolumeclaims"],
                ),
                rule(&["delete", "update"], &[""], &["persistentvolumeclaims"]),
                rule(&["update"], &[""], &["pods/finalizers"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:580
        cluster_role(
            "system:controller:storage-version-migrator-controller",
            &[],
            vec![
                rule(&["list", "patch"], &["*"], &["*"]),
                rule(
                    &["get"],
                    &["apiextensions.k8s.io"],
                    &["customresourcedefinitions"],
                ),
                rule(
                    &["patch"],
                    &["apiextensions.k8s.io"],
                    &["customresourcedefinitions/status"],
                ),
                rule(
                    &["update"],
                    &["storagemigration.k8s.io"],
                    &["storageversionmigrations/status"],
                ),
            ],
        ),
        // controller_policy.go:519
        cluster_role(
            "system:controller:ttl-after-finished-controller",
            &[],
            vec![
                rule(&["delete", "get", "list", "watch"], &["batch"], &["jobs"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:450
        cluster_role(
            "system:controller:ttl-controller",
            &[],
            vec![
                rule(&["list", "patch", "update", "watch"], &[""], &["nodes"]),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:545
        cluster_role(
            "system:controller:validatingadmissionpolicy-status-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "watch"],
                    &["admissionregistration.k8s.io"],
                    &["validatingadmissionpolicies"],
                ),
                rule(
                    &["get", "patch", "update"],
                    &["admissionregistration.k8s.io"],
                    &["validatingadmissionpolicies/status"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
        // controller_policy.go:498
        cluster_role(
            "system:controller:volumeattributesclass-protection-controller",
            &[],
            vec![
                rule(
                    &["get", "list", "watch"],
                    &[""],
                    &["persistentvolumeclaims"],
                ),
                rule(&["get", "list", "watch"], &[""], &["persistentvolumes"]),
                rule(
                    &["get", "list", "update", "watch"],
                    &["storage.k8s.io"],
                    &["volumeattributesclasses"],
                ),
                rule(
                    &["create", "patch", "update"],
                    &["", "events.k8s.io"],
                    &["events"],
                ),
            ],
        ),
    ]
}

/// Upstream `ControllerRoleBindings()`: one `ClusterRoleBinding` per
/// [`controller_roles`] entry, same name, bound to
/// `ServiceAccount kube-system/<name without system:controller:>`
/// (`addControllerRole`, `controller_policy.go:50-51`).
#[must_use]
pub fn controller_role_bindings() -> Vec<ClusterRoleBinding> {
    controller_roles()
        .iter()
        .map(|cr| {
            let name = cr.metadata.name.as_str();
            let sa = name.strip_prefix(CONTROLLER_ROLE_PREFIX).unwrap_or(name);
            cluster_binding(name, vec![service_account("kube-system", sa)])
        })
        .collect()
}
