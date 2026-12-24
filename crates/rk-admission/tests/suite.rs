//! Consolidated integration and property test suite for `rk-admission`.
//!
//! Covers every built-in Phase-1 admission plugin (`NamespaceLifecycle`,
//! `ServiceAccount`, `DefaultTolerationSeconds`, `TaintNodesByCondition`,
//! `Priority`, `LimitRanger`, `NodeRestriction`, `BuiltinDefaulting`),
//! 2-phase chain ordering, HTTP `Status` error fidelity, and `proptest`
//! idempotence / panic-freedom invariants, plus [`policy`]: dynamic
//! admission (ValidatingAdmissionPolicy / MutatingAdmissionPolicy engines,
//! webhook configuration validation and the AdmissionReview codec), and
//! [`psa_quota`]: `PodSecurity` fixtures per upstream check and the
//! `ResourceQuota` evaluator, [`state_needs`]: soundness of the declared
//! per-phase prefetch needs, and [`core_v138`] and [`quota_v138`]: what
//! v1.38 changed in the plugins for core objects.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]

#[path = "suite/cert_and_ingress.rs"]
mod cert_and_ingress;
#[path = "suite/core_v138.rs"]
mod core_v138;
#[path = "suite/policy.rs"]
mod policy;
#[path = "suite/psa_quota.rs"]
mod psa_quota;
#[path = "suite/quota_v138.rs"]
mod quota_v138;
#[path = "suite/security_mutants.rs"]
mod security_mutants;
#[path = "suite/state_needs.rs"]
mod state_needs;

use std::collections::BTreeMap;

use proptest::prelude::*;
use rk_admission::plugins::{
    MIRROR_POD_ANNOTATION_KEY,
    default_toleration_seconds::{
        DEFAULT_TOLERATION_SECONDS, TAINT_EFFECT_NO_EXECUTE, TAINT_NODE_NOT_READY,
        TAINT_NODE_UNREACHABLE, TOLERATION_OP_EXISTS,
    },
    limit_ranger::{LIMIT_RANGER_ANNOTATION, LIMIT_TYPE_CONTAINER, LIMIT_TYPE_POD, LIMIT_TYPE_PVC},
    namespace_lifecycle::IMMORTAL_NAMESPACES,
    node_restriction::{NAMESPACE_NODE_LEASE, is_forbidden_node_label},
    priority::DEFAULT_PREEMPTION_POLICY,
    service_account::{
        DEFAULT_SERVICE_ACCOUNT_NAME, DEFAULT_TOKEN_EXPIRATION_SECONDS,
        KUBE_API_ACCESS_VOLUME_PREFIX, PROJECTED_VOLUME_DEFAULT_MODE, ROOT_CA_CONFIG_MAP_NAME,
        ROOT_CA_KEY, SERVICE_ACCOUNT_TOKEN_MOUNT_PATH,
    },
    taint_nodes_by_condition::TAINT_EFFECT_NO_SCHEDULE,
};
use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionConfig, AdmissionErrorKind, AdmissionObject,
    AdmissionOperation, BuiltinPlugin, ENFORCE_MOUNTABLE_SECRETS_ANNOTATION, FakeClusterState,
    NamespaceState, PriorityClass, PriorityClassInfo, SYSTEM_CLUSTER_CRITICAL_CLASS,
    SYSTEM_CLUSTER_CRITICAL_PRIORITY, ServiceAccountInfo,
};
use rk_api_apps::{DaemonSet, Deployment, ReplicaSet};
use rk_api_authentication::{BoundObjectReference, TokenRequest, TokenRequestSpec};
use rk_api_coordination::Lease;
use rk_api_core::{
    Binding, CSIVolumeSource, ConfigMap, ConfigMapVolumeSource, Container, EmptyDirVolumeSource,
    EnvFromSource, EnvVar, EnvVarSource, EphemeralContainer, EphemeralContainerCommon, LimitRange,
    LimitRangeItem, LimitRangeSpec, LocalObjectReference, Namespace, Node, NodeConfigSource,
    ObjectReference, PersistentVolumeClaim, PersistentVolumeClaimSpec,
    PersistentVolumeClaimVolumeSource, Pod, PodResourceClaimStatus, PodSpec, ProjectedVolumeSource,
    ResourceRequirements, Secret, SecretEnvSource, SecretKeySelector, SecretVolumeSource, Service,
    ServiceAccount, ServiceAccountTokenProjection, Taint, Toleration, Volume, VolumeMount,
    VolumeProjection, VolumeResourceRequirements, VolumeSource,
};
use rk_api_meta::{ObjectMeta, OwnerReference, Quantity, Time, status::reason};
use rk_api_policy::Eviction;
use rk_client_api::{GROUP_SYSTEM_NODES, GroupVersionResource, Identity, Subresource};

fn qty(s: &str) -> Quantity {
    Quantity::parse(s).expect("valid quantity")
}

fn res_map(pairs: &[(&str, &str)]) -> BTreeMap<String, Quantity> {
    pairs.iter().map(|&(k, v)| (k.to_owned(), qty(v))).collect()
}

fn make_pod(ns: &str, name: &str, containers: Vec<Container>) -> Pod {
    Pod {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(containers),
            ..PodSpec::default()
        },
        ..Pod::default()
    }
}

fn simple_container(name: &str, image: &str) -> Container {
    Container {
        name: name.to_owned(),
        image: image.to_owned(),
        ..Container::default()
    }
}

fn make_node(name: &str, labels: &[(&str, &str)]) -> Node {
    let label_map: BTreeMap<String, String> = labels
        .iter()
        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Node {
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: if label_map.is_empty() {
                None
            } else {
                Some(label_map)
            },
            ..ObjectMeta::default()
        },
        ..Node::default()
    }
}

// ============================================================================
// 1. NamespaceLifecycle
// ============================================================================

#[test]
fn namespace_lifecycle_rejects_missing_namespace_with_404() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let attrs = AdmissionAttributes::for_pod(
        "does-not-exist",
        "web-0",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut obj = AdmissionObject::pod(make_pod(
        "does-not-exist",
        "web-0",
        vec![simple_container("app", "nginx:1.27")],
    ));

    let err = chain
        .admit(&attrs, &mut obj, None, &state)
        .expect_err("create in missing namespace must fail");
    assert!(err.is_not_found());
    assert_eq!(err.plugin(), BuiltinPlugin::NamespaceLifecycle.as_str());
    let status = err.to_status();
    assert_eq!(status.code, 404);
    assert_eq!(status.reason, reason::NOT_FOUND);
    assert!(status.message.contains("does-not-exist"));
}

#[test]
fn namespace_lifecycle_rejects_create_in_terminating_namespace_but_allows_update_and_delete() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_namespace("draining", NamespaceState::Terminating);
    state.add_service_account("draining", "default", ServiceAccountInfo::new("sa-drain"));

    // Create in Terminating namespace -> 403 Forbidden.
    let create_attrs = AdmissionAttributes::for_pod(
        "draining",
        "web-0",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut pod_obj = AdmissionObject::pod(make_pod(
        "draining",
        "web-0",
        vec![simple_container("app", "nginx:1.27")],
    ));
    let err = chain
        .admit(&create_attrs, &mut pod_obj, None, &state)
        .expect_err("create in terminating namespace must be forbidden");
    assert!(err.is_forbidden());
    assert_eq!(err.plugin(), BuiltinPlugin::NamespaceLifecycle.as_str());
    let status = err.to_status();
    assert_eq!(status.code, 403);
    assert_eq!(status.reason, reason::FORBIDDEN);
    assert!(status.message.contains(
        "unable to create new content in namespace draining because it is being terminated"
    ));
    let causes = &status.details.expect("status details").causes;
    assert_eq!(causes.len(), 1);
    assert_eq!(
        causes.first().expect("cause").reason,
        "NamespaceTerminating"
    );

    // Non-Pod namespaced resource (ConfigMap) also rejected on Create in Terminating ns.
    let cm_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("configmaps"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("draining")
    .with_name("cfg");
    let mut cm_obj = AdmissionObject::config_map(ConfigMap {
        metadata: ObjectMeta {
            namespace: "draining".to_owned(),
            name: "cfg".to_owned(),
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    });
    let cm_err = chain
        .admit(&cm_attrs, &mut cm_obj, None, &state)
        .expect_err("configmap create in terminating ns must fail");
    assert!(cm_err.is_forbidden());

    // Update in Terminating namespace -> ALLOWED (e.g. finalizer removal).
    let update_attrs = AdmissionAttributes::for_pod(
        "draining",
        "web-0",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    let old_pod_obj = pod_obj.clone();
    chain
        .admit(&update_attrs, &mut pod_obj, Some(&old_pod_obj), &state)
        .expect("update in terminating namespace must be allowed");

    // Delete in Terminating namespace -> ALLOWED.
    let delete_attrs = AdmissionAttributes::for_pod(
        "draining",
        "web-0",
        AdmissionOperation::Delete,
        Identity::apiserver(),
    );
    chain
        .admit(&delete_attrs, &mut pod_obj, None, &state)
        .expect("delete in terminating namespace must be allowed");
}

#[test]
fn namespace_lifecycle_protects_three_upstream_immortal_system_namespaces() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_namespace("custom-ns", NamespaceState::Active);

    assert_eq!(
        IMMORTAL_NAMESPACES,
        ["default", "kube-system", "kube-public"]
    );

    for ns in IMMORTAL_NAMESPACES {
        let attrs = AdmissionAttributes::for_namespace(
            ns,
            AdmissionOperation::Delete,
            Identity::apiserver(),
        );
        let mut obj = AdmissionObject::namespace(Namespace {
            metadata: ObjectMeta {
                name: ns.to_owned(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        });
        let err = chain
            .admit(&attrs, &mut obj, None, &state)
            .expect_err("deleting immortal namespace must be forbidden");
        assert!(err.is_forbidden(), "expected 403 for {ns}");
        assert_eq!(err.status_code(), 403);
        assert!(err.message().contains("may not be deleted"));
    }

    // Deleting a non-immortal namespace (including kube-node-lease) is allowed.
    for deletable in ["custom-ns", "kube-node-lease"] {
        let attrs = AdmissionAttributes::for_namespace(
            deletable,
            AdmissionOperation::Delete,
            Identity::apiserver(),
        );
        let mut ns_obj = AdmissionObject::namespace(Namespace {
            metadata: ObjectMeta {
                name: deletable.to_owned(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        });
        chain
            .admit(&attrs, &mut ns_obj, None, &state)
            .expect("deleting non-immortal namespace must be allowed");
    }
}

#[test]
fn namespace_lifecycle_exempts_lsar_before_lookup_and_rejects_update_in_missing_ns() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_namespace("dying", NamespaceState::Terminating);

    // LSAR in a missing namespace must NOT leak existence via 404.
    let lsar_missing_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("authorization.k8s.io", "v1", "localsubjectaccessreviews"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("secret-nonexistent-ns");
    let mut lsar_obj = AdmissionObject::other(ObjectMeta {
        namespace: "secret-nonexistent-ns".to_owned(),
        ..ObjectMeta::default()
    });
    chain
        .admit(&lsar_missing_attrs, &mut lsar_obj, None, &state)
        .expect("LSAR in missing namespace must be allowed");

    // LSAR in a terminating namespace must also be allowed.
    let lsar_term_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("authorization.k8s.io", "v1", "localsubjectaccessreviews"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("dying");
    let mut lsar_term_obj = AdmissionObject::other(ObjectMeta {
        namespace: "dying".to_owned(),
        ..ObjectMeta::default()
    });
    chain
        .admit(&lsar_term_attrs, &mut lsar_term_obj, None, &state)
        .expect("LSAR in terminating namespace must be allowed");

    // Update in a missing namespace is rejected with 404 NotFound (upstream lifecycle/admission_test.go:151).
    let update_missing = AdmissionAttributes::for_pod(
        "vanished-ns",
        "p1",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    let mut pod = AdmissionObject::pod(make_pod(
        "vanished-ns",
        "p1",
        vec![simple_container("c", "img:1")],
    ));
    let err = chain
        .admit(&update_missing, &mut pod, None, &state)
        .expect_err("update in missing namespace must return 404");
    assert!(err.is_not_found());
    assert_eq!(err.plugin(), BuiltinPlugin::NamespaceLifecycle.as_str());
}

// ============================================================================
// 2. ServiceAccount
// ============================================================================

#[test]
fn service_account_injects_exact_upstream_projected_token_volume_and_mounts() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_service_account(
        "default",
        "default",
        ServiceAccountInfo::new("uid-sa-default").with_image_pull_secrets([
            "existing-reg",
            "corp-reg",
            "backup-reg",
        ]),
    );

    let mut pod = make_pod(
        "default",
        "api-0",
        vec![
            simple_container("app", "myrepo/app:v1"),
            simple_container("sidecar", "envoy:v1"),
        ],
    );
    pod.spec
        .init_containers
        .push(simple_container("init", "busybox:1.36"));
    pod.spec.ephemeral_containers.push(EphemeralContainer {
        ephemeral_container_common: EphemeralContainerCommon {
            name: "debug".to_owned(),
            image: "alpine:3.20".to_owned(),
            ..EphemeralContainerCommon::default()
        },
        target_container_name: "app".to_owned(),
    });
    let attrs = AdmissionAttributes::for_pod(
        "default",
        "api-0",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut obj = AdmissionObject::pod(pod);
    chain
        .admit(&attrs, &mut obj, None, &state)
        .expect("admit pod");

    let mutated = obj.as_pod().expect("pod");
    assert_eq!(
        mutated.spec.service_account_name,
        DEFAULT_SERVICE_ACCOUNT_NAME
    );
    assert_eq!(mutated.spec.service_account, DEFAULT_SERVICE_ACCOUNT_NAME);

    // imagePullSecrets copied from SA when Pod had none.
    let pull_names: Vec<&str> = mutated
        .spec
        .image_pull_secrets
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(pull_names, vec!["existing-reg", "corp-reg", "backup-reg"]);

    // Exact upstream projected volume shape.
    assert_eq!(mutated.spec.volumes.len(), 1);
    let vol = mutated.spec.volumes.first().expect("injected volume");
    assert!(
        vol.name.starts_with(KUBE_API_ACCESS_VOLUME_PREFIX),
        "unexpected volume name: {}",
        vol.name
    );
    assert_eq!(vol.name.len(), KUBE_API_ACCESS_VOLUME_PREFIX.len() + 5);

    let proj = vol
        .volume_source
        .projected
        .as_deref()
        .expect("projected volume source");
    assert_eq!(proj.default_mode, Some(PROJECTED_VOLUME_DEFAULT_MODE));
    assert_eq!(proj.default_mode, Some(420));

    let sources = proj.sources.as_ref().expect("projection sources");
    assert_eq!(sources.len(), 3);

    // Source 0: ServiceAccountTokenProjection (path="token", expirationSeconds=3607).
    let tok = sources
        .first()
        .and_then(|s| s.service_account_token.as_deref())
        .expect("serviceAccountToken projection");
    assert_eq!(tok.path, "token");
    assert_eq!(
        tok.expiration_seconds,
        Some(DEFAULT_TOKEN_EXPIRATION_SECONDS)
    );
    assert_eq!(tok.expiration_seconds, Some(3607));

    // Source 1: ConfigMap kube-root-ca.crt -> ca.crt.
    let cm = sources
        .get(1)
        .and_then(|s| s.config_map.as_deref())
        .expect("configMap projection");
    assert_eq!(cm.local_object_reference.name, ROOT_CA_CONFIG_MAP_NAME);
    assert_eq!(cm.items.len(), 1);
    let ca_item = cm.items.first().expect("ca.crt item");
    assert_eq!(ca_item.key, ROOT_CA_KEY);
    assert_eq!(ca_item.path, ROOT_CA_KEY);

    // Source 2: DownwardAPI metadata.namespace -> namespace.
    let dapi = sources
        .get(2)
        .and_then(|s| s.downward_api.as_deref())
        .expect("downwardAPI projection");
    assert_eq!(dapi.items.len(), 1);
    let ns_item = dapi.items.first().expect("namespace item");
    assert_eq!(ns_item.path, "namespace");
    let field_ref = ns_item.field_ref.as_deref().expect("fieldRef");
    assert_eq!(field_ref.api_version, "v1");
    assert_eq!(field_ref.field_path, "metadata.namespace");

    // Mounted read-only in every container, initContainer, and ephemeralContainer.
    for c in mutated.spec.containers.iter().flatten() {
        let m = c
            .volume_mounts
            .iter()
            .find(|m| m.mount_path == SERVICE_ACCOUNT_TOKEN_MOUNT_PATH)
            .expect("container token mount");
        assert_eq!(m.name, vol.name);
        assert!(m.read_only);
    }
    for c in &mutated.spec.init_containers {
        let m = c
            .volume_mounts
            .iter()
            .find(|m| m.mount_path == SERVICE_ACCOUNT_TOKEN_MOUNT_PATH)
            .expect("initContainer token mount");
        assert_eq!(m.name, vol.name);
        assert!(m.read_only);
    }
    for c in &mutated.spec.ephemeral_containers {
        let m = c
            .ephemeral_container_common
            .volume_mounts
            .iter()
            .find(|m| m.mount_path == SERVICE_ACCOUNT_TOKEN_MOUNT_PATH)
            .expect("ephemeralContainer token mount");
        assert_eq!(m.name, vol.name);
        assert!(m.read_only);
    }

    // Strict idempotence: running admit_mutate again leaves Pod identical.
    let snapshot = obj.clone();
    chain
        .admit_mutate(&attrs, &mut obj, None, &state)
        .expect("second mutate");
    assert_eq!(obj, snapshot);
}

#[test]
fn service_account_automount_precedence_missing_sa_and_premounted_idempotence() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_service_account(
        "default",
        "no-mount-sa",
        ServiceAccountInfo::new("uid-1").with_automount(false),
    );
    state.add_service_account(
        "default",
        "yes-mount-sa",
        ServiceAccountInfo::new("uid-2").with_automount(true),
    );

    let attrs = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );

    // 1. Pod automount=None + SA automount=false -> NO volume mounted.
    let mut p1 = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    p1.spec.service_account_name = "no-mount-sa".to_owned();
    let mut o1 = AdmissionObject::pod(p1);
    chain
        .admit(&attrs, &mut o1, None, &state)
        .expect("admit p1");
    assert!(o1.as_pod().expect("pod").spec.volumes.is_empty());

    // 2. Pod automount=Some(true) overrides SA automount=false -> volume IS mounted.
    let mut p2 = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    p2.spec.service_account_name = "no-mount-sa".to_owned();
    p2.spec.automount_service_account_token = Some(true);
    let mut o2 = AdmissionObject::pod(p2);
    chain
        .admit(&attrs, &mut o2, None, &state)
        .expect("admit p2");
    assert_eq!(o2.as_pod().expect("pod").spec.volumes.len(), 1);

    // 3. Pod automount=Some(false) overrides SA automount=true -> NO volume mounted.
    let mut p3 = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    p3.spec.service_account_name = "yes-mount-sa".to_owned();
    p3.spec.automount_service_account_token = Some(false);
    let mut o3 = AdmissionObject::pod(p3);
    chain
        .admit(&attrs, &mut o3, None, &state)
        .expect("admit p3");
    assert!(o3.as_pod().expect("pod").spec.volumes.is_empty());

    // 4. Missing SA -> 403 Forbidden.
    let mut p4 = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    p4.spec.service_account_name = "ghost-sa".to_owned();
    let mut o4 = AdmissionObject::pod(p4);
    let err = chain
        .admit(&attrs, &mut o4, None, &state)
        .expect_err("missing SA must be rejected");
    assert!(err.is_forbidden());
    assert_eq!(err.plugin(), BuiltinPlugin::ServiceAccount.as_str());
    assert!(err.message().contains("ghost-sa"));

    // 5. Container already mounts `/var/run/secrets/kubernetes.io/serviceaccount` -> no double mount.
    let mut c = simple_container("c", "img:1");
    c.volume_mounts.push(VolumeMount {
        name: "custom-sa".to_owned(),
        read_only: true,
        mount_path: SERVICE_ACCOUNT_TOKEN_MOUNT_PATH.to_owned(),
        ..VolumeMount::default()
    });
    let mut p5 = make_pod("default", "p", vec![c]);
    p5.spec.volumes.push(Volume {
        name: "custom-sa".to_owned(),
        ..Volume::default()
    });
    let mut o5 = AdmissionObject::pod(p5);
    chain
        .admit(&attrs, &mut o5, None, &state)
        .expect("admit p5");
    let pod5 = o5.as_pod().expect("pod");
    assert_eq!(pod5.spec.volumes.len(), 1);
    assert_eq!(
        pod5.spec
            .containers
            .as_ref()
            .expect("containers")
            .first()
            .expect("c")
            .volume_mounts
            .len(),
        1
    );
}

// ============================================================================
// 3. DefaultTolerationSeconds
// ============================================================================

#[test]
fn default_toleration_seconds_injects_and_respects_existing_and_wildcard() {
    let chain = AdmissionChain::with_config(
        AdmissionConfig::all().with_default_toleration_seconds(300, 300),
    );
    let state = FakeClusterState::with_defaults();
    let attrs = AdmissionAttributes::for_pod(
        "default",
        "t",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );

    // 1. Bare pod gets both 300s tolerations.
    let mut o1 = AdmissionObject::pod(make_pod(
        "default",
        "t",
        vec![simple_container("c", "img:1")],
    ));
    chain.admit(&attrs, &mut o1, None, &state).expect("admit");
    let tols = &o1.as_pod().expect("pod").spec.tolerations;
    assert_eq!(tols.len(), 2);
    assert!(tols.iter().any(|t| {
        t.key == TAINT_NODE_NOT_READY
            && t.operator == TOLERATION_OP_EXISTS
            && t.effect == TAINT_EFFECT_NO_EXECUTE
            && t.toleration_seconds == Some(DEFAULT_TOLERATION_SECONDS)
    }));
    assert!(tols.iter().any(|t| {
        t.key == TAINT_NODE_UNREACHABLE
            && t.operator == TOLERATION_OP_EXISTS
            && t.effect == TAINT_EFFECT_NO_EXECUTE
            && t.toleration_seconds == Some(DEFAULT_TOLERATION_SECONDS)
    }));

    // 2. Existing custom not-ready toleration (60s) is preserved; only unreachable is added.
    let mut p2 = make_pod("default", "t", vec![simple_container("c", "img:1")]);
    p2.spec.tolerations.push(Toleration {
        key: TAINT_NODE_NOT_READY.to_owned(),
        operator: TOLERATION_OP_EXISTS.to_owned(),
        value: String::new(),
        effect: TAINT_EFFECT_NO_EXECUTE.to_owned(),
        toleration_seconds: Some(60),
    });
    let mut o2 = AdmissionObject::pod(p2);
    chain
        .admit(&attrs, &mut o2, None, &state)
        .expect("admit p2");
    let tols2 = &o2.as_pod().expect("pod").spec.tolerations;
    assert_eq!(tols2.len(), 2);
    assert_eq!(
        tols2
            .iter()
            .find(|t| t.key == TAINT_NODE_NOT_READY)
            .and_then(|t| t.toleration_seconds),
        Some(60)
    );
    assert_eq!(
        tols2
            .iter()
            .find(|t| t.key == TAINT_NODE_UNREACHABLE)
            .and_then(|t| t.toleration_seconds),
        Some(300)
    );

    // 3. Wildcard `operator: Exists` with empty key & empty effect covers BOTH.
    let mut p3 = make_pod("default", "t", vec![simple_container("c", "img:1")]);
    p3.spec.tolerations.push(Toleration {
        key: String::new(),
        operator: TOLERATION_OP_EXISTS.to_owned(),
        value: String::new(),
        effect: String::new(),
        toleration_seconds: None,
    });
    let mut o3 = AdmissionObject::pod(p3);
    chain
        .admit(&attrs, &mut o3, None, &state)
        .expect("admit p3");
    assert_eq!(o3.as_pod().expect("pod").spec.tolerations.len(), 1);

    // 4. `NoSchedule` toleration does NOT satisfy `NoExecute`, so both defaults are still added.
    let mut p4 = make_pod("default", "t", vec![simple_container("c", "img:1")]);
    p4.spec.tolerations.push(Toleration {
        key: String::new(),
        operator: TOLERATION_OP_EXISTS.to_owned(),
        value: String::new(),
        effect: TAINT_EFFECT_NO_SCHEDULE.to_owned(),
        toleration_seconds: None,
    });
    let mut o4 = AdmissionObject::pod(p4);
    chain
        .admit(&attrs, &mut o4, None, &state)
        .expect("admit p4");
    assert_eq!(o4.as_pod().expect("pod").spec.tolerations.len(), 3);
}

// ============================================================================
// 4. TaintNodesByCondition
// ============================================================================

#[test]
fn taint_nodes_by_condition_adds_not_ready_taint_idempotently() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let attrs = AdmissionAttributes::for_node(
        "worker-1",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut obj = AdmissionObject::node(make_node("worker-1", &[]));

    chain
        .admit(&attrs, &mut obj, None, &state)
        .expect("admit node");
    let node = obj.as_node().expect("node");
    assert_eq!(node.spec.taints.len(), 1);
    let taint = node.spec.taints.first().expect("taint");
    assert_eq!(taint.key, TAINT_NODE_NOT_READY);
    assert_eq!(taint.effect, TAINT_EFFECT_NO_SCHEDULE);

    // Re-running mutate does not duplicate the taint.
    let snap = obj.clone();
    chain
        .admit_mutate(&attrs, &mut obj, None, &state)
        .expect("idempotent node mutate");
    assert_eq!(obj, snap);
}

/// `StorageObjectInUseProtection`: protection finalizers on PVC / PV / VAC
/// Create only (idempotent), enabled by default in `AdmissionConfig::all`.
#[test]
fn storage_object_in_use_protection_adds_finalizers_on_create_only() {
    use rk_admission::plugins::storage_object_in_use_protection::{
        PLUGIN_NAME, PV_PROTECTION_FINALIZER, PVC_PROTECTION_FINALIZER, VAC_PROTECTION_FINALIZER,
        finalizer_for,
    };
    assert_eq!(
        BuiltinPlugin::StorageObjectInUseProtection.as_str(),
        PLUGIN_NAME
    );
    assert!(AdmissionConfig::all().is_enabled(BuiltinPlugin::StorageObjectInUseProtection));
    assert!(AdmissionConfig::all().is_enabled(BuiltinPlugin::NodeRestriction));
    let cfg =
        AdmissionConfig::all().with_plugin(BuiltinPlugin::StorageObjectInUseProtection, false);
    assert!(!cfg.is_enabled(BuiltinPlugin::StorageObjectInUseProtection));
    assert!(cfg.is_enabled(BuiltinPlugin::DefaultTolerationSeconds));
    assert_eq!(finalizer_for("storage.k8s.io", "persistentvolumes"), None);
    assert_eq!(
        finalizer_for("storage.k8s.io", "volumeattributesclasses"),
        Some(VAC_PROTECTION_FINALIZER)
    );

    let chain = AdmissionChain::with_config(AdmissionConfig::only(
        BuiltinPlugin::StorageObjectInUseProtection,
    ));
    let state = FakeClusterState::with_defaults();
    let pvc_attrs = |op| {
        AdmissionAttributes::new(
            GroupVersionResource::core_v1("persistentvolumeclaims"),
            op,
            Identity::apiserver(),
        )
        .with_namespace("default")
        .with_name("data")
    };
    let mut claim = PersistentVolumeClaim::default();
    claim.metadata.namespace = "default".to_owned();
    claim.metadata.name = "data".to_owned();
    claim.metadata.finalizers = vec!["example.com/keep".to_owned()];
    let mut obj = AdmissionObject::persistent_volume_claim(claim.clone());
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Create),
            &mut obj,
            None,
            &state,
        )
        .expect("admit pvc");
    assert_eq!(
        obj.metadata().finalizers,
        vec![
            "example.com/keep".to_owned(),
            PVC_PROTECTION_FINALIZER.to_owned()
        ]
    );
    let snap = obj.clone();
    chain
        .admit_mutate(
            &pvc_attrs(AdmissionOperation::Create),
            &mut obj,
            None,
            &state,
        )
        .expect("idempotent");
    assert_eq!(obj, snap, "never duplicated");

    // Update (e.g. the protection controller removing it) is untouched.
    let mut upd = AdmissionObject::persistent_volume_claim(claim.clone());
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Update),
            &mut upd,
            None,
            &state,
        )
        .expect("update");
    assert_eq!(
        upd.metadata().finalizers,
        vec!["example.com/keep".to_owned()]
    );
    // So is a status subresource create-shaped request.
    let mut st = AdmissionObject::persistent_volume_claim(claim);
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Create).with_subresource(Subresource::Status),
            &mut st,
            None,
            &state,
        )
        .expect("status");
    assert_eq!(
        st.metadata().finalizers,
        vec!["example.com/keep".to_owned()]
    );

    // PersistentVolumes travel as metadata-only objects.
    let pv_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("persistentvolumes"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_name("vol");
    let mut pv = AdmissionObject::other(ObjectMeta {
        name: "vol".to_owned(),
        ..ObjectMeta::default()
    });
    chain
        .admit(&pv_attrs, &mut pv, None, &state)
        .expect("admit pv");
    assert_eq!(
        pv.metadata().finalizers,
        vec![PV_PROTECTION_FINALIZER.to_owned()]
    );

    // VolumeAttributesClass gets `kubernetes.io/vac-protection`.
    let vac_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("storage.k8s.io", "v1", "volumeattributesclasses"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_name("gold");
    let mut vac = AdmissionObject::other(ObjectMeta {
        name: "gold".to_owned(),
        ..ObjectMeta::default()
    });
    chain
        .admit(&vac_attrs, &mut vac, None, &state)
        .expect("admit vac");
    assert_eq!(
        vac.metadata().finalizers,
        vec![VAC_PROTECTION_FINALIZER.to_owned()]
    );

    // Other kinds are untouched; disabling the plugin skips finalizer injection.
    let mut node = AdmissionObject::node(make_node("n", &[]));
    chain
        .admit(
            &AdmissionAttributes::for_node("n", AdmissionOperation::Create, Identity::apiserver()),
            &mut node,
            None,
            &state,
        )
        .expect("node");
    assert!(node.metadata().finalizers.is_empty());
    let mut off = AdmissionObject::other(ObjectMeta {
        name: "vol".to_owned(),
        ..ObjectMeta::default()
    });
    AdmissionChain::with_config(
        AdmissionConfig::all().with_plugin(BuiltinPlugin::StorageObjectInUseProtection, false),
    )
    .admit_mutate(&pv_attrs, &mut off, None, &state)
    .expect("disabled chain");
    assert!(off.metadata().finalizers.is_empty());
}

/// `DefaultStorageClass`: assigns the cluster default StorageClass to a PVC
/// omitting `spec.storageClassName` (`None`) on Create, while preserving
/// explicit `Some("")` opt-out, explicit class names, beta annotations, and
/// `Update`.
#[test]
fn default_storage_class_resolves_omitted_and_preserves_empty_opt_out() {
    use rk_admission::plugins::default_storage_class::PLUGIN_NAME;
    assert_eq!(BuiltinPlugin::DefaultStorageClass.as_str(), PLUGIN_NAME);
    assert!(AdmissionConfig::all().is_enabled(BuiltinPlugin::DefaultStorageClass));

    let chain =
        AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::DefaultStorageClass));
    let mut state = FakeClusterState::with_defaults();
    state.add_storage_class(rk_admission::StorageClassInfo::new("standard").with_default(true));

    let pvc_attrs = |op| {
        AdmissionAttributes::new(
            GroupVersionResource::core_v1("persistentvolumeclaims"),
            op,
            Identity::apiserver(),
        )
        .with_namespace("default")
        .with_name("c")
    };

    // Omitted storageClassName (None) acquires default class on Create.
    let mut omitted = AdmissionObject::persistent_volume_claim(PersistentVolumeClaim::default());
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Create),
            &mut omitted,
            None,
            &state,
        )
        .expect("admit omitted");
    assert_eq!(
        omitted.as_pvc().unwrap().spec.storage_class_name.as_deref(),
        Some("standard")
    );

    // Explicit Some("") opt-out MUST NOT be overwritten.
    let mut opt_out_pvc = PersistentVolumeClaim::default();
    opt_out_pvc.spec.storage_class_name = Some(String::new());
    let mut opt_out = AdmissionObject::persistent_volume_claim(opt_out_pvc);
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Create),
            &mut opt_out,
            None,
            &state,
        )
        .expect("admit opt-out");
    assert_eq!(
        opt_out.as_pvc().unwrap().spec.storage_class_name.as_deref(),
        Some("")
    );

    // Explicit class name is untouched.
    let mut explicit_pvc = PersistentVolumeClaim::default();
    explicit_pvc.spec.storage_class_name = Some("fast".to_owned());
    let mut explicit = AdmissionObject::persistent_volume_claim(explicit_pvc);
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Create),
            &mut explicit,
            None,
            &state,
        )
        .expect("admit explicit");
    assert_eq!(
        explicit
            .as_pvc()
            .unwrap()
            .spec
            .storage_class_name
            .as_deref(),
        Some("fast")
    );

    // Beta annotation suppresses default assignment (even when empty).
    let mut beta_pvc = PersistentVolumeClaim::default();
    beta_pvc.metadata.annotations = Some(BTreeMap::from([(
        "volume.beta.kubernetes.io/storage-class".to_owned(),
        String::new(),
    )]));
    let mut beta = AdmissionObject::persistent_volume_claim(beta_pvc);
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Create),
            &mut beta,
            None,
            &state,
        )
        .expect("admit beta");
    assert_eq!(beta.as_pvc().unwrap().spec.storage_class_name, None);

    // Update leaves None untouched.
    let mut upd = AdmissionObject::persistent_volume_claim(PersistentVolumeClaim::default());
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Update),
            &mut upd,
            None,
            &state,
        )
        .expect("admit update");
    assert_eq!(upd.as_pvc().unwrap().spec.storage_class_name, None);

    // No default class configured -> remains None.
    let empty_state = FakeClusterState::with_defaults();
    let mut no_default = AdmissionObject::persistent_volume_claim(PersistentVolumeClaim::default());
    chain
        .admit(
            &pvc_attrs(AdmissionOperation::Create),
            &mut no_default,
            None,
            &empty_state,
        )
        .expect("admit no default");
    assert_eq!(no_default.as_pvc().unwrap().spec.storage_class_name, None);
}

// ============================================================================
// 5. Priority
// ============================================================================

#[test]
fn priority_resolves_explicit_and_default_classes_and_rejects_unknown_or_mismatch() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_priority_class(
        PriorityClassInfo::new("low-default", -100)
            .with_global_default(true)
            .with_preemption_policy("Never"),
    );
    state.add_priority_class(
        PriorityClassInfo::new("high-priority", 10_000)
            .with_preemption_policy("PreemptLowerPriority"),
    );

    let attrs = AdmissionAttributes::for_pod(
        "default",
        "prio",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );

    // 1. Empty priorityClassName -> resolves to cluster global default.
    let mut o1 = AdmissionObject::pod(make_pod(
        "default",
        "prio",
        vec![simple_container("c", "img:1")],
    ));
    chain
        .admit(&attrs, &mut o1, None, &state)
        .expect("default class");
    let p1 = o1.as_pod().expect("pod");
    assert_eq!(p1.spec.priority_class_name, "low-default");
    assert_eq!(p1.spec.priority, Some(-100));
    assert_eq!(p1.spec.preemption_policy.as_deref(), Some("Never"));

    // 2. Explicit class resolves value and preemption policy.
    let mut pod2 = make_pod("default", "prio", vec![simple_container("c", "img:1")]);
    pod2.spec.priority_class_name = SYSTEM_CLUSTER_CRITICAL_CLASS.to_owned();
    let mut o2 = AdmissionObject::pod(pod2);
    chain
        .admit(&attrs, &mut o2, None, &state)
        .expect("critical class");
    let p2 = o2.as_pod().expect("pod");
    assert_eq!(p2.spec.priority, Some(SYSTEM_CLUSTER_CRITICAL_PRIORITY));
    assert_eq!(
        p2.spec.preemption_policy.as_deref(),
        Some("PreemptLowerPriority")
    );

    // 3. Unknown class -> 403 Forbidden.
    let mut pod3 = make_pod("default", "prio", vec![simple_container("c", "img:1")]);
    pod3.spec.priority_class_name = "no-such-class".to_owned();
    let mut o3 = AdmissionObject::pod(pod3);
    let err3 = chain
        .admit(&attrs, &mut o3, None, &state)
        .expect_err("unknown class must fail");
    assert!(err3.is_forbidden());
    assert_eq!(err3.plugin(), BuiltinPlugin::Priority.as_str());

    // 4. Mismatched explicit priority -> 403 Forbidden.
    let mut pod4 = make_pod("default", "prio", vec![simple_container("c", "img:1")]);
    pod4.spec.priority_class_name = "high-priority".to_owned();
    pod4.spec.priority = Some(42);
    let mut o4 = AdmissionObject::pod(pod4);
    let err4 = chain
        .admit(&attrs, &mut o4, None, &state)
        .expect_err("mismatched priority must fail");
    assert!(err4.is_forbidden());
    assert_eq!(err4.plugin(), BuiltinPlugin::Priority.as_str());
    assert!(err4.message().contains("42"));
    assert!(err4.message().contains("10000"));

    // 5. Mismatched explicit preemptionPolicy -> 403 Forbidden.
    let mut pod5 = make_pod("default", "prio", vec![simple_container("c", "img:1")]);
    pod5.spec.priority_class_name = "high-priority".to_owned();
    pod5.spec.preemption_policy = Some("Never".to_owned());
    let mut o5 = AdmissionObject::pod(pod5);
    let err5 = chain
        .admit(&attrs, &mut o5, None, &state)
        .expect_err("mismatched preemptionPolicy must fail");
    assert!(err5.is_forbidden());
    assert_eq!(err5.plugin(), BuiltinPlugin::Priority.as_str());

    // 6. Without any global default PriorityClass, empty class defaults priority to 0
    // and preemptionPolicy to PreemptLowerPriority.
    let state_no_default = FakeClusterState::with_defaults();
    let mut o6 = AdmissionObject::pod(make_pod(
        "default",
        "prio",
        vec![simple_container("c", "img:1")],
    ));
    chain
        .admit(&attrs, &mut o6, None, &state_no_default)
        .expect("zero default priority");
    let p6 = o6.as_pod().expect("pod");
    assert!(p6.spec.priority_class_name.is_empty());
    assert_eq!(p6.spec.priority, Some(0));
    assert_eq!(
        p6.spec.preemption_policy.as_deref(),
        Some(DEFAULT_PREEMPTION_POLICY)
    );
}

// ============================================================================
// 6. LimitRanger
// ============================================================================

#[test]
fn limit_ranger_applies_container_defaults_and_enforces_exact_quantity_bounds() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "mem-cpu-limits".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![
                    LimitRangeItem {
                        type_: LIMIT_TYPE_CONTAINER.to_owned(),
                        min: Some(res_map(&[("cpu", "100m"), ("memory", "64Mi")])),
                        max: Some(res_map(&[("cpu", "2"), ("memory", "1Gi")])),
                        default: Some(res_map(&[("cpu", "500m"), ("memory", "256Mi")])),
                        default_request: Some(res_map(&[("cpu", "200m"), ("memory", "128Mi")])),
                        max_limit_request_ratio: Some(res_map(&[("cpu", "4")])),
                    },
                    LimitRangeItem {
                        type_: LIMIT_TYPE_POD.to_owned(),
                        max: Some(res_map(&[("cpu", "3")])),
                        ..LimitRangeItem::default()
                    },
                ]),
            },
            ..LimitRange::default()
        },
    );

    let attrs = AdmissionAttributes::for_pod(
        "default",
        "lr-pod",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );

    // 1. Bare container receives LimitRange defaults and passes validation.
    let mut o1 = AdmissionObject::pod(make_pod(
        "default",
        "lr-pod",
        vec![simple_container("app", "nginx:1.27")],
    ));
    chain
        .admit(&attrs, &mut o1, None, &state)
        .expect("defaults pass");
    let c1 = o1
        .as_pod()
        .expect("pod")
        .spec
        .containers
        .as_ref()
        .expect("containers")
        .first()
        .expect("c1");
    assert_eq!(
        c1.resources.limits.as_ref().and_then(|m| m.get("cpu")),
        Some(&qty("500m"))
    );
    assert_eq!(
        c1.resources.requests.as_ref().and_then(|m| m.get("cpu")),
        Some(&qty("200m"))
    );
    assert_eq!(
        c1.resources.limits.as_ref().and_then(|m| m.get("memory")),
        Some(&qty("256Mi"))
    );
    assert_eq!(
        c1.resources.requests.as_ref().and_then(|m| m.get("memory")),
        Some(&qty("128Mi"))
    );

    // 2. Request below min (`50m < 100m`) -> 403 Forbidden.
    let mut too_small = simple_container("app", "nginx:1.27");
    too_small.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "50m"), ("memory", "128Mi")])),
        limits: Some(res_map(&[("cpu", "200m"), ("memory", "256Mi")])),
        ..ResourceRequirements::default()
    };
    let mut o2 = AdmissionObject::pod(make_pod("default", "lr-pod", vec![too_small]));
    let err2 = chain
        .admit(&attrs, &mut o2, None, &state)
        .expect_err("below min cpu must fail");
    assert!(err2.is_forbidden());
    assert_eq!(err2.plugin(), BuiltinPlugin::LimitRanger.as_str());
    assert!(err2.message().contains("minimum cpu"));

    // 3. Limit above max (`2048Mi > 1Gi`) -> 403 Forbidden (exact BinarySI comparison!).
    let mut too_big = simple_container("app", "nginx:1.27");
    too_big.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "500m"), ("memory", "512Mi")])),
        limits: Some(res_map(&[("cpu", "1"), ("memory", "2048Mi")])),
        ..ResourceRequirements::default()
    };
    let mut o3 = AdmissionObject::pod(make_pod("default", "lr-pod", vec![too_big]));
    let err3 = chain
        .admit(&attrs, &mut o3, None, &state)
        .expect_err("above max memory must fail");
    assert!(err3.is_forbidden());
    assert_eq!(err3.plugin(), BuiltinPlugin::LimitRanger.as_str());
    assert!(err3.message().contains("maximum memory"));

    // 4. Limit/request ratio exceeded (`1000m / 100m = 10 > 4`) -> 403 Forbidden.
    let mut bad_ratio = simple_container("app", "nginx:1.27");
    bad_ratio.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "100m"), ("memory", "128Mi")])),
        limits: Some(res_map(&[("cpu", "1"), ("memory", "256Mi")])),
        ..ResourceRequirements::default()
    };
    let mut o4 = AdmissionObject::pod(make_pod("default", "lr-pod", vec![bad_ratio]));
    let err4 = chain
        .admit(&attrs, &mut o4, None, &state)
        .expect_err("ratio > 4 must fail");
    assert!(err4.is_forbidden());
    assert!(err4.message().contains("ratio"));

    // 5. Pod-level max exceeded by sum of 2 containers (`2 + 2 = 4 > 3`).
    let make_big_c = |name: &str| {
        let mut c = simple_container(name, "nginx:1.27");
        c.resources = ResourceRequirements {
            requests: Some(res_map(&[("cpu", "1"), ("memory", "128Mi")])),
            limits: Some(res_map(&[("cpu", "2"), ("memory", "256Mi")])),
            ..ResourceRequirements::default()
        };
        c
    };
    let mut o5 = AdmissionObject::pod(make_pod(
        "default",
        "lr-pod",
        vec![make_big_c("a"), make_big_c("b")],
    ));
    let err5 = chain
        .admit(&attrs, &mut o5, None, &state)
        .expect_err("pod sum > 3 cpu must fail");
    assert!(err5.is_forbidden());
    assert!(err5.message().contains("per Pod"));
}

// ============================================================================
// 7. NodeRestriction
// ============================================================================

#[test]
fn node_restriction_enforces_self_node_labels_taints_and_scheduled_pods() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");

    // Label classification unit checks.
    assert!(is_forbidden_node_label(
        "node-restriction.kubernetes.io/tier"
    ));
    assert!(is_forbidden_node_label(
        "sub.node-restriction.kubernetes.io/x"
    ));
    assert!(is_forbidden_node_label(
        "node-role.kubernetes.io/control-plane"
    ));
    assert!(is_forbidden_node_label("kubernetes.io/role"));
    assert!(is_forbidden_node_label("custom.k8s.io/restricted"));
    assert!(!is_forbidden_node_label("kubernetes.io/hostname"));
    assert!(!is_forbidden_node_label("topology.kubernetes.io/zone"));
    assert!(!is_forbidden_node_label("kubelet.kubernetes.io/feature"));
    assert!(!is_forbidden_node_label("node.kubernetes.io/instance-type"));
    assert!(!is_forbidden_node_label("example.com/rack"));

    // 1. Node-1 CAN update its own `/status` even when pre-existing restricted label is unchanged.
    let old_node1 = AdmissionObject::node(make_node(
        "node-1",
        &[
            ("node-restriction.kubernetes.io/tier", "gpu"),
            ("kubernetes.io/hostname", "node-1"),
        ],
    ));
    let mut new_node1 = old_node1.clone();
    new_node1.as_node_mut().expect("node").status.phase = "Running".to_owned();
    let own_status_attrs =
        AdmissionAttributes::for_node("node-1", AdmissionOperation::Update, node1_id.clone())
            .with_subresource(Subresource::Status);
    chain
        .admit(&own_status_attrs, &mut new_node1, Some(&old_node1), &state)
        .expect("node can update own status");

    // 2. Node-1 CANNOT update Node-2 (or Node-2 status).
    let mut node2 = AdmissionObject::node(make_node("node-2", &[]));
    let other_status_attrs =
        AdmissionAttributes::for_node("node-2", AdmissionOperation::Update, node1_id.clone())
            .with_subresource(Subresource::Status);
    let err = chain
        .admit(&other_status_attrs, &mut node2, None, &state)
        .expect_err("node-1 cannot touch node-2");
    assert!(err.is_forbidden());
    assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());

    // 3. Node-1 CANNOT add `node-restriction.kubernetes.io/*` label to itself.
    let mut bad_add = old_node1.clone();
    bad_add
        .metadata_mut()
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(
            "node-restriction.kubernetes.io/injected".to_owned(),
            "yes".to_owned(),
        );
    let own_update_attrs =
        AdmissionAttributes::for_node("node-1", AdmissionOperation::Update, node1_id.clone());
    let err_add = chain
        .admit(&own_update_attrs, &mut bad_add, Some(&old_node1), &state)
        .expect_err("adding node-restriction label must be forbidden");
    assert!(err_add.is_forbidden());
    assert!(
        err_add
            .message()
            .contains("node-restriction.kubernetes.io/injected")
    );

    // 4. Node-1 CANNOT remove pre-existing `node-restriction.kubernetes.io/*` label.
    let mut bad_del = old_node1.clone();
    bad_del
        .metadata_mut()
        .labels
        .as_mut()
        .expect("labels")
        .remove("node-restriction.kubernetes.io/tier");
    let err_del = chain
        .admit(&own_update_attrs, &mut bad_del, Some(&old_node1), &state)
        .expect_err("removing node-restriction label must be forbidden");
    assert!(err_del.is_forbidden());

    // 5. Node-1 CANNOT modify its own taints on Update.
    let mut bad_taint = old_node1.clone();
    bad_taint
        .as_node_mut()
        .expect("node")
        .spec
        .taints
        .push(Taint {
            key: "dedicated".to_owned(),
            value: "gpu".to_owned(),
            effect: "NoSchedule".to_owned(),
            time_added: None,
        });
    let err_taint = chain
        .admit(&own_update_attrs, &mut bad_taint, Some(&old_node1), &state)
        .expect_err("modifying taints must be forbidden");
    assert!(err_taint.is_forbidden());

    // 6. Node-1 CAN update status of a Pod scheduled on `node-1`, CANNOT update Pod on `node-2`.
    let mut pod_on_n1 = make_pod("default", "p1", vec![simple_container("c", "img:1")]);
    pod_on_n1.spec.node_name = "node-1".to_owned();
    let old_p1 = AdmissionObject::pod(pod_on_n1.clone());
    let mut new_p1 = AdmissionObject::pod(pod_on_n1);
    let pod_status_attrs = AdmissionAttributes::for_pod(
        "default",
        "p1",
        AdmissionOperation::Update,
        node1_id.clone(),
    )
    .with_subresource(Subresource::Status);
    chain
        .admit(&pod_status_attrs, &mut new_p1, Some(&old_p1), &state)
        .expect("node can update own pod status");

    let mut pod_on_n2 = make_pod("default", "p2", vec![simple_container("c", "img:1")]);
    pod_on_n2.spec.node_name = "node-2".to_owned();
    let old_p2 = AdmissionObject::pod(pod_on_n2.clone());
    let mut stolen_p2 = AdmissionObject::pod(pod_on_n2);
    stolen_p2.as_pod_mut().expect("pod").spec.node_name = "node-1".to_owned();
    let err_steal = chain
        .admit(&pod_status_attrs, &mut stolen_p2, Some(&old_p2), &state)
        .expect_err("node-1 cannot steal/update pod on node-2");
    assert!(err_steal.is_forbidden());

    // 7. Node-1 CANNOT bind a Pod to `node-2`.
    let bind_attrs =
        AdmissionAttributes::for_pod("default", "p3", AdmissionOperation::Create, node1_id)
            .with_subresource(Subresource::Binding);
    let mut binding = AdmissionObject::binding(Binding {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "p3".to_owned(),
            ..ObjectMeta::default()
        },
        target: ObjectReference {
            kind: "Node".to_owned(),
            name: "node-2".to_owned(),
            ..ObjectReference::default()
        },
        ..Binding::default()
    });
    let err_bind = chain
        .admit(&bind_attrs, &mut binding, None, &state)
        .expect_err("node-1 cannot bind pod to node-2");
    assert!(err_bind.is_forbidden());
}

// ============================================================================
// 8. BuiltinDefaulting hook across Phase-1 resources
// ============================================================================

#[test]
fn builtin_defaulting_applies_to_phase1_core_and_apps_resources() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();

    // Service defaults.
    let svc_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("services"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("default")
    .with_name("web");
    let mut svc = AdmissionObject::service(Service {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            ..ObjectMeta::default()
        },
        ..Service::default()
    });
    chain
        .admit(&svc_attrs, &mut svc, None, &state)
        .expect("svc");
    if let AdmissionObject::Service(s) = &svc {
        assert_eq!(s.spec.type_, "ClusterIP");
        assert_eq!(s.spec.session_affinity, "None");
    } else {
        panic!("expected Service");
    }

    // Secret defaults.
    let sec_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("secrets"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("default")
    .with_name("s1");
    let mut sec = AdmissionObject::secret(Secret {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "s1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    });
    chain
        .admit(&sec_attrs, &mut sec, None, &state)
        .expect("secret");
    if let AdmissionObject::Secret(s) = &sec {
        assert_eq!(s.type_, "Opaque");
    } else {
        panic!("expected Secret");
    }

    // Deployment, ReplicaSet, DaemonSet defaults.
    let dep_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("apps", "v1", "deployments"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("default")
    .with_name("d1");
    let mut dep = AdmissionObject::deployment(Deployment {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "d1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Deployment::default()
    });
    chain
        .admit(&dep_attrs, &mut dep, None, &state)
        .expect("deploy");
    if let AdmissionObject::Deployment(d) = &dep {
        assert_eq!(d.spec.replicas, Some(1));
        assert_eq!(d.spec.strategy.type_, "RollingUpdate");
    } else {
        panic!("expected Deployment");
    }

    let rs_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("apps", "v1", "replicasets"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("default")
    .with_name("rs1");
    let mut rs = AdmissionObject::replica_set(ReplicaSet {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "rs1".to_owned(),
            ..ObjectMeta::default()
        },
        ..ReplicaSet::default()
    });
    chain.admit(&rs_attrs, &mut rs, None, &state).expect("rs");
    if let AdmissionObject::ReplicaSet(r) = &rs {
        assert_eq!(r.spec.replicas, Some(1));
    } else {
        panic!("expected ReplicaSet");
    }

    let ds_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("apps", "v1", "daemonsets"),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("default")
    .with_name("ds1");
    let mut ds = AdmissionObject::daemon_set(DaemonSet {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "ds1".to_owned(),
            ..ObjectMeta::default()
        },
        ..DaemonSet::default()
    });
    chain.admit(&ds_attrs, &mut ds, None, &state).expect("ds");
    if let AdmissionObject::DaemonSet(d) = &ds {
        assert_eq!(d.spec.update_strategy.type_, "RollingUpdate");
    } else {
        panic!("expected DaemonSet");
    }
}

// ============================================================================
// 8b. Round-2 Regression Tests (All 8 P1 + 7 P2 Upstream v1.37.3 Fixes)
// ============================================================================

fn make_mirror_pod(ns: &str, name: &str, node_name: &str, node_uid: &str) -> Pod {
    let mut pod = make_pod(ns, name, vec![simple_container("static", "busybox:1.36")]);
    pod.metadata.annotations = Some(BTreeMap::from([(
        MIRROR_POD_ANNOTATION_KEY.to_owned(),
        "hash-123".to_owned(),
    )]));
    node_name.clone_into(&mut pod.spec.node_name);
    pod.metadata.owner_references.push(OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Node".to_owned(),
        name: node_name.to_owned(),
        uid: node_uid.to_owned(),
        controller: Some(true),
        block_owner_deletion: None,
    });
    pod
}

#[test]
fn node_restriction_token_request_lease_pvc_csinode_resourceslice_csr() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");

    let mut pod_n1 = make_pod("default", "pod-n1", vec![simple_container("c", "img:1")]);
    pod_n1.metadata.uid = "pod-uid-1".to_owned();
    pod_n1.spec.node_name = "node-1".to_owned();
    state.add_pod(pod_n1);

    let mut pod_n2 = make_pod("default", "pod-n2", vec![simple_container("c", "img:1")]);
    pod_n2.metadata.uid = "pod-uid-2".to_owned();
    pod_n2.spec.node_name = "node-2".to_owned();
    state.add_pod(pod_n2);

    let tr_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("serviceaccounts"),
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_namespace("default")
    .with_name("default")
    .with_subresource(Subresource::Token);

    // 1a. Valid Pod-bound TokenRequest on node-1 -> ALLOWED.
    let mut good_tr = AdmissionObject::token_request(TokenRequest {
        spec: TokenRequestSpec {
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: "pod-n1".to_owned(),
                uid: "pod-uid-1".to_owned(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    chain
        .admit(&tr_attrs, &mut good_tr, None, &state)
        .expect("token bound to pod on node-1 must be allowed");

    // 1b. TokenRequest without boundObjectRef -> 403 Forbidden.
    let mut unbound_tr = AdmissionObject::token_request(TokenRequest::default());
    let err = chain
        .admit(&tr_attrs, &mut unbound_tr, None, &state)
        .expect_err("unbound token request must fail");
    assert!(err.is_forbidden());
    assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());

    // 1c. TokenRequest bound to Node (spoofing) -> 403 Forbidden (v1.37.3).
    let mut node_bound_tr = AdmissionObject::token_request(TokenRequest {
        spec: TokenRequestSpec {
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Node".to_owned(),
                api_version: "v1".to_owned(),
                name: "node-1".to_owned(),
                uid: "node-uid-1".to_owned(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    assert!(
        chain
            .admit(&tr_attrs, &mut node_bound_tr, None, &state)
            .expect_err("Node-bound token request must be forbidden")
            .is_forbidden()
    );

    // 1d. TokenRequest with empty UID -> 403 Forbidden.
    let mut no_uid_tr = AdmissionObject::token_request(TokenRequest {
        spec: TokenRequestSpec {
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: "pod-n1".to_owned(),
                uid: String::new(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    assert!(
        chain
            .admit(&tr_attrs, &mut no_uid_tr, None, &state)
            .expect_err("empty uid must be forbidden")
            .is_forbidden()
    );

    // 1e. TokenRequest bound to missing Pod -> 404 NotFound.
    let mut missing_pod_tr = AdmissionObject::token_request(TokenRequest {
        spec: TokenRequestSpec {
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: "ghost-pod".to_owned(),
                uid: "uid-x".to_owned(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    assert!(
        chain
            .admit(&tr_attrs, &mut missing_pod_tr, None, &state)
            .expect_err("missing bound pod must fail")
            .is_not_found()
    );

    // 1f. TokenRequest with mismatched UID -> 403 Forbidden.
    let mut bad_uid_tr = AdmissionObject::token_request(TokenRequest {
        spec: TokenRequestSpec {
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: "pod-n1".to_owned(),
                uid: "stale-uid".to_owned(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    assert!(
        chain
            .admit(&tr_attrs, &mut bad_uid_tr, None, &state)
            .expect_err("uid mismatch must fail")
            .is_forbidden()
    );

    // 1g. TokenRequest bound to Pod on node-2 -> 403 Forbidden.
    let mut other_node_tr = AdmissionObject::token_request(TokenRequest {
        spec: TokenRequestSpec {
            bound_object_ref: Some(Box::new(BoundObjectReference {
                kind: "Pod".to_owned(),
                api_version: "v1".to_owned(),
                name: "pod-n2".to_owned(),
                uid: "pod-uid-2".to_owned(),
            })),
            ..TokenRequestSpec::default()
        },
        ..TokenRequest::default()
    });
    assert!(
        chain
            .admit(&tr_attrs, &mut other_node_tr, None, &state)
            .expect_err("pod on other node must be forbidden")
            .is_forbidden()
    );

    // 2. Leases: ONLY kube-node-lease/<node_name>.
    let lease_gvr = GroupVersionResource::new("coordination.k8s.io", "v1", "leases");
    let mut own_lease = AdmissionObject::lease(Lease {
        metadata: ObjectMeta {
            namespace: NAMESPACE_NODE_LEASE.to_owned(),
            name: "node-1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Lease::default()
    });
    let own_lease_attrs = AdmissionAttributes::new(
        lease_gvr.clone(),
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_namespace(NAMESPACE_NODE_LEASE)
    .with_name("node-1");
    chain
        .admit(&own_lease_attrs, &mut own_lease, None, &state)
        .expect("node can create its own lease in kube-node-lease");

    let mut wrong_ns_lease = AdmissionObject::lease(Lease {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "node-1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Lease::default()
    });
    let wrong_ns_attrs = AdmissionAttributes::new(
        lease_gvr.clone(),
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_namespace("default")
    .with_name("node-1");
    assert!(
        chain
            .admit(&wrong_ns_attrs, &mut wrong_ns_lease, None, &state)
            .expect_err("lease outside kube-node-lease must be forbidden")
            .is_forbidden()
    );

    let mut other_lease = AdmissionObject::lease(Lease {
        metadata: ObjectMeta {
            namespace: NAMESPACE_NODE_LEASE.to_owned(),
            name: "node-2".to_owned(),
            ..ObjectMeta::default()
        },
        ..Lease::default()
    });
    let other_lease_attrs =
        AdmissionAttributes::new(lease_gvr, AdmissionOperation::Update, node1_id.clone())
            .with_namespace(NAMESPACE_NODE_LEASE)
            .with_name("node-2");
    assert!(
        chain
            .admit(&other_lease_attrs, &mut other_lease, None, &state)
            .expect_err("other node lease must be forbidden")
            .is_forbidden()
    );

    // 3. PersistentVolumeClaims: forbid Create/Update/Delete on main resource;
    // allow ONLY status capacity/conditions/allocatedResources updates.
    let pvc_gvr = GroupVersionResource::core_v1("persistentvolumeclaims");
    let mut base_pvc = PersistentVolumeClaim {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "data-0".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            resources: VolumeResourceRequirements {
                requests: Some(res_map(&[("storage", "10Gi")])),
                ..VolumeResourceRequirements::default()
            },
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    };
    rk_api_core::defaults::apply_defaults_persistent_volume_claim(&mut base_pvc);
    let mut pvc_create_obj = AdmissionObject::persistent_volume_claim(base_pvc.clone());
    let pvc_create_attrs = AdmissionAttributes::new(
        pvc_gvr.clone(),
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_namespace("default")
    .with_name("data-0");
    assert!(
        chain
            .admit(&pvc_create_attrs, &mut pvc_create_obj, None, &state)
            .expect_err("node cannot create PVC")
            .is_forbidden()
    );

    let old_pvc = AdmissionObject::persistent_volume_claim(base_pvc.clone());
    let mut updated_status_pvc = base_pvc.clone();
    updated_status_pvc.status.capacity = Some(res_map(&[("storage", "20Gi")]));
    let mut pvc_status_obj = AdmissionObject::persistent_volume_claim(updated_status_pvc);
    let pvc_status_attrs =
        AdmissionAttributes::new(pvc_gvr, AdmissionOperation::Update, node1_id.clone())
            .with_namespace("default")
            .with_name("data-0")
            .with_subresource(Subresource::Status);
    chain
        .admit(
            &pvc_status_attrs,
            &mut pvc_status_obj,
            Some(&old_pvc),
            &state,
        )
        .expect("node can update PVC status.capacity");

    // Mutating PVC metadata via /status must be forbidden.
    let mut bad_pvc_status = base_pvc;
    bad_pvc_status.metadata.labels = Some(BTreeMap::from([("pwn".to_owned(), "1".to_owned())]));
    let mut bad_pvc_obj = AdmissionObject::persistent_volume_claim(bad_pvc_status);
    assert!(
        chain
            .admit(&pvc_status_attrs, &mut bad_pvc_obj, Some(&old_pvc), &state)
            .expect_err("node cannot relabel PVC via status")
            .is_forbidden()
    );

    // 4. CSINode: only <node_name> allowed; other node forbidden.
    let csi_gvr = GroupVersionResource::new("storage.k8s.io", "v1", "csinodes");
    let mut own_csi = AdmissionObject::other(ObjectMeta {
        name: "node-1".to_owned(),
        ..ObjectMeta::default()
    });
    let own_csi_attrs = AdmissionAttributes::new(
        csi_gvr.clone(),
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_name("node-1");
    chain
        .admit(&own_csi_attrs, &mut own_csi, None, &state)
        .expect("node can create own CSINode");

    let mut other_csi = AdmissionObject::other(ObjectMeta {
        name: "node-2".to_owned(),
        ..ObjectMeta::default()
    });
    let other_csi_attrs =
        AdmissionAttributes::new(csi_gvr, AdmissionOperation::Create, node1_id.clone())
            .with_name("node-2");
    assert!(
        chain
            .admit(&other_csi_attrs, &mut other_csi, None, &state)
            .expect_err("node cannot create other CSINode")
            .is_forbidden()
    );

    // 5. ResourceSlice & CSR fail closed for untyped payloads from node callers.
    let rs_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("resource.k8s.io", "v1", "resourceslices"),
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_name("slice-1");
    let mut rs_obj = AdmissionObject::other(ObjectMeta {
        name: "slice-1".to_owned(),
        ..ObjectMeta::default()
    });
    assert!(
        chain
            .admit(&rs_attrs, &mut rs_obj, None, &state)
            .expect_err("untyped ResourceSlice from node must fail closed")
            .is_forbidden()
    );

    let csr_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("certificates.k8s.io", "v1", "certificatesigningrequests"),
        AdmissionOperation::Create,
        node1_id,
    )
    .with_name("csr-1");
    let mut csr_obj = AdmissionObject::other(ObjectMeta {
        name: "csr-1".to_owned(),
        ..ObjectMeta::default()
    });
    assert!(
        chain
            .admit(&csr_attrs, &mut csr_obj, None, &state)
            .expect_err("untyped CSR from node must fail closed")
            .is_forbidden()
    );
}

#[test]
fn node_restriction_resource_slice_scoped_to_caller_node() {
    use rk_api_resource::{ResourcePool, ResourceSlice, ResourceSliceSpec};

    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let node1 = Identity::node("node-1").expect("valid node identity");
    let gvr = GroupVersionResource::new("resource.k8s.io", "v1", "resourceslices");

    let mk_slice = |name: &str, node: Option<&str>| {
        AdmissionObject::resource_slice(ResourceSlice {
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            spec: ResourceSliceSpec {
                driver: "dra.example.com".to_owned(),
                node_name: node.map(str::to_owned),
                pool: ResourcePool {
                    name: node.unwrap_or("cluster").to_owned(),
                    generation: 1,
                    resource_slice_count: 1,
                },
                ..ResourceSliceSpec::default()
            },
            ..ResourceSlice::default()
        })
    };

    // Own node ResourceSlice: Create, Update, Delete allowed.
    let mut own = mk_slice("slice-n1", Some("node-1"));
    for op in [
        AdmissionOperation::Create,
        AdmissionOperation::Update,
        AdmissionOperation::Delete,
    ] {
        let attrs = AdmissionAttributes::new(gvr.clone(), op, node1.clone()).with_name("slice-n1");
        let old = (op != AdmissionOperation::Create).then(|| mk_slice("slice-n1", Some("node-1")));
        chain
            .admit(&attrs, &mut own, old.as_ref(), &state)
            .expect("node must be allowed to manage its own ResourceSlice");
    }

    // Other node and cluster-scoped (nodeName=None) ResourceSlices: forbidden.
    for (name, owner) in [("slice-n2", Some("node-2")), ("slice-cluster", None)] {
        for op in [
            AdmissionOperation::Create,
            AdmissionOperation::Update,
            AdmissionOperation::Delete,
        ] {
            let mut obj = mk_slice(name, owner);
            let attrs = AdmissionAttributes::new(gvr.clone(), op, node1.clone()).with_name(name);
            let old = (op != AdmissionOperation::Create).then(|| mk_slice(name, owner));
            assert!(
                chain
                    .admit(&attrs, &mut obj, old.as_ref(), &state)
                    .expect_err("node must not manage foreign/cluster ResourceSlice")
                    .is_forbidden()
            );
        }
    }

    // Cross-node Update hijack attempts (own -> foreign and foreign -> own): forbidden.
    for (old_owner, new_owner) in [
        (Some("node-1"), Some("node-2")),
        (Some("node-2"), Some("node-1")),
    ] {
        let old = mk_slice("slice-hijack", old_owner);
        let mut new = mk_slice("slice-hijack", new_owner);
        let attrs =
            AdmissionAttributes::new(gvr.clone(), AdmissionOperation::Update, node1.clone())
                .with_name("slice-hijack");
        assert!(
            chain
                .admit(&attrs, &mut new, Some(&old), &state)
                .expect_err("cross-node ResourceSlice Update must be forbidden")
                .is_forbidden()
        );
    }
}

#[test]
fn node_restriction_csr_cn_must_match_caller_node() {
    use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestSpec};
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");
    let gvr = GroupVersionResource::new("certificates.k8s.io", "v1", "certificatesigningrequests");
    let csr = |cn_node: &str, signer: &str| {
        let g = rk_authn::generate_node_client_csr(cn_node).expect("csr");
        AdmissionObject::CertificateSigningRequest(Box::new(CertificateSigningRequest {
            metadata: ObjectMeta {
                name: format!("csr-{cn_node}"),
                ..ObjectMeta::default()
            },
            spec: CertificateSigningRequestSpec {
                request: Some(g.csr_pem.into_bytes()),
                signer_name: signer.to_owned(),
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        }))
    };
    let attrs = |name: &str| {
        AdmissionAttributes::new(gvr.clone(), AdmissionOperation::Create, node1_id.clone())
            .with_name(name)
    };
    let client = rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET;
    chain
        .admit(
            &attrs("csr-node-1"),
            &mut csr("node-1", client),
            None,
            &state,
        )
        .expect("node may request its own client certificate");
    chain
        .admit(
            &attrs("csr-node-1"),
            &mut csr("node-1", rk_authn::SIGNER_KUBELET_SERVING),
            None,
            &state,
        )
        .expect("node may request its own serving certificate");
    let err = chain
        .admit(
            &attrs("csr-node-2"),
            &mut csr("node-2", client),
            None,
            &state,
        )
        .expect_err("forged CN for another node must be forbidden");
    assert!(err.is_forbidden(), "{err:?}");
    assert!(err.to_string().contains("CN=system:node:node-1"), "{err}");
    // A non-kubelet signer is left to the signer's own validation.
    chain
        .admit(
            &attrs("csr-node-2"),
            &mut csr("node-2", "example.com/custom"),
            None,
            &state,
        )
        .expect("other signers are not restricted by NodeRestriction");
    // Garbage request for a kubelet signer: forbidden.
    let mut bad = csr("node-1", client);
    if let AdmissionObject::CertificateSigningRequest(c) = &mut bad {
        c.spec.request = Some(b"garbage".to_vec());
    }
    assert!(
        chain
            .admit(&attrs("csr-node-1"), &mut bad, None, &state)
            .expect_err("unparsable request")
            .is_forbidden()
    );
}

#[test]
fn node_restriction_pod_mirror_create_update_status_delete_eviction_binding() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");

    let mut node1 = make_node("node-1", &[]);
    node1.metadata.uid = "node-uid-1".to_owned();
    state.add_node(node1);

    // 1a. Valid mirror pod create -> ALLOWED (and ServiceAccount does NOT mutate it!).
    let create_attrs = AdmissionAttributes::for_pod(
        "default",
        "kube-apiserver-node-1",
        AdmissionOperation::Create,
        node1_id.clone(),
    );
    let mut valid_mirror = AdmissionObject::pod(make_mirror_pod(
        "default",
        "kube-apiserver-node-1",
        "node-1",
        "node-uid-1",
    ));
    chain
        .admit(&create_attrs, &mut valid_mirror, None, &state)
        .expect("valid mirror pod create by own node must be allowed");
    assert!(
        valid_mirror
            .as_pod()
            .expect("pod")
            .spec
            .service_account_name
            .is_empty()
    );

    // 1b. Non-mirror pod create by node -> 403 Forbidden.
    let mut non_mirror = make_pod("default", "regular", vec![simple_container("c", "img:1")]);
    non_mirror.spec.node_name = "node-1".to_owned();
    let mut non_mirror_obj = AdmissionObject::pod(non_mirror);
    let err = chain
        .admit(&create_attrs, &mut non_mirror_obj, None, &state)
        .expect_err("node cannot create non-mirror pod");
    assert!(err.is_forbidden());
    assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());

    // 1c. Mirror pod with mismatched Node UID -> 403 Forbidden.
    let mut bad_uid_mirror = AdmissionObject::pod(make_mirror_pod(
        "default",
        "m-bad-uid",
        "node-1",
        "wrong-uid",
    ));
    assert!(
        chain
            .admit(&create_attrs, &mut bad_uid_mirror, None, &state)
            .expect_err("mirror pod with wrong node UID must fail")
            .is_forbidden()
    );

    // 1d. Mirror pod referencing ConfigMap volume -> 403 Forbidden.
    let mut cm_mirror = make_mirror_pod("default", "m-cm", "node-1", "node-uid-1");
    cm_mirror.spec.volumes.push(Volume {
        name: "cfg".to_owned(),
        volume_source: VolumeSource {
            config_map: Some(Box::new(ConfigMapVolumeSource {
                local_object_reference: LocalObjectReference {
                    name: "my-cm".to_owned(),
                },
                ..ConfigMapVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    let mut cm_mirror_obj = AdmissionObject::pod(cm_mirror);
    assert!(
        chain
            .admit(&create_attrs, &mut cm_mirror_obj, None, &state)
            .expect_err("mirror pod referencing ConfigMap must fail")
            .is_forbidden()
    );

    // 1e. Mirror pod referencing PVC volume -> 403 Forbidden.
    let mut pvc_mirror = make_mirror_pod("default", "m-pvc", "node-1", "node-uid-1");
    pvc_mirror.spec.volumes.push(Volume {
        name: "data".to_owned(),
        volume_source: VolumeSource {
            persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                claim_name: "pvc-1".to_owned(),
                read_only: false,
            })),
            ..VolumeSource::default()
        },
    });
    let mut pvc_mirror_obj = AdmissionObject::pod(pvc_mirror);
    assert!(
        chain
            .admit(&create_attrs, &mut pvc_mirror_obj, None, &state)
            .expect_err("mirror pod referencing PVC must fail")
            .is_forbidden()
    );

    // 1f. Mirror pod with emptyDir volume -> ALLOWED.
    let mut empty_dir_mirror = make_mirror_pod("default", "m-ok", "node-1", "node-uid-1");
    empty_dir_mirror.spec.volumes.push(Volume {
        name: "tmp".to_owned(),
        volume_source: VolumeSource {
            empty_dir: Some(Box::new(EmptyDirVolumeSource::default())),
            ..VolumeSource::default()
        },
    });
    let mut empty_dir_obj = AdmissionObject::pod(empty_dir_mirror);
    chain
        .admit(&create_attrs, &mut empty_dir_obj, None, &state)
        .expect("mirror pod with emptyDir must be allowed");

    // 2. Update on pods (empty subresource) -> ALWAYS Forbidden even for own pod!
    let mut own_pod = make_pod("default", "p1", vec![simple_container("c", "img:1")]);
    own_pod.spec.node_name = "node-1".to_owned();
    let old_own = AdmissionObject::pod(own_pod.clone());
    let mut new_own = AdmissionObject::pod(own_pod.clone());
    let pod_update_attrs = AdmissionAttributes::for_pod(
        "default",
        "p1",
        AdmissionOperation::Update,
        node1_id.clone(),
    );
    assert!(
        chain
            .admit(&pod_update_attrs, &mut new_own, Some(&old_own), &state)
            .expect_err("node cannot update pods directly")
            .is_forbidden()
    );

    // 3. Create on pods/binding -> ALWAYS Forbidden even when binding to own node!
    let bind_own_attrs = AdmissionAttributes::for_pod(
        "default",
        "p1",
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_subresource(Subresource::Binding);
    let mut bind_own = AdmissionObject::binding(Binding {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "p1".to_owned(),
            ..ObjectMeta::default()
        },
        target: ObjectReference {
            kind: "Node".to_owned(),
            name: "node-1".to_owned(),
            ..ObjectReference::default()
        },
        ..Binding::default()
    });
    assert!(
        chain
            .admit(&bind_own_attrs, &mut bind_own, None, &state)
            .expect_err("node cannot create pods/binding even for self")
            .is_forbidden()
    );

    // 4. Update on pods/status: requires old_object, forbids label and resourceClaimStatuses changes.
    let status_attrs = AdmissionAttributes::for_pod(
        "default",
        "p1",
        AdmissionOperation::Update,
        node1_id.clone(),
    )
    .with_subresource(Subresource::Status);
    assert!(
        chain
            .admit(&status_attrs, &mut new_own, None, &state)
            .expect_err("pods/status without old_object must fail closed")
            .is_forbidden()
    );

    let mut relabeled_pod = own_pod.clone();
    relabeled_pod.metadata.labels = Some(BTreeMap::from([("env".to_owned(), "prod".to_owned())]));
    let mut relabeled_obj = AdmissionObject::pod(relabeled_pod);
    assert!(
        chain
            .admit(&status_attrs, &mut relabeled_obj, Some(&old_own), &state)
            .expect_err("node cannot change pod labels via pods/status")
            .is_forbidden()
    );

    let mut claim_mod_pod = own_pod.clone();
    claim_mod_pod
        .status
        .resource_claim_statuses
        .push(PodResourceClaimStatus {
            name: "gpu".to_owned(),
            resource_claim_name: Some("claim-1".to_owned()),
        });
    let mut claim_mod_obj = AdmissionObject::pod(claim_mod_pod);
    assert!(
        chain
            .admit(&status_attrs, &mut claim_mod_obj, Some(&old_own), &state)
            .expect_err("node cannot change resourceClaimStatuses via pods/status")
            .is_forbidden()
    );

    // 5. Delete on pods and Create on pods/eviction verify stored Pod nodeName (fail closed if missing).
    let del_attrs = AdmissionAttributes::for_pod(
        "default",
        "p1",
        AdmissionOperation::Delete,
        node1_id.clone(),
    );
    let mut del_dummy = AdmissionObject::other(ObjectMeta {
        namespace: "default".to_owned(),
        name: "p1".to_owned(),
        ..ObjectMeta::default()
    });
    assert!(
        chain
            .admit(&del_attrs, &mut del_dummy, None, &state)
            .expect_err("delete missing pod must fail closed")
            .is_not_found()
    );

    state.add_pod(own_pod);
    chain
        .admit(&del_attrs, &mut del_dummy, None, &state)
        .expect("node can delete pod scheduled on itself");

    let mut other_pod = make_pod("default", "p2", vec![simple_container("c", "img:1")]);
    other_pod.spec.node_name = "node-2".to_owned();
    state.add_pod(other_pod);
    let del_other_attrs = AdmissionAttributes::for_pod(
        "default",
        "p2",
        AdmissionOperation::Delete,
        node1_id.clone(),
    );
    let mut del_other = AdmissionObject::other(ObjectMeta {
        namespace: "default".to_owned(),
        name: "p2".to_owned(),
        ..ObjectMeta::default()
    });
    assert!(
        chain
            .admit(&del_other_attrs, &mut del_other, None, &state)
            .expect_err("node-1 cannot delete pod on node-2")
            .is_forbidden()
    );

    // Eviction on own pod -> ALLOWED; eviction on other node's pod -> 403; eviction on missing -> 404.
    let evict_n1_attrs = AdmissionAttributes::for_pod(
        "default",
        "p1",
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_subresource(Subresource::Eviction);
    let mut evict_n1 = AdmissionObject::eviction(Eviction {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "p1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Eviction::default()
    });
    chain
        .admit(&evict_n1_attrs, &mut evict_n1, None, &state)
        .expect("node-1 can evict pod on node-1");

    let evict_n2_attrs =
        AdmissionAttributes::for_pod("default", "p2", AdmissionOperation::Create, node1_id)
            .with_subresource(Subresource::Eviction);
    let mut evict_n2 = AdmissionObject::eviction(Eviction {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "p2".to_owned(),
            ..ObjectMeta::default()
        },
        ..Eviction::default()
    });
    assert!(
        chain
            .admit(&evict_n2_attrs, &mut evict_n2, None, &state)
            .expect_err("node-1 cannot evict pod on node-2")
            .is_forbidden()
    );
}

#[test]
fn node_restriction_node_updates_require_old_object_and_protect_taints_owners_config_labels() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");

    let old_node = AdmissionObject::node(make_node("node-1", &[]));

    // 1. Node /status update WITHOUT old_object must fail closed!
    let status_attrs =
        AdmissionAttributes::for_node("node-1", AdmissionOperation::Update, node1_id.clone())
            .with_subresource(Subresource::Status);
    let mut new_status = old_node.clone();
    assert!(
        chain
            .admit(&status_attrs, &mut new_status, None, &state)
            .expect_err("nodes/status update without old_object must be forbidden")
            .is_forbidden()
    );

    // 2. Adding restricted label via nodes/status must be forbidden!
    let mut bad_status_label = old_node.clone();
    bad_status_label
        .metadata_mut()
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(
            "node-restriction.kubernetes.io/injected".to_owned(),
            "true".to_owned(),
        );
    assert!(
        chain
            .admit(
                &status_attrs,
                &mut bad_status_label,
                Some(&old_node),
                &state
            )
            .expect_err("restricted label change on nodes/status must be forbidden")
            .is_forbidden()
    );

    // 3. Modifying ownerReferences on Node Update must be forbidden!
    let update_attrs =
        AdmissionAttributes::for_node("node-1", AdmissionOperation::Update, node1_id.clone());
    let mut bad_owner = old_node.clone();
    bad_owner
        .metadata_mut()
        .owner_references
        .push(OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: "other".to_owned(),
            uid: "u1".to_owned(),
            ..OwnerReference::default()
        });
    assert!(
        chain
            .admit(&update_attrs, &mut bad_owner, Some(&old_node), &state)
            .expect_err("ownerReferences edit on Node must be forbidden")
            .is_forbidden()
    );

    // 4. Setting configSource on Node Create or changing it on Node Update must be forbidden!
    let create_attrs =
        AdmissionAttributes::for_node("node-1", AdmissionOperation::Create, node1_id);
    let mut create_with_cfg = make_node("node-1", &[]);
    create_with_cfg.spec.config_source = Some(Box::new(NodeConfigSource::default()));
    let mut create_cfg_obj = AdmissionObject::node(create_with_cfg);
    assert!(
        chain
            .admit(&create_attrs, &mut create_cfg_obj, None, &state)
            .expect_err("Node Create with configSource must be forbidden")
            .is_forbidden()
    );

    let mut update_with_cfg = old_node.clone();
    update_with_cfg
        .as_node_mut()
        .expect("node")
        .spec
        .config_source = Some(Box::new(NodeConfigSource::default()));
    assert!(
        chain
            .admit(&update_attrs, &mut update_with_cfg, Some(&old_node), &state)
            .expect_err("Node Update setting new configSource must be forbidden")
            .is_forbidden()
    );
}

#[test]
fn node_restriction_identity_requirements_and_slashless_labels() {
    let chain = AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::NodeRestriction));
    let state = FakeClusterState::with_defaults();

    // 1. Slashless labels have empty namespace and are NOT forbidden.
    assert!(!is_forbidden_node_label("example.k8s.io"));
    assert!(!is_forbidden_node_label("kubernetes.io"));
    assert!(!is_forbidden_node_label("node-restriction.kubernetes.io"));

    let node1_id = Identity::node("node-1").expect("valid node");
    let create_self = AdmissionAttributes::for_node("node-1", AdmissionOperation::Create, node1_id);
    let mut slashless_node = AdmissionObject::node(make_node(
        "node-1",
        &[("example.k8s.io", "ok"), ("kubernetes.io", "ok")],
    ));
    chain
        .admit(&create_self, &mut slashless_node, None, &state)
        .expect("slashless labels must be allowed");

    // 2. Username `system:node:node-1` WITHOUT `system:nodes` group is NOT node-restricted.
    let no_group_id = Identity::new("system:node:node-1").with_group("system:authenticated");
    let touch_other =
        AdmissionAttributes::for_node("node-2", AdmissionOperation::Create, no_group_id);
    let mut n2 = AdmissionObject::node(make_node("node-2", &[]));
    chain
        .admit(&touch_other, &mut n2, None, &state)
        .expect("caller without system:nodes group is not node-restricted");

    // 3. Non-node username WITH `system:nodes` group is NOT node-restricted (upstream nodeidentifier).
    let non_node_user = Identity::new("alice").with_group(GROUP_SYSTEM_NODES);
    let touch_other_2 =
        AdmissionAttributes::for_node("node-2", AdmissionOperation::Create, non_node_user);
    chain
        .admit(&touch_other_2, &mut n2, None, &state)
        .expect("non-system:node username in system:nodes is not identified as node");

    // 4. `system:node:` (empty name) WITH `system:nodes` group -> 403 Forbidden.
    let empty_node_id = Identity::new("system:node:").with_group(GROUP_SYSTEM_NODES);
    let empty_attrs =
        AdmissionAttributes::for_node("node-1", AdmissionOperation::Create, empty_node_id);
    assert!(
        chain
            .admit(&empty_attrs, &mut slashless_node, None, &state)
            .expect_err("empty node name in system:nodes must be forbidden")
            .is_forbidden()
    );
}

#[test]
fn service_account_mirror_pods_mountable_secrets_ephemeral_and_pull_secrets() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();

    // Seed an SA with enforce-mountable-secrets annotation via from_service_account.
    let sa_obj = ServiceAccount {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "strict-sa".to_owned(),
            uid: "uid-strict".to_owned(),
            annotations: Some(BTreeMap::from([(
                ENFORCE_MOUNTABLE_SECRETS_ANNOTATION.to_owned(),
                "true".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        secrets: vec![ObjectReference {
            name: "allowed-secret".to_owned(),
            ..ObjectReference::default()
        }],
        image_pull_secrets: vec![LocalObjectReference {
            name: "sa-reg".to_owned(),
        }],
        automount_service_account_token: Some(true),
        ..ServiceAccount::default()
    };
    state.add_service_account(
        "default",
        "strict-sa",
        ServiceAccountInfo::from_service_account(&sa_obj),
    );
    state.add_service_account(
        "default",
        "default",
        ServiceAccountInfo::new("uid-def").with_image_pull_secrets(["sa-reg-1", "sa-reg-2"]),
    );

    let create_attrs = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );

    // 1. P2: imagePullSecrets are NOT merged when Pod already specifies imagePullSecrets!
    let mut pod_with_pull = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    pod_with_pull
        .spec
        .image_pull_secrets
        .push(LocalObjectReference {
            name: "pod-own-reg".to_owned(),
        });
    let mut obj_pull = AdmissionObject::pod(pod_with_pull);
    chain
        .admit(&create_attrs, &mut obj_pull, None, &state)
        .expect("admit pod with explicit imagePullSecrets");
    let pull_names: Vec<&str> = obj_pull
        .as_pod()
        .expect("pod")
        .spec
        .image_pull_secrets
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(pull_names, vec!["pod-own-reg"]);

    // 2. P1: Mirror pod is NEVER mutated by ServiceAccount (no SA name, no token volume).
    let mut mirror = make_mirror_pod("default", "mirror-1", "node-1", "uid-n1");
    let mut mirror_obj = AdmissionObject::pod(mirror.clone());
    chain
        .admit(&create_attrs, &mut mirror_obj, None, &state)
        .expect("clean mirror pod must pass ServiceAccount unmutated");
    let admitted_mirror = mirror_obj.as_pod().expect("pod");
    assert!(admitted_mirror.spec.service_account_name.is_empty());
    assert!(admitted_mirror.spec.volumes.is_empty());

    // Mirror pod with serviceAccountName -> 403 Forbidden.
    mirror.spec.service_account_name = "default".to_owned();
    let mut mirror_sa = AdmissionObject::pod(mirror);
    assert!(
        chain
            .admit(&create_attrs, &mut mirror_sa, None, &state)
            .expect_err("mirror pod with SA must fail")
            .is_forbidden()
    );

    // Mirror pod with Secret volume -> 403 Forbidden.
    let mut mirror_sec = make_mirror_pod("default", "mirror-2", "node-1", "uid-n1");
    mirror_sec.spec.volumes.push(Volume {
        name: "s".to_owned(),
        volume_source: VolumeSource {
            secret: Some(Box::new(SecretVolumeSource {
                secret_name: "top-secret".to_owned(),
                ..SecretVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    let mut mirror_sec_obj = AdmissionObject::pod(mirror_sec);
    assert!(
        chain
            .admit(&create_attrs, &mut mirror_sec_obj, None, &state)
            .expect_err("mirror pod with Secret volume must fail")
            .is_forbidden()
    );

    // Mirror pod with serviceAccountToken projected volume -> 403 Forbidden.
    let mut mirror_tok = make_mirror_pod("default", "mirror-3", "node-1", "uid-n1");
    mirror_tok.spec.volumes.push(Volume {
        name: "tok".to_owned(),
        volume_source: VolumeSource {
            projected: Some(Box::new(ProjectedVolumeSource {
                sources: Some(vec![VolumeProjection {
                    service_account_token: Some(Box::new(ServiceAccountTokenProjection {
                        path: "token".to_owned(),
                        ..ServiceAccountTokenProjection::default()
                    })),
                    ..VolumeProjection::default()
                }]),
                ..ProjectedVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    let mut mirror_tok_obj = AdmissionObject::pod(mirror_tok);
    assert!(
        chain
            .admit(&create_attrs, &mut mirror_tok_obj, None, &state)
            .expect_err("mirror pod with projected token must fail")
            .is_forbidden()
    );

    // 3. P1: Mountable secrets policy on Pod Create.
    let mut strict_ok = make_pod("default", "p-ok", vec![simple_container("c", "img:1")]);
    strict_ok.spec.service_account_name = "strict-sa".to_owned();
    strict_ok.spec.volumes.push(Volume {
        name: "v".to_owned(),
        volume_source: VolumeSource {
            secret: Some(Box::new(SecretVolumeSource {
                secret_name: "allowed-secret".to_owned(),
                ..SecretVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    let mut strict_ok_obj = AdmissionObject::pod(strict_ok);
    chain
        .admit(&create_attrs, &mut strict_ok_obj, None, &state)
        .expect("allowed mountable secret must pass");

    let mut strict_bad = make_pod("default", "p-bad", vec![simple_container("c", "img:1")]);
    strict_bad.spec.service_account_name = "strict-sa".to_owned();
    strict_bad.spec.volumes.push(Volume {
        name: "v".to_owned(),
        volume_source: VolumeSource {
            secret: Some(Box::new(SecretVolumeSource {
                secret_name: "forbidden-secret".to_owned(),
                ..SecretVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    let mut strict_bad_obj = AdmissionObject::pod(strict_bad);
    assert!(
        chain
            .admit(&create_attrs, &mut strict_bad_obj, None, &state)
            .expect_err("unreferenced secret must be rejected under enforce-mountable-secrets")
            .is_forbidden()
    );

    // 4. P1: pods/ephemeralcontainers Update validates SA + secret references.
    let eph_attrs = AdmissionAttributes::for_pod(
        "default",
        "p-eph",
        AdmissionOperation::Update,
        Identity::apiserver(),
    )
    .with_subresource(Subresource::EphemeralContainers);

    let mut eph_bad = make_pod("default", "p-eph", vec![simple_container("c", "img:1")]);
    eph_bad.spec.service_account_name = "strict-sa".to_owned();
    eph_bad.spec.ephemeral_containers.push(EphemeralContainer {
        ephemeral_container_common: EphemeralContainerCommon {
            name: "dbg".to_owned(),
            image: "alpine:3.20".to_owned(),
            env: vec![EnvVar {
                name: "PASS".to_owned(),
                value: String::new(),
                value_from: Some(Box::new(EnvVarSource {
                    secret_key_ref: Some(Box::new(SecretKeySelector {
                        local_object_reference: LocalObjectReference {
                            name: "forbidden-secret".to_owned(),
                        },
                        key: "k".to_owned(),
                        optional: None,
                    })),
                    ..EnvVarSource::default()
                })),
            }],
            ..EphemeralContainerCommon::default()
        },
        target_container_name: "c".to_owned(),
    });
    let mut eph_bad_obj = AdmissionObject::pod(eph_bad);
    assert!(
        chain
            .admit(&eph_attrs, &mut eph_bad_obj, None, &state)
            .expect_err("ephemeral container referencing disallowed secret must fail")
            .is_forbidden()
    );

    let mut eph_ok = make_pod("default", "p-eph", vec![simple_container("c", "img:1")]);
    eph_ok.spec.service_account_name = "strict-sa".to_owned();
    eph_ok.spec.ephemeral_containers.push(EphemeralContainer {
        ephemeral_container_common: EphemeralContainerCommon {
            name: "dbg".to_owned(),
            image: "alpine:3.20".to_owned(),
            env_from: vec![EnvFromSource {
                secret_ref: Some(Box::new(SecretEnvSource {
                    local_object_reference: LocalObjectReference {
                        name: "allowed-secret".to_owned(),
                    },
                    optional: None,
                })),
                ..EnvFromSource::default()
            }],
            ..EphemeralContainerCommon::default()
        },
        target_container_name: "c".to_owned(),
    });
    let mut eph_ok_obj = AdmissionObject::pod(eph_ok);
    chain
        .admit(&eph_attrs, &mut eph_ok_obj, None, &state)
        .expect("ephemeral container referencing allowed secret must pass");
}

#[test]
fn limit_ranger_sidecars_pod_level_exact_ratio_pvc_resize_deletion_and_annotation() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "comprehensive".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![
                    LimitRangeItem {
                        type_: LIMIT_TYPE_CONTAINER.to_owned(),
                        default: Some(res_map(&[("cpu", "500m"), ("memory", "256Mi")])),
                        default_request: Some(res_map(&[("cpu", "200m"), ("memory", "128Mi")])),
                        max_limit_request_ratio: Some(res_map(&[("cpu", "4")])),
                        ..LimitRangeItem::default()
                    },
                    LimitRangeItem {
                        type_: LIMIT_TYPE_POD.to_owned(),
                        max: Some(res_map(&[("cpu", "1500m"), ("memory", "1Gi")])),
                        ..LimitRangeItem::default()
                    },
                    LimitRangeItem {
                        type_: LIMIT_TYPE_PVC.to_owned(),
                        min: Some(res_map(&[("storage", "1Gi")])),
                        max: Some(res_map(&[("storage", "10Gi")])),
                        ..LimitRangeItem::default()
                    },
                ]),
            },
            ..LimitRange::default()
        },
    );

    let create_attrs = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );

    // 1. P2: kubernetes.io/limit-ranger annotation emitted when defaults are applied.
    let mut ann_pod = AdmissionObject::pod(make_pod(
        "default",
        "p",
        vec![simple_container("web", "nginx:1.27")],
    ));
    chain
        .admit(&create_attrs, &mut ann_pod, None, &state)
        .expect("defaulted pod passes");
    let ann = ann_pod
        .metadata()
        .annotations
        .as_ref()
        .and_then(|m| m.get(LIMIT_RANGER_ANNOTATION))
        .expect("limit-ranger annotation must be set");
    assert!(ann.starts_with("LimitRanger plugin set:"));
    assert!(ann.contains("cpu, memory request for container web"));
    assert!(ann.contains("cpu, memory limit for container web"));

    // 2. P1: Sidecar init container (restartPolicy=Always) is SUMMED with app container!
    let make_c = |name: &str, cpu_req: &str, cpu_lim: &str, mem: &str| {
        let mut c = simple_container(name, "img:1");
        c.resources = ResourceRequirements {
            requests: Some(res_map(&[("cpu", cpu_req), ("memory", mem)])),
            limits: Some(res_map(&[("cpu", cpu_lim), ("memory", mem)])),
            ..ResourceRequirements::default()
        };
        c
    };
    let mut sidecar = make_c("envoy", "1", "1", "256Mi");
    sidecar.restart_policy = Some("Always".to_owned());
    let app = make_c("app", "1", "1", "256Mi");

    let mut sidecar_pod = make_pod("default", "sidecar", vec![app.clone()]);
    sidecar_pod.spec.init_containers.push(sidecar);
    let mut sidecar_obj = AdmissionObject::pod(sidecar_pod);
    assert!(
        chain
            .admit(&create_attrs, &mut sidecar_obj, None, &state)
            .expect_err("sidecar 1 CPU + app 1 CPU = 2 CPU > 1500m Pod max")
            .is_forbidden()
    );

    // Regular init container (no restartPolicy) takes max(1, 1) = 1 CPU <= 1500m -> ALLOWED!
    let reg_init = make_c("setup", "1", "1", "256Mi");
    let mut reg_init_pod = make_pod("default", "reg-init", vec![app.clone()]);
    reg_init_pod.spec.init_containers.push(reg_init);
    let mut reg_init_obj = AdmissionObject::pod(reg_init_pod);
    chain
        .admit(&create_attrs, &mut reg_init_obj, None, &state)
        .expect("regular init 1 CPU + app 1 CPU = max(1,1) = 1 <= 1500m");

    // 3. P1 & v1.37.3 alignment: Pod-level spec.resources overrides ONLY cpu & memory
    //    (NOT hugepages-* per upstream limitranger/admission.go:677-689).
    let mut pod_level = make_pod("default", "pod-level", vec![app]);
    pod_level.spec.resources = Some(Box::new(ResourceRequirements {
        requests: Some(res_map(&[("cpu", "2"), ("memory", "256Mi")])),
        limits: Some(res_map(&[("cpu", "2"), ("memory", "256Mi")])),
        ..ResourceRequirements::default()
    }));
    let mut pod_level_obj = AdmissionObject::pod(pod_level);
    assert!(
        chain
            .admit(&create_attrs, &mut pod_level_obj, None, &state)
            .expect_err("pod-level 2 CPU overrides 1 CPU container and exceeds 1500m max")
            .is_forbidden()
    );

    // Verify pod-level `hugepages-2Mi` does NOT override container-summed hugepages (v1.37.3):
    // (a) Container uses 2Mi (<= 4Mi max) while Pod-level specifies 8Mi -> ALLOWED.
    // (b) Two containers sum to 6Mi (> 4Mi max) while Pod-level specifies 2Mi -> REJECTED.
    let mut hp_state = FakeClusterState::with_defaults();
    hp_state.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "hp-limits".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![LimitRangeItem {
                    type_: LIMIT_TYPE_POD.to_owned(),
                    max: Some(res_map(&[("hugepages-2Mi", "4Mi")])),
                    ..LimitRangeItem::default()
                }]),
            },
            ..LimitRange::default()
        },
    );
    let mut hp_c_small = simple_container("c", "img:1");
    hp_c_small.resources = ResourceRequirements {
        requests: Some(res_map(&[("hugepages-2Mi", "2Mi")])),
        limits: Some(res_map(&[("hugepages-2Mi", "2Mi")])),
        ..ResourceRequirements::default()
    };
    let mut hp_pod_allowed = make_pod("default", "hp-ok", vec![hp_c_small]);
    hp_pod_allowed.spec.resources = Some(Box::new(ResourceRequirements {
        requests: Some(res_map(&[("hugepages-2Mi", "8Mi")])),
        limits: Some(res_map(&[("hugepages-2Mi", "8Mi")])),
        ..ResourceRequirements::default()
    }));
    let mut hp_ok_obj = AdmissionObject::pod(hp_pod_allowed);
    chain
        .admit(&create_attrs, &mut hp_ok_obj, None, &hp_state)
        .expect("pod-level hugepages-2Mi must NOT override container-summed 2Mi <= 4Mi");

    let mut hp_c1 = simple_container("c1", "img:1");
    hp_c1.resources = ResourceRequirements {
        requests: Some(res_map(&[("hugepages-2Mi", "4Mi")])),
        limits: Some(res_map(&[("hugepages-2Mi", "4Mi")])),
        ..ResourceRequirements::default()
    };
    let mut hp_c2 = simple_container("c2", "img:1");
    hp_c2.resources = ResourceRequirements {
        requests: Some(res_map(&[("hugepages-2Mi", "2Mi")])),
        limits: Some(res_map(&[("hugepages-2Mi", "2Mi")])),
        ..ResourceRequirements::default()
    };
    let mut hp_pod_exceeded = make_pod("default", "hp-bad", vec![hp_c1, hp_c2]);
    hp_pod_exceeded.spec.resources = Some(Box::new(ResourceRequirements {
        requests: Some(res_map(&[("hugepages-2Mi", "2Mi")])),
        limits: Some(res_map(&[("hugepages-2Mi", "2Mi")])),
        ..ResourceRequirements::default()
    }));
    let mut hp_bad_obj = AdmissionObject::pod(hp_pod_exceeded);
    assert!(
        chain
            .admit(&create_attrs, &mut hp_bad_obj, None, &hp_state)
            .expect_err(
                "container-summed hugepages-2Mi (6Mi > 4Mi) must NOT be masked by pod-level 2Mi"
            )
            .is_forbidden()
    );

    // 4. P1: limit == 0 with request > 0 MUST be rejected for maxLimitRequestRatio!
    let mut zero_lim_c = simple_container("z", "img:1");
    zero_lim_c.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "100m"), ("memory", "64Mi")])),
        limits: Some(res_map(&[("cpu", "0"), ("memory", "64Mi")])),
        ..ResourceRequirements::default()
    };
    let mut zero_lim_obj = AdmissionObject::pod(make_pod("default", "z", vec![zero_lim_c]));
    assert!(
        chain
            .admit(&create_attrs, &mut zero_lim_obj, None, &state)
            .expect_err("limit == 0 with request > 0 must fail ratio check")
            .is_forbidden()
    );

    // 5. P1: Exact 256-bit ratio check & unrepresentable huge quantity fails closed!
    let mut huge_state = FakeClusterState::with_defaults();
    huge_state.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "ratio-only".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![LimitRangeItem {
                    type_: LIMIT_TYPE_CONTAINER.to_owned(),
                    max_limit_request_ratio: Some(res_map(&[("memory", "2")])),
                    ..LimitRangeItem::default()
                }]),
            },
            ..LimitRange::default()
        },
    );
    // 3e20 / 1e20 = 3 > 2 (overflows i64 milli, exact in 256-bit nanos -> rejected!).
    let mut big_bad_c = simple_container("big", "img:1");
    big_bad_c.resources = ResourceRequirements {
        requests: Some(res_map(&[("memory", "1e20")])),
        limits: Some(res_map(&[("memory", "3e20")])),
        ..ResourceRequirements::default()
    };
    let mut big_bad_obj = AdmissionObject::pod(make_pod("default", "big-bad", vec![big_bad_c]));
    assert!(
        chain
            .admit(&create_attrs, &mut big_bad_obj, None, &huge_state)
            .expect_err("3e20 / 1e20 > 2 must be rejected")
            .is_forbidden()
    );

    // Unrepresentable astronomically large quantity (1e40) fails closed (never silently passed!).
    let mut astro_c = simple_container("astro", "img:1");
    astro_c.resources = ResourceRequirements {
        requests: Some(res_map(&[("memory", "1e40")])),
        limits: Some(res_map(&[("memory", "1e40")])),
        ..ResourceRequirements::default()
    };
    let mut astro_obj = AdmissionObject::pod(make_pod("default", "astro", vec![astro_c]));
    assert!(
        chain
            .admit(&create_attrs, &mut astro_obj, None, &huge_state)
            .expect_err("unrepresentable 1e40 ratio must fail closed")
            .is_forbidden()
    );

    // Overflowing container sum (`checked_add` returns None) must fail closed rather than dropping contribution!
    let mut sum_c1 = simple_container("s1", "img:1");
    sum_c1.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "100m"), ("memory", "1e9000")])),
        limits: Some(res_map(&[("cpu", "100m"), ("memory", "1e9000")])),
        ..ResourceRequirements::default()
    };
    let mut sum_c2 = simple_container("s2", "img:1");
    sum_c2.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "100m"), ("memory", "1")])),
        limits: Some(res_map(&[("cpu", "100m"), ("memory", "1")])),
        ..ResourceRequirements::default()
    };
    let mut overflow_sum_obj =
        AdmissionObject::pod(make_pod("default", "overflow-sum", vec![sum_c1, sum_c2]));
    assert!(
        chain
            .admit(&create_attrs, &mut overflow_sum_obj, None, &state)
            .expect_err("overflowing container sum must fail closed")
            .is_forbidden()
    );

    // 6. P1: Ordinary Pod Update does NOT re-run LimitRanger; pods/resize DOES;
    //    deleting Pod (old_object.metadata.deletionTimestamp set) is EXEMPT!
    let oversized_pod = make_pod(
        "default",
        "existing",
        vec![make_c("app", "1", "2", "256Mi")],
    );
    let old_ordinary_obj = AdmissionObject::pod(oversized_pod.clone());
    let mut ordinary_update_obj = AdmissionObject::pod(oversized_pod.clone());
    let ordinary_update = AdmissionAttributes::for_pod(
        "default",
        "existing",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    chain
        .admit(
            &ordinary_update,
            &mut ordinary_update_obj,
            Some(&old_ordinary_obj),
            &state,
        )
        .expect("ordinary Pod Update must not re-validate LimitRanger");

    let resize_update = AdmissionAttributes::for_pod(
        "default",
        "existing",
        AdmissionOperation::Update,
        Identity::apiserver(),
    )
    .with_subresource(Subresource::Resize);
    let mut resize_obj = AdmissionObject::pod(oversized_pod.clone());
    // v1.38 `PodValidateLimitFunc` skips the values a resize leaves as stored,
    // so the stored Pod holds others.
    let small_pod = make_pod(
        "default",
        "existing",
        vec![make_c("app", "100m", "100m", "64Mi")],
    );
    let old_small_obj = AdmissionObject::pod(small_pod);
    assert!(
        chain
            .admit(
                &resize_update,
                &mut resize_obj,
                Some(&old_small_obj),
                &state
            )
            .expect_err("pods/resize exceeding Pod max must be rejected")
            .is_forbidden()
    );

    // Deleting Pod (deletionTimestamp set on old_object) is exempt even on pods/resize!
    let mut deleting_old_pod = oversized_pod.clone();
    deleting_old_pod.metadata.deletion_timestamp = Some(Time::default());
    let deleting_old_obj = AdmissionObject::pod(deleting_old_pod);
    let mut deleting_obj = AdmissionObject::pod(oversized_pod);
    chain
        .admit(
            &resize_update,
            &mut deleting_obj,
            Some(&deleting_old_obj),
            &state,
        )
        .expect("Pod with deletionTimestamp on old_object must be exempt from LimitRanger");

    // 7. P1: PVC storage min/max enforcement on Create and Update!
    let pvc_gvr = GroupVersionResource::core_v1("persistentvolumeclaims");
    let make_pvc = |storage: &str| {
        AdmissionObject::persistent_volume_claim(PersistentVolumeClaim {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "vol-0".to_owned(),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeClaimSpec {
                resources: VolumeResourceRequirements {
                    requests: Some(res_map(&[("storage", storage)])),
                    ..VolumeResourceRequirements::default()
                },
                ..PersistentVolumeClaimSpec::default()
            },
            ..PersistentVolumeClaim::default()
        })
    };
    let pvc_create = AdmissionAttributes::new(
        pvc_gvr.clone(),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("default")
    .with_name("vol-0");
    let pvc_update =
        AdmissionAttributes::new(pvc_gvr, AdmissionOperation::Update, Identity::apiserver())
            .with_namespace("default")
            .with_name("vol-0");

    chain
        .admit(&pvc_create, &mut make_pvc("5Gi"), None, &state)
        .expect("5Gi PVC within [1Gi, 10Gi] passes");
    assert!(
        chain
            .admit(&pvc_create, &mut make_pvc("512Mi"), None, &state)
            .expect_err("512Mi PVC below 1Gi min fails")
            .is_forbidden()
    );
    assert!(
        chain
            .admit(&pvc_update, &mut make_pvc("20Gi"), None, &state)
            .expect_err("20Gi PVC above 10Gi max fails on Update")
            .is_forbidden()
    );
}

#[test]
fn priority_no_class_preemption_update_preservation_and_unique_global_default() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    let create_attrs = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );

    // 1. No priorityClassName & no global default -> rejects mismatched explicit preemptionPolicy.
    let mut bad_preempt = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    bad_preempt.spec.preemption_policy = Some("Never".to_owned());
    let mut bad_preempt_obj = AdmissionObject::pod(bad_preempt);
    let err = chain
        .admit(&create_attrs, &mut bad_preempt_obj, None, &state)
        .expect_err("mismatched preemptionPolicy with no default class must fail");
    assert!(err.is_forbidden());
    assert_eq!(err.plugin(), BuiltinPlugin::Priority.as_str());

    // 2. Pod Update preserves omitted priority & preemptionPolicy from old_pod.
    let mut old_pod = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    old_pod.spec.priority = Some(1000);
    old_pod.spec.preemption_policy = Some("Never".to_owned());
    let old_obj = AdmissionObject::pod(old_pod);

    let mut new_pod = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    new_pod.spec.priority = None;
    new_pod.spec.preemption_policy = None;
    let mut new_obj = AdmissionObject::pod(new_pod);
    let update_attrs = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    chain
        .admit(&update_attrs, &mut new_obj, Some(&old_obj), &state)
        .expect("pod update preserves priority");
    let updated = new_obj.as_pod().expect("pod");
    assert_eq!(updated.spec.priority, Some(1000));
    assert_eq!(updated.spec.preemption_policy.as_deref(), Some("Never"));

    // 3. PriorityClass globalDefault uniqueness on Create & Update.
    let pc_gvr = GroupVersionResource::new("scheduling.k8s.io", "v1", "priorityclasses");
    let pc_create = AdmissionAttributes::new(
        pc_gvr.clone(),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_name("second-default");
    let mut first_pc = AdmissionObject::priority_class(PriorityClass {
        metadata: ObjectMeta {
            name: "first-default".to_owned(),
            ..ObjectMeta::default()
        },
        value: 100,
        global_default: true,
        preemption_policy: None,
    });
    // Allowed when no global default exists yet.
    chain
        .admit(
            &AdmissionAttributes::new(
                pc_gvr.clone(),
                AdmissionOperation::Create,
                Identity::apiserver(),
            )
            .with_name("first-default"),
            &mut first_pc,
            None,
            &state,
        )
        .expect("first globalDefault PriorityClass must pass");

    state
        .add_priority_class(PriorityClassInfo::new("first-default", 100).with_global_default(true));

    // Creating a second globalDefault PriorityClass -> 403 Forbidden.
    let mut second_pc = AdmissionObject::priority_class(PriorityClass {
        metadata: ObjectMeta {
            name: "second-default".to_owned(),
            ..ObjectMeta::default()
        },
        value: 200,
        global_default: true,
        preemption_policy: None,
    });
    let err_dup = chain
        .admit(&pc_create, &mut second_pc, None, &state)
        .expect_err("duplicate globalDefault PriorityClass must be forbidden");
    assert!(err_dup.is_forbidden());
    assert_eq!(err_dup.plugin(), BuiltinPlugin::Priority.as_str());

    // Updating the SAME globalDefault PriorityClass is allowed, while flipping another one to true is forbidden.
    chain
        .admit(
            &AdmissionAttributes::new(
                pc_gvr.clone(),
                AdmissionOperation::Update,
                Identity::apiserver(),
            )
            .with_name("first-default"),
            &mut first_pc,
            None,
            &state,
        )
        .expect("updating existing globalDefault PriorityClass is allowed");
    assert!(
        chain
            .admit(
                &AdmissionAttributes::new(
                    pc_gvr,
                    AdmissionOperation::Update,
                    Identity::apiserver()
                )
                .with_name("second-default"),
                &mut second_pc,
                None,
                &state,
            )
            .expect_err("marking another PriorityClass globalDefault on Update must fail")
            .is_forbidden()
    );
}

#[test]
fn default_toleration_seconds_key_effect_matching_and_update() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();

    // 1. Key + effect matching ignores operator and value (upstream admission.go:144).
    let mut pod = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    pod.spec.tolerations.push(Toleration {
        key: TAINT_NODE_NOT_READY.to_owned(),
        operator: "Equal".to_owned(),
        value: "non-empty".to_owned(),
        effect: TAINT_EFFECT_NO_EXECUTE.to_owned(),
        toleration_seconds: Some(10),
    });
    let create_attrs = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut obj = AdmissionObject::pod(pod);
    chain
        .admit(&create_attrs, &mut obj, None, &state)
        .expect("admit");
    let tols = &obj.as_pod().expect("pod").spec.tolerations;
    assert_eq!(tols.len(), 2);
    assert_eq!(
        tols.iter()
            .filter(|t| t.key == TAINT_NODE_NOT_READY)
            .count(),
        1,
        "key+effect match must suppress duplicate not-ready toleration regardless of operator/value"
    );

    // 2. Runs on Pod Update as well as Create.
    let update_attrs = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    let mut bare_update = AdmissionObject::pod(make_pod(
        "default",
        "p",
        vec![simple_container("c", "img:1")],
    ));
    let old_bare_update = bare_update.clone();
    chain
        .admit(
            &update_attrs,
            &mut bare_update,
            Some(&old_bare_update),
            &state,
        )
        .expect("pod update injects default tolerations");
    assert_eq!(bare_update.as_pod().expect("pod").spec.tolerations.len(), 2);
}

// ============================================================================
// 8b. R3 Hardening Regression Tests (4 P1 + 1 P2 + v1.37.3 Alignment)
// ============================================================================

#[test]
fn node_restriction_token_request_audience_validation_v1_37() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");

    let mut pod_n1 = make_pod("default", "pod-aud", vec![simple_container("c", "img:1")]);
    pod_n1.metadata.uid = "pod-aud-uid".to_owned();
    pod_n1.spec.node_name = "node-1".to_owned();
    pod_n1.spec.volumes.push(Volume {
        name: "vault-token".to_owned(),
        volume_source: VolumeSource {
            projected: Some(Box::new(ProjectedVolumeSource {
                sources: Some(vec![VolumeProjection {
                    service_account_token: Some(Box::new(ServiceAccountTokenProjection {
                        audience: "https://vault.example.com".to_owned(),
                        expiration_seconds: Some(3600),
                        path: "token".to_owned(),
                        user: None,
                    })),
                    ..VolumeProjection::default()
                }]),
                ..ProjectedVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    pod_n1.spec.volumes.push(Volume {
        name: "csi-vol".to_owned(),
        volume_source: VolumeSource {
            csi: Some(Box::new(CSIVolumeSource {
                driver: "secrets.csi.example.com".to_owned(),
                ..CSIVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    state.add_pod(pod_n1);
    state.add_csi_driver_token_audience("secrets.csi.example.com", "https://csi.example.com");
    state.authorize_node_token_audience(
        "node-1",
        "default",
        "default",
        "https://authz-hook.example.com",
    );

    let tr_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("serviceaccounts"),
        AdmissionOperation::Create,
        node1_id,
    )
    .with_namespace("default")
    .with_name("default")
    .with_subresource(Subresource::Token);

    let make_tr = |audiences: Option<Vec<&str>>| {
        AdmissionObject::token_request(TokenRequest {
            spec: TokenRequestSpec {
                audiences: audiences.map(|v| v.into_iter().map(str::to_owned).collect()),
                bound_object_ref: Some(Box::new(BoundObjectReference {
                    kind: "Pod".to_owned(),
                    api_version: "v1".to_owned(),
                    name: "pod-aud".to_owned(),
                    uid: "pod-aud-uid".to_owned(),
                })),
                ..TokenRequestSpec::default()
            },
            ..TokenRequest::default()
        })
    };

    // 1. 2 audiences -> 403 Forbidden (even if both are allowed individually).
    let mut two_auds = make_tr(Some(vec![
        "https://vault.example.com",
        "https://csi.example.com",
    ]));
    let err_two = chain
        .admit(&tr_attrs, &mut two_auds, None, &state)
        .expect_err("node requesting >1 audience must be forbidden");
    assert!(err_two.is_forbidden());
    assert_eq!(err_two.status_code(), 403);
    assert_eq!(err_two.plugin(), BuiltinPlugin::NodeRestriction.as_str());

    // 2. Single unreferenced non-empty audience -> 403 Forbidden.
    let mut unref_aud = make_tr(Some(vec!["https://evil.example.com"]));
    let err_unref = chain
        .admit(&tr_attrs, &mut unref_aud, None, &state)
        .expect_err("single unreferenced audience must be forbidden");
    assert!(err_unref.is_forbidden());
    assert_eq!(err_unref.status_code(), 403);
    assert_eq!(err_unref.plugin(), BuiltinPlugin::NodeRestriction.as_str());

    // 3. Empty audiences (None, Some([]), or Some([""])) -> Allowed (default cluster API audience).
    for auds in [None, Some(vec![]), Some(vec![""])] {
        let mut tr = make_tr(auds);
        chain
            .admit(&tr_attrs, &mut tr, None, &state)
            .expect("empty/default audience must be allowed");
    }

    // 4. Single audience matching Pod projected serviceAccountToken volume -> Allowed.
    let mut projected_tr = make_tr(Some(vec!["https://vault.example.com"]));
    chain
        .admit(&tr_attrs, &mut projected_tr, None, &state)
        .expect("pod-projected matching audience must be allowed");

    // 5. Single audience matching Pod CSI volume driver tokenRequests -> Allowed.
    let mut csi_tr = make_tr(Some(vec!["https://csi.example.com"]));
    chain
        .admit(&tr_attrs, &mut csi_tr, None, &state)
        .expect("pod CSI driver matching audience must be allowed");

    // 6. Single audience authorized via ClusterStateLookup hook -> Allowed.
    let mut authz_tr = make_tr(Some(vec!["https://authz-hook.example.com"]));
    chain
        .admit(&tr_attrs, &mut authz_tr, None, &state)
        .expect("explicitly authorized node token audience must be allowed");
}

#[test]
fn node_restriction_fails_closed_on_pod_certificate_requests() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");
    let pcr_gvr = GroupVersionResource::new("certificates.k8s.io", "v1", "podcertificaterequests");

    for op in [
        AdmissionOperation::Create,
        AdmissionOperation::Update,
        AdmissionOperation::Delete,
        AdmissionOperation::Connect,
    ] {
        let attrs = AdmissionAttributes::new(pcr_gvr.clone(), op, node1_id.clone())
            .with_namespace("default")
            .with_name("pcr-1");
        let mut obj = AdmissionObject::other(ObjectMeta {
            namespace: "default".to_owned(),
            name: "pcr-1".to_owned(),
            ..ObjectMeta::default()
        });
        let err = chain
            .admit(&attrs, &mut obj, None, &state)
            .expect_err("node caller on podcertificaterequests must fail closed with 403");
        assert!(err.is_forbidden());
        assert_eq!(err.status_code(), 403);
        assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());
    }

    // Non-node callers are NOT blocked by NodeRestriction.
    let admin_attrs =
        AdmissionAttributes::new(pcr_gvr, AdmissionOperation::Create, Identity::apiserver())
            .with_namespace("default")
            .with_name("pcr-1");
    let mut obj = AdmissionObject::other(ObjectMeta {
        namespace: "default".to_owned(),
        name: "pcr-1".to_owned(),
        ..ObjectMeta::default()
    });
    chain
        .admit(&admin_attrs, &mut obj, None, &state)
        .expect("non-node caller on podcertificaterequests must be allowed");
}

#[test]
fn subresource_custom_wire_names_canonicalized_and_enforced_identically() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");

    // Helper that constructs attributes via BOTH `with_subresource(Custom(...))`
    // and direct struct-field mutation `attrs.subresource = Some(Custom(...))`
    // so both constructor canonicalization and chain/plugin dispatch are proven!
    let custom_variants = |base: &AdmissionAttributes, name: &str| {
        let via_builder = base
            .clone()
            .with_subresource(Subresource::Custom(name.to_owned()));
        let mut via_field = base.clone();
        via_field.subresource = Some(Subresource::Custom(name.to_owned()));
        [via_builder, via_field]
    };

    // Verify builder canonicalization directly.
    let probe = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    assert_eq!(
        probe
            .clone()
            .with_subresource(Subresource::Custom("token".to_owned()))
            .subresource,
        Some(Subresource::Token)
    );
    assert_eq!(
        probe
            .clone()
            .with_subresource(Subresource::Custom("ephemeralcontainers".to_owned()))
            .subresource,
        Some(Subresource::EphemeralContainers)
    );
    assert_eq!(
        probe
            .clone()
            .with_subresource(Subresource::Custom("resize".to_owned()))
            .subresource,
        Some(Subresource::Resize)
    );
    assert_eq!(
        probe
            .clone()
            .with_subresource(Subresource::Custom("status".to_owned()))
            .subresource,
        Some(Subresource::Status)
    );
    assert_eq!(
        probe
            .clone()
            .with_subresource(Subresource::Custom("eviction".to_owned()))
            .subresource,
        Some(Subresource::Eviction)
    );
    assert_eq!(
        probe
            .with_subresource(Subresource::Custom(String::new()))
            .subresource,
        None
    );

    // 1. Custom("token") on serviceaccounts -> NodeRestriction rejects unbound TokenRequest (403).
    let tr_base = AdmissionAttributes::new(
        GroupVersionResource::core_v1("serviceaccounts"),
        AdmissionOperation::Create,
        node1_id.clone(),
    )
    .with_namespace("default")
    .with_name("default");
    for attrs in custom_variants(&tr_base, "token") {
        let mut unbound_tr = AdmissionObject::token_request(TokenRequest::default());
        let err = chain
            .admit(&attrs, &mut unbound_tr, None, &state)
            .expect_err("Custom(\"token\") must enforce NodeRestriction identically to Token");
        assert!(err.is_forbidden());
        assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());
    }

    // 2. Custom("ephemeralcontainers") on pods Update -> ServiceAccount enforces mountable secrets (403).
    state.add_service_account(
        "default",
        "restricted-sa",
        ServiceAccountInfo::new("uid-r")
            .with_secrets(["allowed-sec"])
            .with_enforce_mountable_secrets(true),
    );
    let mut ephem_pod = make_pod("default", "p-ephem", vec![simple_container("app", "img:1")]);
    ephem_pod.spec.service_account_name = "restricted-sa".to_owned();
    ephem_pod
        .spec
        .ephemeral_containers
        .push(EphemeralContainer {
            ephemeral_container_common: EphemeralContainerCommon {
                name: "dbg".to_owned(),
                image: "busybox".to_owned(),
                env: vec![EnvVar {
                    name: "SECRET".to_owned(),
                    value: String::new(),
                    value_from: Some(Box::new(EnvVarSource {
                        secret_key_ref: Some(Box::new(SecretKeySelector {
                            local_object_reference: LocalObjectReference {
                                name: "forbidden-sec".to_owned(),
                            },
                            key: "k".to_owned(),
                            optional: None,
                        })),
                        ..EnvVarSource::default()
                    })),
                }],
                ..EphemeralContainerCommon::default()
            },
            target_container_name: String::new(),
        });
    let ephem_base = AdmissionAttributes::for_pod(
        "default",
        "p-ephem",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    for attrs in custom_variants(&ephem_base, "ephemeralcontainers") {
        let mut obj = AdmissionObject::pod(ephem_pod.clone());
        let err = chain.admit(&attrs, &mut obj, None, &state).expect_err(
            "Custom(\"ephemeralcontainers\") must enforce ServiceAccount secret checks",
        );
        assert!(err.is_forbidden());
        assert_eq!(err.plugin(), BuiltinPlugin::ServiceAccount.as_str());
    }

    // 3. Custom("resize") on pods Update -> LimitRanger enforces Pod max (403).
    state.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "pod-max".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![LimitRangeItem {
                    type_: LIMIT_TYPE_POD.to_owned(),
                    max: Some(res_map(&[("cpu", "1")])),
                    ..LimitRangeItem::default()
                }]),
            },
            ..LimitRange::default()
        },
    );
    let mut big_c = simple_container("app", "img:1");
    big_c.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "2")])),
        limits: Some(res_map(&[("cpu", "2")])),
        ..ResourceRequirements::default()
    };
    let big_pod = make_pod("default", "p-resize", vec![big_c]);
    // v1.38 `PodValidateLimitFunc` only checks what the resize changes.
    let small_c = simple_container("app", "img:1");
    let old_small_pod = AdmissionObject::pod(make_pod("default", "p-resize", vec![small_c]));
    let resize_base = AdmissionAttributes::for_pod(
        "default",
        "p-resize",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    for attrs in custom_variants(&resize_base, "resize") {
        let mut obj = AdmissionObject::pod(big_pod.clone());
        let err = chain
            .admit(&attrs, &mut obj, Some(&old_small_pod), &state)
            .expect_err("Custom(\"resize\") must enforce LimitRanger identically to Resize");
        assert!(err.is_forbidden());
        assert_eq!(err.plugin(), BuiltinPlugin::LimitRanger.as_str());
    }

    // 4. Custom("status") on pods Update -> NodeRestriction allows own-node status & blocks label edit.
    let mut pod_n1 = make_pod("default", "p-st", vec![simple_container("c", "img:1")]);
    pod_n1.spec.node_name = "node-1".to_owned();
    let old_st = AdmissionObject::pod(pod_n1.clone());
    let status_base = AdmissionAttributes::for_pod(
        "default",
        "p-st",
        AdmissionOperation::Update,
        node1_id.clone(),
    );
    for attrs in custom_variants(&status_base, "status") {
        let mut ok_obj = AdmissionObject::pod(pod_n1.clone());
        chain
            .admit(&attrs, &mut ok_obj, Some(&old_st), &state)
            .expect("Custom(\"status\") on own pod must be allowed");

        let mut relabeled = pod_n1.clone();
        relabeled.metadata.labels = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
        let mut bad_obj = AdmissionObject::pod(relabeled);
        let err = chain
            .admit(&attrs, &mut bad_obj, Some(&old_st), &state)
            .expect_err("Custom(\"status\") must forbid label edits identically to Status");
        assert!(err.is_forbidden());
        assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());
    }

    // 5. Custom("eviction") on pods Create -> NodeRestriction allows own-node & forbids other-node.
    let mut pod_n2 = make_pod("default", "p-n2", vec![simple_container("c", "img:1")]);
    pod_n2.spec.node_name = "node-2".to_owned();
    state.add_pod(pod_n1);
    state.add_pod(pod_n2);
    let evict_own_base = AdmissionAttributes::for_pod(
        "default",
        "p-st",
        AdmissionOperation::Create,
        node1_id.clone(),
    );
    let evict_other_base =
        AdmissionAttributes::for_pod("default", "p-n2", AdmissionOperation::Create, node1_id);
    for attrs in custom_variants(&evict_own_base, "eviction") {
        let mut ev = AdmissionObject::eviction(Eviction {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "p-st".to_owned(),
                ..ObjectMeta::default()
            },
            ..Eviction::default()
        });
        chain
            .admit(&attrs, &mut ev, None, &state)
            .expect("Custom(\"eviction\") for own-node pod must be allowed");
    }
    for attrs in custom_variants(&evict_other_base, "eviction") {
        let mut ev = AdmissionObject::eviction(Eviction {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "p-n2".to_owned(),
                ..ObjectMeta::default()
            },
            ..Eviction::default()
        });
        let err = chain
            .admit(&attrs, &mut ev, None, &state)
            .expect_err("Custom(\"eviction\") for other-node pod must be forbidden");
        assert!(err.is_forbidden());
        assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());
    }

    // 6. Custom("") (empty string) must NOT bypass NamespaceLifecycle immortal delete guard!
    let mut ns_del = AdmissionAttributes::for_namespace(
        "kube-system",
        AdmissionOperation::Delete,
        Identity::apiserver(),
    );
    ns_del.subresource = Some(Subresource::Custom(String::new()));
    let mut ks = AdmissionObject::namespace(Namespace {
        metadata: ObjectMeta {
            name: "kube-system".to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    });
    let err_ks = chain
        .admit(&ns_del, &mut ks, None, &state)
        .expect_err("Custom(\"\") must not bypass immortal namespace delete guard");
    assert!(err_ks.is_forbidden());
    assert_eq!(err_ks.plugin(), BuiltinPlugin::NamespaceLifecycle.as_str());
}

#[test]
fn limit_ranger_deletion_exemption_checks_old_object_only() {
    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    state.add_limit_range(
        "default",
        LimitRange {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "strict".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LimitRangeSpec {
                limits: Some(vec![
                    LimitRangeItem {
                        type_: LIMIT_TYPE_POD.to_owned(),
                        max: Some(res_map(&[("cpu", "500m")])),
                        ..LimitRangeItem::default()
                    },
                    LimitRangeItem {
                        type_: LIMIT_TYPE_PVC.to_owned(),
                        max: Some(res_map(&[("storage", "5Gi")])),
                        ..LimitRangeItem::default()
                    },
                ]),
            },
            ..LimitRange::default()
        },
    );

    let mut big_c = simple_container("app", "img:1");
    big_c.resources = ResourceRequirements {
        requests: Some(res_map(&[("cpu", "2")])),
        limits: Some(res_map(&[("cpu", "2")])),
        ..ResourceRequirements::default()
    };
    let mut incoming_deleting_pod = make_pod("default", "spoof-del", vec![big_c]);
    incoming_deleting_pod.metadata.deletion_timestamp = Some(Time::default());

    // 1. Pod Create carrying deletionTimestamp on incoming object is NEVER exempted!
    let create_attrs = AdmissionAttributes::for_pod(
        "default",
        "spoof-del",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut create_obj = AdmissionObject::pod(incoming_deleting_pod.clone());
    let err_create = chain
        .admit(&create_attrs, &mut create_obj, None, &state)
        .expect_err("Create with deletionTimestamp on incoming Pod must NOT be exempted");
    assert!(err_create.is_forbidden());
    assert_eq!(err_create.plugin(), BuiltinPlugin::LimitRanger.as_str());

    // 2. pods/resize Update with deletionTimestamp on incoming object & non-deleting old_object -> NOT exempted!
    let resize_attrs = AdmissionAttributes::for_pod(
        "default",
        "spoof-del",
        AdmissionOperation::Update,
        Identity::apiserver(),
    )
    .with_subresource(Subresource::Resize);
    // Its other resources make the resize change the checked total (v1.38
    // `PodValidateLimitFunc` skips stored values).
    let non_deleting_old_obj = AdmissionObject::pod(make_pod(
        "default",
        "spoof-del",
        vec![simple_container("app", "img:1")],
    ));
    let mut resize_obj = AdmissionObject::pod(incoming_deleting_pod);
    let err_resize = chain
        .admit(
            &resize_attrs,
            &mut resize_obj,
            Some(&non_deleting_old_obj),
            &state,
        )
        .expect_err("pods/resize with deletionTimestamp only on incoming Pod must NOT be exempted");
    assert!(err_resize.is_forbidden());
    assert_eq!(err_resize.plugin(), BuiltinPlugin::LimitRanger.as_str());

    // 3. PVC Create / Update with deletionTimestamp only on incoming PVC -> NOT exempted;
    //    PVC Update with deletionTimestamp on old_object -> Exempted!
    let pvc_gvr = GroupVersionResource::core_v1("persistentvolumeclaims");
    let make_pvc = |storage: &str, deleting: bool| {
        AdmissionObject::persistent_volume_claim(PersistentVolumeClaim {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "vol".to_owned(),
                deletion_timestamp: deleting.then(Time::default),
                ..ObjectMeta::default()
            },
            spec: PersistentVolumeClaimSpec {
                resources: VolumeResourceRequirements {
                    requests: Some(res_map(&[("storage", storage)])),
                    ..VolumeResourceRequirements::default()
                },
                ..PersistentVolumeClaimSpec::default()
            },
            ..PersistentVolumeClaim::default()
        })
    };
    let pvc_create = AdmissionAttributes::new(
        pvc_gvr.clone(),
        AdmissionOperation::Create,
        Identity::apiserver(),
    )
    .with_namespace("default")
    .with_name("vol");
    let pvc_update =
        AdmissionAttributes::new(pvc_gvr, AdmissionOperation::Update, Identity::apiserver())
            .with_namespace("default")
            .with_name("vol");

    assert!(
        chain
            .admit(&pvc_create, &mut make_pvc("20Gi", true), None, &state)
            .expect_err("PVC Create with deletionTimestamp must NOT be exempted")
            .is_forbidden()
    );
    assert!(
        chain
            .admit(
                &pvc_update,
                &mut make_pvc("20Gi", true),
                Some(&make_pvc("30Gi", false)),
                &state
            )
            .expect_err("PVC Update with non-deleting old_object must NOT be exempted")
            .is_forbidden()
    );
    chain
        .admit(
            &pvc_update,
            &mut make_pvc("20Gi", false),
            Some(&make_pvc("30Gi", true)),
            &state,
        )
        .expect("PVC Update with deleting old_object must be exempted");
}

#[test]
fn priority_fails_closed_400_bad_request_on_missing_or_mistyped_inputs() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();

    // 1. Pod Update with missing old_object -> 400 BadRequest from Priority.
    let pod_update = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Update,
        Identity::apiserver(),
    );
    let mut pod_obj = AdmissionObject::pod(make_pod(
        "default",
        "p",
        vec![simple_container("c", "img:1")],
    ));
    let err_missing_old = chain
        .admit(&pod_update, &mut pod_obj, None, &state)
        .expect_err("Pod Update without old_object must return 400 BadRequest");
    assert!(err_missing_old.is_bad_request());
    assert_eq!(err_missing_old.status_code(), 400);
    assert_eq!(err_missing_old.plugin(), BuiltinPlugin::Priority.as_str());

    // 2. Pod Update with mistyped old_object -> 400 BadRequest from Priority.
    let wrong_old = AdmissionObject::other(ObjectMeta {
        namespace: "default".to_owned(),
        name: "p".to_owned(),
        ..ObjectMeta::default()
    });
    let err_wrong_old = chain
        .admit(&pod_update, &mut pod_obj, Some(&wrong_old), &state)
        .expect_err("Pod Update with mistyped old_object must return 400 BadRequest");
    assert!(err_wrong_old.is_bad_request());
    assert_eq!(err_wrong_old.status_code(), 400);
    assert_eq!(err_wrong_old.plugin(), BuiltinPlugin::Priority.as_str());

    // 3. Pod Create with mistyped object -> 400 BadRequest from Priority.
    let pod_create = AdmissionAttributes::for_pod(
        "default",
        "p",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut wrong_pod_obj = AdmissionObject::other(ObjectMeta {
        namespace: "default".to_owned(),
        name: "p".to_owned(),
        ..ObjectMeta::default()
    });
    let err_wrong_pod = chain
        .admit(&pod_create, &mut wrong_pod_obj, None, &state)
        .expect_err("Pod Create with mistyped object must return 400 BadRequest");
    assert!(err_wrong_pod.is_bad_request());
    assert_eq!(err_wrong_pod.status_code(), 400);
    assert_eq!(err_wrong_pod.plugin(), BuiltinPlugin::Priority.as_str());

    // 4. PriorityClass Create & Update with mistyped (metadata-only) payload -> 400 BadRequest.
    let pc_gvr = GroupVersionResource::new("scheduling.k8s.io", "v1", "priorityclasses");
    for op in [AdmissionOperation::Create, AdmissionOperation::Update] {
        let pc_attrs = AdmissionAttributes::new(pc_gvr.clone(), op, Identity::apiserver())
            .with_name("rogue-pc");
        let mut meta_only = AdmissionObject::other(ObjectMeta {
            name: "rogue-pc".to_owned(),
            ..ObjectMeta::default()
        });
        let err_pc = chain
            .admit(&pc_attrs, &mut meta_only, None, &state)
            .expect_err("PriorityClass with mistyped object must return 400 BadRequest");
        assert!(err_pc.is_bad_request());
        assert_eq!(err_pc.status_code(), 400);
        assert_eq!(err_pc.plugin(), BuiltinPlugin::Priority.as_str());
    }
}

#[test]
fn admission_chain_phase_ordering_runs_node_restriction_in_phase1_after_service_account() {
    let chain = AdmissionChain::new();
    let state = FakeClusterState::with_defaults();
    let node1_id = Identity::node("node-1").expect("valid node identity");

    // 1. NodeRestriction runs in admit_mutate (Phase 1), blocking unauthorized Node writes immediately.
    let other_node_attrs =
        AdmissionAttributes::for_node("node-2", AdmissionOperation::Create, node1_id.clone());
    let mut node2 = AdmissionObject::node(make_node("node-2", &[]));
    let err = chain
        .admit_mutate(&other_node_attrs, &mut node2, None, &state)
        .expect_err("admit_mutate must enforce NodeRestriction in Phase 1");
    assert!(err.is_forbidden());
    assert_eq!(err.plugin(), BuiltinPlugin::NodeRestriction.as_str());
    // TaintNodesByCondition runs AFTER NodeRestriction so node-2 was NOT mutated with a taint.
    assert!(node2.as_node().expect("node").spec.taints.is_empty());

    // 2. Precedence: ServiceAccount runs BEFORE NodeRestriction, and NodeRestriction runs BEFORE Priority!
    let mut bad_pod = make_pod("default", "p", vec![simple_container("c", "img:1")]);
    bad_pod.spec.node_name = "node-1".to_owned();
    bad_pod.spec.service_account_name = "missing-sa".to_owned();
    bad_pod.spec.priority_class_name = "missing-priority-class".to_owned();
    let pod_create =
        AdmissionAttributes::for_pod("default", "p", AdmissionOperation::Create, node1_id);
    let mut bad_pod_obj = AdmissionObject::pod(bad_pod.clone());
    let sa_err = chain
        .admit_mutate(&pod_create, &mut bad_pod_obj, None, &state)
        .expect_err("ServiceAccount must fail before NodeRestriction");
    assert_eq!(sa_err.plugin(), BuiltinPlugin::ServiceAccount.as_str());

    // With a valid SA (default), NodeRestriction rejects non-mirror pod BEFORE Priority rejects unknown class!
    bad_pod.spec.service_account_name = "default".to_owned();
    let mut nr_before_prio = AdmissionObject::pod(bad_pod);
    let nr_err = chain
        .admit_mutate(&pod_create, &mut nr_before_prio, None, &state)
        .expect_err("NodeRestriction must fail before Priority");
    assert_eq!(nr_err.plugin(), BuiltinPlugin::NodeRestriction.as_str());
}

// ============================================================================
// 9. Proptest: Mutating Chain Idempotence & Zero Panics
// ============================================================================

fn arb_toleration() -> impl Strategy<Value = Toleration> {
    (
        prop_oneof![
            Just(String::new()),
            Just(TAINT_NODE_NOT_READY.to_owned()),
            Just(TAINT_NODE_UNREACHABLE.to_owned()),
            Just("custom/key".to_owned()),
        ],
        prop_oneof![
            Just(String::new()),
            Just(TOLERATION_OP_EXISTS.to_owned()),
            Just("Equal".to_owned()),
        ],
        prop_oneof![Just(String::new()), Just("val".to_owned())],
        prop_oneof![
            Just(String::new()),
            Just(TAINT_EFFECT_NO_EXECUTE.to_owned()),
            Just(TAINT_EFFECT_NO_SCHEDULE.to_owned()),
        ],
        prop::option::of(0i64..=3600),
    )
        .prop_map(
            |(key, operator, value, effect, toleration_seconds)| Toleration {
                key,
                operator,
                value,
                effect,
                toleration_seconds,
            },
        )
}

fn arb_container() -> impl Strategy<Value = Container> {
    (
        "[a-z][a-z0-9]{0,6}",
        prop_oneof![
            Just("nginx".to_owned()),
            Just("nginx:1.27".to_owned()),
            Just("busybox:latest".to_owned()),
        ],
        any::<bool>(),
        prop::option::of(prop_oneof![
            Just("100m"),
            Just("250m"),
            Just("500m"),
            Just("1"),
        ]),
        prop::option::of(prop_oneof![Just("128Mi"), Just("256Mi"), Just("512Mi")]),
    )
        .prop_map(|(name, image, has_sa_mount, cpu_lim, mem_lim)| {
            let mut volume_mounts = Vec::new();
            if has_sa_mount {
                volume_mounts.push(VolumeMount {
                    name: "pre-mounted".to_owned(),
                    read_only: true,
                    mount_path: SERVICE_ACCOUNT_TOKEN_MOUNT_PATH.to_owned(),
                    ..VolumeMount::default()
                });
            }
            let mut limits = BTreeMap::new();
            if let Some(c) = cpu_lim {
                limits.insert("cpu".to_owned(), qty(c));
            }
            if let Some(m) = mem_lim {
                limits.insert("memory".to_owned(), qty(m));
            }
            Container {
                name,
                image,
                volume_mounts,
                resources: ResourceRequirements {
                    limits: if limits.is_empty() {
                        None
                    } else {
                        Some(limits)
                    },
                    requests: None,
                    claims: None,
                },
                ..Container::default()
            }
        })
}

fn arb_pod() -> impl Strategy<Value = Pod> {
    (
        "[a-z][a-z0-9-]{0,10}",
        prop::collection::vec(arb_container(), 0..=3),
        prop::collection::vec(arb_container(), 0..=2),
        prop::collection::vec(arb_toleration(), 0..=4),
        prop_oneof![
            Just(String::new()),
            Just("default".to_owned()),
            Just("worker-sa".to_owned()),
        ],
        prop::option::of(any::<bool>()),
        prop_oneof![
            Just(String::new()),
            Just("default-prio".to_owned()),
            Just("high-prio".to_owned()),
        ],
    )
        .prop_map(
            |(name, containers, init_containers, tolerations, sa_name, automount, prio_class)| {
                Pod {
                    metadata: ObjectMeta {
                        namespace: "default".to_owned(),
                        name,
                        ..ObjectMeta::default()
                    },
                    spec: PodSpec {
                        containers: Some(containers),
                        init_containers,
                        tolerations,
                        service_account_name: sa_name,
                        automount_service_account_token: automount,
                        priority_class_name: prio_class,
                        ..PodSpec::default()
                    },
                    ..Pod::default()
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn mutating_chain_is_strictly_idempotent_and_panic_free(pod in arb_pod()) {
        let chain = AdmissionChain::new();
        let mut state = FakeClusterState::with_defaults();
        state.add_service_account(
            "default",
            "worker-sa",
            ServiceAccountInfo::new("uid-worker")
                .with_automount(false)
                .with_image_pull_secrets(["reg-a", "reg-b"]),
        );
        state.add_priority_class(
            PriorityClassInfo::new("default-prio", 10).with_global_default(true),
        );
        state.add_priority_class(
            PriorityClassInfo::new("high-prio", 5000).with_preemption_policy("Never"),
        );
        state.add_limit_range(
            "default",
            LimitRange {
                metadata: ObjectMeta {
                    namespace: "default".to_owned(),
                    name: "defaults".to_owned(),
                    ..ObjectMeta::default()
                },
                spec: LimitRangeSpec {
                    limits: Some(vec![LimitRangeItem {
                        type_: LIMIT_TYPE_CONTAINER.to_owned(),
                        default: Some(res_map(&[("cpu", "500m"), ("memory", "256Mi")])),
                        default_request: Some(res_map(&[("cpu", "100m"), ("memory", "64Mi")])),
                        min: Some(res_map(&[("cpu", "50m"), ("memory", "32Mi")])),
                        max: Some(res_map(&[("cpu", "4"), ("memory", "2Gi")])),
                        ..LimitRangeItem::default()
                    }]),
                },
                ..LimitRange::default()
            },
        );

        let attrs = AdmissionAttributes::for_pod(
            "default",
            pod.metadata.name.clone(),
            AdmissionOperation::Create,
            Identity::apiserver(),
        );

        let mut once = AdmissionObject::pod(pod);
        let first_res = chain.admit_mutate(&attrs, &mut once, None, &state);
        prop_assert!(first_res.is_ok(), "unexpected mutate error: {:?}", first_res);

        let mut twice = once.clone();
        let second_res = chain.admit_mutate(&attrs, &mut twice, None, &state);
        prop_assert!(second_res.is_ok(), "unexpected second mutate error: {:?}", second_res);
        prop_assert_eq!(&twice, &once);

        // Full validation passes on the admitted pod as well.
        let val_res = chain.admit_validate(&attrs, &twice, None, &state);
        prop_assert!(val_res.is_ok(), "unexpected validate error: {:?}", val_res);
    }

    #[test]
    fn node_restriction_never_panics_on_arbitrary_labels(
        label_key in "[a-z0-9.-]{1,40}(/[a-z0-9._-]{1,20})?",
        label_val in "[a-z0-9._-]{0,20}",
        target_node in prop_oneof![Just("node-a"), Just("node-b")],
    ) {
        let chain = AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::NodeRestriction));
        let state = FakeClusterState::with_defaults();
        let id = Identity::node("node-a").expect("valid node identity");
        let attrs = AdmissionAttributes::for_node(target_node, AdmissionOperation::Create, id);
        let mut obj = AdmissionObject::node(make_node(target_node, &[(&label_key, &label_val)]));
        let res = chain.admit(&attrs, &mut obj, None, &state);

        if target_node != "node-a" || is_forbidden_node_label(&label_key) {
            prop_assert!(matches!(res, Err(ref e) if e.kind() == AdmissionErrorKind::Forbidden));
        } else {
            prop_assert!(res.is_ok());
        }
    }
}

#[test]
fn runtime_class_admission_rejects_missing_and_merges_overhead_and_scheduling() {
    let chain = AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::RuntimeClass));
    let mut state = FakeClusterState::with_defaults();

    // Missing RuntimeClass -> 403 Forbidden.
    let mut pod = make_pod(
        "default",
        "rc-pod",
        vec![simple_container("app", "busybox")],
    );
    pod.spec.runtime_class_name = Some("missing".to_owned());
    let attrs = AdmissionAttributes::for_pod(
        "default",
        "rc-pod",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut obj = AdmissionObject::pod(pod);
    let err = chain
        .admit(&attrs, &mut obj, None, &state)
        .expect_err("missing RuntimeClass must be forbidden");
    assert!(err.is_forbidden());
    assert_eq!(err.status_code(), 403);

    // Overhead without RuntimeClass -> 403 Forbidden.
    let mut ov_pod = make_pod(
        "default",
        "ov-pod",
        vec![simple_container("app", "busybox")],
    );
    ov_pod.spec.overhead = Some(res_map(&[("cpu", "100m")]));
    let mut ov_obj = AdmissionObject::pod(ov_pod);
    assert!(
        chain
            .admit(&attrs, &mut ov_obj, None, &state)
            .expect_err("overhead without RuntimeClass must be forbidden")
            .is_forbidden()
    );

    // Register RuntimeClass with overhead + scheduling.
    state.add_runtime_class(
        rk_admission::RuntimeClassInfo::new("gvisor", "runsc")
            .with_overhead(Some(res_map(&[("cpu", "150m"), ("memory", "64Mi")])))
            .with_scheduling(
                Some(BTreeMap::from([(
                    "sandbox".to_owned(),
                    "gvisor".to_owned(),
                )])),
                vec![Toleration {
                    key: "sandbox".to_owned(),
                    operator: "Equal".to_owned(),
                    value: "gvisor".to_owned(),
                    effect: "NoSchedule".to_owned(),
                    toleration_seconds: None,
                }],
            ),
    );

    // Admitting Pod merges overhead, nodeSelector, and tolerations idempotently.
    let mut pod = make_pod(
        "default",
        "gv-pod",
        vec![simple_container("app", "busybox")],
    );
    pod.spec.runtime_class_name = Some("gvisor".to_owned());
    pod.spec.node_selector = Some(BTreeMap::from([("tier".to_owned(), "web".to_owned())]));
    let mut obj = AdmissionObject::pod(pod);
    chain
        .admit(&attrs, &mut obj, None, &state)
        .expect("RuntimeClass admission must succeed");
    let once = obj.clone();
    chain
        .admit(&attrs, &mut obj, None, &state)
        .expect("RuntimeClass admission must be idempotent");
    assert_eq!(obj, once);
    let p = obj.as_pod().expect("pod");
    assert_eq!(
        p.spec
            .overhead
            .as_ref()
            .and_then(|m| m.get("cpu"))
            .map(Quantity::as_str),
        Some("150m")
    );
    assert_eq!(
        p.spec
            .node_selector
            .as_ref()
            .and_then(|m| m.get("sandbox"))
            .map(String::as_str),
        Some("gvisor")
    );
    assert_eq!(p.spec.tolerations.len(), 1);

    // Conflicting nodeSelector value -> 403 Forbidden.
    let mut conflict = make_pod(
        "default",
        "conflict-pod",
        vec![simple_container("app", "busybox")],
    );
    conflict.spec.runtime_class_name = Some("gvisor".to_owned());
    conflict.spec.node_selector =
        Some(BTreeMap::from([("sandbox".to_owned(), "other".to_owned())]));
    let mut cobj = AdmissionObject::pod(conflict);
    assert!(
        chain
            .admit(&attrs, &mut cobj, None, &state)
            .expect_err("conflicting nodeSelector must be forbidden")
            .is_forbidden()
    );

    // Mismatched explicit overhead -> 403 Forbidden.
    let mut bad_ov = make_pod(
        "default",
        "bad-ov-pod",
        vec![simple_container("app", "busybox")],
    );
    bad_ov.spec.runtime_class_name = Some("gvisor".to_owned());
    bad_ov.spec.overhead = Some(res_map(&[("cpu", "999m")]));
    let mut bobj = AdmissionObject::pod(bad_ov);
    assert!(
        chain
            .admit(&attrs, &mut bobj, None, &state)
            .expect_err("mismatched overhead must be forbidden")
            .is_forbidden()
    );
}

/// Mutation applied to an otherwise-valid PCR to forge one bound identity.
type PcrSpoof = fn(&mut rk_api_certificates::PodCertificateRequest);

/// A `podCertificate` projected volume for `example.com/signer` (ED25519,
/// 2h), as the kubelet's PCRs in these tests request.
fn pod_certificate_volume() -> Volume {
    use rk_api_core::core_v1::PodCertificateProjection;
    Volume {
        name: "creds".to_owned(),
        volume_source: VolumeSource {
            projected: Some(Box::new(ProjectedVolumeSource {
                sources: Some(vec![VolumeProjection {
                    pod_certificate: Some(Box::new(PodCertificateProjection {
                        signer_name: "example.com/signer".to_owned(),
                        key_type: "ED25519".to_owned(),
                        max_expiration_seconds: Some(7200),
                        credential_bundle_path: "creds.pem".to_owned(),
                        ..PodCertificateProjection::default()
                    })),
                    ..VolumeProjection::default()
                }]),
                ..ProjectedVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    }
}

/// A bound pod `default/<name>` (uid `<uid>`) on `node-1` using the
/// `default` ServiceAccount.
fn pcr_pod(name: &str, uid: &str, volumes: Vec<Volume>) -> Pod {
    let mut p = make_pod("default", name, vec![simple_container("app", "busybox")]);
    uid.clone_into(&mut p.metadata.uid);
    "node-1".clone_into(&mut p.spec.node_name);
    "default".clone_into(&mut p.spec.service_account_name);
    p.spec.volumes = volumes;
    p
}

#[test]
fn node_restriction_validates_pod_certificate_request_binding() {
    use rk_api_certificates::{PodCertificateRequest, PodCertificateRequestSpec};

    let chain = AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::NodeRestriction));
    let mut state = FakeClusterState::with_defaults();
    // The Pod declares the `podCertificate` projection the PCR fulfils.
    state.add_pod(pcr_pod(
        "pod-a",
        "pod-uid-a",
        vec![pod_certificate_volume()],
    ));
    // Same identity shape, but no `podCertificate` projection at all.
    state.add_pod(pcr_pod("pod-plain", "pod-uid-plain", Vec::new()));
    // A mirror (static) Pod declaring the projection.
    let mut mirror = pcr_pod(
        "pod-mirror",
        "pod-uid-mirror",
        vec![pod_certificate_volume()],
    );
    mirror.metadata.annotations = Some(std::collections::BTreeMap::from([(
        "kubernetes.io/config.mirror".to_owned(),
        "hash".to_owned(),
    )]));
    state.add_pod(mirror);
    let mut n = make_node("node-1", &[]);
    n.metadata.uid = "node-uid-1".to_owned();
    state.add_node(n);

    let pcr_gvr = GroupVersionResource::new("certificates.k8s.io", "v1", "podcertificaterequests");
    let node1 = Identity::node("node-1").expect("node1");
    let node2 = Identity::node("node-2").expect("node2");

    let valid_pcr = PodCertificateRequest {
        metadata: ObjectMeta {
            name: "pcr-1".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PodCertificateRequestSpec {
            signer_name: "example.com/signer".to_owned(),
            pod_name: "pod-a".to_owned(),
            pod_uid: "pod-uid-a".to_owned(),
            service_account_name: "default".to_owned(),
            // `FakeClusterState::with_defaults` seeds `default/default` with UID `sa-default`.
            service_account_uid: "sa-default".to_owned(),
            node_name: "node-1".to_owned(),
            node_uid: "node-uid-1".to_owned(),
            max_expiration_seconds: Some(7200),
            stub_pkc_s10_request: Some(
                rk_authn::generate_stub_pkcs10_request("ED25519")
                    .expect("ED25519 stub")
                    .csr_der,
            ),
            ..PodCertificateRequestSpec::default()
        },
        ..PodCertificateRequest::default()
    };

    // Matching node caller can create PCR for its own scheduled pod.
    let attrs = AdmissionAttributes::new(pcr_gvr.clone(), AdmissionOperation::Create, node1)
        .with_namespace("default")
        .with_name("pcr-1");
    let mut obj = AdmissionObject::pod_certificate_request(valid_pcr.clone());
    chain
        .admit(&attrs, &mut obj, None, &state)
        .expect("bound node PCR create must succeed");

    // Different node caller is rejected 403.
    let attrs_other = AdmissionAttributes::new(pcr_gvr.clone(), AdmissionOperation::Create, node2)
        .with_namespace("default")
        .with_name("pcr-1");
    let mut obj_other = AdmissionObject::pod_certificate_request(valid_pcr.clone());
    assert!(
        chain
            .admit(&attrs_other, &mut obj_other, None, &state)
            .expect_err("other node must be forbidden")
            .is_forbidden()
    );

    // Every identity the request names must match live state; spoofed UIDs
    // and missing Node / ServiceAccount objects fail closed.
    let node1 = Identity::node("node-1").expect("node1");
    let attrs = AdmissionAttributes::new(pcr_gvr, AdmissionOperation::Create, node1)
        .with_namespace("default")
        .with_name("pcr-1");
    let spoofs: [(&str, PcrSpoof); 11] = [
        ("pod UID", |p| p.spec.pod_uid = "other-pod-uid".to_owned()),
        ("ServiceAccount UID", |p| {
            p.spec.service_account_uid = "other-sa-uid".to_owned();
        }),
        ("node UID", |p| {
            p.spec.node_uid = "other-node-uid".to_owned();
        }),
        ("empty node UID", |p| p.spec.node_uid.clear()),
        // Matching UIDs never let a node pick a signer the Pod did not request.
        ("signer the pod never requested", |p| {
            p.spec.signer_name = "evil.example.com/signer".to_owned();
        }),
        ("key type the pod did not request", |p| {
            p.spec.stub_pkc_s10_request = Some(
                rk_authn::generate_stub_pkcs10_request("ECDSAP256")
                    .expect("P-256 stub")
                    .csr_der,
            );
        }),
        ("unverifiable stub", |p| {
            p.spec.stub_pkc_s10_request = Some(vec![1, 2, 3]);
        }),
        ("missing stub", |p| p.spec.stub_pkc_s10_request = None),
        ("maxExpirationSeconds the pod did not request", |p| {
            p.spec.max_expiration_seconds = Some(3600);
        }),
        ("pod without a podCertificate projection", |p| {
            p.spec.pod_name = "pod-plain".to_owned();
            p.spec.pod_uid = "pod-uid-plain".to_owned();
        }),
        ("mirror pod", |p| {
            p.spec.pod_name = "pod-mirror".to_owned();
            p.spec.pod_uid = "pod-uid-mirror".to_owned();
        }),
    ];
    for (what, spoof) in spoofs {
        let mut pcr = valid_pcr.clone();
        spoof(&mut pcr);
        let mut obj = AdmissionObject::pod_certificate_request(pcr);
        assert!(
            chain
                .admit(&attrs, &mut obj, None, &state)
                .expect_err(what)
                .is_forbidden(),
            "{what}"
        );
    }
    let mut no_node = state.clone();
    no_node.remove_node("node-1");
    let mut obj = AdmissionObject::pod_certificate_request(valid_pcr.clone());
    assert!(
        chain
            .admit(&attrs, &mut obj, None, &no_node)
            .expect_err("missing node must fail closed")
            .is_forbidden()
    );
    let mut no_sa = state.clone();
    no_sa.remove_service_account("default", "default");
    let mut obj = AdmissionObject::pod_certificate_request(valid_pcr);
    assert!(
        chain
            .admit(&attrs, &mut obj, None, &no_sa)
            .expect_err("missing ServiceAccount must fail closed")
            .is_forbidden()
    );
}

// ============================================================================
// Golden: built-in admission output bytes (crate-perf round 2)
// ============================================================================

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn golden_lr_item(
    max: &[(&str, &str)],
    min: &[(&str, &str)],
    default: &[(&str, &str)],
    default_request: &[(&str, &str)],
) -> LimitRangeItem {
    let opt = |pairs: &[(&str, &str)]| (!pairs.is_empty()).then(|| res_map(pairs));
    LimitRangeItem {
        type_: LIMIT_TYPE_CONTAINER.to_owned(),
        max: opt(max),
        min: opt(min),
        default: opt(default),
        default_request: opt(default_request),
        max_limit_request_ratio: None,
    }
}

fn golden_limit_range(name: &str, items: Vec<LimitRangeItem>) -> LimitRange {
    LimitRange {
        metadata: ObjectMeta {
            namespace: "lr".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: LimitRangeSpec {
            limits: Some(items),
        },
        ..LimitRange::default()
    }
}

/// One named in-place pod update of the admission golden.
type PodEdit = fn(&mut Pod);

fn golden_pod(ns: &str) -> Pod {
    let mut app = simple_container("app", "registry.example/app:1.0");
    app.resources = ResourceRequirements {
        limits: Some(res_map(&[("cpu", "1")])),
        ..ResourceRequirements::default()
    };
    let mut init = simple_container("init", "registry.example/init:0.3");
    init.resources = ResourceRequirements {
        requests: Some(res_map(&[("memory", "100Mi")])),
        ..ResourceRequirements::default()
    };
    let mut p = make_pod(
        ns,
        "web",
        vec![
            app,
            simple_container("sidecar", "registry.example/proxy:2.1"),
        ],
    );
    p.spec.init_containers = vec![init];
    p.metadata.annotations = Some(BTreeMap::from([(
        "container.seccomp.security.alpha.kubernetes.io/app".to_owned(),
        "runtime/default".to_owned(),
    )]));
    p
}

/// Crate-perf golden: the mutated Pods, `Warning`s, audit annotations and
/// denial `Status`es of the built-in chain must stay byte-identical across
/// the round-2 `rk-admission` perf work: `LimitRanger` defaults (every
/// `default` <- `max`, `defaultRequest` <- `default` / `min` fallback, later
/// items overriding earlier ones), the `ServiceAccount` token volume, and
/// `PodSecurity` enforce / warn / audit at equal and distinct levels on
/// `CREATE` plus significant and insignificant `UPDATE`s. `GOLDEN` is the
/// digest of the transcript at 87613e85.
#[test]
#[ignore = "golden pending pin"]
fn golden_builtin_admission_outputs_are_stable() {
    use std::fmt::Write as _;

    use rk_admission::plugins::pod_security::{
        self, AUDIT_LEVEL_LABEL, AUDIT_VERSION_LABEL, ENFORCE_LEVEL_LABEL, ENFORCE_VERSION_LABEL,
        WARN_LEVEL_LABEL, WARN_VERSION_LABEL,
    };

    const GOLDEN: u64 = 0; // owner pins from 87613e85

    let chain = AdmissionChain::new();
    let mut state = FakeClusterState::with_defaults();
    let namespaces: [(&str, &[(&str, &str)]); 5] = [
        ("lr", &[]),
        ("psa-eq", &[(ENFORCE_LEVEL_LABEL, "restricted")]),
        (
            "psa-mixed",
            &[
                (ENFORCE_LEVEL_LABEL, "baseline"),
                (WARN_LEVEL_LABEL, "restricted"),
                (AUDIT_LEVEL_LABEL, "restricted"),
            ],
        ),
        (
            "psa-versions",
            &[
                (ENFORCE_LEVEL_LABEL, "baseline"),
                (ENFORCE_VERSION_LABEL, "v1.20"),
                (WARN_LEVEL_LABEL, "restricted"),
                (WARN_VERSION_LABEL, "v1.24"),
                (AUDIT_LEVEL_LABEL, "restricted"),
                (AUDIT_VERSION_LABEL, "latest"),
            ],
        ),
        (
            "psa-audit-eq-enforce",
            &[
                (ENFORCE_LEVEL_LABEL, "baseline"),
                (WARN_LEVEL_LABEL, "restricted"),
                (AUDIT_LEVEL_LABEL, "baseline"),
            ],
        ),
    ];
    for (ns, labels) in namespaces {
        state.add_namespace(ns, NamespaceState::Active);
        state.add_service_account(ns, "default", ServiceAccountInfo::new(format!("uid-{ns}")));
        state.set_namespace_labels(
            ns,
            labels
                .iter()
                .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        );
    }
    state.add_limit_range(
        "lr",
        golden_limit_range(
            "first",
            vec![
                golden_lr_item(
                    &[("cpu", "2"), ("memory", "1Gi")],
                    &[
                        ("cpu", "100m"),
                        ("memory", "64Mi"),
                        ("ephemeral-storage", "1Mi"),
                    ],
                    &[("cpu", "500m")],
                    &[],
                ),
                golden_lr_item(
                    &[("ephemeral-storage", "2Gi")],
                    &[],
                    &[],
                    &[("memory", "128Mi")],
                ),
            ],
        ),
    );
    state.add_limit_range(
        "lr",
        golden_limit_range(
            "second",
            vec![
                golden_lr_item(&[], &[("cpu", "50m")], &[("memory", "512Mi")], &[]),
                golden_lr_item(&[("cpu", "1500m")], &[], &[], &[]),
            ],
        ),
    );

    let updates: [(&str, PodEdit); 4] = [
        ("labels-only", |p| {
            p.metadata
                .labels
                .get_or_insert_with(BTreeMap::new)
                .insert("rev".to_owned(), "2".to_owned());
        }),
        ("image", |p| {
            if let Some(c) = p.spec.containers.iter_mut().flatten().nth(1) {
                "registry.example/proxy:2.2".clone_into(&mut c.image);
            }
        }),
        ("seccomp-annotation", |p| {
            p.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert(
                    "container.seccomp.security.alpha.kubernetes.io/app".to_owned(),
                    "unconfined".to_owned(),
                );
        }),
        ("seccomp-annotation-removed", |p| {
            p.metadata.annotations = None;
        }),
    ];

    let mut t = String::new();
    for (ns, _) in namespaces {
        let attrs = AdmissionAttributes::for_pod(
            ns,
            "web",
            AdmissionOperation::Create,
            Identity::apiserver(),
        );
        let mut obj = AdmissionObject::pod(golden_pod(ns));
        match chain.admit(&attrs, &mut obj, None, &state) {
            Ok(out) => writeln!(t, "create {ns} ok {out:?}").unwrap(),
            Err(e) => writeln!(
                t,
                "create {ns} err {:?} warnings={:?} audit={:?}",
                e.to_status(),
                e.warnings(),
                e.audit_annotations()
            )
            .unwrap(),
        }
        writeln!(t, "create {ns} pod {:?}", obj.as_pod()).unwrap();

        let attrs = AdmissionAttributes::for_pod(
            ns,
            "web",
            AdmissionOperation::Update,
            Identity::apiserver(),
        );
        let old = AdmissionObject::pod(golden_pod(ns));
        for (what, update) in updates {
            let mut new_pod = golden_pod(ns);
            update(&mut new_pod);
            let new = AdmissionObject::pod(new_pod);
            match pod_security::validate(&attrs, &new, Some(&old), &state) {
                Ok(r) => writeln!(t, "update {ns} {what} ok {r:?}").unwrap(),
                Err(e) => writeln!(
                    t,
                    "update {ns} {what} err {:?} warnings={:?} audit={:?}",
                    e.to_status(),
                    e.warnings(),
                    e.audit_annotations()
                )
                .unwrap(),
            }
        }
    }

    let d = fnv1a(t.as_bytes());
    assert_eq!(
        d,
        GOLDEN,
        "builtin admission golden digest {d:#018x} (len {})",
        t.len()
    );
}

/// [`FakeClusterState`] counting `get_service_account` lookups.
struct SaLookupCounter {
    inner: FakeClusterState,
    sa_lookups: std::sync::atomic::AtomicUsize,
}

impl rk_admission::ClusterStateLookup for SaLookupCounter {
    fn get_namespace(&self, name: &str) -> Option<NamespaceState> {
        rk_admission::ClusterStateLookup::get_namespace(&self.inner, name)
    }

    fn get_service_account(&self, namespace: &str, name: &str) -> Option<ServiceAccountInfo> {
        self.sa_lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        rk_admission::ClusterStateLookup::get_service_account(&self.inner, namespace, name)
    }

    fn get_priority_class(&self, name: &str) -> Option<PriorityClassInfo> {
        rk_admission::ClusterStateLookup::get_priority_class(&self.inner, name)
    }

    fn default_priority_class(&self) -> Option<PriorityClassInfo> {
        rk_admission::ClusterStateLookup::default_priority_class(&self.inner)
    }

    fn get_limit_ranges(&self, namespace: &str) -> Vec<LimitRange> {
        rk_admission::ClusterStateLookup::get_limit_ranges(&self.inner, namespace)
    }
}

/// `ServiceAccount` mutate resolves the Pod's ServiceAccount once and
/// reuses it for its built-in `Validate` step (mountable secrets included).
#[test]
fn service_account_mutate_resolves_the_service_account_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rk_admission::plugins::service_account;

    let state = SaLookupCounter {
        inner: FakeClusterState::with_defaults(),
        sa_lookups: AtomicUsize::new(0),
    };
    let attrs = AdmissionAttributes::for_pod(
        "default",
        "web",
        AdmissionOperation::Create,
        Identity::apiserver(),
    );
    let mut obj = AdmissionObject::pod(make_pod(
        "default",
        "web",
        vec![simple_container("app", "nginx:1.27")],
    ));
    service_account::mutate(
        &attrs,
        &mut obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        true,
    )
    .unwrap();
    assert_eq!(state.sa_lookups.load(Ordering::Relaxed), 1);

    // Enforcement still runs on the reused ServiceAccount.
    let mut pod = make_pod(
        "default",
        "web",
        vec![simple_container("app", "nginx:1.27")],
    );
    pod.spec.volumes.push(Volume {
        name: "creds".to_owned(),
        volume_source: VolumeSource {
            secret: Some(Box::new(SecretVolumeSource {
                secret_name: "s1".to_owned(),
                ..SecretVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    });
    let mut obj = AdmissionObject::pod(pod);
    let err = service_account::mutate(
        &attrs,
        &mut obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        true,
    )
    .unwrap_err();
    assert!(err.is_forbidden());
    assert!(
        err.to_status().message.contains(
            // v1.38 `checkMountableSecrets`.
            "pod references secrets [\"s1\"] which are not allowed because service account default does not reference them"
        ),
        "{:?}",
        err.to_status()
    );
    assert_eq!(state.sa_lookups.load(Ordering::Relaxed), 2);
}
