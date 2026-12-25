use std::collections::{BTreeMap, BTreeSet};

use rk_admission::plugins::{
    namespace_lifecycle, node_restriction,
    pod_security::PodSecurityExemptions,
    service_account::{
        self, DEFAULT_TOKEN_EXPIRATION_SECONDS, KUBE_API_ACCESS_VOLUME_PREFIX,
        SERVICE_ACCOUNT_TOKEN_MOUNT_PATH,
    },
};
use rk_admission::{
    AdmissionAttributes, AdmissionConfig, AdmissionObject, AdmissionOperation, BuiltinPlugin,
    CustomObject, FakeClusterState, ServiceAccountInfo,
};
use rk_api_authentication::{BoundObjectReference, TokenRequest, TokenRequestSpec};
use rk_api_certificates::{PodCertificateRequest, PodCertificateRequestSpec};
use rk_api_coordination::Lease;
use rk_api_core::{
    CSIPersistentVolumeSource, ConfigMap, ConfigMapVolumeSource, EmptyDirVolumeSource,
    EnvFromSource, EnvVar, EnvVarSource, EphemeralContainer, EphemeralContainerCommon,
    LocalObjectReference, NodeConfigSource, PersistentVolume, PersistentVolumeClaim,
    PersistentVolumeClaimSpec, PersistentVolumeClaimVolumeSource, PersistentVolumeSource,
    PersistentVolumeSpec, ProjectedVolumeSource, SecretEnvSource, SecretKeySelector,
    ServiceAccountTokenProjection, Volume, VolumeMount, VolumeProjection, VolumeSource,
};
use rk_api_meta::ObjectMeta;
use rk_api_policy::Eviction;
use rk_client_api::{GroupVersionResource, Identity, Subresource};

use super::{make_mirror_pod, make_node, make_pod, simple_container};

#[test]
fn admission_config_builders_and_exemptions_accessor() {
    let cfg = AdmissionConfig::none().with_limit_secret_references(true);
    assert!(cfg.limit_secret_references);
    assert!(!cfg.is_enabled(BuiltinPlugin::PodSecurity));

    let cfg = AdmissionConfig::none().with_default_toleration_seconds(120, 240);
    assert_eq!(cfg.default_not_ready_toleration_seconds, 120);
    assert_eq!(cfg.default_unreachable_toleration_seconds, 240);
    assert!(!cfg.is_enabled(BuiltinPlugin::DefaultTolerationSeconds));

    let cfg = AdmissionConfig::none().with_token_expiration_seconds(900);
    assert_eq!(cfg.token_expiration_seconds, 900);
    assert!(!cfg.is_enabled(BuiltinPlugin::ServiceAccount));

    assert!(AdmissionConfig::all().pod_security_exemptions().is_none());
    let exemptions = PodSecurityExemptions {
        usernames: BTreeSet::from(["cluster-admin".to_owned()]),
        namespaces: BTreeSet::from(["kube-system".to_owned()]),
        runtime_classes: BTreeSet::new(),
    };
    let cfg = AdmissionConfig::none().with_pod_security_exemptions(exemptions.clone());
    assert_eq!(cfg.pod_security_exemptions(), Some(&exemptions));
    assert!(!cfg.is_enabled(BuiltinPlugin::PodSecurity));
}

#[test]
fn namespace_lifecycle_access_review_subresource_and_cluster_scoped_gvr() {
    let state = FakeClusterState::with_defaults();
    let admin = Identity::apiserver();

    // LocalSubjectAccessReview exemption requires BOTH group and resource to match.
    let custom_obj = AdmissionObject::custom(CustomObject {
        api_version: "authorization.k8s.io/v1".to_owned(),
        kind: "LocalSubjectAccessReview".to_owned(),
        metadata: ObjectMeta {
            namespace: "missing-ns".to_owned(),
            name: "check".to_owned(),
            ..ObjectMeta::default()
        },
        content_json: "{}".to_owned(),
    });
    let lsar_ok = AdmissionAttributes::new(
        GroupVersionResource::new("authorization.k8s.io", "v1", "localsubjectaccessreviews"),
        AdmissionOperation::Create,
        admin.clone(),
    )
    .with_namespace("missing-ns");
    namespace_lifecycle::check(&lsar_ok, &custom_obj, &state).unwrap();

    let wrong_resource = AdmissionAttributes::new(
        GroupVersionResource::new("authorization.k8s.io", "v1", "otherreviews"),
        AdmissionOperation::Create,
        admin.clone(),
    )
    .with_namespace("missing-ns");
    assert!(namespace_lifecycle::check(&wrong_resource, &custom_obj, &state).is_err());

    let wrong_group = AdmissionAttributes::new(
        GroupVersionResource::core_v1("localsubjectaccessreviews"),
        AdmissionOperation::Create,
        admin.clone(),
    )
    .with_namespace("missing-ns");
    assert!(namespace_lifecycle::check(&wrong_group, &custom_obj, &state).is_err());

    // Immortal namespace guard blocks direct Delete (no subresource), allows Delete on subresource.
    let ns_obj = AdmissionObject::custom(CustomObject {
        api_version: "v1".to_owned(),
        kind: "Namespace".to_owned(),
        metadata: ObjectMeta {
            name: "default".to_owned(),
            ..ObjectMeta::default()
        },
        content_json: "{}".to_owned(),
    });
    let del_status =
        AdmissionAttributes::for_namespace("default", AdmissionOperation::Delete, admin.clone())
            .with_subresource(Subresource::Status);
    namespace_lifecycle::check(&del_status, &ns_obj, &state).unwrap();

    let del_root =
        AdmissionAttributes::for_namespace("default", AdmissionOperation::Delete, admin.clone());
    assert!(namespace_lifecycle::check(&del_root, &ns_obj, &state).is_err());

    // Known cluster-scoped GVR is bypassed even on an untyped CustomObject with a namespace.
    let csi_driver_attrs = AdmissionAttributes::new(
        GroupVersionResource::new("storage.k8s.io", "v1", "csidrivers"),
        AdmissionOperation::Create,
        admin.clone(),
    )
    .with_namespace("missing-ns");
    namespace_lifecycle::check(&csi_driver_attrs, &custom_obj, &state).unwrap();

    // Known cluster-scoped typed object is bypassed even with a non-listed GVR.
    let node_obj = AdmissionObject::node(make_node("n1", &[]));
    let custom_gvr = AdmissionAttributes::new(
        GroupVersionResource::new("example.com", "v1", "widgets"),
        AdmissionOperation::Create,
        admin,
    )
    .with_namespace("missing-ns");
    namespace_lifecycle::check(&custom_gvr, &node_obj, &state).unwrap();
}

#[test]
fn node_restriction_config_source_owners_volumes_labels_eviction_and_pvc_csi() {
    let mut state = FakeClusterState::with_defaults();
    let node_id = Identity::node("node-1").unwrap();

    let mut node1 = make_node("node-1", &[]);
    node1.metadata.uid = "node-uid-1".to_owned();
    state.add_node(node1);

    // 1. Node update allows unchanged Some(configSource) and clearing Some -> None.
    let mut old_node = make_node("node-1", &[]);
    old_node.spec.config_source = Some(Box::new(NodeConfigSource::default()));
    let same_node = old_node.clone();
    let cleared_node = make_node("node-1", &[]);
    let upd_node =
        AdmissionAttributes::for_node("node-1", AdmissionOperation::Update, node_id.clone());
    node_restriction::admit(
        &upd_node,
        &AdmissionObject::node(same_node),
        Some(&AdmissionObject::node(old_node.clone())),
        &state,
    )
    .unwrap();
    node_restriction::admit(
        &upd_node,
        &AdmissionObject::node(cleared_node),
        Some(&AdmissionObject::node(old_node)),
        &state,
    )
    .unwrap();

    // 2. Mirror pod ownerReference count & field checks + deprecated serviceAccount field.
    let create_pod = AdmissionAttributes::for_pod(
        "default",
        "mirror",
        AdmissionOperation::Create,
        node_id.clone(),
    );

    let mut no_owner = make_mirror_pod("default", "mirror", "node-1", "node-uid-1");
    no_owner.metadata.owner_references.clear();
    let err = node_restriction::admit(&create_pod, &AdmissionObject::pod(no_owner), None, &state)
        .unwrap_err();
    assert!(err.is_forbidden());
    assert!(err.to_status().message.contains("an owner reference"));

    let mut two_owners = make_mirror_pod("default", "mirror", "node-1", "node-uid-1");
    let dup = two_owners.metadata.owner_references[0].clone();
    two_owners.metadata.owner_references.push(dup);
    let err = node_restriction::admit(&create_pod, &AdmissionObject::pod(two_owners), None, &state)
        .unwrap_err();
    assert!(err.is_forbidden());
    assert!(err.to_status().message.contains("a single owner reference"));

    for mutate_owner in [
        Box::new(|o: &mut rk_api_meta::OwnerReference| o.api_version = "apps/v1".to_owned())
            as Box<dyn FnOnce(&mut rk_api_meta::OwnerReference)>,
        Box::new(|o| o.kind = "Pod".to_owned()),
        Box::new(|o| o.name = "node-2".to_owned()),
    ] {
        let mut bad = make_mirror_pod("default", "mirror", "node-1", "node-uid-1");
        mutate_owner(&mut bad.metadata.owner_references[0]);
        assert!(
            node_restriction::admit(&create_pod, &AdmissionObject::pod(bad), None, &state)
                .unwrap_err()
                .is_forbidden()
        );
    }

    let mut dep_sa = make_mirror_pod("default", "mirror", "node-1", "node-uid-1");
    dep_sa.spec.service_account = "default".to_owned();
    assert!(
        node_restriction::admit(&create_pod, &AdmissionObject::pod(dep_sa), None, &state)
            .unwrap_err()
            .is_forbidden()
    );

    // 3. Every allowed local volume source on a mirror pod is permitted individually.
    let allowed_sources: Vec<VolumeSource> = vec![
        VolumeSource {
            aws_elastic_block_store: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            azure_disk: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            cephfs: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            cinder: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            downward_api: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            empty_dir: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            fc: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            flex_volume: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            flocker: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            gce_persistent_disk: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            git_repo: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            host_path: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            image: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            iscsi: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            nfs: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            photon_persistent_disk: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            portworx_volume: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            quobyte: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            rbd: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            scale_io: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            storageos: Some(Box::default()),
            ..VolumeSource::default()
        },
        VolumeSource {
            vsphere_volume: Some(Box::default()),
            ..VolumeSource::default()
        },
    ];
    for (idx, vs) in allowed_sources.into_iter().enumerate() {
        let mut pod = make_mirror_pod("default", "mirror", "node-1", "node-uid-1");
        pod.spec.volumes.push(Volume {
            name: format!("v{idx}"),
            volume_source: vs,
        });
        node_restriction::admit(&create_pod, &AdmissionObject::pod(pod), None, &state)
            .unwrap_or_else(|e| panic!("allowed local volume source {idx} rejected: {e:?}"));
    }

    // 4. pods/status label equality for Some vs Some.
    let mut old_pod = make_pod("default", "p1", vec![simple_container("c", "img:1")]);
    old_pod.spec.node_name = "node-1".to_owned();
    old_pod.metadata.labels = Some(BTreeMap::from([("app".to_owned(), "v1".to_owned())]));
    let same_pod = old_pod.clone();
    let mut diff_pod = old_pod.clone();
    diff_pod.metadata.labels = Some(BTreeMap::from([("app".to_owned(), "v2".to_owned())]));
    let status_attrs =
        AdmissionAttributes::for_pod("default", "p1", AdmissionOperation::Update, node_id.clone())
            .with_subresource(Subresource::Status);
    node_restriction::admit(
        &status_attrs,
        &AdmissionObject::pod(same_pod),
        Some(&AdmissionObject::pod(old_pod.clone())),
        &state,
    )
    .unwrap();
    assert!(
        node_restriction::admit(
            &status_attrs,
            &AdmissionObject::pod(diff_pod),
            Some(&AdmissionObject::pod(old_pod.clone())),
            &state,
        )
        .unwrap_err()
        .is_forbidden()
    );

    // 5. pods/eviction resolves pod name from attrs.name or eviction.metadata.name; both empty fails.
    state.add_pod(old_pod);
    let evict_from_attrs =
        AdmissionAttributes::for_pod("default", "p1", AdmissionOperation::Create, node_id.clone())
            .with_subresource(Subresource::Eviction);
    node_restriction::admit(
        &evict_from_attrs,
        &AdmissionObject::eviction(Eviction::default()),
        None,
        &state,
    )
    .unwrap();

    let evict_from_obj_attrs =
        AdmissionAttributes::for_pod("default", "", AdmissionOperation::Create, node_id.clone())
            .with_subresource(Subresource::Eviction);
    let evict_named = Eviction {
        metadata: ObjectMeta {
            name: "p1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Eviction::default()
    };
    node_restriction::admit(
        &evict_from_obj_attrs,
        &AdmissionObject::eviction(evict_named),
        None,
        &state,
    )
    .unwrap();
    assert!(
        node_restriction::admit(
            &evict_from_obj_attrs,
            &AdmissionObject::eviction(Eviction::default()),
            None,
            &state,
        )
        .unwrap_err()
        .is_forbidden()
    );

    // 6. serviceaccounts/token bound_object_ref checks + PVC-backed CSI driver audience lookup.
    let mut pvc = PersistentVolumeClaim::default();
    pvc.metadata.namespace = "default".to_owned();
    pvc.metadata.name = "pvc-csi".to_owned();
    pvc.spec = PersistentVolumeClaimSpec {
        volume_name: "pv-csi".to_owned(),
        ..PersistentVolumeClaimSpec::default()
    };
    state.add_pvc(pvc);

    let mut pvc_unbound = PersistentVolumeClaim::default();
    pvc_unbound.metadata.namespace = "default".to_owned();
    pvc_unbound.metadata.name = "pvc-unbound".to_owned();
    state.add_pvc(pvc_unbound);

    let mut pv = PersistentVolume::default();
    pv.metadata.name = "pv-csi".to_owned();
    pv.spec = PersistentVolumeSpec {
        persistent_volume_source: PersistentVolumeSource {
            csi: Some(Box::new(CSIPersistentVolumeSource {
                driver: "csi.example.com".to_owned(),
                ..CSIPersistentVolumeSource::default()
            })),
            ..PersistentVolumeSource::default()
        },
        ..PersistentVolumeSpec::default()
    };
    state.add_pv(pv);
    state.add_csi_driver_token_audience("csi.example.com", "vault");

    let mut pvc_empty_drv = PersistentVolumeClaim::default();
    pvc_empty_drv.metadata.namespace = "default".to_owned();
    pvc_empty_drv.metadata.name = "pvc-empty-drv".to_owned();
    pvc_empty_drv.spec.volume_name = "pv-empty-drv".to_owned();
    state.add_pvc(pvc_empty_drv);
    let mut pv_empty = PersistentVolume::default();
    pv_empty.metadata.name = "pv-empty-drv".to_owned();
    pv_empty.spec.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
        driver: String::new(),
        ..CSIPersistentVolumeSource::default()
    }));
    state.add_pv(pv_empty);
    state.add_csi_driver_token_audience("", "empty-driver-aud");

    let mk_pvc_pod = |name: &str, claim: &str| {
        let mut p = make_pod("default", name, vec![simple_container("c", "img:1")]);
        p.metadata.uid = format!("{name}-uid");
        p.spec.node_name = "node-1".to_owned();
        p.spec.volumes.push(Volume {
            name: "data".to_owned(),
            volume_source: VolumeSource {
                persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: claim.to_owned(),
                    read_only: false,
                })),
                ..VolumeSource::default()
            },
        });
        p
    };
    state.add_pod(mk_pvc_pod("pod-csi", "pvc-csi"));
    state.add_pod(mk_pvc_pod("pod-empty-claim", ""));
    state.add_pod(mk_pvc_pod("pod-unbound", "pvc-unbound"));
    state.add_pod(mk_pvc_pod("pod-empty-drv", "pvc-empty-drv"));

    let tr_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("serviceaccounts"),
        AdmissionOperation::Create,
        node_id.clone(),
    )
    .with_namespace("default")
    .with_name("default")
    .with_subresource(Subresource::Token);
    let mk_tr = |api_version: &str, kind: &str, name: &str, uid: &str, aud: &str| {
        AdmissionObject::token_request(TokenRequest {
            spec: TokenRequestSpec {
                audiences: Some(vec![aud.to_owned()]),
                bound_object_ref: Some(Box::new(BoundObjectReference {
                    api_version: api_version.to_owned(),
                    kind: kind.to_owned(),
                    name: name.to_owned(),
                    uid: uid.to_owned(),
                })),
                ..TokenRequestSpec::default()
            },
            ..TokenRequest::default()
        })
    };
    node_restriction::admit(
        &tr_attrs,
        &mk_tr("v1", "Pod", "pod-csi", "pod-csi-uid", "vault"),
        None,
        &state,
    )
    .unwrap();
    for bad in [
        mk_tr("apps/v1", "Pod", "pod-csi", "pod-csi-uid", "vault"),
        mk_tr("v1", "Node", "pod-csi", "pod-csi-uid", "vault"),
        mk_tr("v1", "Pod", "", "pod-csi-uid", "vault"),
        mk_tr("v1", "Pod", "pod-csi", "pod-csi-uid", "other"),
        mk_tr(
            "v1",
            "Pod",
            "pod-empty-claim",
            "pod-empty-claim-uid",
            "vault",
        ),
        mk_tr("v1", "Pod", "pod-unbound", "pod-unbound-uid", "vault"),
        mk_tr(
            "v1",
            "Pod",
            "pod-empty-drv",
            "pod-empty-drv-uid",
            "empty-driver-aud",
        ),
    ] {
        assert!(
            node_restriction::admit(&tr_attrs, &bad, None, &state)
                .unwrap_err()
                .is_forbidden()
        );
    }

    // Non-create serviceaccounts/token and non-token serviceaccounts are ignored by NodeRestriction.
    let mut sa_upd = tr_attrs;
    sa_upd.operation = AdmissionOperation::Update;
    node_restriction::admit(
        &sa_upd,
        &AdmissionObject::config_map(ConfigMap::default()),
        None,
        &state,
    )
    .unwrap();
    let mut sa_no_sub = AdmissionAttributes::new(
        GroupVersionResource::core_v1("serviceaccounts"),
        AdmissionOperation::Create,
        node_id.clone(),
    )
    .with_namespace("default")
    .with_name("default");
    sa_no_sub.subresource = None;
    node_restriction::admit(
        &sa_no_sub,
        &AdmissionObject::config_map(ConfigMap::default()),
        None,
        &state,
    )
    .unwrap();

    // 7. Lease & CSINode Create vs Update/Delete name resolution.
    let lease_upd = AdmissionAttributes::new(
        GroupVersionResource::new("coordination.k8s.io", "v1", "leases"),
        AdmissionOperation::Update,
        node_id.clone(),
    )
    .with_namespace(node_restriction::NAMESPACE_NODE_LEASE)
    .with_name("node-1");
    let untyped_other = AdmissionObject::custom(CustomObject {
        api_version: "coordination.k8s.io/v1".to_owned(),
        kind: "Lease".to_owned(),
        metadata: ObjectMeta {
            namespace: node_restriction::NAMESPACE_NODE_LEASE.to_owned(),
            name: "other".to_owned(),
            ..ObjectMeta::default()
        },
        content_json: "{}".to_owned(),
    });
    node_restriction::admit(&lease_upd, &untyped_other, None, &state).unwrap();

    let lease_create = AdmissionAttributes::new(
        GroupVersionResource::new("coordination.k8s.io", "v1", "leases"),
        AdmissionOperation::Create,
        node_id.clone(),
    )
    .with_namespace(node_restriction::NAMESPACE_NODE_LEASE)
    .with_name("node-1");
    let lease_wrong_name = Lease {
        metadata: ObjectMeta {
            namespace: node_restriction::NAMESPACE_NODE_LEASE.to_owned(),
            name: "node-2".to_owned(),
            ..ObjectMeta::default()
        },
        ..Lease::default()
    };
    assert!(
        node_restriction::admit(
            &lease_create,
            &AdmissionObject::lease(lease_wrong_name),
            None,
            &state
        )
        .unwrap_err()
        .is_forbidden()
    );

    let csi_del = AdmissionAttributes::new(
        GroupVersionResource::new("storage.k8s.io", "v1", "csinodes"),
        AdmissionOperation::Delete,
        node_id.clone(),
    )
    .with_name("node-1");
    let csi_empty_meta = AdmissionObject::custom(CustomObject {
        api_version: "storage.k8s.io/v1".to_owned(),
        kind: "CSINode".to_owned(),
        metadata: ObjectMeta::default(),
        content_json: "{}".to_owned(),
    });
    node_restriction::admit(&csi_del, &csi_empty_meta, None, &state).unwrap();

    let csi_create = AdmissionAttributes::new(
        GroupVersionResource::new("storage.k8s.io", "v1", "csinodes"),
        AdmissionOperation::Create,
        node_id.clone(),
    )
    .with_name("node-1");
    assert!(
        node_restriction::admit(&csi_create, &untyped_other, None, &state)
            .unwrap_err()
            .is_forbidden()
    );

    // 8. PodCertificateRequest Delete requires old_obj.spec.node_name == caller_node.
    let pcr_del = AdmissionAttributes::new(
        GroupVersionResource::new("certificates.k8s.io", "v1alpha1", "podcertificaterequests"),
        AdmissionOperation::Delete,
        node_id,
    )
    .with_namespace("default")
    .with_name("pcr-1");
    let mk_pcr = |owner_node: &str| {
        AdmissionObject::pod_certificate_request(PodCertificateRequest {
            spec: PodCertificateRequestSpec {
                node_name: owner_node.to_owned(),
                ..PodCertificateRequestSpec::default()
            },
            ..PodCertificateRequest::default()
        })
    };
    let empty_obj = AdmissionObject::custom(CustomObject {
        api_version: "certificates.k8s.io/v1alpha1".to_owned(),
        kind: "PodCertificateRequest".to_owned(),
        metadata: ObjectMeta::default(),
        content_json: "{}".to_owned(),
    });
    node_restriction::admit(&pcr_del, &empty_obj, Some(&mk_pcr("node-1")), &state).unwrap();
    assert!(
        node_restriction::admit(&pcr_del, &empty_obj, Some(&mk_pcr("node-2")), &state)
            .unwrap_err()
            .is_forbidden()
    );
}

#[test]
fn service_account_validate_mounts_reuse_and_volume_name_hash() {
    let mut state = FakeClusterState::with_defaults();
    let sa = ServiceAccountInfo::new("sa-uid-42")
        .with_secrets(["allowed-sec"])
        .with_image_pull_secrets(["pull-ok"]);
    state.add_service_account("default", "app-sa", sa);
    let admin = Identity::apiserver();

    // should_ignore & validate branches: non-pod, non-create, subresource, and sa name fallback.
    let cm_attrs = AdmissionAttributes::new(
        GroupVersionResource::core_v1("configmaps"),
        AdmissionOperation::Create,
        admin.clone(),
    )
    .with_namespace("default");
    let mut cm_obj = AdmissionObject::config_map(ConfigMap::default());
    service_account::mutate(
        &cm_attrs,
        &mut cm_obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        true,
    )
    .unwrap();
    service_account::validate(&cm_attrs, &cm_obj, None, &state, true).unwrap();
    // Even if a Pod object is passed under a non-pod GVR, should_ignore must bypass validation.
    let pod_under_cm_gvr = AdmissionObject::pod(make_pod(
        "default",
        "web",
        vec![simple_container("c", "img:1")],
    ));
    service_account::validate(&cm_attrs, &pod_under_cm_gvr, None, &state, true).unwrap();

    let create_attrs =
        AdmissionAttributes::for_pod("default", "web", AdmissionOperation::Create, admin.clone());
    let mut pod_new = make_pod("default", "web", vec![simple_container("c", "img:1")]);
    pod_new.spec.service_account_name = "app-sa".to_owned();
    service_account::validate(
        &create_attrs,
        &AdmissionObject::pod(pod_new),
        None,
        &state,
        true,
    )
    .unwrap();

    let mut pod_dep = make_pod("default", "web", vec![simple_container("c", "img:1")]);
    pod_dep.spec.service_account = "app-sa".to_owned();
    service_account::validate(
        &create_attrs,
        &AdmissionObject::pod(pod_dep),
        None,
        &state,
        true,
    )
    .unwrap();

    let pod_none = make_pod("default", "web", vec![simple_container("c", "img:1")]);
    assert!(
        service_account::validate(
            &create_attrs,
            &AdmissionObject::pod(pod_none.clone()),
            None,
            &state,
            true
        )
        .unwrap_err()
        .is_forbidden()
    );

    let upd_attrs =
        AdmissionAttributes::for_pod("default", "web", AdmissionOperation::Update, admin.clone());
    service_account::validate(
        &upd_attrs,
        &AdmissionObject::pod(pod_none.clone()),
        None,
        &state,
        true,
    )
    .unwrap();
    let status_attrs = create_attrs.clone().with_subresource(Subresource::Status);
    service_account::validate(
        &status_attrs,
        &AdmissionObject::pod(pod_none),
        None,
        &state,
        true,
    )
    .unwrap();

    // Mirror pod with deprecated serviceAccount field is rejected.
    let mut mirror_dep = make_mirror_pod("default", "m", "node-1", "uid-1");
    mirror_dep.spec.service_account = "app-sa".to_owned();
    assert!(
        service_account::validate(
            &create_attrs,
            &AdmissionObject::pod(mirror_dep),
            None,
            &state,
            false
        )
        .unwrap_err()
        .is_forbidden()
    );

    // enforce_pod_secret_references: envVar, envFrom, and imagePullSecrets.
    let mut env_ok = make_pod("default", "web", vec![simple_container("c", "img:1")]);
    env_ok.spec.service_account_name = "app-sa".to_owned();
    let c0 = &mut env_ok.spec.containers.as_mut().unwrap()[0];
    c0.env.push(EnvVar {
        name: "K".to_owned(),
        value_from: Some(Box::new(EnvVarSource {
            secret_key_ref: Some(Box::new(SecretKeySelector {
                local_object_reference: LocalObjectReference {
                    name: "allowed-sec".to_owned(),
                },
                key: "k".to_owned(),
                optional: None,
            })),
            ..EnvVarSource::default()
        })),
        ..EnvVar::default()
    });
    c0.env_from.push(EnvFromSource {
        secret_ref: Some(Box::new(SecretEnvSource {
            local_object_reference: LocalObjectReference {
                name: "allowed-sec".to_owned(),
            },
            optional: None,
        })),
        ..EnvFromSource::default()
    });
    env_ok.spec.image_pull_secrets.push(LocalObjectReference {
        name: "pull-ok".to_owned(),
    });
    service_account::validate(
        &create_attrs,
        &AdmissionObject::pod(env_ok.clone()),
        None,
        &state,
        true,
    )
    .unwrap();

    let mut env_bad = env_ok.clone();
    env_bad.spec.containers.as_mut().unwrap()[0].env[0]
        .value_from
        .as_mut()
        .unwrap()
        .secret_key_ref
        .as_mut()
        .unwrap()
        .local_object_reference
        .name = "denied".to_owned();
    assert!(
        service_account::validate(
            &create_attrs,
            &AdmissionObject::pod(env_bad),
            None,
            &state,
            true
        )
        .unwrap_err()
        .is_forbidden()
    );

    let mut env_from_bad = env_ok.clone();
    env_from_bad.spec.containers.as_mut().unwrap()[0].env_from[0]
        .secret_ref
        .as_mut()
        .unwrap()
        .local_object_reference
        .name = "denied".to_owned();
    assert!(
        service_account::validate(
            &create_attrs,
            &AdmissionObject::pod(env_from_bad),
            None,
            &state,
            true
        )
        .unwrap_err()
        .is_forbidden()
    );

    let mut pull_bad = env_ok;
    pull_bad.spec.image_pull_secrets[0].name = "pull-bad".to_owned();
    assert!(
        service_account::validate(
            &create_attrs,
            &AdmissionObject::pod(pull_bad),
            None,
            &state,
            true
        )
        .unwrap_err()
        .is_forbidden()
    );

    // any_container_needs_mount: init_container and ephemeral_container trigger mount injection.
    let pre_mount = VolumeMount {
        name: "pre".to_owned(),
        read_only: true,
        mount_path: SERVICE_ACCOUNT_TOKEN_MOUNT_PATH.to_owned(),
        ..VolumeMount::default()
    };
    let mut reg_mounted = simple_container("c", "img:1");
    reg_mounted.volume_mounts.push(pre_mount);

    let mut init_pod = make_pod("default", "init-p", vec![reg_mounted.clone()]);
    init_pod.spec.service_account_name = "app-sa".to_owned();
    init_pod
        .spec
        .init_containers
        .push(simple_container("i", "img:1"));
    let mut init_obj = AdmissionObject::pod(init_pod);
    service_account::mutate(
        &AdmissionAttributes::for_pod(
            "default",
            "init-p",
            AdmissionOperation::Create,
            admin.clone(),
        ),
        &mut init_obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        false,
    )
    .unwrap();
    assert_eq!(
        init_obj.as_pod().unwrap().spec.init_containers[0]
            .volume_mounts
            .len(),
        1
    );

    let mut eph_pod = make_pod("default", "eph-p", vec![reg_mounted.clone()]);
    eph_pod.spec.service_account_name = "app-sa".to_owned();
    eph_pod.spec.init_containers.push(reg_mounted);
    eph_pod.spec.ephemeral_containers.push(EphemeralContainer {
        ephemeral_container_common: EphemeralContainerCommon {
            name: "dbg".to_owned(),
            image: "busybox".to_owned(),
            ..EphemeralContainerCommon::default()
        },
        ..EphemeralContainer::default()
    });
    let mut eph_obj = AdmissionObject::pod(eph_pod);
    service_account::mutate(
        &AdmissionAttributes::for_pod(
            "default",
            "eph-p",
            AdmissionOperation::Create,
            admin.clone(),
        ),
        &mut eph_obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        false,
    )
    .unwrap();
    assert_eq!(
        eph_obj.as_pod().unwrap().spec.ephemeral_containers[0]
            .ephemeral_container_common
            .volume_mounts
            .len(),
        1
    );

    // existing_projected_token_volume_name: reuse only when prefixed with kube-api-access-.
    let mk_token_vol = |name: &str| Volume {
        name: name.to_owned(),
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
    };
    let mut reuse_pod = make_pod("default", "reuse-p", vec![simple_container("c", "img:1")]);
    reuse_pod.spec.service_account_name = "app-sa".to_owned();
    reuse_pod
        .spec
        .volumes
        .push(mk_token_vol("kube-api-access-keep1"));
    let mut reuse_obj = AdmissionObject::pod(reuse_pod);
    service_account::mutate(
        &AdmissionAttributes::for_pod(
            "default",
            "reuse-p",
            AdmissionOperation::Create,
            admin.clone(),
        ),
        &mut reuse_obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        false,
    )
    .unwrap();
    let reused = reuse_obj.as_pod().unwrap();
    assert_eq!(reused.spec.volumes.len(), 1);
    assert_eq!(
        reused.spec.containers.as_ref().unwrap()[0].volume_mounts[0].name,
        "kube-api-access-keep1"
    );

    let mut other_pod = make_pod("default", "other-p", vec![simple_container("c", "img:1")]);
    other_pod.spec.service_account_name = "app-sa".to_owned();
    other_pod
        .spec
        .volumes
        .push(mk_token_vol("custom-token-vol"));
    let mut other_obj = AdmissionObject::pod(other_pod);
    service_account::mutate(
        &AdmissionAttributes::for_pod(
            "default",
            "other-p",
            AdmissionOperation::Create,
            admin.clone(),
        ),
        &mut other_obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        false,
    )
    .unwrap();
    let other_p = other_obj.as_pod().unwrap();
    assert_eq!(other_p.spec.volumes.len(), 2);
    assert!(
        other_p.spec.containers.as_ref().unwrap()[0].volume_mounts[0]
            .name
            .starts_with(KUBE_API_ACCESS_VOLUME_PREFIX)
    );

    // deterministic_volume_name: exact FNV-1a base-27 hash stability + collision salt increment.
    let expected_vol = |salt: u64| {
        const ALPHABET: &[u8; 27] = b"bcdfghjklmnpqrstvwxz2456789";
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for part in [b"default".as_slice(), b"hash-p", b"app-sa", b"sa-uid-42"] {
            for &b in part {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in salt.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let mut out = String::from(KUBE_API_ACCESS_VOLUME_PREFIX);
        let mut rem = h;
        for _ in 0..5 {
            out.push(char::from(ALPHABET[(rem % 27) as usize]));
            rem /= 27;
        }
        out
    };
    let v0 = expected_vol(0);
    let v1 = expected_vol(1);
    assert_ne!(v0, v1);

    let mut hash_pod = make_pod("default", "hash-p", vec![simple_container("c", "img:1")]);
    hash_pod.spec.service_account_name = "app-sa".to_owned();
    let mut hash_obj = AdmissionObject::pod(hash_pod.clone());
    let hash_attrs =
        AdmissionAttributes::for_pod("default", "hash-p", AdmissionOperation::Create, admin);
    service_account::mutate(
        &hash_attrs,
        &mut hash_obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        false,
    )
    .unwrap();
    assert_eq!(hash_obj.as_pod().unwrap().spec.volumes[0].name, v0);

    // Colliding volume name (without serviceAccountToken projection) advances salt to 1.
    hash_pod.spec.volumes.push(Volume {
        name: v0,
        volume_source: VolumeSource {
            empty_dir: Some(Box::new(EmptyDirVolumeSource::default())),
            config_map: None::<Box<ConfigMapVolumeSource>>,
            ..VolumeSource::default()
        },
    });
    let mut col_obj = AdmissionObject::pod(hash_pod);
    service_account::mutate(
        &hash_attrs,
        &mut col_obj,
        &state,
        DEFAULT_TOKEN_EXPIRATION_SECONDS,
        false,
    )
    .unwrap();
    assert_eq!(col_obj.as_pod().unwrap().spec.volumes[1].name, v1);
}
