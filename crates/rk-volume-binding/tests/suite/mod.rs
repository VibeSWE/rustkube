//! `rk-volume-binding` integration suite: upstream matching, topology,
//! assume-cache, bind-object, PreBind check and scheduler-binder semantics.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{
    CSIPersistentVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    ObjectReference, PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimVolumeSource,
    Pod, TopologySelectorLabelRequirement, TopologySelectorTerm, Volume, VolumeNodeAffinity,
};
use rk_api_meta::{LabelSelector, ObjectMeta, Quantity};
use rk_api_storage::{CSIDriver, CSIDriverSpec, StorageClass};
use rk_volume_binding::{
    ANN_BIND_COMPLETED, ANN_BOUND_BY_CONTROLLER, ANN_SELECTED_NODE, AssumeCache, BindingCheck,
    ConflictReasons, MatchNode, NodeView, PreFilterError, VolumeBinder, annotation,
    attach_required, bind_claim_to_volume, bind_volume_to_claim, check_provisioned_claim,
    check_static_binding, csi_unique_volume_name, find_best_match_for_claim, find_matching_volume,
    is_claim_fully_bound, node_selector_matches, pv_node_affinity_matches, topology_terms_match,
    volume_attachment_name,
};

const ZONE: &str = "topology.kubernetes.io/zone";

fn q(s: &str) -> Quantity {
    Quantity::parse(s).unwrap()
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn req(key: &str, op: &str, values: &[&str]) -> NodeSelectorRequirement {
    NodeSelectorRequirement {
        key: key.to_owned(),
        operator: op.to_owned(),
        values: values.iter().map(|v| (*v).to_owned()).collect(),
    }
}

fn selector(terms: Vec<NodeSelectorTerm>) -> NodeSelector {
    NodeSelector {
        node_selector_terms: Some(terms),
    }
}

fn term(exprs: Vec<NodeSelectorRequirement>) -> NodeSelectorTerm {
    NodeSelectorTerm {
        match_expressions: exprs,
        match_fields: Vec::new(),
    }
}

fn pv(name: &str, size: &str, class: &str, modes: &[&str]) -> PersistentVolume {
    let mut v = PersistentVolume {
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            resource_version: "10".to_owned(),
            ..ObjectMeta::default()
        },
        ..PersistentVolume::default()
    };
    v.spec.capacity = Some(BTreeMap::from([("storage".to_owned(), q(size))]));
    v.spec.access_modes = modes.iter().map(|m| (*m).to_owned()).collect();
    class.clone_into(&mut v.spec.storage_class_name);
    v.spec.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
        driver: "csi.example.com".to_owned(),
        volume_handle: format!("h-{name}"),
        ..CSIPersistentVolumeSource::default()
    }));
    v.status.phase = "Available".to_owned();
    v
}

fn zoned(mut v: PersistentVolume, zone: &str) -> PersistentVolume {
    v.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
        required: Some(Box::new(selector(vec![term(vec![req(
            ZONE,
            "In",
            &[zone],
        )])]))),
    }));
    v
}

fn pvc(name: &str, size: &str, class: &str) -> PersistentVolumeClaim {
    let mut c = PersistentVolumeClaim {
        metadata: ObjectMeta {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            resource_version: "10".to_owned(),
            ..ObjectMeta::default()
        },
        ..PersistentVolumeClaim::default()
    };
    c.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    c.spec.resources.requests = Some(BTreeMap::from([("storage".to_owned(), q(size))]));
    c.spec.storage_class_name = Some(class.to_owned());
    c
}

fn class(name: &str, mode: &str, provisioner: &str) -> StorageClass {
    StorageClass {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        provisioner: provisioner.to_owned(),
        volume_binding_mode: Some(mode.to_owned()),
        ..StorageClass::default()
    }
}

fn pod(claims: &[&str]) -> Pod {
    let mut p = Pod::default();
    p.metadata.namespace = "ns".to_owned();
    p.metadata.name = "p".to_owned();
    p.metadata.uid = "uid-p".to_owned();
    p.spec.volumes = claims
        .iter()
        .map(|c| {
            let mut v = Volume {
                name: format!("v-{c}"),
                ..Volume::default()
            };
            v.volume_source.persistent_volume_claim =
                Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: (*c).to_owned(),
                    read_only: false,
                }));
            v
        })
        .collect();
    p
}

fn claim_ref(c: &PersistentVolumeClaim, uid: &str) -> Option<Box<ObjectReference>> {
    Some(Box::new(ObjectReference {
        namespace: c.metadata.namespace.clone(),
        name: c.metadata.name.clone(),
        uid: uid.to_owned(),
        ..ObjectReference::default()
    }))
}

// ---------------------------------------------------------------------------
// attach naming
// ---------------------------------------------------------------------------

#[test]
fn volume_attachment_name_is_upstream_sha256() {
    // sha256("vol-1" + "csi.example.com" + "node-a").
    assert_eq!(
        volume_attachment_name("vol-1", "csi.example.com", "node-a"),
        "csi-664f93e6befe920d56b73708bbb3eb1888cad5fb3e7203b1b501f466d0bea90f"
    );
    assert_eq!(
        csi_unique_volume_name("csi.example.com", "vol-1"),
        "kubernetes.io/csi/csi.example.com^vol-1"
    );
    assert!(attach_required(None), "a missing CSIDriver requires attach");
    let mut d = CSIDriver::default();
    assert!(attach_required(Some(&d)));
    d.spec = CSIDriverSpec {
        attach_required: Some(false),
        ..CSIDriverSpec::default()
    };
    assert!(!attach_required(Some(&d)));
}

// ---------------------------------------------------------------------------
// topology
// ---------------------------------------------------------------------------

#[test]
fn node_selector_operators_and_fields() {
    let l = labels(&[(ZONE, "a"), ("gen", "5")]);
    let ok = |exprs: Vec<NodeSelectorRequirement>| {
        node_selector_matches(&selector(vec![term(exprs)]), &l, "n1")
    };
    assert!(ok(vec![req(ZONE, "In", &["a", "b"])]));
    assert!(!ok(vec![req(ZONE, "NotIn", &["a"])]));
    assert!(ok(vec![req(ZONE, "Exists", &[])]));
    assert!(ok(vec![req("missing", "DoesNotExist", &[])]));
    assert!(ok(vec![req("gen", "Gt", &["4"])]));
    assert!(!ok(vec![req("gen", "Lt", &["5"])]));
    assert!(
        !ok(vec![req(ZONE, "In", &["a"]), req("gen", "Gt", &["9"])]),
        "ANDed"
    );
    let fields = NodeSelectorTerm {
        match_expressions: Vec::new(),
        match_fields: vec![req("metadata.name", "In", &["n1"])],
    };
    assert!(node_selector_matches(&selector(vec![fields]), &l, "n1"));
    assert!(
        !node_selector_matches(&selector(vec![]), &l, "n1"),
        "no terms match nothing"
    );
    assert!(
        !node_selector_matches(&selector(vec![term(vec![])]), &l, "n1"),
        "an empty term matches nothing"
    );
    let v = zoned(pv("v", "1Gi", "c", &["ReadWriteOnce"]), "a");
    assert!(pv_node_affinity_matches(&v, &l, "n1"));
    assert!(!pv_node_affinity_matches(&v, &labels(&[(ZONE, "b")]), "n2"));
    assert!(pv_node_affinity_matches(
        &pv("free", "1Gi", "c", &[]),
        &l,
        "n1"
    ));

    let t = vec![TopologySelectorTerm {
        match_label_expressions: vec![TopologySelectorLabelRequirement {
            key: ZONE.to_owned(),
            values: Some(vec!["a".to_owned()]),
        }],
    }];
    assert!(topology_terms_match(&t, &l));
    assert!(!topology_terms_match(&t, &labels(&[(ZONE, "b")])));
    assert!(
        topology_terms_match(&[], &l),
        "no allowedTopologies match everything"
    );
}

// ---------------------------------------------------------------------------
// matching
// ---------------------------------------------------------------------------

#[test]
fn find_matching_volume_upstream_rules() {
    let claim = pvc("c", "5Gi", "std");
    let small = pv("small", "1Gi", "std", &["ReadWriteOnce"]);
    let fit = pv("fit", "6Gi", "std", &["ReadWriteOnce"]);
    let big = pv("big", "100Gi", "std", &["ReadWriteOnce"]);
    let other = pv("other", "5Gi", "gold", &["ReadWriteOnce"]);
    let mut block = pv("block", "5Gi", "std", &["ReadWriteOnce"]);
    block.spec.volume_mode = Some("Block".to_owned());
    let all = [&small, &fit, &big, &other, &block];
    let none = |_: &str| false;
    let got = find_matching_volume(&claim, all.iter().copied(), None, &none, false);
    assert_eq!(
        got.map(|v| v.metadata.name.as_str()),
        Some("fit"),
        "smallest sufficient"
    );
    let excl = |n: &str| n == "fit";
    let got = find_matching_volume(&claim, all.iter().copied(), None, &excl, false);
    assert_eq!(got.map(|v| v.metadata.name.as_str()), Some("big"));

    // Selector.
    let mut sel_claim = claim.clone();
    sel_claim.spec.selector = Some(Box::new(LabelSelector {
        match_labels: Some(labels(&[("tier", "db")])),
        match_expressions: Vec::new(),
    }));
    let mut labeled = big.clone();
    labeled.metadata.labels = Some(labels(&[("tier", "db")]));
    let got = find_matching_volume(&sel_claim, [&fit, &labeled], None, &none, false);
    assert_eq!(got.map(|v| v.metadata.name.as_str()), Some("big"));

    // Pre-bound by name (empty UID) wins even when not the smallest; a
    // claimRef UID of a deleted claim never matches.
    let mut pre = big.clone();
    pre.spec.claim_ref = claim_ref(&claim, "");
    let got = find_matching_volume(&claim, [&fit, &pre], None, &none, false);
    assert_eq!(got.map(|v| v.metadata.name.as_str()), Some("big"));
    let mut stale = fit.clone();
    stale.spec.claim_ref = claim_ref(&claim, "uid-of-a-deleted-claim");
    assert!(find_matching_volume(&claim, [&stale], None, &none, false).is_none());

    // WaitForFirstConsumer without a node only honours pre-binding.
    assert!(find_matching_volume(&claim, [&fit], None, &none, true).is_none());
    let node_a = labels(&[(ZONE, "a")]);
    let zb = zoned(fit.clone(), "b");
    let za = zoned(big.clone(), "a");
    let node = Some(MatchNode {
        name: "n",
        labels: &node_a,
    });
    let got = find_matching_volume(&claim, [&zb, &za], node, &none, true);
    assert_eq!(
        got.map(|v| v.metadata.name.as_str()),
        Some("big"),
        "node affinity"
    );
}

#[test]
fn best_match_prefers_the_smallest_access_mode_set() {
    let claim = pvc("c", "1Gi", "std");
    let wide = pv(
        "wide",
        "1Gi",
        "std",
        &["ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany"],
    );
    let narrow = pv("narrow", "50Gi", "std", &["ReadWriteOnce"]);
    let rox = pv("rox", "1Gi", "std", &["ReadOnlyMany"]);
    let got = find_best_match_for_claim(&claim, &[&wide, &narrow, &rox], false);
    assert_eq!(got.map(|v| v.metadata.name.as_str()), Some("narrow"));
}

// ---------------------------------------------------------------------------
// bind objects + PreBind checks
// ---------------------------------------------------------------------------

#[test]
fn bind_objects_set_claim_ref_uid_and_annotations() {
    let claim = pvc("c", "1Gi", "std");
    let vol = pv("v", "1Gi", "std", &["ReadWriteOnce"]);
    let (b, dirty) = bind_volume_to_claim(&vol, &claim);
    assert!(dirty);
    let r = b.spec.claim_ref.as_deref().unwrap();
    assert_eq!((r.name.as_str(), r.uid.as_str()), ("c", "uid-c"));
    assert_eq!(
        annotation(&b.metadata, ANN_BOUND_BY_CONTROLLER),
        Some("yes")
    );
    let (_, again) = bind_volume_to_claim(&b, &claim);
    assert!(!again, "idempotent");
    // A user pre-binding (claimRef by name) is not `bound-by-controller`.
    let mut pre = vol.clone();
    pre.spec.claim_ref = claim_ref(&claim, "");
    let (b2, _) = bind_volume_to_claim(&pre, &claim);
    assert_eq!(annotation(&b2.metadata, ANN_BOUND_BY_CONTROLLER), None);

    let (c, dirty) = bind_claim_to_volume(&claim, &b);
    assert!(dirty && is_claim_fully_bound(&c));
    assert_eq!(c.spec.volume_name, "v");
    assert_eq!(annotation(&c.metadata, ANN_BIND_COMPLETED), Some("yes"));
}

#[test]
fn prebind_checks_detect_completion_pending_and_failure() {
    let node_labels = labels(&[(ZONE, "a")]);
    let node = NodeView {
        name: "n",
        labels: &node_labels,
    };
    let claim = pvc("c", "1Gi", "std");
    let (expected, _) = bind_volume_to_claim(&zoned(pv("v", "1Gi", "std", &[]), "a"), &claim);
    let (bound_claim, _) = bind_claim_to_volume(&claim, &expected);
    assert_eq!(
        check_static_binding(&expected, Some(&expected), Some(&claim), node),
        BindingCheck::Pending
    );
    assert_eq!(
        check_static_binding(&expected, Some(&expected), Some(&bound_claim), node),
        BindingCheck::Complete
    );
    let mut reset = expected.clone();
    reset.spec.claim_ref = None;
    assert!(matches!(
        check_static_binding(&expected, Some(&reset), Some(&claim), node),
        BindingCheck::Failed(m) if m.contains("ClaimRef got reset")
    ));

    let mut prov = claim.clone();
    prov.metadata.annotations = Some(labels(&[(ANN_SELECTED_NODE, "n")]));
    assert_eq!(
        check_provisioned_claim(&prov, Some(&prov), None, node),
        BindingCheck::Pending
    );
    let mut cleared = prov.clone();
    cleared.metadata.annotations = None;
    assert!(matches!(
        check_provisioned_claim(&prov, Some(&cleared), None, node),
        BindingCheck::Failed(_)
    ));
}

// ---------------------------------------------------------------------------
// assume cache
// ---------------------------------------------------------------------------

#[test]
fn assume_cache_never_regresses_behind_informer_updates() {
    let mut cache: AssumeCache<PersistentVolume> = AssumeCache::default();
    let v10 = pv("v", "1Gi", "std", &[]);
    cache.upsert("v", Arc::new(v10.clone()));
    let mut assumed = v10.clone();
    assumed.status.phase = "Bound".to_owned();
    cache.assume("v", assumed).unwrap();
    assert!(cache.is_assumed("v"));
    // A stale (same RV) informer update keeps the assumption.
    cache.upsert("v", Arc::new(v10.clone()));
    assert_eq!(cache.get("v").unwrap().status.phase, "Bound");
    // Older assumptions are rejected.
    let mut old = v10.clone();
    old.metadata.resource_version = "3".to_owned();
    assert!(cache.assume("v", old).is_err());
    assert!(cache.assume("missing", v10.clone()).is_err());
    // Restore drops it.
    cache.restore("v");
    assert!(!cache.is_assumed("v"));
    // A newer informer version supersedes an assumption.
    let mut assumed = v10.clone();
    assumed.status.phase = "Bound".to_owned();
    cache.assume("v", assumed).unwrap();
    let mut v11 = v10;
    v11.metadata.resource_version = "11".to_owned();
    cache.upsert("v", Arc::new(v11));
    assert!(!cache.is_assumed("v"));
    assert_eq!(cache.len(), 1);
}

// ---------------------------------------------------------------------------
// scheduler-side binder
// ---------------------------------------------------------------------------

#[test]
fn binder_prefilter_filter_assume_revert() {
    let mut b = VolumeBinder::new();
    b.set_class(
        "wffc",
        Some(Arc::new(class(
            "wffc",
            "WaitForFirstConsumer",
            "kubernetes.io/no-provisioner",
        ))),
    );
    b.set_class(
        "imm",
        Some(Arc::new(class(
            "imm",
            "Immediate",
            "kubernetes.io/no-provisioner",
        ))),
    );
    b.upsert_pv(Arc::new(zoned(
        pv("va", "10Gi", "wffc", &["ReadWriteOnce"]),
        "a",
    )));
    b.upsert_pvc(Arc::new(pvc("c", "5Gi", "wffc")));
    b.upsert_pvc(Arc::new(pvc("i", "5Gi", "imm")));

    assert!(
        b.pod_claims(&pod(&[])).unwrap().is_none(),
        "no claims → Skip"
    );
    let err = b.pod_claims(&pod(&["missing"])).unwrap_err();
    assert_eq!(err, PreFilterError::ClaimNotFound("missing".to_owned()));
    assert!(
        err.message()
            .contains("persistentvolumeclaim \"missing\" not found")
    );
    assert!(matches!(
        b.pod_claims(&pod(&["i"])),
        Err(PreFilterError::UnboundImmediate)
    ));

    let claims = b.pod_claims(&pod(&["c"])).unwrap().unwrap();
    let (la, lb) = (labels(&[(ZONE, "a")]), labels(&[(ZONE, "b")]));
    let on_a = NodeView {
        name: "a1",
        labels: &la,
    };
    let on_b = NodeView {
        name: "b1",
        labels: &lb,
    };
    let (r, _) = b.find_pod_volumes(&claims, on_b);
    assert!(r.contains(ConflictReasons::BIND_CONFLICT), "{r:?}");
    let (r, vols) = b.find_pod_volumes(&claims, on_a);
    assert!(r.is_empty());
    assert_eq!(vols.static_bindings.len(), 1);

    let plan = b.assume_pod_volumes(on_a, &vols).unwrap().unwrap();
    assert!(b.pv_is_assumed("va"));
    // Another claim can no longer take the assumed volume.
    b.upsert_pvc(Arc::new(pvc("c2", "5Gi", "wffc")));
    let claims2 = b.pod_claims(&pod(&["c2"])).unwrap().unwrap();
    let (r, _) = b.find_pod_volumes(&claims2, on_a);
    assert!(r.contains(ConflictReasons::BIND_CONFLICT));
    b.revert(&plan);
    assert!(!b.pv_is_assumed("va"));
    let (r, _) = b.find_pod_volumes(&claims2, on_a);
    assert!(r.is_empty(), "reverted volume is available again");
}
