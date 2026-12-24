//! `rk-volume-binding` integration suite: upstream matching, topology,
//! assume-cache, bind-object, PreBind check and scheduler-binder semantics.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{
    CSIPersistentVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    ObjectReference, PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimVolumeSource,
    Pod, TopologySelectorLabelRequirement, TopologySelectorTerm, Volume, VolumeNodeAffinity,
};
use rk_api_meta::{LabelSelector, ObjectMeta, Quantity};
use rk_api_storage::{
    CSIDriver, CSIDriverSpec, CSINode, CSINodeDriver, CSINodeSpec, StorageClass, VolumeAttachment,
    VolumeAttachmentSource, VolumeAttachmentSpec, VolumeNodeResources,
};
use rk_volume_binding::{
    ANN_BIND_COMPLETED, ANN_BOUND_BY_CONTROLLER, ANN_SELECTED_NODE, AssumeCache, AssumeOwner,
    BindingCheck, ConflictReasons, MatchNode, NodeView, PodVolumes, PreFilterError, VolumeBinder,
    VolumeLimitViolation, annotation, attach_required, bind_claim_to_volume, bind_volume_to_claim,
    check_provisioned_claim, check_static_binding, csi_unique_volume_name,
    find_best_match_for_claim, find_matching_volume, is_claim_fully_bound, node_selector_matches,
    pv_node_affinity_matches, topology_terms_match, volume_attachment_name,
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
    "Available".clone_into(&mut v.status.phase);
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
    "ns".clone_into(&mut p.metadata.namespace);
    "p".clone_into(&mut p.metadata.name);
    "uid-p".clone_into(&mut p.metadata.uid);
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

/// R1 P2-5: an empty `allowedTopologies` term (`[{}]`) is skipped instead
/// of matching every node; an empty outer list still admits all nodes.
#[test]
fn empty_allowed_topology_terms_match_nothing() {
    let l = labels(&[(ZONE, "a")]);
    let empty = vec![TopologySelectorTerm {
        match_label_expressions: Vec::new(),
    }];
    assert!(!topology_terms_match(&empty, &l), "[{{}}] matches no node");
    let mut mixed = empty;
    mixed.push(TopologySelectorTerm {
        match_label_expressions: vec![TopologySelectorLabelRequirement {
            key: ZONE.to_owned(),
            values: Some(vec!["a".to_owned()]),
        }],
    });
    assert!(topology_terms_match(&mixed, &l));
    assert!(!topology_terms_match(&mixed, &labels(&[(ZONE, "b")])));
    assert!(topology_terms_match(&[], &l));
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
    let mut pre = vol;
    pre.spec.claim_ref = claim_ref(&claim, "");
    let (b2, _) = bind_volume_to_claim(&pre, &claim);
    assert_eq!(annotation(&b2.metadata, ANN_BOUND_BY_CONTROLLER), None);

    let (c, dirty) = bind_claim_to_volume(&claim, &b);
    assert!(dirty && is_claim_fully_bound(&c));
    assert_eq!(c.spec.volume_name, "v");
    assert_eq!(annotation(&c.metadata, ANN_BIND_COMPLETED), Some("yes"));
}

/// Fully bound copies of `(pv, claim)`: both halves, both phases `Bound`.
fn fully_bound(
    pv: &PersistentVolume,
    claim: &PersistentVolumeClaim,
) -> (PersistentVolume, PersistentVolumeClaim) {
    let (mut v, _) = bind_volume_to_claim(pv, claim);
    "Bound".clone_into(&mut v.status.phase);
    let (mut c, _) = bind_claim_to_volume(claim, &v);
    "Bound".clone_into(&mut c.status.phase);
    (v, c)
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
    let (done_pv, done_claim) = fully_bound(&expected, &claim);
    assert_eq!(
        check_static_binding(&expected, &claim, Some(&expected), Some(&claim), node),
        BindingCheck::Pending
    );
    assert_eq!(
        check_static_binding(&expected, &claim, Some(&done_pv), Some(&done_claim), node),
        BindingCheck::Complete
    );
    let mut reset = expected.clone();
    reset.spec.claim_ref = None;
    assert!(matches!(
        check_static_binding(&expected, &claim, Some(&reset), Some(&claim), node),
        BindingCheck::Failed(m) if m.contains("ClaimRef got reset")
    ));

    let mut prov = claim;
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

/// R1 P1-6 / P1-7: PreBind approves only the exact bidirectional binding —
/// live UIDs, both halves, both phases — and re-checks node affinity of the
/// PV the claim actually bound against the node's current labels.
#[test]
fn prebind_checks_require_exact_bidirectional_binding() {
    let la = labels(&[(ZONE, "a")]);
    let lb = labels(&[(ZONE, "b")]);
    let on_a = NodeView {
        name: "n",
        labels: &la,
    };
    let relabeled = NodeView {
        name: "n",
        labels: &lb,
    };
    let claim = pvc("c", "1Gi", "std");
    let (expected, _) = bind_volume_to_claim(&zoned(pv("v", "1Gi", "std", &[]), "a"), &claim);
    let (done_pv, done_claim) = fully_bound(&expected, &claim);
    let check = |pv: &PersistentVolume, c: &PersistentVolumeClaim, n| {
        check_static_binding(&expected, &claim, Some(pv), Some(c), n)
    };
    assert_eq!(check(&done_pv, &done_claim, on_a), BindingCheck::Complete);
    // The node was relabeled since Reserve: affinity fails against the
    // current labels.
    assert!(
        matches!(check(&done_pv, &done_claim, relabeled), BindingCheck::Failed(m) if m.contains("node affinity"))
    );
    // Recreated claim (same name, new UID).
    let mut recreated = done_claim.clone();
    recreated.metadata.uid = "uid-other".to_owned();
    assert!(
        matches!(check(&done_pv, &recreated, on_a), BindingCheck::Failed(m) if m.contains("recreated"))
    );
    // Recreated volume.
    let mut new_pv = done_pv.clone();
    new_pv.metadata.uid = "uid-v2".to_owned();
    assert!(
        matches!(check(&new_pv, &done_claim, on_a), BindingCheck::Failed(m) if m.contains("recreated"))
    );
    // The claim bound another volume.
    let mut elsewhere = done_claim.clone();
    elsewhere.spec.volume_name = "other".to_owned();
    assert!(matches!(
        check(&done_pv, &elsewhere, on_a),
        BindingCheck::Failed(_)
    ));
    // The PV points at another claim UID.
    let mut stolen = done_pv.clone();
    stolen.spec.claim_ref.as_deref_mut().unwrap().uid = "uid-thief".to_owned();
    assert!(matches!(
        check(&stolen, &done_claim, on_a),
        BindingCheck::Failed(_)
    ));
    // Lost claim (volumeName + bind-completed still set).
    let mut lost = done_claim.clone();
    lost.status.phase = "Lost".to_owned();
    assert!(matches!(check(&done_pv, &lost, on_a), BindingCheck::Failed(m) if m.contains("Lost")));
    // Both halves written but phases not yet Bound: pending, never complete.
    let mut half = done_pv.clone();
    half.status.phase = "Available".to_owned();
    assert_eq!(check(&half, &done_claim, on_a), BindingCheck::Pending);
    let mut claim_pending = done_claim;
    claim_pending.status.phase = "Pending".to_owned();
    assert_eq!(check(&done_pv, &claim_pending, on_a), BindingCheck::Pending);
}

/// R1 P1-6 / P1-7 (dynamic): the provisioned PV must point back at this
/// claim UID and admit the node's current labels.
#[test]
fn prebind_checks_require_provisioned_volume_bound_back_to_the_claim() {
    let la = labels(&[(ZONE, "a")]);
    let lb = labels(&[(ZONE, "b")]);
    let on_a = NodeView {
        name: "n",
        labels: &la,
    };
    let relabeled = NodeView {
        name: "n",
        labels: &lb,
    };
    let claim = pvc("c", "1Gi", "std");
    let mut prov = claim;
    prov.metadata.annotations = Some(labels(&[(ANN_SELECTED_NODE, "n")]));
    let made = zoned(pv("pvc-c", "1Gi", "std", &[]), "a");
    let (mut made_pv, mut made_claim) = fully_bound(&made, &prov);
    made_claim.metadata.annotations = Some(labels(&[
        (ANN_SELECTED_NODE, "n"),
        (ANN_BIND_COMPLETED, "yes"),
    ]));
    let dyn_check = |c: &PersistentVolumeClaim, v: &PersistentVolume, n| {
        check_provisioned_claim(&prov, Some(c), Some(v), n)
    };
    assert_eq!(
        dyn_check(&made_claim, &made_pv, on_a),
        BindingCheck::Complete
    );
    assert!(matches!(
        dyn_check(&made_claim, &made_pv, relabeled),
        BindingCheck::Failed(_)
    ));
    let mut wrong = made_pv.clone();
    wrong.spec.claim_ref.as_deref_mut().unwrap().uid = "uid-thief".to_owned();
    assert!(matches!(
        dyn_check(&made_claim, &wrong, on_a),
        BindingCheck::Failed(_)
    ));
    let mut lost = made_claim.clone();
    lost.status.phase = "Lost".to_owned();
    assert!(matches!(
        dyn_check(&lost, &made_pv, on_a),
        BindingCheck::Failed(_)
    ));
    let mut recreated = made_claim.clone();
    recreated.metadata.uid = "uid-other".to_owned();
    assert!(matches!(
        dyn_check(&recreated, &made_pv, on_a),
        BindingCheck::Failed(_)
    ));
    made_pv.status.phase = "Released".to_owned();
    assert_eq!(
        dyn_check(&made_claim, &made_pv, on_a),
        BindingCheck::Pending
    );
}

// ---------------------------------------------------------------------------
// assume cache
// ---------------------------------------------------------------------------

#[test]
fn assume_cache_never_regresses_behind_informer_updates() {
    let me = AssumeOwner::new("uid-p", 1);
    let mut cache: AssumeCache<PersistentVolume> = AssumeCache::default();
    let v10 = pv("v", "1Gi", "std", &[]);
    cache.upsert("v", Arc::new(v10.clone()));
    // A same-RV resync of an unassumed entry does not fake an assumption.
    cache.upsert("v", Arc::new(v10.clone()));
    assert!(!cache.is_assumed("v"));
    let mut assumed = v10.clone();
    assumed.status.phase = "Bound".to_owned();
    cache.assume("v", assumed, &me).unwrap();
    assert!(cache.is_assumed("v"));
    assert_eq!(cache.owner("v"), Some(&me));
    // A stale (same RV) informer update keeps the assumption.
    cache.upsert("v", Arc::new(v10.clone()));
    assert_eq!(cache.get("v").unwrap().status.phase, "Bound");
    // Older assumptions are rejected.
    let mut old = v10.clone();
    old.metadata.resource_version = "3".to_owned();
    assert!(cache.assume("v", old, &me).is_err());
    assert!(cache.assume("missing", v10.clone(), &me).is_err());
    // Restore drops it.
    assert!(cache.restore("v", &me));
    assert!(!cache.is_assumed("v"));
    // A newer informer version supersedes an assumption.
    let mut assumed = v10.clone();
    assumed.status.phase = "Bound".to_owned();
    cache.assume("v", assumed, &me).unwrap();
    let mut v11 = v10;
    v11.metadata.resource_version = "11".to_owned();
    cache.upsert("v", Arc::new(v11));
    assert!(!cache.is_assumed("v"));
    assert_eq!(cache.owner("v"), None);
    assert_eq!(cache.len(), 1);
}

/// R1 P1-9: reservations are owned by `(pod_uid, generation)`: another
/// owner can neither overwrite (even at an equal `resourceVersion`) nor
/// restore them; the owner may re-assume and restore.
#[test]
fn assume_cache_ownership_rejects_conflicts_and_foreign_restores() {
    let p1 = AssumeOwner::new("uid-p1", 1);
    let p1_next = AssumeOwner::new("uid-p1", 2);
    let p2 = AssumeOwner::new("uid-p2", 3);
    let mut cache: AssumeCache<PersistentVolume> = AssumeCache::default();
    let v = pv("v", "1Gi", "std", &[]);
    cache.upsert("v", Arc::new(v.clone()));
    let mut mine = v.clone();
    mine.spec.claim_ref = claim_ref(&pvc("c1", "1Gi", "std"), "uid-c1");
    cache.assume("v", mine.clone(), &p1).unwrap();
    let mut theirs = v;
    theirs.spec.claim_ref = claim_ref(&pvc("c2", "1Gi", "std"), "uid-c2");
    let err = cache.assume("v", theirs.clone(), &p2).unwrap_err();
    assert!(err.0.contains("already assumed"), "{err}");
    // A later generation of the same pod is another owner too.
    assert!(cache.assume("v", theirs, &p1_next).is_err());
    assert_eq!(
        cache
            .get("v")
            .unwrap()
            .spec
            .claim_ref
            .as_deref()
            .unwrap()
            .uid,
        "uid-c1",
        "never silently overwritten at an equal resourceVersion"
    );
    assert!(!cache.restore("v", &p2), "foreign restore is a no-op");
    assert!(!cache.restore("v", &p1_next));
    assert!(cache.is_assumed("v"));
    cache.assume("v", mine, &p1).unwrap();
    assert!(cache.restore("v", &p1));
    assert!(!cache.restore("v", &p1), "already restored");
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

    let owner = AssumeOwner::new("uid-p", 1);
    let plan = b
        .assume_pod_volumes(&pod(&["c"]), on_a, &vols, &owner)
        .unwrap()
        .unwrap();
    assert!(b.pv_is_assumed("va"));
    assert_eq!(b.pv_owner("va"), Some(&owner));
    // Another claim can no longer take the assumed volume.
    b.upsert_pvc(Arc::new(pvc("c2", "5Gi", "wffc")));
    let claims2 = b.pod_claims(&pod(&["c2"])).unwrap().unwrap();
    let (r, _) = b.find_pod_volumes(&claims2, on_a);
    assert!(r.contains(ConflictReasons::BIND_CONFLICT));
    assert!(b.revert(&plan));
    assert!(!b.pv_is_assumed("va"));
    let (r, _) = b.find_pod_volumes(&claims2, on_a);
    assert!(r.is_empty(), "reverted volume is available again");
}

fn wffc_binder() -> VolumeBinder {
    let mut b = VolumeBinder::new();
    b.set_class(
        "wffc",
        Some(Arc::new(class(
            "wffc",
            "WaitForFirstConsumer",
            "kubernetes.io/no-provisioner",
        ))),
    );
    b
}

fn named_pod(name: &str, uid: &str, claims: &[&str]) -> Pod {
    let mut p = pod(claims);
    name.clone_into(&mut p.metadata.name);
    uid.clone_into(&mut p.metadata.uid);
    p
}

/// R1 P1-9: two pods sharing one WFFC claim — the second plan does not own
/// the PV the first reserved, a conflicting assumption is rejected, and the
/// second pod's Unreserve never releases the first pod's reservation.
#[test]
fn shared_claim_unreserve_never_discards_another_cycles_reservation() {
    let mut b = wffc_binder();
    b.upsert_pv(Arc::new(pv("va", "10Gi", "wffc", &["ReadWriteOnce"])));
    b.upsert_pvc(Arc::new(pvc("c", "5Gi", "wffc")));
    let l = labels(&[(ZONE, "a")]);
    let n = NodeView {
        name: "n1",
        labels: &l,
    };
    let p1 = AssumeOwner::new("uid-p1", 1);
    let p2 = AssumeOwner::new("uid-p2", 2);
    let claims = b
        .pod_claims(&named_pod("p1", "uid-p1", &["c"]))
        .unwrap()
        .unwrap();
    let (_, vols) = b.find_pod_volumes(&claims, n);
    let plan1 = b
        .assume_pod_volumes(&named_pod("p1", "uid-p1", &["c"]), n, &vols, &p1)
        .unwrap()
        .unwrap();
    assert!(plan1.static_bindings[0].owned);

    // Pod 2 shares the claim: it matches the PV reserved for the claim, but
    // the binding is a no-op for it, so it is planned without ownership.
    let claims2 = b
        .pod_claims(&named_pod("p2", "uid-p2", &["c"]))
        .unwrap()
        .unwrap();
    let (r, vols2) = b.find_pod_volumes(&claims2, n);
    assert!(r.is_empty(), "{r:?}");
    let plan2 = b
        .assume_pod_volumes(&named_pod("p2", "uid-p2", &["c"]), n, &vols2, &p2)
        .unwrap()
        .unwrap();
    assert_eq!(plan2.static_bindings.len(), 1);
    assert!(
        !plan2.static_bindings[0].owned,
        "no-op claim never owns the PV"
    );
    assert!(!b.revert(&plan2), "nothing of pod 2 to release");
    assert_eq!(b.pv_owner("va"), Some(&p1), "pod 1 keeps its reservation");

    // A conflicting reservation for another claim is rejected outright.
    b.upsert_pvc(Arc::new(pvc("other", "5Gi", "wffc")));
    let conflicting = PodVolumes {
        static_bindings: vec![rk_volume_binding::StaticBinding {
            pv: Arc::clone(b.pv("va").unwrap()),
            pvc: Arc::clone(b.pvc("ns", "other").unwrap()),
        }],
        dynamic_provisions: Vec::new(),
    };
    let err = b
        .assume_pod_volumes(&named_pod("p2", "uid-p2", &["other"]), n, &conflicting, &p2)
        .unwrap_err();
    assert!(err.contains("already assumed"), "{err}");
    assert_eq!(b.pv_owner("va"), Some(&p1));
    assert!(b.revert(&plan1));
    assert!(!b.pv_is_assumed("va"));
}

/// R1 P1-11: a pod mounting one WFFC claim through two volumes matches one
/// PV and plans one binding (no self-conflict).
#[test]
fn duplicate_claim_references_are_deduplicated() {
    let mut b = wffc_binder();
    b.upsert_pv(Arc::new(pv("va", "10Gi", "wffc", &["ReadWriteOnce"])));
    b.upsert_pv(Arc::new(pv("vb", "10Gi", "wffc", &["ReadWriteOnce"])));
    b.upsert_pvc(Arc::new(pvc("c", "5Gi", "wffc")));
    let mut p = pod(&["c", "c"]);
    p.spec.volumes[1].name = "second".to_owned();
    let claims = b.pod_claims(&p).unwrap().unwrap();
    assert_eq!(claims.delay.len(), 1, "one claim, referenced twice");
    let l = labels(&[(ZONE, "a")]);
    let n = NodeView {
        name: "n1",
        labels: &l,
    };
    let (r, vols) = b.find_pod_volumes(&claims, n);
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(vols.static_bindings.len(), 1);
    let plan = b
        .assume_pod_volumes(&p, n, &vols, &AssumeOwner::new("uid-p", 1))
        .unwrap()
        .unwrap();
    assert_eq!(plan.static_bindings.len(), 1);
    assert_eq!(
        usize::from(b.pv_is_assumed("va")) + usize::from(b.pv_is_assumed("vb")),
        1,
        "exactly one PV reserved"
    );
    // Every reference is still validated: a missing second claim fails.
    let missing = pod(&["c", "nope"]);
    assert_eq!(
        b.pod_claims(&missing).unwrap_err(),
        PreFilterError::ClaimNotFound("nope".to_owned())
    );
}

/// R1 P1-6: a `Lost` claim is rejected in PreFilter and Filter even while
/// `spec.volumeName` and `bind-completed` are still set.
#[test]
fn lost_claims_are_rejected_in_prefilter_and_filter() {
    let mut b = wffc_binder();
    let c = pvc("c", "1Gi", "wffc");
    let v = pv("v", "1Gi", "wffc", &["ReadWriteOnce"]);
    let (v, mut bound) = fully_bound(&v, &c);
    b.upsert_pv(Arc::new(v));
    bound.status.phase = "Lost".to_owned();
    b.upsert_pvc(Arc::new(bound.clone()));
    let err = b.pod_claims(&pod(&["c"])).unwrap_err();
    assert!(matches!(err, PreFilterError::ClaimLost { .. }), "{err:?}");
    assert!(
        err.message()
            .contains("bound to non-existent persistentvolume")
    );
    // Filter (with claims computed before the claim turned Lost).
    bound.status.phase = "Bound".to_owned();
    b.upsert_pvc(Arc::new(bound.clone()));
    let claims = b.pod_claims(&pod(&["c"])).unwrap().unwrap();
    let mut lost_claims = claims.clone();
    let mut lost = bound;
    lost.status.phase = "Lost".to_owned();
    lost_claims.bound = vec![Arc::new(lost)];
    let l = labels(&[(ZONE, "a")]);
    let n = NodeView {
        name: "n1",
        labels: &l,
    };
    assert!(b.find_pod_volumes(&claims, n).0.is_empty());
    assert!(
        b.find_pod_volumes(&lost_claims, n)
            .0
            .contains(ConflictReasons::PV_NOT_EXIST)
    );
}

fn csi_node(name: &str, driver: &str, count: i32) -> CSINode {
    CSINode {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSINodeSpec {
            drivers: Some(vec![CSINodeDriver {
                name: driver.to_owned(),
                node_id: name.to_owned(),
                allocatable: Some(Box::new(VolumeNodeResources { count: Some(count) })),
                ..CSINodeDriver::default()
            }]),
            ..CSINodeSpec::default()
        },
        ..CSINode::default()
    }
}

fn attachment(name: &str, pv_name: &str, node: &str) -> VolumeAttachment {
    VolumeAttachment {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: VolumeAttachmentSpec {
            attacher: "csi.example.com".to_owned(),
            source: VolumeAttachmentSource {
                persistent_volume_name: Some(pv_name.to_owned()),
                inline_volume_spec: None,
            },
            node_name: node.to_owned(),
        },
        ..VolumeAttachment::default()
    }
}

/// R1 P1-10: CSI limits count the deduplicated union of live
/// `VolumeAttachment`s, assigned pods' volumes and reservations, and charge
/// an unbound static claim (`kubernetes.io/no-provisioner` class) to the
/// chosen PV's `spec.csi.driver`.
#[test]
fn csi_limits_count_attachments_reservations_and_static_pv_driver() {
    let mut b = wffc_binder();
    b.set_csi_node("n1", Some(Arc::new(csi_node("n1", "csi.example.com", 1))));
    b.upsert_pv(Arc::new(pv("free", "10Gi", "wffc", &["ReadWriteOnce"])));
    b.upsert_pvc(Arc::new(pvc("c", "5Gi", "wffc")));
    let l = labels(&[(ZONE, "a")]);
    let n = NodeView {
        name: "n1",
        labels: &l,
    };
    let p = named_pod("p", "uid-p", &["c"]);
    let claims = b.pod_claims(&p).unwrap().unwrap();
    let (_, vols) = b.find_pod_volumes(&claims, n);
    assert_eq!(vols.static_bindings.len(), 1);
    assert!(b.volume_limits_ok(&p, n, &vols), "empty node has a slot");

    // A leftover attachment (no pod) occupies the only slot.
    let mut old = pv("old", "1Gi", "x", &["ReadWriteOnce"]);
    old.status.phase = "Released".to_owned();
    b.upsert_pv(Arc::new(old));
    let va = attachment("csi-old", "old", "n1");
    b.set_attachment("csi-old", Some(&va));
    assert!(
        !b.volume_limits_ok(&p, n, &vols),
        "the static no-provisioner claim is charged to the PV's CSI driver"
    );
    assert_eq!(
        b.volume_limits_check(&p, n, &vols),
        Err(VolumeLimitViolation::MaxVolumeCount)
    );
    // Deleting the attachment frees the slot.
    b.set_attachment("csi-old", None);
    assert!(b.volume_limits_ok(&p, n, &vols));

    // A reservation of another pod (claim not yet bound) occupies it too.
    let mut b2 = wffc_binder();
    b2.set_csi_node("n1", Some(Arc::new(csi_node("n1", "csi.example.com", 1))));
    b2.upsert_pv(Arc::new(pv("v1", "10Gi", "wffc", &["ReadWriteOnce"])));
    b2.upsert_pv(Arc::new(pv("v2", "10Gi", "wffc", &["ReadWriteOnce"])));
    b2.upsert_pvc(Arc::new(pvc("c1", "5Gi", "wffc")));
    b2.upsert_pvc(Arc::new(pvc("c2", "5Gi", "wffc")));
    let first = named_pod("first", "uid-first", &["c1"]);
    let claims = b2.pod_claims(&first).unwrap().unwrap();
    let (_, vols1) = b2.find_pod_volumes(&claims, n);
    b2.assume_pod_volumes(&first, n, &vols1, &AssumeOwner::new("uid-first", 1))
        .unwrap();
    b2.reserve_pod_node(&first, "n1", &vols1);
    let second = named_pod("second", "uid-second", &["c2"]);
    let claims = b2.pod_claims(&second).unwrap().unwrap();
    let (r, vols2) = b2.find_pod_volumes(&claims, n);
    assert!(r.is_empty());
    assert!(
        !b2.volume_limits_ok(&second, n, &vols2),
        "reservation counted"
    );
    // The assigned pod observed by the informer keeps its planned volume.
    b2.set_pod_node(&first, "n1");
    assert!(!b2.volume_limits_ok(&second, n, &vols2));
    b2.remove_pod("uid-first");
    assert!(b2.volume_limits_ok(&second, n, &vols2));
}

/// R3 P1-6 / P1-7: Reserve returns a plan for EVERY pod that references a
/// claim -- also when all its claims are already `Bound` (nothing to write)
/// -- carrying those claims in `bound_claims`, so PreBind always
/// re-verifies them before `pods/binding`. Only a pod without any claim
/// gets `None`.
#[test]
fn reserve_plans_all_bound_pods_and_skips_only_claimless_ones() {
    let mut b = wffc_binder();
    let c = pvc("c", "1Gi", "wffc");
    let mut v = pv("v", "1Gi", "wffc", &["ReadWriteOnce"]);
    v.metadata.uid = "uid-pv-v".to_owned();
    let (v, bound) = fully_bound(&v, &c);
    b.upsert_pv(Arc::new(v));
    b.upsert_pvc(Arc::new(bound.clone()));
    let l = labels(&[(ZONE, "a")]);
    let n = NodeView {
        name: "n1",
        labels: &l,
    };
    let p = named_pod("p", "uid-p", &["c"]);
    let claims = b.pod_claims(&p).unwrap().unwrap();
    assert_eq!(claims.bound.len(), 1);
    let (r, vols) = b.find_pod_volumes(&claims, n);
    assert!(r.is_empty() && vols.is_empty(), "{r:?}");
    let owner = AssumeOwner::new("uid-p", 1);
    let plan = b
        .assume_pod_volumes(&p, n, &vols, &owner)
        .unwrap()
        .expect("an all-bound pod still gets a plan");
    assert!(plan.static_bindings.is_empty() && plan.provisions.is_empty());
    assert_eq!(plan.bound_claims.len(), 1);
    let bc = &plan.bound_claims[0];
    assert_eq!(
        (bc.name.as_str(), bc.pv_name.as_str(), bc.pv_uid.as_str()),
        ("c", "v", "uid-pv-v")
    );
    assert_eq!(bc.pvc_uid, bound.metadata.uid);
    let none = named_pod("bare", "uid-bare", &[]);
    assert!(
        b.assume_pod_volumes(&none, n, &PodVolumes::default(), &owner)
            .unwrap()
            .is_none(),
        "no claims -> no plan"
    );
}

/// R3 P1-10: an unresolved attachment named `N` (its PV is unknown) and a
/// real volume whose opaque CSI handle is literally `"va:N"` are two
/// distinct slots: 1 + 1 = 2 > driver limit 1.
#[test]
fn unresolved_attachment_slot_never_collides_with_a_literal_handle() {
    let mut b = wffc_binder();
    b.set_csi_node("n1", Some(Arc::new(csi_node("n1", "csi.example.com", 1))));
    let name = "csi-unresolved";
    let va = attachment(name, "missing-pv", "n1");
    b.set_attachment(name, Some(&va));
    let c = pvc("c", "1Gi", "wffc");
    let mut v = pv("v", "1Gi", "wffc", &["ReadWriteOnce"]);
    format!("va:{name}").clone_into(
        &mut v
            .spec
            .persistent_volume_source
            .csi
            .as_deref_mut()
            .unwrap()
            .volume_handle,
    );
    let (v, bound) = fully_bound(&v, &c);
    b.upsert_pv(Arc::new(v));
    b.upsert_pvc(Arc::new(bound));
    let l = labels(&[(ZONE, "a")]);
    let n = NodeView {
        name: "n1",
        labels: &l,
    };
    let p = named_pod("p", "uid-p", &["c"]);
    assert!(
        !b.volume_limits_ok(&p, n, &PodVolumes::default()),
        "unresolved attachment + literal \"va:N\" handle = 2 > 1"
    );
    // Without the unresolved attachment the volume fits.
    b.set_attachment(name, None);
    assert!(b.volume_limits_ok(&p, n, &PodVolumes::default()));
}

/// Astra R1 P1-7: `find_matching_volume` checks PVC label selectors even for a
/// pre-bound PV (`spec.claimRef` pointing to the claim).
#[test]
fn prebound_pv_must_still_satisfy_claim_selector() {
    let mut claim = pvc("c-sel", "5Gi", "std");
    claim.spec.selector = Some(Box::new(LabelSelector {
        match_labels: Some(labels(&[("tier", "gold")])),
        match_expressions: Vec::new(),
    }));
    let mut wrong_labels = pv("pv-pre-wrong", "5Gi", "std", &["ReadWriteOnce"]);
    wrong_labels.spec.claim_ref = claim_ref(&claim, "");
    wrong_labels.metadata.labels = Some(labels(&[("tier", "silver")]));
    let none = |_: &str| false;
    assert!(
        find_matching_volume(&claim, [&wrong_labels], None, &none, false).is_none(),
        "pre-bound PV with non-matching labels must not satisfy selector"
    );
    let mut right_labels = wrong_labels.clone();
    right_labels.metadata.labels = Some(labels(&[("tier", "gold")]));
    let matched = find_matching_volume(&claim, [&wrong_labels, &right_labels], None, &none, false);
    assert_eq!(
        matched.map(|v| v.metadata.name.as_str()),
        Some("pv-pre-wrong")
    );
}

/// Astra R1 P1-8: when `local.csi.rustkube.io` is a registered `CSIDriver`,
/// `rancher.io/local-path` `WaitForFirstConsumer` claims only schedule onto
/// nodes whose `CSINode` advertises `local.csi.rustkube.io` (never an agent
/// node without the local driver).
#[test]
fn local_path_wffc_requires_local_csi_driver_on_node() {
    let mut b = VolumeBinder::default();
    let mut lp_sc = StorageClass {
        metadata: ObjectMeta {
            name: "local-path".to_owned(),
            annotations: Some(labels(&[(
                rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS,
                "true",
            )])),
            ..ObjectMeta::default()
        },
        provisioner: rk_volume_binding::LOCAL_PATH_PROVISIONER.to_owned(),
        volume_binding_mode: Some(rk_volume_binding::BINDING_WAIT_FOR_FIRST_CONSUMER.to_owned()),
        ..StorageClass::default()
    };
    lp_sc.reclaim_policy = Some("Delete".to_owned());
    b.set_class("local-path", Some(Arc::new(lp_sc)));
    b.set_csi_driver(
        rk_volume_binding::LOCAL_CSI_DRIVER,
        Some(Arc::new(CSIDriver {
            metadata: ObjectMeta {
                name: rk_volume_binding::LOCAL_CSI_DRIVER.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })),
    );
    b.set_csi_node(
        "server-node",
        Some(Arc::new(csi_node(
            "server-node",
            rk_volume_binding::LOCAL_CSI_DRIVER,
            10,
        ))),
    );
    // Agent node has no local.csi.rustkube.io CSINode entry.
    b.set_csi_node("agent-node", None);

    // Omitted storageClassName (`None`) stays pending in the scheduler until
    // admission / retroactive default assignment persists the immutable class
    // name (upstream `pv_helpers.go:96`, `volumebinding/binder.go:808-827`).
    let mut omitted = pvc("c-omitted", "1Gi", "local-path");
    omitted.spec.storage_class_name = None;
    b.upsert_pvc(Arc::new(omitted.clone()));
    let p = named_pod("p-lp", "uid-p-lp", &["c-omitted"]);
    assert!(
        matches!(b.pod_claims(&p), Err(PreFilterError::UnboundImmediate)),
        "omitted storageClassName must wait until default class is persisted"
    );

    // Once default class `local-path` is persisted, WFFC scheduling filters on
    // `local.csi.rustkube.io` CSINode presence.
    let mut persisted = omitted;
    persisted.spec.storage_class_name = Some("local-path".to_owned());
    b.upsert_pvc(Arc::new(persisted));
    let claims = b
        .pod_claims(&p)
        .expect("persisted WFFC default class resolves")
        .expect("has claims");
    assert_eq!(claims.delay.len(), 1);

    let empty = BTreeMap::new();
    let agent = NodeView {
        name: "agent-node",
        labels: &empty,
    };
    let (agent_reasons, _) = b.find_pod_volumes(&claims, agent);
    assert!(
        agent_reasons.contains(ConflictReasons::BIND_CONFLICT),
        "agent node without local CSI driver must be rejected: {agent_reasons:?}"
    );
    let server = NodeView {
        name: "server-node",
        labels: &empty,
    };
    let (server_reasons, server_vols) = b.find_pod_volumes(&claims, server);
    assert!(
        server_reasons.is_empty() && server_vols.dynamic_provisions.len() == 1,
        "server node with local CSI driver must be accepted: {server_reasons:?}"
    );

    // Explicit `Some("")` opts out of default class resolution (P1-5).
    let mut optout = pvc("c-optout", "1Gi", "");
    optout.spec.storage_class_name = Some(String::new());
    b.upsert_pvc(Arc::new(optout));
    let p_opt = named_pod("p-opt", "uid-p-opt", &["c-optout"]);
    assert!(
        matches!(b.pod_claims(&p_opt), Err(PreFilterError::UnboundImmediate)),
        "explicit empty storageClassName must stay opted out of WFFC default class"
    );
}

/// Astra R2 P1-7: static PVs (both local CSI and adopted Rancher `local-path`
/// `hostPath`/`local` PVs) and already-bound PVs MUST verify CSI driver
/// availability on the candidate node (`CSINode`), so an agent without
/// `local.csi.rustkube.io` is never selected even when a static PV satisfies
/// a `WaitForFirstConsumer` claim.
#[allow(clippy::too_many_lines)]
#[test]
fn static_and_bound_local_path_pvs_require_driver_on_node() {
    let mut b = VolumeBinder::default();
    let mut lp_sc = StorageClass {
        metadata: ObjectMeta {
            name: "local-path".to_owned(),
            annotations: Some(labels(&[(
                rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS,
                "true",
            )])),
            ..ObjectMeta::default()
        },
        provisioner: rk_volume_binding::LOCAL_PATH_PROVISIONER.to_owned(),
        volume_binding_mode: Some(rk_volume_binding::BINDING_WAIT_FOR_FIRST_CONSUMER.to_owned()),
        ..StorageClass::default()
    };
    lp_sc.reclaim_policy = Some("Delete".to_owned());
    b.set_class("local-path", Some(Arc::new(lp_sc)));
    b.set_csi_driver(
        rk_volume_binding::LOCAL_CSI_DRIVER,
        Some(Arc::new(CSIDriver {
            metadata: ObjectMeta {
                name: rk_volume_binding::LOCAL_CSI_DRIVER.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })),
    );
    b.set_csi_node(
        "server-node",
        Some(Arc::new(csi_node(
            "server-node",
            rk_volume_binding::LOCAL_CSI_DRIVER,
            10,
        ))),
    );
    b.set_csi_node("agent-node", None);

    let empty = BTreeMap::new();
    let agent = NodeView {
        name: "agent-node",
        labels: &empty,
    };
    let server = NodeView {
        name: "server-node",
        labels: &empty,
    };

    // Case 1: Static Available `local.csi.rustkube.io` PV matching WFFC claim.
    let mut static_csi = pv("pv-static-csi", "1Gi", "local-path", &["ReadWriteOnce"]);
    static_csi
        .spec
        .persistent_volume_source
        .csi
        .as_deref_mut()
        .unwrap()
        .driver = rk_volume_binding::LOCAL_CSI_DRIVER.to_owned();
    b.upsert_pv(Arc::new(static_csi));
    b.upsert_pvc(Arc::new(pvc("c-static-csi", "1Gi", "local-path")));
    let claims = b
        .pod_claims(&named_pod("p-sc", "uid-p-sc", &["c-static-csi"]))
        .unwrap()
        .unwrap();
    let (agent_reasons, agent_vols) = b.find_pod_volumes(&claims, agent);
    assert!(
        !agent_reasons.is_empty() && agent_vols.static_bindings.is_empty(),
        "agent without local CSI driver must NOT match static local CSI PV: {agent_reasons:?}"
    );
    let (server_reasons, server_vols) = b.find_pod_volumes(&claims, server);
    assert!(
        server_reasons.is_empty() && server_vols.static_bindings.len() == 1,
        "server with local CSI driver must match static local CSI PV: {server_reasons:?}"
    );

    // Case 2: Static Available adopted Rancher `local-path` hostPath PV (no CSI source).
    b.remove_pv("pv-static-csi");
    let mut static_hp = pv("pv-static-hp", "1Gi", "local-path", &["ReadWriteOnce"]);
    static_hp.spec.persistent_volume_source.csi = None;
    static_hp.spec.persistent_volume_source.host_path =
        Some(Box::new(rk_api_core::HostPathVolumeSource {
            path: "/opt/local-path-provisioner/pv-static-hp_ns_c".to_owned(),
            type_: Some("DirectoryOrCreate".to_owned()),
        }));
    static_hp.metadata.annotations = Some(labels(&[(
        rk_volume_binding::ANN_DYNAMICALLY_PROVISIONED,
        rk_volume_binding::LOCAL_PATH_PROVISIONER,
    )]));
    b.upsert_pv(Arc::new(static_hp.clone()));
    let (agent_reasons, agent_vols) = b.find_pod_volumes(&claims, agent);
    assert!(
        !agent_reasons.is_empty() && agent_vols.static_bindings.is_empty(),
        "agent without local CSI driver must NOT match static adopted local-path PV: {agent_reasons:?}"
    );
    let (server_reasons, server_vols) = b.find_pod_volumes(&claims, server);
    assert!(
        server_reasons.is_empty() && server_vols.static_bindings.len() == 1,
        "server with local CSI driver must match static adopted local-path PV: {server_reasons:?}"
    );

    // Case 3: Already-bound adopted Rancher `local-path` PV without nodeAffinity.
    let bound_claim = pvc("c-bound-hp", "1Gi", "local-path");
    let mut bound_pv = static_hp;
    bound_pv.metadata.name = "pv-bound-hp".to_owned();
    let (bound_pv, bound_claim) = fully_bound(&bound_pv, &bound_claim);
    b.upsert_pv(Arc::new(bound_pv));
    b.upsert_pvc(Arc::new(bound_claim));
    let bound_claims = b
        .pod_claims(&named_pod("p-bh", "uid-p-bh", &["c-bound-hp"]))
        .unwrap()
        .unwrap();
    let (agent_reasons, _) = b.find_pod_volumes(&bound_claims, agent);
    assert!(
        agent_reasons.contains(ConflictReasons::NODE_CONFLICT),
        "agent without local CSI driver must be rejected for bound local-path PV: {agent_reasons:?}"
    );
    let (server_reasons, _) = b.find_pod_volumes(&bound_claims, server);
    assert!(
        server_reasons.is_empty(),
        "server with local CSI driver must accept bound local-path PV: {server_reasons:?}"
    );
}

/// Astra R3 P1-3: with NO cluster-wide `CSIDriver` object registered for
/// `local.csi.rustkube.io` (deleted, or not yet restored), a bound PV that
/// explicitly names the built-in node-local driver is still only placed on
/// nodes whose `CSINode` advertises `local.csi.rustkube.io`: an agent
/// without the registration is rejected, the server node is accepted.
#[allow(clippy::too_many_lines)]
#[test]
fn bound_local_csi_pv_requires_csi_node_even_without_csi_driver_object() {
    let mut b = VolumeBinder::default();
    b.set_class(
        "local-csi",
        Some(Arc::new(class(
            "local-csi",
            "Immediate",
            rk_volume_binding::LOCAL_CSI_DRIVER,
        ))),
    );
    // Deliberately no `set_csi_driver(LOCAL_CSI_DRIVER, ..)`.
    b.set_csi_node(
        "server-node",
        Some(Arc::new(csi_node(
            "server-node",
            rk_volume_binding::LOCAL_CSI_DRIVER,
            10,
        ))),
    );
    b.set_csi_node(
        "agent-node",
        Some(Arc::new(csi_node("agent-node", "csi.example.com", 10))),
    );

    let mut local_pv = pv("pv-local", "1Gi", "local-csi", &["ReadWriteOnce"]);
    local_pv
        .spec
        .persistent_volume_source
        .csi
        .as_deref_mut()
        .unwrap()
        .driver = rk_volume_binding::LOCAL_CSI_DRIVER.to_owned();
    let (bound_pv, bound_claim) = fully_bound(&local_pv, &pvc("c-local", "1Gi", "local-csi"));
    b.upsert_pv(Arc::new(bound_pv));
    b.upsert_pvc(Arc::new(bound_claim));
    let claims = b
        .pod_claims(&named_pod("p-local", "uid-p-local", &["c-local"]))
        .unwrap()
        .unwrap();

    let empty = BTreeMap::new();
    let agent = NodeView {
        name: "agent-node",
        labels: &empty,
    };
    let unregistered = NodeView {
        name: "bare-node",
        labels: &empty,
    };
    let server = NodeView {
        name: "server-node",
        labels: &empty,
    };
    let (agent_reasons, _) = b.find_pod_volumes(&claims, agent);
    assert!(
        agent_reasons.contains(ConflictReasons::NODE_CONFLICT),
        "agent whose CSINode lacks local.csi.rustkube.io must be rejected: {agent_reasons:?}"
    );
    let (bare_reasons, _) = b.find_pod_volumes(&claims, unregistered);
    assert!(
        bare_reasons.contains(ConflictReasons::NODE_CONFLICT),
        "node without any CSINode must be rejected: {bare_reasons:?}"
    );
    let (server_reasons, _) = b.find_pod_volumes(&claims, server);
    assert!(
        server_reasons.is_empty(),
        "node advertising local.csi.rustkube.io must be accepted: {server_reasons:?}"
    );

    // External third-party drivers keep upstream behavior: no `CSIDriver`
    // object means no `CSINode` requirement.
    let ext_pv = pv("pv-ext", "1Gi", "ext", &["ReadWriteOnce"]);
    let (ext_pv, ext_claim) = fully_bound(&ext_pv, &pvc("c-ext", "1Gi", "ext"));
    b.upsert_pv(Arc::new(ext_pv));
    b.upsert_pvc(Arc::new(ext_claim));
    let ext_claims = b
        .pod_claims(&named_pod("p-ext", "uid-p-ext", &["c-ext"]))
        .unwrap()
        .unwrap();
    let (bare_ext, _) = b.find_pod_volumes(&ext_claims, unregistered);
    assert!(
        bare_ext.is_empty(),
        "external driver without CSIDriver object must not require CSINode: {bare_ext:?}"
    );
}

fn csi_driver_obj(name: &str, prevent_if_missing: Option<bool>) -> CSIDriver {
    CSIDriver {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            prevent_pod_scheduling_if_missing: prevent_if_missing,
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    }
}

/// P1-7 (upstream `nodevolumelimits/csi.go:365` + `volumebinding`):
/// `CSIDriver.spec.preventPodSchedulingIfMissing` is enforced consistently for
/// both bound CSI claims and dynamic WFFC provisioning when the driver is
/// absent from `CSINode`, while `false` does not falsely require registration.
#[test]
#[allow(clippy::too_many_lines)]
fn prevent_pod_scheduling_if_missing_controls_bound_and_dynamic_csi_claims() {
    let drv = "csi.example.com";
    let l = labels(&[(ZONE, "a")]);
    let n = NodeView {
        name: "n1",
        labels: &l,
    };

    // --- Bound CSI claim ---
    let mut b = VolumeBinder::new();
    let raw_c = pvc("bound-c", "1Gi", "imm");
    let raw_v = pv("bound-v", "1Gi", "imm", &["ReadWriteOnce"]);
    let (v, c) = fully_bound(&raw_v, &raw_c);
    b.upsert_pv(Arc::new(v));
    b.upsert_pvc(Arc::new(c));
    let p_bound = named_pod("p-bound", "uid-bound", &["bound-c"]);

    // No CSINode + preventPodSchedulingIfMissing=false -> allowed.
    b.set_csi_driver(drv, Some(Arc::new(csi_driver_obj(drv, Some(false)))));
    assert!(
        b.volume_limits_ok(&p_bound, n, &PodVolumes::default()),
        "bound CSI claim allowed when preventPodSchedulingIfMissing=false and driver missing"
    );

    // No CSINode + preventPodSchedulingIfMissing=true -> rejected with the
    // driver-specific violation (upstream `<driver> CSI driver is not
    // installed on the node`).
    b.set_csi_driver(drv, Some(Arc::new(csi_driver_obj(drv, Some(true)))));
    assert!(
        !b.volume_limits_ok(&p_bound, n, &PodVolumes::default()),
        "bound CSI claim rejected when preventPodSchedulingIfMissing=true and CSINode absent"
    );
    assert_eq!(
        b.volume_limits_check(&p_bound, n, &PodVolumes::default()),
        Err(VolumeLimitViolation::DriverNotInstalled(drv.to_owned()))
    );

    // CSINode exists for another driver only -> still rejected when true.
    b.set_csi_node("n1", Some(Arc::new(csi_node("n1", "other.csi.io", 5))));
    assert!(
        !b.volume_limits_ok(&p_bound, n, &PodVolumes::default()),
        "bound CSI claim rejected when preventPodSchedulingIfMissing=true and driver absent from CSINode"
    );

    // Registering the driver on CSINode admits the pod.
    b.set_csi_node("n1", Some(Arc::new(csi_node("n1", drv, 2))));
    assert!(
        b.volume_limits_ok(&p_bound, n, &PodVolumes::default()),
        "bound CSI claim admitted once driver is present on CSINode"
    );

    // --- Dynamic WFFC provisioning ---
    let mut b_dyn = VolumeBinder::new();
    let mut sc = StorageClass::default();
    sc.metadata.name = "dyn-wffc".to_owned();
    sc.provisioner = drv.to_owned();
    sc.volume_binding_mode = Some("WaitForFirstConsumer".to_owned());
    b_dyn.set_class("dyn-wffc", Some(Arc::new(sc)));
    b_dyn.upsert_pvc(Arc::new(pvc("dyn-c", "1Gi", "dyn-wffc")));
    let p_dyn = named_pod("p-dyn", "uid-dyn", &["dyn-c"]);
    let claims = b_dyn.pod_claims(&p_dyn).unwrap().unwrap();

    // Missing driver + preventPodSchedulingIfMissing=false -> NOT falsely rejected.
    b_dyn.set_csi_driver(drv, Some(Arc::new(csi_driver_obj(drv, Some(false)))));
    let (reasons, vols) = b_dyn.find_pod_volumes(&claims, n);
    assert!(
        reasons.is_empty() && vols.dynamic_provisions.len() == 1,
        "dynamic WFFC allowed when preventPodSchedulingIfMissing=false and driver missing: {reasons:?}"
    );
    assert!(b_dyn.volume_limits_ok(&p_dyn, n, &vols));

    // Missing driver + preventPodSchedulingIfMissing=true -> rejected in BOTH
    // dynamic provisioning and volume_limits_ok.
    b_dyn.set_csi_driver(drv, Some(Arc::new(csi_driver_obj(drv, Some(true)))));
    let (reasons, vols) = b_dyn.find_pod_volumes(&claims, n);
    assert!(
        reasons.contains(ConflictReasons::BIND_CONFLICT),
        "dynamic WFFC rejected when preventPodSchedulingIfMissing=true and driver missing"
    );
    assert!(!b_dyn.volume_limits_ok(&p_dyn, n, &vols));
    assert_eq!(
        b_dyn.volume_limits_check(&p_dyn, n, &vols),
        Err(VolumeLimitViolation::DriverNotInstalled(drv.to_owned()))
    );

    // Driver registered on CSINode -> dynamic WFFC admitted.
    b_dyn.set_csi_node("n1", Some(Arc::new(csi_node("n1", drv, 2))));
    let (reasons, vols) = b_dyn.find_pod_volumes(&claims, n);
    assert!(reasons.is_empty() && vols.dynamic_provisions.len() == 1);
    assert!(b_dyn.volume_limits_ok(&p_dyn, n, &vols));
}

/// P1: API defaulting sets `CSIDriver.spec.preventPodSchedulingIfMissing = Some(false)`
/// on `local.csi.rustkube.io`; dynamic `local-path` `WaitForFirstConsumer` claims
/// must still reject any agent node whose `CSINode` lacks `local.csi.rustkube.io`.
#[test]
fn dynamic_local_path_wffc_rejects_node_without_driver_when_defaulted_false() {
    let mut b = VolumeBinder::default();
    let mut lp_sc = StorageClass {
        metadata: ObjectMeta {
            name: "local-path".to_owned(),
            annotations: Some(labels(&[(
                rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS,
                "true",
            )])),
            ..ObjectMeta::default()
        },
        provisioner: rk_volume_binding::LOCAL_PATH_PROVISIONER.to_owned(),
        volume_binding_mode: Some(rk_volume_binding::BINDING_WAIT_FOR_FIRST_CONSUMER.to_owned()),
        ..StorageClass::default()
    };
    lp_sc.reclaim_policy = Some("Delete".to_owned());
    b.set_class("local-path", Some(Arc::new(lp_sc)));

    // API-defaulted CSIDriver has `prevent_pod_scheduling_if_missing: Some(false)`.
    b.set_csi_driver(
        rk_volume_binding::LOCAL_CSI_DRIVER,
        Some(Arc::new(CSIDriver {
            metadata: ObjectMeta {
                name: rk_volume_binding::LOCAL_CSI_DRIVER.to_owned(),
                ..ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                prevent_pod_scheduling_if_missing: Some(false),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })),
    );
    b.set_csi_node(
        "server-node",
        Some(Arc::new(csi_node(
            "server-node",
            rk_volume_binding::LOCAL_CSI_DRIVER,
            10,
        ))),
    );
    b.set_csi_node("agent-bare", None);
    b.set_csi_node(
        "agent-other",
        Some(Arc::new(csi_node("agent-other", "csi.example.com", 10))),
    );

    b.upsert_pvc(Arc::new(pvc("c-dyn-lp", "1Gi", "local-path")));
    let p = named_pod("p-dyn-lp", "uid-p-dyn-lp", &["c-dyn-lp"]);
    let claims = b.pod_claims(&p).unwrap().unwrap();
    assert_eq!(claims.delay.len(), 1);

    let empty = BTreeMap::new();
    let agent_bare = NodeView {
        name: "agent-bare",
        labels: &empty,
    };
    let agent_other = NodeView {
        name: "agent-other",
        labels: &empty,
    };
    let server = NodeView {
        name: "server-node",
        labels: &empty,
    };

    let (bare_reasons, bare_vols) = b.find_pod_volumes(&claims, agent_bare);
    assert!(
        bare_reasons.contains(ConflictReasons::BIND_CONFLICT)
            && bare_vols.dynamic_provisions.is_empty(),
        "agent without CSINode must be rejected for local-path WFFC even when preventPodSchedulingIfMissing=Some(false): {bare_reasons:?}"
    );
    let (other_reasons, other_vols) = b.find_pod_volumes(&claims, agent_other);
    assert!(
        other_reasons.contains(ConflictReasons::BIND_CONFLICT)
            && other_vols.dynamic_provisions.is_empty(),
        "agent lacking local.csi.rustkube.io must be rejected for local-path WFFC: {other_reasons:?}"
    );
    let (server_reasons, server_vols) = b.find_pod_volumes(&claims, server);
    assert!(
        server_reasons.is_empty() && server_vols.dynamic_provisions.len() == 1,
        "server node with local CSI driver must be accepted: {server_reasons:?}"
    );
    assert!(
        !b.volume_limits_ok(&p, agent_bare, &server_vols),
        "volume_limits_ok must also reject agent lacking local.csi.rustkube.io"
    );
    assert!(b.volume_limits_ok(&p, server, &server_vols));
}

/// Fixfwd2 Item 2 (P1, default-class race): a controller/scheduler-bound PV
/// (`pv.kubernetes.io/bound-by-controller: yes`) of class A whose `claimRef`
/// points to a PVC that was retroactively assigned class B must NOT be matched
/// by `find_best_match_for_claim`, and `check_static_binding` must fail.
#[test]
fn controller_bound_pv_with_mismatched_class_is_not_matched() {
    let mut claim_b = pvc("c-race", "1Gi", "class-b");
    let mut pv_a = pv("pv-a", "1Gi", "class-a", &["ReadWriteOnce"]);
    pv_a.status.phase = "Available".to_owned();
    let (mut bound_pv_a, _) = bind_volume_to_claim(&pv_a, &claim_b);
    bound_pv_a.metadata.resource_version = "5".to_owned();
    claim_b.metadata.resource_version = "6".to_owned();

    assert!(
        find_best_match_for_claim(&claim_b, &[&bound_pv_a], false).is_none(),
        "controller-bound class-a PV must not match class-b PVC"
    );
    let empty = BTreeMap::new();
    let node = NodeView {
        name: "n1",
        labels: &empty,
    };
    assert!(
        matches!(
            check_static_binding(
                &bound_pv_a,
                &claim_b,
                Some(&bound_pv_a),
                Some(&claim_b),
                node
            ),
            BindingCheck::Failed(_)
        ),
        "check_static_binding must fail when live PVC class differs from controller-bound PV class"
    );
}

/// Fixfwd2 Item 3 (P1, local-path stall without built-in CSIDriver): when the
/// cluster-wide `CSIDriver/local.csi.rustkube.io` object is absent (deleted),
/// but `server-node` still registers `local.csi.rustkube.io` in its `CSINode`,
/// a dynamic `rancher.io/local-path` `WaitForFirstConsumer` claim (and an
/// adopted Rancher `local-path` PV) must still reject an agent lacking the
/// plugin and select `server-node` instead of stalling in `WrongNode`.
#[test]
fn local_path_wffc_rejects_agent_without_plugin_when_csi_driver_object_absent() {
    let mut b = VolumeBinder::default();
    let mut lp_sc = StorageClass {
        metadata: ObjectMeta {
            name: "local-path".to_owned(),
            annotations: Some(labels(&[(
                rk_volume_binding::ANN_DEFAULT_STORAGE_CLASS,
                "true",
            )])),
            ..ObjectMeta::default()
        },
        provisioner: rk_volume_binding::LOCAL_PATH_PROVISIONER.to_owned(),
        volume_binding_mode: Some(rk_volume_binding::BINDING_WAIT_FOR_FIRST_CONSUMER.to_owned()),
        ..StorageClass::default()
    };
    lp_sc.reclaim_policy = Some("Delete".to_owned());
    b.set_class("local-path", Some(Arc::new(lp_sc)));

    // Deliberately NO `CSIDriver/local.csi.rustkube.io` object in `b.csi_drivers`.
    b.set_csi_node(
        "server-node",
        Some(Arc::new(csi_node(
            "server-node",
            rk_volume_binding::LOCAL_CSI_DRIVER,
            10,
        ))),
    );
    b.set_csi_node("agent-bare", None);
    b.set_csi_node(
        "agent-other",
        Some(Arc::new(csi_node("agent-other", "csi.example.com", 10))),
    );

    b.upsert_pvc(Arc::new(pvc("c-lp-nodrv", "1Gi", "local-path")));
    let p = named_pod("p-lp-nodrv", "uid-p-lp-nodrv", &["c-lp-nodrv"]);
    let claims = b.pod_claims(&p).unwrap().unwrap();
    assert_eq!(claims.delay.len(), 1);

    let empty = BTreeMap::new();
    let agent_bare = NodeView {
        name: "agent-bare",
        labels: &empty,
    };
    let agent_other = NodeView {
        name: "agent-other",
        labels: &empty,
    };
    let server = NodeView {
        name: "server-node",
        labels: &empty,
    };

    let (bare_reasons, bare_vols) = b.find_pod_volumes(&claims, agent_bare);
    assert!(
        bare_reasons.contains(ConflictReasons::BIND_CONFLICT)
            && bare_vols.dynamic_provisions.is_empty(),
        "agent without CSINode must be rejected for local-path WFFC even when CSIDriver object is absent: {bare_reasons:?}"
    );
    let (other_reasons, other_vols) = b.find_pod_volumes(&claims, agent_other);
    assert!(
        other_reasons.contains(ConflictReasons::BIND_CONFLICT)
            && other_vols.dynamic_provisions.is_empty(),
        "agent lacking local.csi.rustkube.io must be rejected for local-path WFFC when CSIDriver object is absent: {other_reasons:?}"
    );
    let (server_reasons, server_vols) = b.find_pod_volumes(&claims, server);
    assert!(
        server_reasons.is_empty() && server_vols.dynamic_provisions.len() == 1,
        "server-node advertising local.csi.rustkube.io in CSINode must be accepted: {server_reasons:?}"
    );
    assert!(!b.volume_limits_ok(&p, agent_bare, &server_vols));
    assert!(b.volume_limits_ok(&p, server, &server_vols));
}
