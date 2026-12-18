use super::*;
use rk_api_core::ConfigMap;

#[test]
fn continue_token_roundtrip() {
    let t = encode_continue(Revision(1_000_000_000_042), "ns/b");
    assert_eq!(
        decode_continue(&t).unwrap(),
        (Some(Revision(1_000_000_000_042)), "ns/b\0".to_owned())
    );
    assert!(decode_continue("!!").is_err());
    let evil = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"v":"meta.k8s.io/v1","rv":5,"start":"../x"}"#);
    assert!(decode_continue(&evil).is_err());

    // LS1: rv = -1 inconsistent continue token + upstream leading-slash start key;
    // NUL-terminated and clean cursors stay distinct.
    let inc = encode_inconsistent_continue("c02\0");
    assert_eq!(decode_continue(&inc).unwrap(), (None, "c02\0".to_owned()));
    let clean_inc = encode_inconsistent_continue("default");
    assert_eq!(
        decode_continue(&clean_inc).unwrap(),
        (None, "default".to_owned())
    );
    let upstream_inc = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode("{\"v\":\"meta.k8s.io/v1\",\"rv\":-1,\"start\":\"/c02\\u0000\"}");
    assert_eq!(
        decode_continue(&upstream_inc).unwrap(),
        (None, "c02\0".to_owned())
    );
    let root = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"v":"meta.k8s.io/v1","rv":1,"start":"/"}"#);
    assert_eq!(
        decode_continue(&root).unwrap(),
        (Some(Revision(1)), String::new())
    );
    for bad_json in [
        r#"{"v":"meta.k8s.io/v1","rv":0,"start":"c02"}"#,
        r#"{"v":"meta.k8s.io/v1","rv":1,"start":"./x"}"#,
        r#"{"v":"meta.k8s.io/v1","rv":1,"start":"a//b"}"#,
        r#"{"v":"meta.k8s.io/v1","rv":1,"start":"a/"}"#,
    ] {
        let tok = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bad_json);
        assert!(decode_continue(&tok).is_err(), "{bad_json}");
    }
}

#[test]
fn rv_rendering() {
    assert_eq!(rv_string(Revision(1_000_000_000_001)), "1000000000001");
    assert_eq!(rv_string(Revision(7)), "7");
    assert_eq!(parse_rv("").unwrap(), None);
    assert_eq!(parse_rv("0").unwrap(), None);
    assert_eq!(parse_rv("00").unwrap(), None);
    assert_eq!(parse_rv("7").unwrap(), Some(Revision(7)));
    let bad = parse_rv("notanumber").unwrap_err();
    assert_eq!(bad.code(), 400);
    assert_eq!(
        bad.message(),
        r#"resourceVersion: Invalid value: "notanumber": strconv.ParseUint: parsing "notanumber": invalid syntax"#,
    );
    let overflow = parse_rv("99999999999999999999999999").unwrap_err();
    assert_eq!(overflow.code(), 400);
    assert_eq!(
        overflow.message(),
        r#"resourceVersion: Invalid value: "99999999999999999999999999": strconv.ParseUint: parsing "99999999999999999999999999": value out of range"#,
    );
}

#[test]
fn admitted_delete_grace_normalizes() {
    let none = |_: Option<i64>| None;
    let mut m = rk_api_meta::ObjectMeta::default();
    assert_eq!(admitted_delete_grace(&m, None, none), None);
    assert_eq!(admitted_delete_grace(&m, Some(-5), none), Some(1));
    assert_eq!(admitted_delete_grace(&m, Some(7), none), Some(7));
    assert_eq!(
        admitted_delete_grace(&m, None, |r| Some(r.unwrap_or(30))),
        Some(30)
    );
    m.deletion_timestamp = Some(Time::from_unix_seconds(100));
    assert_eq!(admitted_delete_grace(&m, Some(-1), none), Some(1));
}

/// `rest.BeforeDelete` updates the shared period as upstream does, so a
/// retry of the same request reads the effective one.
#[test]
fn before_delete_updates_the_shared_grace() {
    let now = Time::from_unix_seconds(1_000);
    let mut cm = rk_api_core::ConfigMap::default();
    for (given, want) in [(None, None), (Some(-5), Some(1)), (Some(7), Some(7))] {
        let mut g = given;
        let plan = before_delete(&mut cm, &mut g, now);
        assert!(!plan.graceful && !plan.pending, "{given:?}");
        assert_eq!(g, want, "{given:?}");
    }
    let mut pod = rk_api_core::Pod::default();
    pod.spec.termination_grace_period_seconds = Some(30);
    let mut g = None;
    let plan = before_delete(&mut pod.clone(), &mut g, now);
    assert_eq!(
        (plan.graceful, plan.grace, g),
        (true, 0, Some(0)),
        "unscheduled"
    );
    pod.spec.node_name = "node-a".into();
    let plan = before_delete(&mut pod.clone(), &mut g, now);
    assert_eq!(
        (plan.grace, g),
        (0, Some(0)),
        "a retry after binding keeps 0"
    );
    let mut g = None;
    let plan = before_delete(&mut pod, &mut g, now);
    assert_eq!((plan.grace, g), (30, Some(30)), "scheduled default");
    // Pending: absent (takes the object's period), equal or longer.
    for (given, want) in [(None, Some(30)), (Some(30), Some(30)), (Some(60), Some(60))] {
        let mut g = given;
        let plan = before_delete(&mut pod.clone(), &mut g, now);
        assert!(plan.pending && !plan.graceful, "{given:?}");
        assert_eq!(g, want, "{given:?}");
    }
    // Shortening; -1 is 1.
    let mut g = Some(-1);
    let plan = before_delete(&mut pod.clone(), &mut g, now);
    assert_eq!(
        (plan.graceful, plan.pending, plan.grace, g),
        (true, false, 1, Some(1))
    );
    // A shortened deadline already past moves to now and stores 1 (0
    // stays 0); the shared period is kept (`rest/delete.go:124-147`).
    let mut late = pod;
    late.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_057));
    late.metadata.deletion_grace_period_seconds = Some(60);
    for (p, at, stored) in [(2, 1_000, 1), (0, 1_000, 0), (3, 1_000, 1), (5, 1_002, 5)] {
        let mut g = Some(p);
        let mut o = late.clone();
        let plan = before_delete(&mut o, &mut g, now);
        assert_eq!((plan.graceful, plan.grace, g), (true, p, Some(p)), "{p}");
        assert_eq!(
            (
                o.metadata.deletion_timestamp,
                o.metadata.deletion_grace_period_seconds
            ),
            (Some(Time::from_unix_seconds(at)), Some(stored)),
            "{p}"
        );
    }
}

#[test]
fn gc_finalizers() {
    let mut m = rk_api_meta::ObjectMeta::default();
    let mut o = DeleteOptions {
        propagation_policy: Some("Foreground".into()),
        ..DeleteOptions::default()
    };
    assert!(apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::DeleteDependents,
    ));
    assert_eq!(m.finalizers, vec![FINALIZER_FOREGROUND.to_owned()]);
    assert!(!apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::DeleteDependents,
    ));
    o.propagation_policy = Some("Orphan".into());
    assert!(apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::DeleteDependents,
    ));
    assert_eq!(m.finalizers, vec![FINALIZER_ORPHAN.to_owned()]);
    o.propagation_policy = None;
    assert!(!apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::DeleteDependents,
    ));
    o.propagation_policy = Some("Background".into());
    assert!(apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::DeleteDependents,
    ));
    assert!(m.finalizers.is_empty());

    // `DefaultGarbageCollectionPolicy() == OrphanDependents` (`batch/v1`
    // Jobs, `core/v1` ReplicationControllers) decides only without a
    // policy and without a GC finalizer.
    o.propagation_policy = None;
    assert!(apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::OrphanDependents,
    ));
    assert_eq!(m.finalizers, vec![FINALIZER_ORPHAN.to_owned()]);
    m.finalizers = vec![FINALIZER_FOREGROUND.to_owned()];
    assert!(!apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::OrphanDependents,
    ));
    o.propagation_policy = Some("Background".into());
    assert!(apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::OrphanDependents,
    ));
    assert!(m.finalizers.is_empty());
    o.propagation_policy = None;
    o.orphan_dependents = Some(false);
    assert!(!apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::OrphanDependents,
    ));

    // `DefaultGarbageCollectionPolicy() == Unsupported` (`Event`) ignores
    // explicit propagation options and strips existing GC finalizers.
    m.finalizers = vec![FINALIZER_ORPHAN.to_owned(), "example.com/keep".to_owned()];
    o.orphan_dependents = None;
    o.propagation_policy = Some("Orphan".into());
    assert!(apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::Unsupported,
    ));
    assert_eq!(m.finalizers, vec!["example.com/keep".to_owned()]);
    o.propagation_policy = Some("Foreground".into());
    assert!(!apply_gc_finalizers(
        &mut m,
        &o,
        GarbageCollectionPolicy::Unsupported,
    ));
    assert_eq!(m.finalizers, vec!["example.com/keep".to_owned()]);
}

#[test]
fn namespace_matching() {
    let mut cm = ConfigMap::default();
    ensure_namespace("a", &mut cm).unwrap();
    assert_eq!(cm.metadata.namespace, "a");
    assert!(ensure_namespace("b", &mut cm).is_err());
}

/// Astra R5 P1-1: a scoped [`CreatePreconditions`] fence commits
/// atomically with the full `create` of EXACTLY its key: a failed check
/// is `409 Conflict` with the object still absent, a create of any other
/// key is never fenced, and a passing check creates normally.
#[tokio::test]
async fn r6_p1_1_create_preconditions_fence_only_the_target_key() {
    use rk_api_core::Namespace;

    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
    let admin = Identity::new("admin").with_group("system:masters");
    let w = WriteOpts::new(&admin, false);
    let mut ns = Namespace::default();
    "fence".clone_into(&mut ns.metadata.name);
    Box::pin(p.create::<Namespace>("", ns, &w)).await.unwrap();
    let cm = |name: &str| {
        let mut c = ConfigMap::default();
        name.clone_into(&mut c.metadata.name);
        c
    };
    let guard = Box::pin(p.create::<ConfigMap>("fence", cm("guard"), &w))
        .await
        .unwrap();
    let guard_rev = parse_rv(&guard.metadata.resource_version).unwrap().unwrap();
    let guard_key = Bytes::from(<ConfigMap as ApiKind>::DEF.key("fence", "guard"));
    let target_key = <ConfigMap as ApiKind>::DEF.key("fence", "target");

    // Failing check (`guard` is not absent): 409, target stays absent.
    let failing = Arc::new(CreatePreconditions::new(
        target_key.clone(),
        vec![(guard_key.clone(), ExpectRev::Absent)],
    ));
    let err = with_create_preconditions(
        Arc::clone(&failing),
        Box::pin(p.create::<ConfigMap>("fence", cm("target"), &w)),
    )
    .await
    .unwrap_err();
    assert_eq!((err.code(), err.reason()), (409, "Conflict"));
    assert!(failing.applied());
    assert!(
        p.store
            .get(target_key.as_bytes(), None)
            .await
            .unwrap()
            .0
            .is_none()
    );

    // The same failing fence never touches a create of another key.
    let other = Arc::new(CreatePreconditions::new(
        target_key.clone(),
        vec![(guard_key.clone(), ExpectRev::Absent)],
    ));
    with_create_preconditions(
        Arc::clone(&other),
        Box::pin(p.create::<ConfigMap>("fence", cm("unrelated"), &w)),
    )
    .await
    .unwrap();
    assert!(!other.applied());

    // Passing check (`guard` still at its observed revision): created.
    let passing = Arc::new(CreatePreconditions::new(
        target_key.clone(),
        vec![(guard_key, ExpectRev::Exact(guard_rev))],
    ));
    let created = with_create_preconditions(
        Arc::clone(&passing),
        Box::pin(p.create::<ConfigMap>("fence", cm("target"), &w)),
    )
    .await
    .unwrap();
    assert!(passing.applied());
    assert_eq!(created.metadata.name, "target");
}

/// Astra R6 P1-6: an admission plugin that runs LAST (after the
/// built-in `NamespaceLifecycle` admitted the create) mutates the
/// namespace directly in storage, exactly like the namespace controller
/// verifying it empty and deleting it between admission and commit.
struct NamespaceRacer {
    store: Arc<rk_mvcc_cacher::MvccCacher>,
    ns_key: Vec<u8>,
    /// `Some(value)`: re-put the namespace (benign update); `None`:
    /// delete it (finalized + gone).
    reput: Option<Bytes>,
    calls: core::sync::atomic::AtomicUsize,
}

impl crate::admission::AdmissionPlugin for NamespaceRacer {
    fn validate(
        &self,
        attrs: &rk_admission::AdmissionAttributes,
        _obj: &rk_admission::AdmissionObject,
        _old: Option<&rk_admission::AdmissionObject>,
    ) -> Result<(), rk_admission::AdmissionError> {
        if attrs.gvr.resource != "configmaps" {
            return Ok(());
        }
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            let req = match &self.reput {
                Some(v) => TxnRequest::put(self.ns_key.clone(), v.clone()),
                None => TxnRequest::delete(self.ns_key.clone(), None),
            };
            self.store.txn_sync(req).unwrap();
        }
        Ok(())
    }
}

/// A pipeline with ONLY `NamespaceLifecycle` built in, plus a
/// [`NamespaceRacer`], over a store holding namespace `race`.
async fn racing_pipeline(
    delete_ns: bool,
) -> (ApiPipeline<rk_mvcc_cacher::MvccCacher>, Arc<NamespaceRacer>) {
    use rk_admission::{AdmissionConfig, BuiltinPlugin};
    use rk_api_core::Namespace;

    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(
            AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true),
        )),
    });
    let admin = Identity::new("admin").with_group("system:masters");
    let mut ns = Namespace::default();
    "race".clone_into(&mut ns.metadata.name);
    Box::pin(p.create::<Namespace>("", ns, &WriteOpts::new(&admin, false)))
        .await
        .unwrap();
    let ns_key = <Namespace as ApiKind>::DEF.key("", "race").into_bytes();
    let stored = p.store.get(&ns_key, None).await.unwrap().0.unwrap();
    let racer = Arc::new(NamespaceRacer {
        store: Arc::clone(&p.store),
        ns_key,
        reput: (!delete_ns).then_some(stored.value),
        calls: core::sync::atomic::AtomicUsize::new(0),
    });
    let plugin: Arc<dyn crate::admission::AdmissionPlugin> = Arc::<NamespaceRacer>::clone(&racer);
    (p.with_admission_plugin(plugin), racer)
}

/// Astra R6 P1-6: the namespace revision observed before admission is
/// carried into the create transaction. When the namespace is finalized
/// and deleted after `NamespaceLifecycle` admitted a create, the commit
/// fails atomically, the create is re-admitted against the fresh state
/// and rejected (`404`), and NO orphan object exists under the deleted
/// namespace. A benign namespace update in the same window merely
/// re-admits and creates.
#[tokio::test]
async fn r7_p1_6_admitted_create_never_commits_after_namespace_finalization() {
    let admin = Identity::new("admin").with_group("system:masters");
    let w = WriteOpts::new(&admin, false);
    let cm = |name: &str| {
        let mut c = ConfigMap::default();
        name.clone_into(&mut c.metadata.name);
        c
    };

    // The exact race: namespace deleted between admission and commit.
    let (p, racer) = racing_pipeline(true).await;
    let err = Box::pin(p.create::<ConfigMap>("race", cm("orphan"), &w))
        .await
        .unwrap_err();
    assert_eq!(err.code(), 404, "{err:?}");
    assert_eq!(
        racer.calls.load(Ordering::SeqCst),
        1,
        "re-admission rejects"
    );
    let cm_key = <ConfigMap as ApiKind>::DEF.key("race", "orphan");
    assert!(
        p.store
            .get(cm_key.as_bytes(), None)
            .await
            .unwrap()
            .0
            .is_none(),
        "no orphan object may survive under a deleted namespace"
    );
    let (orphans, _) = p.list_entries("/registry/configmaps/", None).await.unwrap();
    assert_eq!(orphans.len(), 0, "zero orphan objects");

    // Benign: the namespace is merely updated in the window.
    let (p, racer) = racing_pipeline(false).await;
    let created = Box::pin(p.create::<ConfigMap>("race", cm("kept"), &w))
        .await
        .unwrap();
    assert_eq!(created.metadata.name, "kept");
    assert_eq!(racer.calls.load(Ordering::SeqCst), 2, "re-admitted once");
}

#[test]
fn uids_and_generated_names() {
    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
    let u = p.new_uid();
    assert_eq!(u.len(), 36);
    assert_eq!(u.as_bytes()[14], b'4');
    assert_ne!(u, p.new_uid());
    let n = p.generate_name("web-");
    assert_eq!(n.len(), 9);
    assert!(n.starts_with("web-"));
    assert_eq!(p.generate_name(&"x".repeat(80)).len(), 63);
}

/// Served-surface R2 finding 2 (`rest.BeforeUpdate` ->
/// `validateCommonFields`): on every registered kind and every update
/// mode, a write never changes `metadata.uid` and never adds a finalizer
/// to an object being deleted. `KNOWN_GAPS` is the explicit ledger of
/// kinds registered before the served-surface change whose update
/// validator omits `ValidateObjectMetaUpdate`: an entry must still fail
/// (ratchet), and no kind outside it may.
#[test]
fn every_kind_runs_common_object_meta_update_validation() {
    const KNOWN_GAPS: &[(&str, &str, &str)] = &[];

    fn stored<K: ApiKind>() -> K {
        let mut old = K::default();
        let m = old.meta_mut();
        m.name = "x".to_owned();
        if K::DEF.namespaced {
            m.namespace = "ns".to_owned();
        }
        m.uid = "11111111-1111-4111-8111-111111111111".to_owned();
        m.resource_version = "7".to_owned();
        old
    }

    fn audit<K: ApiKind>(gaps: &mut Vec<(String, String, String)>) {
        let mut modes = vec![(UpdateMode::Main, "")];
        // `/status` of a kind without `STATUS_RESET` is written onto a
        // copy of the stored object ([`status_base`]): its metadata
        // cannot change by construction.
        if K::DEF.sub & crate::registry::SUB_STATUS != 0 && K::STATUS_RESET.is_some() {
            modes.push((UpdateMode::Status, "status"));
        }
        if K::DEF.sub & crate::registry::SUB_FINALIZE != 0 {
            modes.push((UpdateMode::Finalize, "finalize"));
        }
        if K::DEF.sub & crate::registry::SUB_APPROVAL != 0 {
            modes.push((UpdateMode::Approval, "approval"));
        }
        for (mode, sub) in modes {
            // 1. A different, non-empty UID.
            let old = stored::<K>();
            let mut new = old.clone();
            new.meta_mut().uid = "22222222-2222-4222-8222-222222222222".to_owned();
            let kept = match before_update(&old, new, mode) {
                Ok(n) => n.meta().uid == old.meta().uid,
                Err(e) => e.message().contains("metadata.uid: Invalid value"),
            };
            if !kept {
                gaps.push((K::DEF.resource.to_owned(), sub.to_owned(), "uid".to_owned()));
            }
            // 2. A new finalizer while the object is being deleted.
            let mut old = stored::<K>();
            old.meta_mut().deletion_timestamp = Some(Time::default());
            old.meta_mut().finalizers = vec!["example.com/a".to_owned()];
            let mut new = old.clone();
            new.meta_mut().finalizers.push("example.com/b".to_owned());
            let kept = match before_update(&old, new, mode) {
                Ok(n) => n.meta().finalizers == old.meta().finalizers,
                Err(e) => e.message().contains("metadata.finalizers: Forbidden"),
            };
            if !kept {
                gaps.push((
                    K::DEF.resource.to_owned(),
                    sub.to_owned(),
                    "finalizers".to_owned(),
                ));
            }
        }
    }

    let mut gaps = Vec::new();
    for def in crate::registry::ALL {
        crate::with_kind!(def.id, |K| audit::<K>(&mut gaps));
    }
    let known: Vec<(String, String, String)> = KNOWN_GAPS
        .iter()
        .map(|(r, s, w)| ((*r).to_owned(), (*s).to_owned(), (*w).to_owned()))
        .collect();
    assert_eq!(
        gaps, known,
        "(resource, subresource, check) without ValidateObjectMetaUpdate"
    );
}

#[test]
fn grow_list_fetch_limit_matches_upstream_etcd3_doubling() {
    assert_eq!(grow_list_fetch_limit(0), 0);
    assert_eq!(grow_list_fetch_limit(1), 2);
    assert_eq!(grow_list_fetch_limit(500), 1_000);
    assert_eq!(grow_list_fetch_limit(1_000), 2_000);
    assert_eq!(grow_list_fetch_limit(4_000), 8_000);
    assert_eq!(grow_list_fetch_limit(8_000), LIST_REFILL_MAX_LIMIT);
    assert_eq!(
        grow_list_fetch_limit(LIST_REFILL_MAX_LIMIT),
        LIST_REFILL_MAX_LIMIT
    );
    // Caller-specified limit > maxLimit stays unchanged (`etcd3/store.go:59-61`).
    assert_eq!(grow_list_fetch_limit(25_000), 25_000);
}

/// R2 P2-1: a v1 HPA `/status` write preserves the two spec-carrying
/// annotations (`metrics`, `behavior`) from the stored object while
/// accepting updates to `conditions` and `current-metrics` annotations.
#[test]
fn r2_p2_1_v1_hpa_status_preserves_spec_annotations_and_accepts_status_annotations() {
    use rk_api_autoscaling::HorizontalPodAutoscaler as HpaV1;
    use std::collections::BTreeMap;

    let mut old = HpaV1::default();
    old.metadata.name = "web".to_owned();
    old.metadata.namespace = "default".to_owned();
    old.metadata.generation = 3;
    old.metadata.annotations = Some(BTreeMap::from([
        (
            crate::hpa::METRIC_SPECS_ANNOTATION.to_owned(),
            r#"[{"type":"External"}]"#.to_owned(),
        ),
        (
            crate::hpa::BEHAVIOR_ANNOTATION.to_owned(),
            r#"{"scaleDown":{"stabilizationWindowSeconds":60}}"#.to_owned(),
        ),
        (
            crate::hpa::CONDITIONS_ANNOTATION.to_owned(),
            r#"[{"type":"ScalingActive","status":"False"}]"#.to_owned(),
        ),
    ]));

    let mut incoming = old.clone();
    incoming.metadata.generation = 99;
    incoming.status.desired_replicas = 4;
    incoming.metadata.annotations = Some(BTreeMap::from([
        (
            crate::hpa::METRIC_SPECS_ANNOTATION.to_owned(),
            r#"[{"type":"Tampered"}]"#.to_owned(),
        ),
        (
            crate::hpa::CONDITIONS_ANNOTATION.to_owned(),
            r#"[{"type":"ScalingActive","status":"True"}]"#.to_owned(),
        ),
        (
            crate::hpa::METRIC_STATUSES_ANNOTATION.to_owned(),
            r#"[{"type":"Resource"}]"#.to_owned(),
        ),
    ]));

    let merged = status_base(
        &old,
        incoming,
        rk_api_meta::Time::from_unix_seconds(1_700_000_000),
    );
    let ann = merged.metadata.annotations.as_ref().unwrap();
    assert_eq!(merged.metadata.generation, 3);
    assert_eq!(merged.status.desired_replicas, 4);
    assert_eq!(
        ann.get(crate::hpa::METRIC_SPECS_ANNOTATION)
            .map(String::as_str),
        Some(r#"[{"type":"External"}]"#),
        "spec-carrying metrics annotation must be preserved from stored object"
    );
    assert_eq!(
        ann.get(crate::hpa::BEHAVIOR_ANNOTATION).map(String::as_str),
        Some(r#"{"scaleDown":{"stabilizationWindowSeconds":60}}"#),
        "spec-carrying behavior annotation must be restored even if dropped by status writer"
    );
    assert_eq!(
        ann.get(crate::hpa::CONDITIONS_ANNOTATION)
            .map(String::as_str),
        Some(r#"[{"type":"ScalingActive","status":"True"}]"#),
        "status conditions annotation update must be accepted"
    );
    assert_eq!(
        ann.get(crate::hpa::METRIC_STATUSES_ANNOTATION)
            .map(String::as_str),
        Some(r#"[{"type":"Resource"}]"#),
        "status current-metrics annotation update must be accepted"
    );
}

#[test]
fn event_ttl_override_and_zero_disable() {
    let default_p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
    assert_eq!(default_p.event_ttl(), Duration::from_secs(3600));
    assert!(matches!(
        default_p.put_op::<rk_api_core::Event>(Bytes::new()),
        WriteOp::Put {
            ttl_secs: Some(3600),
            ..
        }
    ));
    assert!(matches!(
        default_p.put_op::<rk_api_events::Event>(Bytes::new()),
        WriteOp::Put {
            ttl_secs: Some(3600),
            ..
        }
    ));
    assert!(matches!(
        default_p.put_op::<ConfigMap>(Bytes::new()),
        WriteOp::Put { ttl_secs: None, .. }
    ));

    let short_p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new())
        .with_event_ttl(Duration::from_secs(120));
    assert_eq!(short_p.event_ttl(), Duration::from_secs(120));
    assert!(matches!(
        short_p.put_op::<rk_api_core::Event>(Bytes::new()),
        WriteOp::Put {
            ttl_secs: Some(120),
            ..
        }
    ));
    assert!(matches!(
        short_p.put_op::<rk_api_events::Event>(Bytes::new()),
        WriteOp::Put {
            ttl_secs: Some(120),
            ..
        }
    ));
    assert!(matches!(
        short_p.put_op::<ConfigMap>(Bytes::new()),
        WriteOp::Put { ttl_secs: None, .. }
    ));

    // Upstream semantics: --event-ttl=0 means no TTL (never expire immediately).
    let zero_p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_event_ttl(Duration::ZERO);
    assert_eq!(zero_p.event_ttl(), Duration::ZERO);
    assert!(matches!(
        zero_p.put_op::<rk_api_core::Event>(Bytes::new()),
        WriteOp::Put { ttl_secs: None, .. }
    ));
    assert!(matches!(
        zero_p.put_op::<rk_api_events::Event>(Bytes::new()),
        WriteOp::Put { ttl_secs: None, .. }
    ));
}

#[tokio::test]
async fn unsafe_delete_corrupt_enforces_authz_and_pinned_rv_defense_in_depth() {
    struct UnsafeOnlyAdmin;
    impl Authorizer for UnsafeOnlyAdmin {
        fn authorize(&self, attrs: &AuthzAttributes<'_>) -> crate::auth::Decision {
            if attrs.identity.username == "admin"
                && attrs.verb == "unsafe-delete-ignore-read-errors"
            {
                crate::auth::Decision::Allow
            } else {
                crate::auth::Decision::Deny("forbidden".to_owned())
            }
        }
    }

    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_authorizer(UnsafeOnlyAdmin);
    let key = <ConfigMap as ApiKind>::DEF.key("ns", "bad-direct");
    p.store
        .txn(TxnRequest::put(
            key.clone(),
            b"\xff\xff\xff\xff\x00corrupt".as_slice(),
        ))
        .await
        .unwrap();
    let entry = p
        .store
        .get(key.as_bytes(), None)
        .await
        .unwrap()
        .0
        .expect("corrupt entry stored");
    let rv = rv_string(entry.mod_rev);
    let stale = rv_string(entry.mod_rev.next().expect("next revision"));

    let bob = Identity::new("bob");
    let admin = Identity::new("admin");
    let opts_with_rv = |rv: &str| DeleteOptions {
        ignore_store_read_error_with_cluster_breaking_potential: Some(true),
        preconditions: Some(Box::new(rk_api_meta::Preconditions {
            uid: None,
            resource_version: Some(rv.to_owned()),
        })),
        ..DeleteOptions::default()
    };

    // Unauthorized caller is rejected with 403 before checking preconditions or deleting.
    let err = Box::pin(p.unsafe_delete_corrupt::<ConfigMap>(
        "ns",
        "bad-direct",
        &key,
        &entry,
        &opts_with_rv(&rv),
        &WriteOpts::new(&bob, false),
    ))
    .await
    .unwrap_err();
    assert_eq!(err.code(), 403);

    // Authorized caller with mismatched pinned RV gets 409 Conflict and entry stays.
    let err = Box::pin(p.unsafe_delete_corrupt::<ConfigMap>(
        "ns",
        "bad-direct",
        &key,
        &entry,
        &opts_with_rv(&stale),
        &WriteOpts::new(&admin, false),
    ))
    .await
    .unwrap_err();
    assert_eq!((err.code(), err.reason()), (409, "Conflict"));
    assert!(p.store.get(key.as_bytes(), None).await.unwrap().0.is_some());

    // Authorized caller with matching pinned RV removes the corrupt entry.
    let out = Box::pin(p.unsafe_delete_corrupt::<ConfigMap>(
        "ns",
        "bad-direct",
        &key,
        &entry,
        &opts_with_rv(&rv),
        &WriteOpts::new(&admin, false),
    ))
    .await
    .unwrap();
    assert!(matches!(out, Some(DeleteOutcome::Deleted(_))));
    assert!(p.store.get(key.as_bytes(), None).await.unwrap().0.is_none());
}

#[tokio::test]
async fn direct_pipeline_scale_update_rejects_unsupported_kind_without_mutating() {
    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
    let admin = Identity::new("admin");
    let w = WriteOpts::new(&admin, false);
    let mut ns = rk_api_core::Namespace::default();
    ns.metadata.name = "ns".to_owned();
    let _ = Box::pin(p.create("", ns, &w)).await.unwrap();

    let mut cm = ConfigMap::default();
    cm.metadata.name = "cm-scale-test".to_owned();
    cm.data
        .get_or_insert_default()
        .insert("k".to_owned(), "v1".to_owned());
    let created = Box::pin(p.create("ns", cm, &w)).await.unwrap();
    let key = crate::registry::CONFIGMAPS.key("ns", "cm-scale-test");
    let rev_before = p
        .store
        .get(key.as_bytes(), None)
        .await
        .unwrap()
        .0
        .expect("stored ConfigMap")
        .mod_rev;

    let mut updated = created.clone();
    updated
        .data
        .get_or_insert_default()
        .insert("k".to_owned(), "v2".to_owned());
    for res in [
        Box::pin(p.update(
            "ns",
            "cm-scale-test",
            updated.clone(),
            UpdateMode::Scale,
            &w,
        ))
        .await,
        Box::pin(p.update_put("ns", "cm-scale-test", updated, UpdateMode::Scale, &w)).await,
    ] {
        let err = res.expect_err("ConfigMap does not support /scale");
        assert_eq!(err.code(), 404, "expected 404 NotFound, got {err:?}");
    }
    let after = p
        .store
        .get(key.as_bytes(), None)
        .await
        .unwrap()
        .0
        .expect("ConfigMap still present");
    assert_eq!(
        after.mod_rev, rev_before,
        "rejected /scale update must not mutate storage"
    );
}

#[tokio::test]
async fn with_shared_runtime_shares_catalog_hooks_crds_and_rbac_sync() {
    let store = rk_mvcc_cacher::MvccCacher::new();
    let primary = ApiPipeline::new(store.clone()).with_crds();
    let secondary = ApiPipeline::new(store)
        .with_crds()
        .with_shared_runtime(&primary);
    assert!(Arc::ptr_eq(&primary.catalog, &secondary.catalog));
    assert!(Arc::ptr_eq(&primary.hooks, &secondary.hooks));
    assert!(Arc::ptr_eq(&primary.rbac_sync, &secondary.rbac_sync));
    assert!(Arc::ptr_eq(
        primary.crds.as_ref().unwrap(),
        secondary.crds.as_ref().unwrap()
    ));

    // Establishing a CRD through `primary` must immediately appear in
    // `secondary`'s live discovery catalog (used by namespace/GC controllers).
    let admin = Identity::new("admin");
    let crd_json = br#"{
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.demo.example.com"},
        "spec": {
            "group": "demo.example.com",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object"}}
            }]
        }
    }"#;
    let reply = Box::pin(primary.handle(&crate::rest::RestRequest {
        method: rk_wire::Method::Post,
        target: "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        accept: "application/json",
        content_type: "application/json",
        body: crd_json,
        identity: &admin,
        user_agent: "test/1.0",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }))
    .await;
    match reply {
        crate::rest::RestReply::Response(resp) => {
            assert_eq!(
                resp.code,
                201,
                "create CRD failed: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }
        other => panic!("expected RestReply::Response, got {other:?}"),
    }
    assert!(
        secondary
            .catalog()
            .snapshot()
            .resource("demo.example.com", "v1", "widgets")
            .is_some(),
        "secondary pipeline catalog must immediately see established CRD"
    );
}

#[tokio::test]
async fn publication_commits_only_with_the_exact_writer_and_predecessor() {
    use rk_api_core::Namespace;
    use rk_client_api::publication::{Operation, Writer, publish};
    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
    let admin = Identity::new("admin").with_group("system:masters");
    let w = WriteOpts::new(&admin, false);
    let namespace = "test-window";
    let mut ns = Namespace::default();
    namespace.clone_into(&mut ns.metadata.name);
    Box::pin(p.create("", ns, &w)).await.unwrap();
    let mut cm = ConfigMap::default();
    namespace.clone_into(&mut cm.metadata.namespace);
    "kube-root-ca.crt".clone_into(&mut cm.metadata.name);
    cm.data = Some([("ca.crt".to_owned(), "published".to_owned())].into());
    let path = publication::key(&cm);
    let receipt = || async { p.store().get(path.as_bytes(), None).await.unwrap().0 };
    let writer = Writer::NamespaceCa;
    let dry = WriteOpts::new(&admin, true);
    let create = |obj, opts| {
        Box::pin(publish(
            writer,
            Operation::Create,
            &cm,
            p.create(namespace, obj, opts),
        ))
    };
    create(cm.clone(), &dry).await.unwrap();
    assert!(receipt().await.is_none());
    let mut different = cm.clone();
    different.data = None;
    assert!(create(different, &w).await.is_err());
    assert!(receipt().await.is_none());
    let original = create(cm.clone(), &w).await.unwrap();
    let first = receipt().await.unwrap();
    assert_eq!(
        first.mod_rev,
        parse_rv(&original.metadata.resource_version)
            .unwrap()
            .unwrap()
    );
    assert!(publication::proves(None, &original, &first.value));
    assert!(create(cm.clone(), &w).await.is_err());
    let mut independent = original.clone();
    independent.metadata.labels = Some([("example.org/team".to_owned(), "test".to_owned())].into());
    let (mut current, _) = Box::pin(p.update(
        namespace,
        &cm.metadata.name,
        independent,
        UpdateMode::Main,
        &w,
    ))
    .await
    .unwrap();
    assert_eq!(receipt().await.unwrap(), first);
    assert!(publication::proves(None, &current, &first.value));
    let mut stale = original.clone();
    stale.data = None;
    assert!(
        Box::pin(publish(
            writer,
            Operation::Update,
            &stale,
            p.update(
                namespace,
                &cm.metadata.name,
                stale.clone(),
                UpdateMode::Main,
                &w
            )
        ))
        .await
        .is_err()
    );
    assert_eq!(receipt().await.unwrap(), first);
    current.data = Some([("ca.crt".to_owned(), "operator".to_owned())].into());
    let (mut corrected, _) =
        Box::pin(p.update(namespace, &cm.metadata.name, current, UpdateMode::Main, &w))
            .await
            .unwrap();
    assert!(!publication::proves(
        None,
        &corrected,
        &receipt().await.unwrap().value
    ));
    corrected.data.clone_from(&original.data);
    let (repaired, _) = Box::pin(publish(
        writer,
        Operation::Update,
        &corrected,
        p.update(
            namespace,
            &cm.metadata.name,
            corrected.clone(),
            UpdateMode::Main,
            &w,
        ),
    ))
    .await
    .unwrap();
    assert!(!publication::proves(
        None,
        &repaired,
        &receipt().await.unwrap().value
    ));
    let mut replacement = original;
    replacement.metadata.uid = "changed".to_owned();
    assert!(!publication::proves(None, &replacement, &first.value));
}

fn system_node_binding_fixture(
    subjects: Vec<rk_api_rbac::Subject>,
) -> rk_api_rbac::ClusterRoleBinding {
    let mut crb = rk_api_rbac::ClusterRoleBinding::default();
    "system:node".clone_into(&mut crb.metadata.name);
    crb.role_ref = rk_api_rbac::RoleRef {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "ClusterRole".to_owned(),
        name: "system:node".to_owned(),
    };
    crb.subjects = subjects;
    crb
}

fn system_node_user(name: &str) -> rk_api_rbac::Subject {
    rk_api_rbac::Subject {
        kind: "User".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: format!("system:node:{name}"),
        namespace: String::new(),
    }
}

async fn node_binding_receipt(
    p: &ApiPipeline<rk_mvcc_cacher::MvccCacher>,
) -> Option<rk_store_api::KvEntry> {
    p.store()
        .get(publication::NODE_BINDING_KEY.as_bytes(), None)
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn node_binding_publication_commits_only_with_exact_writer_and_predecessor() {
    use rk_client_api::publication::{Operation, Writer, publish};

    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
    let admin = Identity::new("admin").with_group("system:masters");
    let w = WriteOpts::new(&admin, false);
    let dry = WriteOpts::new(&admin, true);
    let crb = system_node_binding_fixture(vec![system_node_user("node-a")]);

    // Dry-run and mismatched intent write no receipt.
    Box::pin(publish(
        Writer::SystemNodeBinding,
        Operation::Create,
        &crb,
        p.create("", crb.clone(), &dry),
    ))
    .await
    .unwrap();
    assert!(node_binding_receipt(&p).await.is_none());
    let different = system_node_binding_fixture(vec![system_node_user("node-b")]);
    assert!(
        Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Create,
            &crb,
            p.create("", different, &w),
        ))
        .await
        .is_err()
    );
    assert!(node_binding_receipt(&p).await.is_none());

    // Real writer create commits binding and receipt at the same revision.
    let original = Box::pin(publish(
        Writer::SystemNodeBinding,
        Operation::Create,
        &crb,
        p.create("", crb.clone(), &w),
    ))
    .await
    .unwrap();
    let first = node_binding_receipt(&p).await.unwrap();
    assert_eq!(
        first.mod_rev,
        parse_rv(&original.metadata.resource_version)
            .unwrap()
            .unwrap()
    );
    assert!(publication::proves_node_binding(
        None,
        &original,
        &first.value
    ));

    // Metadata-only update preserves the receipt.
    let mut labelled = original.clone();
    labelled.metadata.labels = Some([("example.org/team".to_owned(), "ops".to_owned())].into());
    let (labelled, _) = Box::pin(p.update("", "system:node", labelled, UpdateMode::Main, &w))
        .await
        .unwrap();
    assert_eq!(node_binding_receipt(&p).await.unwrap(), first);
    assert!(publication::proves_node_binding(
        None,
        &labelled,
        &first.value
    ));

    // Chained writer update (node-a -> node-b) keeps creation origin.
    let mut rotated = labelled;
    rotated.subjects = vec![system_node_user("node-b")];
    let (rotated, _) = Box::pin(publish(
        Writer::SystemNodeBinding,
        Operation::Update,
        &rotated,
        p.update("", "system:node", rotated.clone(), UpdateMode::Main, &w),
    ))
    .await
    .unwrap();
    let second = node_binding_receipt(&p).await.unwrap();
    assert!(publication::proves_node_binding(
        None,
        &rotated,
        &second.value
    ));
    assert!(!publication::proves_node_binding(
        None,
        &original,
        &second.value
    ));

    // Operator subject replacement poisons receipt; later writer repair cannot heal it.
    let mut op_edit = rotated;
    op_edit.subjects = vec![system_node_user("node-c")];
    let (op_edit, _) = Box::pin(p.update("", "system:node", op_edit, UpdateMode::Main, &w))
        .await
        .unwrap();
    let poisoned = node_binding_receipt(&p).await.unwrap().value;
    assert!(!publication::proves_node_binding(None, &op_edit, &poisoned));
    let mut repaired = op_edit;
    repaired.subjects = vec![system_node_user("node-b")];
    let (repaired, _) = Box::pin(publish(
        Writer::SystemNodeBinding,
        Operation::Update,
        &repaired,
        p.update("", "system:node", repaired.clone(), UpdateMode::Main, &w),
    ))
    .await
    .unwrap();
    let after = node_binding_receipt(&p).await.unwrap().value;
    assert!(!publication::proves_node_binding(None, &repaired, &after));
}

#[tokio::test]
async fn node_binding_publication_chains_from_imported_predecessor() {
    use rk_api_rbac::Subject;
    use rk_client_api::publication::{Operation, Writer, publish};

    let p = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
    let admin = Identity::new("admin").with_group("system:masters");
    let w = WriteOpts::new(&admin, false);
    let group = Subject {
        kind: "Group".to_owned(),
        api_group: "rbac.authorization.k8s.io".to_owned(),
        name: "system:nodes".to_owned(),
        namespace: String::new(),
    };
    let imported = system_node_binding_fixture(vec![group.clone()]);
    let base = Box::pin(p.create("", imported, &w)).await.unwrap();
    assert!(node_binding_receipt(&p).await.is_none());

    let mut live_a = base.clone();
    live_a.subjects = vec![group.clone(), system_node_user("node-a")];
    let (live_a, _) = Box::pin(publish(
        Writer::SystemNodeBinding,
        Operation::Update,
        &live_a,
        p.update("", "system:node", live_a.clone(), UpdateMode::Main, &w),
    ))
    .await
    .unwrap();
    let r1 = node_binding_receipt(&p).await.unwrap();
    assert!(publication::proves_node_binding(
        Some(&base),
        &live_a,
        &r1.value
    ));
    assert!(!publication::proves_node_binding(None, &live_a, &r1.value));

    // Stale resourceVersion update fails without mutating the receipt.
    let mut stale = base.clone();
    stale.subjects = vec![group.clone(), system_node_user("node-b")];
    assert!(
        Box::pin(publish(
            Writer::SystemNodeBinding,
            Operation::Update,
            &stale,
            p.update("", "system:node", stale.clone(), UpdateMode::Main, &w),
        ))
        .await
        .is_err()
    );
    assert_eq!(node_binding_receipt(&p).await.unwrap(), r1);

    // Chained writer update (node-a -> node-b) keeps the original base predecessor.
    let mut live_b = live_a.clone();
    live_b.subjects = vec![group, system_node_user("node-b")];
    let (live_b, _) = Box::pin(publish(
        Writer::SystemNodeBinding,
        Operation::Update,
        &live_b,
        p.update("", "system:node", live_b.clone(), UpdateMode::Main, &w),
    ))
    .await
    .unwrap();
    let r2 = node_binding_receipt(&p).await.unwrap();
    assert!(publication::proves_node_binding(
        Some(&base),
        &live_b,
        &r2.value
    ));
    assert!(!publication::proves_node_binding(
        Some(&base),
        &live_a,
        &r2.value
    ));
    let mut wrong_uid = live_b;
    wrong_uid.metadata.uid = "changed".to_owned();
    assert!(!publication::proves_node_binding(
        Some(&base),
        &wrong_uid,
        &r2.value
    ));
}
