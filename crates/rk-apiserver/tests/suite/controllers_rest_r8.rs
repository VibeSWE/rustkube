//! Regression tests for the Astra R7 review of `rk-controllers-rest` (R8):
//!
//! * P1-6 — a namespaced create reads its namespace ONCE: admission
//!   (`NamespaceLifecycle`) evaluates exactly the read whose storage
//!   revision the create transaction asserts, so a namespace that appears
//!   after that read (and could be finalized + deleted before the commit)
//!   is never admitted and no orphan object survives.
//! * P1-7 — the GC-only RBAC writer (`ApiPipeline::with_gc_only_rbac_writer`)
//!   may only make a retained owner reference STOP blocking (never
//!   `unset / false -> true`) and may never direct a `managedFields` change
//!   (merge / JSON patch, reset, apply), while the server's own field
//!   tracking of its permitted writes keeps working.
//!
//! and for the Astra R8 review (R9):
//!
//! * P1 #1 — a namespaced CUSTOM RESOURCE create takes the same single
//!   pinned namespace read: admission evaluates it and the create
//!   transaction asserts its revision next to the object and CRD revisions,
//!   so a namespace that starts terminating between admission and commit
//!   rejects the create (`403`) instead of leaving an orphaned object.
//!
//! Read / write races are made deterministic with
//! [`GetHookStore`](crate::ssa_r1::GetHookStore).

use std::sync::Arc;

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision, PipelineConfig, registry};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore as _, TxnRequest};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::crd::{create_crd, widget};
use crate::ssa_r1::{APPLY, GetHookStore, MERGE, Reply, admin, get, send, send_as, send_json};

// ---------------------------------------------------------------------------
// [P1-6] Admission evaluates the pinned namespace read
// ---------------------------------------------------------------------------

/// Astra R7 P1-6: the namespace does not exist when the create pins it; it
/// is created right after that read, and finalized + deleted right after any
/// LATER read of it (where the pre-R8 admission re-read the namespace, saw
/// it live and admitted the create, whose `Absent` compare then passed:
/// an orphan under a deleted namespace). With the single pinned read the
/// create is rejected (`404`) and nothing is written.
#[test]
fn p1_6_a_namespace_appearing_after_the_pinned_read_is_never_admitted() {
    let store = GetHookStore::default();
    let cfg = AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true);
    let api = ApiPipeline::new(store.clone()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::with_config(cfg)),
    });
    let side = Arc::new(ApiPipeline::new(store.inner.clone()));
    let ns_key = registry::NAMESPACES.key("", "race");
    let (side2, store2, key2) = (Arc::clone(&side), store.clone(), ns_key.clone());
    store.arm(ns_key, move || {
        // A concurrent client creates the namespace right after the
        // create's pinned (absent) read ...
        let ns = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "race"}});
        let r = send_json(&*side2, Method::Post, "/api/v1/namespaces", &ns);
        assert_eq!(r.code, 201, "{}", r.body);
        // ... and the namespace controller finalizes + deletes it right
        // after any later read of it, before the create commits.
        let inner = store2.inner.clone();
        let del = key2.clone();
        store2.arm(key2, move || {
            inner
                .txn_sync(TxnRequest::delete(del.into_bytes(), None))
                .unwrap();
        });
    });
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "orphan"}});
    let r = send_json(
        &api,
        Method::Post,
        "/api/v1/namespaces/race/configmaps",
        &cm,
    );
    assert_eq!(r.code, 404, "{}", r.body);
    assert_eq!(r.body["details"]["kind"], "namespaces", "{}", r.body);
    assert!(
        store.armed(),
        "admission must evaluate the pinned read, never re-read the namespace"
    );
    let cm_key = registry::CONFIGMAPS.key("race", "orphan");
    let (orphan, _) = block_on(store.inner.get(cm_key.as_bytes(), None)).unwrap();
    assert!(
        orphan.is_none(),
        "no object may be committed under a namespace admission never saw"
    );
    // The namespace is live now: the next create pins (and admits) it, and
    // the still-armed finalizer deletes it right after that pinned read,
    // i.e. between admission and commit. The commit's exact-revision
    // compare fails, re-admission sees it gone: `404`, nothing written.
    let r = send_json(
        &api,
        Method::Post,
        "/api/v1/namespaces/race/configmaps",
        &cm,
    );
    assert!(
        !store.armed(),
        "the namespace was deleted before the commit"
    );
    assert_eq!(r.code, 404, "{}", r.body);
    let (orphan, _) = block_on(store.inner.get(cm_key.as_bytes(), None)).unwrap();
    assert!(orphan.is_none(), "no orphan under a deleted namespace");
}

// ---------------------------------------------------------------------------
// [R8 P1 #1] A namespaced custom-resource create fences its namespace
// ---------------------------------------------------------------------------

/// Astra R8 P1 #1: the namespace is live when the custom-resource create
/// reads it (admission admits exactly that read) and starts terminating
/// right after it, i.e. between admission and commit. Before R9 the CR
/// create committed with only the object and CRD revisions checked: an
/// orphaned `Widget` survived in the terminating namespace. Now the commit's
/// namespace-revision compare fails, re-admission sees the terminating
/// namespace and rejects the create with `403`; nothing is written.
#[test]
fn r8_p1_1_namespaced_custom_resource_create_is_fenced_on_its_namespace() {
    let store = GetHookStore::default();
    let cfg = AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true);
    let api = ApiPipeline::new(store.clone())
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(cfg)),
        })
        .with_crds();
    create_crd(&api);
    let ns = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "race"}});
    let r = send_json(&api, Method::Post, "/api/v1/namespaces", &ns);
    assert_eq!(r.code, 201, "{}", r.body);
    let side = Arc::new(ApiPipeline::new(store.inner.clone()));
    let side2 = Arc::clone(&side);
    store.arm(registry::NAMESPACES.key("", "race"), move || {
        // The namespace starts terminating right after the create's single
        // (pinned) read of it.
        let r = send(&*side2, Method::Delete, "/api/v1/namespaces/race", b"", "");
        assert!(matches!(r.code, 200 | 202), "{}", r.body);
    });
    let widgets = "/apis/example.com/v1/namespaces/race/widgets";
    let r = send_json(&api, Method::Post, widgets, &widget("orphan", 1));
    assert!(
        !store.armed(),
        "the namespace started terminating between admission and commit"
    );
    assert_eq!(r.code, 403, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .is_some_and(|m| m.contains("being terminated")),
        "{}",
        r.body
    );
    let live = get(&*side, "/api/v1/namespaces/race");
    assert!(live["metadata"]["deletionTimestamp"].is_string(), "{live}");
    let r = send(&api, Method::Get, &format!("{widgets}/orphan"), b"", "");
    assert_eq!(r.code, 404, "no orphaned custom resource: {}", r.body);
}

/// Astra R9 P1 #1: the custom-resource twin of
/// [`p1_6_a_namespace_appearing_after_the_pinned_read_is_never_admitted`].
/// The namespace is absent when the CR create pins it, appears right after
/// that read and is deleted again right after any SECOND read of it. CR
/// admission must evaluate the pinned (absent) read (`404`) and never
/// re-read the namespace, so the second hook stays armed and no `Widget`
/// is written.
#[test]
fn r9_p1_1_custom_resource_admission_evaluates_the_pinned_namespace_read() {
    let store = GetHookStore::default();
    let cfg = AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true);
    let api = ApiPipeline::new(store.clone())
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(cfg)),
        })
        .with_crds();
    create_crd(&api);
    let side = Arc::new(ApiPipeline::new(store.inner.clone()));
    let ns_key = registry::NAMESPACES.key("", "race");
    let (side2, store2, key2) = (Arc::clone(&side), store.clone(), ns_key.clone());
    store.arm(ns_key, move || {
        // A concurrent client creates the namespace right after the CR
        // create's pinned (absent) read ...
        let ns = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "race"}});
        let r = send_json(&*side2, Method::Post, "/api/v1/namespaces", &ns);
        assert_eq!(r.code, 201, "{}", r.body);
        // ... and it is finalized + deleted right after any later read.
        let inner = store2.inner.clone();
        let del = key2.clone();
        store2.arm(key2, move || {
            inner
                .txn_sync(TxnRequest::delete(del.into_bytes(), None))
                .unwrap();
        });
    });
    let widgets = "/apis/example.com/v1/namespaces/race/widgets";
    let r = send_json(&api, Method::Post, widgets, &widget("orphan", 1));
    assert_eq!(r.code, 404, "{}", r.body);
    assert_eq!(r.body["details"]["kind"], "namespaces", "{}", r.body);
    assert!(
        store.armed(),
        "CR admission must evaluate the pinned read, never re-read the namespace"
    );
    let r = send(&*side, Method::Get, "/api/v1/namespaces/race", b"", "");
    assert_eq!(
        r.code, 200,
        "the namespace appeared after the pin: {}",
        r.body
    );
    let r = send(&api, Method::Get, &format!("{widgets}/orphan"), b"", "");
    assert_eq!(
        r.code, 404,
        "no custom resource admitted unseen: {}",
        r.body
    );
}

// ---------------------------------------------------------------------------
// [P1-7] GC-only RBAC writer: no new blocking, no managedFields edits
// ---------------------------------------------------------------------------

const GC_WRITER: &str = "system:kube-controller-manager";
const RBS: &str = "/apis/rbac.authorization.k8s.io/v1/namespaces/ns/rolebindings";
const JSON_PATCH: &str = "application/json-patch+json";

struct AllowAll;

impl Authorizer for AllowAll {
    fn authorize(&self, _a: &AuthzAttributes<'_>) -> Decision {
        Decision::Allow
    }
}

fn gc() -> Identity {
    Identity::new(GC_WRITER)
}

/// A pipeline whose [`GC_WRITER`] is the GC-only RBAC writer, holding
/// `RoleBinding/ns/owned` owned (non-blocking) by `ConfigMap/ns/owner`;
/// returns the owner's uid.
fn owned_binding() -> (ApiPipeline<MvccCacher>, String) {
    let api = ApiPipeline::new(MvccCacher::new())
        .with_authorizer(AllowAll)
        .with_gc_only_rbac_writer(GC_WRITER);
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "owner"}});
    let r = send_json(&api, Method::Post, "/api/v1/namespaces/ns/configmaps", &cm);
    assert_eq!(r.code, 201, "{}", r.body);
    let uid = r.body["metadata"]["uid"].as_str().unwrap().to_owned();
    let rb = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {
            "name": "owned",
            "ownerReferences": [
                {"apiVersion": "v1", "kind": "ConfigMap", "name": "owner", "uid": uid}
            ]
        },
        "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}],
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"}
    });
    let r = send_json(&api, Method::Post, RBS, &rb);
    assert_eq!(r.code, 201, "{}", r.body);
    (api, uid)
}

/// A merge patch setting the single owner reference with `block`.
fn owner_ref_patch(uid: &str, block: Option<bool>) -> Value {
    let mut r = json!({"apiVersion": "v1", "kind": "ConfigMap", "name": "owner", "uid": uid});
    if let Some(b) = block {
        r["blockOwnerDeletion"] = json!(b);
    }
    json!({"metadata": {"ownerReferences": [r]}})
}

fn patch_as(api: &ApiPipeline<MvccCacher>, id: &Identity, body: &Value) -> Reply {
    send_as(
        api,
        id,
        Method::Patch,
        &format!("{RBS}/owned"),
        &serde_json::to_vec(body).unwrap(),
        MERGE,
    )
}

#[test]
fn p1_7_gc_only_writer_may_unblock_but_never_block_an_owner() {
    let (api, uid) = owned_binding();
    // unset -> true: a new blocking reference.
    let r = patch_as(&api, &gc(), &owner_ref_patch(&uid, Some(true)));
    assert_eq!(r.code, 403, "{}", r.body);
    // false -> true.
    let r = patch_as(&api, &admin(), &owner_ref_patch(&uid, Some(false)));
    assert_eq!(r.code, 200, "{}", r.body);
    let r = patch_as(&api, &gc(), &owner_ref_patch(&uid, Some(true)));
    assert_eq!(r.code, 403, "{}", r.body);
    let o = get(&api, &format!("{RBS}/owned"));
    assert_eq!(
        o["metadata"]["ownerReferences"][0]["blockOwnerDeletion"], false,
        "{o}"
    );
    // true -> false: the garbage collector's unblock.
    let r = patch_as(&api, &admin(), &owner_ref_patch(&uid, Some(true)));
    assert_eq!(r.code, 200, "{}", r.body);
    let r = patch_as(&api, &gc(), &owner_ref_patch(&uid, Some(false)));
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        r.body["metadata"]["ownerReferences"][0]["blockOwnerDeletion"], false,
        "{}",
        r.body
    );
    // true -> unset.
    let r = patch_as(&api, &admin(), &owner_ref_patch(&uid, Some(true)));
    assert_eq!(r.code, 200, "{}", r.body);
    let r = patch_as(&api, &gc(), &owner_ref_patch(&uid, None));
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(
        r.body["metadata"]["ownerReferences"][0]
            .get("blockOwnerDeletion")
            .is_none_or(|b| *b == json!(false)),
        "{}",
        r.body
    );
}

#[test]
fn p1_7_gc_only_writer_never_changes_managed_fields() {
    let (api, _uid) = owned_binding();
    let before = get(&api, &format!("{RBS}/owned"))["metadata"]["managedFields"].clone();
    assert!(before.as_array().is_some_and(|m| !m.is_empty()), "{before}");
    let forged = json!({"metadata": {"managedFields": [{
        "manager": "mallory",
        "operation": "Update",
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "fieldsType": "FieldsV1",
        "fieldsV1": {"f:subjects": {}}
    }]}});
    for (what, body) in [
        ("overwrite", forged),
        ("reset", json!({"metadata": {"managedFields": []}})),
        ("empty entry", json!({"metadata": {"managedFields": [{}]}})),
    ] {
        let r = patch_as(&api, &gc(), &body);
        assert_eq!(r.code, 403, "{what}: {}", r.body);
    }
    let r = send_as(
        &api,
        &gc(),
        Method::Patch,
        &format!("{RBS}/owned"),
        br#"[{"op":"remove","path":"/metadata/managedFields"}]"#,
        JSON_PATCH,
    );
    assert_eq!(r.code, 403, "JSON patch remove: {}", r.body);
    let r = send_as(
        &api,
        &gc(),
        Method::Patch,
        &format!("{RBS}/owned?fieldManager=gc"),
        b"apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: owned\n\
subjects:\n- kind: User\n  apiGroup: rbac.authorization.k8s.io\n  name: alice\n\
roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: reader\n",
        APPLY,
    );
    assert_eq!(r.code, 403, "apply: {}", r.body);
    let after = get(&api, &format!("{RBS}/owned"))["metadata"]["managedFields"].clone();
    assert_eq!(after, before, "field ownership must be preserved");

    // The permitted GC write (dropping the ownerReference) is still tracked
    // by the server itself.
    let r = patch_as(&api, &gc(), &json!({"metadata": {"ownerReferences": null}}));
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(
        r.body["metadata"].get("ownerReferences").is_none(),
        "{}",
        r.body
    );
    assert!(
        r.body["metadata"]["managedFields"]
            .as_array()
            .is_some_and(|m| !m.is_empty()),
        "{}",
        r.body
    );
}
