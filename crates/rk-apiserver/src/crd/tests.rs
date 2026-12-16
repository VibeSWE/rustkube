//! Internal races of the custom resource write path: a request that
//! resolved its [`CrRef`] from a registry snapshot taken before a CRD was
//! deleted and recreated, marked for deletion or had its storage version
//! switched — by a write no reconcile has observed yet — reaches the store
//! afterwards; watches subscribed after such a change; and stored CRDs
//! whose names are reserved.

use core::task::{Context, Poll, Waker};

use rk_api_apiextensions::CustomResourceDefinition;
use rk_api_meta::DeleteOptions;
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::KvStore;
use rk_wire::Method;
use serde_json::{Value, json};

use super::object::stored_meta;
use super::rest::{CrRef, CrWrite};
use super::watch::{CrWatch, WatchTarget};
use crate::pipeline::{ApiPipeline, UpdateMode, WriteOpts};
use crate::rest::{RestReply, RestRequest, RestWatch};
use crate::ssa::Tracking;
use crate::watch::WatchParams;

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const CRD: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com";

fn req(api: &ApiPipeline<MvccCacher>, method: Method, target: &str, body: &Value) -> (u16, Value) {
    let id = Identity::new("system:admin").with_group("system:masters");
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap_or_default()
    };
    let reply = block_on(api.handle(&RestRequest {
        method,
        target,
        accept: "application/json",
        content_type: "application/json",
        body: &raw,
        identity: &id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    match reply {
        RestReply::Response(r) => (r.code, serde_json::from_slice(&r.body).unwrap_or_default()),
        _ => (0, Value::Null),
    }
}

fn version(name: &str, storage: bool) -> Value {
    json!({
        "name": name, "served": true, "storage": storage,
        "schema": {"openAPIV3Schema": {"type": "object", "properties": {
            "spec": {"type": "object", "properties": {"size": {"type": "integer"}}}
        }}}
    })
}

fn crd(versions: &[Value]) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": versions
        }
    })
}

fn stale_ref(api: &ApiPipeline<MvccCacher>, v: &str) -> CrRef {
    let (crd, ver) = api
        .crd_types()
        .and_then(|t| t.resolve("example.com", v, "widgets"))
        .unwrap_or_else(|| panic!("widgets {v} is served"));
    CrRef { crd, ver }
}

fn widget(api_version: &str, name: &str) -> Value {
    json!({
        "apiVersion": api_version, "kind": "Widget",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"size": 1}
    })
}

const INTERNAL: CrWrite<'static> = CrWrite {
    dry_run: false,
    tracking: Tracking::Off,
    identity: None,
    options: crate::pipeline::ClientOptions::None,
};

#[test]
fn stale_create_racing_crd_deletion_and_recreation_leaves_no_orphan() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    assert_eq!(
        req(&api, Method::Post, CRDS, &crd(&[version("v1", true)])).0,
        201
    );
    let stale = stale_ref(&api, "v1");
    // The CRD is deleted (no instances: it goes away at once) and
    // recreated under a new uid while the create is in flight.
    assert_eq!(req(&api, Method::Delete, CRD, &Value::Null).0, 200);
    assert_eq!(req(&api, Method::Get, CRD, &Value::Null).0, 404);
    let (code, again) = req(&api, Method::Post, CRDS, &crd(&[version("v1", true)]));
    assert_eq!(code, 201, "{again}");
    assert_ne!(
        again["metadata"]["uid"].as_str(),
        Some(stale.crd.uid.as_str())
    );

    let obj = widget("example.com/v1", "orphan");
    let meta = stored_meta(&obj).unwrap();
    let err = block_on(api.cr_create(&stale, "default", obj, meta, INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 405, "{}", err.message());
    // Nothing was committed: the replacement CRD sees no instance.
    let (code, list) = req(
        &api,
        Method::Get,
        "/apis/example.com/v1/widgets",
        &Value::Null,
    );
    assert_eq!(code, 200, "{list}");
    assert_eq!(list["items"], json!([]), "{list}");
    let key = format!("{}default/orphan", stale.crd.prefix());
    assert!(
        block_on(api.store.get(key.as_bytes(), None))
            .unwrap()
            .0
            .is_none()
    );
}

#[test]
fn stale_create_racing_a_storage_switch_writes_the_new_storage_version() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let two = crd(&[version("v1", true), version("v2", false)]);
    assert_eq!(req(&api, Method::Post, CRDS, &two).0, 201);
    let stale = stale_ref(&api, "v1");
    assert_eq!(stale.crd.storage_version, "v1");
    // Storage moves to v2 (v1 stays served) while the create is in flight.
    let (_, mut cur) = req(&api, Method::Get, CRD, &Value::Null);
    cur["spec"]["versions"] = json!([version("v1", false), version("v2", true)]);
    let (code, out) = req(&api, Method::Put, CRD, &cur);
    assert_eq!(code, 200, "{out}");

    let obj = widget("example.com/v1", "w");
    let meta = stored_meta(&obj).unwrap();
    let written = block_on(api.cr_create(&stale, "default", obj, meta, INTERNAL)).unwrap();
    // Answered at the request version, stored at the new storage version.
    assert_eq!(written["apiVersion"], "example.com/v1");
    let key = format!("{}default/w", stale.crd.prefix());
    let raw = block_on(api.store.get(key.as_bytes(), None))
        .unwrap()
        .0
        .unwrap();
    let stored: Value = serde_json::from_slice(&raw.value).unwrap();
    assert_eq!(stored["apiVersion"], "example.com/v2", "{stored}");
    // The stale snapshot was noticed: the next request reconciles.
    assert!(api.crds.as_ref().is_some_and(|s| s.needs_reconcile()));
    let (code, got) = req(
        &api,
        Method::Get,
        "/apis/example.com/v2/namespaces/default/widgets/w",
        &Value::Null,
    );
    assert_eq!(code, 200, "{got}");
    assert_eq!(got["spec"]["size"], 1);
}

const NAME: &str = "widgets.example.com";

fn admin() -> Identity {
    Identity::new("system:admin").with_group("system:masters")
}

/// The stored CRD.
fn stored_crd(api: &ApiPipeline<MvccCacher>) -> CustomResourceDefinition {
    block_on(api.lookup::<CustomResourceDefinition>("", NAME))
        .unwrap()
        .unwrap()
}

/// A CRD write through the pipeline alone: no reconcile observes it.
fn write_crd_unobserved(api: &ApiPipeline<MvccCacher>, crd: CustomResourceDefinition) {
    let id = admin();
    block_on(api.update::<CustomResourceDefinition>(
        "",
        NAME,
        crd,
        UpdateMode::Main,
        &WriteOpts::new(&id, false),
    ))
    .unwrap();
}

#[test]
fn stale_create_racing_unreconciled_deletion_marking_is_refused() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    assert_eq!(
        req(&api, Method::Post, CRDS, &crd(&[version("v1", true)])).0,
        201
    );
    let stale = stale_ref(&api, "v1");
    assert!(!stale.crd.terminating);
    // The CRD is marked for deletion (its cleanup finalizer holds it) by a
    // write no reconcile ran after: the served snapshot still says "live".
    let id = admin();
    block_on(api.delete::<CustomResourceDefinition>(
        "",
        NAME,
        &DeleteOptions::default(),
        &WriteOpts::new(&id, false),
    ))
    .unwrap();
    assert!(stored_crd(&api).metadata.deletion_timestamp.is_some());
    assert!(!stale_ref(&api, "v1").crd.terminating, "not reconciled yet");

    let obj = widget("example.com/v1", "orphan");
    let meta = stored_meta(&obj).unwrap();
    let err = block_on(api.cr_create(&stale, "default", obj, meta, INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 405, "{}", err.message());
    let key = format!("{}default/orphan", stale.crd.prefix());
    assert!(
        block_on(api.store.get(key.as_bytes(), None))
            .unwrap()
            .0
            .is_none(),
        "no instance outlives its CRD"
    );
    assert!(api.crds.as_ref().is_some_and(|s| s.needs_reconcile()));
}

#[test]
fn stale_create_racing_an_unreconciled_storage_switch_re_encodes() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let two = crd(&[version("v1", true), version("v2", false)]);
    assert_eq!(req(&api, Method::Post, CRDS, &two).0, 201);
    let stale = stale_ref(&api, "v1");
    let mut cur = stored_crd(&api);
    for v in cur.spec.versions.as_mut().unwrap() {
        v.storage = v.name == "v2";
    }
    write_crd_unobserved(&api, cur);
    assert_eq!(
        stale_ref(&api, "v1").crd.storage_version,
        "v1",
        "not reconciled yet"
    );

    let obj = widget("example.com/v1", "w");
    let meta = stored_meta(&obj).unwrap();
    let written = block_on(api.cr_create(&stale, "default", obj, meta, INTERNAL)).unwrap();
    assert_eq!(written["apiVersion"], "example.com/v1");
    let key = format!("{}default/w", stale.crd.prefix());
    let raw = block_on(api.store.get(key.as_bytes(), None))
        .unwrap()
        .0
        .unwrap();
    let stored: Value = serde_json::from_slice(&raw.value).unwrap();
    assert_eq!(stored["apiVersion"], "example.com/v2", "{stored}");

    // A stale update re-encodes too.
    let (rv, mut upd) = (raw.mod_rev, written.clone());
    upd["spec"]["size"] = json!(5);
    upd["metadata"]["resourceVersion"] = json!(rv.0.to_string());
    let meta = stored_meta(&upd).unwrap();
    let mut cur = stored_crd(&api);
    cur.metadata
        .labels
        .get_or_insert_with(Default::default)
        .insert("x".into(), "y".into());
    write_crd_unobserved(&api, cur);
    let out = block_on(api.cr_update(&stale, "default", "w", upd, meta, "", INTERNAL)).unwrap();
    assert_eq!(out["spec"]["size"], 5);
    let raw = block_on(api.store.get(key.as_bytes(), None))
        .unwrap()
        .0
        .unwrap();
    let stored: Value = serde_json::from_slice(&raw.value).unwrap();
    assert_eq!(stored["apiVersion"], "example.com/v2", "{stored}");
    assert_eq!(stored["spec"]["size"], 5, "{stored}");
}

/// Every event available now, and whether the stream ended.
fn poll_watch(w: &mut CrWatch<<MvccCacher as KvStore>::Watch>) -> (usize, bool) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut n = 0;
    loop {
        match w.poll_out(&mut cx) {
            Poll::Ready(Some(_)) => n += 1,
            Poll::Ready(None) => return (n, true),
            Poll::Pending => return (n, false),
        }
    }
}

#[test]
fn a_watch_subscribed_after_its_crd_was_withdrawn_ends() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let two = crd(&[version("v1", true), version("v2", false)]);
    assert_eq!(req(&api, Method::Post, CRDS, &two).0, 201);
    let stale = stale_ref(&api, "v2");
    let params = WatchParams::default();
    // Still served: the watch runs.
    let mut live = api
        .cr_watch(stale.clone(), "default", &params, WatchTarget::Object)
        .unwrap();
    assert_eq!(poll_watch(&mut live), (0, false));
    // v2 stops being served between route resolution and subscription.
    let mut cur = stored_crd(&api);
    for v in cur.spec.versions.as_mut().unwrap() {
        if v.name == "v2" {
            v.served = false;
        }
    }
    write_crd_unobserved(&api, cur);
    let mut late = api
        .cr_watch(stale.clone(), "default", &params, WatchTarget::Object)
        .unwrap();
    assert_eq!(poll_watch(&mut late), (0, true), "the withdrawal is seen");
    assert!(poll_watch(&mut live).1);

    // The routed revision was compacted away: the CRD's current state is
    // re-read instead (served → runs; gone → ends).
    let v1 = stale_ref(&api, "v1");
    let rev = api.store.current_revision();
    block_on(api.store.compact(rev)).unwrap();
    let mut w = api
        .cr_watch(v1.clone(), "default", &params, WatchTarget::Object)
        .unwrap();
    assert_eq!(poll_watch(&mut w), (0, false));
    assert_eq!(req(&api, Method::Delete, CRD, &Value::Null).0, 200);
    assert_eq!(req(&api, Method::Get, CRD, &Value::Null).0, 404);
    let rev = api.store.current_revision();
    block_on(api.store.compact(rev)).unwrap();
    let mut gone = api
        .cr_watch(v1, "default", &params, WatchTarget::Object)
        .unwrap();
    assert_eq!(poll_watch(&mut gone), (0, true));
    assert!(poll_watch(&mut w).1);
}

#[test]
fn stored_established_crds_with_reserved_names_are_never_routed() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    assert_eq!(
        req(&api, Method::Post, CRDS, &crd(&[version("v1", true)])).0,
        201
    );
    // A stored CRD that says `Established=True` for names a built-in now
    // serves (e.g. written before `PodGroup` existed).
    let mut forged = stored_crd(&api);
    forged.metadata.name = "podgroups.scheduling.k8s.io".to_owned();
    forged.metadata.uid = "forged-uid".to_owned();
    forged.spec.group = "scheduling.k8s.io".to_owned();
    for n in [&mut forged.spec.names, &mut forged.status.accepted_names] {
        n.plural = "podgroups".to_owned();
        n.singular = "podgroup".to_owned();
        n.kind = "PodGroup".to_owned();
        n.list_kind = "PodGroupList".to_owned();
    }
    assert!(rk_crd::status::is_condition_true(
        &forged,
        rk_crd::condition::ESTABLISHED
    ));
    let st = api.crds.clone().unwrap();
    api.publish_crds(&st, &[stored_crd(&api), forged]);
    let types = api.crd_types().unwrap();
    assert!(
        types
            .resolve("scheduling.k8s.io", "v1", "podgroups")
            .is_none()
    );
    let entry = types.by_resource("scheduling.k8s.io", "podgroups").unwrap();
    assert!(!entry.established);
    assert!(types.resolve("example.com", "v1", "widgets").is_some());
}

// ---------------------------------------------------------------------------
// R3 review P1-1: a CRD whose `Established` was revoked still cleans its
// isolated prefix before its finalizer goes
// ---------------------------------------------------------------------------

/// A CRD write through the pipeline alone (`mode`), for CRD `name`.
fn write_named_unobserved(
    api: &ApiPipeline<MvccCacher>,
    name: &str,
    crd: CustomResourceDefinition,
    mode: UpdateMode,
) {
    let id = admin();
    block_on(api.update::<CustomResourceDefinition>(
        "",
        name,
        crd,
        mode,
        &WriteOpts::new(&id, false),
    ))
    .unwrap();
}

#[test]
fn a_revoked_crd_deletes_its_instances_before_dropping_its_finalizer() {
    const NAMED: &str = "widgets.scheduling.k8s.io";
    const ITEMS: &str = "/apis/scheduling.k8s.io/v1/namespaces/default/widgets";
    const CR_KEY: &str = "/registry/crds/scheduling.k8s.io/widgets/default/w";
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let mut c = crd(&[version("v1", true)]);
    c["metadata"]["name"] = json!(NAMED);
    c["spec"]["group"] = json!("scheduling.k8s.io");
    let mut pre = c.clone();
    pre["spec"]["names"]["kind"] = json!("PodGroup");
    pre["spec"]["names"]["listKind"] = json!("PodGroupList");
    let (code, b) = req(&api, Method::Post, CRDS, &pre);
    assert_eq!(code, 201, "{b}");
    let url = format!("{CRDS}/{NAMED}");

    // A pre-upgrade state: accepted and established as `PodGroup` before
    // `PodGroup` became a built-in kind of `scheduling.k8s.io`, with an
    // instance stored under its isolated prefix back then.
    let lookup = || {
        block_on(api.lookup::<CustomResourceDefinition>("", NAMED))
            .unwrap()
            .unwrap()
    };
    let mut cur = lookup();
    cur.status.accepted_names = cur.spec.names.clone();
    rk_crd::set_condition(
        &mut cur,
        rk_crd::condition::NAMES_ACCEPTED,
        "True",
        "NoConflicts",
        "no conflicts found",
        rk_api_meta::Time::default(),
    );
    rk_crd::set_condition(
        &mut cur,
        rk_crd::condition::ESTABLISHED,
        "True",
        "InitialNamesAccepted",
        "the initial names have been accepted",
        rk_api_meta::Time::default(),
    );
    write_named_unobserved(&api, NAMED, cur, UpdateMode::Status);
    let instance = json!({
        "apiVersion": "scheduling.k8s.io/v1", "kind": "PodGroup",
        "metadata": {"name": "w", "namespace": "default", "uid": "pre-upgrade-uid",
                     "creationTimestamp": "2026-01-01T00:00:00Z"},
        "spec": {"size": 1}
    });
    let put = rk_store_api::TxnRequest::create(
        CR_KEY.as_bytes().to_vec(),
        serde_json::to_vec(&instance).unwrap(),
    );
    assert!(matches!(
        block_on(api.store.txn(put)).unwrap(),
        rk_store_api::TxnOutcome::Committed { .. }
    ));
    // The establishing controller revokes it: never routed again.
    block_on(api.reconcile_crds()).unwrap();
    let revoked = lookup();
    assert!(!rk_crd::status::is_condition_true(
        &revoked,
        rk_crd::condition::ESTABLISHED
    ));
    assert!(
        block_on(api.store.get(CR_KEY.as_bytes(), None))
            .unwrap()
            .0
            .is_some()
    );

    // Deleting it removes the instance first, then the CRD.
    let mut events = api
        .store
        .subscribe(b"/registry/", api.store.current_revision())
        .unwrap();
    let (code, b) = req(&api, Method::Delete, &url, &Value::Null);
    assert_eq!(code, 200, "{b}");
    assert_eq!(req(&api, Method::Get, &url, &Value::Null).0, 404);
    assert!(
        block_on(api.store.get(CR_KEY.as_bytes(), None))
            .unwrap()
            .0
            .is_none()
    );
    let crd_key = rk_crd::crd_key(NAMED);
    let mut deleted = Vec::new();
    while let Ok(Some(ev)) = rk_store_api::WatchCursor::try_next(&mut events) {
        if let rk_store_api::WatchEvent::Deleted { prev, .. } = ev {
            deleted.push(String::from_utf8_lossy(&prev.key).into_owned());
        }
    }
    let at = |k: &str| deleted.iter().position(|d| d == k);
    assert!(
        at(CR_KEY).is_some_and(|i| at(&crd_key).is_some_and(|j| i < j)),
        "the instance is deleted before the CRD: {deleted:?}"
    );

    // Recreated with an allowed kind: nothing resurfaces.
    let (code, b) = req(&api, Method::Post, CRDS, &c);
    assert_eq!(code, 201, "{b}");
    let (code, list) = req(&api, Method::Get, ITEMS, &Value::Null);
    assert_eq!(code, 200, "{list}");
    assert_eq!(list["items"], json!([]), "{list}");
}

// ---------------------------------------------------------------------------
// R3 review P1-3: a write retried after the CRD moved on re-checks the
// served version and is re-validated against the live CRD
// ---------------------------------------------------------------------------

/// `spec` CEL rules of `v1` replaced by `rules` through a PUT of the CRD.
fn put_spec_rules(api: &ApiPipeline<MvccCacher>, rules: &Value) {
    let (_, mut cur) = req(api, Method::Get, CRD, &Value::Null);
    cur["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["x-kubernetes-validations"] =
        rules.clone();
    let (code, out) = req(api, Method::Put, CRD, &cur);
    assert_eq!(code, 200, "{out}");
}

#[test]
fn a_retried_write_is_revalidated_against_the_live_crd() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    assert_eq!(
        req(&api, Method::Post, CRDS, &crd(&[version("v1", true)])).0,
        201
    );
    // Create: valid under the CRD it was routed with, not under the one a
    // concurrent CRD update made live.
    let stale = stale_ref(&api, "v1");
    put_spec_rules(
        &api,
        &json!([{"rule": "self.size >= 5", "message": "too small"}]),
    );
    let obj = widget("example.com/v1", "small");
    let meta = stored_meta(&obj).unwrap();
    let err = block_on(api.cr_create(&stale, "default", obj, meta, INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 422, "{}", err.message());
    assert!(err.message().contains("too small"), "{}", err.message());
    let key = format!("{}default/small", stale.crd.prefix());
    assert!(
        block_on(api.store.get(key.as_bytes(), None))
            .unwrap()
            .0
            .is_none(),
        "an invalid object was committed"
    );

    // Update: the same for a changed field.
    let mut big = widget("example.com/v1", "big");
    big["spec"]["size"] = json!(7);
    let items = "/apis/example.com/v1/namespaces/default/widgets";
    let (code, written) = req(&api, Method::Post, items, &big);
    assert_eq!(code, 201, "{written}");
    let stale = stale_ref(&api, "v1");
    put_spec_rules(
        &api,
        &json!([{"rule": "self.size <= 7", "message": "too big"}]),
    );
    let mut upd = written.clone();
    upd["spec"]["size"] = json!(8);
    let meta = stored_meta(&upd).unwrap();
    let err =
        block_on(api.cr_update(&stale, "default", "big", upd, meta, "", INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 422, "{}", err.message());
    assert!(err.message().contains("too big"), "{}", err.message());
    let (_, got) = req(&api, Method::Get, &format!("{items}/big"), &Value::Null);
    assert_eq!(got["spec"]["size"], 7, "{got}");
}

#[test]
fn a_retried_write_of_a_version_no_longer_served_is_not_found() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let two = crd(&[version("v1", true), version("v2", false)]);
    assert_eq!(req(&api, Method::Post, CRDS, &two).0, 201);
    let stale = stale_ref(&api, "v2");
    let (_, mut cur) = req(&api, Method::Get, CRD, &Value::Null);
    cur["spec"]["versions"][1]["served"] = json!(false);
    let (code, out) = req(&api, Method::Put, CRD, &cur);
    assert_eq!(code, 200, "{out}");

    let obj = widget("example.com/v2", "w");
    let meta = stored_meta(&obj).unwrap();
    let err = block_on(api.cr_create(&stale, "default", obj, meta, INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 404, "{}", err.message());
    let key = format!("{}default/w", stale.crd.prefix());
    assert!(
        block_on(api.store.get(key.as_bytes(), None))
            .unwrap()
            .0
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// R4 review P1-1: a revoked CRD whose `status.acceptedNames.plural` differs
// from `spec.names.plural` still cleans its spec-derived isolated prefix
// ---------------------------------------------------------------------------

#[test]
fn a_revoked_crd_with_drifted_accepted_plural_cleans_its_spec_prefix() {
    const NAMED: &str = "podgroups.scheduling.k8s.io";
    const CR_KEY: &str = "/registry/crds/scheduling.k8s.io/podgroups/default/w";
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let mut c = crd(&[version("v1", true)]);
    c["metadata"]["name"] = json!(NAMED);
    c["spec"]["group"] = json!("scheduling.k8s.io");
    c["spec"]["names"] = json!({
        "plural": "podgroups", "singular": "podgroup",
        "kind": "PodGroup", "listKind": "PodGroupList"
    });
    let (code, b) = req(&api, Method::Post, CRDS, &c);
    assert_eq!(code, 201, "{b}");
    let url = format!("{CRDS}/{NAMED}");
    let lookup = || {
        block_on(api.lookup::<CustomResourceDefinition>("", NAMED))
            .unwrap()
            .unwrap()
    };
    // A pre-upgrade state: established under an accepted plural that has
    // since drifted from `spec.names.plural`, with an instance stored under
    // the spec-derived isolated prefix.
    let mut cur = lookup();
    cur.status.accepted_names = cur.spec.names.clone();
    cur.status.accepted_names.plural = "legacypodgroups".to_owned();
    rk_crd::set_condition(
        &mut cur,
        rk_crd::condition::ESTABLISHED,
        "True",
        "InitialNamesAccepted",
        "the initial names have been accepted",
        rk_api_meta::Time::default(),
    );
    write_named_unobserved(&api, NAMED, cur, UpdateMode::Status);
    let instance = json!({
        "apiVersion": "scheduling.k8s.io/v1", "kind": "PodGroup",
        "metadata": {"name": "w", "namespace": "default", "uid": "pre-upgrade-uid",
                     "creationTimestamp": "2026-01-01T00:00:00Z"},
        "spec": {"size": 1}
    });
    let put = rk_store_api::TxnRequest::create(
        CR_KEY.as_bytes().to_vec(),
        serde_json::to_vec(&instance).unwrap(),
    );
    assert!(matches!(
        block_on(api.store.txn(put)).unwrap(),
        rk_store_api::TxnOutcome::Committed { .. }
    ));
    block_on(api.reconcile_crds()).unwrap();
    let revoked = lookup();
    assert!(!rk_crd::status::is_condition_true(
        &revoked,
        rk_crd::condition::ESTABLISHED
    ));
    assert_eq!(
        revoked.status.accepted_names.plural, "legacypodgroups",
        "the accepted plural still differs from spec.names.plural"
    );

    // A compiled snapshot whose name is not `<spec plural>.<spec group>`
    // owns no prefix: the probe fails loudly instead of reading `false`.
    let compiled = api
        .crd_types()
        .and_then(|t| t.get(NAMED).cloned())
        .expect("the revoked CRD is compiled");
    assert_ne!(compiled.names.plural, compiled.spec_plural);
    assert!(block_on(api.has_custom_resources(&compiled)).unwrap());
    let mut foreign = rk_crd::CompiledCrd::clone(&compiled);
    foreign.spec_plural = "legacypodgroups".to_owned();
    let err = block_on(api.has_custom_resources(&foreign)).unwrap_err();
    assert_eq!(err.code(), 500, "{}", err.message());

    // Deleting it removes the instance first, then the CRD.
    let mut events = api
        .store
        .subscribe(b"/registry/", api.store.current_revision())
        .unwrap();
    let (code, b) = req(&api, Method::Delete, &url, &Value::Null);
    assert_eq!(code, 200, "{b}");
    assert_eq!(req(&api, Method::Get, &url, &Value::Null).0, 404);
    assert!(
        block_on(api.store.get(CR_KEY.as_bytes(), None))
            .unwrap()
            .0
            .is_none(),
        "the instance was orphaned"
    );
    let crd_key = rk_crd::crd_key(NAMED);
    let mut deleted = Vec::new();
    while let Ok(Some(ev)) = rk_store_api::WatchCursor::try_next(&mut events) {
        if let rk_store_api::WatchEvent::Deleted { prev, .. } = ev {
            deleted.push(String::from_utf8_lossy(&prev.key).into_owned());
        }
    }
    let at = |k: &str| deleted.iter().position(|d| d == k);
    assert!(
        at(CR_KEY).is_some_and(|i| at(&crd_key).is_some_and(|j| i < j)),
        "the instance is deleted before the CRD: {deleted:?}"
    );
}

// ---------------------------------------------------------------------------
// R4 review P1-2 / P1-3: a `/status` or `/scale` write retried after the
// CRD moved on validates the full stored candidate under the live CRD
// ---------------------------------------------------------------------------

const ITEMS: &str = "/apis/example.com/v1/namespaces/default/widgets";

/// `widgets.example.com` (`v1` only) with `/status` and `/scale`
/// (`specReplicasPath`) and the given `spec` properties / root rules.
fn sub_crd(spec_props: &Value, root_rules: &Value, replicas_path: &str) -> Value {
    let mut schema = json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": spec_props},
        "status": {"type": "object", "properties": {
            "phase": {"type": "string"}, "replicas": {"type": "integer"}
        }}
    }});
    if root_rules.as_array().is_some_and(|a| !a.is_empty()) {
        schema["x-kubernetes-validations"] = root_rules.clone();
    }
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": schema},
                "subresources": {"status": {}, "scale": {
                    "specReplicasPath": replicas_path,
                    "statusReplicasPath": ".status.replicas"
                }}
            }]
        }
    })
}

/// Replaces the live CRD's `v1` schema / subresources with `next`'s.
fn put_crd_like(api: &ApiPipeline<MvccCacher>, next: &Value) {
    let (_, mut cur) = req(api, Method::Get, CRD, &Value::Null);
    cur["spec"]["versions"] = next["spec"]["versions"].clone();
    let (code, out) = req(api, Method::Put, CRD, &cur);
    assert_eq!(code, 200, "{out}");
}

const NOT_READY_WHEN_LOCKED: &str = "!has(self.spec.locked) || !self.spec.locked || \
     !has(self.status) || !has(self.status.phase) || self.status.phase != 'Ready'";

#[test]
fn a_retried_status_write_validates_the_full_stored_candidate() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let hidden = sub_crd(
        &json!({"size": {"type": "integer"}}),
        &json!([]),
        ".spec.size",
    );
    let (code, b) = req(&api, Method::Post, CRDS, &hidden);
    assert_eq!(code, 201, "{b}");
    // Stored with `spec.locked` (written when a schema declared it): the
    // version the request is prepared with hides it.
    for (name, locked) in [("locked", true), ("open", false)] {
        let key = format!("/registry/crds/example.com/widgets/default/{name}");
        let obj = json!({
            "apiVersion": "example.com/v1", "kind": "Widget",
            "metadata": {"name": name, "namespace": "default", "uid": format!("uid-{name}"),
                         "creationTimestamp": "2026-01-01T00:00:00Z", "generation": 1},
            "spec": {"size": 1, "locked": locked},
            "status": {"phase": "Pending"}
        });
        let put =
            rk_store_api::TxnRequest::create(key.into_bytes(), serde_json::to_vec(&obj).unwrap());
        assert!(matches!(
            block_on(api.store.txn(put)).unwrap(),
            rk_store_api::TxnOutcome::Committed { .. }
        ));
    }
    let stale = stale_ref(&api, "v1");
    // Both `/status` writes are prepared through the version that hides it.
    let prepared = |name: &str| {
        let (code, cur) = req(&api, Method::Get, &format!("{ITEMS}/{name}"), &Value::Null);
        assert_eq!(code, 200, "{cur}");
        assert!(cur["spec"].get("locked").is_none(), "hidden: {cur}");
        let mut upd = cur.clone();
        upd["status"] = json!({"phase": "Ready"});
        upd
    };
    let (locked, open) = (prepared("locked"), prepared("open"));
    let status_write = |name: &str, upd: Value| {
        let meta = stored_meta(&upd).unwrap();
        block_on(api.cr_update(&stale, "default", name, upd, meta, "status", INTERNAL))
    };
    // Concurrently the CRD exposes `locked` and forbids `Ready` while locked.
    let live = sub_crd(
        &json!({"size": {"type": "integer"}, "locked": {"type": "boolean"}}),
        &json!([{"rule": NOT_READY_WHEN_LOCKED, "message": "locked objects cannot be Ready"}]),
        ".spec.size",
    );
    put_crd_like(&api, &live);

    let err = status_write("locked", locked).unwrap_err();
    assert_eq!(err.code(), 422, "{}", err.message());
    assert!(
        err.message().contains("locked objects cannot be Ready"),
        "{}",
        err.message()
    );
    let (_, got) = req(&api, Method::Get, &format!("{ITEMS}/locked"), &Value::Null);
    assert_eq!(got["status"]["phase"], "Pending", "never committed: {got}");
    assert_eq!(got["spec"]["locked"], true, "{got}");

    // The same retry of an unlocked object commits, keeping `locked`.
    let out = status_write("open", open).unwrap();
    assert_eq!(out["status"]["phase"], "Ready", "{out}");
    let (_, got) = req(&api, Method::Get, &format!("{ITEMS}/open"), &Value::Null);
    assert_eq!(got["status"]["phase"], "Ready", "{got}");
    assert_eq!(got["spec"]["locked"], false, "{got}");
}

#[test]
fn a_retried_scale_write_never_acks_a_moved_replicas_path() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let props = json!({"size": {"type": "integer"}, "other": {"type": "integer"}});
    let (code, b) = req(
        &api,
        Method::Post,
        CRDS,
        &sub_crd(&props, &json!([]), ".spec.size"),
    );
    assert_eq!(code, 201, "{b}");
    let mut w = widget("example.com/v1", "w");
    w["spec"] = json!({"size": 3, "other": 3});
    let (code, b) = req(&api, Method::Post, ITEMS, &w);
    assert_eq!(code, 201, "{b}");
    let scale_url = format!("{ITEMS}/w/scale");
    // What `/scale` hands `cr_update`: the object with the requested count
    // at the `specReplicasPath` the request resolved (`.spec.size`).
    let scale_write = |stale: &CrRef, replicas: i64| {
        let (_, cur) = req(&api, Method::Get, &format!("{ITEMS}/w"), &Value::Null);
        let mut upd = cur.clone();
        upd["spec"]["size"] = json!(replicas);
        let meta = stored_meta(&upd).unwrap();
        block_on(api.cr_update(stale, "default", "w", upd, meta, "scale", INTERNAL))
    };

    // `specReplicasPath` moves to `.spec.other` while a scale to 9 is in
    // flight: never a silent ack with the count at a path nobody reads.
    let stale = stale_ref(&api, "v1");
    put_crd_like(&api, &sub_crd(&props, &json!([]), ".spec.other"));
    let err = scale_write(&stale, 9).unwrap_err();
    assert_eq!(err.code(), 409, "{}", err.message());
    let (code, s) = req(&api, Method::Get, &scale_url, &Value::Null);
    assert_eq!((code, &s["spec"]["replicas"]), (200, &json!(3)), "{s}");
    let (_, got) = req(&api, Method::Get, &format!("{ITEMS}/w"), &Value::Null);
    assert_eq!(got["spec"], json!({"size": 3, "other": 3}), "{got}");
    // A fresh request scales through the live path.
    let mut sc = s.clone();
    sc["spec"]["replicas"] = json!(9);
    let (code, out) = req(&api, Method::Put, &scale_url, &sc);
    assert_eq!((code, &out["spec"]["replicas"]), (200, &json!(9)), "{out}");
    let (_, got) = req(&api, Method::Get, &format!("{ITEMS}/w"), &Value::Null);
    assert_eq!(got["spec"]["other"], 9, "{got}");

    // Same path, new CEL rule: the retried scale is validated as a whole.
    let stale = stale_ref(&api, "v1");
    let rule = json!([{"rule": "self.spec.other != 7", "message": "seven is forbidden"}]);
    put_crd_like(&api, &sub_crd(&props, &rule, ".spec.other"));
    let scale_other = |s: &CrRef, replicas: i64| {
        let (_, cur) = req(&api, Method::Get, &format!("{ITEMS}/w"), &Value::Null);
        let mut upd = cur.clone();
        upd["spec"]["other"] = json!(replicas);
        let meta = stored_meta(&upd).unwrap();
        block_on(api.cr_update(s, "default", "w", upd, meta, "scale", INTERNAL))
    };
    let err = scale_other(&stale, 7).unwrap_err();
    assert_eq!(err.code(), 422, "{}", err.message());
    assert!(
        err.message().contains("seven is forbidden"),
        "{}",
        err.message()
    );
    let (_, s) = req(&api, Method::Get, &scale_url, &Value::Null);
    assert_eq!(s["spec"]["replicas"], 9, "{s}");
    // A valid count retried at the unchanged path commits.
    let out = scale_other(&stale, 4).unwrap();
    assert_eq!(out["spec"]["other"], 4, "{out}");
    let (_, s) = req(&api, Method::Get, &scale_url, &Value::Null);
    assert_eq!(s["spec"]["replicas"], 4, "{s}");
}

// ---------------------------------------------------------------------------
// R4 review P1-7: list item correlation is linear
// ---------------------------------------------------------------------------

#[test]
fn list_item_correlation_is_linear_for_huge_lists() {
    use super::object::keep_undeclared;
    const N: usize = 20_000;
    let started = std::time::Instant::now();
    let full =
        |i: usize| json!({"type": format!("t{i}"), "status": "True", "detail": format!("d{i}")});
    let shown = |i: usize| json!({"type": format!("t{i}"), "status": "True"});
    let old: Vec<Value> = (0..N).map(full).collect();
    let visible: Vec<Value> = (0..N).map(shown).collect();
    let map_schema = json!({
        "type": "array", "x-kubernetes-list-type": "map",
        "x-kubernetes-list-map-keys": ["type"],
        "items": {"type": "object", "properties": {
            "type": {"type": "string"}, "status": {"type": "string"}
        }}
    });
    // Map list, reversed: every item gets its own `detail` back.
    let new: Vec<Value> = (0..N).rev().map(shown).collect();
    let out = keep_undeclared(
        &Value::Array(old.clone()),
        &Value::Array(visible.clone()),
        Some(Value::Array(new)),
        Some(&map_schema),
    )
    .unwrap();
    let want: Vec<Value> = (0..N).rev().map(full).collect();
    assert_eq!(out, Value::Array(want));
    // Duplicate keys are consumed first-to-last.
    let dup_old = vec![
        json!({"type": "x", "detail": "1"}),
        json!({"type": "x", "detail": "2"}),
    ];
    let dup_vis = vec![json!({"type": "x"}), json!({"type": "x"})];
    let out = keep_undeclared(
        &Value::Array(dup_old),
        &Value::Array(dup_vis.clone()),
        Some(Value::Array(dup_vis)),
        Some(&map_schema),
    )
    .unwrap();
    assert_eq!(
        out,
        json!([{"type": "x", "detail": "1"}, {"type": "x", "detail": "2"}])
    );
    // Non-map list changing length: declared-field matching.
    let atomic = json!({"type": "array", "items": map_schema["items"].clone()});
    let new: Vec<Value> = (1..N).map(shown).collect();
    let out = keep_undeclared(
        &Value::Array(old),
        &Value::Array(visible),
        Some(Value::Array(new)),
        Some(&atomic),
    )
    .unwrap();
    let want: Vec<Value> = (1..N).map(full).collect();
    assert_eq!(out, Value::Array(want));
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(3),
        "correlating {N}-item lists took {took:?}"
    );
}

// ---------------------------------------------------------------------------
// R5 review P1-8: a store outage during overflow recovery backs off on a
// timer and is reported as a watch `ERROR`, never a silent EOF
// ---------------------------------------------------------------------------

/// A `v1` widget watch (from now on) and a current-thread runtime with a
/// timer to drive it.
fn recovery_watch(
    api: &ApiPipeline<MvccCacher>,
) -> (
    CrWatch<<MvccCacher as KvStore>::Watch>,
    tokio::runtime::Runtime,
) {
    assert_eq!(
        req(api, Method::Post, CRDS, &crd(&[version("v1", true)])).0,
        201
    );
    let params = WatchParams {
        send_initial_events: Some(false),
        ..WatchParams::default()
    };
    let mut w = api
        .cr_watch(
            stale_ref(api, "v1"),
            "default",
            &params,
            WatchTarget::Object,
        )
        .unwrap();
    assert_eq!(poll_watch(&mut w), (0, false));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    (w, rt)
}

/// A recovery read that fails at once (an immediately ready
/// `StoreError::Transient`, counted in `fails`) while `down()`, and reads
/// the store otherwise.
fn flaky_read(
    api: &ApiPipeline<MvccCacher>,
    down: impl Fn() -> bool + Send + Sync + 'static,
    fails: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> super::watch::ReadKey {
    let store = std::sync::Arc::clone(&api.store);
    let fails = std::sync::Arc::clone(fails);
    std::sync::Arc::new(move |k: &[u8]| -> super::watch::KeyRead {
        if down() {
            fails.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Box::pin(core::future::ready(Err(
                rk_store_api::StoreError::Transient("store unavailable"),
            )));
        }
        let (store, k) = (std::sync::Arc::clone(&store), k.to_vec());
        Box::pin(async move { store.get(&k, None).await })
    })
}

/// The next watch output (`None`: the stream ended), within `limit`.
fn next_out(
    rt: &tokio::runtime::Runtime,
    w: &mut CrWatch<<MvccCacher as KvStore>::Watch>,
    limit: std::time::Duration,
) -> Option<crate::rest::WatchOut> {
    rt.block_on(async {
        tokio::time::timeout(limit, core::future::poll_fn(|cx| w.poll_out(cx))).await
    })
    .expect("the watch neither delivered nor ended in time")
}

#[test]
fn a_brief_store_outage_during_overflow_recovery_backs_off_and_recovers() {
    use std::time::{Duration, Instant};
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (mut w, rt) = recovery_watch(&api);
    let fails = std::sync::Arc::default();
    let back = Instant::now() + Duration::from_millis(60);
    w.force_recovery(
        flaky_read(&api, move || Instant::now() < back, &fails),
        super::watch::RecoveryPolicy::DEFAULT,
    );
    // Held while the binding recovers, delivered once it has.
    assert_eq!(
        req(&api, Method::Post, ITEMS, &widget("example.com/v1", "w")).0,
        201
    );
    let out =
        next_out(&rt, &mut w, Duration::from_secs(4)).expect("a brief outage never ends the watch");
    assert!(Instant::now() >= back, "recovered only after the outage");
    assert_eq!(out.event, rk_wire::EventType::Added);
    let obj: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(obj["metadata"]["name"], "w", "{obj}");
    // Timed backoff (10, 20, 40 ms ...): a handful of attempts, never a
    // burst of immediate self-wake-ups.
    let n = fails.load(std::sync::atomic::Ordering::SeqCst);
    assert!((1..=8).contains(&n), "{n} failed recovery reads");
    // Still serving after the recovery.
    let (_, mut cur) = req(&api, Method::Get, &format!("{ITEMS}/w"), &Value::Null);
    cur["spec"]["size"] = json!(2);
    assert_eq!(req(&api, Method::Put, &format!("{ITEMS}/w"), &cur).0, 200);
    let out = next_out(&rt, &mut w, Duration::from_secs(4)).expect("still open");
    assert_eq!(out.event, rk_wire::EventType::Modified);
}

#[test]
fn a_persistent_store_outage_during_overflow_recovery_is_a_watch_error() {
    use std::time::{Duration, Instant};
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (mut w, rt) = recovery_watch(&api);
    let fails = std::sync::Arc::default();
    let window = Duration::from_millis(80);
    let policy = super::watch::RecoveryPolicy {
        first: Duration::from_millis(1),
        cap: Duration::from_millis(8),
        window,
    };
    let started = Instant::now();
    w.force_recovery(flaky_read(&api, || true, &fails), policy);
    let out = next_out(&rt, &mut w, Duration::from_secs(4))
        .expect("the outage is reported before the stream closes, never a silent EOF");
    assert!(started.elapsed() >= window, "retried for the whole window");
    assert_eq!(out.event, rk_wire::EventType::Error);
    let status: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(status["kind"], "Status", "{status}");
    assert_eq!(status["code"], 503, "{status}");
    assert!(
        status["message"]
            .as_str()
            .is_some_and(|m| m.contains("store unavailable")),
        "{status}"
    );
    let n = fails.load(std::sync::atomic::Ordering::SeqCst);
    assert!((2..=40).contains(&n), "{n} failed recovery reads");
    assert!(
        next_out(&rt, &mut w, Duration::from_secs(1)).is_none(),
        "then the stream ends"
    );
}

// R6 review P1-5: the recovery deadline is a timer of its own, polled
// alongside an in-flight read that never completes.
#[test]
fn a_recovery_read_that_never_completes_still_ends_at_the_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (mut w, rt) = recovery_watch(&api);
    let reads = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&reads);
    // The first read fails at once, the second one hangs forever.
    let read: super::watch::ReadKey = std::sync::Arc::new(move |_: &[u8]| {
        if seen.fetch_add(1, Ordering::SeqCst) == 0 {
            return Box::pin(core::future::ready(Err(
                rk_store_api::StoreError::Transient("store unavailable"),
            ))) as super::watch::KeyRead;
        }
        Box::pin(core::future::pending())
    });
    let window = Duration::from_millis(80);
    let policy = super::watch::RecoveryPolicy {
        first: Duration::from_millis(1),
        cap: Duration::from_millis(8),
        window,
    };
    let started = Instant::now();
    w.force_recovery(read, policy);
    let out = next_out(&rt, &mut w, Duration::from_secs(4))
        .expect("a hung recovery read is reported, never a hang or a silent EOF");
    let took = started.elapsed();
    assert!(took >= window, "waited for the window: {took:?}");
    assert!(
        took < Duration::from_millis(500),
        "ended promptly at the deadline: {took:?}"
    );
    assert_eq!(out.event, rk_wire::EventType::Error);
    let status: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(status["code"], 503, "{status}");
    assert!(
        status["message"]
            .as_str()
            .is_some_and(|m| m.contains("store unavailable")),
        "{status}"
    );
    assert_eq!(reads.load(Ordering::SeqCst), 2, "the second read hung");
    assert!(
        next_out(&rt, &mut w, Duration::from_secs(1)).is_none(),
        "then the stream ends"
    );
}

/// A thread-parking waker counting its wake-ups: a minimal non-tokio
/// executor.
struct Unpark(std::thread::Thread, std::sync::atomic::AtomicUsize);

impl std::task::Wake for Unpark {
    fn wake(self: std::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.0.unpark();
    }
}

// R6 review P1-6: outside tokio the backoff is a genuine timed wake-up,
// never an immediate retry or self-wake-up on every poll.
#[test]
fn recovery_backoff_outside_tokio_is_a_timed_wake_up() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (mut w, rt) = recovery_watch(&api);
    drop(rt);
    assert!(tokio::runtime::Handle::try_current().is_err());
    let policy = super::watch::RecoveryPolicy::DEFAULT;
    let started = Instant::now();
    // The store is down until the first backoff elapsed.
    let back = started + policy.first;
    let fails = std::sync::Arc::new(AtomicUsize::new(0));
    w.force_recovery(
        flaky_read(&api, move || Instant::now() < back, &fails),
        policy,
    );
    let unpark = std::sync::Arc::new(Unpark(std::thread::current(), AtomicUsize::new(0)));
    let waker = Waker::from(std::sync::Arc::clone(&unpark));
    let mut cx = Context::from_waker(&waker);
    for _ in 0..32 {
        assert!(w.poll_out(&mut cx).is_pending(), "held while recovering");
    }
    let (n, wakes) = (
        fails.load(Ordering::SeqCst),
        unpark.1.load(Ordering::SeqCst),
    );
    if Instant::now() < back {
        assert_eq!(n, 1, "32 polls before the {:?} backoff", policy.first);
        assert_eq!(wakes, 0, "no self-wake-up before the backoff elapsed");
    }
    assert!(
        n <= 2,
        "{n} failed reads for 32 polls: retried on every poll"
    );
    // Only the timer wakes the task: a parking executor delivers once the
    // backoff elapsed and the retry recovered the binding.
    assert_eq!(
        req(&api, Method::Post, ITEMS, &widget("example.com/v1", "w")).0,
        201
    );
    let out = loop {
        match w.poll_out(&mut cx) {
            Poll::Ready(out) => break out.expect("recovered, still open"),
            Poll::Pending => {
                assert!(
                    started.elapsed() < Duration::from_secs(4),
                    "the backoff timer never woke the task"
                );
                std::thread::park_timeout(Duration::from_secs(4));
            }
        }
    };
    assert!(Instant::now() >= back, "retried after the backoff");
    assert_eq!(out.event, rk_wire::EventType::Added);
    assert!(fails.load(Ordering::SeqCst) <= 2, "then one clean retry");
}

// R7 review P1-4: the recovery timer never needs a tokio time driver — a
// current-thread runtime built without `enable_time` neither panics nor
// aborts (`panic = "abort"`) and still ends the watch at the deadline.
#[test]
fn recovery_inside_a_runtime_without_timers_ends_at_the_deadline() {
    use std::time::{Duration, Instant};
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (mut w, rt) = recovery_watch(&api);
    drop(rt);
    let window = Duration::from_millis(80);
    let policy = super::watch::RecoveryPolicy {
        first: Duration::from_millis(1),
        cap: Duration::from_millis(8),
        window,
    };
    let hung: super::watch::ReadKey =
        std::sync::Arc::new(|_: &[u8]| Box::pin(core::future::pending()) as super::watch::KeyRead);
    let started = Instant::now();
    w.force_recovery(hung, policy);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        // No `.enable_time()`: `Handle::try_current()` succeeds, a tokio
        // timer would panic.
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let first = rt.block_on(core::future::poll_fn(|cx| w.poll_out(cx)));
        let took = started.elapsed();
        let then = rt.block_on(core::future::poll_fn(|cx| w.poll_out(cx)));
        tx.send((first, took, then.is_none())).unwrap();
    });
    let (out, took, ended) = rx
        .recv_timeout(Duration::from_secs(4))
        .expect("the recovery neither panicked nor hung without a tokio timer");
    let out = out.expect("a watch ERROR, never a silent EOF");
    assert!(took >= window, "waited for the window: {took:?}");
    assert_eq!(out.event, rk_wire::EventType::Error);
    let status: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(status["code"], 503, "{status}");
    assert!(ended, "then the stream ends");
}

// R7 review P1-5: a recovery timer thread that cannot be started ends the
// watch with a terminal `503` at once — no self-wake-up, no busy loop.
#[test]
fn a_recovery_timer_that_cannot_start_is_a_terminal_watch_error() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (mut w, rt) = recovery_watch(&api);
    drop(rt);
    let fails = std::sync::Arc::new(AtomicUsize::new(0));
    w.force_recovery_with(
        flaky_read(&api, || true, &fails),
        super::watch::RecoveryPolicy::DEFAULT,
        || Err(std::io::Error::other("no threads left")),
    );
    let unpark = std::sync::Arc::new(Unpark(std::thread::current(), AtomicUsize::new(0)));
    let waker = Waker::from(std::sync::Arc::clone(&unpark));
    let mut cx = Context::from_waker(&waker);
    let Poll::Ready(Some(out)) = w.poll_out(&mut cx) else {
        panic!("the very first poll reports the failure");
    };
    assert_eq!(out.event, rk_wire::EventType::Error);
    let status: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(status["code"], 503, "{status}");
    assert!(
        status["message"]
            .as_str()
            .is_some_and(|m| m.contains("recovery timer") && m.contains("no threads left")),
        "{status}"
    );
    assert!(
        matches!(w.poll_out(&mut cx), Poll::Ready(None)),
        "then ends"
    );
    assert_eq!(unpark.1.load(Ordering::SeqCst), 0, "no self-wake-up");
    assert_eq!(fails.load(Ordering::SeqCst), 1, "never retried");
}

// ---------------------------------------------------------------------------
// R5 review P1-1 / P1-2 / P1-3: a retried `/status` or `/scale` write keeps
// the field visibility it was prepared with and the subresource it targets
// ---------------------------------------------------------------------------

const BETA: &str = "/apis/example.com/v1beta1/namespaces/default/widgets";

/// One served version with the given `status` properties and
/// `subresources`.
fn sub_version(name: &str, storage: bool, status: &[&str], subresources: &Value) -> Value {
    let props: serde_json::Map<String, Value> = status
        .iter()
        .map(|p| ((*p).to_owned(), json!({"type": "string"})))
        .chain([("replicas".to_owned(), json!({"type": "integer"}))])
        .collect();
    json!({
        "name": name, "served": true, "storage": storage,
        "schema": {"openAPIV3Schema": {"type": "object", "properties": {
            "spec": {"type": "object", "properties": {
                "size": {"type": "integer"}, "other": {"type": "integer"}
            }},
            "status": {"type": "object", "properties": props}
        }}},
        "subresources": subresources
    })
}

/// `/status` + `/scale` at `specReplicasPath`.
fn subs(replicas_path: &str) -> Value {
    json!({"status": {}, "scale": {
        "specReplicasPath": replicas_path, "statusReplicasPath": ".status.replicas"
    }})
}

/// `v1beta1` showing `beta` of the status, `v1` (storage) showing `v1`.
fn two_versions(beta: &[&str], v1: &[&str]) -> Value {
    crd(&[
        sub_version("v1beta1", false, beta, &subs(".spec.size")),
        sub_version("v1", true, v1, &subs(".spec.size")),
    ])
}

/// Creates `w` through `v1` with `status`.
fn create_with_status(api: &ApiPipeline<MvccCacher>, status: &Value) {
    let mut w = widget("example.com/v1", "w");
    w["spec"] = json!({"size": 1, "other": 1});
    let (code, b) = req(api, Method::Post, ITEMS, &w);
    assert_eq!(code, 201, "{b}");
    let mut cur = b.clone();
    cur["status"] = status.clone();
    let (code, b) = req(api, Method::Put, &format!("{ITEMS}/w/status"), &cur);
    assert_eq!(code, 200, "{b}");
}

/// A `/status` write of `w` prepared through `v` (`edit` applied to the
/// object it read), retried through the stale `r`.
fn prepared_status(
    api: &ApiPipeline<MvccCacher>,
    base: &str,
    edit: impl Fn(&mut Value),
) -> (Value, rk_api_meta::ObjectMeta) {
    let (code, cur) = req(api, Method::Get, &format!("{base}/w"), &Value::Null);
    assert_eq!(code, 200, "{cur}");
    let mut upd = cur;
    edit(&mut upd);
    let meta = stored_meta(&upd).unwrap();
    (upd, meta)
}

fn stored_v1(api: &ApiPipeline<MvccCacher>) -> Value {
    let raw = block_on(api.store.get(
        b"/registry/crds/example.com/widgets/default/w".as_slice(),
        None,
    ))
    .unwrap()
    .0
    .expect("stored");
    serde_json::from_slice(&raw.value).unwrap()
}

#[test]
fn a_retried_status_write_keeps_members_the_request_never_saw() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (code, b) = req(
        &api,
        Method::Post,
        CRDS,
        &two_versions(&["phase"], &["phase", "detail"]),
    );
    assert_eq!(code, 201, "{b}");
    create_with_status(&api, &json!({"phase": "Pending", "detail": "keep"}));
    let stale = stale_ref(&api, "v1beta1");
    let (upd, meta) = prepared_status(&api, BETA, |o| {
        assert!(o["status"].get("detail").is_none(), "hidden: {o}");
        o["status"]["phase"] = json!("Ready");
    });
    // Concurrently `v1beta1` starts showing `status.detail`.
    put_crd_like(
        &api,
        &two_versions(&["phase", "detail"], &["phase", "detail"]),
    );
    let out =
        block_on(api.cr_update(&stale, "default", "w", upd, meta, "status", INTERNAL)).unwrap();
    assert_eq!(out["status"]["phase"], "Ready", "{out}");
    assert_eq!(out["status"]["detail"], "keep", "{out}");
    let stored = stored_v1(&api);
    assert_eq!(
        stored["status"],
        json!({"phase": "Ready", "detail": "keep"}),
        "the member the request never saw survives: {stored}"
    );
}

// R6 review P1-1: the live version's `default` for a member the request
// never saw does not overwrite its stored value.
#[test]
fn a_retried_status_write_never_defaults_over_a_member_the_request_never_saw() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (code, b) = req(
        &api,
        Method::Post,
        CRDS,
        &two_versions(&["phase"], &["phase", "detail"]),
    );
    assert_eq!(code, 201, "{b}");
    create_with_status(&api, &json!({"phase": "Pending", "detail": "keep"}));
    let stale = stale_ref(&api, "v1beta1");
    let (upd, meta) = prepared_status(&api, BETA, |o| {
        assert!(o["status"].get("detail").is_none(), "hidden: {o}");
        o["status"]["phase"] = json!("Ready");
    });
    // Concurrently `v1beta1` starts showing `status.detail` WITH a default.
    let mut live = two_versions(&["phase", "detail"], &["phase", "detail"]);
    live["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]
        ["detail"]["default"] = json!("fallback");
    put_crd_like(&api, &live);
    let out =
        block_on(api.cr_update(&stale, "default", "w", upd, meta, "status", INTERNAL)).unwrap();
    assert_eq!(out["status"]["phase"], "Ready", "{out}");
    assert_eq!(out["status"]["detail"], "keep", "{out}");
    let stored = stored_v1(&api);
    assert_eq!(
        stored["status"],
        json!({"phase": "Ready", "detail": "keep"}),
        "the live default never overwrites the stored member: {stored}"
    );
}

// R7 review P1-1: the live version's `default` fills a member ABSENT from
// the stored status — persisted, exactly like a fresh write, never only
// shown in the response — while a stored value (`keep`) and storage-only
// members (`extra`) survive.
#[test]
fn a_retried_status_write_persists_live_defaults_of_absent_members_only() {
    for (before, want) in [
        (
            json!({"phase": "Pending", "extra": "x"}),
            json!({"phase": "Ready", "detail": "fallback", "extra": "x"}),
        ),
        (
            json!({"phase": "Pending", "detail": "keep", "extra": "x"}),
            json!({"phase": "Ready", "detail": "keep", "extra": "x"}),
        ),
    ] {
        let api = ApiPipeline::new(MvccCacher::new()).with_crds();
        let all = ["phase", "detail", "extra"];
        let (code, b) = req(&api, Method::Post, CRDS, &two_versions(&["phase"], &all));
        assert_eq!(code, 201, "{b}");
        create_with_status(&api, &before);
        let stale = stale_ref(&api, "v1beta1");
        let (upd, meta) = prepared_status(&api, BETA, |o| {
            o["status"]["phase"] = json!("Ready");
        });
        // Concurrently `v1beta1` starts showing `status.detail` WITH a
        // default.
        let mut live = two_versions(&["phase", "detail"], &all);
        live["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]
            ["detail"]["default"] = json!("fallback");
        put_crd_like(&api, &live);
        let out =
            block_on(api.cr_update(&stale, "default", "w", upd, meta, "status", INTERNAL)).unwrap();
        assert_eq!(out["status"]["detail"], want["detail"], "{out}");
        let stored = stored_v1(&api);
        assert_eq!(
            stored["status"], want,
            "response and storage agree: {stored}"
        );
    }
}

#[test]
fn a_retried_status_write_never_persists_a_member_the_live_version_hides() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let both = ["phase", "detail"];
    let (code, b) = req(&api, Method::Post, CRDS, &two_versions(&both, &both));
    assert_eq!(code, 201, "{b}");
    create_with_status(&api, &json!({"phase": "Pending", "detail": "d"}));
    let stale = stale_ref(&api, "v1beta1");
    let (phase, phase_meta) = prepared_status(&api, BETA, |o| {
        o["status"]["phase"] = json!("Ready");
    });
    let (detail, detail_meta) = prepared_status(&api, BETA, |o| {
        o["status"]["detail"] = json!("e");
    });
    // Concurrently `v1beta1` stops showing `status.phase`.
    put_crd_like(&api, &two_versions(&["detail"], &both));
    let err = block_on(api.cr_update(
        &stale, "default", "w", phase, phase_meta, "status", INTERNAL,
    ))
    .unwrap_err();
    assert_eq!(err.code(), 409, "{}", err.message());
    let stored = stored_v1(&api);
    assert_eq!(
        stored["status"],
        json!({"phase": "Pending", "detail": "d"}),
        "the hidden phase change is never persisted: {stored}"
    );
    // A change confined to what both versions show still replays, and
    // the member the live version hides keeps its stored value.
    let out = block_on(api.cr_update(
        &stale,
        "default",
        "w",
        detail,
        detail_meta,
        "status",
        INTERNAL,
    ))
    .unwrap();
    assert!(out["status"].get("phase").is_none(), "{out}");
    assert_eq!(out["status"]["detail"], "e", "{out}");
    let stored = stored_v1(&api);
    assert_eq!(
        stored["status"],
        json!({"phase": "Pending", "detail": "e"}),
        "{stored}"
    );
}

#[test]
fn a_retried_status_write_after_the_status_subresource_went_is_not_found() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let both = ["phase", "detail"];
    let (code, b) = req(&api, Method::Post, CRDS, &two_versions(&both, &both));
    assert_eq!(code, 201, "{b}");
    create_with_status(&api, &json!({"phase": "Pending"}));
    let stale = stale_ref(&api, "v1");
    let (upd, meta) = prepared_status(&api, ITEMS, |o| {
        o["status"]["phase"] = json!("Ready");
    });
    let before = block_on(api.store.get(
        b"/registry/crds/example.com/widgets/default/w".as_slice(),
        None,
    ))
    .unwrap()
    .0
    .unwrap();
    // `subresources.status` goes; every version stays served.
    put_crd_like(
        &api,
        &crd(&[
            sub_version("v1beta1", false, &both, &json!({})),
            sub_version("v1", true, &both, &json!({})),
        ]),
    );
    let err =
        block_on(api.cr_update(&stale, "default", "w", upd, meta, "status", INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 404, "{}", err.message());
    let after = block_on(api.store.get(
        b"/registry/crds/example.com/widgets/default/w".as_slice(),
        None,
    ))
    .unwrap()
    .0
    .unwrap();
    assert_eq!(after.mod_rev, before.mod_rev, "no storage mutation");
    assert_eq!(after.value, before.value);
    assert_eq!(stored_v1(&api)["status"]["phase"], "Pending");
}

#[test]
fn a_retried_scale_write_whose_storage_destination_moved_conflicts() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let both = ["phase"];
    let (code, b) = req(&api, Method::Post, CRDS, &two_versions(&both, &both));
    assert_eq!(code, 201, "{b}");
    create_with_status(&api, &json!({"phase": "Pending"}));
    let stale = stale_ref(&api, "v1beta1");
    // What `/scale` hands `cr_update`: `1 -> 9` at `v1beta1`'s `.spec.size`.
    let (upd, meta) = prepared_status(&api, BETA, |o| o["spec"]["size"] = json!(9));
    // Concurrently ONLY the storage version's `specReplicasPath` moves.
    put_crd_like(
        &api,
        &crd(&[
            sub_version("v1beta1", false, &both, &subs(".spec.size")),
            sub_version("v1", true, &both, &subs(".spec.other")),
        ]),
    );
    let err =
        block_on(api.cr_update(&stale, "default", "w", upd, meta, "scale", INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 409, "{}", err.message());
    let (code, s) = req(&api, Method::Get, &format!("{BETA}/w/scale"), &Value::Null);
    assert_eq!((code, &s["spec"]["replicas"]), (200, &json!(1)), "{s}");
    let stored = stored_v1(&api);
    assert_eq!(stored["spec"], json!({"size": 1, "other": 1}), "{stored}");
    // A fresh scale through the storage version uses its live path.
    let (_, mut sc) = req(&api, Method::Get, &format!("{ITEMS}/w/scale"), &Value::Null);
    sc["spec"]["replicas"] = json!(9);
    let (code, out) = req(&api, Method::Put, &format!("{ITEMS}/w/scale"), &sc);
    assert_eq!(code, 200, "{out}");
    let (_, s) = req(&api, Method::Get, &format!("{ITEMS}/w/scale"), &Value::Null);
    assert_eq!(s["spec"]["replicas"], 9, "{s}");
    assert_eq!(stored_v1(&api)["spec"], json!({"size": 1, "other": 9}));
}

#[test]
fn a_retried_scale_write_after_the_scale_subresource_went_is_not_found() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let both = ["phase"];
    let (code, b) = req(&api, Method::Post, CRDS, &two_versions(&both, &both));
    assert_eq!(code, 201, "{b}");
    create_with_status(&api, &json!({"phase": "Pending"}));
    let stale = stale_ref(&api, "v1beta1");
    let (upd, meta) = prepared_status(&api, BETA, |o| o["spec"]["size"] = json!(9));
    let status_only = json!({"status": {}});
    put_crd_like(
        &api,
        &crd(&[
            sub_version("v1beta1", false, &both, &status_only),
            sub_version("v1", true, &both, &status_only),
        ]),
    );
    let err =
        block_on(api.cr_update(&stale, "default", "w", upd, meta, "scale", INTERNAL)).unwrap_err();
    assert_eq!(err.code(), 404, "{}", err.message());
    assert_eq!(stored_v1(&api)["spec"], json!({"size": 1, "other": 1}));
}

// ---------------------------------------------------------------------------
// R8 review P1-1: the live defaulting pass of a retried `/status` write
// correlates list items by position, so a default filling a list-map key
// never drops the item's storage-only members
// ---------------------------------------------------------------------------

/// `status.conds` as a `map` list showing `name` / `type` / `reason`
/// (`v1beta1`) keyed by the required `name` — or, with `type_default`,
/// by `name` + `type` (defaulted to `type_default`) — and as an atomic
/// list that also declares the storage-only `extra` (`v1`, storage).
fn conds_crd(type_default: Option<&str>) -> Value {
    let mut items = json!({"type": "object", "required": ["name"], "properties": {
        "name": {"type": "string"}, "type": {"type": "string"}, "reason": {"type": "string"}
    }});
    let mut keys = json!(["name"]);
    if let Some(d) = type_default {
        items["properties"]["type"]["default"] = json!(d);
        keys = json!(["name", "type"]);
    }
    let map_list = json!({
        "type": "array",
        "x-kubernetes-list-type": "map",
        "x-kubernetes-list-map-keys": keys,
        "items": items
    });
    let atomic = json!({
        "type": "array",
        "items": {"type": "object", "properties": {
            "name": {"type": "string"}, "type": {"type": "string"},
            "reason": {"type": "string"}, "extra": {"type": "string"}
        }}
    });
    let version = |name: &str, storage: bool, conds: &Value| {
        json!({
            "name": name, "served": true, "storage": storage,
            "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                "spec": {"type": "object", "properties": {"size": {"type": "integer"}}},
                "status": {"type": "object", "properties": {"conds": conds}}
            }}},
            "subresources": {"status": {}}
        })
    };
    crd(&[
        version("v1beta1", false, &map_list),
        version("v1", true, &atomic),
    ])
}

#[test]
fn a_retried_status_write_keeps_storage_only_members_of_list_items_whose_key_is_defaulted() {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let (code, b) = req(&api, Method::Post, CRDS, &conds_crd(None));
    assert_eq!(code, 201, "{b}");
    // The stored item has no `type` and a storage-only `extra`.
    create_with_status(
        &api,
        &json!({"conds": [{"name": "a", "reason": "r", "extra": "x"}]}),
    );
    let stale = stale_ref(&api, "v1beta1");
    let (upd, meta) = prepared_status(&api, BETA, |o| {
        let shown = json!({"conds": [{"name": "a", "reason": "r"}]});
        assert_eq!(o["status"], shown, "{o}");
        o["status"]["conds"][0]["reason"] = json!("r2");
    });
    // Concurrently `v1beta1` adds the list-map key `type`, defaulted: the
    // merged item lacks it until the live defaulting pass fills it in.
    put_crd_like(&api, &conds_crd(Some("Ready")));
    let out =
        block_on(api.cr_update(&stale, "default", "w", upd, meta, "status", INTERNAL)).unwrap();
    assert_eq!(
        out["status"]["conds"],
        json!([{"name": "a", "type": "Ready", "reason": "r2"}]),
        "{out}"
    );
    let stored = stored_v1(&api);
    assert_eq!(
        stored["status"]["conds"],
        json!([{"name": "a", "type": "Ready", "reason": "r2", "extra": "x"}]),
        "the defaulted key AND the storage-only sibling are persisted: {stored}"
    );
}

#[test]
fn r2_p2_crd_binding_recovery_polls_wait_fresh_deadline() {
    use std::time::{Duration, Instant};

    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    assert_eq!(
        req(&api, Method::Post, CRDS, &crd(&[version("v1", true)])).0,
        201
    );

    // 1. Stalled binding read (5s recovery window) must NOT extend WaitFresh's
    // 3s freshness deadline: the 504 ResourceVersionTooLarge ERROR arrives at ~3s.
    let target = api.store.current_revision().get() + 1000;
    let params = WatchParams {
        resource_version: target.to_string(),
        send_initial_events: Some(true),
        allow_bookmarks: true,
        ..WatchParams::default()
    };
    let mut w = api
        .cr_watch(
            stale_ref(&api, "v1"),
            "default",
            &params,
            WatchTarget::Object,
        )
        .unwrap();
    let stall: super::watch::ReadKey = std::sync::Arc::new(|_| Box::pin(core::future::pending()));
    w.force_recovery(stall, super::watch::RecoveryPolicy::DEFAULT);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let started = Instant::now();
    let out = next_out(&rt, &mut w, Duration::from_millis(4200))
        .expect("WaitFresh 504 must fire before 5s recovery deadline");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(2500) && elapsed < Duration::from_millis(4200),
        "expected ~3s WaitFresh expiry, got {elapsed:?}"
    );
    assert_eq!(out.event, rk_wire::EventType::Error);
    let st: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(st["code"], 504, "expected 504 not 503 recovery error: {st}");
    assert_eq!(
        st["details"]["causes"][0]["reason"],
        "ResourceVersionTooLarge"
    );

    // 2. If the store catches up to target WHILE binding recovery is pending,
    // CR events must remain withheld until recovery confirms the CRD binding.
    let target2 = api.store.current_revision().get() + 1;
    let params2 = WatchParams {
        resource_version: target2.to_string(),
        send_initial_events: Some(true),
        allow_bookmarks: true,
        ..WatchParams::default()
    };
    let mut w2 = api
        .cr_watch(
            stale_ref(&api, "v1"),
            "default",
            &params2,
            WatchTarget::Object,
        )
        .unwrap();
    let stall2: super::watch::ReadKey = std::sync::Arc::new(|_| Box::pin(core::future::pending()));
    w2.force_recovery(stall2, super::watch::RecoveryPolicy::DEFAULT);
    assert_eq!(
        req(&api, Method::Post, ITEMS, &widget("example.com/v1", "held")).0,
        201
    );
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(
        matches!(w2.poll_out(&mut cx), core::task::Poll::Pending),
        "CR events must stay withheld while binding recovery is pending"
    );
}

#[test]
fn cr_watch_progress_bookmark_at_advances_idle_and_respects_invariants() {
    use crate::pipeline::rv_string;

    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    assert_eq!(
        req(&api, Method::Post, CRDS, &crd(&[version("v1", true)])).0,
        201
    );
    let (code, created) = req(&api, Method::Post, ITEMS, &widget("example.com/v1", "w1"));
    assert_eq!(code, 201);
    let start_rv = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Idle CRD watch advances bookmark to store watch_progress_revision.
    let mut w = api
        .cr_watch(
            stale_ref(&api, "v1"),
            "default",
            &WatchParams {
                resource_version: start_rv.clone(),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
            WatchTarget::Object,
        )
        .unwrap();
    assert_eq!(
        req(
            &api,
            Method::Post,
            "/apis/example.com/v1/namespaces/other/widgets",
            &json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "other-1", "namespace": "other"},
                "spec": {"size": 1}
            }),
        )
        .0,
        201
    );
    let p1 = api.store.watch_progress_revision();
    assert!(p1.get() > start_rv.parse::<u64>().unwrap());
    assert_eq!(w.progress_bookmark().unwrap().resource_version, start_rv);
    let b1 = w.progress_bookmark_at(p1).unwrap();
    assert_eq!(b1.event, rk_wire::EventType::Bookmark);
    assert_eq!(b1.resource_version, rv_string(p1));

    // 2. Queued CR event is delivered BEFORE any bookmark advertising p2.
    assert_eq!(
        req(&api, Method::Post, ITEMS, &widget("example.com/v1", "w2")).0,
        201
    );
    let p2 = api.store.watch_progress_revision();
    let ev = w.progress_bookmark_at(p2).unwrap();
    assert_eq!(ev.event, rk_wire::EventType::Added);
    assert_eq!(ev.resource_version, rv_string(p2));
    let b2 = w.progress_bookmark_at(p2).unwrap();
    assert_eq!(b2.event, rk_wire::EventType::Bookmark);
    assert_eq!(b2.resource_version, rv_string(p2));

    // 3. While CRD binding recovery is active, progress_bookmark_at MUST NOT
    //    advance last_rev past an undelivered CR event queued in the cursor.
    let stall: super::watch::ReadKey = std::sync::Arc::new(|_| Box::pin(core::future::pending()));
    w.force_recovery(stall, super::watch::RecoveryPolicy::DEFAULT);
    assert_eq!(
        req(&api, Method::Post, ITEMS, &widget("example.com/v1", "w3")).0,
        201
    );
    let p3 = api.store.watch_progress_revision();
    let held_bm = w.progress_bookmark_at(p3).unwrap();
    assert_eq!(held_bm.event, rk_wire::EventType::Bookmark);
    assert_eq!(
        held_bm.resource_version,
        rv_string(p2),
        "must not advance bookmark while binding recovery withholds cursor drain"
    );

    // 4. allowWatchBookmarks=false never emits a bookmark or drops a queued CR event.
    let mut no_bm = api
        .cr_watch(
            stale_ref(&api, "v1"),
            "default",
            &WatchParams {
                resource_version: rv_string(api.store.current_revision()),
                allow_bookmarks: false,
                ..WatchParams::default()
            },
            WatchTarget::Object,
        )
        .unwrap();
    assert_eq!(
        req(&api, Method::Post, ITEMS, &widget("example.com/v1", "w4")).0,
        201
    );
    let p4 = api.store.watch_progress_revision();
    assert!(no_bm.progress_bookmark_at(p4).is_none());
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(got)) = no_bm.poll_out(&mut cx) else {
        panic!("queued CR event must remain intact when allowWatchBookmarks=false");
    };
    assert_eq!(got.event, rk_wire::EventType::Added);
    assert_eq!(got.resource_version, rv_string(p4));
}

#[test]
fn cr_watch_progress_bookmark_at_waits_for_snapshot_and_stops_when_closed() {
    use crate::pipeline::rv_string;

    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    assert_eq!(
        req(
            &api,
            Method::Post,
            CRDS,
            &crd(&[version("v1", true), version("v2", false)])
        )
        .0,
        201
    );
    assert_eq!(
        req(&api, Method::Post, ITEMS, &widget("example.com/v1", "w1")).0,
        201
    );

    // 1. sendInitialEvents=true while initial snapshot is pending: must not
    //    advance last_rev, emit a premature bookmark, or consume a snapshot item.
    let mut wl = api
        .cr_watch(
            stale_ref(&api, "v1"),
            "default",
            &WatchParams {
                send_initial_events: Some(true),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
            WatchTarget::Object,
        )
        .unwrap();
    assert_eq!(
        req(
            &api,
            Method::Post,
            "/apis/example.com/v1/namespaces/other/widgets",
            &json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "other-1", "namespace": "other"},
                "spec": {"size": 1}
            }),
        )
        .0,
        201
    );
    let p_ahead = api.store.watch_progress_revision();
    assert!(!wl.initial_events_done());
    assert!(wl.progress_bookmark_at(p_ahead).is_none());

    let mut cx = Context::from_waker(Waker::noop());
    let mut saw_added = 0usize;
    let mut end_rv = String::new();
    while let Poll::Ready(Some(ev)) = wl.poll_out(&mut cx) {
        if ev.initial_events_end {
            end_rv = ev.resource_version;
        } else if ev.event == rk_wire::EventType::Added {
            saw_added += 1;
        }
    }
    assert_eq!(saw_added, 1);
    assert!(!end_rv.is_empty());
    assert!(wl.initial_events_done());
    assert_eq!(wl.progress_bookmark().unwrap().resource_version, end_rv);
    let b = wl.progress_bookmark_at(p_ahead).unwrap();
    assert_eq!(b.event, rk_wire::EventType::Bookmark);
    assert_eq!(b.resource_version, rv_string(p_ahead));

    // 2. Terminated watch (CRD version withdrawn -> EOF): must not emit a bookmark.
    let future_p = rk_store_api::Revision(p_ahead.get() + 10);
    let mut wl_closed = api
        .cr_watch(
            stale_ref(&api, "v1"),
            "default",
            &WatchParams {
                resource_version: rv_string(api.store.current_revision()),
                allow_bookmarks: true,
                ..WatchParams::default()
            },
            WatchTarget::Object,
        )
        .unwrap();
    let mut cur = stored_crd(&api);
    for v in cur.spec.versions.as_mut().unwrap() {
        if v.name == "v1" {
            v.served = false;
        }
    }
    write_crd_unobserved(&api, cur);
    assert!(matches!(wl.poll_out(&mut cx), Poll::Ready(None)));
    assert!(wl.progress_bookmark_at(future_p).is_none());
    assert!(wl.progress_bookmark().is_none());

    // 3. Closed cursor (`close_watches`): must not advance or emit a bookmark.
    assert!(api.store.close_watches() >= 1);
    assert!(wl_closed.progress_bookmark_at(future_p).is_none());
    assert!(wl_closed.progress_bookmark().is_none());
}

/// F-320 audit2 R4-1(b): a compiled CRD is reused for a newer revision only
/// when the stored `spec` bytes are the ones it was compiled from, even when
/// uid, generation and names did not move.
#[test]
fn f320_r4_refresh_reuses_a_compilation_only_for_the_same_spec_bytes() {
    let at = |default: &str, rv: &str| -> CustomResourceDefinition {
        let mut v = version("v1", true);
        v["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["size"]["default"] =
            json!("__D__");
        let mut c = crd(&[v]);
        c["metadata"]["uid"] = json!("f320-r4");
        c["metadata"]["generation"] = json!(1);
        c["metadata"]["resourceVersion"] = json!(rv);
        let text = c.to_string().replace(r#""__D__""#, default);
        let mut w = Vec::new();
        rk_wire::decode_json(text.as_bytes(), &rk_wire::DecodeOptions::default(), &mut w).unwrap()
    };
    let first = at("9223372036854775808", "10");
    let compiled = rk_crd::compile_crd(&first).unwrap();
    assert!(compiled.input_digest.is_some());
    // Same spec bytes at a newer revision (a status write): reused.
    let status_only = super::refresh_compiled(&compiled, &at("9223372036854775808", "11"), &[])
        .expect("same spec bytes are reused");
    assert_eq!(status_only.mod_rev, 11);
    // Insignificant whitespace decodes to the same spec bytes: reused.
    assert!(super::refresh_compiled(&compiled, &at(" 9223372036854775808", "12"), &[]).is_some());
    // Other spec bytes at the same generation: recompiled.
    for other in [
        "9223372036854775809",
        "9223372036854775808.0",
        "9223372036854775808e0",
    ] {
        assert!(
            super::refresh_compiled(&compiled, &at(other, "12"), &[]).is_none(),
            "{other} must be recompiled"
        );
    }
    // The two spellings upstream decodes alike compile to the same default.
    let a = rk_crd::compile_crd(&first).unwrap();
    let b = rk_crd::compile_crd(&at("9223372036854775809", "12")).unwrap();
    let default_of = |c: &rk_crd::CompiledCrd| {
        let v = c.version("v1").unwrap();
        let mut doc = rk_dyndoc::DynDoc::parse(br#"{"spec":{}}"#).unwrap();
        v.schema.apply_defaults(&mut doc).unwrap();
        let mut out = Vec::new();
        doc.encode_canonical(&mut out);
        String::from_utf8(out).unwrap()
    };
    assert_eq!(default_of(&a), default_of(&b));
    assert!(
        default_of(&a).contains("9223372036854776000"),
        "{}",
        default_of(&a)
    );
}

/// F-320 audit2 R5-5: a refusal report names each field and a fixed reason,
/// never the bad value or the detail (here an uncompilable CEL rule holding
/// a sentinel), and is bounded.
#[test]
fn f320_r6_refusal_diagnostic_is_bounded_and_value_free() {
    use rk_api_meta::validation::{BadValue, ErrorList, FieldError, FieldErrorType, FieldPath};
    let sentinel = "rk-sentinel-5f3c9";
    let mut errs = ErrorList::new();
    errs.push(FieldError::new(
        FieldErrorType::Invalid,
        &FieldPath::new("spec.versions[0].schema.openAPIV3Schema.properties.spec.x-kubernetes-validations[0].rule"),
        BadValue::Str(format!("self.x == '{sentinel}' &&")),
        format!("compilation failed: ERROR: <input>:1:22: Syntax error | self.x == '{sentinel}' &&"),
    ));
    errs.push(FieldError::new(
        FieldErrorType::Invalid,
        &FieldPath::new(
            "spec.versions[0].schema.openAPIV3Schema.properties.spec.properties.p.allOf[0]",
        ),
        BadValue::Omitted,
        format!("structural schema violation: the int-or-string allOf[0] pair wrapper {sentinel}"),
    ));
    for i in 0..7 {
        errs.push(FieldError::new(
            FieldErrorType::Forbidden,
            &FieldPath::new(&format!("spec.f{i}")),
            BadValue::Str(sentinel.to_owned()),
            sentinel,
        ));
    }
    let d = super::bounded_diagnostic(&errs, &["v1"]);
    assert!(!d.contains(sentinel), "{d}");
    assert!(
        d.starts_with(
            "spec.versions[0](v1).schema.openAPIV3Schema.properties.spec.x-kubernetes-validations[0].rule: \
             Invalid value; spec.versions[0](v1).schema.openAPIV3Schema.properties.spec.properties.p.allOf[0]: \
             Invalid value (structural schema violation); spec.f0: Forbidden"
        ),
        "{d}"
    );
    assert!(d.ends_with("; and 4 more"), "{d}");
}

/// F-320 audit2 R6-7: a refusal report names the version beside its index
/// (bounded, label characters only), and a long field path keeps its final
/// segment, cut on UTF-8 boundaries.
#[test]
fn f320_r7_refusal_diagnostic_names_versions_and_keeps_the_last_segment() {
    use rk_api_meta::validation::{BadValue, ErrorList, FieldError, FieldErrorType, FieldPath};
    let mut errs = ErrorList::new();
    for i in 0..2 {
        errs.push(FieldError::new(
            FieldErrorType::TypeInvalid,
            &FieldPath::new(&format!(
                "spec.versions[{i}].schema.openAPIV3Schema.properties[spec].properties[p].default"
            )),
            BadValue::Str("integer".to_owned()),
            "must be of type string",
        ));
    }
    let deep = format!(
        "spec.versions[1].schema.openAPIV3Schema{}.properties[ünïcödé].default",
        ".properties[é]".repeat(40)
    );
    errs.push(FieldError::new(
        FieldErrorType::Invalid,
        &FieldPath::new(&deep),
        BadValue::Omitted,
        "x",
    ));
    let d = super::bounded_diagnostic(&errs, &["v1", "v1beta1"]);
    let parts: Vec<&str> = d.split("; ").collect();
    assert_eq!(parts.len(), 3, "{d}");
    assert_eq!(
        parts.first().copied(),
        Some(
            "spec.versions[0](v1).schema.openAPIV3Schema.properties[spec].properties[p].default: \
             Invalid value"
        ),
        "{d}"
    );
    assert_eq!(
        parts.get(1).copied(),
        Some(
            "spec.versions[1](v1beta1).schema.openAPIV3Schema.properties[spec].properties[p].default: \
             Invalid value"
        ),
        "{d}"
    );
    let third = parts.get(2).copied().unwrap_or_default();
    assert!(
        third.starts_with("spec.versions[1](v1beta1).schema.openAPIV3Schema.properties[é]"),
        "{d}"
    );
    assert!(third.ends_with("....default: Invalid value"), "{d}");
    assert!(
        third.len() <= 256 + "(v1beta1)".len() + ": Invalid value".len(),
        "{d}"
    );
    // A stored version name is bounded to 63 bytes of label characters.
    let weird = format!("v1 \u{1b}[31m{}", "x".repeat(80));
    let mut one = ErrorList::new();
    one.push(FieldError::new(
        FieldErrorType::Invalid,
        &FieldPath::new("spec.versions[0].schema"),
        BadValue::Omitted,
        "x",
    ));
    let d = super::bounded_diagnostic(&one, &[weird.as_str()]);
    assert_eq!(
        d,
        format!(
            "spec.versions[0](v1???31m{}...).schema: Invalid value",
            "x".repeat(55)
        )
    );
}

/// Hold the route across a change to the admission schema, without
/// relying on a timer or a race with a background reconciliation.
fn retry_map_write(op: &str) {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let mut v = version("v1", true);
    v["subresources"] = json!({"status":{}});
    let props = &mut v["schema"]["openAPIV3Schema"]["properties"];
    for field in ["spec", "status"] {
        props[field] = json!({"type":"object","properties":{"m":{
            "type":"object","x-kubernetes-preserve-unknown-fields":true
        }}});
    }
    let (code, out) = req(&api, Method::Post, CRDS, &crd(&[v]));
    assert_eq!(code, 201, "{out}");
    let mut obj = widget("example.com/v1", "race");
    obj["spec"] = json!({"m":{"keep":{"count":7},"edit":{"count":1}}});
    let path = format!("{ITEMS}/race");
    if op != "create" {
        let (code, created) = req(&api, Method::Post, ITEMS, &obj);
        assert_eq!(code, 201, "{created}");
        obj = created;
        if op == "status" {
            obj["status"] = obj["spec"].clone();
            let (code, written) = req(&api, Method::Put, &format!("{path}/status"), &obj);
            assert_eq!(code, 200, "{written}");
            obj = written;
        }
    }
    let stale = stale_ref(&api, "v1");
    let (_, mut live) = req(&api, Method::Get, CRD, &Value::Null);
    let props = &mut live["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"];
    for field in ["spec", "status"] {
        props[field]["properties"]["m"] = json!({"type":"object","additionalProperties":true});
    }
    let (code, out) = req(&api, Method::Put, CRD, &live);
    assert_eq!(code, 200, "{out}");
    let field = if op == "status" { "status" } else { "spec" };
    obj[field]["m"]["edit"]["count"] = json!(8);
    obj[field]["m"]["new"] = json!({"count":9});
    let meta = stored_meta(&obj).unwrap();
    let (out, want) = if op == "create" {
        let mut fresh = obj.clone();
        fresh["metadata"]["name"] = json!("fresh");
        let (code, baseline) = req(&api, Method::Post, ITEMS, &fresh);
        assert_eq!(code, 201, "{baseline}");
        assert_eq!(baseline["spec"]["m"], json!({"keep":{},"edit":{},"new":{}}));
        (
            block_on(api.cr_create(&stale, "default", obj, meta, INTERNAL)).unwrap(),
            baseline["spec"]["m"].clone(),
        )
    } else {
        let sub = if op == "status" { "status" } else { "" };
        (
            block_on(api.cr_update(&stale, "default", "race", obj, meta, sub, INTERNAL)).unwrap(),
            json!({"keep":{"count":7},"edit":{},"new":{}}),
        )
    };
    let key = format!("{}default/race", stale.crd.prefix());
    let entry = block_on(api.store.get(key.as_bytes(), None))
        .unwrap()
        .0
        .unwrap();
    let stored: Value = serde_json::from_slice(&entry.value).unwrap();
    let (code, got) = req(&api, Method::Get, &path, &Value::Null);
    assert_eq!(code, 200, "{got}");
    for v in [out, stored, got] {
        assert_eq!(v[field]["m"], want, "stale {op} wrote new map data: {v}");
        if op == "status" {
            assert_eq!(
                v["spec"]["m"],
                json!({"keep":{"count":7},"edit":{"count":1}})
            );
        }
    }
}

#[test]
fn f320_r8_2_retry_create_prunes_new_members() {
    retry_map_write("create");
}

#[test]
fn f320_r8_2_retry_update_keeps_only_unchanged_members() {
    retry_map_write("update");
}

#[test]
fn f320_r8_2_retry_status_preserves_spec_and_unchanged_members() {
    retry_map_write("status");
}

fn patch_req(
    api: &ApiPipeline<MvccCacher>,
    target: &str,
    content_type: &str,
    body: &Value,
) -> (u16, Value, Vec<String>) {
    let id = Identity::new("system:admin").with_group("system:masters");
    let raw = serde_json::to_vec(body).unwrap_or_default();
    let reply = block_on(api.handle(&RestRequest {
        method: Method::Patch,
        target,
        accept: "application/json",
        content_type,
        body: &raw,
        identity: &id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    match reply {
        RestReply::Response(r) => (
            r.code,
            serde_json::from_slice(&r.body).unwrap_or_default(),
            r.warnings,
        ),
        _ => (0, Value::Null, Vec::new()),
    }
}

fn seed_mixed_status_api() -> (ApiPipeline<MvccCacher>, String) {
    let api = ApiPipeline::new(MvccCacher::new()).with_crds();
    let map_bool = json!({"type":"object","additionalProperties":true});
    let map_preserve = json!({"type":"object","x-kubernetes-preserve-unknown-fields":true});
    let mut v1 = version("v1", true);
    v1["subresources"] = json!({"status":{}});
    v1["schema"]["openAPIV3Schema"]["properties"] = json!({
        "spec": {"type":"object","properties":{"m": map_bool, "s": {"type":"string"}}},
        "status": {"type":"object","properties":{"ready":{"type":"boolean"},"m": map_bool}}
    });
    let mut beta = v1.clone();
    beta["name"] = json!("v1beta1");
    beta["storage"] = json!(false);
    beta["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["m"] = map_preserve;
    let (code, out) = req(&api, Method::Post, CRDS, &crd(&[v1, beta]));
    assert_eq!(code, 201, "{out}");
    let mut obj = widget("example.com/v1", "a");
    obj["spec"] = json!({"m":{"k":{}},"s":"x"});
    let (code, out) = req(&api, Method::Post, ITEMS, &obj);
    assert_eq!(code, 201, "{out}");
    let key = format!("{}default/a", stale_ref(&api, "v1").crd.prefix());
    let entry = block_on(api.store.get(key.as_bytes(), None))
        .unwrap()
        .0
        .unwrap();
    let now = String::from_utf8(entry.value.to_vec()).unwrap();
    let rc16 = now.replacen(r#""k":{}"#, r#""k":{"count":7}"#, 1);
    assert_ne!(rc16, now, "{now}");
    let rc16 = format!(
        r#"{},"status":{{"m":{{"k":{{"count":7}}}}}}}}"#,
        rc16.strip_suffix('}').unwrap()
    );
    block_on(api.store.txn(rk_store_api::TxnRequest::put(
        key.clone(),
        rc16.into_bytes(),
    )))
    .unwrap();
    (api, key)
}

fn mixed_status_patch_body(
    ver: &str,
    edit_existing: bool,
    json_patch: bool,
) -> (&'static str, Value) {
    let av = format!("example.com/{ver}");
    if json_patch {
        let mut ops = vec![
            json!({"op":"replace","path":"/apiVersion","value":av}),
            json!({"op":"add","path":"/status/ready","value":true}),
        ];
        if edit_existing {
            ops.push(json!({"op":"replace","path":"/status/m/k/count","value":8}));
        } else {
            ops.push(json!({"op":"add","path":"/status/m/n","value":{"extra":9}}));
        }
        ("application/json-patch+json", Value::Array(ops))
    } else {
        let m = if edit_existing {
            json!({"k":{"count":8}})
        } else {
            json!({"n":{"extra":9}})
        };
        (
            "application/merge-patch+json",
            json!({"apiVersion": av, "status": {"ready": true, "m": m}}),
        )
    }
}

fn assert_mixed_status_case(edit_existing: bool, json_patch: bool) {
    let want_status_m = if edit_existing {
        json!({"k": {}})
    } else {
        json!({"k": {"count": 7}, "n": {}})
    };
    let expected_warn = if edit_existing {
        "status.m.k.count"
    } else {
        "status.m.n.extra"
    };
    let target = format!("{ITEMS}/a/status?fieldValidation=Warn");

    // 1. Direct v1 submission (Warn mode).
    let (api_v1, key_v1) = seed_mixed_status_api();
    let (mime, body_v1) = mixed_status_patch_body("v1", edit_existing, json_patch);
    let (code, resp_v1, warn_v1) = patch_req(&api_v1, &target, mime, &body_v1);
    assert_eq!(code, 200, "{resp_v1}");
    assert!(
        warn_v1.iter().any(|w| w.contains(expected_warn)),
        "direct v1 should warn on {expected_warn}: {warn_v1:?}"
    );

    // 2. Alternate-version (v1beta1) submission on the v1 URL (first attempt, no webhook/retry).
    let (api_beta, key_beta) = seed_mixed_status_api();
    let (mime, body_beta) = mixed_status_patch_body("v1beta1", edit_existing, json_patch);
    let (code, resp_beta, warn_beta) = patch_req(&api_beta, &target, mime, &body_beta);
    assert_eq!(code, 200, "{resp_beta}");
    assert!(
        !warn_beta.iter().any(|w| w.contains(expected_warn)),
        "v1beta1 decode diagnostics must stay tied to submitted version: {warn_beta:?}"
    );

    // 3. Forced CRD refresh (no-op CRD revision bump with unchanged v1 schema) on stale ref.
    let (api_retry, key_retry) = seed_mixed_status_api();
    let stale = stale_ref(&api_retry, "v1");
    let (_, mut live_crd) = req(&api_retry, Method::Get, CRD, &Value::Null);
    live_crd["metadata"]["annotations"] = json!({"bump": "1"});
    let (code, out) = req(&api_retry, Method::Put, CRD, &live_crd);
    assert_eq!(code, 200, "{out}");
    let (_, mut cand) = req(&api_retry, Method::Get, &format!("{ITEMS}/a"), &Value::Null);
    cand["status"]["ready"] = json!(true);
    if edit_existing {
        cand["status"]["m"]["k"]["count"] = json!(8);
    } else {
        cand["status"]["m"]["n"] = json!({"extra": 9});
    }
    let meta = stored_meta(&cand).unwrap();
    let resp_retry =
        block_on(api_retry.cr_update(&stale, "default", "a", cand, meta, "status", INTERNAL))
            .unwrap();

    for (label, api, key, resp) in [
        ("direct v1", &api_v1, &key_v1, &resp_v1),
        ("v1beta1 first-attempt", &api_beta, &key_beta, &resp_beta),
        ("forced CRD retry", &api_retry, &key_retry, &resp_retry),
    ] {
        let entry = block_on(api.store.get(key.as_bytes(), None))
            .unwrap()
            .0
            .unwrap();
        let stored: Value = serde_json::from_slice(&entry.value).unwrap();
        let (code, got) = req(api, Method::Get, &format!("{ITEMS}/a"), &Value::Null);
        assert_eq!(code, 200, "{label}: {got}");
        for (stage, v) in [("resp", resp), ("stored", &stored), ("get", &got)] {
            assert_eq!(
                v["status"]["ready"], true,
                "{label}/{stage} (edit={edit_existing}, json_patch={json_patch}): {v}"
            );
            assert_eq!(
                v["spec"]["m"]["k"]["count"], 7,
                "{label}/{stage} lost spec count: {v}"
            );
            assert_eq!(
                v["status"]["m"], want_status_m,
                "{label}/{stage} (edit={edit_existing}, json_patch={json_patch}): {v}"
            );
        }
    }
}

/// F-320-A2-R9-1: when `v1beta1`'s `status.m` preserves unknown fields and
/// `v1`'s `status.m` uses `additionalProperties: true`, a `/status` PATCH
/// submitted to the `v1` URL with `apiVersion: example.com/v1beta1` must
/// prune new or edited map children on the first attempt just like a direct
/// `v1` write and a forced CRD refresh retry, while keeping unchanged rc16
/// map payloads and keeping decode diagnostics tied to the submitted version.
#[test]
fn f320_r9_1_mixed_schema_status_patch_matches_direct_v1_and_crd_retry() {
    for (edit_existing, json_patch) in [(false, false), (false, true), (true, false), (true, true)]
    {
        assert_mixed_status_case(edit_existing, json_patch);
    }
}
