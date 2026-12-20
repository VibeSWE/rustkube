//! Regression tests for the `rk-crd` R1 review findings (one section per
//! finding; the stale-snapshot create races live in
//! `src/crd/tests.rs`, the CEL / selectable-field / naming kernels in
//! `rk-crd`'s unit tests).

use core::future::Future;
use core::task::{Context, Poll, Waker};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rk_admission::{AdmissionAttributes, AdmissionError, AdmissionObject, AdmissionOperation};
use rk_api_meta::{GroupResource, PartialObjectMetadata, PartialObjectMetadataList};
use rk_apiserver::aggregated::AGGREGATED_JSON;
use rk_apiserver::rest::{RestReply, RestResponse, WatchResponse};
use rk_apiserver::{AdmissionPlugin, ApiPipeline, Authorizer, AuthzAttributes, Decision, registry};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::{DecodeOptions, Method, WireFormat};
use serde_json::{Value, json};

use crate::common::{call, call_as, call_raw, drain, json_of};
use crate::crd::{CRD, CRDS, WIDGETS, api, condition, crd, create_crd, get_json, widget};
use crate::r4::FaultStore;

const APPLY: &str = "application/apply-patch+yaml";
const JSON: &str = "application/json";
const BETA: &str = "/apis/example.com/v1beta1/namespaces/default/widgets";

fn post_crd<S: KvStore>(api: &ApiPipeline<S>, c: &Value) -> (u16, Value)
where
    S::Watch: 'static,
{
    json_of(call(api, Method::Post, CRDS, c))
}

fn v1_spec_props(c: &mut Value) -> &mut Value {
    &mut c["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
}

fn apply_as<S: KvStore>(
    api: &ApiPipeline<S>,
    id: &Identity,
    target: &str,
    body: &Value,
) -> (u16, Value)
where
    S::Watch: 'static,
{
    let raw = serde_json::to_vec(body).unwrap();
    json_of(call_as(api, id, Method::Patch, target, &raw, APPLY))
}

fn apply<S: KvStore>(api: &ApiPipeline<S>, target: &str, body: &Value) -> (u16, Value)
where
    S::Watch: 'static,
{
    let raw = serde_json::to_vec(body).unwrap();
    json_of(call_raw(api, Method::Patch, target, &raw, APPLY, JSON))
}

/// Every event available now, and whether the stream ended.
fn poll_watch(w: &mut WatchResponse) -> (Vec<Value>, bool) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = Vec::new();
    loop {
        match w.stream.poll_out(&mut cx) {
            Poll::Ready(Some(ev)) => out.push(serde_json::from_slice(&ev.body).unwrap()),
            Poll::Ready(None) => return (out, true),
            Poll::Pending => return (out, false),
        }
    }
}

fn watch<S: KvStore>(api: &ApiPipeline<S>, target: &str, accept: &str) -> WatchResponse
where
    S::Watch: 'static,
{
    match call_raw(api, Method::Get, target, &[], "", accept) {
        RestReply::Watch(w) => w,
        other => panic!("not a watch: {:?}", json_of(other)),
    }
}

// ---------------------------------------------------------------------------
// P0-1: server-side apply that creates needs `create`
// ---------------------------------------------------------------------------

/// Everything is allowed, except `create` for `patcher`.
struct NoCreateForPatcher;

impl Authorizer for NoCreateForPatcher {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.identity.username == "patcher" && a.verb == "create" {
            Decision::Deny(String::new())
        } else {
            Decision::Allow
        }
    }
}

#[test]
fn apply_create_of_a_custom_resource_requires_create_permission() {
    let api = api().with_authorizer(NoCreateForPatcher);
    create_crd(&api);
    let patcher = Identity::new("patcher");
    let w = widget("w", 2);
    for dry in ["", "&dryRun=All"] {
        let (code, b) = apply_as(
            &api,
            &patcher,
            &format!("{WIDGETS}/w?fieldManager=p{dry}"),
            &w,
        );
        assert_eq!(code, 403, "dry={dry:?} {b}");
        assert_eq!(b["reason"], "Forbidden", "{b}");
    }
    assert_eq!(get_json(&api, &format!("{WIDGETS}/w"), JSON).0, 404);
    let creator = Identity::new("creator");
    let (code, b) = apply_as(
        &api,
        &creator,
        &format!("{WIDGETS}/w?fieldManager=c&dryRun=All"),
        &w,
    );
    assert_eq!(code, 201, "{b}");
    assert_eq!(get_json(&api, &format!("{WIDGETS}/w"), JSON).0, 404);
    let (code, b) = apply_as(&api, &creator, &format!("{WIDGETS}/w?fieldManager=c"), &w);
    assert_eq!(code, 201, "{b}");
    // `patch` suffices once the object exists.
    let mut w2 = widget("w", 2);
    w2["spec"]["color"] = json!("green");
    let (code, b) = apply_as(
        &api,
        &patcher,
        &format!("{WIDGETS}/w?fieldManager=p&force=true"),
        &w2,
    );
    assert_eq!(code, 200, "{b}");
    assert_eq!(b["spec"]["color"], "green");
}

/// P1-4: CR server-side apply's secondary `create` check forwards `api_version`
/// (`patch.go:214-225`), so version-sensitive policies allow the create.
#[test]
fn apply_create_of_a_custom_resource_forwards_api_version() {
    struct VersionedCreateAuthz;
    impl Authorizer for VersionedCreateAuthz {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.identity.username == "creator" && a.resource == "widgets" && a.verb == "create" {
                return if a.api_version == "v1" {
                    Decision::Allow
                } else {
                    Decision::Deny(format!("expected apiVersion=v1, got {:?}", a.api_version))
                };
            }
            Decision::Allow
        }
    }
    let api = api().with_authorizer(VersionedCreateAuthz);
    create_crd(&api);
    let creator = Identity::new("creator");
    let w = widget("w-ver", 1);
    let (code, b) = apply_as(
        &api,
        &creator,
        &format!("{WIDGETS}/w-ver?fieldManager=c"),
        &w,
    );
    assert_eq!(
        code, 201,
        "CR SSA secondary create check must forward apiVersion: {b}"
    );
}

// ---------------------------------------------------------------------------
// P0-2: admission of every custom resource write
// ---------------------------------------------------------------------------

#[derive(Default)]
struct WidgetAdmission {
    seen: Mutex<Vec<String>>,
}

impl WidgetAdmission {
    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl AdmissionPlugin for WidgetAdmission {
    fn admit(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        if attrs.gvr.resource != "widgets" {
            return Ok(());
        }
        self.seen.lock().unwrap().push(format!(
            "admit:{:?}:{}:{}:{}:{}:{}",
            attrs.operation,
            attrs.subresource_str(),
            attrs.dry_run,
            old.is_some(),
            attrs.identity.username,
            attrs.gvr.version,
        ));
        if attrs.operation != AdmissionOperation::Create {
            return Ok(());
        }
        let c = obj.as_custom_mut().expect("a custom resource");
        assert_eq!(c.kind, "Widget");
        let mut v: Value = serde_json::from_str(&c.content_json).unwrap();
        v["spec"]["color"] = json!("green");
        v["spec"]["bogus"] = json!(1);
        c.content_json = v.to_string();
        c.metadata
            .labels
            .get_or_insert_with(Default::default)
            .insert("admitted".to_owned(), "yes".to_owned());
        Ok(())
    }

    fn validate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &AdmissionObject,
        _old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        if attrs.gvr.resource != "widgets" {
            return Ok(());
        }
        self.seen.lock().unwrap().push(format!(
            "validate:{:?}:{}",
            attrs.operation,
            attrs.subresource_str()
        ));
        let Some(c) = obj.as_custom() else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&c.content_json).unwrap();
        let gr = GroupResource {
            group: "example.com",
            resource: "widgets",
        };
        match v["spec"]["size"].as_i64() {
            Some(13) => Err(AdmissionError::forbidden(
                "WidgetAdmission",
                gr,
                &attrs.name,
                "unlucky",
            )),
            Some(14) => Err(AdmissionError::invalid(
                "WidgetAdmission",
                "example.com",
                "Widget",
                &attrs.name,
                Vec::new(),
            )),
            _ => Ok(()),
        }
    }
}

#[test]
fn admission_plugins_mutate_and_validate_every_custom_resource_write() {
    let plugin = Arc::new(WidgetAdmission::default());
    let api = api().with_admission_plugin(plugin.clone());
    create_crd(&api);
    let a = format!("{WIDGETS}/a");

    // Mutation applies before validation and is re-pruned.
    let (code, o) = json_of(call(&api, Method::Post, WIDGETS, &widget("a", 2)));
    assert_eq!(code, 201, "{o}");
    assert_eq!(o["spec"]["color"], "green", "{o}");
    assert!(o["spec"].get("bogus").is_none(), "{o}");
    assert_eq!(o["metadata"]["labels"]["admitted"], "yes");
    let (_, stored) = get_json(&api, &a, JSON);
    assert_eq!(stored["spec"]["color"], "green");

    // Validating rejections are enforced (nothing is stored).
    let (code, b) = json_of(call(&api, Method::Post, WIDGETS, &widget("u", 13)));
    assert_eq!(code, 403, "{b}");
    assert!(b["message"].as_str().unwrap().contains("unlucky"), "{b}");
    let (code, b) = json_of(call(&api, Method::Post, WIDGETS, &widget("v", 14)));
    assert_eq!(code, 422, "{b}");
    assert_eq!(get_json(&api, &format!("{WIDGETS}/u"), JSON).0, 404);
    assert_eq!(get_json(&api, &format!("{WIDGETS}/v"), JSON).0, 404);
    let (code, b) = json_of(call(
        &api,
        Method::Patch,
        &a,
        &json!({"spec": {"size": 13}}),
    ));
    assert_eq!(code, 403, "{b}");
    assert_eq!(get_json(&api, &a, JSON).1["spec"]["size"], 2);

    // Dry run, /status, /scale (on the Scale), apply and delete are admitted
    // with their operation, subresource, old object and dryRun.
    plugin.seen.lock().unwrap().clear();
    assert_eq!(
        json_of(call(
            &api,
            Method::Post,
            &format!("{WIDGETS}?dryRun=All"),
            &widget("d", 2)
        ))
        .0,
        201
    );
    let mut st = get_json(&api, &a, JSON).1;
    st["status"] = json!({"phase": "Ready"});
    assert_eq!(
        json_of(call(&api, Method::Put, &format!("{a}/status"), &st)).0,
        200
    );
    assert_eq!(
        json_of(call(
            &api,
            Method::Patch,
            &format!("{a}/scale"),
            &json!({"spec": {"replicas": 3}})
        ))
        .0,
        200
    );
    let mut ap = widget("a", 3);
    ap["metadata"]["labels"] = json!({"admitted": "yes"});
    assert_eq!(
        apply(&api, &format!("{a}?fieldManager=m&force=true"), &ap).0,
        200
    );
    let (code, b) = json_of(call(&api, Method::Delete, &a, &Value::Null));
    assert_eq!(code, 200, "{b}");
    assert_eq!(get_json(&api, &a, JSON).0, 404);
    let seen = plugin.seen();
    for want in [
        "admit:Create::true:false:system:admin:v1",
        "validate:Create:",
        "admit:Update:status:false:true:system:admin:v1",
        "validate:Update:status",
        "admit:Update:scale:false:true:system:admin:v1",
        "validate:Update:scale",
        "admit:Update::false:true:system:admin:v1",
        "admit:Delete::false:true:system:admin:v1",
        "validate:Delete:",
    ] {
        assert!(seen.iter().any(|s| s == want), "{want} not in {seen:#?}");
    }

    // deletecollection admits every item: a rejected one stays.
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("x", 2))).0,
        201
    );
    plugin.seen.lock().unwrap().clear();
    assert_eq!(
        json_of(call(&api, Method::Delete, WIDGETS, &Value::Null)).0,
        200
    );
    assert!(plugin.seen().iter().any(|s| s == "validate:Delete:"));
    assert_eq!(get_json(&api, &format!("{WIDGETS}/x"), JSON).0, 404);
}

// ---------------------------------------------------------------------------
// P0-3: built-in names are reserved; custom resource storage is isolated
// ---------------------------------------------------------------------------

fn named_crd(group: &str, plural: &str, singular: &str, kind: &str) -> Value {
    let mut c = crd();
    c["metadata"]["name"] = json!(format!("{plural}.{group}"));
    c["spec"]["group"] = json!(group);
    c["spec"]["names"] = json!({"plural": plural, "singular": singular, "kind": kind});
    c
}

#[test]
fn crds_colliding_with_built_ins_are_not_accepted_and_storage_is_disjoint() {
    let api = api();
    for (group, plural, singular, kind) in [
        ("events.k8s.io", "events", "event", "Event"),
        (
            "apiextensions.k8s.io",
            "customresourcedefinitions",
            "customresourcedefinition",
            "CustomResourceDefinition",
        ),
        ("coordination.k8s.io", "leases", "lease", "Lease"),
    ] {
        let (code, b) = post_crd(&api, &named_crd(group, plural, singular, kind));
        assert_eq!(code, 201, "{b}");
        let (_, c) = get_json(&api, &format!("{CRDS}/{plural}.{group}"), JSON);
        let names = condition(&c, "NamesAccepted").unwrap();
        assert_eq!(names["status"], "False", "{group}/{plural}: {c}");
        assert_ne!(
            condition(&c, "Established").map(|e| e["status"].clone()),
            Some(json!("True")),
            "{c}"
        );
    }
    // The built-ins are untouched and still served by their own code.
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
        "metadata": {"name": "l"}, "spec": {"holderIdentity": "me"}
    });
    let leases = "/apis/coordination.k8s.io/v1/namespaces/default/leases";
    assert_eq!(json_of(call(&api, Method::Post, leases, &lease)).0, 201);
    let (code, l) = get_json(&api, leases, JSON);
    assert_eq!((code, l["kind"].clone()), (200, json!("LeaseList")), "{l}");
    let (code, crds) = get_json(&api, CRDS, JSON);
    assert_eq!(code, 200);
    assert_eq!(crds["kind"], "CustomResourceDefinitionList");

    // The dynamic storage root is disjoint from every built-in prefix.
    let root = rk_crd::CR_STORAGE_ROOT;
    for d in registry::ALL
        .iter()
        .copied()
        .chain([&registry::CUSTOMRESOURCEDEFINITIONS])
    {
        assert!(
            !d.prefix.starts_with(root) && !root.starts_with(d.prefix),
            "{} overlaps {root}",
            d.prefix
        );
        let cr = rk_crd::storage_prefix(d.group, d.resource);
        assert!(
            !cr.starts_with(d.prefix) && !d.prefix.starts_with(cr.as_str()),
            "{cr} vs {}",
            d.prefix
        );
    }
    assert!(!rk_crd::CRD_PREFIX.starts_with(root));
}

// ---------------------------------------------------------------------------
// P1-2: persisted CRD changes are followed; a failed load is a 503 + retry
// ---------------------------------------------------------------------------

/// `MvccCacher` whose CRD range reads fail while `fail` is set.
#[derive(Clone)]
struct FlakyCrdStore {
    inner: MvccCacher,
    fail: Arc<AtomicBool>,
}

impl KvStore for FlakyCrdStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.inner.get(key, at).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        if self.fail.load(Ordering::SeqCst) && prefix.starts_with(rk_crd::CRD_PREFIX.as_bytes()) {
            return Err(StoreError::Transient("injected CRD list failure"));
        }
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.inner.batch_txn(req).await
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

fn gadget_crd() -> Value {
    let mut c = crd();
    c["metadata"]["name"] = json!("gadgets.example.com");
    c["spec"]["names"] = json!({"plural": "gadgets", "singular": "gadget", "kind": "Gadget"});
    c
}

#[test]
fn pipelines_sharing_a_store_follow_each_others_crd_changes() {
    let store = MvccCacher::new();
    let a = ApiPipeline::new(store.clone()).with_crds();
    let b = ApiPipeline::new(store).with_crds();
    assert_eq!(get_json(&b, WIDGETS, JSON).0, 404);
    create_crd(&a);
    let (code, l) = get_json(&b, WIDGETS, JSON);
    assert_eq!(code, 200, "{l}");
    let (code, d) = get_json(&b, "/apis/example.com/v1", JSON);
    assert_eq!(code, 200, "{d}");
    assert!(d.to_string().contains("\"widgets\""), "{d}");
    assert_eq!(
        json_of(call(&b, Method::Post, WIDGETS, &widget("w", 2))).0,
        201
    );
    assert_eq!(get_json(&a, &format!("{WIDGETS}/w"), JSON).0, 200);
    // `a` deletes the CRD (finalizing the instance `b` created).
    assert_eq!(json_of(call(&a, Method::Delete, CRD, &Value::Null)).0, 200);
    assert_eq!(get_json(&a, CRD, JSON).0, 404);
    assert_eq!(get_json(&b, WIDGETS, JSON).0, 404);
    let (_, groups) = get_json(&b, "/apis", JSON);
    assert!(!groups.to_string().contains("example.com"), "{groups}");
}

#[test]
fn failed_crd_load_is_503_and_recovers_once_the_store_works() {
    let inner = MvccCacher::new();
    let writer = ApiPipeline::new(inner.clone()).with_crds();
    create_crd(&writer);
    let fail = Arc::new(AtomicBool::new(true));
    let flaky = crate::common::fault_pipeline(FlakyCrdStore {
        inner,
        fail: Arc::clone(&fail),
    })
    .with_crds();
    let (code, b) = get_json(&flaky, WIDGETS, JSON);
    assert_eq!(code, 503, "{b}");
    assert!(flaky.crd_reconcile_error().is_some());
    assert_eq!(get_json(&flaky, "/apis", JSON).0, 503);
    assert_eq!(get_json(&flaky, "/openapi/v2", JSON).0, 503);
    // Built-in resources are always served.
    assert_eq!(
        get_json(&flaky, "/api/v1/namespaces/default/configmaps", JSON).0,
        200
    );
    // Retried on the next request once the store works.
    fail.store(false, Ordering::SeqCst);
    let (code, b) = get_json(&flaky, WIDGETS, JSON);
    assert_eq!(code, 200, "{b}");
    assert!(flaky.crd_reconcile_error().is_none());

    // A failed reconcile after the first load keeps serving the last
    // snapshot, is recorded, and is retried by the next request (any).
    fail.store(true, Ordering::SeqCst);
    assert_eq!(post_crd(&writer, &gadget_crd()).0, 201);
    let gadgets = "/apis/example.com/v1/namespaces/default/gadgets";
    assert_eq!(get_json(&flaky, gadgets, JSON).0, 404);
    assert_eq!(get_json(&flaky, WIDGETS, JSON).0, 200);
    let err = flaky.crd_reconcile_error().unwrap();
    assert!(err.contains("injected"), "{err}");
    fail.store(false, Ordering::SeqCst);
    assert_eq!(
        get_json(&flaky, "/api/v1/namespaces/default/configmaps", JSON).0,
        200
    );
    assert!(flaky.crd_reconcile_error().is_none());
    assert_eq!(get_json(&flaky, gadgets, JSON).0, 200);
}

// ---------------------------------------------------------------------------
// P1-3: finalization writes only on change; dry runs write nothing
// ---------------------------------------------------------------------------

#[test]
fn finalization_settles_without_writes_and_dry_runs_write_nothing() {
    let store = MvccCacher::new();
    let api = ApiPipeline::new(store.clone()).with_crds();
    create_crd(&api);
    let mut held = widget("held", 2);
    held["metadata"]["finalizers"] = json!(["example.com/hold"]);
    assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &held)).0, 201);
    assert_eq!(
        json_of(call(&api, Method::Delete, CRD, &Value::Null)).0,
        200
    );
    let (_, c) = get_json(&api, CRD, JSON);
    let term = condition(&c, "Terminating").unwrap().clone();
    assert_eq!(term["reason"], "InstanceDeletionCheck", "{c}");

    // Every remaining instance is already deleting: reconciling again (in
    // this pipeline or after any read) writes nothing, and the condition
    // does not flip back to InstanceDeletionInProgress.
    let r0 = store.current_revision();
    for _ in 0..3 {
        block_on(api.reconcile_crds()).unwrap();
        assert_eq!(get_json(&api, &format!("{WIDGETS}/held"), JSON).0, 200);
    }
    assert_eq!(store.current_revision(), r0);
    let (_, c) = get_json(&api, CRD, JSON);
    assert_eq!(condition(&c, "Terminating").unwrap(), &term, "{c}");

    // Dry-run writes of an instance commit nothing (and trigger no
    // finalization round).
    let h = format!("{WIDGETS}/held");
    let mut cur = get_json(&api, &h, JSON).1;
    cur["metadata"]["labels"]["x"] = json!("y");
    assert_eq!(
        json_of(call(&api, Method::Put, &format!("{h}?dryRun=All"), &cur)).0,
        200
    );
    assert_eq!(
        json_of(call(
            &api,
            Method::Patch,
            &format!("{h}?dryRun=All"),
            &json!({"metadata": {"finalizers": null}})
        ))
        .0,
        200
    );
    assert_eq!(
        json_of(call(
            &api,
            Method::Delete,
            &format!("{h}?dryRun=All"),
            &Value::Null
        ))
        .0,
        200
    );
    assert_eq!(store.current_revision(), r0);
    assert_eq!(get_json(&api, CRD, JSON).0, 200);
}

// ---------------------------------------------------------------------------
// P1-4: CRDs in built-in group-versions merge per resource
// ---------------------------------------------------------------------------

#[test]
fn custom_plural_in_a_built_in_group_version_keeps_built_ins() {
    let api = api();
    let c = named_crd("coordination.k8s.io", "widgets", "widget", "Widget");
    let (code, b) = post_crd(&api, &c);
    assert_eq!(code, 201, "{b}");
    let (_, c) = get_json(&api, &format!("{CRDS}/widgets.coordination.k8s.io"), JSON);
    assert_eq!(
        condition(&c, "Established").unwrap()["status"],
        "True",
        "{c}"
    );
    let resources = |api: &ApiPipeline<MvccCacher>| -> Vec<String> {
        let (code, d) = get_json(api, "/apis/coordination.k8s.io/v1", JSON);
        assert_eq!(code, 200, "{d}");
        d["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let during = resources(&api);
    assert!(during.iter().any(|r| r == "leases"), "{during:?}");
    assert!(during.iter().any(|r| r == "widgets"), "{during:?}");
    let (code, agg) = get_json(&api, "/apis", AGGREGATED_JSON);
    assert_eq!(code, 200);
    let agg = agg.to_string();
    assert!(
        agg.contains("\"leases\"") && agg.contains("\"widgets\""),
        "{agg}"
    );
    let (code, oa) = get_json(&api, "/openapi/v3/apis/coordination.k8s.io/v1", JSON);
    assert_eq!(code, 200);
    let oa = oa.to_string();
    assert!(oa.contains("Lease") && oa.contains("Widget"), "{oa}");
    let leases = "/apis/coordination.k8s.io/v1/namespaces/default/leases";
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
        "metadata": {"name": "l"}, "spec": {"holderIdentity": "me"}
    });
    assert_eq!(json_of(call(&api, Method::Post, leases, &lease)).0, 201);
    let w = json!({
        "apiVersion": "coordination.k8s.io/v1", "kind": "Widget",
        "metadata": {"name": "w"}, "spec": {"size": 2}
    });
    let widgets = "/apis/coordination.k8s.io/v1/namespaces/default/widgets";
    assert_eq!(json_of(call(&api, Method::Post, widgets, &w)).0, 201);

    // After the CRD is gone, only the custom resource disappears.
    let crd_url = format!("{CRDS}/widgets.coordination.k8s.io");
    assert_eq!(
        json_of(call(&api, Method::Delete, &crd_url, &Value::Null)).0,
        200
    );
    assert_eq!(get_json(&api, &crd_url, JSON).0, 404);
    let after = resources(&api);
    assert!(after.iter().any(|r| r == "leases"), "{after:?}");
    assert!(!after.iter().any(|r| r == "widgets"), "{after:?}");
    let (code, oa) = get_json(&api, "/openapi/v3/apis/coordination.k8s.io/v1", JSON);
    assert_eq!(code, 200);
    assert!(oa.to_string().contains("Lease"));
    assert!(
        !oa.to_string()
            .contains("coordination.k8s.io/v1/namespaces/{namespace}/widgets")
    );
    assert_eq!(get_json(&api, &format!("{leases}/l"), JSON).0, 200);
    assert_eq!(get_json(&api, widgets, JSON).0, 404);
}

// ---------------------------------------------------------------------------
// P1-5: watches end with their CRD generation
// ---------------------------------------------------------------------------

#[test]
fn watches_end_when_their_crd_is_replaced_or_unserves_the_version() {
    let api = api();
    create_crd(&api);
    let mut old = watch(&api, &format!("{WIDGETS}?watch=true"), JSON);
    assert_eq!(poll_watch(&mut old), (Vec::new(), false));
    assert_eq!(
        json_of(call(&api, Method::Delete, CRD, &Value::Null)).0,
        200
    );
    assert_eq!(get_json(&api, CRD, JSON).0, 404);
    create_crd(&api);
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("new", 2))).0,
        201
    );
    let (events, ended) = poll_watch(&mut old);
    assert!(events.is_empty(), "{events:?}");
    assert!(ended);

    // A version that stops being served ends its watches only.
    let mut v1 = watch(
        &api,
        &format!("{WIDGETS}?watch=true&resourceVersion=0"),
        JSON,
    );
    let mut beta = watch(&api, &format!("{BETA}?watch=true&resourceVersion=0"), JSON);
    let _ = poll_watch(&mut v1);
    let _ = poll_watch(&mut beta);
    let (_, mut cur) = get_json(&api, CRD, JSON);
    cur["spec"]["versions"][1]["served"] = json!(false);
    assert_eq!(json_of(call(&api, Method::Put, CRD, &cur)).0, 200);
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("later", 2))).0,
        201
    );
    let (events, ended) = poll_watch(&mut beta);
    assert!(events.is_empty() && ended, "{events:?}");
    let (events, ended) = poll_watch(&mut v1);
    assert!(!ended);
    assert_eq!(events.last().unwrap()["metadata"]["name"], "later");
}

// ---------------------------------------------------------------------------
// P1-6: /status and /scale splice into the stored object
// ---------------------------------------------------------------------------

#[test]
fn status_and_scale_through_an_older_version_keep_storage_only_fields() {
    let api = api();
    let mut c = crd();
    v1_spec_props(&mut c)["onlyInV1"] = json!({"type": "string"});
    assert_eq!(post_crd(&api, &c).0, 201);
    let mut w = widget("a", 2);
    w["spec"]["onlyInV1"] = json!("keep");
    assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &w)).0, 201);
    let a1 = format!("{WIDGETS}/a");
    let ab = format!("{BETA}/a");
    let (_, beta) = get_json(&api, &ab, JSON);
    assert!(beta["spec"].get("onlyInV1").is_none(), "{beta}");

    let mut st = beta;
    st["status"] = json!({"phase": "Ready", "replicas": 1});
    let (code, s) = json_of(call(&api, Method::Put, &format!("{ab}/status"), &st));
    assert_eq!(code, 200, "{s}");
    let (_, v1) = get_json(&api, &a1, JSON);
    assert_eq!(v1["spec"]["onlyInV1"], "keep", "{v1}");
    assert_eq!(v1["status"]["phase"], "Ready");
    assert_eq!(v1["metadata"]["generation"], 1, "{v1}");

    let (code, s) = json_of(call(
        &api,
        Method::Patch,
        &format!("{ab}/scale"),
        &json!({"spec": {"replicas": 4}}),
    ));
    assert_eq!(code, 200, "{s}");
    let (_, mut sc) = get_json(&api, &format!("{ab}/scale"), JSON);
    sc["spec"]["replicas"] = json!(5);
    assert_eq!(
        json_of(call(&api, Method::Put, &format!("{ab}/scale"), &sc)).0,
        200
    );
    let (_, v1) = get_json(&api, &a1, JSON);
    assert_eq!(v1["spec"]["onlyInV1"], "keep", "{v1}");
    assert_eq!(v1["spec"]["replicas"], 5);
    assert_eq!(v1["status"]["phase"], "Ready");
    assert_eq!(v1["metadata"]["generation"], 3, "{v1}");

    // Deletion marking keeps them too.
    let mut f = get_json(&api, &a1, JSON).1;
    f["metadata"]["finalizers"] = json!(["example.com/hold"]);
    assert_eq!(json_of(call(&api, Method::Put, &a1, &f)).0, 200);
    assert_eq!(
        json_of(call(&api, Method::Delete, &ab, &Value::Null)).0,
        200
    );
    let (_, v1) = get_json(&api, &a1, JSON);
    assert!(v1["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(v1["spec"]["onlyInV1"], "keep", "{v1}");
}

// ---------------------------------------------------------------------------
// P1-7 / P1-8 / P1-9 / P1-10: CEL, cost, selectable fields, scale paths
// ---------------------------------------------------------------------------

#[test]
fn transition_rules_run_on_metadata_only_updates() {
    let api = api();
    let mut c = crd();
    let spec = &mut c["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"];
    spec["properties"]["frozen"] = json!({"type": "boolean"});
    spec["x-kubernetes-validations"] =
        json!([{"rule": "!has(oldSelf.frozen) || !oldSelf.frozen", "message": "frozen"}]);
    assert_eq!(post_crd(&api, &c).0, 201);
    let mut w = widget("f", 2);
    w["spec"]["frozen"] = json!(true);
    assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &w)).0, 201);
    let (code, b) = json_of(call(
        &api,
        Method::Patch,
        &format!("{WIDGETS}/f"),
        &json!({"metadata": {"labels": {"touched": "yes"}}}),
    ));
    assert_eq!(code, 422, "{b}");
    assert!(b.to_string().contains("frozen"), "{b}");
}

#[test]
fn old_self_under_atomic_lists_and_costly_rules_fail_crd_admission() {
    let api = api();
    let mut c = crd();
    v1_spec_props(&mut c)["items"] = json!({
        "type": "array", "maxItems": 4,
        "items": {"type": "object", "properties": {"a": {"type": "string", "maxLength": 4}},
            "x-kubernetes-validations": [{"rule": "self.a == oldSelf.a"}]}
    });
    let (code, b) = post_crd(&api, &c);
    assert_eq!(code, 422, "{b}");
    assert!(
        b.to_string()
            .contains("oldSelf cannot be used on the uncorrelatable portion of the schema"),
        "{b}"
    );

    // Per-rule cost is multiplied by the cardinality of its placement (the
    // product of the enclosing `maxItems` / `maxProperties`, else how many
    // elements fit in one request): an O(len) rule on unbounded strings in
    // an unbounded list in an unbounded map is over budget, a bounded one
    // is fine.
    let costly = |bounded: bool| {
        let mut list = json!({"type": "array", "items": {"type": "string",
            "x-kubernetes-validations": [{"rule": "self.contains('x')"}]}});
        let mut map = json!({"type": "object", "additionalProperties": list.clone()});
        if bounded {
            list["maxItems"] = json!(10);
            list["items"]["maxLength"] = json!(8);
            map = json!({"type": "object", "maxProperties": 3, "additionalProperties": list});
        }
        let mut c = crd();
        v1_spec_props(&mut c)["m"] = map;
        c
    };
    let (code, b) = post_crd(&api, &costly(false));
    assert_eq!(code, 422, "{b}");
    assert!(b.to_string().contains("exceeds budget"), "{b}");
    let (code, b) = post_crd(&api, &costly(true));
    assert_eq!(code, 201, "{b}");
}

#[test]
fn selectable_fields_must_name_scalar_schema_fields() {
    let api = api();
    let mut c = crd();
    c["spec"]["versions"][0]["selectableFields"] = json!([
        {"jsonPath": ".spec.missing"},
        {"jsonPath": ".spec.ports"},
        {"jsonPath": ".metadata.name"},
        {"jsonPath": ".spec.color"},
        {"jsonPath": ".spec.color"}
    ]);
    let (code, b) = post_crd(&api, &c);
    assert_eq!(code, 422, "{b}");
    let s = b.to_string();
    for want in [
        "field does not exist in the schema",
        "selectable field type must be one of: integer, string, boolean",
        "must not point to fields in metadata",
        "Duplicate value",
    ] {
        assert!(s.contains(want), "{want}: {s}");
    }
    let mut c = crd();
    c["spec"]["versions"][0]["selectableFields"] = json!(
        (0..9)
            .map(|_| json!({"jsonPath": ".spec.color"}))
            .collect::<Vec<_>>()
    );
    let (code, b) = post_crd(&api, &c);
    assert_eq!(code, 422, "{b}");
    assert!(b.to_string().contains("Too many"), "{b}");

    let mut c = crd();
    c["spec"]["versions"][0]["selectableFields"] = json!([{"jsonPath": ".spec.color"}]);
    assert_eq!(post_crd(&api, &c).0, 201);
    let mut red = widget("r", 2);
    red["spec"]["color"] = json!("green");
    assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &red)).0, 201);
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("b", 2))).0,
        201
    );
    let (code, l) = get_json(
        &api,
        &format!("{WIDGETS}?fieldSelector=spec.color%3Dgreen"),
        JSON,
    );
    assert_eq!(code, 200, "{l}");
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    assert_eq!(l["items"][0]["metadata"]["name"], "r");
}

#[test]
fn scale_label_selector_under_spec_and_missing_replicas() {
    let api = api();
    let mut c = crd();
    v1_spec_props(&mut c)["selector"] = json!({"type": "string"});
    c["spec"]["versions"][0]["subresources"]["scale"]["labelSelectorPath"] =
        json!(".spec.selector");
    let (code, b) = post_crd(&api, &c);
    assert_eq!(code, 201, "{b}");
    let mut w = widget("s", 2);
    w["spec"]["selector"] = json!("app=s");
    w["spec"].as_object_mut().unwrap().remove("replicas");
    assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &w)).0, 201);
    let scale = format!("{WIDGETS}/s/scale");
    let (code, b) = get_json(&api, &scale, JSON);
    assert_eq!(code, 500, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .ends_with("the spec replicas field \".spec.replicas\" does not exist"),
        "{b}"
    );
    let (code, b) = json_of(call(
        &api,
        Method::Patch,
        &scale,
        &json!({"spec": {"replicas": 2}}),
    ));
    assert_eq!(code, 200, "{b}");
    let (code, b) = get_json(&api, &scale, JSON);
    assert_eq!(code, 200, "{b}");
    assert_eq!(b["spec"]["replicas"], 2);
    assert_eq!(b["status"]["selector"], "app=s");
}

// ---------------------------------------------------------------------------
// P1-11: strategic merge is 415 before any read; SSA on /scale
// ---------------------------------------------------------------------------

#[test]
fn strategic_merge_is_415_first_and_scale_supports_server_side_apply() {
    let api = api();
    create_crd(&api);
    let smp = "application/strategic-merge-patch+json";
    let body = br#"{"spec":{"size":3}}"#;
    for target in [
        format!("{WIDGETS}/absent"),
        format!("{WIDGETS}/absent/status"),
        format!("{WIDGETS}/absent/scale"),
    ] {
        let (code, b) = json_of(call_raw(&api, Method::Patch, &target, body, smp, JSON));
        assert_eq!(code, 415, "{target}: {b}");
    }

    // kubectl owns spec.replicas through the main resource.
    let (code, b) = apply(
        &api,
        &format!("{WIDGETS}/a?fieldManager=kubectl"),
        &widget("a", 2),
    );
    assert_eq!(code, 201, "{b}");
    let scale = json!({
        "apiVersion": "autoscaling/v1", "kind": "Scale",
        "metadata": {"name": "a", "namespace": "default"},
        "spec": {"replicas": 3}
    });
    let sc = format!("{WIDGETS}/a/scale?fieldManager=hpa");
    let (code, b) = apply(&api, &sc, &scale);
    assert_eq!(code, 409, "{b}");
    assert!(b.to_string().contains("kubectl"), "{b}");
    // Upstream `structuredmerge.go:166-174` + `conversion/converter.go:195`:
    // forced CR `/scale` SSA that changes replicas fails 500 before storage
    // because `crConverter` rejects unstructured `autoscaling/v1.Scale`.
    let (code, b) = apply(&api, &format!("{sc}&force=true"), &scale);
    assert_eq!(code, 500, "{b}");
    assert_eq!(b["status"], "Failure", "{b}");
    assert!(b.get("reason").is_none() || b["reason"] == "", "{b}");
    assert_eq!(
        b["message"],
        "failed to convert new object (default/a; autoscaling/v1, Kind=Scale) to proper version: request to convert CR to an invalid group/version: autoscaling/v1",
        "{b}"
    );
    let (_, w) = get_json(&api, &format!("{WIDGETS}/a"), JSON);
    assert_eq!(w["spec"]["replicas"], 1, "{w}");
    // Re-applying the unchanged replicas value (`newObjTyped == nil` at
    // `structuredmerge.go:162`) is a no-op 200.
    let noop_scale = json!({
        "apiVersion": "autoscaling/v1", "kind": "Scale",
        "metadata": {"name": "a", "namespace": "default"},
        "spec": {"replicas": 1}
    });
    let (code, b) = apply(&api, &format!("{sc}&force=true"), &noop_scale);
    assert_eq!(code, 200, "{b}");
}

// ---------------------------------------------------------------------------
// P1-12: resourceVersion pinning comes from the raw patch
// ---------------------------------------------------------------------------

#[test]
fn unpinned_patches_retry_and_stale_pinned_patches_conflict() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone()).with_crds();
    let b = Arc::new(ApiPipeline::new(store.clone()).with_crds());
    create_crd(&a);
    assert_eq!(
        json_of(call(&a, Method::Post, WIDGETS, &widget("w", 2))).0,
        201
    );
    let w = format!("{WIDGETS}/w");
    let first_rv = get_json(&a, &w, JSON).1["metadata"]["resourceVersion"].clone();
    let _ = get_json(&b, &w, JSON);
    let key = format!(
        "{}default/w",
        rk_crd::storage_prefix("example.com", "widgets")
    );
    let racer = Arc::clone(&b);
    let target = w.clone();
    store.hook(key, move || {
        let (code, out) = json_of(call(
            &racer,
            Method::Patch,
            &target,
            &json!({"metadata": {"labels": {"racer": "1"}}}),
        ));
        assert_eq!(code, 200, "{out}");
    });
    let (code, out) = json_of(call(
        &a,
        Method::Patch,
        &w,
        &json!({"spec": {"color": "green"}}),
    ));
    assert_eq!(code, 200, "{out}");
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(out["metadata"]["labels"]["racer"], "1", "{out}");
    assert_eq!(out["spec"]["color"], "green");

    // An explicit, stale resourceVersion is a final 409 (merge + JSON).
    let (code, out) = json_of(call(
        &a,
        Method::Patch,
        &w,
        &json!({"metadata": {"resourceVersion": first_rv}, "spec": {"color": "red2"}}),
    ));
    assert_eq!(code, 409, "{out}");
    let jp = format!(
        r#"[{{"op":"replace","path":"/metadata/resourceVersion","value":{first_rv}}},{{"op":"replace","path":"/spec/color","value":"x"}}]"#
    );
    let (code, out) = json_of(call_raw(
        &a,
        Method::Patch,
        &w,
        jp.as_bytes(),
        "application/json-patch+json",
        JSON,
    ));
    assert_eq!(code, 409, "{out}");
    // Pinned to the current one, it applies.
    let cur_rv = get_json(&a, &w, JSON).1["metadata"]["resourceVersion"].clone();
    let (code, out) = json_of(call(
        &a,
        Method::Patch,
        &w,
        &json!({"metadata": {"resourceVersion": cur_rv}, "spec": {"color": "pink"}}),
    ));
    assert_eq!(code, 200, "{out}");
}

// ---------------------------------------------------------------------------
// P1-13: atomic free-form maps keep atomic SSA ownership
// ---------------------------------------------------------------------------

#[test]
fn atomic_preserve_unknown_fields_maps_are_owned_as_a_whole() {
    let api = api();
    let mut c = crd();
    v1_spec_props(&mut c)["labels"] = json!({
        "type": "object",
        "x-kubernetes-map-type": "atomic",
        "x-kubernetes-preserve-unknown-fields": true
    });
    assert_eq!(post_crd(&api, &c).0, 201);
    let target = |m: &str| format!("{WIDGETS}/m?fieldManager={m}");
    let mut wa = widget("m", 2);
    wa["spec"]["labels"] = json!({"x": "1"});
    assert_eq!(apply(&api, &target("a"), &wa).0, 201);
    let wb = json!({
        "apiVersion": "example.com/v1", "kind": "Widget",
        "metadata": {"name": "m"},
        "spec": {"labels": {"y": "2"}}
    });
    let (code, b) = apply(&api, &target("b"), &wb);
    assert_eq!(code, 409, "{b}");
    assert!(b.to_string().contains(".spec.labels"), "{b}");
    let (code, b) = apply(&api, &format!("{}&force=true", target("b")), &wb);
    assert_eq!(code, 200, "{b}");
    assert_eq!(b["spec"]["labels"], json!({"y": "2"}), "{b}");
}

// ---------------------------------------------------------------------------
// P1-14 / P2-1: metadata-only watches; deprecation warnings
// ---------------------------------------------------------------------------

#[test]
fn partial_object_metadata_watches_emit_metadata_only() {
    let api = api();
    create_crd(&api);
    let accept = "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io";
    let w = call_raw(
        &api,
        Method::Get,
        &format!("{WIDGETS}?watch=true&resourceVersion=0"),
        &[],
        "",
        accept,
    );
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("p", 2))).0,
        201
    );
    let evs = drain(w).unwrap();
    assert_eq!(evs.len(), 1, "{evs:?}");
    let o = &evs[0].object;
    assert_eq!(evs[0].kind, "ADDED");
    assert_eq!(o["kind"], "PartialObjectMetadata", "{o}");
    assert_eq!(o["apiVersion"], "meta.k8s.io/v1");
    assert_eq!(o["metadata"]["name"], "p");
    assert!(o.get("spec").is_none(), "{o}");
}

// ---------------------------------------------------------------------------
// Protobuf `PartialObjectMetadata[List]` of custom resources (upstream meta codecs)
// ---------------------------------------------------------------------------

const PB: &str = "application/vnd.kubernetes.protobuf";
const PB_PARTIAL: &str =
    "application/vnd.kubernetes.protobuf;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
const PB_PARTIAL_LIST: &str =
    "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";

fn pb_response<S: KvStore>(api: &ApiPipeline<S>, target: &str, accept: &str) -> RestResponse
where
    S::Watch: 'static,
{
    match call_raw(api, Method::Get, target, &[], "", accept) {
        RestReply::Response(r) => r,
        other => panic!("{accept}: unexpected reply {:?}", json_of(other)),
    }
}

fn pb_decode<M: rk_api_meta::schema::Message>(body: &[u8]) -> M {
    assert_eq!(
        body.get(..4),
        Some(&b"k8s\0"[..]),
        "not a protobuf envelope"
    );
    let mut warnings = Vec::new();
    rk_wire::decode(
        body,
        WireFormat::Protobuf,
        &DecodeOptions::default(),
        &mut warnings,
    )
    .expect("decode protobuf")
}

#[test]
fn protobuf_only_partial_object_metadata_of_custom_resources() {
    let api = api();
    create_crd(&api);
    for name in ["a", "b"] {
        let mut w = widget(name, 2);
        w["metadata"]["labels"] = json!({"app": name});
        assert_eq!(json_of(call(&api, Method::Post, WIDGETS, &w)).0, 201);
    }

    // GET: upstream encodes the transform with the meta codecs, which serve protobuf.
    let r = pb_response(&api, &format!("{WIDGETS}/a"), PB_PARTIAL);
    assert_eq!(r.code, 200);
    assert_eq!(r.content_type, PB);
    let p: PartialObjectMetadata = pb_decode(&r.body);
    assert_eq!(p.metadata.name, "a");
    assert_eq!(p.metadata.namespace, "default");
    assert_eq!(
        p.metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("app"))
            .map(String::as_str),
        Some("a")
    );
    assert!(!p.metadata.uid.is_empty() && !p.metadata.resource_version.is_empty());
    let json_meta = get_json(&api, &format!("{WIDGETS}/a"), JSON).1["metadata"].clone();
    assert_eq!(json_meta["uid"], p.metadata.uid.as_str());
    assert_eq!(
        json_meta["resourceVersion"],
        p.metadata.resource_version.as_str()
    );

    // LIST, v1 and v1beta1 (whose list fields are numbered items = 1, metadata = 2).
    let r = pb_response(&api, &format!("{WIDGETS}?limit=1"), PB_PARTIAL_LIST);
    assert_eq!(r.code, 200);
    assert_eq!(r.content_type, PB);
    let l: PartialObjectMetadataList = pb_decode(&r.body);
    let items = l.items.unwrap_or_default();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].metadata.name, "a");
    assert!(!l.metadata.resource_version.is_empty());
    assert!(
        !l.metadata.continue_.is_empty(),
        "limit=1 must keep the continue token"
    );
    for version in ["v1", "v1beta1"] {
        let accept = format!(
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v={version}"
        );
        let r = pb_response(&api, WIDGETS, &accept);
        assert_eq!(r.code, 200, "{version}");
        let l: PartialObjectMetadataList = pb_decode(&r.body);
        assert_eq!(l.type_meta.api_version, format!("meta.k8s.io/{version}"));
        let names: Vec<_> = l
            .items
            .unwrap_or_default()
            .into_iter()
            .map(|i| i.metadata.name)
            .collect();
        assert_eq!(names, ["a", "b"], "{version}");
    }

    // controller-runtime / client-go metadata Accept order keeps protobuf first.
    let r = pb_response(
        &api,
        &format!("{WIDGETS}/b"),
        "application/vnd.kubernetes.protobuf;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,\
         application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,application/json",
    );
    assert_eq!((r.code, r.content_type), (200, PB));
    assert_eq!(
        pb_decode::<PartialObjectMetadata>(&r.body).metadata.name,
        "b"
    );

    // Mismatched transforms keep upstream's 406 (`handlers/response.go:418,438`).
    assert_eq!(pb_response(&api, WIDGETS, PB_PARTIAL).code, 406);
    assert_eq!(
        pb_response(&api, &format!("{WIDGETS}/a"), PB_PARTIAL_LIST).code,
        406
    );
}

#[test]
fn protobuf_custom_resource_objects_stay_json_or_406() {
    let api = api();
    create_crd(&api);
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("a", 2))).0,
        201
    );
    // An `Unstructured` CR has no protobuf encoding (upstream `errNotMarshalable`).
    for (target, ty) in [
        (format!("{WIDGETS}/a"), "*unstructured.Unstructured"),
        (WIDGETS.to_owned(), "*unstructured.UnstructuredList"),
    ] {
        // Like upstream, the 406 `Status` itself is protobuf-encoded.
        let r = pb_response(&api, &target, PB);
        assert_eq!((r.code, r.content_type), (406, PB), "{target}");
        let status: rk_api_meta::Status = pb_decode(&r.body);
        assert_eq!(status.reason, "NotAcceptable", "{target}");
        assert_eq!(
            status.message,
            format!(
                "object {ty} does not implement the protobuf marshalling interface and cannot be encoded to a protobuf message"
            ),
            "{target}"
        );
    }
    // With a JSON fallback the object is served as JSON, as before.
    let r = pb_response(
        &api,
        &format!("{WIDGETS}/a"),
        "application/vnd.kubernetes.protobuf, application/json",
    );
    assert_eq!((r.code, r.content_type), (200, JSON));
    // Protobuf `Table` stays unsupported (JSON-only, like built-ins).
    let accept = "application/vnd.kubernetes.protobuf;as=Table;g=meta.k8s.io;v=v1";
    assert_eq!(pb_response(&api, WIDGETS, accept).code, 406);
}

#[test]
fn custom_resource_scale_serves_protobuf_like_built_ins() {
    let api = api();
    create_crd(&api);
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("a", 3))).0,
        201
    );
    let target = format!("{WIDGETS}/a/scale");
    let r = pb_response(&api, &target, PB);
    assert_eq!((r.code, r.content_type), (200, PB));
    let mut scale: rk_api_autoscaling::Scale = pb_decode(&r.body);
    assert_eq!(scale.type_meta.kind, "Scale");
    assert_eq!(scale.metadata.name, "a");
    assert_eq!(scale.spec.replicas, 1);

    // A protobuf PUT body answered in protobuf.
    scale.spec.replicas = 5;
    let mut body = Vec::new();
    rk_wire::encode_protobuf(&scale, &mut body).unwrap();
    let RestReply::Response(r) = call_raw(&api, Method::Put, &target, &body, PB, PB) else {
        panic!("unexpected reply");
    };
    assert_eq!((r.code, r.content_type), (200, PB));
    let put: rk_api_autoscaling::Scale = pb_decode(&r.body);
    assert_eq!(put.spec.replicas, 5);
    assert_eq!(
        get_json(&api, &format!("{WIDGETS}/a"), JSON).1["spec"]["replicas"],
        5
    );
}

#[test]
fn protobuf_partial_watches_of_custom_resources_do_not_share_json_frames() {
    let api = api();
    create_crd(&api);
    let target = format!("{WIDGETS}?watch=true&resourceVersion=0");
    let json_watch = watch(
        &api,
        &target,
        "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io",
    );
    let mut pb_watch = watch(&api, &target, PB_PARTIAL);
    assert_eq!(
        pb_watch.content_type,
        "application/vnd.kubernetes.protobuf;stream=watch"
    );
    assert_eq!(pb_watch.format, WireFormat::Protobuf);
    assert_eq!(json_watch.format, WireFormat::Json);
    assert_eq!(
        json_of(call(&api, Method::Post, WIDGETS, &widget("p", 2))).0,
        201
    );

    // The JSON watcher encodes (and caches) its frame first; the protobuf one
    // must not be served that cached JSON frame.
    let evs = drain(RestReply::Watch(json_watch)).unwrap();
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(evs[0].object["kind"], "PartialObjectMetadata");
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(ev)) = pb_watch.stream.poll_out(&mut cx) else {
        panic!("protobuf watch produced no event");
    };
    assert_eq!(ev.event.as_str(), "ADDED");
    let p: PartialObjectMetadata = pb_decode(&ev.body);
    assert_eq!(p.metadata.name, "p");
    assert_eq!(p.type_meta.kind, "PartialObjectMetadata");
    // A protobuf `WatchEvent` frame: 4-byte big-endian length, then the event.
    let len = u32::from_be_bytes(ev.framed[..4].try_into().unwrap()) as usize;
    assert_eq!(len + 4, ev.framed.len());

    // A protobuf-only watch of the object itself is still refused.
    let (code, _) = json_of(call_raw(&api, Method::Get, &target, &[], "", PB));
    assert_eq!(code, 406);
}

#[test]
fn deprecated_versions_warn_on_watches_and_warnings_must_be_printable() {
    let api = api();
    create_crd(&api);
    let w = watch(&api, &format!("{BETA}?watch=true"), JSON);
    assert!(
        w.warnings
            .iter()
            .any(|m| m.contains("example.com/v1beta1 Widget is deprecated")),
        "{:?}",
        w.warnings
    );
    let fresh = crate::crd::api();
    for bad in ["", "  ", "bad\u{7}bell"] {
        let mut c = crd();
        c["spec"]["versions"][1]["deprecationWarning"] = json!(bad);
        let (code, b) = post_crd(&fresh, &c);
        assert_eq!(code, 422, "{bad:?}: {b}");
        assert!(b.to_string().contains("deprecationWarning"), "{b}");
    }
}
