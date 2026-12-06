//! Regression tests for the `rk-crd` R2 review findings (one section per
//! finding; the stale-snapshot races that need crate internals live in
//! `src/crd/tests.rs`, the store `WriteOp::Check` semantics in the store
//! crates, the CEL cost kernel in `rk-crd`'s unit tests).

use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use rk_admission::{AdmissionAttributes, AdmissionError, AdmissionObject};
use rk_api_meta::GroupResource;
use rk_api_meta::schema::{KindEntry, NameRef};
use rk_apiserver::openapi::bundle::OpenApiBundle;
use rk_apiserver::rest::{RestReply, WatchResponse};
use rk_apiserver::{AdmissionPlugin, ApiPipeline, registry};
use rk_crd::reserved::{UPSTREAM, reserved_in_group};
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::KvStore;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};
use crate::crd::{CRD, CRDS, WIDGETS, api, condition, crd, create_crd, get_json, widget};
use crate::r4::{Fault, FaultStore};

const JSON: &str = "application/json";
const BETA: &str = "/apis/example.com/v1beta1/namespaces/default/widgets";
const CR_PREFIX: &str = "/registry/crds/example.com/widgets/";

fn post<S: KvStore>(api: &ApiPipeline<S>, target: &str, body: &Value) -> (u16, Value)
where
    S::Watch: 'static,
{
    json_of(call(api, Method::Post, target, body))
}

fn send<S: KvStore>(
    api: &ApiPipeline<S>,
    method: Method,
    target: &str,
    body: &Value,
    content_type: &str,
) -> (u16, Value)
where
    S::Watch: 'static,
{
    let raw = serde_json::to_vec(body).unwrap();
    json_of(call_raw(api, method, target, &raw, content_type, JSON))
}

/// A CRD `<plural>.<group>` serving `v1` only.
fn named_crd(group: &str, plural: &str, singular: &str, kind: &str) -> Value {
    let mut c = crd();
    c["metadata"]["name"] = json!(format!("{plural}.{group}"));
    c["spec"]["group"] = json!(group);
    c["spec"]["names"] = json!({"plural": plural, "singular": singular, "kind": kind});
    c["spec"]["versions"].as_array_mut().unwrap().truncate(1);
    c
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

fn watch<S: KvStore>(api: &ApiPipeline<S>, target: &str) -> WatchResponse
where
    S::Watch: 'static,
{
    match call_raw(api, Method::Get, target, &[], "", JSON) {
        RestReply::Watch(w) => w,
        other => panic!("not a watch: {:?}", json_of(other)),
    }
}

// ---------------------------------------------------------------------------
// P0-3b: every built-in name is reserved (no drift)
// ---------------------------------------------------------------------------

/// One generated `rk-api-*` table: `KINDS`, its name resolver and its name
/// lists.
struct Table {
    module: &'static str,
    kinds: &'static [KindEntry],
    name: fn(NameRef) -> Option<&'static str>,
    lists: &'static [NameRef],
}

macro_rules! tables {
    ($($krate:ident :: $module:ident),* $(,)?) => {
        [$(Table {
            module: stringify!($module),
            kinds: &$krate::generated::$module::KINDS,
            name: $krate::generated::$module::name,
            lists: &$krate::generated::$module::NAME_LISTS,
        }),*]
    };
}

/// Every generated API table of every `rk-api-*` crate (checked against the
/// files on disk below, so a new group-version cannot be missed).
fn all_tables() -> Vec<Table> {
    tables![
        rk_api_admissionregistration::admissionregistration_v1,
        rk_api_admissionregistration::admissionregistration_v1alpha1,
        rk_api_admissionregistration::admissionregistration_v1beta1,
        rk_api_apiextensions::apiextensions_v1,
        rk_api_apiregistration::apiregistration_v1,
        rk_api_apps::apps_v1,
        rk_api_authentication::authentication_v1,
        rk_api_authorization::authorization_v1,
        rk_api_autoscaling::autoscaling_v1,
        rk_api_autoscaling::autoscaling_v2,
        rk_api_batch::batch_v1,
        rk_api_certificates::certificates_v1,
        rk_api_certificates::certificates_v1beta1,
        rk_api_coordination::coordination_v1,
        rk_api_coordination::coordination_v1alpha2,
        rk_api_coordination::coordination_v1beta1,
        rk_api_core::core_v1,
        rk_api_discovery::discovery_v1,
        rk_api_events::events_v1,
        rk_api_flowcontrol::flowcontrol_v1,
        rk_api_internal::internal_v1alpha1,
        rk_api_lifecycle::lifecycle_v1alpha1,
        rk_api_meta::meta_v1,
        rk_api_networking::networking_v1,
        rk_api_node::node_v1,
        rk_api_policy::policy_v1,
        rk_api_rbac::rbac_v1,
        rk_api_resource::resource_v1,
        rk_api_resource::resource_v1alpha3,
        rk_api_resource::resource_v1beta1,
        rk_api_resource::resource_v1beta2,
        rk_api_scheduling::scheduling_v1,
        rk_api_scheduling::scheduling_v1alpha3,
        rk_api_scheduling::scheduling_v1beta1,
        rk_api_storage::storage_v1,
        rk_api_storagemigration::storagemigration_v1,
        rk_api_storagemigration::storagemigration_v1beta1,
    ]
    .into()
}

/// The generated modules on disk (`crates/rk-api-*/src/generated/<m>.rs`).
fn generated_modules_on_disk() -> BTreeSet<String> {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut out = BTreeSet::new();
    for c in std::fs::read_dir(&crates).unwrap() {
        let c = c.unwrap();
        let name = c.file_name().to_string_lossy().into_owned();
        if !name.starts_with("rk-api-") {
            continue;
        }
        let Ok(gen_dir) = std::fs::read_dir(c.path().join("src/generated")) else {
            continue;
        };
        for f in gen_dir {
            let f = f.unwrap();
            let file = f.file_name().to_string_lossy().into_owned();
            let kinds = std::fs::read_to_string(f.path())
                .unwrap_or_default()
                .contains("pub static KINDS");
            if let Some(m) = file.strip_suffix(".rs").filter(|_| kinds) {
                out.insert(m.to_owned());
            }
        }
    }
    out
}

/// What a CRD may never claim in `group`: `(resource names, kinds)`.
fn reserved(group: &str) -> (BTreeSet<&'static str>, BTreeSet<String>) {
    let (r, k) = reserved_in_group(group, &[]);
    (r.into_iter().collect(), k.into_iter().collect())
}

#[test]
fn every_built_in_resource_and_kind_is_reserved_for_crds() {
    let tables = all_tables();
    let listed: BTreeSet<String> = tables.iter().map(|t| t.module.to_owned()).collect();
    assert_eq!(
        listed,
        generated_modules_on_disk(),
        "a generated rk-api-* table is missing from all_tables()"
    );
    let mut missing = Vec::new();
    let mut rows = 0;
    for t in &tables {
        let n = |r: NameRef| (t.name)(r).unwrap_or("");
        for k in t.kinds {
            rows += 1;
            let group = n(k.group);
            let (res, kinds) = reserved(group);
            let short = t
                .lists
                .iter()
                .skip(usize::from(k.short_names_off))
                .take(usize::from(k.n_short_names))
                .map(|r| n(*r));
            for name in [n(k.plural), n(k.singular)].into_iter().chain(short) {
                if !name.is_empty() && !res.contains(name) {
                    missing.push(format!("{}: {group}/{name} (resource)", t.module));
                }
            }
            for kind in [n(k.kind), n(k.list_kind)] {
                if !kind.is_empty() && !kinds.contains(kind) {
                    missing.push(format!("{}: {group}/{kind} (kind)", t.module));
                }
            }
            if !rk_crd::reserved::is_builtin_resource(group, n(k.plural), &[]) {
                missing.push(format!("{}: {group}/{} (plural)", t.module, n(k.plural)));
            }
        }
    }
    // The resources this server registers (and their catalog entries).
    for d in registry::ALL
        .iter()
        .copied()
        .chain([&registry::CUSTOMRESOURCEDEFINITIONS])
    {
        let (res, kinds) = reserved(d.group);
        for name in [d.resource, d.singular]
            .into_iter()
            .chain(d.short_names.iter().copied())
        {
            if !res.contains(name) {
                missing.push(format!("registry: {}/{name}", d.group));
            }
        }
        for kind in [d.kind, d.list_kind] {
            if !kinds.contains(kind) {
                missing.push(format!("registry: {}/{kind}", d.group));
            }
        }
    }
    let snap = rk_apiserver::ApiCatalog::builtin().snapshot();
    for g in snap.groups() {
        let (res, kinds) = reserved(&g.name);
        for v in &g.versions {
            for r in &v.resources {
                if !res.contains(r.resource.as_str()) || !kinds.contains(&r.kind) {
                    missing.push(format!("catalog: {}/{} {}", g.name, r.resource, r.kind));
                }
            }
        }
    }
    assert!(rows > 80, "only {rows} generated kinds");
    assert!(
        missing.is_empty(),
        "built-in names missing from rk_crd::reserved::UPSTREAM:\n{}",
        missing.join("\n")
    );
    // The table has no duplicate rows.
    let mut seen = BTreeSet::new();
    for b in UPSTREAM {
        assert!(seen.insert((b.group, b.plural)), "{b:?} listed twice");
    }
}

// ---------------------------------------------------------------------------
// P0-3b: CRDs claiming DeviceTaintRule / PodGroup are never accepted
// ---------------------------------------------------------------------------

#[test]
fn crds_claiming_newer_built_in_resources_are_never_established() {
    let api = api();
    for (group, plural, singular, kind) in [
        (
            "resource.k8s.io",
            "devicetaintrules",
            "devicetaintrule",
            "DeviceTaintRule",
        ),
        ("scheduling.k8s.io", "podgroups", "podgroup", "PodGroup"),
        ("scheduling.k8s.io", "workloads", "workload", "Workload"),
        (
            "lifecycle.k8s.io",
            "evictionrequests",
            "evictionrequest",
            "EvictionRequest",
        ),
    ] {
        let (code, b) = post(&api, CRDS, &named_crd(group, plural, singular, kind));
        assert_eq!(code, 201, "{b}");
        let (_, c) = get_json(&api, &format!("{CRDS}/{plural}.{group}"), JSON);
        let names = condition(&c, "NamesAccepted").unwrap();
        assert_eq!(names["status"], "False", "{c}");
        assert_eq!(
            condition(&c, "Established").unwrap()["status"],
            "False",
            "{c}"
        );
        let (code, b) = get_json(&api, &format!("/apis/{group}/v1/{plural}"), JSON);
        assert_ne!(b["kind"], "WidgetList", "{plural}: {code} {b}");
        assert!(
            api.crd_types()
                .unwrap()
                .resolve(group, "v1", plural)
                .is_none(),
            "{plural}.{group} must never be routed"
        );
    }
}

// ---------------------------------------------------------------------------
// P0-2: `/scale` admission sees (and may mutate) the full `Scale`
// ---------------------------------------------------------------------------

/// Records every `/scale` admission of widgets; rejects 13 replicas and
/// multiplies 5..10 replicas by ten.
#[derive(Default)]
struct ScaleAdmission {
    seen: Mutex<Vec<String>>,
}

fn scale_line(phase: &str, obj: &AdmissionObject, old: Option<&AdmissionObject>) -> String {
    let s = obj.as_scale().expect("a Scale object");
    let o = old
        .and_then(AdmissionObject::as_scale)
        .expect("an old Scale");
    format!(
        "{phase}:{}->{}:{}/{}:{}/{}",
        o.spec.replicas,
        s.spec.replicas,
        o.status.replicas,
        o.status.selector,
        s.status.replicas,
        s.status.selector
    )
}

impl AdmissionPlugin for ScaleAdmission {
    fn admit(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        if attrs.gvr.resource != "widgets" || attrs.subresource_str() != "scale" {
            return Ok(());
        }
        self.seen
            .lock()
            .unwrap()
            .push(scale_line("admit", obj, old));
        let s = obj.as_scale_mut().expect("a mutable Scale");
        if (5..10).contains(&s.spec.replicas) {
            s.spec.replicas *= 10;
        }
        Ok(())
    }

    fn validate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &AdmissionObject,
        old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        if attrs.gvr.resource != "widgets" || attrs.subresource_str() != "scale" {
            return Ok(());
        }
        self.seen
            .lock()
            .unwrap()
            .push(scale_line("validate", obj, old));
        if obj.as_scale().is_some_and(|s| s.spec.replicas == 13) {
            return Err(AdmissionError::forbidden(
                "ScaleAdmission",
                GroupResource {
                    group: "example.com",
                    resource: "widgets",
                },
                &attrs.name,
                "unlucky replicas",
            ));
        }
        Ok(())
    }
}

#[test]
fn scale_admission_sees_and_mutates_the_full_scale_on_put_patch_and_apply() {
    let plugin = Arc::new(ScaleAdmission::default());
    let api = api().with_admission_plugin(plugin.clone());
    create_crd(&api);
    assert_eq!(post(&api, WIDGETS, &widget("w", 2)).0, 201);
    let w = format!("{WIDGETS}/w");
    let mut st = get_json(&api, &w, JSON).1;
    st["status"] = json!({"replicas": 2, "selector": "app=w"});
    let (code, b) = send(&api, Method::Put, &format!("{w}/status"), &st, JSON);
    assert_eq!(code, 200, "{b}");
    let scale = format!("{w}/scale");
    let replicas =
        |api: &ApiPipeline<MvccCacher>| get_json(api, &w, JSON).1["spec"]["replicas"].clone();

    let put = |n: i64| {
        let mut s = get_json(&api, &scale, JSON).1;
        s["spec"]["replicas"] = json!(n);
        send(&api, Method::Put, &scale, &s, JSON)
    };
    let patch = |n: i64| {
        send(
            &api,
            Method::Patch,
            &scale,
            &json!({"spec": {"replicas": n}}),
            "application/merge-patch+json",
        )
    };
    let apply = |n: i64| {
        send(
            &api,
            Method::Patch,
            &format!("{scale}?fieldManager=scaler&force=true"),
            &json!({
                "apiVersion": "autoscaling/v1", "kind": "Scale",
                "metadata": {"name": "w", "namespace": "default"},
                "spec": {"replicas": n}
            }),
            "application/apply-patch+yaml",
        )
    };
    type Write<'a> = &'a dyn Fn(i64) -> (u16, Value);
    let writes: [(&str, Write<'_>, i64); 2] = [("put", &put, 5), ("patch", &patch, 6)];
    for (verb, write, n) in writes {
        // The validating plugin rejects on the proposed replicas.
        let before = replicas(&api);
        let (code, b) = write(13);
        assert_eq!(code, 403, "{verb}: {b}");
        assert!(b["message"].as_str().unwrap().contains("unlucky"), "{b}");
        assert_eq!(replicas(&api), before, "{verb}");
        // The mutating plugin's replicas are what gets persisted.
        let (code, b) = write(n);
        assert_eq!(code, 200, "{verb}: {b}");
        assert_eq!(b["spec"]["replicas"], n * 10, "{verb}: {b}");
        assert_eq!(replicas(&api), json!(n * 10), "{verb}");
        assert_eq!(get_json(&api, &scale, JSON).1["spec"]["replicas"], n * 10);
    }
    // Upstream `structuredmerge.go:166-174` + `conversion/converter.go:195`:
    // forced CR `/scale` SSA that mutates replicas returns 500 before admission
    // or storage.
    let before_apply = replicas(&api);
    let (code, b) = apply(7);
    assert_eq!(code, 500, "apply: {b}");
    assert_eq!(replicas(&api), before_apply);
    let seen = plugin.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 8, "{seen:?}");
    // Old and proposed `Scale`s carry the status (replicas + selector).
    assert!(
        seen.contains(&"validate:1->13:2/app=w:2/app=w".to_owned()),
        "{seen:?}"
    );
    assert!(
        seen.contains(&"admit:1->5:2/app=w:2/app=w".to_owned()),
        "{seen:?}"
    );
    assert!(
        seen.contains(&"validate:1->50:2/app=w:2/app=w".to_owned()),
        "{seen:?}"
    );
    assert!(
        seen.contains(&"admit:50->6:2/app=w:2/app=w".to_owned()),
        "{seen:?}"
    );
    assert!(
        seen.contains(&"validate:50->60:2/app=w:2/app=w".to_owned()),
        "{seen:?}"
    );
}

// ---------------------------------------------------------------------------
// P0-3a: finalizer deletes are fenced on the exact CRD and instance
// ---------------------------------------------------------------------------

#[test]
fn cleanup_paused_after_listing_never_deletes_a_replacement_instance() {
    let fs = FaultStore::default();
    let a = ApiPipeline::new(fs.clone()).with_crds();
    let b = Arc::new(ApiPipeline::new(fs.inner.clone()).with_crds());
    create_crd(&a);
    assert_eq!(post(&a, WIDGETS, &widget("w", 2)).0, 201);
    let old_uid = get_json(&a, &format!("{WIDGETS}/w"), JSON).1["metadata"]["uid"].clone();
    assert_eq!(get_json(&*b, WIDGETS, JSON).0, 200);

    // `a`'s finalizer lists the instance, then pauses while `b` finishes
    // deleting the CRD (and the instance), recreates the CRD and a
    // same-named instance.
    let bb = Arc::clone(&b);
    let replaced = Arc::new(Mutex::new(Value::Null));
    let out = Arc::clone(&replaced);
    fs.hook(CR_PREFIX.to_owned(), move || {
        block_on(bb.reconcile_crds()).unwrap();
        assert_eq!(get_json(&*bb, CRD, JSON).0, 404, "b finalized the CRD");
        create_crd(&*bb);
        let (code, w) = post(&*bb, WIDGETS, &widget("w", 9));
        assert_eq!(code, 201, "{w}");
        *out.lock().unwrap() = w;
    });
    let (code, d) = json_of(call(&a, Method::Delete, CRD, &Value::Null));
    assert_eq!(code, 200, "{d}");
    assert_eq!(fs.hooks_left(), 0, "a's finalizer listed the instances");
    let replacement = replaced.lock().unwrap().clone();
    assert_ne!(replacement["metadata"]["uid"], old_uid);

    // The replacement survives `a`'s stale cleanup, in both pipelines.
    let (code, got) = get_json(&a, &format!("{WIDGETS}/w"), JSON);
    assert_eq!(code, 200, "{got}");
    assert_eq!(got["metadata"]["uid"], replacement["metadata"]["uid"]);
    assert_eq!(got["spec"]["size"], 9);
    let (code, got) = get_json(&*b, &format!("{WIDGETS}/w"), JSON);
    assert_eq!(code, 200, "{got}");
    assert_eq!(got["metadata"]["uid"], replacement["metadata"]["uid"]);
    let (_, c) = get_json(&a, CRD, JSON);
    assert!(c["metadata"]["deletionTimestamp"].is_null(), "{c}");
    assert_eq!(condition(&c, "Established").unwrap()["status"], "True");
}

#[test]
fn cleanup_paused_after_listing_honours_a_finalizer_added_meanwhile() {
    let fs = FaultStore::default();
    let api = ApiPipeline::new(fs.clone()).with_crds();
    create_crd(&api);
    assert_eq!(post(&api, WIDGETS, &widget("w", 2)).0, 201);
    // After the finalizer listed `w` (no finalizers then), a finalizer is
    // added to it: the listed revision is stale, so the cleanup must not
    // delete it but re-run and honour the finalizer.
    let inner = fs.inner.clone();
    fs.hook(CR_PREFIX.to_owned(), move || {
        let key = format!("{CR_PREFIX}default/w");
        let cur = block_on(inner.get(key.as_bytes(), None))
            .unwrap()
            .0
            .unwrap();
        let mut obj: Value = serde_json::from_slice(&cur.value).unwrap();
        obj["metadata"]["finalizers"] = json!(["example.com/hold"]);
        let mut req =
            rk_store_api::TxnRequest::put(key.into_bytes(), serde_json::to_vec(&obj).unwrap());
        req.expect = rk_store_api::ExpectRev::Exact(cur.mod_rev);
        assert!(matches!(
            block_on(inner.txn(req)).unwrap(),
            rk_store_api::TxnOutcome::Committed { .. }
        ));
    });
    let (code, d) = json_of(call(&api, Method::Delete, CRD, &Value::Null));
    assert_eq!(code, 200, "{d}");
    assert_eq!(fs.hooks_left(), 0, "the finalizer listed the instances");
    let (code, w) = get_json(&api, &format!("{WIDGETS}/w"), JSON);
    assert_eq!(code, 200, "a finalizer-held instance survives: {w}");
    assert_eq!(w["metadata"]["finalizers"], json!(["example.com/hold"]));
    assert!(w["metadata"]["deletionTimestamp"].is_string(), "{w}");
    let (_, c) = get_json(&api, CRD, JSON);
    assert_eq!(
        condition(&c, "Terminating").unwrap()["reason"],
        "InstanceDeletionCheck",
        "{c}"
    );
}

// ---------------------------------------------------------------------------
// P1-2 / P1-3: failed cleanup stays dirty; dry runs never reconcile
// ---------------------------------------------------------------------------

/// A CRD whose finalization failed on a transient instance-delete error.
fn failed_cleanup() -> (FaultStore, ApiPipeline<FaultStore>) {
    let fs = FaultStore::default();
    let api = ApiPipeline::new(fs.clone()).with_crds();
    create_crd(&api);
    assert_eq!(post(&api, WIDGETS, &widget("w", 2)).0, 201);
    fs.inject(CR_PREFIX.to_owned(), Fault::UncertainNoCommit);
    let (code, d) = json_of(call(&api, Method::Delete, CRD, &Value::Null));
    assert_eq!(code, 200, "the CRD write committed: {d}");
    assert!(
        api.crd_reconcile_pending(),
        "the failed delete keeps it dirty"
    );
    assert!(api.crd_reconcile_error().is_some());
    let w = block_on(
        fs.inner
            .get(format!("{CR_PREFIX}default/w").as_bytes(), None),
    )
    .unwrap();
    assert!(w.0.is_some(), "the instance was not deleted");
    (fs, api)
}

#[test]
fn transient_cleanup_errors_keep_the_state_dirty_and_the_next_read_finishes() {
    let (fs, api) = failed_cleanup();
    // No client write: the next read reconciles and finishes.
    assert_eq!(get_json(&api, CRD, JSON).0, 404);
    assert!(!api.crd_reconcile_pending());
    assert!(api.crd_reconcile_error().is_none());
    let w = block_on(
        fs.inner
            .get(format!("{CR_PREFIX}default/w").as_bytes(), None),
    )
    .unwrap();
    assert!(w.0.is_none());
    assert_eq!(get_json(&api, WIDGETS, JSON).0, 404);
}

#[test]
fn dry_runs_never_run_the_writing_reconcile() {
    let (fs, api) = failed_cleanup();
    let rev = fs.inner.current_revision();
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}});
    let (code, b) = post(
        &api,
        "/api/v1/namespaces/default/configmaps?dryRun=All",
        &cm,
    );
    assert_eq!(code, 201, "{b}");
    let (code, b) = json_of(call(
        &api,
        Method::Delete,
        &format!("{WIDGETS}/w?dryRun=All"),
        &Value::Null,
    ));
    assert_eq!(code, 200, "{b}");
    let (code, b) = post(&api, &format!("{WIDGETS}?dryRun=All"), &widget("x", 2));
    assert_eq!(code, 405, "the CRD is terminating: {b}");
    assert_eq!(fs.inner.current_revision(), rev, "a dry run wrote nothing");
    assert!(
        api.crd_reconcile_pending(),
        "still dirty after the dry runs"
    );
    // The next real request runs the controllers.
    assert_eq!(get_json(&api, CRD, JSON).0, 404);
    assert!(!api.crd_reconcile_pending());
    assert_ne!(fs.inner.current_revision(), rev);
}

// ---------------------------------------------------------------------------
// P1-4: CRDs in bundled built-in group-versions keep the bundle verbatim
// ---------------------------------------------------------------------------

fn openapi<S: KvStore>(api: &ApiPipeline<S>, path: &str) -> Value
where
    S::Watch: 'static,
{
    let (code, b) = get_json(api, path, JSON);
    assert_eq!(code, 200, "{path}: {b}");
    b
}

#[test]
fn crd_in_a_bundled_group_version_merges_only_its_own_openapi() {
    const LEASE: &str = "io.k8s.api.coordination.v1.Lease";
    const V3: &str = "/openapi/v3/apis/coordination.k8s.io/v1";
    let api = api();
    let mut v2 = openapi(&api, "/openapi/v2");
    v2["definitions"][LEASE]["description"] = json!("BUNDLED LEASE (v2)");
    let mut v3 = openapi(&api, V3);
    v3["components"]["schemas"][LEASE]["description"] = json!("BUNDLED LEASE (v3)");
    v3["components"]["schemas"][LEASE]["x-bundle-only"] = json!(true);
    let bundle = json!({
        "openapi_v2": v2,
        "openapi_v3": { "apis/coordination.k8s.io/v1": v3 }
    });
    api.catalog().set_openapi_bundle(Some(
        OpenApiBundle::from_json(&serde_json::to_vec(&bundle).unwrap()).unwrap(),
    ));
    let v2_before = openapi(&api, "/openapi/v2");
    let v3_before = openapi(&api, V3);
    assert_eq!(
        v3_before["components"]["schemas"][LEASE]["description"],
        "BUNDLED LEASE (v3)"
    );
    assert_eq!(
        v2_before["definitions"][LEASE]["description"],
        "BUNDLED LEASE (v2)"
    );

    let c = named_crd("coordination.k8s.io", "widgets", "widget", "Widget");
    let (code, b) = post(&api, CRDS, &c);
    assert_eq!(code, 201, "{b}");
    let crd_url = format!("{CRDS}/widgets.coordination.k8s.io");
    let (_, got) = get_json(&api, &crd_url, JSON);
    assert_eq!(condition(&got, "Established").unwrap()["status"], "True");

    let widgets = "/apis/coordination.k8s.io/v1/namespaces/{namespace}/widgets";
    let v3_during = openapi(&api, V3);
    assert!(
        v3_during["paths"]
            .get(widgets.trim_start_matches('/'))
            .is_some()
            || v3_during["paths"].get(widgets).is_some(),
        "{}",
        v3_during["paths"]
    );
    // Every bundled path and schema is served verbatim.
    for (k, v) in v3_before["paths"].as_object().unwrap() {
        assert_eq!(&v3_during["paths"][k], v, "v3 path {k}");
    }
    for (k, v) in v3_before["components"]["schemas"].as_object().unwrap() {
        assert_eq!(&v3_during["components"]["schemas"][k], v, "v3 schema {k}");
    }
    assert!(v3_during.to_string().contains("\"Widget\""));
    let v2_during = openapi(&api, "/openapi/v2");
    assert!(v2_during["paths"].get(widgets).is_some());
    for (k, v) in v2_before["paths"].as_object().unwrap() {
        assert_eq!(&v2_during["paths"][k], v, "v2 path {k}");
    }
    for (k, v) in v2_before["definitions"].as_object().unwrap() {
        assert_eq!(&v2_during["definitions"][k], v, "v2 definition {k}");
    }

    // Removing the last CRD restores the exact bundled documents.
    assert_eq!(
        json_of(call(&api, Method::Delete, &crd_url, &Value::Null)).0,
        200
    );
    assert_eq!(get_json(&api, &crd_url, JSON).0, 404);
    assert_eq!(openapi(&api, V3), v3_before);
    assert_eq!(openapi(&api, "/openapi/v2"), v2_before);
}

// ---------------------------------------------------------------------------
// P1-5: CRD watches bind to the exact key
// ---------------------------------------------------------------------------

#[test]
fn a_crd_sharing_the_key_prefix_never_ends_another_crds_watch() {
    let api = api();
    create_crd(&api);
    let au = named_crd("example.com.au", "widgets", "widget", "Widget");
    assert_eq!(post(&api, CRDS, &au).0, 201);
    let au_url = format!("{CRDS}/widgets.example.com.au");
    let mut wa = watch(&api, &format!("{WIDGETS}?watch=true"));
    assert_eq!(poll_watch(&mut wa), (Vec::new(), false));
    // Changing and deleting `widgets.example.com.au` (a key that extends
    // `widgets.example.com`'s) leaves the watch running.
    let (_, mut cur) = get_json(&api, &au_url, JSON);
    cur["metadata"]["labels"] = json!({"touched": "yes"});
    assert_eq!(send(&api, Method::Put, &au_url, &cur, JSON).0, 200);
    assert_eq!(
        json_of(call(&api, Method::Delete, &au_url, &Value::Null)).0,
        200
    );
    assert_eq!(get_json(&api, &au_url, JSON).0, 404);
    let (events, ended) = poll_watch(&mut wa);
    assert!(events.is_empty() && !ended, "{events:?} ended={ended}");
    assert_eq!(post(&api, WIDGETS, &widget("w", 2)).0, 201);
    let (events, ended) = poll_watch(&mut wa);
    assert!(!ended);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["name"], "w", "{events:?}");
    // Its own CRD still ends it.
    assert_eq!(
        json_of(call(&api, Method::Delete, CRD, &Value::Null)).0,
        200
    );
    let (_, ended) = poll_watch(&mut wa);
    assert!(ended);
}

// ---------------------------------------------------------------------------
// P1-6: `/status` through an older version keeps undeclared status fields
// ---------------------------------------------------------------------------

#[test]
fn status_through_an_older_version_keeps_status_fields_it_does_not_declare() {
    let api = api();
    let mut c = crd();
    let st = &mut c["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"];
    st["v1OnlyMetric"] = json!({"type": "integer"});
    st["detail"] = json!({"type": "object", "properties": {
        "shared": {"type": "string"}, "v1Only": {"type": "string"}
    }});
    c["spec"]["versions"][1]["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["detail"] =
        json!({"type": "object", "properties": {"shared": {"type": "string"}}});
    assert_eq!(post(&api, CRDS, &c).0, 201);
    assert_eq!(post(&api, WIDGETS, &widget("a", 2)).0, 201);
    let a1 = format!("{WIDGETS}/a");
    let ab = format!("{BETA}/a");
    let mut v1 = get_json(&api, &a1, JSON).1;
    v1["status"] = json!({
        "phase": "Pending", "v1OnlyMetric": 7,
        "detail": {"shared": "x", "v1Only": "keep"}
    });
    let (code, b) = send(&api, Method::Put, &format!("{a1}/status"), &v1, JSON);
    assert_eq!(code, 200, "{b}");

    let mut beta = get_json(&api, &ab, JSON).1;
    assert!(beta["status"].get("v1OnlyMetric").is_none(), "{beta}");
    assert_eq!(beta["status"]["detail"], json!({"shared": "x"}), "{beta}");
    beta["status"]["phase"] = json!("Ready");
    beta["status"]["detail"]["shared"] = json!("y");
    let (code, b) = send(&api, Method::Put, &format!("{ab}/status"), &beta, JSON);
    assert_eq!(code, 200, "{b}");
    let v1 = get_json(&api, &a1, JSON).1;
    assert_eq!(
        v1["status"],
        json!({
            "phase": "Ready", "v1OnlyMetric": 7,
            "detail": {"shared": "y", "v1Only": "keep"}
        }),
        "{v1}"
    );
    // A declared field removed through the old version is removed.
    let mut beta = get_json(&api, &ab, JSON).1;
    beta["status"].as_object_mut().unwrap().remove("phase");
    let (code, b) = send(
        &api,
        Method::Patch,
        &format!("{ab}/status"),
        &json!([{"op": "remove", "path": "/status/phase"}]),
        "application/json-patch+json",
    );
    assert_eq!(code, 200, "{b}");
    let v1 = get_json(&api, &a1, JSON).1;
    assert!(v1["status"].get("phase").is_none(), "{v1}");
    assert_eq!(v1["status"]["v1OnlyMetric"], 7, "{v1}");
}

// ---------------------------------------------------------------------------
// P1-12: JSON patches replacing `/metadata` (or the document) pin the RV
// ---------------------------------------------------------------------------

#[test]
fn json_patches_writing_the_resource_version_through_metadata_are_pinned() {
    let api = api();
    create_crd(&api);
    assert_eq!(post(&api, WIDGETS, &widget("w", 2)).0, 201);
    let w = format!("{WIDGETS}/w");
    let stale = get_json(&api, &w, JSON).1;
    let mut cur = stale.clone();
    cur["spec"]["size"] = json!(3);
    assert_eq!(send(&api, Method::Put, &w, &cur, JSON).0, 200);
    let fresh = get_json(&api, &w, JSON).1;
    assert_ne!(
        fresh["metadata"]["resourceVersion"],
        stale["metadata"]["resourceVersion"]
    );
    let jp = "application/json-patch+json";

    let mut meta = stale["metadata"].clone();
    meta["labels"]["patched"] = json!("yes");
    let (code, b) = send(
        &api,
        Method::Patch,
        &w,
        &json!([{"op": "replace", "path": "/metadata", "value": meta}]),
        jp,
    );
    assert_eq!(code, 409, "{b}");
    let mut doc = stale.clone();
    doc["spec"]["size"] = json!(4);
    let (code, b) = send(
        &api,
        Method::Patch,
        &w,
        &json!([{"op": "replace", "path": "", "value": doc}]),
        jp,
    );
    // Pinned too (or refused outright): never applied over the fresh object.
    assert!((400..500).contains(&code), "{code} {b}");
    assert_eq!(get_json(&api, &w, JSON).1, fresh, "nothing was written");

    // At the current resourceVersion the same patch applies.
    let mut meta = fresh["metadata"].clone();
    meta["labels"]["patched"] = json!("yes");
    let (code, b) = send(
        &api,
        Method::Patch,
        &w,
        &json!([{"op": "replace", "path": "/metadata", "value": meta}]),
        jp,
    );
    assert_eq!(code, 200, "{b}");
    assert_eq!(b["metadata"]["labels"]["patched"], "yes");
}

#[test]
fn crd_scale_patch_honors_field_validation_strict_and_warn() {
    let api = api();
    create_crd(&api);
    let mut w_obj = widget("w-scale", 2);
    w_obj["spec"]["replicas"] = json!(3);
    assert_eq!(post(&api, WIDGETS, &w_obj).0, 201);
    let scale = format!("{WIDGETS}/w-scale/scale");
    let jp = "application/json-patch+json";
    let mp = "application/merge-patch+json";

    // Strict mode rejects unknown field `spec.repilcas` on root replacement with 422 Invalid; replicas untouched.
    let typo_root = br#"[{"op":"replace","path":"","value":{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"w-scale"},"spec":{"repilcas":5}}}]"#;
    let (code, err) = json_of(call_raw(
        &api,
        Method::Patch,
        &format!("{scale}?fieldValidation=Strict"),
        typo_root,
        jp,
        JSON,
    ));
    assert_eq!(code, 422, "Strict root replace typo should be 422: {err}");
    assert_eq!(err["reason"], "Invalid", "{err}");
    let (_, cur_scale) = get_json(&api, &scale, JSON);
    assert_eq!(
        cur_scale["spec"]["replicas"], 3,
        "replicas must be untouched: {cur_scale}"
    );

    // Strict mode also rejects unknown field on merge-patch `/scale`.
    let (code, err) = json_of(call_raw(
        &api,
        Method::Patch,
        &format!("{scale}?fieldValidation=Strict"),
        br#"{"spec":{"repilcas":5}}"#,
        mp,
        JSON,
    ));
    assert_eq!(code, 422, "Strict merge-patch typo should be 422: {err}");
    assert_eq!(err["reason"], "Invalid", "{err}");
    let (_, cur_scale) = get_json(&api, &scale, JSON);
    assert_eq!(
        cur_scale["spec"]["replicas"], 3,
        "replicas must remain 3: {cur_scale}"
    );

    // Warn mode returns 200 OK with a Warning header for unknown field `spec.repilcas`.
    let reply = call_raw(
        &api,
        Method::Patch,
        &format!("{scale}?fieldValidation=Warn"),
        br#"{"spec":{"replicas":4,"repilcas":5}}"#,
        mp,
        JSON,
    );
    let RestReply::Response(resp) = reply else {
        panic!("expected Response reply");
    };
    assert_eq!(resp.code, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert!(
        resp.warnings.iter().any(|w| w.contains("repilcas")),
        "expected unknown-field warning for repilcas, got: {:?}",
        resp.warnings
    );
    let out: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(out["spec"]["replicas"], 4, "{out}");

    // Ignore mode returns 200 OK with no warnings.
    let reply = call_raw(
        &api,
        Method::Patch,
        &format!("{scale}?fieldValidation=Ignore"),
        br#"{"spec":{"replicas":6,"repilcas":5}}"#,
        mp,
        JSON,
    );
    let RestReply::Response(resp) = reply else {
        panic!("expected Response reply");
    };
    assert_eq!(resp.code, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert!(
        resp.warnings.is_empty(),
        "Ignore must emit no warnings: {:?}",
        resp.warnings
    );
}

#[test]
fn crd_scale_patch_missing_api_version_succeeds_and_stamps_canonical() {
    let api = api();
    create_crd(&api);
    assert_eq!(post(&api, WIDGETS, &widget("w-scale-av", 2)).0, 201);
    let scale = format!("{WIDGETS}/w-scale-av/scale");
    let jp = "application/json-patch+json";

    for (label, target, replicas) in [
        ("Ignore", format!("{scale}?fieldValidation=Ignore"), 3),
        ("Warn", format!("{scale}?fieldValidation=Warn"), 4),
        ("Strict", format!("{scale}?fieldValidation=Strict"), 5),
    ] {
        let body = format!(
            r#"[{{"op":"replace","path":"","value":{{"kind":"Scale","metadata":{{"name":"w-scale-av"}},"spec":{{"replicas":{replicas}}}}}}}]"#
        );
        let (code, out) = json_of(call_raw(
            &api,
            Method::Patch,
            &target,
            body.as_bytes(),
            jp,
            JSON,
        ));
        assert_eq!(
            code, 200,
            "CR /scale JSON patch root replace omitting apiVersion ({label}) expected 200 OK: {out}"
        );
        assert_eq!(out["apiVersion"], "autoscaling/v1", "{label}: {out}");
        assert_eq!(out["kind"], "Scale", "{label}: {out}");
        assert_eq!(out["spec"]["replicas"], replicas, "{label}: {out}");
    }

    let (code, cur_scale) = get_json(&api, &scale, JSON);
    assert_eq!(code, 200);
    assert_eq!(cur_scale["spec"]["replicas"], 5, "{cur_scale}");
}

#[test]
fn crd_main_and_status_patch_type_meta_and_array_root_semantics() {
    let api = api();
    create_crd(&api);
    let mut w_obj = widget("w-patch", 2);
    w_obj["spec"]["color"] = json!("sentinel-cr-secret-color");
    assert_eq!(post(&api, WIDGETS, &w_obj).0, 201);
    let w = format!("{WIDGETS}/w-patch");
    let w_status = format!("{w}/status");
    let jp = "application/json-patch+json";
    let mp = "application/merge-patch+json";

    // Main CR rejects array root AND mismatched non-empty kind with 422 Invalid.
    let main_bad_cases: &[(&str, &str, &[u8])] = &[
        (
            "array-root",
            jp,
            br#"[{"op":"replace","path":"","value":[]}]"#,
        ),
        (
            "jp-bad-kind-root",
            jp,
            br#"[{"op":"replace","path":"","value":{"apiVersion":"example.com/v1","kind":"NoSuchKind","metadata":{"name":"w-patch"}}}]"#,
        ),
        (
            "jp-bad-kind-field",
            jp,
            br#"[{"op":"replace","path":"/kind","value":"NoSuchKind"}]"#,
        ),
        (
            "mp-bad-kind",
            mp,
            br#"{"kind":"NoSuchKind"}"#,
        ),
    ];
    for (label, ct, body) in main_bad_cases {
        let (code, err) = json_of(call_raw(&api, Method::Patch, &w, body, ct, JSON));
        assert_eq!(
            code, 422,
            "CR main {label} expected 422 Invalid, got {code}: {err}"
        );
        assert_eq!(err["reason"], "Invalid", "CR main {label}: {err}");
        let raw_err = err.to_string();
        assert!(
            !raw_err.contains("sentinel-cr-secret-color"),
            "CR main {label} leaked unrelated stored CR field: {raw_err}"
        );
    }

    // CR /status rejects array root and malformed TypeMeta (removed/empty/non-string kind or apiVersion) with 422 Invalid (no leak).
    let status_bad_cases: &[(&str, &str, &[u8])] = &[
        (
            "array-root",
            jp,
            br#"[{"op":"replace","path":"","value":[]}]"#,
        ),
        (
            "mp-remove-kind",
            mp,
            br#"{"kind":null,"status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "mp-empty-kind",
            mp,
            br#"{"kind":"","status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "mp-nonstring-kind",
            mp,
            br#"{"kind":17,"status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "mp-remove-apiVersion",
            mp,
            br#"{"apiVersion":null,"status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "mp-nonstring-apiVersion",
            mp,
            br#"{"apiVersion":17,"status":{"phase":"ShouldReject"}}"#,
        ),
    ];
    for (label, ct, body) in status_bad_cases {
        let (code, err) = json_of(call_raw(&api, Method::Patch, &w_status, body, ct, JSON));
        assert_eq!(
            code, 422,
            "CR /status {label} expected 422 Invalid, got {code}: {err}"
        );
        assert_eq!(err["reason"], "Invalid", "CR /status {label}: {err}");
        assert!(
            !err.to_string().contains("sentinel-cr-secret-color"),
            "CR /status {label} leaked stored CR field: {err}"
        );
    }

    // CR /status root replacement omitting metadata.resourceVersion returns 422 Invalid
    // with cause field metadata.resourceVersion (and removing RV via merge/JSON patch does too).
    let status_missing_rv_cases: &[(&str, &str, &[u8])] = &[
        (
            "jp-root-omit-rv",
            jp,
            br#"[{"op":"replace","path":"","value":{"apiVersion":"example.com/v1beta1","kind":"Widget","metadata":{"name":"w-patch"},"status":{"replicas":7,"phase":"Ready"}}}]"#,
        ),
        (
            "mp-clear-rv",
            mp,
            br#"{"metadata":{"resourceVersion":null},"status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "jp-remove-rv",
            jp,
            br#"[{"op":"remove","path":"/metadata/resourceVersion"},{"op":"add","path":"/status","value":{"phase":"ShouldReject"}}]"#,
        ),
    ];
    for (label, ct, body) in status_missing_rv_cases {
        let (code, err) = json_of(call_raw(&api, Method::Patch, &w_status, body, ct, JSON));
        assert_eq!(
            code, 422,
            "CR /status {label} expected 422 Invalid, got {code}: {err}"
        );
        assert_eq!(err["reason"], "Invalid", "CR /status {label}: {err}");
        let causes = err["details"]["causes"]
            .as_array()
            .unwrap_or_else(|| panic!("CR /status {label} 422 must include details.causes: {err}"));
        assert!(
            causes
                .iter()
                .any(|c| c["field"] == "metadata.resourceVersion"),
            "CR /status {label} expected cause field metadata.resourceVersion: {err}"
        );
    }

    // CR /status accepts mismatched non-empty kind (200 OK), preserving stored TypeMeta and spec.
    let cur_rv = get_json(&api, &w, JSON).1["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let bad_kind_root = format!(
        r#"[{{"op":"replace","path":"","value":{{"apiVersion":"example.com/v1","kind":"NoSuchKind","metadata":{{"name":"w-patch","resourceVersion":"{cur_rv}"}},"status":{{"phase":"FromBadKindRoot"}}}}}}]"#
    );
    let status_bad_kind_cases: &[(&str, &str, &[u8], &str)] = &[
        (
            "jp-bad-kind-root",
            jp,
            bad_kind_root.as_bytes(),
            "FromBadKindRoot",
        ),
        (
            "jp-bad-kind-field",
            jp,
            br#"[{"op":"replace","path":"/kind","value":"NoSuchKind"},{"op":"replace","path":"/status/phase","value":"FromBadKindField"}]"#,
            "FromBadKindField",
        ),
        (
            "mp-bad-kind",
            mp,
            br#"{"kind":"NoSuchKind","status":{"phase":"FromBadKindMerge"}}"#,
            "FromBadKindMerge",
        ),
    ];
    for (label, ct, body, want_phase) in status_bad_kind_cases {
        let (code, out) = json_of(call_raw(&api, Method::Patch, &w_status, body, ct, JSON));
        assert_eq!(
            code, 200,
            "CR /status {label} expected 200 OK, got {code}: {out}"
        );
        assert_eq!(out["apiVersion"], "example.com/v1", "{label}: {out}");
        assert_eq!(out["kind"], "Widget", "{label}: {out}");
        assert_eq!(out["status"]["phase"], *want_phase, "{label}: {out}");
        assert_eq!(
            out["spec"]["color"], "sentinel-cr-secret-color",
            "{label} must preserve spec: {out}"
        );
    }

    // CR /status root replacement with stale resourceVersion returns 409 Conflict.
    let stale_body = format!(
        r#"[{{"op":"replace","path":"","value":{{"apiVersion":"example.com/v1beta1","kind":"Widget","metadata":{{"name":"w-patch","resourceVersion":"{cur_rv}"}},"status":{{"replicas":7,"phase":"Ready"}}}}}}]"#
    );
    let (code, conflict) = json_of(call_raw(
        &api,
        Method::Patch,
        &w_status,
        stale_body.as_bytes(),
        jp,
        JSON,
    ));
    assert_eq!(
        code, 409,
        "CR /status stale RV root replace expected 409 Conflict: {conflict}"
    );

    // CR /status accepts alternate served version (v1beta1 on v1 endpoint) when supplying current RV and updates status.replicas: 7.
    let fresh_rv = get_json(&api, &w, JSON).1["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let alt_ver_body = format!(
        r#"[{{"op":"replace","path":"","value":{{"apiVersion":"example.com/v1beta1","kind":"Widget","metadata":{{"name":"w-patch","resourceVersion":"{fresh_rv}"}},"status":{{"replicas":7,"phase":"Ready"}}}}}}]"#
    );
    let (code, out) = json_of(call_raw(
        &api,
        Method::Patch,
        &w_status,
        alt_ver_body.as_bytes(),
        jp,
        JSON,
    ));
    assert_eq!(
        code, 200,
        "CR /status alternate served version expected 200 OK: {out}"
    );
    assert_eq!(out["apiVersion"], "example.com/v1", "{out}");
    assert_eq!(out["kind"], "Widget", "{out}");
    assert_eq!(out["status"]["replicas"], 7, "{out}");
    assert_eq!(out["status"]["phase"], "Ready", "{out}");

    // Stored CR spec was untouched by all /status patches and main rejections.
    let (code, cur) = get_json(&api, &w, JSON);
    assert_eq!(code, 200);
    assert_eq!(cur["spec"]["color"], "sentinel-cr-secret-color", "{cur}");
    assert_eq!(cur["status"]["replicas"], 7, "{cur}");
}

#[test]
fn crd_status_cross_version_patch_applies_submitted_version_default() {
    let api = api();
    let mut c = crd();
    // Give v1 and v1beta1 distinct defaults for status.phase ("stable" vs "beta").
    for ver in c["spec"]["versions"].as_array_mut().unwrap() {
        let default_phase = if ver["name"] == "v1beta1" {
            "beta"
        } else {
            "stable"
        };
        ver["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["phase"] = json!({
            "type": "string",
            "default": default_phase
        });
    }
    assert_eq!(post(&api, CRDS, &c).0, 201);
    assert_eq!(post(&api, WIDGETS, &widget("w-xver-def", 2)).0, 201);
    let w = format!("{WIDGETS}/w-xver-def");
    let w_status = format!("{w}/status");
    let cur_rv = get_json(&api, &w, JSON).1["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();

    // Submit a v1beta1 root replacement with status: {} and current RV to the v1 /status endpoint.
    let body = format!(
        r#"[{{"op":"replace","path":"","value":{{"apiVersion":"example.com/v1beta1","kind":"Widget","metadata":{{"name":"w-xver-def","resourceVersion":"{cur_rv}"}},"status":{{}}}}}}]"#
    );
    let (code, out) = json_of(call_raw(
        &api,
        Method::Patch,
        &w_status,
        body.as_bytes(),
        "application/json-patch+json",
        JSON,
    ));
    assert_eq!(
        code, 200,
        "cross-version CR /status patch expected 200 OK: {out}"
    );
    assert_eq!(out["apiVersion"], "example.com/v1", "{out}");
    assert_eq!(out["kind"], "Widget", "{out}");
    assert_eq!(
        out["status"]["phase"], "beta",
        "cross-version CR /status patch must apply v1beta1 default ('beta'), not v1 default ('stable'): {out}"
    );

    let (code, persisted) = get_json(&api, &w, JSON);
    assert_eq!(code, 200, "{persisted}");
    assert_eq!(persisted["status"]["phase"], "beta", "{persisted}");
}

#[test]
fn crd_patch_copy_from_stored_field_never_leaks_in_422_status() {
    let api = api();
    create_crd(&api);
    let sentinel = "sentinel-cr-copy-r4-secret";
    let mut w_obj = widget("w-copy", 2);
    w_obj["spec"]["color"] = json!(sentinel);
    assert_eq!(post(&api, WIDGETS, &w_obj).0, 201);
    let w = format!("{WIDGETS}/w-copy");
    let jp = "application/json-patch+json";

    let cases: &[(&str, &str, &[u8])] = &[
        (
            "copy-into-kind",
            &w,
            br#"[{"op":"copy","from":"/spec/color","path":"/kind"}]"#,
        ),
        (
            "copy-into-apiVersion",
            &w,
            br#"[{"op":"copy","from":"/spec/color","path":"/apiVersion"}]"#,
        ),
        (
            "copy-into-bad-metadata-labels",
            &w,
            br#"[{"op":"copy","from":"/spec/color","path":"/metadata/labels"}]"#,
        ),
        (
            "copy-into-bad-metadata-timestamp",
            &w,
            br#"[{"op":"copy","from":"/spec/color","path":"/metadata/creationTimestamp"}]"#,
        ),
        (
            "copy-into-bad-spec-replicas-type",
            &w,
            br#"[{"op":"copy","from":"/spec/color","path":"/spec/replicas"}]"#,
        ),
    ];
    for (label, target, body) in cases {
        let (code, err) = json_of(call_raw(&api, Method::Patch, target, body, jp, JSON));
        assert_eq!(
            code, 422,
            "CR {label} expected 422 Invalid, got {code}: {err}"
        );
        assert_eq!(err["reason"], "Invalid", "CR {label}: {err}");
        let raw_err = err.to_string();
        assert!(
            !raw_err.contains(sentinel),
            "CR {label} leaked stored CR sentinel in 422 Status: {raw_err}"
        );
    }
}

// Astra R5 P1-1: a CR `/status` PATCH whose patched `apiVersion` is not a
// declared group/version of the CRD (undeclared version, wrong group,
// group-less) is a `422 Invalid` decode error (upstream `converter.go`
// `request to convert CR from an invalid group/version`), never a `200`
// that falls back to the endpoint schema; the stored object is untouched.
#[test]
fn crd_status_patch_rejects_undeclared_api_version() {
    let api = api();
    let mut c = crd();
    // A declared-but-unserved version is still a valid conversion source
    // upstream (`validVersions` holds every `spec.versions[*]`).
    c["spec"]["versions"][1]["served"] = json!(false);
    assert_eq!(post(&api, CRDS, &c).0, 201);
    let mut w_obj = widget("w-undeclared", 2);
    w_obj["spec"]["color"] = json!("sentinel-undeclared-stored-color");
    assert_eq!(post(&api, WIDGETS, &w_obj).0, 201);
    let w = format!("{WIDGETS}/w-undeclared");
    let w_status = format!("{w}/status");
    let jp = "application/json-patch+json";
    let mp = "application/merge-patch+json";
    let (code, before) = get_json(&api, &w, JSON);
    assert_eq!(code, 200, "{before}");

    let cases: &[(&str, &str, &[u8])] = &[
        (
            "mp-undeclared-version",
            mp,
            br#"{"apiVersion":"example.com/v99","status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "mp-wrong-group",
            mp,
            br#"{"apiVersion":"other.example.com/v1","status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "mp-group-less",
            mp,
            br#"{"apiVersion":"v1","status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "jp-undeclared-version",
            jp,
            br#"[{"op":"replace","path":"/apiVersion","value":"example.com/v99"},{"op":"add","path":"/status","value":{"phase":"ShouldReject"}}]"#,
        ),
        (
            "jp-wrong-group",
            jp,
            br#"[{"op":"replace","path":"/apiVersion","value":"other.example.com/v1"},{"op":"add","path":"/status","value":{"phase":"ShouldReject"}}]"#,
        ),
        (
            "jp-copy-stored-field-into-apiVersion",
            jp,
            br#"[{"op":"copy","from":"/spec/color","path":"/apiVersion"},{"op":"add","path":"/status","value":{"phase":"ShouldReject"}}]"#,
        ),
    ];
    for (label, ct, body) in cases {
        let (code, err) = json_of(call_raw(&api, Method::Patch, &w_status, body, ct, JSON));
        assert_eq!(
            code, 422,
            "CR /status {label} expected 422 Invalid, got {code}: {err}"
        );
        assert_eq!(err["reason"], "Invalid", "CR /status {label}: {err}");
        assert!(
            !err.to_string().contains("sentinel-undeclared-stored-color"),
            "CR /status {label} leaked a stored CR field: {err}"
        );
        let (code, cur) = get_json(&api, &w, JSON);
        assert_eq!(code, 200, "{cur}");
        assert_eq!(
            cur, before,
            "CR /status {label} must not change the stored object"
        );
    }

    // The declared-but-unserved v1beta1 is accepted as a source version.
    let (code, out) = json_of(call_raw(
        &api,
        Method::Patch,
        &w_status,
        br#"{"apiVersion":"example.com/v1beta1","status":{"phase":"FromUnserved"}}"#,
        mp,
        JSON,
    ));
    assert_eq!(code, 200, "declared-but-unserved source version: {out}");
    assert_eq!(out["apiVersion"], "example.com/v1", "{out}");
    assert_eq!(out["status"]["phase"], "FromUnserved", "{out}");
}

const STORED_SECRET_CANARY: &str = "STORED_SECRET_CANARY_999";

async fn handle_async(
    api: &ApiPipeline<MvccCacher>,
    method: Method,
    target: &str,
    body: &[u8],
    content_type: &str,
) -> (u16, Value) {
    let id = rk_client_api::Identity::new("system:admin").with_group("system:masters");
    let reply = api
        .handle(&rk_apiserver::rest::RestRequest {
            method,
            target,
            accept: JSON,
            content_type,
            body,
            identity: &id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    let r = reply.into_response().unwrap();
    (
        r.code,
        serde_json::from_slice(&r.body).unwrap_or(Value::Null),
    )
}

// Astra R5 P1-2: a failing conversion webhook during a cross-version CR
// `/status` PATCH is part of PATCH decoding upstream (`patch.go`), so it is
// a sanitized `422 Invalid` citing only the submitted patch — never a `500`
// and never the webhook's message (which here quotes a stored field value).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_status_cross_version_patch_conversion_failure_is_sanitized_422() {
    use crate::admission_policy_webhooks::{ca_b64, conversion_spec, ok, pipeline, pki, serve};
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review: &Value| {
            let objs = review["request"]["objects"].to_string();
            ok(json!({
                "apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
                "response": {"uid": review["request"]["uid"], "result": {
                    "status": "Failure",
                    "message": format!("refusing {STORED_SECRET_CANARY} conversion of {objs}")
                }}
            }))
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let mut c = crd();
    c["spec"]["conversion"] = conversion_spec(&mock, &ca_b64(&p))["conversion"].clone();
    let raw = serde_json::to_vec(&c).unwrap();
    let (code, b) = handle_async(&api, Method::Post, CRDS, &raw, JSON).await;
    assert_eq!(code, 201, "{b}");
    // Created and read at the storage version (v1): no conversion needed.
    let mut w_obj = widget("w-conv-fail", 2);
    w_obj["spec"]["color"] = json!(STORED_SECRET_CANARY);
    let raw = serde_json::to_vec(&w_obj).unwrap();
    let (code, b) = handle_async(&api, Method::Post, WIDGETS, &raw, JSON).await;
    assert_eq!(code, 201, "{b}");
    let w = format!("{WIDGETS}/w-conv-fail");
    let w_status = format!("{w}/status");
    let (code, before) = handle_async(&api, Method::Get, &w, b"", "").await;
    assert_eq!(code, 200, "{before}");

    let cases: &[(&str, &str, &[u8])] = &[
        (
            "merge-patch",
            "application/merge-patch+json",
            br#"{"apiVersion":"example.com/v1beta1","status":{"phase":"ShouldReject"}}"#,
        ),
        (
            "json-patch",
            "application/json-patch+json",
            br#"[{"op":"replace","path":"/apiVersion","value":"example.com/v1beta1"},{"op":"add","path":"/status","value":{"phase":"ShouldReject"}}]"#,
        ),
    ];
    for (label, ct, body) in cases {
        let (code, err) = handle_async(&api, Method::Patch, &w_status, body, ct).await;
        assert_eq!(
            code, 422,
            "{label}: failed cross-version /status conversion must be 422 Invalid: {err}"
        );
        assert_eq!(err["reason"], "Invalid", "{label}: {err}");
        assert!(
            !err.to_string().contains(STORED_SECRET_CANARY),
            "{label}: 422 leaked webhook text / stored field: {err}"
        );
        let (code, cur) = handle_async(&api, Method::Get, &w, b"", "").await;
        assert_eq!(code, 200, "{cur}");
        assert_eq!(cur, before, "{label}: stored object must be unchanged");
    }
    assert!(
        mock.count("/convert") >= 2,
        "the conversion webhook must have been consulted"
    );
}
