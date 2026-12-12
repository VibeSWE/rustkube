//! Regression tests for the Astra 6.2 R1 server-side apply findings over the
//! REST layer (one test per finding; the pure structured-merge-diff and
//! YAML regressions live in `rk-ssa`'s unit tests).
//!
//! Read / write races are made deterministic with [`GetHookStore`]: an
//! `MvccCacher` wrapper that runs a one-shot "concurrent writer" right after
//! the first point read of an armed key.

use core::future::Future;
use core::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_api_meta::Time;
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_apiserver::{
    ApiPipeline, Authorizer, AuthzAttributes, Clock, Decision, PipelineConfig, registry,
};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};

pub(crate) const CMS: &str = "/api/v1/namespaces/ns/configmaps";
pub(crate) const SECRETS: &str = "/api/v1/namespaces/ns/secrets";
pub(crate) const SVCS: &str = "/api/v1/namespaces/ns/services";
pub(crate) const QUOTAS: &str = "/api/v1/namespaces/ns/resourcequotas";
pub(crate) const DEPS: &str = "/apis/apps/v1/namespaces/ns/deployments";
pub(crate) const APPLY: &str = "application/apply-patch+yaml";
pub(crate) const JSON: &str = "application/json";
pub(crate) const MERGE: &str = "application/merge-patch+json";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

type Hook = Box<dyn FnOnce() + Send>;

/// `MvccCacher` wrapper running a one-shot hook right after the first `get`
/// of an armed key (a writer racing the apply between its read and write).
#[derive(Clone, Default)]
pub(crate) struct GetHookStore {
    pub(crate) inner: MvccCacher,
    hook: Arc<Mutex<Option<(String, Hook)>>>,
}

impl GetHookStore {
    pub(crate) fn arm(&self, key: String, f: impl FnOnce() + Send + 'static) {
        *self.hook.lock().unwrap() = Some((key, Box::new(f)));
    }

    pub(crate) fn armed(&self) -> bool {
        self.hook.lock().unwrap().is_some()
    }

    fn fire(&self, key: &[u8]) {
        let hook = {
            let mut g = self.hook.lock().unwrap();
            if g.as_ref().is_some_and(|(k, _)| k.as_bytes() == key) {
                g.take()
            } else {
                None
            }
        };
        if let Some((_, f)) = hook {
            f();
        }
    }
}

impl KvStore for GetHookStore {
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
        let r = self.inner.get(key, at).await;
        self.fire(key);
        r
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        self.inner.list_page(prefix, start_after, limit, at)
    }

    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.inner.txn(req)
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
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

pub(crate) struct Reply {
    pub(crate) code: u16,
    pub(crate) body: Value,
    pub(crate) warnings: Vec<String>,
}

pub(crate) fn send_as<S: KvStore>(
    api: &ApiPipeline<S>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &[u8],
    content_type: &str,
) -> Reply
where
    S::Watch: 'static,
{
    let reply = block_on(api.handle(&RestRequest {
        method,
        target,
        accept: JSON,
        content_type,
        body,
        identity: id,
        user_agent: "kubectl/v1.37.3 (linux/amd64)",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }));
    let RestReply::Response(r) = reply else {
        panic!("unexpected streaming reply");
    };
    Reply {
        code: r.code,
        body: serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        warnings: r.warnings,
    }
}

pub(crate) fn admin() -> Identity {
    Identity::new("system:admin").with_group("system:masters")
}

pub(crate) fn send<S: KvStore>(
    api: &ApiPipeline<S>,
    m: Method,
    target: &str,
    body: &[u8],
    ct: &str,
) -> Reply
where
    S::Watch: 'static,
{
    send_as(api, &admin(), m, target, body, ct)
}

pub(crate) fn apply<S: KvStore>(api: &ApiPipeline<S>, target: &str, yaml: &str) -> Reply
where
    S::Watch: 'static,
{
    send(api, Method::Patch, target, yaml.as_bytes(), APPLY)
}

pub(crate) fn send_json<S: KvStore>(
    api: &ApiPipeline<S>,
    m: Method,
    target: &str,
    body: &Value,
) -> Reply
where
    S::Watch: 'static,
{
    let ct = if m == Method::Patch { MERGE } else { JSON };
    send(api, m, target, &serde_json::to_vec(body).unwrap(), ct)
}

pub(crate) fn get<S: KvStore>(api: &ApiPipeline<S>, target: &str) -> Value
where
    S::Watch: 'static,
{
    let r = send(api, Method::Get, target, b"", "");
    assert_eq!(r.code, 200, "{}", r.body);
    r.body
}

pub(crate) fn managed(o: &Value) -> Vec<Value> {
    o["metadata"]["managedFields"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn entry<'a>(mf: &'a [Value], manager: &str, op: &str) -> &'a Value {
    mf.iter()
        .find(|e| e["manager"] == manager && e["operation"] == op)
        .unwrap_or_else(|| panic!("no {manager}/{op} in {mf:?}"))
}

pub(crate) fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> Time {
        Time::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------
// [P1-1] The write is pinned to the revision the merge was computed from
// ---------------------------------------------------------------------------

#[test]
fn p1_1_apply_never_overwrites_a_concurrent_update() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let side = Arc::new(ApiPipeline::new(store.inner.clone()));
    let cfg = |x: &str| {
        format!(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  resourceVersion: \"\"\ndata:\n  x: \"{x}\"\n"
        )
    };
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m1"), &cfg("1"));
    assert_eq!(r.code, 201, "{}", r.body);
    // A label update lands between the apply's read and its write.
    let side2 = Arc::clone(&side);
    store.arm(registry::CONFIGMAPS.key("ns", "cm"), move || {
        let r = send_json(
            &*side2,
            Method::Patch,
            &format!("{CMS}/cm?fieldManager=labeler"),
            &json!({"metadata": {"labels": {"extra": "x"}}}),
        );
        assert_eq!(r.code, 200, "{}", r.body);
    });
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m1"), &cfg("2"));
    assert!(!store.armed(), "the concurrent writer never ran");
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"]["x"], "2");
    assert_eq!(r.body["metadata"]["labels"]["extra"], "x", "{}", r.body);
    let o = get(&api, &format!("{CMS}/cm"));
    assert_eq!(o["metadata"]["labels"]["extra"], "x");
    assert_eq!(o["data"]["x"], "2");
    let mf = managed(&o);
    assert_eq!(
        entry(&mf, "labeler", "Update")["fieldsV1"],
        json!({"f:metadata": {"f:labels": {".": {}, "f:extra": {}}}})
    );
    assert_eq!(
        entry(&mf, "m1", "Apply")["fieldsV1"],
        json!({"f:data": {"f:x": {}}})
    );
}

#[test]
fn p1_1_an_explicit_stale_resource_version_is_a_final_conflict() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m1"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  x: \"1\"\n",
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let rv = r.body["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let side = ApiPipeline::new(store.inner.clone());
    let r = send_json(
        &side,
        Method::Patch,
        &format!("{CMS}/cm?fieldManager=labeler"),
        &json!({"metadata": {"labels": {"extra": "x"}}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m1"),
        &format!(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  resourceVersion: \"{rv}\"\ndata:\n  x: \"2\"\n"
        ),
    );
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(r.body["reason"], "Conflict");
    assert_eq!(get(&api, &format!("{CMS}/cm"))["data"]["x"], "1");
}

// ---------------------------------------------------------------------------
// [P1-2] Create-on-apply with an explicit uid
// ---------------------------------------------------------------------------

#[test]
fn p1_2_create_on_apply_with_a_uid_conflicts() {
    let api = api();
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  uid: 88e00824-7f0e-11e8-94a1-c8d3ffb15800\ndata:\n  x: \"1\"\n",
    );
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(r.body["reason"], "Conflict");
    assert_eq!(
        r.body["message"],
        "Operation cannot be fulfilled on configmaps \"cm\": uid mismatch: the provided object specified uid 88e00824-7f0e-11e8-94a1-c8d3ffb15800, and no existing object was found"
    );
    assert_eq!(
        send(&api, Method::Get, &format!("{CMS}/cm"), b"", "").code,
        404
    );
}

// ---------------------------------------------------------------------------
// [P1-3] + [P2-13] `before-first-apply` after a `[]` / `[{}]` reset
// ---------------------------------------------------------------------------

#[test]
fn p1_3_first_apply_after_reset_conflicts_with_before_first_apply() {
    for reset in [json!([]), json!([{}])] {
        let api = api();
        let cm = json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "cm"}, "data": {"x": "1", "y": "2"}});
        assert_eq!(send_json(&api, Method::Post, CMS, &cm).code, 201);
        let mut o = get(&api, &format!("{CMS}/cm"));
        assert_eq!(managed(&o).len(), 1, "{o}");
        // [P2-13] Both an explicit `[]` and `[{}]` reset ownership on PUT.
        o["metadata"]["managedFields"] = reset.clone();
        let r = send_json(&api, Method::Put, &format!("{CMS}/cm"), &o);
        assert_eq!(r.code, 200, "{reset}: {}", r.body);
        assert!(managed(&r.body).is_empty(), "{reset}: {}", r.body);
        assert!(managed(&get(&api, &format!("{CMS}/cm"))).is_empty());
        // [P1-3] The first apply conflicts with the pre-existing fields.
        let cfg = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  x: \"9\"\n";
        let r = apply(&api, &format!("{CMS}/cm?fieldManager=m2"), cfg);
        assert_eq!(r.code, 409, "{reset}: {}", r.body);
        assert_eq!(
            r.body["message"],
            "Apply failed with 1 conflict: conflict with \"before-first-apply\" using v1: .data.x"
        );
        assert_eq!(get(&api, &format!("{CMS}/cm"))["data"]["x"], "1");
        let r = apply(&api, &format!("{CMS}/cm?fieldManager=m2&force=true"), cfg);
        assert_eq!(r.code, 200, "{reset}: {}", r.body);
        let mf = managed(&r.body);
        assert_eq!(
            entry(&mf, "m2", "Apply")["fieldsV1"],
            json!({"f:data": {"f:x": {}}})
        );
        assert_eq!(
            entry(&mf, "before-first-apply", "Update")["fieldsV1"],
            json!({"f:data": {".": {}, "f:y": {}}})
        );
    }
}

#[test]
fn p2_13_an_explicit_empty_managed_fields_patch_resets_too() {
    let api = api();
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm"}, "data": {"x": "1"}});
    assert_eq!(send_json(&api, Method::Post, CMS, &cm).code, 201);
    let r = send_json(
        &api,
        Method::Patch,
        &format!("{CMS}/cm"),
        &json!({"metadata": {"managedFields": []}}),
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(managed(&r.body).is_empty(), "{}", r.body);
    // An omitted list keeps the ownership.
    let cm2 = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm2"}, "data": {"x": "1"}});
    assert_eq!(send_json(&api, Method::Post, CMS, &cm2).code, 201);
    let mut o = get(&api, &format!("{CMS}/cm2"));
    o["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("managedFields");
    o["data"]["x"] = json!("2");
    let r = send_json(&api, Method::Put, &format!("{CMS}/cm2"), &o);
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(!managed(&r.body).is_empty(), "{}", r.body);
}

// ---------------------------------------------------------------------------
// [P1-4] Secret `stringData` is tracked as the converted `data`
// ---------------------------------------------------------------------------

#[test]
fn p1_4_secret_string_data_ownership_is_tracked_on_data() {
    let api = api();
    let s = json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s"},
        "stringData": {"token": "abc"}});
    let r = send_json(&api, Method::Post, &format!("{SECRETS}?fieldManager=a"), &s);
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.body["data"]["token"], "YWJj");
    let mf = managed(&r.body);
    let fields = &entry(&mf, "a", "Update")["fieldsV1"];
    assert_eq!(
        fields["f:data"],
        json!({".": {}, "f:token": {}}),
        "{fields}"
    );
    assert!(fields.get("f:stringData").is_none(), "{fields}");
    // Manager B's unforced apply of a different token conflicts with A.
    let r = apply(
        &api,
        &format!("{SECRETS}/s?fieldManager=b"),
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  token: eHl6\n",
    );
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "Apply failed with 1 conflict: conflict with \"a\" using v1: .data.token"
    );
    // PUT with `stringData` is converted before tracking too.
    let mut o = get(&api, &format!("{SECRETS}/s"));
    o["stringData"] = json!({"other": "v"});
    let r = send_json(
        &api,
        Method::Put,
        &format!("{SECRETS}/s?fieldManager=c"),
        &o,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        entry(&managed(&r.body), "c", "Update")["fieldsV1"],
        json!({"f:data": {"f:other": {}}})
    );
}

// ---------------------------------------------------------------------------
// [P2-7] Strict validation inside atomic structs
// ---------------------------------------------------------------------------

#[test]
fn p2_7_misspelled_field_inside_an_atomic_selector_is_rejected() {
    let api = api();
    for fv in ["Strict", "Warn"] {
        let r = apply(
            &api,
            &format!("{DEPS}/d?fieldManager=m&fieldValidation={fv}"),
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  selector:\n    matchLabelz:\n      app: a\n",
        );
        assert_eq!(r.code, 500, "{fv}: {}", r.body);
        assert_eq!(
            r.body["message"],
            "failed to create typed patch object (/d; apps/v1, Kind=Deployment): .spec.selector.matchLabelz: field not declared in schema"
        );
    }
}

// ---------------------------------------------------------------------------
// [P2-8] Schema zero defaults of list-map keys
// ---------------------------------------------------------------------------

#[test]
fn p2_8_service_port_without_port_reaches_validation() {
    let api = api();
    let r = apply(
        &api,
        &format!("{SVCS}/s?fieldManager=m"),
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  ports:\n  - protocol: TCP\n    targetPort: 80\n",
    );
    assert_eq!(r.code, 422, "{}", r.body);
    assert_eq!(r.body["reason"], "Invalid");
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("spec.ports[0].port"),
        "{}",
        r.body
    );
}

// ---------------------------------------------------------------------------
// [P2-9] A semantically identical apply is a true no-op
// ---------------------------------------------------------------------------

#[test]
fn p2_9_equivalent_quantity_apply_keeps_the_resource_version() {
    let t0 = 1_800_000_000;
    let now = Arc::new(AtomicI64::new(t0));
    let api = api().with_clock(TestClock(Arc::clone(&now)));
    let q = |mem: &str| {
        format!(
            "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: q\nspec:\n  hard:\n    memory: {mem}\n"
        )
    };
    let r = apply(&api, &format!("{QUOTAS}/q?fieldManager=m"), &q("2Gi"));
    assert_eq!(r.code, 201, "{}", r.body);
    let rv = r.body["metadata"]["resourceVersion"].clone();
    let time = entry(&managed(&r.body), "m", "Apply")["time"].clone();
    now.store(t0 + 3600, Ordering::SeqCst);
    let r = apply(&api, &format!("{QUOTAS}/q?fieldManager=m"), &q("2048Mi"));
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["metadata"]["resourceVersion"], rv, "{}", r.body);
    assert_eq!(entry(&managed(&r.body), "m", "Apply")["time"], time);
    let o = get(&api, &format!("{QUOTAS}/q"));
    assert_eq!(o["metadata"]["resourceVersion"], rv);
    assert_eq!(o["spec"]["hard"]["memory"], "2Gi");
    // A real change still writes and refreshes the time.
    let r = apply(&api, &format!("{QUOTAS}/q?fieldManager=m"), &q("3Gi"));
    assert_eq!(r.code, 200, "{}", r.body);
    assert_ne!(r.body["metadata"]["resourceVersion"], rv);
    assert_ne!(entry(&managed(&r.body), "m", "Apply")["time"], time);
}

// ---------------------------------------------------------------------------
// [P2-10] Server-side apply of `/scale`
// ---------------------------------------------------------------------------

pub(crate) const DEPLOYMENT: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: deployment\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: nginx\n  template:\n    metadata:\n      labels:\n        app: nginx\n    spec:\n      containers:\n      - name: nginx\n        image: nginx\n";

pub(crate) const SCALE5: &str = r#"{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"deployment"},"spec":{"replicas":5}}"#;

#[test]
fn p2_10_scale_apply_conflicts_with_the_replicas_owner() {
    let api = api();
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=apply_scale"),
        SCALE5,
    );
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "Apply failed with 1 conflict: conflict with \"apply_test\": .spec.replicas"
    );
    assert_eq!(
        get(&api, &format!("{DEPS}/deployment"))["spec"]["replicas"],
        1
    );
}

#[test]
fn p2_10_forced_scale_apply_transfers_replicas_ownership() {
    let api = api();
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=apply_scale&force=true"),
        SCALE5,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["kind"], "Scale");
    assert_eq!(r.body["spec"]["replicas"], 5);
    let o = get(&api, &format!("{DEPS}/deployment"));
    assert_eq!(o["spec"]["replicas"], 5);
    let mf = managed(&o);
    let s = entry(&mf, "apply_scale", "Apply");
    assert_eq!(s["subresource"], "scale");
    assert_eq!(s["apiVersion"], "apps/v1");
    assert_eq!(s["fieldsV1"], json!({"f:spec": {"f:replicas": {}}}));
    let t = &entry(&mf, "apply_test", "Apply")["fieldsV1"];
    assert!(t["f:spec"].get("f:replicas").is_none(), "{t}");
    assert!(t["f:spec"].get("f:template").is_some(), "{t}");
    // Re-applying the same Scale is a no-op for the owner.
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=apply_scale"),
        SCALE5,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    // The main-resource applier now conflicts with the Scale owner.
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=apply_test"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(
        r.body["message"],
        "Apply failed with 1 conflict: conflict with \"apply_scale\" with subresource \"scale\": .spec.replicas"
    );
    // A Scale configuration of another kind is rejected.
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=apply_scale"),
        r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"deployment"}}"#,
    );
    assert_eq!(r.code, 400, "{}", r.body);
    // Negative replicas are invalid.
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/scale?fieldManager=apply_scale"),
        r#"{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"deployment"},"spec":{"replicas":-1}}"#,
    );
    assert_eq!(r.code, 422, "{}", r.body);
}

// ---------------------------------------------------------------------------
// [P2-11] Per-strategy `/status` metadata
// ---------------------------------------------------------------------------

#[test]
fn p2_11_service_status_apply_may_set_annotations() {
    let api = api();
    let svc = json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s"},
        "spec": {"ports": [{"port": 80}]}});
    assert_eq!(send_json(&api, Method::Post, SVCS, &svc).code, 201);
    let r = apply(
        &api,
        &format!("{SVCS}/s/status?fieldManager=st"),
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n  annotations:\n    a: b\nspec:\n  sessionAffinity: ClientIP\n",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{SVCS}/s"));
    assert_eq!(o["metadata"]["annotations"]["a"], "b", "{o}");
    // `spec` is reset by the status strategy and never owned through it.
    assert_eq!(o["spec"]["sessionAffinity"], "None", "{o}");
    let mf = managed(&o);
    let e = entry(&mf, "st", "Apply");
    assert_eq!(e["subresource"], "status");
    assert_eq!(
        e["fieldsV1"],
        json!({"f:metadata": {"f:annotations": {"f:a": {}}}})
    );
    // A Deployment `/status` write (`deploymentStatusStrategy`) keeps the
    // request's annotations but resets `spec` and `metadata.labels`.
    let r = apply(
        &api,
        &format!("{DEPS}/deployment?fieldManager=m"),
        DEPLOYMENT,
    );
    assert_eq!(r.code, 201, "{}", r.body);
    let r = apply(
        &api,
        &format!("{DEPS}/deployment/status?fieldManager=st"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: deployment\n  annotations:\n    a: b\n  labels:\n    l: x\nspec:\n  replicas: 7\n",
    );
    assert_eq!(r.code, 200, "{}", r.body);
    let o = get(&api, &format!("{DEPS}/deployment"));
    assert_eq!(o["metadata"]["annotations"]["a"], "b", "{o}");
    assert!(o["metadata"].get("labels").is_none(), "{o}");
    assert_eq!(o["spec"]["replicas"], 1, "{o}");
    let mf = managed(&o);
    assert_eq!(
        entry(&mf, "st", "Apply")["fieldsV1"],
        json!({"f:metadata": {"f:annotations": {"f:a": {}}}})
    );
}

// ---------------------------------------------------------------------------
// [P2-12] Only storage races are retried
// ---------------------------------------------------------------------------

/// Allows everything, counting `create` checks (one per create-on-apply
/// round).
struct CountCreates(Arc<AtomicUsize>);

impl Authorizer for CountCreates {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.verb == "create" {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        Decision::Allow
    }
}

#[test]
fn p2_12_namespace_lifecycle_404_is_not_retried() {
    let creates = Arc::new(AtomicUsize::new(0));
    let cfg = AdmissionConfig::none().with_plugin(BuiltinPlugin::NamespaceLifecycle, true);
    let api = api()
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(cfg)),
        })
        .with_authorizer(CountCreates(Arc::clone(&creates)));
    let r = apply(
        &api,
        "/api/v1/namespaces/missing/configmaps/cm?fieldManager=m",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  x: \"1\"\n",
    );
    assert_eq!(r.code, 404, "{}", r.body);
    assert_eq!(r.body["reason"], "NotFound");
    assert_eq!(r.body["details"]["kind"], "namespaces", "{}", r.body);
    assert_eq!(creates.load(Ordering::SeqCst), 1, "retried a non-race 404");
}

#[test]
fn p2_12_a_create_race_is_retried_as_an_update() {
    let store = GetHookStore::default();
    let api = crate::common::fault_pipeline(store.clone());
    let side = ApiPipeline::new(store.inner.clone());
    store.arm(registry::CONFIGMAPS.key("ns", "cm"), move || {
        let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm"},
            "data": {"y": "1"}});
        assert_eq!(send_json(&side, Method::Post, CMS, &cm).code, 201);
    });
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  x: \"1\"\n",
    );
    assert!(!store.armed());
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["data"], json!({"x": "1", "y": "1"}));
}

// ---------------------------------------------------------------------------
// [P2-16] Capped duplicate-key diagnostics
// ---------------------------------------------------------------------------

#[test]
fn p2_16_duplicate_key_warnings_are_capped() {
    let api = api();
    let mut body = String::from("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n");
    for _ in 0..150 {
        body.push_str("  a: \"1\"\n");
    }
    let r = apply(&api, &format!("{CMS}/cm?fieldManager=m"), &body);
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.warnings.len(), rk_wire::json::MAX_FIELD_DIAGNOSTICS);
    let r = apply(
        &api,
        &format!("{CMS}/cm?fieldManager=m&fieldValidation=Ignore"),
        &body,
    );
    assert_eq!(r.code, 200, "{}", r.body);
    assert!(r.warnings.is_empty());
}
