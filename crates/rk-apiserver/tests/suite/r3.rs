//! Regression tests for the R3 review findings (one section per finding;
//! the HTTP-only `Impersonate-*` ingress check lives in `http.rs` and the
//! non-tokio `LoopbackWatch` deadline in `loopback.rs`).
//!
//! Races are made deterministic with [`HookStore`]: an `MvccCacher` wrapper
//! that runs a one-shot "concurrent writer" right after the first range read
//! of a chosen prefix.

use core::future::Future;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use rk_apiserver::auth::{BoundFuture, BoundObjectSource};
use rk_apiserver::rest::RestReply;
use rk_apiserver::{
    ApiError, ApiPipeline, Authenticator, Authorizer, AuthzAttributes, ChainAuthenticator,
    Credentials, Decision, registry,
};
use rk_authn::{
    AuthenticatorChain, IssueTokenParams, KubernetesClaims, ServiceAccountTokenAuthenticator,
    SigningKey, SigningKeyRing,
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

use crate::common::{call, call_as, call_raw, drain, json_of};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

type Hook = Box<dyn FnOnce() + Send>;

/// `MvccCacher` wrapper running a one-shot hook right after the first
/// `list_page` of an armed prefix (a writer racing the pipeline's read).
#[derive(Clone, Default)]
struct HookStore {
    inner: MvccCacher,
    hook: Arc<Mutex<Option<(String, Hook)>>>,
}

impl HookStore {
    fn arm(&self, prefix: String, f: impl FnOnce() + Send + 'static) {
        *self.hook.lock().unwrap() = Some((prefix, Box::new(f)));
    }

    fn armed(&self) -> bool {
        self.hook.lock().unwrap().is_some()
    }

    fn fire(&self, prefix: &[u8]) {
        let hook = {
            let mut g = self.hook.lock().unwrap();
            if g.as_ref().is_some_and(|(p, _)| p.as_bytes() == prefix) {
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

impl KvStore for HookStore {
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

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        self.inner.get(key, at)
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        let page = self.inner.list_page(prefix, start_after, limit, at).await;
        self.fire(prefix);
        page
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

type Api = ApiPipeline<MvccCacher>;

fn api() -> Api {
    ApiPipeline::new(MvccCacher::new())
}

fn req<S: KvStore>(a: &ApiPipeline<S>, m: Method, p: &str, body: Value) -> (u16, Value)
where
    S::Watch: 'static,
{
    json_of(call(a, m, p, &body))
}

fn req_as<S: KvStore>(
    a: &ApiPipeline<S>,
    who: &str,
    m: Method,
    p: &str,
    body: &Value,
) -> (u16, Value)
where
    S::Watch: 'static,
{
    let raw = serde_json::to_vec(body).unwrap();
    json_of(call_as(
        a,
        &Identity::new(who),
        m,
        p,
        &raw,
        "application/json",
    ))
}

fn msg(o: &Value) -> String {
    o["message"].as_str().unwrap_or_default().to_owned()
}

const CMS: &str = "/api/v1/namespaces/ns/configmaps";
const PODS: &str = "/api/v1/namespaces/ns/pods";
const PDBS: &str = "/apis/policy/v1/namespaces/ns/poddisruptionbudgets";
const SVCS: &str = "/api/v1/namespaces/ns/services";
const RBAC: &str = "/apis/rbac.authorization.k8s.io/v1";

fn cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}, "data": {"k": name}})
}

// ---------------------------------------------------------------------------
// P1.4 RBAC snapshot pinned to one storage revision
// ---------------------------------------------------------------------------

/// `system:admin` may do anything; `alice` may only create ClusterRoles
/// (no `escalate`, so her storage RBAC must cover every rule she grants).
struct AdminAndAlice;

impl Authorizer for AdminAndAlice {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        let user = a.identity.username.as_str();
        if user == "system:admin"
            || (user == "alice" && a.verb == "create" && a.resource == "clusterroles")
        {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

fn cluster_role(name: &str, resource: &str) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
           "metadata": {"name": name},
           "rules": [{"apiGroups": [""], "resources": [resource], "verbs": ["get"]}]})
}

#[test]
fn rbac_snapshot_is_never_torn_by_a_concurrent_downgrade_and_binding() {
    let store = HookStore::default();
    let a = crate::common::fault_pipeline(store.clone()).with_authorizer(AdminAndAlice);
    let side = Arc::new(ApiPipeline::new(store.inner.clone()));
    let crs = format!("{RBAC}/clusterroles");
    let (c, o) = req(&a, Method::Post, &crs, cluster_role("big", "secrets"));
    assert_eq!(c, 201, "{o}");

    // Right after the escalation check read the ClusterRoles (where `big`
    // still grants `secrets get`), a concurrent admin downgrades `big` and
    // binds alice to it. No single revision ever gave alice `secrets get`.
    let side2 = Arc::clone(&side);
    store.arm(
        registry::CLUSTERROLES.collection_prefix(""),
        move || {
            let (c, o) = req(
                &side2,
                Method::Patch,
                &format!("{RBAC}/clusterroles/big"),
                json!({"rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]}),
            );
            assert_eq!(c, 200, "{o}");
            let (c, o) = req(
                &side2,
                Method::Post,
                &format!("{RBAC}/clusterrolebindings"),
                json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                       "metadata": {"name": "alice-big"},
                       "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "big"},
                       "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "alice"}]}),
            );
            assert_eq!(c, 201, "{o}");
        },
    );
    let (c, o) = req_as(
        &a,
        "alice",
        Method::Post,
        &crs,
        &cluster_role("mine", "secrets"),
    );
    assert!(!store.armed(), "the race was injected");
    assert_eq!(c, 403, "torn RBAC snapshot let alice escalate: {o}");

    // At the latest revision alice holds exactly `configmaps get`.
    let (c, o) = req_as(
        &a,
        "alice",
        Method::Post,
        &crs,
        &cluster_role("mine", "secrets"),
    );
    assert_eq!(c, 403, "{o}");
    let (c, o) = req_as(
        &a,
        "alice",
        Method::Post,
        &crs,
        &cluster_role("mine", "configmaps"),
    );
    assert_eq!(c, 201, "{o}");
}

// ---------------------------------------------------------------------------
// P1.8 eviction: pinned pod RV on every delete, no double PDB charge
// ---------------------------------------------------------------------------

fn running_pod<S: KvStore>(a: &ApiPipeline<S>, name: &str)
where
    S::Watch: 'static,
{
    let p = json!({"apiVersion": "v1", "kind": "Pod",
                   "metadata": {"name": name, "labels": {"app": "x"}},
                   "spec": {"nodeName": "n1", "containers": [{"name": "c", "image": "busybox"}]}});
    let (c, mut o) = req(a, Method::Post, PODS, p);
    assert_eq!(c, 201, "{o}");
    o["status"] = json!({"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]});
    let (c, o) = req(a, Method::Put, &format!("{PODS}/{name}/status"), o);
    assert_eq!(c, 200, "{o}");
}

fn pdb<S: KvStore>(a: &ApiPipeline<S>, name: &str, app: &str, allowed: i32)
where
    S::Watch: 'static,
{
    let p = json!({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
                   "metadata": {"name": name},
                   "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": app}}}});
    let (c, mut o) = req(a, Method::Post, PDBS, p);
    assert_eq!(c, 201, "{o}");
    o["status"] = json!({"observedGeneration": 1, "disruptionsAllowed": allowed,
                         "currentHealthy": 3, "desiredHealthy": 1, "expectedPods": 3});
    let (c, o) = req(a, Method::Put, &format!("{PDBS}/{name}/status"), o);
    assert_eq!(c, 200, "{o}");
}

fn allowed<S: KvStore>(a: &ApiPipeline<S>, name: &str) -> i64
where
    S::Watch: 'static,
{
    req(a, Method::Get, &format!("{PDBS}/{name}"), Value::Null).1["status"]["disruptionsAllowed"]
        .as_i64()
        .unwrap()
}

fn evict<S: KvStore>(a: &ApiPipeline<S>, name: &str) -> (u16, Value)
where
    S::Watch: 'static,
{
    let ev = json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": name}});
    req(a, Method::Post, &format!("{PODS}/{name}/eviction"), ev)
}

/// Relabels pod `p` through a second pipeline right after the eviction
/// selected its PodDisruptionBudget.
fn relabel_after_pdb_selection(store: &HookStore, labels: Value) {
    let side = ApiPipeline::new(store.inner.clone());
    store.arm(
        registry::PODDISRUPTIONBUDGETS.collection_prefix("ns"),
        move || {
            let (c, o) = req(
                &side,
                Method::Patch,
                &format!("{PODS}/p"),
                json!({"metadata": {"labels": labels}}),
            );
            assert_eq!(c, 200, "{o}");
        },
    );
}

#[test]
fn eviction_reconciles_a_pod_changed_after_pdb_selection_without_double_charge() {
    // Labels change but the same budget still selects the pod: the pinned
    // delete conflicts, the pod is re-read, and the budget (whose
    // disruptedPods already lists it) is NOT charged a second time.
    let store = HookStore::default();
    let a = crate::common::fault_pipeline(store.clone());
    running_pod(&a, "p");
    pdb(&a, "b", "x", 2);
    relabel_after_pdb_selection(&store, json!({"app": "x", "extra": "1"}));
    let (c, o) = evict(&a, "p");
    assert!(!store.armed());
    assert_eq!(c, 201, "{o}");
    assert_eq!(allowed(&a, "b"), 1, "exactly one disruption charged");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(p["metadata"]["deletionTimestamp"].is_string(), "{p}");
    assert_eq!(p["metadata"]["labels"]["extra"], "1");
    let (_, b) = req(&a, Method::Get, &format!("{PDBS}/b"), Value::Null);
    assert!(b["status"]["disruptedPods"]["p"].is_string(), "{b}");

    // Labels change so that a budget with no disruptions left now selects
    // the pod: the stale decision must not delete it.
    let store = HookStore::default();
    let a = crate::common::fault_pipeline(store.clone());
    running_pod(&a, "p");
    pdb(&a, "b", "x", 2);
    pdb(&a, "c", "y", 0);
    relabel_after_pdb_selection(&store, json!({"app": "y"}));
    let (c, o) = evict(&a, "p");
    assert!(!store.armed());
    assert_eq!(c, 429, "{o}");
    let (c, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert_eq!(c, 200);
    assert!(
        p["metadata"]["deletionTimestamp"].is_null(),
        "pod must survive: {p}"
    );
    assert_eq!(allowed(&a, "c"), 0);
}

#[test]
fn eviction_without_matching_pdb_pins_the_observed_pod() {
    // No budget selects the pod when it is read; right after the (empty)
    // PDB selection the pod is relabelled into a budget with no disruptions
    // left. The pinned delete conflicts and the retry honours the budget.
    let store = HookStore::default();
    let a = crate::common::fault_pipeline(store.clone());
    running_pod(&a, "p");
    pdb(&a, "c", "y", 0);
    relabel_after_pdb_selection(&store, json!({"app": "y"}));
    let (c, o) = evict(&a, "p");
    assert!(!store.armed());
    assert_eq!(c, 429, "{o}");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(
        p["metadata"]["deletionTimestamp"].is_null(),
        "pod must survive: {p}"
    );
}

// ---------------------------------------------------------------------------
// P1.3 named `?watch=true` option errors are never a plain GET
// ---------------------------------------------------------------------------

/// Only `watch` is allowed, so a fallback to GET would surface as `403`.
struct WatchOnly;

impl Authorizer for WatchOnly {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.verb == "watch" || (a.identity.username == "system:admin" && a.verb != "get") {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

#[test]
fn named_watch_with_invalid_options_is_bad_request() {
    let a = api().with_authorizer(WatchOnly);
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    // Upstream single-object watches (`fieldSelector=metadata.name=a` on
    // collection or legacy `/api/v1/watch/.../a`) reject invalid watch options.
    for path in [
        format!("{CMS}?watch=true&fieldSelector=metadata.name%3Da&timeoutSeconds=notanumber"),
        format!("{CMS}?watch=1&fieldSelector=metadata.name%3Da&timeoutSeconds=notanumber"),
        format!("{CMS}?timeoutSeconds=notanumber&watch=true&fieldSelector=metadata.name%3Da"),
        format!("{CMS}?watch=true&fieldSelector=metadata.name%3Da&limit=x"),
        "/api/v1/watch/namespaces/ns/configmaps/a?timeoutSeconds=notanumber".to_owned(),
    ] {
        let reply = call(&a, Method::Get, &path, &Value::Null);
        assert!(!matches!(reply, RestReply::Watch(_)), "{path}");
        let (c, o) = json_of(reply);
        assert!(c == 400 || c == 422, "{path}: {c} {o}");
        assert_eq!(o["kind"], "Status", "{path}");
    }
    // A valid single-object watch is authorized as `watch`.
    let reply = call(
        &a,
        Method::Get,
        &format!("{CMS}?watch=true&fieldSelector=metadata.name%3Da&timeoutSeconds=5"),
        &Value::Null,
    );
    assert!(matches!(reply, RestReply::Watch(_)));
    // P0-1: a named GET carrying `?watch=true` keeps verb `get` (denied by WatchOnly).
    let (c, _) = json_of(call(
        &a,
        Method::Get,
        &format!("{CMS}/a?watch=true"),
        &Value::Null,
    ));
    assert_eq!(c, 403);
}

// ---------------------------------------------------------------------------
// P1.1 impersonation without a user is 400
// ---------------------------------------------------------------------------

#[test]
fn impersonating_groups_uid_or_extra_without_user_is_bad_request() {
    let a = api();
    let admin = Identity::new("system:admin");
    for r in [
        rk_apiserver::ImpersonationRequest {
            groups: vec!["devs".into()],
            ..Default::default()
        },
        rk_apiserver::ImpersonationRequest {
            uid: Some("u".into()),
            ..Default::default()
        },
        rk_apiserver::ImpersonationRequest {
            extra: BTreeMap::from([("scopes".to_owned(), vec!["x".to_owned()])]),
            ..Default::default()
        },
    ] {
        let e = a.impersonate(&admin, &r).unwrap_err();
        assert_eq!(e.code(), 400, "{r:?}");
        assert_eq!(e.reason(), "BadRequest");
    }
}

// ---------------------------------------------------------------------------
// P1.2 bound-object lookup only when the SA JWT authenticator runs
// ---------------------------------------------------------------------------

/// A bound-object source whose storage is down.
struct Broken;

impl BoundObjectSource for Broken {
    fn prefetch<'a>(&'a self, _c: &'a KubernetesClaims) -> BoundFuture<'a> {
        Box::pin(async { Err(ApiError::internal("etcd unavailable")) })
    }
}

#[test]
fn client_cert_wins_over_extraneous_bearer_with_failing_bound_lookup() {
    let clock = rk_authn::SystemClock;
    let ca =
        rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &clock).unwrap();
    let leaf = ca
        .sign_leaf(
            &rk_authn::LeafCertSpec::client("alice", vec!["devs".to_owned()]),
            &clock,
        )
        .unwrap();
    let sa = Arc::new(
        ServiceAccountTokenAuthenticator::new(
            "https://kubernetes.default.svc",
            Arc::new(SigningKeyRing::new(SigningKey::generate().unwrap())),
        )
        .unwrap(),
    );
    let token = sa
        .issue_token(&IssueTokenParams::new("ns", "sa", "uid-1"), &clock)
        .unwrap()
        .token;
    let chain = AuthenticatorChain::new()
        .with_x509(Arc::new(rk_authn::X509Authenticator::new(
            rk_authn::CaBundle::from_single_der(ca.cert_der()).unwrap(),
        )))
        .with_service_account(sa);
    let authn = ChainAuthenticator::new(chain, Arc::new(Broken));
    let bearer = format!("Bearer {token}");
    let certs: [&[u8]; 1] = [&leaf.cert_der];

    // Valid client certificate + extraneous SA bearer + broken storage:
    // authenticated by the certificate, storage never consulted.
    let id = block_on(authn.authenticate(&Credentials {
        client_cert_chain: &certs,
        authorization: Some(&bearer),
        x509_cache: None,
    }))
    .unwrap();
    assert_eq!(id.username, "alice");
    assert!(id.groups.iter().any(|g| g == "devs"));

    // Without the certificate the SA authenticator runs and fails closed
    // with the generic `401` (storage details never reach the caller).
    let e = block_on(authn.authenticate(&Credentials {
        client_cert_chain: &[],
        authorization: Some(&bearer),
        x509_cache: None,
    }))
    .unwrap_err();
    assert_eq!(e.code(), 401);
    assert_eq!(e.message(), "Unauthorized");
}

// ---------------------------------------------------------------------------
// P2.6 shared-storage ClusterIP / NodePort uniqueness, healthCheckNodePort
// ---------------------------------------------------------------------------

fn svc(name: &str, ty: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
           "spec": {"type": ty, "selector": {"app": "x"}, "ports": [{"port": 80}]}})
}

fn reserved<S: KvStore>(a: &ApiPipeline<S>, key: &str) -> bool {
    block_on(a.store().get(key.as_bytes(), None))
        .unwrap()
        .0
        .is_some()
}

/// `ApiPipeline::with_service_cidr`: ClusterIPs are allocated from, and
/// explicit ones validated against, the configured range instead of the
/// default one (upstream `--service-cluster-ip-range`).
#[test]
fn configured_service_cidr_drives_allocation_and_validation() {
    use core::net::{IpAddr, Ipv4Addr};

    use rk_apiserver::alloc::{IpCidr, ServiceCidr};

    let cidr = ServiceCidr::new(Ipv4Addr::new(10, 43, 0, 0), 16).unwrap();
    let a = ApiPipeline::new(MvccCacher::new()).with_service_cidr(cidr);
    let (c, o) = req(&a, Method::Post, SVCS, svc("auto", "ClusterIP"));
    assert_eq!(c, 201, "{o}");
    let auto_ip: IpAddr = o["spec"]["clusterIP"].as_str().unwrap().parse().unwrap();
    assert!(cidr.to_ip_cidr().contains_usable(auto_ip), "{o}");
    let mut s = svc("dns", "ClusterIP");
    s["spec"]["clusterIP"] = json!("10.43.0.10");
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "10.43.0.10", "{o}");
    // An address of the DEFAULT range is outside the configured one.
    let mut s = svc("default-range", "ClusterIP");
    s["spec"]["clusterIP"] = json!("10.96.0.10");
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("The range of valid IPs is 10.43.0.0/16"),
        "{o}"
    );
    // A pipeline without the setting keeps the default range.
    let d = ApiPipeline::new(MvccCacher::new());
    let mut s = svc("k3s", "ClusterIP");
    s["spec"]["clusterIP"] = json!("10.43.0.10");
    let (c, o) = req(&d, Method::Post, SVCS, s);
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("The range of valid IPs is 10.96.0.0/12"),
        "{o}"
    );
    let (c, o) = req(&d, Method::Post, SVCS, svc("auto", "ClusterIP"));
    assert_eq!(c, 201, "{o}");
    let default_ip: IpAddr = o["spec"]["clusterIP"].as_str().unwrap().parse().unwrap();
    assert!(IpCidr::default_v4().contains_usable(default_ip), "{o}");
}

#[test]
fn two_pipelines_sharing_a_store_never_allocate_duplicates() {
    use rk_apiserver::alloc::{NODE_PORT_RESERVATIONS, SERVICE_IP_RESERVATIONS};
    // Race 1: pipeline B reads the live Services, then pipeline A commits a
    // Service; B must still see A's reservations.
    // Race 2: B reads the ClusterIP reservations, then A commits; B's pick
    // of the same address loses the reservation CAS and re-allocates.
    for armed_prefix in [
        registry::SERVICES.collection_prefix(""),
        SERVICE_IP_RESERVATIONS.to_owned(),
    ] {
        let store = HookStore::default();
        let pa = Arc::new(ApiPipeline::new(store.inner.clone()));
        let pb = crate::common::fault_pipeline(store.clone());
        let pa2 = Arc::clone(&pa);
        store.arm(armed_prefix.clone(), move || {
            let (c, o) = req(&pa2, Method::Post, SVCS, svc("a", "NodePort"));
            assert_eq!(c, 201, "{o}");
        });
        let (c, b) = req(&pb, Method::Post, SVCS, svc("b", "NodePort"));
        assert!(!store.armed(), "{armed_prefix}");
        assert_eq!(c, 201, "{armed_prefix}: {b}");
        let (_, a) = req(&pa, Method::Get, &format!("{SVCS}/a"), Value::Null);
        assert_ne!(
            a["spec"]["clusterIP"], b["spec"]["clusterIP"],
            "{armed_prefix}"
        );
        assert_ne!(
            a["spec"]["ports"][0]["nodePort"], b["spec"]["ports"][0]["nodePort"],
            "{armed_prefix}"
        );
        for s in [&a, &b] {
            let ip = s["spec"]["clusterIP"].as_str().unwrap();
            assert!(
                reserved(&pa, &format!("{SERVICE_IP_RESERVATIONS}{ip}")),
                "{s}"
            );
            let port = &s["spec"]["ports"][0]["nodePort"];
            assert!(
                reserved(&pa, &format!("{NODE_PORT_RESERVATIONS}{port}")),
                "{s}"
            );
        }
    }

    // Sequential, explicit values across pipelines; delete releases.
    let shared = MvccCacher::new();
    let (pa, pb) = (ApiPipeline::new(shared.clone()), ApiPipeline::new(shared));
    let mut s = svc("x", "ClusterIP");
    s["spec"]["clusterIP"] = json!("10.96.0.50");
    assert_eq!(req(&pa, Method::Post, SVCS, s.clone()).0, 201);
    s["metadata"]["name"] = json!("y");
    let (c, o) = req(&pb, Method::Post, SVCS, s.clone());
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("provided IP is already allocated"), "{o}");
    let key = format!("{SERVICE_IP_RESERVATIONS}10.96.0.50");
    assert!(reserved(&pb, &key));
    assert_eq!(
        req(&pa, Method::Delete, &format!("{SVCS}/x"), Value::Null).0,
        200
    );
    assert!(!reserved(&pb, &key), "delete releases the reservation");
    assert_eq!(req(&pb, Method::Post, SVCS, s).0, 201);

    // A create that fails after allocation releases what it reserved.
    let mut bad = svc("z", "ClusterIP");
    bad["spec"]["clusterIP"] = json!("10.96.0.77");
    bad["spec"]["ports"][0]["port"] = json!(0);
    assert_eq!(req(&pa, Method::Post, SVCS, bad).0, 422);
    assert!(!reserved(
        &pa,
        &format!("{SERVICE_IP_RESERVATIONS}10.96.0.77")
    ));
}

fn lb_local(name: &str, hc: i64) -> Value {
    let mut s = svc(name, "LoadBalancer");
    s["spec"]["externalTrafficPolicy"] = json!("Local");
    s["spec"]["healthCheckNodePort"] = json!(hc);
    s
}

#[test]
fn explicit_health_check_node_port_collisions_are_invalid() {
    use rk_apiserver::alloc::NODE_PORT_RESERVATIONS;
    let shared = MvccCacher::new();
    let (pa, pb) = (ApiPipeline::new(shared.clone()), ApiPipeline::new(shared));
    let mut np = svc("np", "NodePort");
    np["spec"]["ports"][0]["nodePort"] = json!(30500);
    assert_eq!(req(&pa, Method::Post, SVCS, np).0, 201);
    // Same pipeline and a second pipeline: the hc port is taken.
    for p in [&pa, &pb] {
        let (c, o) = req(p, Method::Post, SVCS, lb_local("lb", 30500));
        assert_eq!(c, 422, "{o}");
        assert!(msg(&o).contains("spec.healthCheckNodePort"), "{o}");
        assert!(
            msg(&o).contains("provided port is already allocated"),
            "{o}"
        );
    }
    // A free explicit hc port is reserved; a NodePort Service on another
    // pipeline cannot take it afterwards.
    let (c, o) = req(&pa, Method::Post, SVCS, lb_local("lb", 30600));
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["healthCheckNodePort"], 30600);
    assert!(reserved(&pb, &format!("{NODE_PORT_RESERVATIONS}30600")));
    let mut np = svc("np2", "NodePort");
    np["spec"]["ports"][0]["nodePort"] = json!(30600);
    let (c, o) = req(&pb, Method::Post, SVCS, np);
    assert_eq!(c, 422, "{o}");
    // Out of range.
    let (c, o) = req(&pb, Method::Post, SVCS, lb_local("lb2", 80));
    assert_eq!(c, 422, "{o}");
}

// ---------------------------------------------------------------------------
// P1.6 / P2.3 Namespace and Deployment `/status` invariants
// ---------------------------------------------------------------------------

#[test]
fn namespace_status_phase_follows_deletion_timestamp() {
    let a = api();
    let nss = "/api/v1/namespaces";
    let (c, o) = req(
        &a,
        Method::Post,
        nss,
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "n1"}}),
    );
    assert_eq!(c, 201, "{o}");
    let put = |phase: &str| {
        let (_, mut o) = req(&a, Method::Get, &format!("{nss}/n1"), Value::Null);
        o["status"]["phase"] = json!(phase);
        req(&a, Method::Put, &format!("{nss}/n1/status"), o)
    };
    for bad in ["Terminating", "Bogus"] {
        let (c, o) = put(bad);
        assert_eq!(c, 422, "{bad}: {o}");
        assert!(msg(&o).contains("status.Phase"), "{o}");
    }
    assert_eq!(put("Active").0, 200);
    assert_eq!(
        req(&a, Method::Delete, &format!("{nss}/n1"), Value::Null).0,
        200
    );
    let (c, o) = put("Active");
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("may only be 'Terminating'"), "{o}");
    let (c, o) = put("Terminating");
    assert_eq!(c, 200, "{o}");
}

#[test]
fn deployment_status_counts_are_bounded_by_replicas() {
    let a = api();
    let deps = "/apis/apps/v1/namespaces/ns/deployments";
    let d = json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d"},
        "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "d"}},
                 "template": {"metadata": {"labels": {"app": "d"}},
                              "spec": {"containers": [{"name": "c", "image": "i"}]}}}});
    assert_eq!(req(&a, Method::Post, deps, d).0, 201);
    let put = |status: Value| {
        let (_, mut o) = req(&a, Method::Get, &format!("{deps}/d"), Value::Null);
        o["status"] = status;
        req(&a, Method::Put, &format!("{deps}/d/status"), o)
    };
    for (status, field) in [
        (
            json!({"replicas": 1, "updatedReplicas": 2}),
            "status.updatedReplicas",
        ),
        (
            json!({"replicas": 1, "readyReplicas": 2, "availableReplicas": 1}),
            "status.readyReplicas",
        ),
        (
            json!({"replicas": 2, "readyReplicas": 2, "availableReplicas": 3}),
            "status.availableReplicas",
        ),
        (json!({"replicas": -1}), "status.replicas"),
        (
            json!({"replicas": 1, "updatedReplicas": -1}),
            "status.updatedReplicas",
        ),
    ] {
        let (c, o) = put(status.clone());
        assert_eq!(c, 422, "{status}: {o}");
        assert!(msg(&o).contains(field), "{field}: {o}");
    }
    let (c, o) = put(
        json!({"replicas": 2, "updatedReplicas": 2, "readyReplicas": 2,
                            "availableReplicas": 1, "unavailableReplicas": 1}),
    );
    assert_eq!(c, 200, "{o}");
}

// ---------------------------------------------------------------------------
// P2.1 / P2.5 Table watch bookmarks and watch option validation
// ---------------------------------------------------------------------------

const TABLE: &str = "application/json;as=Table;v=v1;g=meta.k8s.io";

#[test]
fn csi_storage_capacity_table_distinguishes_unset_zero_and_canonical_quantity() {
    let a = api();
    let path = "/apis/storage.k8s.io/v1/namespaces/ns/csistoragecapacities";
    let get_table = |url: &str| {
        let (code, table) = json_of(call_raw(&a, Method::Get, url, &[], "", TABLE));
        assert_eq!(code, 200, "{table}");
        assert_eq!(table["kind"], "Table");
        table
    };
    for (name, capacity, expected) in [
        ("a", None, "<unset>"),
        ("b", Some("0"), "0"),
        ("c", Some("1.5Gi"), "1536Mi"),
    ] {
        let mut value = json!({
            "apiVersion": "storage.k8s.io/v1", "kind": "CSIStorageCapacity",
            "metadata": {"name":name}, "storageClassName":"fast",
        });
        if let Some(quantity) = capacity {
            value["capacity"] = json!(quantity);
        }
        let (code, reply) = req(&a, Method::Post, path, value);
        assert_eq!(code, 201, "{reply}");
        let table = get_table(&format!("{path}/{name}"));
        assert_eq!(table["rows"][0]["cells"], json!([name, "fast", expected]));
    }
    let list = get_table(path);
    let columns = list["columnDefinitions"].as_array().unwrap();
    assert_eq!(
        columns
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["Name", "StorageClassName", "Capacity"]
    );
    assert_eq!(columns[0]["format"], "name");
    assert_eq!(list["rows"].as_array().unwrap().len(), 3);
    assert_eq!(list["rows"][2]["cells"], json!(["c", "fast", "1536Mi"]));
}

#[test]
fn table_watch_bookmarks_keep_initial_events_end() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    for extra in ["", "&includeObject=None", "&includeObject=Object"] {
        let reply = call_raw(
            &a,
            Method::Get,
            &format!(
                "{CMS}?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan{extra}"
            ),
            &[],
            "",
            TABLE,
        );
        let evs = drain(reply).unwrap();
        let bm = evs
            .iter()
            .find(|e| e.kind == "BOOKMARK")
            .unwrap_or_else(|| panic!("{extra}: no bookmark in {evs:?}"));
        assert_eq!(bm.object["kind"], "Table", "{extra}");
        let rv = bm.object["metadata"]["resourceVersion"].as_str().unwrap();
        assert!(!rv.is_empty());
        let meta = &bm.object["rows"][0]["object"]["metadata"];
        assert_eq!(
            meta["annotations"]["k8s.io/initial-events-end"], "true",
            "{extra}: {}",
            bm.object
        );
        assert_eq!(meta["resourceVersion"], rv, "{extra}");
        // The ADDED event still carries the object row.
        assert!(
            evs.iter()
                .any(|e| e.kind == "ADDED" && e.object["kind"] == "Table")
        );
    }
}

#[test]
fn watch_option_validation_matches_upstream() {
    let a = api();
    assert_eq!(req(&a, Method::Post, CMS, cm("a")).0, 201);
    // Legacy initial snapshot without bookmarks (sendInitialEvents unset).
    for q in [
        "watch=true",
        "watch=true&resourceVersion=0",
        "watch=true&allowWatchBookmarks=false",
    ] {
        let evs = drain(call(&a, Method::Get, &format!("{CMS}?{q}"), &Value::Null))
            .unwrap_or_else(|e| panic!("{q}: {e:?}"));
        assert!(evs.iter().any(|e| e.kind == "ADDED"), "{q}: {evs:?}");
        assert!(evs.iter().all(|e| e.kind != "BOOKMARK"), "{q}: {evs:?}");
    }
    // sendInitialEvents=false needs no bookmarks either.
    let q = "watch=true&sendInitialEvents=false&allowWatchBookmarks=false&resourceVersionMatch=NotOlderThan";
    assert!(matches!(
        call(&a, Method::Get, &format!("{CMS}?{q}"), &Value::Null),
        RestReply::Watch(_)
    ));
    // An explicit sendInitialEvents=true works without allowWatchBookmarks=true
    // (upstream KEP-3157: streams initial ADDED events without a bookmark).
    let q = "watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
    let evs = drain(call(&a, Method::Get, &format!("{CMS}?{q}"), &Value::Null))
        .unwrap_or_else(|e| panic!("{q}: {e:?}"));
    assert!(evs.iter().any(|e| e.kind == "ADDED"), "{q}: {evs:?}");
    assert!(evs.iter().all(|e| e.kind != "BOOKMARK"), "{q}: {evs:?}");
    // resourceVersionMatch together with continue is forbidden.
    let q = "watch=true&sendInitialEvents=true&allowWatchBookmarks=true&resourceVersionMatch=NotOlderThan&continue=abc";
    let (c, o) = json_of(call(&a, Method::Get, &format!("{CMS}?{q}"), &Value::Null));
    assert_eq!(c, 422, "{o}");
    assert!(
        msg(&o).contains("resourceVersionMatch is forbidden when continue is provided"),
        "{o}"
    );
}

// ---------------------------------------------------------------------------
// P2.6 PVC retroactive storageClassName, legacy Secret stringData
// ---------------------------------------------------------------------------

#[test]
fn pvc_storage_class_can_be_assigned_once_when_unset() {
    let a = api();
    let pvcs = "/api/v1/namespaces/ns/persistentvolumeclaims";
    let pvc = |name: &str, ann: bool| {
        let mut p = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": name},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}});
        if ann {
            p["metadata"]["annotations"] =
                json!({"volume.beta.kubernetes.io/storage-class": "legacy"});
        }
        p
    };
    let set = |name: &str, class: &str| {
        let (_, mut o) = req(&a, Method::Get, &format!("{pvcs}/{name}"), Value::Null);
        o["spec"]["storageClassName"] = json!(class);
        req(&a, Method::Put, &format!("{pvcs}/{name}"), o)
    };
    assert_eq!(req(&a, Method::Post, pvcs, pvc("c", false)).0, 201);
    let (c, o) = set("c", "fast");
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["storageClassName"], "fast");
    let (c, o) = set("c", "slow");
    assert_eq!(c, 422, "once set it is immutable: {o}");
    // With the beta annotation only the matching upgrade is allowed.
    assert_eq!(req(&a, Method::Post, pvcs, pvc("d", true)).0, 201);
    assert_eq!(set("d", "other").0, 422);
    assert_eq!(set("d", "legacy").0, 200);
}

#[test]
fn legacy_secret_string_data_is_normalized_on_read_and_patch() {
    let a = api();
    // A pre-R2 object stored with `stringData`.
    let s = rk_api_core::Secret {
        type_meta: rk_api_meta::TypeMeta::new("v1", "Secret"),
        metadata: rk_api_meta::ObjectMeta {
            name: "legacy".into(),
            namespace: "ns".into(),
            uid: "uid-legacy".into(),
            ..rk_api_meta::ObjectMeta::default()
        },
        type_: "Opaque".into(),
        data: Some(BTreeMap::from([("kept".to_owned(), Some(b"d".to_vec()))])),
        string_data: Some(BTreeMap::from([
            ("k".to_owned(), "old".to_owned()),
            ("other".to_owned(), "x".to_owned()),
        ])),
        ..rk_api_core::Secret::default()
    };
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&s, &mut raw).unwrap();
    let key = registry::SECRETS.key("ns", "legacy");
    block_on(
        a.store()
            .txn(TxnRequest::create(Bytes::from(key.into_bytes()), raw)),
    )
    .unwrap();

    let b64 = |v: &str| base64::engine::general_purpose::STANDARD.encode(v);
    let path = "/api/v1/namespaces/ns/secrets/legacy";
    let (c, o) = req(&a, Method::Get, path, Value::Null);
    assert_eq!(c, 200, "{o}");
    assert!(o.get("stringData").is_none(), "{o}");
    assert_eq!(o["data"]["k"], b64("old"));
    assert_eq!(o["data"]["other"], b64("x"));
    assert_eq!(o["data"]["kept"], b64("d"));
    let (c, l) = req(
        &a,
        Method::Get,
        "/api/v1/namespaces/ns/secrets",
        Value::Null,
    );
    assert_eq!(c, 200);
    assert!(l["items"][0].get("stringData").is_none(), "{l}");

    // A PATCH to `data` wins over the legacy `stringData` value.
    let (c, o) = req(&a, Method::Patch, path, json!({"data": {"k": b64("new")}}));
    assert_eq!(c, 200, "{o}");
    assert!(o.get("stringData").is_none(), "{o}");
    assert_eq!(o["data"]["k"], b64("new"));
    assert_eq!(o["data"]["other"], b64("x"));
    let (_, o) = req(&a, Method::Get, path, Value::Null);
    assert_eq!(o["data"]["k"], b64("new"));
}

fn printed_table<K: rk_apiserver::ApiKind>(object: &K) -> (Vec<String>, Value) {
    let mut opts = rk_wire::TableOptions::at(125);
    opts.include_object = rk_wire::url::IncludeObject::None;
    let t = K::table(std::slice::from_ref(object), None, &opts).unwrap();
    let columns = t
        .column_definitions
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    let cells = t
        .rows
        .unwrap()
        .pop()
        .unwrap()
        .cells
        .unwrap()
        .into_iter()
        .map(|c| serde_json::from_slice(c.as_json()).unwrap())
        .collect();
    (columns, Value::Array(cells))
}

#[test]
fn admission_tables_use_counts_kinds_and_parameter_references() {
    use rk_api_admissionregistration::{
        MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, MutatingWebhookConfiguration,
        ParamKind, ParamRef, ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
        ValidatingWebhookConfiguration,
    };
    let mut webhook = MutatingWebhookConfiguration::default();
    webhook.webhooks.resize_with(2, Default::default);
    let (columns, cells) = printed_table(&webhook);
    assert_eq!(columns, ["Name", "Webhooks", "Age"]);
    assert_eq!(cells, json!(["", 2, "<unknown>"]));
    assert_eq!(
        printed_table(&ValidatingWebhookConfiguration::default()).1[1],
        0
    );
    let mut policy = ValidatingAdmissionPolicy::default();
    policy.spec.validations.resize_with(3, Default::default);
    policy.spec.param_kind = Some(Box::new(ParamKind {
        api_version: "example.com/v1".into(),
        kind: "Limit".into(),
    }));
    let (columns, cells) = printed_table(&policy);
    assert_eq!(columns, ["Name", "Validations", "ParamKind", "Age"]);
    assert_eq!(cells, json!(["", 3, "example.com/v1/Limit", "<unknown>"]));
    let (columns, cells) = printed_table(&MutatingAdmissionPolicy::default());
    assert_eq!(columns[1], "Mutations");
    assert_eq!(cells[2], "<unset>");
    let mut binding = ValidatingAdmissionPolicyBinding::default();
    binding.spec.policy_name = "guard".into();
    binding.spec.param_ref = Some(Box::new(ParamRef {
        name: "limits".into(),
        ..Default::default()
    }));
    let (columns, cells) = printed_table(&binding);
    assert_eq!(columns, ["Name", "PolicyName", "ParamRef", "Age"]);
    assert_eq!(cells[1], "guard");
    assert_eq!(cells[2], "*/limits");
    let mut mb = MutatingAdmissionPolicyBinding::default();
    mb.spec.param_ref = binding.spec.param_ref;
    mb.spec.param_ref.as_mut().unwrap().namespace = "ns".into();
    assert_eq!(printed_table(&mb).1[2], "ns/limits");
    let param = mb.spec.param_ref.as_mut().unwrap();
    param.name.clear();
    let selector = param.selector.get_or_insert_default();
    selector.match_labels = Some([("env".into(), "dev".into())].into());
    selector
        .match_expressions
        .push(rk_api_meta::LabelSelectorRequirement {
            key: "zone".into(),
            operator: "In".into(),
            values: vec!["a".into(), "b".into()],
        });
    assert_eq!(
        printed_table(&mb).1[2],
        "&LabelSelector{MatchLabels:map[string]string{env: dev,},MatchExpressions:[]LabelSelectorRequirement{LabelSelectorRequirement{Key:zone,Operator:In,Values:[a b],},},}"
    );
}

#[test]
fn resource_and_migration_tables_select_driver_pool_and_last_true_condition() {
    use rk_api_resource::{ResourceClaimTemplate, ResourceSlice};
    use rk_api_storagemigration::StorageVersionMigration;
    let mut template = ResourceClaimTemplate::default();
    template.metadata.creation_timestamp = rk_api_meta::Time::from_unix_seconds(65);
    let (columns, cells) = printed_table(&template);
    assert_eq!(columns, ["Name", "Age"]);
    assert_eq!(cells[1], "60s");
    let mut slice = ResourceSlice::default();
    slice.spec.driver = "test.io".into();
    slice.spec.pool.name = "pool-a".into();
    let (columns, cells) = printed_table(&slice);
    assert_eq!(columns, ["Name", "Node", "Driver", "Pool", "Age"]);
    assert_eq!(cells, json!(["", "", "test.io", "pool-a", "<unknown>"]));
    slice.spec.node_name = Some("node-a".into());
    assert_eq!(printed_table(&slice).1[1], "node-a");
    let mut migration = StorageVersionMigration::default();
    migration.spec.resource.resource = "pods".into();
    let (columns, cells) = printed_table(&migration);
    assert_eq!(columns, ["Name", "Resource", "Status"]);
    assert_eq!(cells, json!(["", "pods", "Unknown"]));
    migration.spec.resource.resource = "deployments".into();
    migration.spec.resource.group = "apps".into();
    for (kind, status) in [
        ("Running", "True"),
        ("Succeeded", "True"),
        ("Failed", "False"),
        ("Other", "True"),
    ] {
        migration.status.conditions.push(rk_api_meta::Condition {
            type_: kind.into(),
            status: status.into(),
            ..Default::default()
        });
    }
    assert_eq!(
        printed_table(&migration).1,
        json!(["", "deployments.apps", "Succeeded"])
    );
}
