//! `--shadow-read-only`: the Deployment / ReplicaSet / EndpointSlice
//! controllers shadow a cluster converged by a (live) "reference" controller
//! manager, through a wire-recording client that sees exactly what would
//! reach the network.
//!
//! * zero mutating requests reach the wire, even while the shadow
//!   controllers want to create / update / delete Pods, ReplicaSets and
//!   EndpointSlices;
//! * a converged cluster yields a zero-diff report;
//! * real divergences (missing Pod, wrong endpoint readiness / port,
//!   unexpected extra slice) are reported under the right controller;
//! * the read-only RBAC manifest is lint-clean and matches the shipped
//!   YAML, and the `SelfSubjectAccessReview` preflight flags an
//!   over-privileged identity.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_core::{Pod, Service, ServicePort};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{IntOrString, OwnerReference};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions,
    GroupVersionResource, Identity, ListOptions, ListResult, MappedWatchStream, NamespaceScope,
    ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject, RkClient,
    Subresource, UpdateOptions, WatchOptions, watch_typed_mapped,
};
use rk_controller_manager::shadow::rbac::{
    READ_VERBS, SHADOW_RBAC_RULES, WRITE_VERBS, lint_rbac_yaml, preflight_read_only,
    render_rbac_yaml,
};
use rk_controller_manager::shadow::{
    DivergenceKind, ReadOnlyClient, ShadowConfig, ShadowController, ShadowReport, Verdict,
    run_shadow,
};
use rk_controller_manager::{ControllerName, Kube};

use super::fake::FakeServer;
use super::{
    base_config, deployment, deployment_done, eventually, labels, make_ns, meta, slices_for, start,
    stop,
};

const RBAC_YAML: &str =
    include_str!("../../../../tools/dogfood-controllers-shadow-k3s/rbac-readonly.yaml");

// ---------------------------------------------------------------------------
// The "wire": everything a transport would send
// ---------------------------------------------------------------------------

/// How the wire answers `SelfSubjectAccessReview`s (`None`: forward).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Policy {
    ReadOnly,
    OverPrivileged,
}

/// Records every request that reaches it; forwards to the fake API server.
#[derive(Clone)]
struct Wire {
    inner: FakeServer,
    reads: Arc<AtomicUsize>,
    mutations: Arc<Mutex<Vec<String>>>,
    policy: Option<Policy>,
}

impl Wire {
    fn new(inner: FakeServer) -> Self {
        Self {
            inner,
            reads: Arc::default(),
            mutations: Arc::default(),
            policy: None,
        }
    }

    fn with_policy(mut self, p: Policy) -> Self {
        self.policy = Some(p);
        self
    }

    fn mutation(&self, what: String) {
        self.mutations.lock().unwrap().push(what);
    }

    fn mutations(&self) -> Vec<String> {
        self.mutations.lock().unwrap().clone()
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn ssar_answer(&self, body: &EncodedBody) -> RawObject {
        let mut v: serde_json::Value = serde_json::from_slice(body.as_slice()).unwrap();
        let verb = v
            .pointer("/spec/resourceAttributes/verb")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let allowed =
            self.policy == Some(Policy::OverPrivileged) || READ_VERBS.contains(&verb.as_str());
        v["status"] = serde_json::json!({ "allowed": allowed });
        RawObject::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap())
    }
}

impl RkClient for Wire {
    type Watch = <FakeServer as RkClient>::Watch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        RkClient::get(&self.inner, ctx, target, opts).await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        RkClient::list(&self.inner, ctx, collection, opts).await
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.mutation(format!("POST {}", collection.gvr));
        if self.policy.is_some() && collection.gvr.resource == "selfsubjectaccessreviews" {
            return Ok(self.ssar_answer(&body));
        }
        RkClient::create(&self.inner, ctx, collection, body, opts).await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.mutation(format!("PUT {}/{}", target.gvr, target.name));
        RkClient::update(&self.inner, ctx, target, body, opts).await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.mutation(format!("PATCH {}/{}", target.gvr, target.name));
        RkClient::patch(&self.inner, ctx, target, patch, opts).await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        self.mutation(format!("DELETE {}/{}", target.gvr, target.name));
        RkClient::delete(&self.inner, ctx, target, opts).await
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        self.mutation(format!("DELETE {}", collection.gvr));
        RkClient::delete_collection(&self.inner, ctx, collection, opts).await
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        RkClient::watch(&self.inner, ctx, collection, opts).await
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner
            .get_subresource(ctx, target, subresource, opts)
            .await
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.mutation(format!("PUT {}/{}/{subresource}", target.gvr, target.name));
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
            .await
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.mutation(format!(
            "PATCH {}/{}/{subresource}",
            target.gvr, target.name
        ));
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
            .await
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.mutation(format!("POST {}/{}/{subresource}", target.gvr, target.name));
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
            .await
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        watch_typed_mapped(self, ctx, namespace, opts).await
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn ctx() -> RequestContext {
    RequestContext::new(Identity::new("shadow-test"))
}

fn shadow_cfg() -> ShadowConfig {
    ShadowConfig {
        settle: Duration::from_millis(300),
        measure: Duration::from_millis(1500),
        sync_timeout: Duration::from_secs(10),
        ..ShadowConfig::default()
    }
}

fn service(ns: &str, app: &str) -> Service {
    let mut svc = Service {
        metadata: meta(ns, app),
        ..Service::default()
    };
    svc.spec.selector = Some(labels(&[("app", app)]));
    svc.spec.cluster_ip = "10.96.0.20".to_owned();
    svc.spec.cluster_ips = vec!["10.96.0.20".to_owned()];
    svc.spec.ip_families = vec!["IPv4".to_owned()];
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        target_port: IntOrString::from("http"),
        ..ServicePort::default()
    }];
    svc
}

fn ready_endpoints(server: &FakeServer, ns: &str, svc: &str) -> usize {
    slices_for(server, ns, svc)
        .iter()
        .flat_map(|s| s.endpoints.clone().unwrap_or_default())
        .filter(|e| e.conditions.ready == Some(true))
        .count()
}

/// One Deployment (3 replicas) + Service per namespace, converged by a live
/// reference controller manager that is then stopped.
async fn converged_cluster(namespaces: &[&str]) -> FakeServer {
    let server = FakeServer::new();
    let h = start(
        &server,
        base_config(&[
            ControllerName::ReplicaSet,
            ControllerName::Deployment,
            ControllerName::EndpointSlice,
        ]),
    )
    .await;
    for ns in namespaces {
        make_ns(&server, ns).await;
        server.create_obj(deployment(ns, "web", 3, "v1")).await;
        server.create_obj(service(ns, "web")).await;
    }
    for ns in namespaces {
        eventually(&server, ns, "deployment converged", || {
            deployment_done(&server, ns, "web", 3, "v1")
        })
        .await;
        eventually(&server, ns, "3 ready endpoints", || {
            ready_endpoints(&server, ns, "web") == 3
        })
        .await;
    }
    // Let trailing status writes land before the reference manager stops.
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop(h).await;
    server
}

fn divergences_in<'a>(
    report: &'a ShadowReport,
    ctrl: ShadowController,
    ns: &str,
) -> Vec<&'a rk_controller_manager::shadow::Divergence> {
    let needle = format!("/{ns}/");
    report.controllers[ctrl.as_str()]
        .divergences
        .iter()
        .filter(|d| d.object.contains(&needle))
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_refuses_every_mutating_verb_before_dispatch() {
    let server = FakeServer::new();
    make_ns(&server, "gate").await;
    let wire = Wire::new(server.clone());
    let gate = ReadOnlyClient::new(wire.clone());
    let c = ctx();
    let pods = GroupVersionResource::core_v1("pods");
    let coll = CollectionRef::namespaced(pods.clone(), "gate");
    let obj = ObjectRef::namespaced(pods, "gate", "p");
    let body = || EncodedBody::json(b"{}".to_vec());
    let refused = |r: Result<(), ClientError>| {
        let e = r.unwrap_err();
        assert!(e.is_forbidden(), "{e:?}");
        assert!(e.message().contains("read-only gate"), "{e:?}");
    };
    refused(
        gate.create(&c, &coll, body(), &CreateOptions::default())
            .await
            .map(drop),
    );
    refused(
        gate.update(&c, &obj, body(), &UpdateOptions::default())
            .await
            .map(drop),
    );
    refused(
        gate.patch(
            &c,
            &obj,
            PatchBody::merge_patch(b"{}".to_vec()),
            &PatchOptions::default(),
        )
        .await
        .map(drop),
    );
    refused(
        gate.delete(&c, &obj, &DeleteOptions::default())
            .await
            .map(drop),
    );
    refused(
        gate.delete_collection(&c, &coll, &DeleteCollectionOptions::default())
            .await
            .map(drop),
    );
    for sub in [
        Subresource::Status,
        Subresource::Scale,
        Subresource::Binding,
        Subresource::Eviction,
    ] {
        refused(
            gate.update_subresource(&c, &obj, &sub, body(), &UpdateOptions::default())
                .await
                .map(drop),
        );
        refused(
            gate.patch_subresource(
                &c,
                &obj,
                &sub,
                PatchBody::merge_patch(b"{}".to_vec()),
                &PatchOptions::default(),
            )
            .await
            .map(drop),
        );
        refused(
            gate.create_subresource(&c, &obj, &sub, body(), &CreateOptions::default())
                .await
                .map(drop),
        );
    }
    // Typed helpers funnel through the gated dynamic verbs.
    let pod = Kube::new(Pod {
        metadata: meta("gate", "p"),
        ..Pod::default()
    });
    refused(
        gate.create_typed(&c, &pod, &CreateOptions::default())
            .await
            .map(drop),
    );
    refused(
        gate.update_status(&c, &pod, &UpdateOptions::default())
            .await
            .map(drop),
    );
    // Impersonation is refused even for a read.
    let imp = ctx().with_impersonate(Identity::new("system:admin"));
    refused(gate.get(&imp, &obj, &GetOptions::default()).await.map(drop));

    // Reads pass.
    gate.list(&c, &coll, &ListOptions::default()).await.unwrap();
    let summary = gate.stats().summary();
    assert_eq!(
        wire.mutations(),
        Vec::<String>::new(),
        "a mutation reached the wire"
    );
    assert_eq!(summary.mutations_forwarded, 0);
    assert_eq!(summary.mutations_blocked, 20);
    assert_eq!(summary.blocked.len(), 20);
    assert_eq!(summary.reads_forwarded, 1);
    assert_eq!(wire.reads(), 1);

    // The preflight gate forwards SelfSubjectAccessReviews and NOTHING else.
    let pre = ReadOnlyClient::access_review_preflight(wire.clone().with_policy(Policy::ReadOnly));
    refused(
        pre.create(&c, &coll, body(), &CreateOptions::default())
            .await
            .map(drop),
    );
    let ssar = CollectionRef::cluster(GroupVersionResource::new(
        "authorization.k8s.io",
        "v1",
        "selfsubjectaccessreviews",
    ));
    let ssar_body = EncodedBody::json(
        br#"{"spec":{"resourceAttributes":{"verb":"get","resource":"pods"}}}"#.to_vec(),
    );
    pre.create(&c, &ssar, ssar_body, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        wire.mutations(),
        vec!["POST authorization.k8s.io/v1/selfsubjectaccessreviews".to_owned()]
    );
    assert_eq!(pre.stats().summary().access_reviews_forwarded, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadow_reports_zero_diff_then_per_controller_divergences_with_zero_wire_writes() {
    let server = Box::pin(converged_cluster(&["ok", "lost", "eps", "extra"])).await;

    // 1. Converged cluster: zero semantic diffs, zero wire writes.
    let wire = Wire::new(server.clone());
    let report = Box::pin(run_shadow(wire.clone(), &shadow_cfg()))
        .await
        .unwrap();
    assert_eq!(report.verdict, Verdict::ZeroDiff, "{}", report.to_json());
    assert_eq!(report.total_divergences, 0, "{}", report.to_json());
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.observed.deployments, 4);
    assert_eq!(report.observed.pods, 12);
    assert_eq!(report.gate.mutations_blocked, 0);
    assert_eq!(report.gate.mutations_forwarded, 0);
    assert!(report.gate.reads_forwarded > 0);
    assert_eq!(wire.mutations(), Vec::<String>::new());
    assert!(wire.reads() > 0);
    for c in ShadowController::ALL {
        assert!(
            report.controllers.contains_key(c.as_str()),
            "{}",
            c.as_str()
        );
    }

    // 2. Diverge the cluster from what the controllers would write:
    //    * `lost`: one ReplicaSet Pod vanished (missing pod count);
    //    * `eps`: an endpoint lost readiness and the slice port changed;
    //    * `extra`: an unexpected extra managed slice with a stray endpoint.
    let victim = server.list::<Pod>(Some("lost")).into_iter().next().unwrap();
    server.remove_silent("", "pods", "lost", &victim.metadata.name);

    let mut slice = slices_for(&server, "eps", "web")
        .into_iter()
        .next()
        .unwrap();
    if let Some(ep) = slice.endpoints.as_mut().and_then(|e| e.first_mut()) {
        ep.conditions.ready = Some(false);
    }
    if let Some(p) = slice.ports.as_mut().and_then(|p| p.first_mut()) {
        p.port = Some(9090);
    }
    server.update_now(slice);

    let svc = server.get::<Service>("extra", "web").unwrap();
    let mut extra = EndpointSlice {
        metadata: meta("extra", "web-stray"),
        address_type: "IPv4".to_owned(),
        endpoints: Some(vec![Endpoint {
            addresses: Some(vec!["10.250.0.9".to_owned()]),
            conditions: EndpointConditions {
                ready: Some(true),
                serving: Some(true),
                terminating: Some(false),
            },
            ..Endpoint::default()
        }]),
        ports: Some(vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            ..EndpointPort::default()
        }]),
        ..EndpointSlice::default()
    };
    extra.metadata.labels = Some(labels(&[
        ("kubernetes.io/service-name", "web"),
        (
            "endpointslice.kubernetes.io/managed-by",
            "endpointslice-controller.k8s.io",
        ),
    ]));
    extra.metadata.owner_references = vec![OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Service".to_owned(),
        name: "web".to_owned(),
        uid: svc.metadata.uid.clone(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    }];
    server.create_obj(extra).await;

    let wire = Wire::new(server.clone());
    let cfg = ShadowConfig {
        settle: Duration::ZERO,
        ..shadow_cfg()
    };
    let report = Box::pin(run_shadow(wire.clone(), &cfg)).await.unwrap();
    let json = report.to_json();
    assert_eq!(report.verdict, Verdict::Diverged, "{json}");
    assert_eq!(wire.mutations(), Vec::<String>::new(), "{json}");
    assert_eq!(report.gate.mutations_blocked, 0, "{json}");
    assert!(
        report.controllers["replicaset"].intended_writes > 0,
        "{json}"
    );
    assert!(
        report.controllers["endpointslice"].intended_writes > 0,
        "{json}"
    );

    // Untouched namespace: still clean.
    for c in ShadowController::ALL {
        assert!(divergences_in(&report, c, "ok").is_empty(), "{json}");
    }
    // Missing pod -> a ReplicaSet pod-count divergence (rk wants 3, cluster has 2).
    let rs = divergences_in(&report, ShadowController::ReplicaSet, "lost");
    let pc = rs
        .iter()
        .find(|d| d.kind == DivergenceKind::PodCount)
        .unwrap_or_else(|| panic!("no pod-count divergence: {json}"));
    assert_eq!(pc.fields[0].rk, serde_json::json!(3), "{json}");
    assert_eq!(pc.fields[0].observed, serde_json::json!(2), "{json}");
    // Wrong readiness and port -> endpoint divergence naming both.
    let eps = divergences_in(&report, ShadowController::EndpointSlice, "eps");
    assert_eq!(eps.len(), 1, "{json}");
    assert_eq!(eps[0].kind, DivergenceKind::Endpoints, "{json}");
    let paths: Vec<&str> = eps[0].fields.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.iter().any(|p| p.contains("9090")), "{json}");
    assert!(paths.iter().any(|p| p.contains("8080")), "{json}");
    // Extra slice -> its stray endpoint exists only in the cluster.
    let ex = divergences_in(&report, ShadowController::EndpointSlice, "extra");
    assert_eq!(ex.len(), 1, "{json}");
    assert!(
        ex[0]
            .fields
            .iter()
            .any(|f| f.path.contains("10.250.0.9") && f.rk.is_null() && !f.observed.is_null()),
        "{json}"
    );
    // ReplicaSet / Deployment of the endpoint-only namespaces are clean.
    for ns in ["eps", "extra"] {
        assert!(
            divergences_in(&report, ShadowController::ReplicaSet, ns).is_empty(),
            "{json}"
        );
        assert!(
            divergences_in(&report, ShadowController::Deployment, ns).is_empty(),
            "{json}"
        );
    }
    assert_eq!(
        report.total_divergences,
        report.controllers.values().map(|c| c.diverged).sum::<u64>()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadow_without_read_access_fails_instead_of_reporting_zero_diff() {
    let server = FakeServer::new();
    server.forbid_list("discovery.k8s.io", "endpointslices", true);
    let cfg = ShadowConfig {
        settle: Duration::ZERO,
        measure: Duration::from_millis(200),
        sync_timeout: Duration::from_millis(800),
        ..ShadowConfig::default()
    };
    let wire = Wire::new(server);
    let res = Box::pin(run_shadow(wire.clone(), &cfg)).await;
    assert!(
        res.is_err(),
        "an unreadable kind must fail the run, not report zero-diff"
    );
    assert_eq!(wire.mutations(), Vec::<String>::new());
}

#[test]
fn rbac_manifest_is_read_only_and_matches_the_shipped_yaml() {
    assert_eq!(
        RBAC_YAML,
        render_rbac_yaml(),
        "tools/dogfood-controllers-shadow-k3s/rbac-readonly.yaml drifted from render_rbac_yaml()"
    );
    assert!(
        lint_rbac_yaml(RBAC_YAML).is_empty(),
        "{:?}",
        lint_rbac_yaml(RBAC_YAML)
    );
    for r in &SHADOW_RBAC_RULES {
        assert_eq!(r.verbs, &READ_VERBS);
    }
    for w in WRITE_VERBS {
        assert!(!RBAC_YAML.contains(&format!("\"{w}\"")), "{w}");
    }
    // A write verb slipped into the manifest is caught.
    let bad = RBAC_YAML.replacen(
        "verbs: [\"get\", \"list\", \"watch\"]",
        "verbs: [\"get\", \"list\", \"watch\", \"patch\"]",
        1,
    );
    assert_eq!(lint_rbac_yaml(&bad).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rbac_preflight_proves_read_only_and_flags_over_privilege() {
    let server = FakeServer::new();
    let ro = Wire::new(server.clone()).with_policy(Policy::ReadOnly);
    let p = Box::pin(preflight_read_only(&ro, &ctx(), None))
        .await
        .unwrap();
    assert!(p.reads_allowed && p.writes_denied, "{p:?}");
    assert_eq!(p.violations().count(), 0);
    // 6 kinds x (3 reads + 5 writes) + 2 event kinds x 5 writes.
    assert_eq!(p.checks.len(), 6 * 8 + 2 * 5);
    assert_eq!(
        p.access_review_posts,
        u64::try_from(p.checks.len()).unwrap()
    );
    // Every request on the wire was a SelfSubjectAccessReview.
    let m = ro.mutations();
    assert_eq!(m.len(), p.checks.len());
    assert!(
        m.iter()
            .all(|x| x == "POST authorization.k8s.io/v1/selfsubjectaccessreviews")
    );

    let admin = Wire::new(server).with_policy(Policy::OverPrivileged);
    let p = Box::pin(preflight_read_only(&admin, &ctx(), Some("default")))
        .await
        .unwrap();
    assert!(!p.writes_denied);
    assert_eq!(p.violations().count(), 6 * 5 + 2 * 5);
    let mut report_like = p.violations().map(|c| c.verb.as_str()).collect::<Vec<_>>();
    report_like.sort_unstable();
    report_like.dedup();
    assert_eq!(
        report_like,
        ["create", "delete", "deletecollection", "patch", "update"]
    );
}
