//! RC16FB-02 on the subresource dispatch of the binary-size port: `/scale`
//! and pod `binding` / `resize` dispatch outside the per-kind table now
//! (`with_scale_kind!`, the `SUB_SCALE` / `SUB_RESIZE` guards), and the
//! controllers' loopback writes go through `AuditingLoopback`, which wraps
//! the same [`LoopbackClient`] call in the lease's [`StorageFence`]. Each of
//! these admitted operations still hands webhooks the options its handler
//! decoded (`request.options`, upstream `admissionreview.go`
//! `Options: attr.GetOperationOptions()`): `UpdateOptions` for a `/scale`
//! PUT or PATCH and a `/resize` PUT, `CreateOptions` for a `binding` or an
//! `eviction`, with the explicit `fieldManager` / `fieldValidation` and `dryRun`, whether
//! the request came over REST or through the loopback client, fenced or
//! not. A kind without `/scale` is refused before any admission.
//!
//! `pods/eviction` reaches the dynamic hooks since
//! [ADMISSION-EVICTION-DYNAMIC-HOOKS] (see `admission_eviction_hooks.rs`).
//!
//! A child of [`super`], sharing its mTLS mock webhooks and helpers.

use rk_apiserver::{LoopbackClient, StorageFence, with_storage_fence};
use rk_client_api::{
    CreateOptions, EncodedBody, GroupVersionResource, NamespaceScope, ObjectRef, RequestContext,
    RkClient, Subresource, UpdateOptions,
};

use super::*;

const NS: &str = "/api/v1/namespaces/default";
const DEPLOYS: &str = "/apis/apps/v1/namespaces/default/deployments";

async fn send(api: &ApiPipeline<MvccCacher>, method: Method, target: &str, body: &Value) -> Resp {
    send_as(api, method, target, "application/json", body).await
}

async fn send_as(
    api: &ApiPipeline<MvccCacher>,
    method: Method,
    target: &str,
    content_type: &str,
    body: &Value,
) -> Resp {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let id = Identity::new("system:admin").with_group("system:masters");
    let reply = api
        .handle(&RestRequest {
            method,
            target,
            accept: "application/json",
            content_type,
            body: &raw,
            identity: &id,
            user_agent: "kubectl/v1.37.3 (linux/amd64) kubernetes/abcdef0",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    match reply {
        RestReply::Response(r) => Resp {
            code: r.code,
            body: serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            warnings: r.warnings,
        },
        _ => panic!("unexpected streaming reply"),
    }
}

/// `request.options` of the one mutating (`/m`) and one validating (`/v`)
/// review made since `before`; both must agree, on `operation` `op` of
/// subresource `sub`.
fn options_since(mock: &Mock, before: usize, what: &str, op: &str, sub: &str) -> Value {
    let calls = mock.calls();
    let new = calls.get(before..).unwrap_or_default();
    let of = |path: &str| -> Vec<&Value> {
        new.iter()
            .filter(|(p, _)| p == path)
            .map(|(_, r)| &r["request"])
            .collect()
    };
    let (m, v) = (of("/m"), of("/v"));
    assert_eq!((m.len(), v.len()), (1, 1), "{what}: one call per hook");
    let (m, v) = (m.first().unwrap(), v.first().unwrap());
    for r in [m, v] {
        assert_eq!(r["operation"], op, "{what}: {r}");
        assert_eq!(r["subResource"], sub, "{what}: {r}");
    }
    assert_eq!(m["options"], v["options"], "{what}: hooks disagree");
    v["options"].clone()
}

fn pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10",
            "resources": {"requests": {"cpu": "100m"}, "limits": {"cpu": "200m"}}}]}})
}

fn binding(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": name},
           "target": {"apiVersion": "v1", "kind": "Node", "name": "node-a"}})
}

fn eviction(name: &str) -> Value {
    json!({"apiVersion": "policy/v1", "kind": "Eviction",
           "metadata": {"name": name, "namespace": "default"}})
}

fn obj_ref(group: &str, resource: &str, name: &str) -> ObjectRef {
    ObjectRef::new(
        GroupVersionResource::new(group, "v1", resource),
        NamespaceScope::Namespaced("default".to_owned()),
        name,
    )
}

async fn created(api: &ApiPipeline<MvccCacher>, target: &str, body: &Value) {
    let r = send(api, Method::Post, target, body).await;
    assert_eq!(r.code, 201, "{target}: {}", r.body);
}

/// The current `Scale` of Deployment `d`, at `replicas`.
async fn scale_of(api: &ApiPipeline<MvccCacher>, replicas: u32) -> Value {
    let r = send(
        api,
        Method::Get,
        &format!("{DEPLOYS}/d/scale"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let mut s = r.body;
    s["spec"]["replicas"] = json!(replicas);
    s
}

/// Deployment `d`'s `/scale` `spec.replicas`.
async fn replicas(api: &ApiPipeline<MvccCacher>) -> Value {
    let r = send(
        api,
        Method::Get,
        &format!("{DEPLOYS}/d/scale"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    r.body["spec"]["replicas"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn subresource_and_loopback_writes_carry_their_operation_options() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    let ca = ca_b64(&p);
    let extra = json!({"rules": [{"operations": ["CREATE", "UPDATE"],
        "apiGroups": ["", "apps"], "apiVersions": ["v1"],
        "resources": ["deployments/scale", "configmaps/scale", "pods/binding",
                      "pods/eviction", "pods/resize"]}]});
    api.set_mutating_webhook_configurations(&[mutating(
        "m",
        vec![webhook(
            "m.example.com",
            url_client(&mock, "/m", &ca),
            &extra,
        )],
    )])
    .unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![webhook(
            "v.example.com",
            url_client(&mock, "/v", &ca),
            &extra,
        )],
    )])
    .unwrap();
    created(&api, DEPLOYS, &deployment("d")).await;

    // REST `/scale` PUT: UpdateOptions as given.
    let body = scale_of(&api, 3).await;
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Put,
        &format!("{DEPLOYS}/d/scale?fieldManager=scaler&fieldValidation=Strict"),
        &body,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "scale put", "UPDATE", "scale"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldManager": "scaler", "fieldValidation": "Strict"})
    );

    // REST `/scale` merge PATCH: PatchOptions -> UpdateOptions.
    let n = mock.calls().len();
    let r = send_as(
        &api,
        Method::Patch,
        &format!("{DEPLOYS}/d/scale?fieldManager=patcher"),
        "application/merge-patch+json",
        &json!({"spec": {"replicas": 4}}),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "scale patch", "UPDATE", "scale"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldManager": "patcher"})
    );

    // REST `/scale` dry run: the same options plus dryRun.
    let body = scale_of(&api, 9).await;
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Put,
        &format!("{DEPLOYS}/d/scale?dryRun=All&fieldManager=scaler"),
        &body,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "dry-run scale put", "UPDATE", "scale"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "dryRun": ["All"], "fieldManager": "scaler"})
    );
    assert_eq!(replicas(&api).await, 4, "a dry run persists nothing");

    // A kind without `/scale` is refused before any admission.
    created(
        &api,
        &format!("{NS}/configmaps"),
        &json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "c", "namespace": "default"}}),
    )
    .await;
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Put,
        &format!("{NS}/configmaps/c/scale"),
        &body,
    )
    .await;
    assert!(
        r.code >= 400,
        "ConfigMap has no /scale: {} {}",
        r.code,
        r.body
    );
    assert_eq!(mock.calls().len(), n, "no admission for a refused /scale");

    // REST `binding`: CreateOptions as given.
    created(&api, &format!("{NS}/pods"), &pod("b")).await;
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Post,
        &format!("{NS}/pods/b/binding?fieldManager=binder&fieldValidation=Ignore"),
        &binding("b"),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "binding", "CREATE", "binding"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
               "fieldManager": "binder", "fieldValidation": "Ignore"})
    );

    // REST `eviction`: CreateOptions as given.
    created(&api, &format!("{NS}/pods"), &pod("e")).await;
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Post,
        &format!("{NS}/pods/e/eviction?fieldManager=evictor"),
        &eviction("e"),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "eviction", "CREATE", "eviction"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
               "fieldManager": "evictor"})
    );

    // REST `resize`: UpdateOptions as given.
    created(&api, &format!("{NS}/pods"), &pod("r")).await;
    let r = send(&api, Method::Get, &format!("{NS}/pods/r"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    let mut resized = r.body;
    resized["spec"]["containers"][0]["resources"]["requests"]["cpu"] = json!("150m");
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Put,
        &format!("{NS}/pods/r/resize?fieldValidation=Warn"),
        &resized,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "resize", "UPDATE", "resize"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldValidation": "Warn"})
    );

    // Loopback `/scale` update and `binding` (the controllers' path).
    let lb = LoopbackClient::new(Arc::clone(&api));
    let ctx = RequestContext::new(Identity::new("system:admin").with_group("system:masters"));
    let d = obj_ref("apps", "deployments", "d");
    let scale_opts = UpdateOptions {
        field_manager: "loopback-scaler".to_owned(),
        ..UpdateOptions::default()
    };
    let body = scale_of(&api, 5).await;
    let n = mock.calls().len();
    let out = lb
        .update_subresource(
            &ctx,
            &d,
            &Subresource::Scale,
            EncodedBody::json(serde_json::to_vec(&body).unwrap()),
            &scale_opts,
        )
        .await;
    if let Err(e) = out {
        panic!("loopback scale: {e:?}");
    }
    assert_eq!(
        options_since(&mock, n, "loopback scale", "UPDATE", "scale"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldManager": "loopback-scaler"})
    );
    created(&api, &format!("{NS}/pods"), &pod("lb")).await;
    let n = mock.calls().len();
    let out = lb
        .create_subresource(
            &ctx,
            &obj_ref("", "pods", "lb"),
            &Subresource::Binding,
            EncodedBody::json(serde_json::to_vec(&binding("lb")).unwrap()),
            &CreateOptions {
                field_manager: "loopback-binder".to_owned(),
                ..CreateOptions::default()
            },
        )
        .await;
    if let Err(e) = out {
        panic!("loopback binding: {e:?}");
    }
    assert_eq!(
        options_since(&mock, n, "loopback binding", "CREATE", "binding"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
               "fieldManager": "loopback-binder"})
    );

    created(&api, &format!("{NS}/pods"), &pod("le")).await;
    let n = mock.calls().len();
    let out = lb
        .create_subresource(
            &ctx,
            &obj_ref("", "pods", "le"),
            &Subresource::Eviction,
            EncodedBody::json(serde_json::to_vec(&eviction("le")).unwrap()),
            &CreateOptions {
                field_manager: "loopback-evictor".to_owned(),
                ..CreateOptions::default()
            },
        )
        .await;
    if let Err(e) = out {
        panic!("loopback eviction: {e:?}");
    }
    assert_eq!(
        options_since(&mock, n, "loopback eviction", "CREATE", "eviction"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
               "fieldManager": "loopback-evictor"})
    );

    // Lease-fenced loopback `/scale` update, as `AuditingLoopback` runs it
    // for an elected controller: the same options, and the fence holds
    // (a stale term's write is refused).
    created(
        &api,
        "/apis/coordination.k8s.io/v1/namespaces/default/leases",
        &json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                "metadata": {"name": "holder", "namespace": "default"},
                "spec": {"holderIdentity": "me"}}),
    )
    .await;
    let lease_key = rk_apiserver::registry::LEASES.key("default", "holder");
    let lease_rev = api
        .store()
        .get(lease_key.as_bytes(), None)
        .await
        .unwrap()
        .0
        .expect("stored Lease")
        .mod_rev;
    let body = scale_of(&api, 6).await;
    let n = mock.calls().len();
    let fenced = with_storage_fence(
        StorageFence::new(lease_key.clone(), lease_rev),
        lb.update_subresource(
            &ctx,
            &d,
            &Subresource::Scale,
            EncodedBody::json(serde_json::to_vec(&body).unwrap()),
            &scale_opts,
        ),
    )
    .await;
    if let Err(e) = fenced {
        panic!("fenced loopback scale: {e:?}");
    }
    assert_eq!(
        options_since(&mock, n, "fenced loopback scale", "UPDATE", "scale"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldManager": "loopback-scaler"})
    );
    let body = scale_of(&api, 7).await;
    let stale = with_storage_fence(
        StorageFence::new(lease_key, Revision(lease_rev.0 - 1)),
        lb.update_subresource(
            &ctx,
            &d,
            &Subresource::Scale,
            EncodedBody::json(serde_json::to_vec(&body).unwrap()),
            &scale_opts,
        ),
    )
    .await;
    assert!(stale.is_err(), "a stale fence must refuse the write");
    assert_eq!(
        replicas(&api).await,
        6,
        "the fenced write stands, the stale one not"
    );
}
