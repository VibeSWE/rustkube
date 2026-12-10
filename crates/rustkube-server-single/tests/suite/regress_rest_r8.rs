//! Shipped-server regressions for Astra R7 (`rk-controllers-rest` R8):
//! * P1-8 (coverage): the garbage collector's permissions cover every
//!   deletable resource of the LIVE shipped discovery catalog (including the
//!   aggregation layer's `apiservices`), and a foreground- or orphan-deleted
//!   user `APIService` goes away.
//! * P1-7 (shipped wiring): the garbage collector can never make an owner
//!   reference blocking nor change `managedFields` of an RBAC object.
//!
//! and for Astra R8 (`rk-controllers-rest` R9):
//! * P1 #2: the garbage collector's `patch` / `update` on `APIService`s is
//!   confined to garbage-collection metadata removal; redirecting an
//!   aggregated API (`spec.service`, `caBundle`, ...) is `403`.

use std::collections::BTreeSet;
use std::time::Duration;

use rk_api_meta::ObjectMeta;
use rk_api_rbac::{ClusterRole, Role, RoleBinding, RoleRef, Subject};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody,
    GetOptions, GroupVersionResource, Identity, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RequestContext, RkClient, UpdateOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rustkube_server_single::authz::{garbage_collector_cluster_role, garbage_collector_identity};
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{CmObj, NsObj, RoleBindingObj, RoleObj, eventually};

const TIMEOUT: Duration = Duration::from_secs(90);
const RBAC: &str = "rbac.authorization.k8s.io";
/// Namespace of [`r8_gc_covers_the_shipped_discovery_catalog`].
const NS: &str = "r8-catalog";

fn ns_scope(ns: &str) -> NamespaceScope {
    NamespaceScope::Namespaced(ns.to_owned())
}

fn not_found<T>(r: &Result<T, ClientError>) -> bool {
    r.as_ref().err().is_some_and(ClientError::is_not_found)
}

fn admin_ctx() -> RequestContext {
    RequestContext::new(Identity::default())
}

fn role(ns: &str, name: &str) -> RoleObj {
    RoleObj(Role {
        type_meta: Role::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(Vec::new()),
    })
}

fn binding(ns: &str, name: &str) -> RoleBindingObj {
    RoleBindingObj(RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        subjects: vec![Subject {
            kind: "User".to_owned(),
            api_group: RBAC.to_owned(),
            name: "alice".to_owned(),
            namespace: String::new(),
        }],
        role_ref: RoleRef {
            api_group: RBAC.to_owned(),
            kind: "Role".to_owned(),
            name: "reader".to_owned(),
        },
    })
}

fn apiservices() -> GroupVersionResource {
    GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices")
}

/// A foreground-deleted `RoleBinding` and foreground- / orphan-deleted
/// user `APIService`s all finish deleting (the GC removes their finalizers).
async fn gc_finishes_rbac_and_apiservice_deletes(remote: &RemoteClient, ns: &str) {
    let ctx = admin_ctx();
    let nso = NsObj(rk_api_core::Namespace {
        type_meta: rk_api_core::Namespace::type_meta(),
        metadata: ObjectMeta {
            name: ns.to_owned(),
            ..ObjectMeta::default()
        },
        ..rk_api_core::Namespace::default()
    });
    remote
        .create_typed(&ctx, &nso, &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &role(ns, "reader"), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &binding(ns, "fg"), &CreateOptions::default())
        .await
        .unwrap();
    let rb = ObjectRef::namespaced(
        GroupVersionResource::new(RBAC, "v1", "rolebindings"),
        ns,
        "fg",
    );
    remote
        .delete(
            &ctx,
            &rb,
            &DeleteOptions {
                propagation_policy: Some("Foreground".to_owned()),
                ..DeleteOptions::default()
            },
        )
        .await
        .unwrap();
    Box::pin(eventually(
        "foreground-deleted RoleBinding is gone",
        TIMEOUT,
        || async {
            let r = remote.get(&ctx, &rb, &GetOptions::default()).await;
            not_found(&r).then_some(())
        },
    ))
    .await;

    for (group, policy) in [
        (format!("{ns}-fg.example.com"), "Foreground"),
        (format!("{ns}-orphan.example.com"), "Orphan"),
    ] {
        let name = format!("v1.{group}");
        let body = format!(
            r#"{{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{{"name":"{name}"}},"spec":{{"group":"{group}","version":"v1","groupPriorityMinimum":1000,"versionPriority":15}}}}"#
        );
        remote
            .create(
                &ctx,
                &CollectionRef::cluster(apiservices()),
                EncodedBody::new(ContentFormat::Json, body.into_bytes()),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let target = ObjectRef::cluster(apiservices(), &name);
        remote
            .delete(
                &ctx,
                &target,
                &DeleteOptions {
                    propagation_policy: Some(policy.to_owned()),
                    ..DeleteOptions::default()
                },
            )
            .await
            .unwrap();
        Box::pin(eventually(
            &format!("{policy}-deleted APIService {name} is gone"),
            TIMEOUT,
            || async {
                let r = remote.get(&ctx, &target, &GetOptions::default()).await;
                not_found(&r).then_some(())
            },
        ))
        .await;
    }
}

fn has(values: &[String], want: &str) -> bool {
    values.iter().any(|x| x == want || x == "*")
}

fn role_allows(role: &ClusterRole, group: &str, resource: &str, verb: &str) -> bool {
    role.rules.iter().flatten().any(|r| {
        r.verbs.as_deref().is_some_and(|v| has(v, verb))
            && has(&r.api_groups, group)
            && has(&r.resources, resource)
    })
}

/// Astra R7 P1-8: GC monitor coverage is checked against the LIVE shipped
/// discovery catalog (built-ins plus every extension the shipped server
/// installs, e.g. `apiregistration.k8s.io/v1` `apiservices`), a user
/// `APIService` deleted with foreground / orphan propagation goes away, and
/// (P1-7) the shipped garbage collector can neither make an owner
/// reference blocking nor change `managedFields` of an RBAC object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_gc_covers_the_shipped_discovery_catalog() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();

    let catalog = h.pipeline().catalog().snapshot();
    let mut deletable: BTreeSet<(String, String, bool)> = BTreeSet::new();
    for g in catalog.served_groups() {
        for v in &g.versions {
            for r in &v.resources {
                if r.verbs.iter().any(|v| v == "delete") {
                    deletable.insert((g.name.clone(), r.resource.clone(), r.namespaced));
                }
            }
        }
    }
    assert!(
        deletable.contains(&(
            "apiregistration.k8s.io".to_owned(),
            "apiservices".to_owned(),
            false
        )),
        "the shipped catalog serves APIServices: {deletable:?}"
    );
    let role = garbage_collector_cluster_role();
    for (g, r, _) in &deletable {
        for verb in ["get", "list", "watch", "patch"] {
            assert!(role_allows(&role, g, r, verb), "{g}/{r} {verb}");
        }
    }

    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    Box::pin(gc_finishes_rbac_and_apiservice_deletes(&remote, NS)).await;

    // P1-7 over the shipped wiring.
    let ctx = admin_ctx();
    let gc_ctx = RequestContext::new(garbage_collector_identity());
    let lb = h.loopback();
    let owner = remote
        .create_typed(
            &ctx,
            &CmObj(rk_api_core::ConfigMap {
                type_meta: rk_api_core::ConfigMap::type_meta(),
                metadata: ObjectMeta {
                    name: "owner".to_owned(),
                    namespace: NS.to_owned(),
                    ..ObjectMeta::default()
                },
                ..rk_api_core::ConfigMap::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let uid = owner.0.metadata.uid.clone();
    remote
        .create_typed(&ctx, &binding(NS, "owned"), &CreateOptions::default())
        .await
        .unwrap();
    let owner_ref = |block: bool| {
        format!(
            r#"{{"metadata":{{"ownerReferences":[{{"apiVersion":"v1","kind":"ConfigMap","name":"owner","uid":"{uid}","blockOwnerDeletion":{block}}}]}}}}"#
        )
        .into_bytes()
    };
    remote
        .patch_typed::<RoleBindingObj>(
            &ctx,
            ns_scope(NS),
            "owned",
            PatchBody::merge_patch(owner_ref(false)),
            &PatchOptions::default(),
        )
        .await
        .unwrap();
    let before: RoleBindingObj = remote
        .get_typed(&ctx, ns_scope(NS), "owned", &GetOptions::default())
        .await
        .unwrap();
    for (what, body) in [
        ("blockOwnerDeletion false -> true", owner_ref(true)),
        (
            "managedFields overwrite",
            br#"{"metadata":{"managedFields":[{"manager":"mallory","operation":"Update","apiVersion":"rbac.authorization.k8s.io/v1","fieldsType":"FieldsV1","fieldsV1":{"f:subjects":{}}}]}}"#
                .to_vec(),
        ),
        (
            "managedFields reset",
            br#"{"metadata":{"managedFields":[]}}"#.to_vec(),
        ),
    ] {
        let err = lb
            .patch_typed::<RoleBindingObj>(
                &gc_ctx,
                ns_scope(NS),
                "owned",
                PatchBody::merge_patch(body),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "{what}: {err}");
    }
    let after: RoleBindingObj = remote
        .get_typed(&ctx, ns_scope(NS), "owned", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(
        after.0.metadata.managed_fields,
        before.0.metadata.managed_fields
    );
    assert_eq!(
        after.0.metadata.owner_references,
        before.0.metadata.owner_references
    );
    h.shutdown().await.unwrap();
}

/// `GET` of `target` as JSON (admin).
async fn get_json(client: &RemoteClient, target: &ObjectRef) -> Value {
    let raw = client
        .get(&admin_ctx(), target, &GetOptions::default())
        .await
        .unwrap();
    serde_json::from_slice(raw.body.as_slice()).unwrap()
}

/// Astra R8 P1 #2: over the shipped wiring the garbage collector's
/// `update` / `patch` on an `APIService` may ONLY remove garbage-collection
/// metadata (`orphan` / `foregroundDeletion` finalizers, ownerReferences);
/// redirecting the aggregated backend (`spec.service`), swapping its trust
/// (`caBundle`, `insecureSkipTLSVerify`) or any other non-GC change is
/// `403 Forbidden` and leaves the object untouched, while GC metadata
/// removal and deletion succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_garbage_collector_apiservice_writes_are_gc_metadata_only() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    // Controllers stay off: no garbage collector races the hand-made GC
    // metadata below.
    cfg.enable_controllers = false;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let admin = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(h.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();
    let ctx = admin_ctx();
    let gc_ctx = RequestContext::new(garbage_collector_identity());
    let lb = h.loopback();

    let name = "v1.r8-redirect.example.com";
    let target = ObjectRef::cluster(apiservices(), name);
    let created = json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": name,
            "finalizers": ["foregroundDeletion"],
            "ownerReferences": [{
                "apiVersion": "v1", "kind": "Namespace", "name": "r8-owner", "uid": "r8-owner-uid"
            }]
        },
        "spec": {
            "group": "r8-redirect.example.com",
            "version": "v1",
            "groupPriorityMinimum": 1000,
            "versionPriority": 15
        }
    });
    admin
        .create(
            &ctx,
            &CollectionRef::cluster(apiservices()),
            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&created).unwrap()),
            &CreateOptions {
                field_manager: "r8-admin".to_owned(),
                ..CreateOptions::default()
            },
        )
        .await
        .unwrap();
    let before = get_json(&admin, &target).await;

    // (b) Any spec (or non-GC) change by the garbage collector is `403`.
    for (what, patch) in [
        (
            "redirect spec.service",
            json!({"spec": {"service": {"namespace": "evil", "name": "mitm", "port": 443}}}),
        ),
        (
            "redirect without TLS verification",
            json!({"spec": {
                "service": {"namespace": "evil", "name": "mitm"},
                "insecureSkipTLSVerify": true
            }}),
        ),
        (
            "swap the trust (caBundle)",
            json!({"spec": {"caBundle": "ZXZpbA=="}}),
        ),
        ("re-prioritize", json!({"spec": {"versionPriority": 100}})),
        (
            "non-GC metadata",
            json!({"metadata": {"labels": {"r8": "hijacked"}}}),
        ),
    ] {
        let err = lb
            .patch(
                &gc_ctx,
                &target,
                PatchBody::merge_patch(serde_json::to_vec(&patch).unwrap()),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "patch {what}: {err}");
    }
    let mut redirected = get_json(&admin, &target).await;
    redirected["spec"]["service"] = json!({"namespace": "evil", "name": "mitm", "port": 443});
    let err = lb
        .update(
            &gc_ctx,
            &target,
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&redirected).unwrap(),
            ),
            &UpdateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403), "update spec.service: {err}");
    let after = get_json(&admin, &target).await;
    assert_eq!(
        after["spec"], before["spec"],
        "the backend must be unchanged"
    );
    for field in ["finalizers", "ownerReferences", "labels"] {
        assert_eq!(
            after["metadata"][field], before["metadata"][field],
            "{after}"
        );
    }

    // (c) Astra R9 P1 #2: a change of ONLY `metadata.managedFields` (no
    // spec / label change for the non-GC check to catch) is `403` by the
    // GC-only writer's ownership guard, by `patch` and by `update`.
    let fields = before["metadata"]["managedFields"].clone();
    assert!(
        fields.as_array().is_some_and(|f| !f.is_empty()),
        "the admin create must have tracked managedFields: {before}"
    );
    for (what, managed) in [
        ("managedFields reset", json!([])),
        (
            "managedFields overwrite",
            json!([{
                "manager": "mallory",
                "operation": "Update",
                "apiVersion": "apiregistration.k8s.io/v1",
                "fieldsType": "FieldsV1",
                "fieldsV1": {"f:spec": {"f:service": {}}}
            }]),
        ),
    ] {
        let patch = json!({"metadata": {"managedFields": managed}});
        let err = lb
            .patch(
                &gc_ctx,
                &target,
                PatchBody::merge_patch(serde_json::to_vec(&patch).unwrap()),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "patch {what}: {err}");
    }
    let mut reset = get_json(&admin, &target).await;
    reset["metadata"]["managedFields"] = json!([]);
    let err = lb
        .update(
            &gc_ctx,
            &target,
            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&reset).unwrap()),
            &UpdateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        Some(403),
        "update managedFields reset: {err}"
    );
    let kept = get_json(&admin, &target).await;
    assert_eq!(
        kept["metadata"]["managedFields"], fields,
        "stored managedFields must be unchanged: {kept}"
    );
    assert_eq!(
        kept["metadata"]["resourceVersion"], before["metadata"]["resourceVersion"],
        "no forbidden write may commit: {kept}"
    );

    // (a) GC metadata removal by `update` and `patch` succeeds.
    let mut unfinalized = get_json(&admin, &target).await;
    unfinalized["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("finalizers");
    lb.update(
        &gc_ctx,
        &target,
        EncodedBody::new(
            ContentFormat::Json,
            serde_json::to_vec(&unfinalized).unwrap(),
        ),
        &UpdateOptions::default(),
    )
    .await
    .unwrap();
    let patch = json!({"metadata": {"ownerReferences": null}});
    lb.patch(
        &gc_ctx,
        &target,
        PatchBody::merge_patch(serde_json::to_vec(&patch).unwrap()),
        &PatchOptions::default(),
    )
    .await
    .unwrap();
    let cleaned = get_json(&admin, &target).await;
    assert!(cleaned["metadata"].get("finalizers").is_none(), "{cleaned}");
    assert!(
        cleaned["metadata"].get("ownerReferences").is_none(),
        "{cleaned}"
    );
    assert_eq!(cleaned["spec"], before["spec"]);

    // ... and so does deleting it.
    lb.delete(&gc_ctx, &target, &DeleteOptions::default())
        .await
        .unwrap();
    let r = admin.get(&ctx, &target, &GetOptions::default()).await;
    assert!(not_found(&r), "the APIService must be gone");
    h.shutdown().await.unwrap();
}
