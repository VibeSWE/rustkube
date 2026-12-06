//! Shipped-server regressions for Astra R6 (`rk-controllers-rest` R7):
//! * P1-7: the shipped garbage collector removes `foregroundDeletion` from
//!   RBAC objects (metadata-only), so a foreground-deleted `RoleBinding` and
//!   its namespace finish deleting, while the controller manager can never
//!   change `subjects`, `roleRef`, `rules`, labels or non-GC finalizers.
//! * P1-8: GC monitor coverage + permissions match every served deletable
//!   kind: a foreground- (or orphan-) deleted user `PriorityClass` goes away.

use std::time::Duration;

use rk_api_core::Namespace;
use rk_api_meta::ObjectMeta;
use rk_api_rbac::{PolicyRule, Role, RoleBinding, RoleRef, Subject};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody,
    GetOptions, GroupVersionResource, Identity, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RequestContext, RkClient,
};
use rk_client_remote::RemoteClient;
use rustkube_server_single::authz::controller_manager_identity;
use rustkube_server_single::{ServerConfig, SingleNodeServer, StorageMode};
use tempfile::TempDir;

use super::{NsObj, RoleBindingObj, RoleObj, eventually};

const NS: &str = "r7-fg-rbac";
const TIMEOUT: Duration = Duration::from_secs(90);
const RBAC: &str = "rbac.authorization.k8s.io";

fn ns_scope(ns: &str) -> NamespaceScope {
    NamespaceScope::Namespaced(ns.to_owned())
}

fn foreground() -> DeleteOptions {
    DeleteOptions {
        propagation_policy: Some("Foreground".to_owned()),
        ..DeleteOptions::default()
    }
}

fn role(ns: &str, name: &str) -> RoleObj {
    RoleObj(Role {
        type_meta: Role::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![PolicyRule {
            verbs: Some(vec!["get".to_owned()]),
            api_groups: vec![String::new()],
            resources: vec!["configmaps".to_owned()],
            resource_names: Vec::new(),
            non_resource_urls: Vec::new(),
        }]),
    })
}

fn binding(ns: &str, name: &str, finalizers: &[&str]) -> RoleBindingObj {
    RoleBindingObj(RoleBinding {
        type_meta: RoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            finalizers: finalizers.iter().map(|f| (*f).to_owned()).collect(),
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

fn rb_ref(ns: &str, name: &str) -> ObjectRef {
    ObjectRef::namespaced(
        GroupVersionResource::new(RBAC, "v1", "rolebindings"),
        ns,
        name,
    )
}

fn not_found<T>(r: &Result<T, ClientError>) -> bool {
    r.as_ref().err().is_some_and(ClientError::is_not_found)
}

/// Astra R6 P1-7 + P1-8 against the shipped server (controllers enabled).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_gc_finishes_foreground_rbac_and_priorityclass_deletes_metadata_only() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let h = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let lb = h.loopback();
    let cm_ctx = RequestContext::new(controller_manager_identity());

    let ns = Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: NS.to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    remote
        .create_typed(&ctx, &NsObj(ns), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &role(NS, "reader"), &CreateOptions::default())
        .await
        .unwrap();

    // --- P1-7 (a): a foreground-deleted RoleBinding finishes deleting.
    remote
        .create_typed(&ctx, &binding(NS, "fg", &[]), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .delete(&ctx, &rb_ref(NS, "fg"), &foreground())
        .await
        .unwrap();
    Box::pin(eventually(
        "foreground-deleted RoleBinding is gone",
        TIMEOUT,
        || async {
            let r = remote
                .get(&ctx, &rb_ref(NS, "fg"), &GetOptions::default())
                .await;
            not_found(&r).then_some(())
        },
    ))
    .await;

    // --- P1-7 (b): the GC removes ONLY `foregroundDeletion` (metadata-only)
    // from a RoleBinding held by a user finalizer ...
    remote
        .create_typed(
            &ctx,
            &binding(NS, "held", &["example.com/hold"]),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    remote
        .delete(&ctx, &rb_ref(NS, "held"), &foreground())
        .await
        .unwrap();
    Box::pin(eventually(
        "GC removed foregroundDeletion from held",
        TIMEOUT,
        || async {
            let rb: RoleBindingObj = remote
                .get_typed(&ctx, ns_scope(NS), "held", &GetOptions::default())
                .await
                .ok()?;
            (rb.0.metadata.finalizers == ["example.com/hold"]).then_some(())
        },
    ))
    .await;
    // ... while every other controller-manager RBAC write is rejected.
    let forbidden = [
        (
            "subjects",
            br#"{"subjects":[{"kind":"User","apiGroup":"rbac.authorization.k8s.io","name":"mallory"}]}"#
                .to_vec(),
        ),
        (
            "roleRef",
            br#"{"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"}}"#
                .to_vec(),
        ),
        (
            "non-GC finalizer",
            br#"{"metadata":{"finalizers":null}}"#.to_vec(),
        ),
        (
            "label",
            br#"{"metadata":{"labels":{"x":"y"}}}"#.to_vec(),
        ),
    ];
    for (what, body) in forbidden {
        let err = lb
            .patch_typed::<RoleBindingObj>(
                &cm_ctx,
                ns_scope(NS),
                "held",
                PatchBody::merge_patch(body),
                &PatchOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), Some(403), "{what}: {err}");
    }
    let err = lb
        .patch_typed::<RoleObj>(
            &cm_ctx,
            ns_scope(NS),
            "reader",
            PatchBody::merge_patch(
                br#"{"rules":[{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}]}"#.to_vec(),
            ),
            &PatchOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403), "rules: {err}");
    let err = lb
        .create_typed(
            &cm_ctx,
            &binding(NS, "cm-made", &[]),
            &CreateOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), Some(403), "create: {err}");
    let rb: RoleBindingObj = remote
        .get_typed(&ctx, ns_scope(NS), "held", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(rb.0.subjects, binding(NS, "held", &[]).0.subjects);
    assert_eq!(rb.0.role_ref.name, "reader");
    assert!(rb.0.metadata.labels.is_none_or(|l| l.is_empty()));
    let r: RoleObj = remote
        .get_typed(&ctx, ns_scope(NS), "reader", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(r.0.rules, role(NS, "reader").0.rules);
    remote
        .patch_typed::<RoleBindingObj>(
            &ctx,
            ns_scope(NS),
            "held",
            PatchBody::merge_patch(br#"{"metadata":{"finalizers":null}}"#.to_vec()),
            &PatchOptions::default(),
        )
        .await
        .unwrap();

    // --- P1-7 (c): a foreground-deleted RoleBinding never strands its
    // namespace.
    remote
        .create_typed(&ctx, &binding(NS, "fg-ns", &[]), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .delete(&ctx, &rb_ref(NS, "fg-ns"), &foreground())
        .await
        .unwrap();
    let ns_ref = ObjectRef::cluster(GroupVersionResource::new("", "v1", "namespaces"), NS);
    remote
        .delete(&ctx, &ns_ref, &DeleteOptions::default())
        .await
        .unwrap();
    Box::pin(eventually(
        "namespace with foreground-deleted RBAC is gone",
        TIMEOUT,
        || async {
            let r = remote.get(&ctx, &ns_ref, &GetOptions::default()).await;
            not_found(&r).then_some(())
        },
    ))
    .await;

    // --- P1-8: a foreground- or orphan-deleted user PriorityClass goes away.
    let pc = GroupVersionResource::new("scheduling.k8s.io", "v1", "priorityclasses");
    for (name, policy) in [
        ("r7-user-pc-fg", "Foreground"),
        ("r7-user-pc-orphan", "Orphan"),
    ] {
        let body = format!(
            r#"{{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{{"name":"{name}"}},"value":1000}}"#
        );
        remote
            .create(
                &ctx,
                &CollectionRef::cluster(pc.clone()),
                EncodedBody::new(ContentFormat::Json, body.into_bytes()),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let target = ObjectRef::cluster(pc.clone(), name);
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
            &format!("{policy}-deleted PriorityClass {name} is gone"),
            TIMEOUT,
            || async {
                let r = remote.get(&ctx, &target, &GetOptions::default()).await;
                not_found(&r).then_some(())
            },
        ))
        .await;
    }

    h.shutdown().await.unwrap();
}
