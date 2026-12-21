//! Astra 6.3 L5: kubelet DRA `ResourceSlice` cleanup through the production
//! API server. A real `system:node:<name>` client certificate drives
//! `DELETE /apis/resource.k8s.io/v1/resourceslices?fieldSelector=…` over HTTPS
//! through authentication, `NodeAuthorizer`, per-object `NodeRestriction`
//! admission, field-selector processing and the durable store — exactly the
//! request the kubelet's slice cleaner sends (`spec.nodeName,spec.driver` after
//! a deregistration; `spec.nodeName,spec.driver!=…` at startup).

use rk_api_resource::{ResourcePool, ResourceSlice, ResourceSliceSpec};
use rk_client_api::{CollectionRef, DeleteCollectionOptions};
use rk_kubelet::api::ResourceSliceObj;

use super::*;

const NODE: &str = "l5-node";
const OTHER_NODE: &str = "l5-other-node";

fn slice(name: &str, driver: &str, node: &str) -> ResourceSliceObj {
    Typed(ResourceSlice {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ResourceSliceSpec {
            driver: driver.to_owned(),
            node_name: Some(node.to_owned()),
            pool: ResourcePool {
                name: format!("{node}-{driver}"),
                generation: 1,
                resource_slice_count: 1,
            },
            ..ResourceSliceSpec::default()
        },
        ..ResourceSlice::default()
    })
}

async fn slice_names(client: &RemoteClient, ctx: &RequestContext) -> Vec<String> {
    let mut names: Vec<String> = client
        .list_typed::<ResourceSliceObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|s| s.0.metadata.name)
        .collect();
    names.sort();
    names
}

fn by_selector(selector: &str) -> DeleteCollectionOptions {
    DeleteCollectionOptions {
        list: ListOptions {
            field_selector: selector.to_owned(),
            ..ListOptions::default()
        },
        delete: DeleteOptions::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_deletecollection_wipes_only_its_own_driver_resource_slices() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let admin_ctx = RequestContext::new(Identity::default());

    for s in [
        slice("ours-a-0", "a.example.com", NODE),
        slice("ours-a-1", "a.example.com", NODE),
        slice("ours-b", "b.example.com", NODE),
        slice("ours-c", "c.example.com", NODE),
        slice("foreign-a", "a.example.com", OTHER_NODE),
    ] {
        admin
            .create_typed(&admin_ctx, &s, &CreateOptions::default())
            .await
            .unwrap();
    }

    // The kubelet's own credentials: `system:node:<name>` in `system:nodes`.
    let node_cert = handle
        .pki()
        .issue_client_cert(
            &format!("system:node:{NODE}"),
            vec!["system:nodes".to_owned()],
        )
        .unwrap();
    let kubelet = remote_for_cert(&handle, &node_cert);
    let node_ctx = RequestContext::new(Identity::default());
    let slices = CollectionRef::cluster(ResourceSliceObj::gvr());

    // Deregistration wipe of driver `a`: this node's `a` slices only.
    kubelet
        .delete_collection(
            &node_ctx,
            &slices,
            &by_selector(&format!("spec.nodeName={NODE},spec.driver=a.example.com")),
        )
        .await
        .expect("node deletecollection of its own driver's ResourceSlices");
    assert_eq!(
        slice_names(&admin, &admin_ctx).await,
        ["foreign-a", "ours-b", "ours-c"],
        "only this node's a.example.com slices are deleted"
    );

    // Startup reconciliation shape: every driver of this node except the
    // registered one (`b`).
    kubelet
        .delete_collection(
            &node_ctx,
            &slices,
            &by_selector(&format!("spec.nodeName={NODE},spec.driver!=b.example.com")),
        )
        .await
        .expect("node deletecollection of unregistered drivers' ResourceSlices");
    assert_eq!(
        slice_names(&admin, &admin_ctx).await,
        ["foreign-a", "ours-b"],
        "registered driver and foreign node slices survive"
    );

    // Another node's slices: refused per object by NodeRestriction, kept.
    let err = kubelet
        .delete_collection(
            &node_ctx,
            &slices,
            &by_selector(&format!(
                "spec.nodeName={OTHER_NODE},spec.driver=a.example.com"
            )),
        )
        .await
        .expect_err("a node must not delete another node's ResourceSlices");
    assert_eq!(err.status_code(), Some(403), "{err}");
    assert_eq!(
        slice_names(&admin, &admin_ctx).await,
        ["foreign-a", "ours-b"],
        "foreign node slice survives the refused request"
    );

    handle.shutdown().await.unwrap();
}
