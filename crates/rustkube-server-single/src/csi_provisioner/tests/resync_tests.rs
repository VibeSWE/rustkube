use super::*;

/// Astra R1 P1-12: `ensure_csi_node` does not permanently skip after one
/// success; a deleted or stripped `CSINode` is automatically healed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_csi_node_heals_deleted_or_modified_csi_node() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (client, mut p) = mock_provisioner(&tmp);
    assert!(p.ensure_csi_node(true).await.0);
    let got = client
        .get_typed::<Kube<CSINode>>(
            &p.ctx,
            NamespaceScope::Cluster,
            "n1",
            &GetOptions::default(),
        )
        .await
        .expect("CSINode created");
    assert!(
        got.0
            .spec
            .drivers
            .iter()
            .flatten()
            .any(|d| d.name == DRIVER_NAME)
    );
    // Delete CSINode out of band, then re-verify: must be recreated without restart.
    client
        .delete_typed::<Kube<CSINode>>(
            &p.ctx,
            NamespaceScope::Cluster,
            "n1",
            &DeleteOptions::default(),
        )
        .await
        .expect("delete csinode");
    assert!(p.ensure_csi_node(true).await.0);
    let healed = client
        .get_typed::<Kube<CSINode>>(
            &p.ctx,
            NamespaceScope::Cluster,
            "n1",
            &GetOptions::default(),
        )
        .await
        .expect("CSINode healed after deletion");
    assert!(
        healed
            .0
            .spec
            .drivers
            .iter()
            .flatten()
            .any(|d| d.name == DRIVER_NAME && d.node_id == "n1")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_csi_node_unforced_respects_resync_interval() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (client, mut p) = mock_provisioner(&tmp);
    // First unforced call runs because `csi_node_next_check` starts as `None`.
    let (ok, first_next) = p.ensure_csi_node(false).await;
    assert!(ok);
    // Delete CSINode out of band, then call unforced before `CSI_NODE_RESYNC`:
    // it must skip the GET/create rather than polling prematurely.
    client
        .delete_typed::<Kube<CSINode>>(
            &p.ctx,
            NamespaceScope::Cluster,
            "n1",
            &DeleteOptions::default(),
        )
        .await
        .expect("delete csinode");
    let (ok2, second_next) = p.ensure_csi_node(false).await;
    assert!(ok2);
    assert_eq!(first_next, second_next);
    assert!(
        client
            .get_typed::<Kube<CSINode>>(
                &p.ctx,
                NamespaceScope::Cluster,
                "n1",
                &GetOptions::default(),
            )
            .await
            .unwrap_err()
            .is_not_found()
    );
    // Once forced (or after `CSI_NODE_RESYNC`), it heals immediately.
    assert!(p.ensure_csi_node(true).await.0);
    assert!(
        client
            .get_typed::<Kube<CSINode>>(
                &p.ctx,
                NamespaceScope::Cluster,
                "n1",
                &GetOptions::default(),
            )
            .await
            .is_ok()
    );
    assert_eq!(CSI_NODE_RESYNC, RESYNC);
}
