//! What PreBind writes.

use super::*;

/// "node-allocatable-status-rejected-before-claim-writes": the entries are
/// recorded first, so a pod that can't have them allocates nothing.
#[tokio::test(flavor = "current_thread")]
async fn a_refused_status_leaves_the_claim_alone() {
    let client = api_client();
    let ctx = admin_ctx();
    create_ns(&client, &ctx, "ns").await;
    let (mut c, _) = dra_core(vec![uses(device("d0"), "cpu", &[("device", "1")])]);
    add_claim(&mut c, create_claim(&client, &ctx, "c1").await);
    add_pod(&mut c, user("web", "c1", "1"));
    let req = bind(&mut c);
    let mut plan = req.dra.as_deref().cloned().expect("a DRA plan");
    assert!(plan.extra_node_allocatable.is_some());

    // The API server doesn't know the pod.
    let options = DraOptions::default();
    let refused = bind_pod_dra(&client, &ctx, &plan, options).await;
    refused.expect_err("the status of a missing pod can't be written");
    let claim = get_claim(&client, &ctx, "c1").await;
    assert!(devices_of(&claim).is_empty());

    // Only the entries stood in the way.
    plan.extra_node_allocatable = None;
    let bound = bind_pod_dra(&client, &ctx, &plan, options).await;
    bound.expect("the claim can be allocated");
    let claim = get_claim(&client, &ctx, "c1").await;
    assert_eq!(devices_of(&claim), ["d0"]);
}
