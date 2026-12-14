//! F-326 r9 (D19): the node controller's evidence-only fence settlement,
//! driven through ONE spec reconcile.

use std::sync::Arc;

use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::FakeApiServer;

use super::imported_pod_cidr_tests::{block, node, policy, reconcile, report, spec_of};
use super::*;
use crate::node_ipam::gate_client::GateClient;
use crate::node_ipam::{FENCE_ANNOTATION, WriteOutcome};

/// F-326 D19: a fence answered with the unchanged Node at its old
/// resourceVersion (an elided update) proves nothing: the ambiguous write
/// it fences keeps its block, so a refused write of a frees nothing, b
/// gets a disjoint block, and the late commit leaves both disjoint.
#[tokio::test]
async fn d19_an_elided_fence_never_frees_the_write_it_fences() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    api.create(&node("a", 1, "", &[])).unwrap();
    api.create(&node("b", 2, "", &[])).unwrap();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(policy());
    client.lose_next_update();
    assert!(!reconcile(&client, &ipam, "a", true).await, "504");
    // a's fence comes back unchanged; a's next write is refused.
    client.elide_next_update();
    client.refuse_next_update_of("a");
    let _fenced = reconcile(&client, &ipam, "a", true).await;
    assert!(reconcile(&client, &ipam, "b", true).await);
    let late = client.apply_lost().await;
    assert!(late.iter().all(Result::is_ok), "{late:?}");
    assert_eq!(spec_of(&api, "a"), block("10.244.0.0/24"));
    assert_eq!(
        spec_of(&api, "b"),
        block("10.244.1.0/24"),
        "b got the block a's late write commits"
    );
    assert!(report(&api, &ipam).is_empty(), "disjoint");
}

/// An API pipeline over an in-memory Raft store with identical updates
/// elided, as the server runs it.
fn pipeline_client() -> rk_apiserver::LoopbackClient<RaftStore> {
    let geo = rk_wal::Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    let (store, _) = RaftStore::open(
        rk_wal::MemStore::new(geo).expect("open mem wal"),
        rk_raft_store::MemCheckpointStore::default(),
        rk_raft_store::RaftConfig::default(),
    )
    .expect("open in-memory RaftStore");
    let pipeline = Arc::new(rk_apiserver::ApiPipeline::new(store).with_config(
        rk_apiserver::PipelineConfig {
            elide_noop_updates: true,
            admission: None,
        },
    ));
    rk_apiserver::LoopbackClient::new(pipeline)
}

/// F-326 D19 through the real pipeline (identical updates elided): an
/// imported Node already carries, as its fence annotation, the
/// resourceVersion its write produced, so a fence naming only that
/// resourceVersion is identical and comes back at the SAME
/// resourceVersion. The controller's fence names a value the Node does
/// not carry, commits (a newer resourceVersion) and only then is a
/// recomputed.
#[tokio::test]
async fn d19_a_fence_is_never_an_identical_update_through_the_pipeline() {
    let client = pipeline_client();
    let ctx = RequestContext::new(node_controller_identity());
    let a0 = client
        .create_typed(
            &ctx,
            &Typed(node("a", 1, "", &[])),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let r0: u64 = a0.0.metadata.resource_version.parse().unwrap();
    let mut seeded = a0.0.clone();
    seeded
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(FENCE_ANNOTATION.to_owned(), (r0 + 1).to_string());
    let a1 = client
        .update_typed(&ctx, &Typed(seeded), &UpdateOptions::default())
        .await
        .unwrap();
    let r1 = a1.0.metadata.resource_version.clone();
    assert_eq!(r1, (r0 + 1).to_string(), "an idle store");
    let same = client
        .update_typed(&ctx, &a1, &UpdateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        same.0.metadata.resource_version, r1,
        "the pipeline elides an identical update"
    );

    // a's write at r1 had an ambiguous outcome: a is fenced next.
    let ipam = SharedIpam::new(policy());
    {
        let mut turn = ipam.begin_allocation().await;
        turn.refresh(&client, &ctx).await.unwrap();
        assert_eq!(
            turn.allocate("a", &r1),
            Assignment::Write("10.244.0.0/24".to_owned())
        );
        turn.record_outcome("a", WriteOutcome::Uncertain);
    }
    assert!(reconcile(&client, &ipam, "a", true).await);
    let a = client
        .get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, "a", &GetOptions::default())
        .await
        .unwrap();
    let fence =
        a.0.metadata
            .annotations
            .as_ref()
            .and_then(|m| m.get(FENCE_ANNOTATION))
            .cloned();
    assert_ne!(
        fence.as_deref(),
        Some(r1.as_str()),
        "the fence was identical to the stored Node (elided)"
    );
    assert_eq!(a.0.spec.pod_cidr, "10.244.0.0/24");
    let rv: u64 = a.0.metadata.resource_version.parse().unwrap();
    assert!(rv >= r0 + 3, "fence and write both committed: {rv}");
}
