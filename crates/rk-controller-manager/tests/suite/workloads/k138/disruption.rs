//! v1.38 Disruption: overlapping budgets are all kept current, and the
//! warning on the Pod names every one of them.

use rk_api_core::{Event, Pod};
use rk_api_policy::PodDisruptionBudget;
use rk_controller_manager::ControllerName;

use super::super::{SHORT, pdb, update_retry};
use crate::fake::FakeServer;
use crate::{base_config, consistently, eventually, labels, make_ns, meta, start, stop, template};

const NS: &str = "k138pa";

fn pod(name: &str, app: &str) -> Pod {
    let tmpl = template(app, "v1");
    let mut p = Pod {
        metadata: meta(NS, name),
        spec: tmpl.spec,
        ..Pod::default()
    };
    p.metadata.labels = tmpl.metadata.labels;
    p
}

fn healthy(server: &FakeServer, name: &str) -> Option<i32> {
    server
        .get::<PodDisruptionBudget>(NS, name)
        .filter(|b| b.status.observed_generation == b.metadata.generation)
        .map(|b| b.status.current_healthy)
}

fn warnings(server: &FakeServer) -> Vec<(String, String)> {
    server
        .list::<Event>(Some(NS))
        .into_iter()
        .filter(|e| e.reason == "MultiplePodDisruptionBudgets")
        .map(|e| (e.involved_object.name, e.message))
        .collect()
}

/// Upstream `TestAddPodEnqueuesAllMatchingPDBs`,
/// `TestUpdatePodEnqueuesPreviouslyMatchingPDB` and
/// `TestUpdatePodDoesNotWarnForOldPodMultiplePDBs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_overlapping_budgets_are_all_synced_and_named() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    for (name, app) in [("pdb-b", "old"), ("pdb-a", "old"), ("pdb-new", "new")] {
        server.create_now(pdb(NS, name, app, Some(1.into()), None));
    }
    let h = start(&server, base_config(&[ControllerName::Disruption])).await;
    server.create_now(pod("p", "old"));
    eventually(&server, NS, "both budgets count the pod", || {
        healthy(&server, "pdb-a") == Some(1)
            && healthy(&server, "pdb-b") == Some(1)
            && healthy(&server, "pdb-new") == Some(0)
            && !warnings(&server).is_empty()
    })
    .await;
    let want = (
        "p".to_owned(),
        format!(
            "Pod \"{NS}\"/\"p\" matches multiple PodDisruptionBudgets [\"pdb-a\" \"pdb-b\"]. \
             Overlapping PDBs are unsupported for eviction."
        ),
    );
    assert!(
        warnings(&server).iter().all(|w| *w == want),
        "{:?}",
        warnings(&server)
    );

    // Relabelled: the budgets of the old labels are synced too, without a
    // warning, because only one budget matches the Pod now.
    for e in server.list::<Event>(Some(NS)) {
        server.delete_now::<Event>(NS, &e.metadata.name);
    }
    update_retry::<Pod, _>(&server, NS, "p", |p| {
        p.metadata.labels = Some(labels(&[("app", "new")]));
    });
    eventually(&server, NS, "only pdb-new counts the pod", || {
        healthy(&server, "pdb-a") == Some(0)
            && healthy(&server, "pdb-b") == Some(0)
            && healthy(&server, "pdb-new") == Some(1)
    })
    .await;
    consistently("no warning for the old labels", SHORT, || {
        warnings(&server).is_empty()
    })
    .await;
    stop(h).await;
}
