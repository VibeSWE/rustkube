//! Node expansion (CSI and in-tree `local` PVs) → `pvc/status`
//! reconciliation (`rk_kubelet::volume_expansion`) against the fake API
//! server's real `resourceVersion` / `409 Conflict` semantics.

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_client_api::{Identity, RequestContext};
use rk_kubelet::SystemClock;
use rk_kubelet::fake::{FakeApiServer, FakeVerb};
use rk_kubelet::volume_expansion::{
    ANNOTATION_NODE_EXPANSION_NOT_REQUIRED, ClaimVolume, ExpansionReport, ExpansionSource,
    MAX_ATTEMPTS, NODE_RESIZE_IN_PROGRESS, NODE_RESIZE_INFEASIBLE, NODE_RESIZE_PENDING,
    NodeExpansionMemo, claim_volumes, expand_claim_volume, mark_node_expansion_finished,
};
use rk_kubelet::volumes::{
    ClaimSource, CsiExpandOutcome, CsiVolume, FinalExpandError, VolumeSources, claim_source,
};

const PVC_NS: &str = "default";
const DRIVER: &str = "seaweedfs-csi-driver";
const HANDLE: &str = "pvc-seaweed-1";
const GI: i64 = 1 << 30;

type Outcome = rk_kubelet::Result<CsiExpandOutcome>;
type Report = rk_kubelet::Result<ExpansionReport>;
type Secrets = BTreeMap<String, String>;
type PvcEdit = Box<dyn FnOnce(&mut v1::PersistentVolumeClaim)>;

fn csi_ref(vol: &ClaimVolume) -> Option<&CsiVolume> {
    match &vol.source {
        ExpansionSource::Csi(csi) => Some(csi),
        ExpansionSource::Local { .. } => None,
    }
}

fn csi_mut(vol: &mut ClaimVolume) -> Option<&mut CsiVolume> {
    match &mut vol.source {
        ExpansionSource::Csi(csi) => Some(csi),
        ExpansionSource::Local { .. } => None,
    }
}

fn ctx() -> RequestContext {
    RequestContext::new(Identity::node("n1").expect("node identity"))
}

fn qty(s: &str) -> Quantity {
    Quantity::parse(s).expect("quantity")
}

fn storage(s: &str) -> Option<BTreeMap<String, Quantity>> {
    Some(BTreeMap::from([("storage".to_owned(), qty(s))]))
}

fn cond(t: &str) -> v1::PersistentVolumeClaimCondition {
    v1::PersistentVolumeClaimCondition {
        type_: t.to_owned(),
        status: "True".to_owned(),
        ..v1::PersistentVolumeClaimCondition::default()
    }
}

fn types(pvc: &v1::PersistentVolumeClaim) -> Vec<&str> {
    pvc.status
        .conditions
        .iter()
        .map(|c| c.type_.as_str())
        .collect()
}

fn capacity(pvc: &v1::PersistentVolumeClaim) -> Option<&str> {
    pvc.status
        .capacity
        .as_ref()
        .and_then(|c| c.get("storage"))
        .map(Quantity::as_str)
}

fn resize_status(pvc: &v1::PersistentVolumeClaim) -> Option<&str> {
    pvc.status
        .allocated_resource_statuses
        .as_ref()
        .and_then(|m| m.get("storage"))
        .map(String::as_str)
}

/// Recovery-mode claim: `allocatedResources.storage = alloc`, resize
/// status `status`.
fn recovery(alloc: &str, status: &str) -> PvcEdit {
    let (alloc, status) = (alloc.to_owned(), status.to_owned());
    Box::new(move |p: &mut v1::PersistentVolumeClaim| {
        p.status.allocated_resources = storage(&alloc);
        p.status.allocated_resource_statuses =
            Some(BTreeMap::from([("storage".to_owned(), status)]));
    })
}

fn expanded(_: usize) -> Outcome {
    Ok(CsiExpandOutcome::Expanded)
}

fn failed(class: FinalExpandError) -> impl Fn(usize) -> Outcome {
    move |_| {
        Ok(CsiExpandOutcome::Failed {
            class,
            message: "boom".to_owned(),
        })
    }
}

struct Fixture {
    api: FakeApiServer,
    vol: ClaimVolume,
    memo: NodeExpansionMemo,
    /// What the driver's node `EXPAND_VOLUME` capability query answers.
    supported: bool,
}

impl Fixture {
    fn new(pvc_cap: &str, pv_cap: &str, edit: impl FnOnce(&mut v1::PersistentVolumeClaim)) -> Self {
        Self::with(pvc_cap, pv_cap, edit, |_| {})
    }

    /// A bound claim (`status.capacity = pvc_cap`, `FileSystemResizePending`
    /// and an unrelated condition) and its CSI PV (`spec.capacity = pv_cap`):
    /// what `csi-resizer` leaves after `ControllerExpandVolume` with
    /// `node_expansion_required`.
    fn with(
        pvc_cap: &str,
        pv_cap: &str,
        edit: impl FnOnce(&mut v1::PersistentVolumeClaim),
        edit_pv: impl FnOnce(&mut v1::PersistentVolume),
    ) -> Self {
        let api = FakeApiServer::new(Arc::new(SystemClock));
        let mut pvc = v1::PersistentVolumeClaim::default();
        PVC_NS.clone_into(&mut pvc.metadata.namespace);
        "data".clone_into(&mut pvc.metadata.name);
        "pv-1".clone_into(&mut pvc.spec.volume_name);
        pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pvc.spec.resources.requests = storage(pv_cap);
        let mut pvc = api.create(&pvc).expect("create pvc");
        "Bound".clone_into(&mut pvc.status.phase);
        pvc.status.capacity = storage(pvc_cap);
        pvc.status.conditions = vec![cond("FileSystemResizePending"), cond("Custom")];
        edit(&mut pvc);
        // `edit` may touch spec / metadata (access modes, requests,
        // annotations) as well as status: persist both.
        let status = pvc.status.clone();
        let mut pvc = api.force_update(&pvc).expect("pvc spec");
        pvc.status = status;
        let pvc = api.force_update_status(&pvc).expect("pvc status");

        let mut pv = v1::PersistentVolume::default();
        "pv-1".clone_into(&mut pv.metadata.name);
        pv.spec.capacity = storage(pv_cap);
        pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
            namespace: PVC_NS.to_owned(),
            name: "data".to_owned(),
            uid: pvc.metadata.uid.clone(),
            ..v1::ObjectReference::default()
        }));
        pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
            driver: DRIVER.to_owned(),
            volume_handle: HANDLE.to_owned(),
            ..v1::CSIPersistentVolumeSource::default()
        }));
        edit_pv(&mut pv);
        let pv = api.create(&pv).expect("create pv");
        let vol = ClaimVolume {
            namespace: PVC_NS.to_owned(),
            volume: "swfs".to_owned(),
            claim: "data".to_owned(),
            read_only: false,
            source: ExpansionSource::Csi(CsiVolume {
                pv_name: "pv-1".to_owned(),
                driver: DRIVER.to_owned(),
                volume_handle: HANDLE.to_owned(),
                access_modes: vec!["ReadWriteOnce".to_owned()],
                pvc_uid: pvc.metadata.uid,
                pv_uid: pv.metadata.uid,
                ..CsiVolume::default()
            }),
        };
        Self {
            api,
            vol,
            memo: NodeExpansionMemo::default(),
            supported: true,
        }
    }

    fn pvc(&self) -> v1::PersistentVolumeClaim {
        self.api.get(PVC_NS, "data").expect("pvc")
    }

    fn pv(&self) -> v1::PersistentVolume {
        self.api.get("", "pv-1").expect("pv")
    }

    fn status_writes(&self) -> usize {
        self.api
            .count(FakeVerb::UpdateStatus, "persistentvolumeclaims")
    }

    /// Runs the reconciler with a scripted `NodeExpandVolume`, recording
    /// every requested size and the secrets it carried.
    async fn run_with(
        &mut self,
        outcome: impl Fn(usize) -> Outcome,
    ) -> (Report, Vec<(i64, Secrets)>) {
        let calls = Mutex::new(Vec::new());
        let supported = self.supported;
        let report = expand_claim_volume(
            &self.api,
            &ctx(),
            &self.vol,
            &mut self.memo,
            SystemTime::now(),
            || ready(Ok(supported)),
            |bytes, secrets| {
                let mut c = calls.lock().expect("calls");
                c.push((bytes, secrets));
                ready(outcome(c.len()))
            },
        )
        .await;
        (report, calls.into_inner().expect("calls"))
    }

    async fn run(&mut self, outcome: impl Fn(usize) -> Outcome) -> (Report, Vec<i64>) {
        let (report, calls) = self.run_with(outcome).await;
        (report, calls.into_iter().map(|(b, _)| b).collect())
    }

    fn assert_skipped(&self, report: &Report, calls: &[i64]) {
        assert!(
            matches!(report, Ok(ExpansionReport::Skipped(_))),
            "{report:?}"
        );
        assert!(calls.is_empty());
        assert_eq!(self.status_writes(), 0);
    }
}

#[tokio::test]
async fn pending_fs_resize_is_expanded_and_pvc_status_reconciled() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    let before = f.pvc();
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("expand"),
        ExpansionReport::Expanded {
            target_bytes: 2 * GI,
            status_updated: true
        }
    );
    assert_eq!(calls, vec![2 * GI], "one NodeExpandVolume to the PV size");
    let after = f.pvc();
    assert_eq!(capacity(&after), Some("2Gi"));
    assert_eq!(
        types(&after),
        vec!["Custom"],
        "FileSystemResizePending removed, unrelated conditions kept"
    );
    assert_eq!(after.spec, before.spec, "spec never written");
    assert_eq!(after.status.phase, "Bound");
    assert_eq!(f.status_writes(), 1);
    assert_eq!(f.memo.applied, Some(qty("2Gi")), "node-local size");

    // Converged: a second pass is a no-op (no RPC, no write).
    let (report, calls) = f.run(expanded).await;
    assert_eq!(report.expect("noop"), ExpansionReport::UpToDate);
    assert!(calls.is_empty());
    assert_eq!(f.status_writes(), 1);
}

#[tokio::test]
async fn already_expanded_claims_cost_no_rpc_and_no_write() {
    for (pvc_cap, pv_cap) in [("2Gi", "2Gi"), ("3Gi", "2Gi")] {
        let mut f = Fixture::new(pvc_cap, pv_cap, |p| p.status.conditions.clear());
        let (report, calls) = f.run(expanded).await;
        assert_eq!(report.expect("noop"), ExpansionReport::UpToDate);
        assert!(
            calls.is_empty(),
            "{pvc_cap} >= {pv_cap}: no NodeExpandVolume"
        );
        assert_eq!(f.status_writes(), 0);
    }
    // Missing claim capacity: nothing to compare, nothing done.
    let mut f = Fixture::new("1Gi", "2Gi", |p| p.status.capacity = None);
    let (report, calls) = f.run(expanded).await;
    assert_eq!(report.expect("noop"), ExpansionReport::UpToDate);
    assert!(calls.is_empty());
}

#[tokio::test]
async fn rwx_volume_is_expanded_on_every_node_using_node_local_size() {
    // Node B mounted the volume at 1Gi; node A since expanded it and
    // updated the claim (legacy resizer): node B still expands, once, and
    // has nothing to write.
    let mut f = Fixture::new("2Gi", "2Gi", |p| {
        p.spec.access_modes = vec!["ReadWriteMany".to_owned()];
        p.status.conditions.clear();
    });
    f.memo.applied = Some(qty("1Gi"));
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("node B"),
        ExpansionReport::Expanded {
            target_bytes: 2 * GI,
            status_updated: false
        }
    );
    assert_eq!(calls, vec![2 * GI]);
    assert_eq!(f.status_writes(), 0, "claim already reconciled by node A");
    assert_eq!(f.memo.applied, Some(qty("2Gi")));
    let (report, calls) = f.run(expanded).await;
    assert_eq!(report.expect("done"), ExpansionReport::UpToDate);
    assert!(calls.is_empty(), "never expanded twice for one size");

    // A node first seeing the volume at the claim's size: nothing to do.
    f.memo = NodeExpansionMemo::default();
    let (report, calls) = f.run(expanded).await;
    assert_eq!(report.expect("fresh node"), ExpansionReport::UpToDate);
    assert!(calls.is_empty());
    assert_eq!(f.memo.applied, Some(qty("2Gi")), "InitializeClaimSize");

    // Recovery resizer, claim already at the target: RWX expands without a
    // status write; the opt-out annotation (and RWO) converge without RPC.
    let rwx = |p: &mut v1::PersistentVolumeClaim| {
        p.spec.access_modes = vec!["ReadWriteMany".to_owned()];
        p.status.allocated_resources = storage("2Gi");
    };
    let mut f = Fixture::new("2Gi", "2Gi", rwx);
    f.memo.applied = Some(qty("1Gi"));
    let (report, calls) = f.run(expanded).await;
    let want = ExpansionReport::Expanded {
        target_bytes: 2 * GI,
        status_updated: false,
    };
    assert_eq!(report.expect("RWX recovery"), want);
    assert_eq!(calls, vec![2 * GI]);
    assert_eq!(f.status_writes(), 0);
    let opted_out: PvcEdit = Box::new(move |p: &mut v1::PersistentVolumeClaim| {
        rwx(p);
        p.metadata.annotations = Some(BTreeMap::from([(
            ANNOTATION_NODE_EXPANSION_NOT_REQUIRED.to_owned(),
            "true".to_owned(),
        )]));
    });
    let rwo: PvcEdit = Box::new(|p: &mut v1::PersistentVolumeClaim| {
        p.status.allocated_resources = storage("2Gi");
    });
    for edit in [opted_out, rwo] {
        let mut f = Fixture::new("2Gi", "2Gi", edit);
        f.memo.applied = Some(qty("1Gi"));
        let (report, calls) = f.run(expanded).await;
        assert_eq!(report.expect("converged"), ExpansionReport::UpToDate);
        assert!(calls.is_empty());
        assert_eq!(f.memo.applied, Some(qty("2Gi")));
        assert_eq!(f.status_writes(), 0);
    }
}

#[tokio::test]
async fn rpc_failures_leave_the_claim_pending_for_retry() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    let rv = f.pvc().metadata.resource_version;
    let (report, calls) = f
        .run(|_| {
            Err(rk_kubelet::Error::new(
                rk_kubelet::ErrorKind::Volume,
                "NodeExpandVolume: UNAVAILABLE",
            ))
        })
        .await;
    assert!(report.is_err(), "retryable error surfaces: {report:?}");
    assert_eq!(calls, vec![2 * GI]);
    // Final (non-precondition) errors are retried too (legacy resizer).
    let (report, _) = f.run(failed(FinalExpandError::Other)).await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(after.metadata.resource_version, rv, "claim untouched");
    assert_eq!(capacity(&after), Some("1Gi"));
    assert!(types(&after).contains(&"FileSystemResizePending"));
    assert_eq!(f.status_writes(), 0);
    assert_eq!(f.memo.applied, Some(qty("1Gi")));

    // FAILED_PRECONDITION never blocks the mount and is settled.
    let (report, _) = f.run(failed(FinalExpandError::FailedPrecondition)).await;
    assert!(
        matches!(report, Ok(ExpansionReport::FailedPrecondition { .. })),
        "{report:?}"
    );
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("settled"),
        ExpansionReport::Settled {
            target_bytes: 2 * GI
        }
    );
    assert!(calls.is_empty());
    assert_eq!(f.status_writes(), 0);
}

#[tokio::test]
async fn driver_without_expand_capability_leaves_the_claim_alone() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    let (report, calls) = f.run(|_| Ok(CsiExpandOutcome::NotSupported)).await;
    assert_eq!(
        report.expect("not supported"),
        ExpansionReport::NotSupported {
            target_bytes: 2 * GI
        }
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(f.status_writes(), 0);
    assert!(types(&f.pvc()).contains(&"FileSystemResizePending"));

    // Settled for that target: not retried …
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("settled"),
        ExpansionReport::Settled {
            target_bytes: 2 * GI
        }
    );
    assert!(calls.is_empty());
    // … until the target changes.
    let mut pv = f.pv();
    pv.spec.capacity = storage("3Gi");
    f.api.force_update(&pv).expect("grow pv");
    let (report, calls) = f.run(expanded).await;
    assert!(matches!(report, Ok(ExpansionReport::Expanded { .. })));
    assert_eq!(calls, vec![3 * GI]);
}

#[tokio::test]
async fn recovery_claim_on_a_driver_without_expand_capability_records_node_resize_error() {
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    let (report, calls) = f.run(|_| Ok(CsiExpandOutcome::NotSupported)).await;
    assert!(
        report.is_err(),
        "pending node expansion cannot finish: {report:?}"
    );
    assert_eq!(calls.len(), 1);
    let after = f.pvc();
    assert_eq!(capacity(&after), Some("1Gi"));
    assert!(
        types(&after).contains(&"NodeResizeError"),
        "{:?}",
        types(&after)
    );
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_IN_PROGRESS));
    assert!(f.memo.final_error);
}

#[tokio::test]
async fn read_only_claim_sources_are_never_expanded() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    f.vol.read_only = true;
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("read-only"),
        ExpansionReport::ReadOnly {
            target_bytes: 2 * GI
        }
    );
    assert!(calls.is_empty());
    assert_eq!(f.status_writes(), 0);
    let (report, _) = f.run(expanded).await;
    assert!(
        matches!(report, Ok(ExpansionReport::Settled { .. })),
        "warned once: {report:?}"
    );

    // A read-only PV source alone does not suppress the resize (upstream
    // only honours `persistentVolumeClaim.readOnly`).
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    csi_mut(&mut f.vol).expect("csi source").read_only = true;
    let (report, calls) = f.run(expanded).await;
    assert!(matches!(report, Ok(ExpansionReport::Expanded { .. })));
    assert_eq!(calls, vec![2 * GI]);
}

#[tokio::test]
async fn conflicting_status_writer_is_preserved_and_expansion_retried() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    let api = f.api.clone();
    let (report, calls) = f
        .run(|n| {
            if n == 1 {
                // A concurrent status writer between our read and our PUT.
                let mut p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
                p.status.conditions.push(cond("Concurrent"));
                api.force_update_status(&p).expect("concurrent write");
            }
            Ok(CsiExpandOutcome::Expanded)
        })
        .await;
    assert_eq!(
        report.expect("expand"),
        ExpansionReport::Expanded {
            target_bytes: 2 * GI,
            status_updated: true
        }
    );
    assert_eq!(
        calls,
        vec![2 * GI, 2 * GI],
        "re-read, re-planned, NodeExpandVolume re-issued (idempotent)"
    );
    let after = f.pvc();
    assert_eq!(capacity(&after), Some("2Gi"));
    assert_eq!(types(&after), vec!["Custom", "Concurrent"]);
    assert_eq!(f.status_writes(), 2, "one 409, one success");
}

#[tokio::test]
async fn capacity_is_never_lowered_by_a_racing_update() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    let api = f.api.clone();
    let (report, calls) = f
        .run(|_| {
            let mut p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
            p.status.capacity = storage("3Gi");
            api.force_update_status(&p).expect("racing write");
            Ok(CsiExpandOutcome::Expanded)
        })
        .await;
    assert_eq!(report.expect("converged"), ExpansionReport::UpToDate);
    assert_eq!(calls.len(), 1);
    assert_eq!(capacity(&f.pvc()), Some("3Gi"));
}

#[test]
fn fractional_capacity_sharing_the_byte_ceiling_is_not_lowered() {
    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.status.capacity = storage("1001");
    // 1000.5 rounds up to the same 1001 bytes but is numerically smaller.
    let next = mark_node_expansion_finished(&pvc, &qty("1000.5"));
    assert_eq!(capacity(&next), Some("1001"));
    let next = mark_node_expansion_finished(&pvc, &qty("1001.5"));
    assert_eq!(capacity(&next), Some("1001500m"), "canonical form");
    pvc.status.capacity = storage("1000.5");
    let next = mark_node_expansion_finished(&pvc, &qty("1001"));
    assert_eq!(capacity(&next), Some("1001"));
}

#[tokio::test]
async fn persistent_conflicts_are_bounded_and_reported() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    let api = f.api.clone();
    let (report, calls) = f
        .run(|n| {
            let mut p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
            p.status.conditions.push(cond(&format!("Racer{n}")));
            api.force_update_status(&p).expect("racing write");
            Ok(CsiExpandOutcome::Expanded)
        })
        .await;
    assert!(report.is_err(), "{report:?}");
    assert_eq!(calls.len(), MAX_ATTEMPTS);
    assert_eq!(capacity(&f.pvc()), Some("1Gi"));
}

#[tokio::test]
async fn recovery_resizer_statuses_follow_upstream() {
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_PENDING));
    let api = f.api.clone();
    let seen = Mutex::new(None);
    let (report, _) = f
        .run(|_| {
            let p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
            *seen.lock().expect("seen") = resize_status(&p).map(str::to_owned);
            Ok(CsiExpandOutcome::Expanded)
        })
        .await;
    assert!(matches!(report, Ok(ExpansionReport::Expanded { .. })));
    assert_eq!(
        seen.into_inner().expect("seen").as_deref(),
        Some(NODE_RESIZE_IN_PROGRESS),
        "marked NodeResizeInProgress before the RPC"
    );
    let after = f.pvc();
    assert_eq!(capacity(&after), Some("2Gi"));
    assert_eq!(after.status.allocated_resource_statuses, None);
    assert_eq!(after.status.allocated_resources, storage("2Gi"));
    assert_eq!(types(&after), vec!["Custom"]);

    // Infeasible: NodeResizeInfeasible + NodeResizeError, capacity kept;
    // afterwards the claim waits for the controller (no further RPC).
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    let (report, _) = f.run(failed(FinalExpandError::Infeasible)).await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(capacity(&after), Some("1Gi"));
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_INFEASIBLE));
    assert!(types(&after).contains(&"NodeResizeError"));
    assert!(types(&after).contains(&"FileSystemResizePending"));
    let (report, calls) = f.run(expanded).await;
    assert_eq!(report.expect("wait"), ExpansionReport::Wait);
    assert!(calls.is_empty());
}

#[tokio::test]
async fn final_failure_after_a_request_change_is_marked_infeasible() {
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    let (report, _) = f.run(failed(FinalExpandError::Other)).await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(
        resize_status(&after),
        Some(NODE_RESIZE_IN_PROGRESS),
        "a plain final error keeps the node expansion pending"
    );
    assert!(types(&after).contains(&"NodeResizeError"));
    assert!(f.memo.final_error);

    // The user lowers the request to recover; the next final failure must
    // hand the claim back to the controller instead of stranding it.
    let mut pvc = f.pvc();
    pvc.spec.resources.requests = storage("1536Mi");
    f.api.force_update(&pvc).expect("user edit");
    let (report, calls) = f.run(failed(FinalExpandError::Other)).await;
    assert!(report.is_err());
    assert_eq!(calls, vec![2 * GI]);
    let after = f.pvc();
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_INFEASIBLE));
    assert_eq!(capacity(&after), Some("1Gi"));

    // Without an earlier final failure on this node a request change alone
    // does not (upstream `CheckVolumeInFailedExpansionWithFinalErrors`).
    let mut f = Fixture::new("1Gi", "2Gi", |p| {
        recovery("2Gi", NODE_RESIZE_IN_PROGRESS)(p);
        p.spec.resources.requests = storage("1536Mi");
    });
    let (report, _) = f.run(failed(FinalExpandError::Other)).await;
    assert!(report.is_err());
    assert_eq!(resize_status(&f.pvc()), Some(NODE_RESIZE_IN_PROGRESS));
}

/// A `NodeExpandVolume` failing with `class` after `racer` rewrote the
/// claim status (so our failure write hits `409 Conflict`).
/// Takes the server by value: a borrowed one would be captured by the
/// returned closure (edition 2024) and conflict with `Fixture::run`.
fn racing_failure(
    api: FakeApiServer,
    class: FinalExpandError,
    racer: impl Fn(&mut v1::PersistentVolumeClaim),
) -> impl Fn(usize) -> Outcome {
    move |_| {
        let mut p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
        racer(&mut p);
        api.force_update_status(&p).expect("racing write");
        Ok(CsiExpandOutcome::Failed {
            class,
            message: "boom".to_owned(),
        })
    }
}

#[tokio::test]
async fn failure_is_not_stamped_over_a_superseding_claim_update() {
    // Another node finishes the expansion between our read and our failure
    // write: the 409 re-check sees the claim done and writes nothing.
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    let finish = racing_failure(f.api.clone(), FinalExpandError::Infeasible, |p| {
        p.status.capacity = storage("2Gi");
        p.status.allocated_resource_statuses = None;
        p.status.conditions.retain(|c| c.type_ == "Custom");
    });
    let (report, _) = f.run(finish).await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(capacity(&after), Some("2Gi"));
    assert_eq!(resize_status(&after), None, "never NodeResizeInfeasible");
    assert_eq!(types(&after), vec!["Custom"], "no stale NodeResizeError");

    // The controller allocates a new target meanwhile: superseded.
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    let supersede = racing_failure(f.api.clone(), FinalExpandError::Other, |p| {
        recovery("3Gi", "ControllerResizeInProgress")(p);
    });
    let (report, _) = f.run(supersede).await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(resize_status(&after), Some("ControllerResizeInProgress"));
    assert!(!types(&after).contains(&"NodeResizeError"));

    // An unrelated concurrent write: the failure is re-applied on top.
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    let unrelated = racing_failure(f.api.clone(), FinalExpandError::Infeasible, |p| {
        p.status.conditions.push(cond("Concurrent"));
    });
    let (report, _) = f.run(unrelated).await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_INFEASIBLE));
    assert!(types(&after).contains(&"NodeResizeError"));
    assert!(types(&after).contains(&"Concurrent"));
}

#[tokio::test]
async fn invalid_allocated_size_is_reported_not_guessed() {
    let no_storage: PvcEdit = Box::new(|p: &mut v1::PersistentVolumeClaim| {
        p.status.allocated_resources = Some(BTreeMap::new());
        p.status.allocated_resource_statuses = Some(BTreeMap::from([(
            "storage".to_owned(),
            NODE_RESIZE_PENDING.to_owned(),
        )]));
    });
    for edit in [recovery("0", NODE_RESIZE_PENDING), no_storage] {
        let mut f = Fixture::new("1Gi", "2Gi", edit);
        let (report, calls) = f.run(expanded).await;
        assert!(report.is_err(), "{report:?}");
        assert!(calls.is_empty(), "never falls back to the PV size");
        assert_eq!(f.status_writes(), 0);
    }
}

#[tokio::test]
async fn node_expand_secret_ref_is_resolved_or_fails_closed() {
    let with_ref = |pv: &mut v1::PersistentVolume| {
        if let Some(csi) = pv.spec.persistent_volume_source.csi.as_mut() {
            csi.node_expand_secret_ref = Some(Box::new(v1::SecretReference {
                name: "expand-creds".to_owned(),
                namespace: "drivers".to_owned(),
            }));
        }
    };
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, with_ref);
    let (report, calls) = f.run(expanded).await;
    assert!(report.is_err(), "missing Secret: {report:?}");
    assert!(calls.is_empty(), "no NodeExpandVolume without its secrets");
    assert_eq!(f.status_writes(), 0);

    let mut secret = v1::Secret::default();
    secret.metadata.namespace = "drivers".to_owned();
    secret.metadata.name = "expand-creds".to_owned();
    secret.data = Some(BTreeMap::from([(
        "token".to_owned(),
        Some(b"s3cr3t".to_vec()),
    )]));
    f.api.create(&secret).expect("secret");
    let (report, calls) = f.run_with(expanded).await;
    assert!(matches!(report, Ok(ExpansionReport::Expanded { .. })));
    let want = BTreeMap::from([("token".to_owned(), "s3cr3t".to_owned())]);
    assert_eq!(calls, vec![(2 * GI, want)]);

    // Not UTF-8: fail closed as well.
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, with_ref);
    secret.data = Some(BTreeMap::from([("token".to_owned(), Some(vec![0xff]))]));
    f.api.create(&secret).expect("secret");
    let (report, calls) = f.run(expanded).await;
    assert!(report.is_err());
    assert!(calls.is_empty());
}

#[tokio::test]
async fn rebound_unbound_or_foreign_volumes_are_skipped() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    csi_mut(&mut f.vol).expect("csi source").volume_handle = "other-handle".to_owned();
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    csi_mut(&mut f.vol).expect("csi source").pv_name = "pv-2".to_owned();
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    f.vol.claim = "gone".to_owned();
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    // Claim no longer Bound.
    let mut f = Fixture::new("1Gi", "2Gi", |p| p.status.phase = "Lost".to_owned());
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    // PV bound to another claim UID (claim deleted and recreated).
    let other_uid = |pv: &mut v1::PersistentVolume| {
        if let Some(r) = pv.spec.claim_ref.as_mut() {
            r.uid = "another-uid".to_owned();
        }
    };
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, other_uid);
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    // Fresh PV without a CSI (or adoptable local-path) source.
    let nfs = |pv: &mut v1::PersistentVolume| {
        pv.spec.persistent_volume_source.csi = None;
        pv.spec.persistent_volume_source.nfs = Some(Box::new(v1::NFSVolumeSource {
            server: "nfs".to_owned(),
            path: "/x".to_owned(),
            read_only: false,
        }));
    };
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, nfs);
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);
}

#[test]
fn claim_volumes_lists_used_csi_claims_with_claim_read_only() {
    let mut pod = v1::Pod::default();
    pod.metadata.namespace = PVC_NS.to_owned();
    let claim = |vol: &str, claim: &str, read_only: bool| v1::Volume {
        name: vol.to_owned(),
        volume_source: v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only,
            })),
            ..v1::VolumeSource::default()
        },
    };
    pod.spec.volumes = vec![
        claim("a", "ca", true),
        claim("b", "cb", false),
        claim("unused", "ca", false),
        claim("dev", "ca", false),
        v1::Volume {
            name: "scratch".to_owned(),
            volume_source: v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        },
    ];
    let mount = |name: &str| v1::VolumeMount {
        name: name.to_owned(),
        // A read-only container mount never suppresses expansion.
        read_only: true,
        ..v1::VolumeMount::default()
    };
    pod.spec.containers = Some(vec![v1::Container {
        name: "c".to_owned(),
        volume_mounts: vec![mount("a"), mount("b"), mount("scratch")],
        ..v1::Container::default()
    }]);
    pod.spec.init_containers = vec![v1::Container {
        name: "i".to_owned(),
        volume_devices: vec![v1::VolumeDevice {
            name: "dev".to_owned(),
            device_path: "/dev/xvda".to_owned(),
        }],
        ..v1::Container::default()
    }];
    let mut sources = VolumeSources::default();
    let csi = CsiVolume {
        pv_name: "pv-a".to_owned(),
        driver: DRIVER.to_owned(),
        read_only: true,
        ..CsiVolume::default()
    };
    sources
        .claims
        .insert("ca".to_owned(), ClaimSource::Csi(Box::new(csi.clone())));
    sources
        .claims
        .insert("cb".to_owned(), ClaimSource::Pending("unbound".to_owned()));
    let got = claim_volumes(&pod, &sources);
    let names: Vec<(&str, bool)> = got
        .iter()
        .map(|c| (c.volume.as_str(), c.read_only))
        .collect();
    assert_eq!(
        names,
        vec![("a", true), ("dev", false)],
        "unused claims ignored; readOnly only from the claim source"
    );
    assert!(got.iter().all(|c| c.claim == "ca" && c.namespace == PVC_NS));
    assert!(
        got.iter()
            .all(|c| matches!(&c.source, ExpansionSource::Csi(v) if *v == csi)),
        "PV source kept verbatim"
    );
}

#[test]
fn raw_block_persistent_volumes_keep_their_mode() {
    let mut pv = v1::PersistentVolume::default();
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: DRIVER.to_owned(),
        volume_handle: HANDLE.to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    let block = |pv: &v1::PersistentVolume| match claim_source("pv-1", pv) {
        ClaimSource::Csi(c) => c.block,
        other => panic!("not CSI: {other:?}"),
    };
    assert!(!block(&pv));
    pv.spec.volume_mode = Some("Filesystem".to_owned());
    assert!(!block(&pv));
    pv.spec.volume_mode = Some("Block".to_owned());
    assert!(block(&pv));
}

#[tokio::test]
async fn failure_is_not_stamped_on_a_claim_reset_to_node_resize_pending() {
    // The resizer hands the claim back as `NodeResizePending` between our
    // read and our failure write: a new round, never stamped infeasible.
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    let reset = racing_failure(f.api.clone(), FinalExpandError::Infeasible, |p| {
        recovery("2Gi", NODE_RESIZE_PENDING)(p);
    });
    let (report, _) = f.run(reset).await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_PENDING));
    assert!(!types(&after).contains(&"NodeResizeError"));
}

#[tokio::test]
async fn infeasible_on_failure_is_re_evaluated_against_the_fresh_request() {
    // An earlier final failure on this node; the request still equals the
    // target when the RPC starts, then the user lowers it before our
    // failure write (409): the re-read claim is marked infeasible.
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    f.memo.final_error = true;
    let api = f.api.clone();
    let (report, calls) = f
        .run(|_| {
            let mut p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
            p.spec.resources.requests = storage("1536Mi");
            api.force_update(&p).expect("user edit");
            Ok(CsiExpandOutcome::Failed {
                class: FinalExpandError::Other,
                message: "boom".to_owned(),
            })
        })
        .await;
    assert!(report.is_err());
    assert_eq!(calls, vec![2 * GI]);
    let after = f.pvc();
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_INFEASIBLE));
    assert!(types(&after).contains(&"NodeResizeError"));

    // Same prior failure, request unchanged: a plain final error.
    let mut f = Fixture::new("1Gi", "2Gi", recovery("2Gi", NODE_RESIZE_IN_PROGRESS));
    f.memo.final_error = true;
    let (report, _) = f.run(failed(FinalExpandError::Other)).await;
    assert!(report.is_err());
    assert_eq!(resize_status(&f.pvc()), Some(NODE_RESIZE_IN_PROGRESS));
}

#[tokio::test]
async fn expand_capability_is_checked_before_the_secret_ref() {
    let with_ref = |pv: &mut v1::PersistentVolume| {
        if let Some(csi) = pv.spec.persistent_volume_source.csi.as_mut() {
            csi.node_expand_secret_ref = Some(Box::new(v1::SecretReference {
                name: "missing".to_owned(),
                namespace: "drivers".to_owned(),
            }));
        }
    };
    // Legacy claim, driver without EXPAND_VOLUME, Secret missing: the
    // mount is not blocked and the Secret is never fetched.
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, with_ref);
    f.supported = false;
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("not supported"),
        ExpansionReport::NotSupported {
            target_bytes: 2 * GI
        }
    );
    assert!(calls.is_empty(), "no NodeExpandVolume");
    assert_eq!(f.api.count(FakeVerb::Get, "secrets"), 0);
    assert_eq!(f.status_writes(), 0);

    // Recovery claim waiting for the node: NodeResizeError as upstream,
    // still without touching the Secret.
    let edit = recovery("2Gi", NODE_RESIZE_PENDING);
    let mut f = Fixture::with("1Gi", "2Gi", edit, with_ref);
    f.supported = false;
    let (report, calls) = f.run(expanded).await;
    assert!(report.is_err(), "{report:?}");
    assert!(calls.is_empty());
    assert_eq!(f.api.count(FakeVerb::Get, "secrets"), 0);
    let after = f.pvc();
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_IN_PROGRESS));
    assert!(types(&after).contains(&"NodeResizeError"));
}

#[tokio::test]
async fn raw_block_csi_volumes_expand_and_mismatches_or_adopted_are_skipped() {
    let block = |pv: &mut v1::PersistentVolume| pv.spec.volume_mode = Some("Block".to_owned());

    // A native CSI raw block volume with a matching block publication expands.
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, block);
    csi_mut(&mut f.vol).expect("csi source").block = true;
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("expanded"),
        ExpansionReport::Expanded {
            target_bytes: 2 * GI,
            status_updated: true,
        }
    );
    assert_eq!(calls.len(), 1);

    // VolumeMode mismatch (PV Block vs published Filesystem) is skipped.
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, block);
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    // VolumeMode mismatch (PV Filesystem vs published Block) is skipped.
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    csi_mut(&mut f.vol).expect("csi source").block = true;
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    // An adopted local-path PV declaring `volumeMode: Block` is skipped too.
    let adopted_block = |pv: &mut v1::PersistentVolume| {
        pv.spec.persistent_volume_source.csi = None;
        pv.spec.persistent_volume_source.host_path = Some(Box::new(v1::HostPathVolumeSource {
            path: "/var/lib/rancher/k3s/storage/pvc-block_default_data".to_owned(),
            ..v1::HostPathVolumeSource::default()
        }));
        pv.spec.storage_class_name = "local-path".to_owned();
        pv.spec.volume_mode = Some("Block".to_owned());
    };
    let mut f = Fixture::with("1Gi", "2Gi", |_| {}, adopted_block);
    let pv_name = csi_ref(&f.vol).expect("csi source").pv_name.clone();
    let c = csi_mut(&mut f.vol).expect("csi source");
    c.driver = "local.csi.rustkube.io".to_owned();
    c.volume_handle = pv_name;
    c.block = true;
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);
}

#[tokio::test]
async fn recreated_claim_or_pv_behind_the_publication_is_skipped() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    csi_mut(&mut f.vol).expect("csi source").pvc_uid = "published-claim-uid".to_owned();
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    csi_mut(&mut f.vol).expect("csi source").pv_uid = "published-pv-uid".to_owned();
    let (report, calls) = f.run(expanded).await;
    f.assert_skipped(&report, &calls);

    // Unknown publication UIDs are pinned from the first snapshot.
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    csi_mut(&mut f.vol).expect("csi source").pvc_uid.clear();
    csi_mut(&mut f.vol).expect("csi source").pv_uid.clear();
    let (report, calls) = f.run(expanded).await;
    assert!(
        matches!(report, Ok(ExpansionReport::Expanded { .. })),
        "{report:?}"
    );
    assert_eq!(calls, vec![2 * GI]);
}

#[tokio::test]
async fn rwx_recovery_is_not_repeated_once_this_node_reached_the_target() {
    // The PV grew past the allocated size: this node expands to the
    // allocated target once, then converges instead of re-issuing it.
    let rwx = |p: &mut v1::PersistentVolumeClaim| {
        p.spec.access_modes = vec!["ReadWriteMany".to_owned()];
        p.status.allocated_resources = storage("2Gi");
    };
    let mut f = Fixture::new("2Gi", "3Gi", rwx);
    f.memo.applied = Some(qty("1Gi"));
    let (report, calls) = f.run(expanded).await;
    let want = ExpansionReport::Expanded {
        target_bytes: 2 * GI,
        status_updated: false,
    };
    assert_eq!(report.expect("RWX recovery"), want);
    assert_eq!(calls, vec![2 * GI]);
    for _ in 0..2 {
        let (report, calls) = f.run(expanded).await;
        assert_eq!(report.expect("converged"), ExpansionReport::UpToDate);
        assert!(calls.is_empty(), "never repeated for the same target");
    }
    assert_eq!(f.memo.applied, Some(qty("2Gi")));
    assert_eq!(f.status_writes(), 0);
}

#[tokio::test]
async fn rwx_catch_up_failure_never_stamps_completed_claim_after_conflict() {
    // An already-completed RWX claim (status cleared) undergoing node-local
    // catch-up must never be stamped NodeResizeInfeasible even if the RPC
    // fails Infeasible while an unrelated update races on the claim.
    let rwx = |p: &mut v1::PersistentVolumeClaim| {
        p.spec.access_modes = vec!["ReadWriteMany".to_owned()];
        p.status.allocated_resources = storage("2Gi");
        p.status.allocated_resource_statuses = None;
        p.status.conditions.clear();
    };
    let mut f = Fixture::new("2Gi", "2Gi", rwx);
    f.memo.applied = Some(qty("1Gi"));
    let race = racing_failure(f.api.clone(), FinalExpandError::Infeasible, |p| {
        p.status.conditions.push(cond("Custom"));
    });
    let (report, calls) = f.run(race).await;
    assert!(report.is_err(), "{report:?}");
    assert_eq!(calls, vec![2 * GI]);
    let after = f.pvc();
    assert_eq!(resize_status(&after), None);
    assert_eq!(types(&after), vec!["Custom"]);
    assert_eq!(f.status_writes(), 0);
}

#[tokio::test]
async fn legacy_catch_up_on_an_updated_claim_writes_no_status() {
    // Another writer already recorded the size and started a newer resize
    // (`Resizing`): this node still expands its volume but never rewrites
    // the claim (which would strip the condition).
    let mut f = Fixture::new("2Gi", "2Gi", |p| {
        p.status.conditions = vec![cond("Resizing"), cond("Custom")];
    });
    f.memo.applied = Some(qty("1Gi"));
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("catch-up"),
        ExpansionReport::Expanded {
            target_bytes: 2 * GI,
            status_updated: false
        }
    );
    assert_eq!(calls, vec![2 * GI]);
    assert_eq!(f.status_writes(), 0);
    assert_eq!(types(&f.pvc()), vec!["Resizing", "Custom"]);
}

#[tokio::test]
async fn fractional_growth_within_one_byte_ceiling_is_still_expanded() {
    // 1000.5 and 1001 share the 1001-byte ceiling but 1000.5 < 1001.
    let mut f = Fixture::new("1000.5", "1001", |p| p.status.conditions.clear());
    let (report, calls) = f.run(expanded).await;
    assert_eq!(
        report.expect("expand"),
        ExpansionReport::Expanded {
            target_bytes: 1001,
            status_updated: true
        }
    );
    assert_eq!(calls, vec![1001]);
    assert_eq!(capacity(&f.pvc()), Some("1001"));
    let (report, calls) = f.run(expanded).await;
    assert_eq!(report.expect("done"), ExpansionReport::UpToDate);
    assert!(calls.is_empty());
}

#[test]
fn expansion_memo_is_keyed_by_publication() {
    let vol = |pv_uid: &str, pvc_uid: &str| ClaimVolume {
        namespace: PVC_NS.to_owned(),
        volume: "swfs".to_owned(),
        claim: "data".to_owned(),
        read_only: false,
        source: ExpansionSource::Csi(CsiVolume {
            pv_uid: pv_uid.to_owned(),
            pvc_uid: pvc_uid.to_owned(),
            ..CsiVolume::default()
        }),
    };
    let key = vol("pv-a", "pvc-a").expansion_key();
    assert_eq!(
        key,
        ("swfs".to_owned(), "pv-a".to_owned(), "pvc-a".to_owned())
    );
    assert_ne!(key, vol("pv-a", "pvc-b").expansion_key(), "recreated claim");
    assert_ne!(key, vol("pv-b", "pvc-a").expansion_key(), "recreated PV");
    let local = ClaimVolume {
        namespace: PVC_NS.to_owned(),
        volume: "swfs".to_owned(),
        claim: "data".to_owned(),
        read_only: false,
        source: ExpansionSource::Local {
            path: "/data/vol".to_owned(),
        },
    };
    assert_eq!(
        local.expansion_key(),
        (
            "swfs".to_owned(),
            "local:/data/vol".to_owned(),
            String::new()
        )
    );
}

fn local_fixture(
    pvc_cap: &str,
    pv_cap: &str,
    path: &str,
    edit_pvc: impl FnOnce(&mut v1::PersistentVolumeClaim),
    edit_pv: impl FnOnce(&mut v1::PersistentVolume),
) -> (FakeApiServer, ClaimVolume) {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let mut pvc = v1::PersistentVolumeClaim::default();
    PVC_NS.clone_into(&mut pvc.metadata.namespace);
    "data".clone_into(&mut pvc.metadata.name);
    "pv-local".clone_into(&mut pvc.spec.volume_name);
    pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pvc.spec.resources.requests = storage(pv_cap);
    let mut pvc = api.create(&pvc).expect("create pvc");
    "Bound".clone_into(&mut pvc.status.phase);
    pvc.status.capacity = storage(pvc_cap);
    pvc.status.conditions = vec![cond("FileSystemResizePending"), cond("Custom")];
    edit_pvc(&mut pvc);
    let status = pvc.status.clone();
    let mut pvc = api.force_update(&pvc).expect("pvc spec");
    pvc.status = status;
    let pvc = api.force_update_status(&pvc).expect("pvc status");

    let mut pv = v1::PersistentVolume::default();
    "pv-local".clone_into(&mut pv.metadata.name);
    pv.spec.capacity = storage(pv_cap);
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: PVC_NS.to_owned(),
        name: "data".to_owned(),
        uid: pvc.metadata.uid,
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: path.to_owned(),
        fs_type: None,
    }));
    edit_pv(&mut pv);
    api.create(&pv).expect("create pv");

    let vol = ClaimVolume {
        namespace: PVC_NS.to_owned(),
        volume: "localvol".to_owned(),
        claim: "data".to_owned(),
        read_only: false,
        source: ExpansionSource::Local {
            path: path.to_owned(),
        },
    };
    (api, vol)
}

#[tokio::test]
async fn local_pv_node_expansion_updates_status_and_clears_conditions() {
    let pending = |p: &mut v1::PersistentVolumeClaim| {
        p.status.allocated_resources = storage("2Gi");
        p.status.allocated_resource_statuses = Some(BTreeMap::from([(
            "storage".to_owned(),
            NODE_RESIZE_PENDING.to_owned(),
        )]));
    };
    let (api, vol) = local_fixture("1Gi", "2Gi", "/data/vol", pending, |_| {});
    let mut memo = NodeExpansionMemo::default();
    let calls = Mutex::new(Vec::new());
    let report = expand_claim_volume(
        &api,
        &ctx(),
        &vol,
        &mut memo,
        SystemTime::now(),
        || ready(Ok(true)),
        |bytes, _secrets| {
            calls.lock().expect("calls").push((bytes, 1));
            ready(Ok(CsiExpandOutcome::Expanded))
        },
    )
    .await
    .expect("expand local PV");
    assert_eq!(
        report,
        ExpansionReport::Expanded {
            target_bytes: 2 * GI,
            status_updated: true,
        }
    );
    assert_eq!(calls.into_inner().expect("calls"), vec![(2 * GI, 1)]);
    let after: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
    assert_eq!(capacity(&after), Some("2Gi"));
    assert_eq!(resize_status(&after), None);
    assert_eq!(types(&after), vec!["Custom"]);
    assert_eq!(
        api.count(FakeVerb::UpdateStatus, "persistentvolumeclaims"),
        2,
        "NodeResizeInProgress mark + finish"
    );
    assert_eq!(memo.applied, Some(qty("2Gi")));

    // A second pass is converged (no more calls, no write).
    let (report, more) = {
        let calls = Mutex::new(Vec::new());
        let report = expand_claim_volume(
            &api,
            &ctx(),
            &vol,
            &mut memo,
            SystemTime::now(),
            || ready(Ok(true)),
            |bytes, _| {
                calls.lock().expect("calls").push(bytes);
                ready(Ok(CsiExpandOutcome::Expanded))
            },
        )
        .await
        .expect("noop");
        (report, calls.into_inner().expect("calls"))
    };
    assert_eq!(report, ExpansionReport::UpToDate);
    assert!(more.is_empty());
    assert_eq!(
        api.count(FakeVerb::UpdateStatus, "persistentvolumeclaims"),
        2
    );
}

#[tokio::test]
async fn local_pv_read_only_claim_is_not_expanded() {
    let pending = |p: &mut v1::PersistentVolumeClaim| {
        p.status.allocated_resources = storage("2Gi");
        p.status.allocated_resource_statuses = Some(BTreeMap::from([(
            "storage".to_owned(),
            NODE_RESIZE_PENDING.to_owned(),
        )]));
    };
    let (api, mut vol) = local_fixture("1Gi", "2Gi", "/data/vol", pending, |_| {});
    vol.read_only = true;
    let mut memo = NodeExpansionMemo::default();
    let calls = Mutex::new(Vec::new());
    let report = expand_claim_volume(
        &api,
        &ctx(),
        &vol,
        &mut memo,
        SystemTime::now(),
        || ready(Ok(true)),
        |bytes, _| {
            calls.lock().expect("calls").push(bytes);
            ready(Ok(CsiExpandOutcome::Expanded))
        },
    )
    .await
    .expect("read only");
    assert_eq!(
        report,
        ExpansionReport::ReadOnly {
            target_bytes: 2 * GI
        }
    );
    assert!(calls.into_inner().expect("calls").is_empty());
    assert_eq!(
        api.count(FakeVerb::UpdateStatus, "persistentvolumeclaims"),
        0
    );
    let after: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
    assert_eq!(capacity(&after), Some("1Gi"));
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_PENDING));
    assert_eq!(types(&after), vec!["FileSystemResizePending", "Custom"]);
}

#[tokio::test]
async fn local_pv_failures_keep_the_claim_pending() {
    let pending = |p: &mut v1::PersistentVolumeClaim| {
        p.status.allocated_resources = storage("2Gi");
        p.status.allocated_resource_statuses = Some(BTreeMap::from([(
            "storage".to_owned(),
            NODE_RESIZE_PENDING.to_owned(),
        )]));
    };
    let (api, vol) = local_fixture("1Gi", "2Gi", "/data/vol", pending, |_| {});
    let mut memo = NodeExpansionMemo::default();
    let report = expand_claim_volume(
        &api,
        &ctx(),
        &vol,
        &mut memo,
        SystemTime::now(),
        || ready(Ok(true)),
        |_, _| {
            ready(Ok(CsiExpandOutcome::Failed {
                class: FinalExpandError::Other,
                message: "resize2fs failed".to_owned(),
            }))
        },
    )
    .await;
    assert!(report.is_err(), "{report:?}");
    let after: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
    assert_eq!(capacity(&after), Some("1Gi"));
    assert_eq!(resize_status(&after), Some(NODE_RESIZE_IN_PROGRESS));
    assert!(types(&after).contains(&"NodeResizeError"));
}

#[tokio::test]
async fn local_pv_identity_and_source_checks_skip_foreign_volumes() {
    let pending = |p: &mut v1::PersistentVolumeClaim| {
        p.status.allocated_resources = storage("2Gi");
        p.status.allocated_resource_statuses = Some(BTreeMap::from([(
            "storage".to_owned(),
            NODE_RESIZE_PENDING.to_owned(),
        )]));
    };

    // PV path drifted from the published path.
    let (api, vol) = local_fixture("1Gi", "2Gi", "/data/vol", pending, |pv| {
        if let Some(local) = pv.spec.persistent_volume_source.local.as_mut() {
            local.path = "/other".to_owned();
        }
    });
    let mut memo = NodeExpansionMemo::default();
    let report = expand_claim_volume(
        &api,
        &ctx(),
        &vol,
        &mut memo,
        SystemTime::now(),
        || ready(Ok(true)),
        expanded_pair,
    )
    .await
    .expect("skip");
    assert!(matches!(report, ExpansionReport::Skipped(_)), "{report:?}");
    assert_eq!(
        api.count(FakeVerb::UpdateStatus, "persistentvolumeclaims"),
        0
    );

    // PV is a plain hostPath volume, not in-tree local.
    let host_path = |pv: &mut v1::PersistentVolume| {
        pv.spec.persistent_volume_source.local = None;
        pv.spec.persistent_volume_source.host_path = Some(Box::new(v1::HostPathVolumeSource {
            path: "/data/vol".to_owned(),
            type_: Some("Directory".to_owned()),
        }));
    };
    let (api, vol) = local_fixture("1Gi", "2Gi", "/data/vol", pending, host_path);
    let mut memo = NodeExpansionMemo::default();
    let report = expand_claim_volume(
        &api,
        &ctx(),
        &vol,
        &mut memo,
        SystemTime::now(),
        || ready(Ok(true)),
        expanded_pair,
    )
    .await
    .expect("skip");
    assert!(matches!(report, ExpansionReport::Skipped(_)), "{report:?}");
    assert_eq!(
        api.count(FakeVerb::UpdateStatus, "persistentvolumeclaims"),
        0
    );

    // Raw block local PV is skipped.
    let block = |pv: &mut v1::PersistentVolume| pv.spec.volume_mode = Some("Block".to_owned());
    let (api, vol) = local_fixture("1Gi", "2Gi", "/data/vol", pending, block);
    let mut memo = NodeExpansionMemo::default();
    let report = expand_claim_volume(
        &api,
        &ctx(),
        &vol,
        &mut memo,
        SystemTime::now(),
        || ready(Ok(true)),
        expanded_pair,
    )
    .await
    .expect("skip");
    assert!(matches!(report, ExpansionReport::Skipped(_)), "{report:?}");
}

fn expanded_pair(
    _bytes: i64,
    _secrets: BTreeMap<String, String>,
) -> impl std::future::Future<Output = Outcome> {
    ready(Ok(CsiExpandOutcome::Expanded))
}

#[test]
fn claim_volumes_includes_host_path_local_candidates() {
    let mut pod = v1::Pod::default();
    pod.metadata.namespace = PVC_NS.to_owned();
    pod.spec.volumes = vec![v1::Volume {
        name: "localvol".to_owned(),
        volume_source: v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "loc".to_owned(),
                read_only: true,
            })),
            ..v1::VolumeSource::default()
        },
    }];
    pod.spec.containers = Some(vec![v1::Container {
        name: "c".to_owned(),
        volume_mounts: vec![v1::VolumeMount {
            name: "localvol".to_owned(),
            ..v1::VolumeMount::default()
        }],
        ..v1::Container::default()
    }]);
    let mut sources = VolumeSources::default();
    sources.claims.insert(
        "loc".to_owned(),
        ClaimSource::HostPath {
            path: "/data/vol".to_owned(),
            type_: "Directory".to_owned(),
        },
    );
    let got = claim_volumes(&pod, &sources);
    assert_eq!(got.len(), 1);
    assert!(got[0].read_only);
    assert_eq!(
        got[0].source,
        ExpansionSource::Local {
            path: "/data/vol".to_owned()
        }
    );
}
