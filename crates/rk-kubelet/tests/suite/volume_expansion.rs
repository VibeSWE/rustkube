//! CSI node expansion → `pvc/status` reconciliation
//! (`rk_kubelet::volume_expansion`) against the fake API server's real
//! `resourceVersion` / `409 Conflict` semantics.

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
    ClaimVolume, ExpansionReport, NODE_RESIZE_IN_PROGRESS, NODE_RESIZE_INFEASIBLE,
    NODE_RESIZE_PENDING, claim_volumes, expand_claim_volume,
};
use rk_kubelet::volumes::{
    ClaimSource, CsiExpandOutcome, CsiVolume, FinalExpandError, VolumeSources,
};

const PVC_NS: &str = "default";
const DRIVER: &str = "seaweedfs-csi-driver";
const HANDLE: &str = "pvc-seaweed-1";
const GI: i64 = 1 << 30;

fn ctx() -> RequestContext {
    RequestContext::new(Identity::node("n1").expect("node identity"))
}

fn storage(s: &str) -> Option<BTreeMap<String, Quantity>> {
    Some(BTreeMap::from([(
        "storage".to_owned(),
        Quantity::parse(s).expect("quantity"),
    )]))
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

struct Fixture {
    api: FakeApiServer,
    vol: ClaimVolume,
}

impl Fixture {
    /// A bound claim (`status.capacity = pvc_cap`, `FileSystemResizePending`
    /// + an unrelated condition) and its CSI PV (`spec.capacity = pv_cap`):
    /// what `csi-resizer` leaves after `ControllerExpandVolume` with
    /// `node_expansion_required`.
    fn new(pvc_cap: &str, pv_cap: &str, edit: impl FnOnce(&mut v1::PersistentVolumeClaim)) -> Self {
        let api = FakeApiServer::new(Arc::new(SystemClock));
        let mut pvc = v1::PersistentVolumeClaim::default();
        pvc.metadata.namespace = PVC_NS.to_owned();
        pvc.metadata.name = "data".to_owned();
        pvc.spec.volume_name = "pv-1".to_owned();
        pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pvc.spec.resources.requests = storage(pv_cap);
        let mut pvc = api.create(&pvc).expect("create pvc");
        pvc.status.phase = "Bound".to_owned();
        pvc.status.capacity = storage(pvc_cap);
        pvc.status.conditions = vec![cond("FileSystemResizePending"), cond("Custom")];
        edit(&mut pvc);
        let pvc = api.force_update_status(&pvc).expect("pvc status");

        let mut pv = v1::PersistentVolume::default();
        pv.metadata.name = "pv-1".to_owned();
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
        api.create(&pv).expect("create pv");
        let vol = ClaimVolume {
            namespace: PVC_NS.to_owned(),
            volume: "swfs".to_owned(),
            claim: "data".to_owned(),
            csi: CsiVolume {
                pv_name: "pv-1".to_owned(),
                driver: DRIVER.to_owned(),
                volume_handle: HANDLE.to_owned(),
                access_modes: vec!["ReadWriteOnce".to_owned()],
                ..CsiVolume::default()
            },
        };
        Self { api, vol }
    }

    fn pvc(&self) -> v1::PersistentVolumeClaim {
        self.api.get(PVC_NS, "data").expect("pvc")
    }

    fn status_writes(&self) -> usize {
        self.api
            .count(FakeVerb::UpdateStatus, "persistentvolumeclaims")
    }

    /// Runs the reconciler with a scripted `NodeExpandVolume`, recording
    /// every requested size.
    async fn run(
        &self,
        settled: Option<i64>,
        outcome: impl Fn(usize) -> rk_kubelet::Result<CsiExpandOutcome>,
    ) -> (rk_kubelet::Result<ExpansionReport>, Vec<i64>) {
        let calls = Mutex::new(Vec::new());
        let report = expand_claim_volume(
            &self.api,
            &ctx(),
            &self.vol,
            settled,
            SystemTime::now(),
            |bytes| {
                let mut c = calls.lock().expect("calls");
                c.push(bytes);
                ready(outcome(c.len()))
            },
        )
        .await;
        (report, calls.into_inner().expect("calls"))
    }
}

fn expanded(_: usize) -> rk_kubelet::Result<CsiExpandOutcome> {
    Ok(CsiExpandOutcome::Expanded)
}

#[tokio::test]
async fn pending_fs_resize_is_expanded_and_pvc_status_reconciled() {
    let f = Fixture::new("1Gi", "2Gi", |_| {});
    let before = f.pvc();
    let (report, calls) = f.run(None, expanded).await;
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

    // Converged: a second pass is a no-op (no RPC, no write).
    let (report, calls) = f.run(None, expanded).await;
    assert_eq!(report.expect("noop"), ExpansionReport::UpToDate);
    assert!(calls.is_empty());
    assert_eq!(f.status_writes(), 1);
}

#[tokio::test]
async fn already_expanded_claims_cost_no_rpc_and_no_write() {
    for (pvc_cap, pv_cap) in [("2Gi", "2Gi"), ("3Gi", "2Gi")] {
        let f = Fixture::new(pvc_cap, pv_cap, |p| p.status.conditions.clear());
        let (report, calls) = f.run(None, expanded).await;
        assert_eq!(report.expect("noop"), ExpansionReport::UpToDate);
        assert!(calls.is_empty(), "{pvc_cap} >= {pv_cap}: no NodeExpandVolume");
        assert_eq!(f.status_writes(), 0);
    }
    // Missing claim capacity: nothing to compare, nothing done.
    let f = Fixture::new("1Gi", "2Gi", |p| p.status.capacity = None);
    let (report, calls) = f.run(None, expanded).await;
    assert_eq!(report.expect("noop"), ExpansionReport::UpToDate);
    assert!(calls.is_empty());
}

#[tokio::test]
async fn rpc_failures_leave_the_claim_pending_for_retry() {
    let f = Fixture::new("1Gi", "2Gi", |_| {});
    let rv = f.pvc().metadata.resource_version;
    let (report, calls) = f
        .run(None, |_| {
            Err(rk_kubelet::Error::new(
                rk_kubelet::ErrorKind::Volume,
                "NodeExpandVolume: UNAVAILABLE",
            ))
        })
        .await;
    assert!(report.is_err(), "retryable error surfaces: {report:?}");
    assert_eq!(calls, vec![2 * GI]);
    // Final (non-precondition) errors are retried too (legacy resizer).
    let (report, _) = f
        .run(None, |_| {
            Ok(CsiExpandOutcome::Failed {
                class: FinalExpandError::Other,
                message: "INTERNAL".to_owned(),
            })
        })
        .await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(after.metadata.resource_version, rv, "claim untouched");
    assert_eq!(capacity(&after), Some("1Gi"));
    assert!(types(&after).contains(&"FileSystemResizePending"));
    assert_eq!(f.status_writes(), 0);

    // FAILED_PRECONDITION never blocks the mount and is settled.
    let (report, _) = f
        .run(None, |_| {
            Ok(CsiExpandOutcome::Failed {
                class: FinalExpandError::FailedPrecondition,
                message: "in use".to_owned(),
            })
        })
        .await;
    let report = report.expect("failed precondition is not an error");
    assert_eq!(report.settled_target(), Some(2 * GI));
    assert_eq!(f.status_writes(), 0);
}

#[tokio::test]
async fn driver_without_expand_capability_leaves_the_claim_alone() {
    let f = Fixture::new("1Gi", "2Gi", |_| {});
    let (report, calls) = f.run(None, |_| Ok(CsiExpandOutcome::NotSupported)).await;
    let report = report.expect("not supported");
    assert_eq!(
        report,
        ExpansionReport::NotSupported {
            target_bytes: 2 * GI
        }
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(f.status_writes(), 0);
    assert!(types(&f.pvc()).contains(&"FileSystemResizePending"));

    // Settled for that target: not retried …
    let (report, calls) = f.run(report.settled_target(), expanded).await;
    assert_eq!(
        report.expect("settled"),
        ExpansionReport::Settled {
            target_bytes: 2 * GI
        }
    );
    assert!(calls.is_empty());
    // … until the target changes.
    let (report, calls) = f.run(Some(GI), expanded).await;
    assert!(matches!(report, Ok(ExpansionReport::Expanded { .. })));
    assert_eq!(calls, vec![2 * GI]);
}

#[tokio::test]
async fn read_only_publications_are_never_expanded() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    f.vol.csi.read_only = true;
    let (report, calls) = f.run(None, expanded).await;
    assert_eq!(
        report.expect("read-only"),
        ExpansionReport::ReadOnly {
            target_bytes: 2 * GI
        }
    );
    assert!(calls.is_empty());
    assert_eq!(f.status_writes(), 0);
}

#[tokio::test]
async fn conflicting_status_writer_is_preserved_and_expansion_retried() {
    let f = Fixture::new("1Gi", "2Gi", |_| {});
    let api = f.api.clone();
    let (report, calls) = f
        .run(None, |n| {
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
    let f = Fixture::new("1Gi", "2Gi", |_| {});
    let api = f.api.clone();
    let (report, calls) = f
        .run(None, |_| {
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

#[tokio::test]
async fn persistent_conflicts_are_bounded_and_reported() {
    let f = Fixture::new("1Gi", "2Gi", |_| {});
    let api = f.api.clone();
    let (report, calls) = f
        .run(None, |n| {
            let mut p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
            p.status.conditions.push(cond(&format!("Racer{n}")));
            api.force_update_status(&p).expect("racing write");
            Ok(CsiExpandOutcome::Expanded)
        })
        .await;
    assert!(report.is_err(), "{report:?}");
    assert_eq!(calls.len(), rk_kubelet::volume_expansion::MAX_ATTEMPTS);
    assert_eq!(capacity(&f.pvc()), Some("1Gi"));
}

#[tokio::test]
async fn recovery_resizer_statuses_follow_upstream() {
    let f = Fixture::new("1Gi", "2Gi", |p| {
        p.status.allocated_resources = storage("2Gi");
        p.status.allocated_resource_statuses = Some(BTreeMap::from([(
            "storage".to_owned(),
            NODE_RESIZE_PENDING.to_owned(),
        )]));
    });
    let api = f.api.clone();
    let seen = Mutex::new(None);
    let (report, _) = f
        .run(None, |_| {
            let p: v1::PersistentVolumeClaim = api.get(PVC_NS, "data").expect("pvc");
            *seen.lock().expect("seen") = p
                .status
                .allocated_resource_statuses
                .and_then(|m| m.get("storage").cloned());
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
    let f = Fixture::new("1Gi", "2Gi", |p| {
        p.status.allocated_resources = storage("2Gi");
        p.status.allocated_resource_statuses = Some(BTreeMap::from([(
            "storage".to_owned(),
            NODE_RESIZE_IN_PROGRESS.to_owned(),
        )]));
    });
    let (report, _) = f
        .run(None, |_| {
            Ok(CsiExpandOutcome::Failed {
                class: FinalExpandError::Infeasible,
                message: "OUT_OF_RANGE".to_owned(),
            })
        })
        .await;
    assert!(report.is_err());
    let after = f.pvc();
    assert_eq!(capacity(&after), Some("1Gi"));
    assert_eq!(
        after
            .status
            .allocated_resource_statuses
            .as_ref()
            .and_then(|m| m.get("storage"))
            .map(String::as_str),
        Some(NODE_RESIZE_INFEASIBLE)
    );
    assert!(types(&after).contains(&"NodeResizeError"));
    assert!(types(&after).contains(&"FileSystemResizePending"));
    let (report, calls) = f.run(None, expanded).await;
    assert_eq!(report.expect("wait"), ExpansionReport::Wait);
    assert!(calls.is_empty());
}

#[tokio::test]
async fn rebound_or_foreign_volumes_are_skipped() {
    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    f.vol.csi.volume_handle = "other-handle".to_owned();
    let (report, calls) = f.run(None, expanded).await;
    assert!(matches!(report, Ok(ExpansionReport::Skipped(_))), "{report:?}");
    assert!(calls.is_empty());

    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    f.vol.csi.pv_name = "pv-2".to_owned();
    let (report, calls) = f.run(None, expanded).await;
    assert!(matches!(report, Ok(ExpansionReport::Skipped(_))), "{report:?}");
    assert!(calls.is_empty());

    let mut f = Fixture::new("1Gi", "2Gi", |_| {});
    f.vol.claim = "gone".to_owned();
    let (report, calls) = f.run(None, expanded).await;
    assert!(matches!(report, Ok(ExpansionReport::Skipped(_))), "{report:?}");
    assert!(calls.is_empty());
    assert_eq!(f.status_writes(), 0);
}

#[test]
fn claim_volumes_lists_csi_claims_with_pod_read_only() {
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
        v1::Volume {
            name: "scratch".to_owned(),
            volume_source: v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        },
    ];
    let mut sources = VolumeSources::default();
    let csi = CsiVolume {
        pv_name: "pv-a".to_owned(),
        driver: DRIVER.to_owned(),
        ..CsiVolume::default()
    };
    sources
        .claims
        .insert("ca".to_owned(), ClaimSource::Csi(csi.clone()));
    sources
        .claims
        .insert("cb".to_owned(), ClaimSource::Pending("unbound".to_owned()));
    let got = claim_volumes(&pod, &sources);
    let [only] = got.as_slice() else {
        panic!("one CSI claim volume: {got:?}");
    };
    assert_eq!(only.volume, "a");
    assert_eq!(only.claim, "ca");
    assert_eq!(only.namespace, PVC_NS);
    assert!(only.csi.read_only, "pod persistentVolumeClaim.readOnly applies");
}
