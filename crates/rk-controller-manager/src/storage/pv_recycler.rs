//! NFS PersistentVolume recycler (upstream `pkg/volume/nfs/nfs.go` `Recycle` +
//! `pkg/volume/util/recyclerclient/recycler_client.go` +
//! `pkg/volume/plugins.go` `NewPersistentVolumeRecyclerPodTemplate`).
//!
//! Drives the recycler pod `default/recycler-for-<pv>` non-blockingly from the
//! PV binder reconciler:
//! 1. On `Released` NFS PVs with `reclaimPolicy: Recycle`, creates the upstream
//!    scrub pod (`debian-base` running `find /scrub -mindepth 1 -delete`)
//!    stamped with the PV UID and released claim UID so stale/forged pods are
//!    detected and deleted before retrying.
//! 2. Watches `default/recycler-for-*` pod updates so completion wakes the PV
//!    reconcile immediately (with a periodic requeue fallback).
//! 3. Deletes the recycler pod on `Succeeded` / `Failed` and tells the caller
//!    whether to unbind (`Available`) or mark `Failed` (`VolumeFailedRecycle`).

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::{
    Container, NFSVolumeSource, PersistentVolume, Pod, PodSpec, Volume, VolumeMount, VolumeSource,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{CreateOptions, DeleteOptions, GetOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{ControllerError, WriteSink};
use rk_volume_binding::pv_capacity_nanos;

use super::{PodObj, PvObj};
use crate::resource::Kube;
use crate::util::{ControllerContext, client_err, is_already_exists, is_not_found};

/// Namespace where upstream recycler pods run (`metav1.NamespaceDefault`).
pub(super) const RECYCLER_NAMESPACE: &str = "default";
/// Upstream recycler pod name prefix (`recyclerclient`: `"recycler-for-" + pvName`).
pub(super) const RECYCLER_POD_PREFIX: &str = "recycler-for-";
/// Upstream `NewPersistentVolumeRecyclerPodTemplate` image (v1.37.3).
const RECYCLER_IMAGE: &str = "registry.k8s.io/build-image/debian-base:bookworm-v1.0.6";
/// Upstream `NewPersistentVolumeRecyclerPodTemplate` scrub script.
const RECYCLER_SCRUB_CMD: &str =
    "test -e /scrub && find /scrub -mindepth 1 -delete && test -z \"$(ls -A /scrub)\" || exit 1";
/// Upstream default `RecyclerMinimumTimeout` (seconds).
const RECYCLER_MIN_TIMEOUT_SECS: i64 = 60;
/// Upstream default `RecyclerTimeoutIncrement` (seconds per GiB).
const RECYCLER_TIMEOUT_INCREMENT_SECS: i64 = 30;
/// `1 GiB` expressed in `pv_capacity_nanos` units (`1024^3 * 10^9`).
const GIB_NANOS: i128 = 1_073_741_824_i128 * 1_000_000_000_i128;

/// Annotations stamped on recycler pods we create to distinguish the current
/// recycle cycle from a pre-existing stale or forged pod with the same name.
const ANN_RECYCLER_PV_UID: &str = "pv.kubernetes.io/recycler-pv-uid";
const ANN_RECYCLER_CLAIM_UID: &str = "pv.kubernetes.io/recycler-claim-uid";

/// Fallback poll interval while a recycler pod is `Pending`/`Running` (pod
/// informer events wake the PV key immediately when wired).
const RECYCLE_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Short retry interval when waiting for a stale/deleting recycler pod to clear.
const RECYCLE_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// Result of one non-blocking recycle reconcile step.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum RecycleStep {
    /// Scrub pod succeeded and was deleted; caller should unbind the PV to `Available`.
    Succeeded,
    /// Scrub pod is in flight or being replaced; caller should requeue after `Duration`.
    Requeue(Duration),
    /// Scrub pod failed and was deleted; caller should mark PV `Failed` (`VolumeFailedRecycle`).
    Failed(String),
}

/// Maps a recycler pod in `default` (`recycler-for-<pv>`) back to its PV name.
#[must_use]
pub(super) fn recycler_pod_pv_name(pod: &Pod) -> Option<&str> {
    if pod.metadata.namespace != RECYCLER_NAMESPACE {
        return None;
    }
    pod.metadata
        .name
        .strip_prefix(RECYCLER_POD_PREFIX)
        .filter(|name| !name.is_empty())
}

/// Deterministic upstream recycler pod name for `pv_name`.
#[must_use]
pub(super) fn recycler_pod_name(pv_name: &str) -> String {
    format!("{RECYCLER_POD_PREFIX}{pv_name}")
}

/// Upstream `pkg/volume/util.CalculateTimeoutForVolume(60, 30, pv)`.
#[must_use]
pub(super) fn calculate_recycler_timeout(pv: &PersistentVolume) -> i64 {
    let gib = pv_capacity_nanos(pv).max(0) / GIB_NANOS;
    let secs = i64::try_from(gib)
        .unwrap_or(i64::MAX)
        .saturating_mul(RECYCLER_TIMEOUT_INCREMENT_SECS);
    secs.max(RECYCLER_MIN_TIMEOUT_SECS)
}

fn claim_uid(pv: &PersistentVolume) -> &str {
    pv.spec.claim_ref.as_deref().map_or("", |r| r.uid.as_str())
}

fn pod_matches_cycle(pod: &Pod, pv: &PersistentVolume) -> bool {
    let Some(anns) = pod.metadata.annotations.as_ref() else {
        return false;
    };
    anns.get(ANN_RECYCLER_PV_UID).map(String::as_str) == Some(pv.metadata.uid.as_str())
        && anns.get(ANN_RECYCLER_CLAIM_UID).map(String::as_str) == Some(claim_uid(pv))
}

fn pod_failure_detail(pod: &Pod) -> String {
    if !pod.status.message.is_empty() {
        return pod.status.message.clone();
    }
    if let Some(t) = pod
        .status
        .container_statuses
        .iter()
        .find_map(|cs| cs.state.terminated.as_deref())
    {
        if !t.message.is_empty() {
            return t.message.clone();
        }
        if !t.reason.is_empty() {
            return format!(
                "container terminated ({}, exitCode={})",
                t.reason, t.exit_code
            );
        }
    }
    "pod failed, pod.Status.Message unknown".to_owned()
}

/// Constructs the upstream NFS recycler pod (`NewPersistentVolumeRecyclerPodTemplate`
/// + `nfsPlugin.Recycle`).
#[must_use]
pub(super) fn build_nfs_recycler_pod(pv: &PersistentVolume, nfs: &NFSVolumeSource) -> Pod {
    let annotations = BTreeMap::from([
        (ANN_RECYCLER_PV_UID.to_owned(), pv.metadata.uid.clone()),
        (ANN_RECYCLER_CLAIM_UID.to_owned(), claim_uid(pv).to_owned()),
    ]);
    Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            name: recycler_pod_name(&pv.metadata.name),
            namespace: RECYCLER_NAMESPACE.to_owned(),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            active_deadline_seconds: Some(calculate_recycler_timeout(pv)),
            restart_policy: "Never".to_owned(),
            volumes: vec![Volume {
                name: "vol".to_owned(),
                volume_source: VolumeSource {
                    nfs: Some(Box::new(NFSVolumeSource {
                        server: nfs.server.clone(),
                        path: nfs.path.clone(),
                        read_only: false,
                    })),
                    ..VolumeSource::default()
                },
            }],
            containers: Some(vec![Container {
                name: "pv-recycler".to_owned(),
                image: RECYCLER_IMAGE.to_owned(),
                command: vec!["/bin/sh".to_owned()],
                args: vec!["-c".to_owned(), RECYCLER_SCRUB_CMD.to_owned()],
                volume_mounts: vec![VolumeMount {
                    name: "vol".to_owned(),
                    mount_path: "/scrub".to_owned(),
                    ..VolumeMount::default()
                }],
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
        ..Pod::default()
    }
}

pub(super) async fn delete_recycler_pod<C, S>(
    ctx: &ControllerContext<C, S>,
    pod_name: &str,
) -> Result<(), ControllerError>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    match ctx
        .sink
        .delete_typed::<PodObj>(
            &ctx.request,
            NamespaceScope::Namespaced(RECYCLER_NAMESPACE.to_owned()),
            pod_name,
            &DeleteOptions::default(),
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if is_not_found(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Advances recycling for one `Released` NFS PV by one non-blocking step.
pub(super) async fn step_nfs_recycle<C, S>(
    ctx: &ControllerContext<C, S>,
    pv: &PersistentVolume,
    nfs: &NFSVolumeSource,
) -> Result<RecycleStep, ControllerError>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    let pod_name = recycler_pod_name(&pv.metadata.name);
    let existing = match ctx
        .client
        .get_typed::<PodObj>(
            &ctx.request,
            NamespaceScope::Namespaced(RECYCLER_NAMESPACE.to_owned()),
            &pod_name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(p) => Some(p.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => return Err(client_err(e)),
    };

    if let Some(pod) = existing {
        if pod.metadata.deletion_timestamp.is_some() {
            return Ok(RecycleStep::Requeue(RECYCLE_RETRY_INTERVAL));
        }
        if !pod_matches_cycle(&pod, pv) {
            // Upstream recyclerclient: delete any pre-existing/stale/forged pod
            // before creating a fresh recycler pod on the next reconcile.
            delete_recycler_pod(ctx, &pod_name).await?;
            return Ok(RecycleStep::Requeue(RECYCLE_RETRY_INTERVAL));
        }
        return match pod.status.phase.as_str() {
            "Succeeded" => Ok(RecycleStep::Succeeded),
            "Failed" => {
                let detail = pod_failure_detail(&pod);
                Ok(RecycleStep::Failed(format!("Recycle failed: {detail}")))
            }
            _ => Ok(RecycleStep::Requeue(RECYCLE_POLL_INTERVAL)),
        };
    }

    // Confirm live that the PV is still Released with the same claimRef before
    // spawning a new recycler pod: a pod Delete watch event from the pod we
    // just cleaned up can wake this key before the PV informer cache sees our
    // Available / Failed update.
    let live_pv = match ctx
        .client
        .get_typed::<PvObj>(
            &ctx.request,
            NamespaceScope::Cluster,
            &pv.metadata.name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(p) => p.0,
        Err(e) if e.is_not_found() => return Ok(RecycleStep::Requeue(RECYCLE_RETRY_INTERVAL)),
        Err(e) => return Err(client_err(e)),
    };
    if live_pv.status.phase != rk_volume_binding::VOLUME_RELEASED
        || live_pv.metadata.deletion_timestamp.is_some()
        || live_pv.metadata.uid != pv.metadata.uid
        || claim_uid(&live_pv) != claim_uid(pv)
    {
        return Ok(RecycleStep::Requeue(RECYCLE_RETRY_INTERVAL));
    }

    let pod = build_nfs_recycler_pod(pv, nfs);
    match ctx
        .sink
        .create_typed(&ctx.request, &Kube::new(pod), &CreateOptions::default())
        .await
    {
        Ok(_) => Ok(RecycleStep::Requeue(RECYCLE_POLL_INTERVAL)),
        Err(e) if is_already_exists(&e) => Ok(RecycleStep::Requeue(RECYCLE_RETRY_INTERVAL)),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use rk_api_meta::Quantity;

    use super::*;

    fn sample_nfs_pv(cap: &str) -> (PersistentVolume, NFSVolumeSource) {
        let nfs = NFSVolumeSource {
            server: "10.96.0.10".to_owned(),
            path: "/exports".to_owned(),
            read_only: true,
        };
        let mut pv = PersistentVolume {
            metadata: ObjectMeta {
                name: "nfs-pv-1".to_owned(),
                uid: "pv-uid-1".to_owned(),
                ..ObjectMeta::default()
            },
            ..PersistentVolume::default()
        };
        pv.spec.capacity = Some(BTreeMap::from([(
            "storage".to_owned(),
            Quantity::parse(cap).expect("qty"),
        )]));
        pv.spec.claim_ref = Some(Box::new(rk_api_core::ObjectReference {
            namespace: "ns1".to_owned(),
            name: "pvc1".to_owned(),
            uid: "claim-uid-1".to_owned(),
            ..rk_api_core::ObjectReference::default()
        }));
        pv.spec.persistent_volume_source.nfs = Some(Box::new(nfs.clone()));
        (pv, nfs)
    }

    #[test]
    fn timeout_scales_with_gib_and_clamps_to_minimum() {
        let (small, _) = sample_nfs_pv("1Gi");
        assert_eq!(calculate_recycler_timeout(&small), 60);
        let (large, _) = sample_nfs_pv("5Gi");
        assert_eq!(calculate_recycler_timeout(&large), 150);
    }

    #[test]
    fn recycler_pod_matches_upstream_template_and_cycle_identity() {
        let (pv, nfs) = sample_nfs_pv("2Gi");
        let pod = build_nfs_recycler_pod(&pv, &nfs);
        assert_eq!(pod.metadata.namespace, "default");
        assert_eq!(pod.metadata.name, "recycler-for-nfs-pv-1");
        assert_eq!(recycler_pod_pv_name(&pod), Some("nfs-pv-1"));
        assert_eq!(pod.spec.restart_policy, "Never");
        assert_eq!(pod.spec.active_deadline_seconds, Some(60));
        let vol_nfs = pod
            .spec
            .volumes
            .first()
            .and_then(|v| v.volume_source.nfs.as_deref())
            .expect("nfs volume");
        assert_eq!(vol_nfs.server, "10.96.0.10");
        assert_eq!(vol_nfs.path, "/exports");
        assert!(!vol_nfs.read_only);
        assert!(pod_matches_cycle(&pod, &pv));

        let mut next_cycle = pv;
        next_cycle.spec.claim_ref.as_deref_mut().unwrap().uid = "claim-uid-2".to_owned();
        assert!(!pod_matches_cycle(&pod, &next_cycle));
    }
}
