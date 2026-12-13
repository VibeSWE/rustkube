//! Storage-object-in-use protection (upstream
//! `pkg/controller/volume/pvcprotection` and `pvprotection`).
//!
//! * [`PvcProtectionController`]: adds `kubernetes.io/pvc-protection` to
//!   every live claim; once the claim is being deleted the finalizer is
//!   removed only when no pod uses it — checked against the informer cache
//!   AND a live quorum `LIST` of the namespace's pods (a pod created just
//!   before the deletion must never lose its volume). Uses upstream
//!   `podUsesPVCForDeletion` (`pvc_protection_controller.go:457`): only
//!   scheduled pods (`spec.nodeName != ""`) hold a terminating claim;
//!   direct PVC references hold it even if the scheduled pod is terminal
//!   (`Succeeded` / `Failed`) until the pod is deleted, whereas generic
//!   ephemeral volumes owned by the pod are released once the pod is shut
//!   down (`deletionTimestamp != nil && deletionGracePeriodSeconds == 0`).
//! * [`PvProtectionController`]: adds `kubernetes.io/pv-protection` to
//!   every live volume and removes it once a deleted volume is no longer
//!   `Bound`.

use rk_api_core::{PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_meta::ObjectMeta;
use rk_client_api::{ListOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{
    PV_PROTECTION_FINALIZER, PVC_PROTECTION_FINALIZER, VOLUME_BOUND, claim_is_for_pod,
    has_finalizer, pod_claim_names,
};

use super::{PodObj, PvObj, PvcObj};
use crate::patch::patch_finalizers;
use crate::resource::ApiKind;
use crate::util::{ControllerContext, client_err, is_not_found};

/// `(add, remove)` decision for one finalizer.
fn finalizer_action(meta: &ObjectMeta, finalizer: &str) -> (bool, bool) {
    let has = has_finalizer(meta, finalizer);
    let deleting = meta.deletion_timestamp.is_some();
    (!deleting && !has, deleting && has)
}

/// Patches `metadata.finalizers` with `resourceVersion` + `uid` CAS
/// preconditions; `NotFound` means already gone.
async fn write<S: WriteSink, T: ApiKind>(
    sink: &S,
    request: &rk_client_api::RequestContext,
    meta: &ObjectMeta,
    finalizer: &str,
    add: bool,
) -> Result<ReconcileAction, ControllerError> {
    match patch_finalizers::<S, T>(sink, request, meta, finalizer, add).await {
        Ok(_) => Ok(ReconcileAction::Done),
        Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
        Err(e) => Err(e),
    }
}

/// Upstream `podIsShutDown` (`pvc_protection_controller.go:490`): `true` when
/// kubelet finished tearing the pod down (or it was force-deleted).
fn pod_is_shut_down(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
        && pod.metadata.deletion_grace_period_seconds == Some(0)
}

/// Upstream `podUsesPVCForDeletion` (`pvc_protection_controller.go:457`):
/// only scheduled pods (`spec.nodeName != ""`) protect a terminating PVC;
/// direct PVC references protect even while terminal until deleted, whereas
/// generic ephemeral volumes release once [`pod_is_shut_down`].
fn pod_uses_claim(pod: &Pod, pvc: &PersistentVolumeClaim) -> bool {
    if pod.metadata.namespace != pvc.metadata.namespace || pod.spec.node_name.is_empty() {
        return false;
    }
    pod_claim_names(pod).iter().any(|c| {
        c.claim == pvc.metadata.name
            && (!c.ephemeral || (!pod_is_shut_down(pod) && claim_is_for_pod(pod, pvc)))
    })
}

/// The `kubernetes.io/pvc-protection` controller (keyed `namespace/name`).
pub struct PvcProtectionController<C, S> {
    ctx: ControllerContext<C, S>,
    pvcs: Lister<PvcObj>,
    pods: Lister<PodObj>,
}

impl<C, S> core::fmt::Debug for PvcProtectionController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PvcProtectionController")
            .finish_non_exhaustive()
    }
}

impl<C, S> PvcProtectionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over shared PVC / Pod caches.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        pvcs: &SharedIndexInformer<PvcObj>,
        pods: &SharedIndexInformer<PodObj>,
    ) -> Self {
        Self {
            ctx,
            pvcs: pvcs.lister(),
            pods: pods.lister(),
        }
    }

    /// Builds the informer-wired [`Controller`]: claim events, plus pod
    /// events for every terminating claim the pod references.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        pvcs: &SharedIndexInformer<PvcObj>,
        pods: &SharedIndexInformer<PodObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let claims = self.pvcs.clone();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(pvcs, |ev: &InformerEvent<PvcObj>| {
            let m = &ev.object().metadata;
            Some(ObjectKey::namespaced(&m.namespace, &m.name))
        });
        ctrl.watch_informer_many(pods, move |ev: &InformerEvent<PodObj>| {
            let pod = ev.object();
            let ns = &pod.metadata.namespace;
            pod_claim_names(pod)
                .into_iter()
                .filter(|c| {
                    claims
                        .get(ns, &c.claim)
                        .is_some_and(|p| p.metadata.deletion_timestamp.is_some())
                })
                .map(|c| ObjectKey::namespaced(ns, &c.claim))
                .collect::<Vec<_>>()
        });
        Ok(ctrl)
    }

    /// Cache first (cheap, usually decisive), then a live quorum `LIST`.
    async fn in_use(&self, pvc: &PersistentVolumeClaim) -> Result<bool, ControllerError> {
        let ns = &pvc.metadata.namespace;
        if self
            .pods
            .list_namespace(ns)
            .iter()
            .any(|p| pod_uses_claim(p, pvc))
        {
            return Ok(true);
        }
        let live = self
            .ctx
            .client
            .list_typed::<PodObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns),
                &ListOptions::default(),
            )
            .await
            .map_err(client_err)?;
        Ok(live.items.iter().any(|p| pod_uses_claim(p, pvc)))
    }

    async fn sync(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(pvc) = self.pvcs.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        let (add, remove) = finalizer_action(&pvc.metadata, PVC_PROTECTION_FINALIZER);
        if add {
            return write::<S, PersistentVolumeClaim>(
                &self.ctx.sink,
                &self.ctx.request,
                &pvc.metadata,
                PVC_PROTECTION_FINALIZER,
                true,
            )
            .await;
        }
        if !remove || self.in_use(&pvc).await? {
            return Ok(ReconcileAction::Done);
        }
        write::<S, PersistentVolumeClaim>(
            &self.ctx.sink,
            &self.ctx.request,
            &pvc.metadata,
            PVC_PROTECTION_FINALIZER,
            false,
        )
        .await
    }
}

impl<C, S> Reconciler<ObjectKey> for PvcProtectionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        Box::pin(self.sync(key.namespace(), key.name())).await
    }
}

/// The `kubernetes.io/pv-protection` controller (keyed by volume name).
pub struct PvProtectionController<C, S> {
    ctx: ControllerContext<C, S>,
    pvs: Lister<PvObj>,
}

impl<C, S> core::fmt::Debug for PvProtectionController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PvProtectionController")
            .finish_non_exhaustive()
    }
}

impl<C, S> PvProtectionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over the shared PV cache.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, pvs: &SharedIndexInformer<PvObj>) -> Self {
        Self {
            ctx,
            pvs: pvs.lister(),
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        pvs: &SharedIndexInformer<PvObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(pvs, |ev: &InformerEvent<PvObj>| {
            Some(ObjectKey::cluster(&ev.object().metadata.name))
        });
        Ok(ctrl)
    }

    async fn sync(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(pv) = self.pvs.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        let (add, remove) = finalizer_action(&pv.metadata, PV_PROTECTION_FINALIZER);
        if add {
            return write::<S, PersistentVolume>(
                &self.ctx.sink,
                &self.ctx.request,
                &pv.metadata,
                PV_PROTECTION_FINALIZER,
                true,
            )
            .await;
        }
        // `isBeingUsed`: a `Bound` volume is in use.
        if !remove || pv.status.phase == VOLUME_BOUND {
            return Ok(ReconcileAction::Done);
        }
        write::<S, PersistentVolume>(
            &self.ctx.sink,
            &self.ctx.request,
            &pv.metadata,
            PV_PROTECTION_FINALIZER,
            false,
        )
        .await
    }
}

impl<C, S> Reconciler<ObjectKey> for PvProtectionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        Box::pin(self.sync(key.name())).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{
        EphemeralVolumeSource, PersistentVolumeClaimSpec, PersistentVolumeClaimTemplate,
        PersistentVolumeClaimVolumeSource, Volume, VolumeSource,
    };
    use rk_api_meta::{OwnerReference, Time};

    fn pvc(name: &str) -> PersistentVolumeClaim {
        PersistentVolumeClaim {
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "default".to_owned(),
                ..ObjectMeta::default()
            },
            ..PersistentVolumeClaim::default()
        }
    }

    fn direct_pod(name: &str, claim: &str, node: &str, phase: &str) -> Pod {
        let mut p = Pod::default();
        p.metadata.name = name.to_owned();
        p.metadata.namespace = "default".to_owned();
        p.spec.node_name = node.to_owned();
        p.status.phase = phase.to_owned();
        p.spec.volumes.push(Volume {
            name: "v".to_owned(),
            volume_source: VolumeSource {
                persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: claim.to_owned(),
                    read_only: false,
                })),
                ..VolumeSource::default()
            },
        });
        p
    }

    fn ephemeral_pair(pod_name: &str, vol_name: &str, node: &str) -> (Pod, PersistentVolumeClaim) {
        let mut p = Pod::default();
        p.metadata.name = pod_name.to_owned();
        p.metadata.namespace = "default".to_owned();
        p.metadata.uid = "pod-uid-1".to_owned();
        p.spec.node_name = node.to_owned();
        p.status.phase = "Running".to_owned();
        p.spec.volumes.push(Volume {
            name: vol_name.to_owned(),
            volume_source: VolumeSource {
                ephemeral: Some(Box::new(EphemeralVolumeSource {
                    volume_claim_template: Some(Box::new(PersistentVolumeClaimTemplate {
                        spec: PersistentVolumeClaimSpec::default(),
                        ..PersistentVolumeClaimTemplate::default()
                    })),
                })),
                ..VolumeSource::default()
            },
        });
        let mut c = pvc(&format!("{pod_name}-{vol_name}"));
        c.metadata.owner_references.push(OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            name: pod_name.to_owned(),
            uid: "pod-uid-1".to_owned(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        });
        (p, c)
    }

    /// R2 P1-3: upstream `podUsesPVCForDeletion` predicate (`pvc_protection_controller.go:457`).
    #[test]
    fn r2_p1_3_pvc_protection_upstream_lifecycle_predicate() {
        let claim = pvc("data");
        // 1. Scheduled terminal Pod (Succeeded/Failed) still protects a direct PVC.
        let succ = direct_pod("done", "data", "node-a", "Succeeded");
        assert!(
            pod_uses_claim(&succ, &claim),
            "scheduled Succeeded pod must still protect direct PVC until deleted"
        );
        let failed = direct_pod("err", "data", "node-a", "Failed");
        assert!(
            pod_uses_claim(&failed, &claim),
            "scheduled Failed pod must still protect direct PVC until deleted"
        );

        // 2. Unscheduled Pending Pod must NOT hold a terminating PVC.
        let unscheduled = direct_pod("pend", "data", "", "Pending");
        assert!(
            !pod_uses_claim(&unscheduled, &claim),
            "unscheduled Pending pod must not hold terminating PVC"
        );

        // 3. Generic ephemeral volume: scheduled active pod protects it, but
        //    once pod is shut down (deletionTimestamp + gracePeriod=0) it releases it.
        let (mut eph_pod, eph_claim) = ephemeral_pair("ep", "scratch", "node-a");
        assert!(pod_uses_claim(&eph_pod, &eph_claim));
        eph_pod.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
        eph_pod.metadata.deletion_grace_period_seconds = Some(30);
        assert!(
            pod_uses_claim(&eph_pod, &eph_claim),
            "deleting ephemeral pod with non-zero grace period still uses PVC"
        );
        eph_pod.metadata.deletion_grace_period_seconds = Some(0);
        assert!(
            !pod_uses_claim(&eph_pod, &eph_claim),
            "shut-down pod (deletionTimestamp + grace=0) must release generic ephemeral PVC"
        );
        // Unscheduled ephemeral pod never holds the PVC.
        let (eph_unsched, eph_claim2) = ephemeral_pair("ep2", "scratch", "");
        assert!(!pod_uses_claim(&eph_unsched, &eph_claim2));
    }
}
