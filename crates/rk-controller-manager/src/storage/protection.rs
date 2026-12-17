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
//!   For live `Bound` claims it also tracks the `Unused` status condition
//!   (upstream `PersistentVolumeClaimUnusedSinceTime`): `Unused=False`
//!   (`PodUsingPVC`) while any non-terminated pod references the claim,
//!   otherwise `Unused=True` (`NoPodsUsingPVC`).
//! * [`PvProtectionController`]: adds `kubernetes.io/pv-protection` to
//!   every live volume and removes it once a deleted volume is no longer
//!   `Bound`.

use rk_api_core::{PersistentVolumeClaim, PersistentVolumeClaimCondition, Pod};
use rk_api_meta::ObjectMeta;
use rk_client_api::{ListOptions, NamespaceScope, RkClient, UpdateOptions};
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
use crate::resource::{ApiKind, Kube};
use crate::util::{ControllerContext, client_err, is_not_found};

/// `(add, remove)` decision for one finalizer.
fn finalizer_action(meta: &ObjectMeta, finalizer: &str) -> (bool, bool) {
    let has = has_finalizer(meta, finalizer);
    let deleting = meta.deletion_timestamp.is_some();
    (!deleting && !has, deleting && has)
}

/// Copy of `obj` with `finalizer` added (`add`) or removed.
fn with_finalizer<T: ApiKind>(obj: &T, finalizer: &str, add: bool) -> T {
    let mut c = obj.clone();
    let m = c.meta_mut();
    if add {
        m.finalizers.push(finalizer.to_owned());
    } else {
        m.finalizers.retain(|f| f != finalizer);
    }
    c
}

/// Writes `obj` (a finalizer change); `NotFound` means already gone.
async fn write<S: WriteSink, T: ApiKind>(
    sink: &S,
    request: &rk_client_api::RequestContext,
    obj: T,
) -> Result<ReconcileAction, ControllerError> {
    match sink
        .update_typed(request, &Kube::new(obj), &UpdateOptions::default())
        .await
    {
        Ok(_) => Ok(ReconcileAction::Done),
        Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
        Err(e) => Err(e),
    }
}

/// Condition type set on live `Bound` claims that no running pod uses.
pub const PVC_UNUSED_CONDITION: &str = "Unused";
/// `Unused=False` reason: a non-terminated pod references the claim.
pub const PVC_UNUSED_REASON_POD_USING: &str = "PodUsingPVC";
/// `Unused=False` message.
pub const PVC_UNUSED_MESSAGE_POD_USING: &str = "A pod is currently referencing this PVC";
/// `Unused=True` reason: no non-terminated pod references the claim.
pub const PVC_UNUSED_REASON_NO_PODS: &str = "NoPodsUsingPVC";
/// `Unused=True` message.
pub const PVC_UNUSED_MESSAGE_NO_PODS: &str = "No pods are currently referencing this PVC";

/// Upstream `podIsShutDown` (`pvc_protection_controller.go:490`): `true` when
/// kubelet finished tearing the pod down (or it was force-deleted).
fn pod_is_shut_down(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
        && pod.metadata.deletion_grace_period_seconds == Some(0)
}

/// Upstream `volumeutil.IsPodTerminated`: a pod is terminal when its phase is
/// `Succeeded` / `Failed`, or once it is being deleted and no init, regular
/// or ephemeral container is still running.
fn pod_is_terminated(pod: &Pod) -> bool {
    if pod.status.phase == "Succeeded" || pod.status.phase == "Failed" {
        return true;
    }
    if pod.metadata.deletion_timestamp.is_none() {
        return false;
    }
    let any_running = |statuses: &[rk_api_core::ContainerStatus]| {
        statuses.iter().any(|c| c.state.running.is_some())
    };
    !(any_running(&pod.status.init_container_statuses)
        || any_running(&pod.status.container_statuses)
        || any_running(&pod.status.ephemeral_container_statuses))
}

/// Upstream `podUsesPVCForUnusedSince`: a non-terminated pod in the claim's
/// namespace references the claim directly or through a generic ephemeral
/// volume owned by the pod. Unlike [`pod_uses_claim`], an unscheduled
/// `Pending` pod still counts as using the claim.
fn pod_uses_claim_for_unused(pod: &Pod, pvc: &PersistentVolumeClaim) -> bool {
    if pod.metadata.namespace != pvc.metadata.namespace || pod_is_terminated(pod) {
        return false;
    }
    pod_claim_names(pod)
        .iter()
        .any(|c| c.claim == pvc.metadata.name && (!c.ephemeral || claim_is_for_pod(pod, pvc)))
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
    /// events for every claim the pod references.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        pvcs: &SharedIndexInformer<PvcObj>,
        pods: &SharedIndexInformer<PodObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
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
                .map(|c| ObjectKey::namespaced(ns, &c.claim))
                .collect::<Vec<_>>()
        });
        Ok(ctrl)
    }

    /// Cache first (cheap, usually decisive), then a live quorum `LIST`.
    async fn is_being_used_with(
        &self,
        pvc: &PersistentVolumeClaim,
        pod_usage: fn(&Pod, &PersistentVolumeClaim) -> bool,
    ) -> Result<bool, ControllerError> {
        let ns = &pvc.metadata.namespace;
        if self
            .pods
            .list_namespace(ns)
            .iter()
            .any(|p| pod_usage(p, pvc))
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
        Ok(live.items.iter().any(|p| pod_usage(p, pvc)))
    }

    /// Updates the `Unused` condition on a live `Bound` claim. Returns `true`
    /// when a write was issued (a no-op resync never writes, so the existing
    /// `lastTransitionTime` stays stable).
    async fn update_unused_condition(
        &self,
        pvc: &PersistentVolumeClaim,
        is_used: bool,
    ) -> Result<bool, ControllerError> {
        let (status, reason, message) = if is_used {
            (
                "False",
                PVC_UNUSED_REASON_POD_USING,
                PVC_UNUSED_MESSAGE_POD_USING,
            )
        } else {
            (
                "True",
                PVC_UNUSED_REASON_NO_PODS,
                PVC_UNUSED_MESSAGE_NO_PODS,
            )
        };
        let unchanged = pvc.status.conditions.iter().any(|c| {
            c.type_ == PVC_UNUSED_CONDITION
                && c.status == status
                && c.reason == reason
                && c.message == message
        });
        if unchanged {
            return Ok(false);
        }
        let mut out = pvc.clone();
        if let Some(cond) = out
            .status
            .conditions
            .iter_mut()
            .find(|c| c.type_ == PVC_UNUSED_CONDITION)
        {
            if cond.status == status {
                // Same status: keep `lastTransitionTime`, refresh only
                // reason/message.
                reason.clone_into(&mut cond.reason);
                message.clone_into(&mut cond.message);
            } else {
                *cond = PersistentVolumeClaimCondition {
                    type_: PVC_UNUSED_CONDITION.to_owned(),
                    status: status.to_owned(),
                    last_transition_time: self.ctx.now(),
                    reason: reason.to_owned(),
                    message: message.to_owned(),
                    ..PersistentVolumeClaimCondition::default()
                };
            }
        } else {
            out.status.conditions.push(PersistentVolumeClaimCondition {
                type_: PVC_UNUSED_CONDITION.to_owned(),
                status: status.to_owned(),
                last_transition_time: self.ctx.now(),
                reason: reason.to_owned(),
                message: message.to_owned(),
                ..PersistentVolumeClaimCondition::default()
            });
        }
        match self
            .ctx
            .sink
            .update_status(
                &self.ctx.request,
                &Kube::new(out),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if is_not_found(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn sync(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(pvc) = self.pvcs.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        if pvc.metadata.deletion_timestamp.is_none() && pvc.status.phase == "Bound" {
            let is_used = self
                .is_being_used_with(&pvc, pod_uses_claim_for_unused)
                .await?;
            if self.update_unused_condition(&pvc, is_used).await? {
                return Ok(ReconcileAction::Done);
            }
        }
        let (add, remove) = finalizer_action(&pvc.metadata, PVC_PROTECTION_FINALIZER);
        if add {
            let c = with_finalizer(&pvc.0, PVC_PROTECTION_FINALIZER, true);
            return write(&self.ctx.sink, &self.ctx.request, c).await;
        }
        if !remove || self.is_being_used_with(&pvc, pod_uses_claim).await? {
            return Ok(ReconcileAction::Done);
        }
        let c = with_finalizer(&pvc.0, PVC_PROTECTION_FINALIZER, false);
        write(&self.ctx.sink, &self.ctx.request, c).await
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
            let c = with_finalizer(&pv.0, PV_PROTECTION_FINALIZER, true);
            return write(&self.ctx.sink, &self.ctx.request, c).await;
        }
        // `isBeingUsed`: a `Bound` volume is in use.
        if !remove || pv.status.phase == VOLUME_BOUND {
            return Ok(ReconcileAction::Done);
        }
        let c = with_finalizer(&pv.0, PV_PROTECTION_FINALIZER, false);
        write(&self.ctx.sink, &self.ctx.request, c).await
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
        ContainerState, ContainerStateRunning, ContainerStatus, EphemeralVolumeSource,
        PersistentVolumeClaimSpec, PersistentVolumeClaimTemplate,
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

    /// Upstream `podUsesPVCForUnusedSince` / `volumeutil.IsPodTerminated`.
    #[test]
    fn unused_condition_predicates_cover_termination_and_ephemeral_ownership() {
        let claim = pvc("data");

        // Unscheduled Pending pods still count as using the claim.
        let pending = direct_pod("pend", "data", "", "Pending");
        assert!(!pod_is_terminated(&pending));
        assert!(pod_uses_claim_for_unused(&pending, &claim));

        // Succeeded / Failed pods are terminated.
        for phase in ["Succeeded", "Failed"] {
            let terminal = direct_pod(phase, "data", "node-a", phase);
            assert!(pod_is_terminated(&terminal));
            assert!(!pod_uses_claim_for_unused(&terminal, &claim));
        }

        // Deleting pod with no running container is terminated; any running
        // init, regular or ephemeral container keeps it non-terminated.
        let mut deleting = direct_pod("del", "data", "node-a", "Running");
        deleting.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
        assert!(pod_is_terminated(&deleting));
        assert!(!pod_uses_claim_for_unused(&deleting, &claim));
        let running = ContainerStatus {
            state: ContainerState {
                running: Some(Box::new(ContainerStateRunning::default())),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        };
        deleting.status.container_statuses.push(running.clone());
        assert!(!pod_is_terminated(&deleting));
        assert!(pod_uses_claim_for_unused(&deleting, &claim));
        deleting.status.container_statuses.clear();
        deleting
            .status
            .init_container_statuses
            .push(running.clone());
        assert!(!pod_is_terminated(&deleting));
        deleting.status.init_container_statuses.clear();
        deleting.status.ephemeral_container_statuses.push(running);
        assert!(!pod_is_terminated(&deleting));

        // Generic ephemeral volume counts only when the claim is owned by
        // the pod.
        let (eph_pod, eph_claim) = ephemeral_pair("ep", "scratch", "");
        assert!(pod_uses_claim_for_unused(&eph_pod, &eph_claim));
        let mut foreign = eph_claim;
        foreign.metadata.owner_references[0].uid = "other-pod-uid".to_owned();
        assert!(!pod_uses_claim_for_unused(&eph_pod, &foreign));
        // Different namespace never matches.
        let mut other_ns = pending;
        other_ns.metadata.namespace = "other".to_owned();
        assert!(!pod_uses_claim_for_unused(&other_ns, &claim));
    }
}
