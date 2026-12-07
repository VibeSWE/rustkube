//! Storage-object-in-use protection (upstream
//! `pkg/controller/volume/pvcprotection` and `pvprotection`).
//!
//! * [`PvcProtectionController`]: adds `kubernetes.io/pvc-protection` to
//!   every live claim; once the claim is being deleted the finalizer is
//!   removed only when no pod uses it — checked against the informer cache
//!   AND a live quorum `LIST` of the namespace's pods (a pod created just
//!   before the deletion must never lose its volume). Matching upstream
//!   v1.37.3 `pvc_protection_controller.go` (`isPodUsingPVC`), a pod uses a
//!   claim only when it is scheduled (`!spec.nodeName.is_empty()`), not
//!   terminal (`Succeeded` / `Failed`: the kubelet has torn its volumes down),
//!   and references the claim directly or through a generic ephemeral volume
//!   it owns; an unscheduled `Pending` pod can never be scheduled onto a
//!   deleting claim (`VolumeBinding` rejects it) and therefore never blocks
//!   deletion.
//! * [`PvProtectionController`]: adds `kubernetes.io/pv-protection` to
//!   every live volume and removes it once a deleted volume is no longer
//!   `Bound`.

use rk_api_core::{PersistentVolumeClaim, Pod};
use rk_api_meta::ObjectMeta;
use rk_client_api::{ListOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{
    PV_PROTECTION_FINALIZER, PVC_PROTECTION_FINALIZER, VOLUME_BOUND, claim_is_for_pod,
    has_finalizer, pod_claim_names, pod_is_terminal,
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

/// `isPodUsingPVC` (upstream v1.37.3 `pvc_protection_controller.go`): only a
/// non-terminal, scheduled pod (`!spec.nodeName.is_empty()`) holds a deleting
/// claim.
fn pod_uses_claim(pod: &Pod, pvc: &PersistentVolumeClaim) -> bool {
    if pod_is_terminal(pod)
        || pod.spec.node_name.is_empty()
        || pod.metadata.namespace != pvc.metadata.namespace
    {
        return false;
    }
    pod_claim_names(pod)
        .iter()
        .any(|c| c.claim == pvc.metadata.name && (!c.ephemeral || claim_is_for_pod(pod, pvc)))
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
            let c = with_finalizer(&pvc.0, PVC_PROTECTION_FINALIZER, true);
            return write(&self.ctx.sink, &self.ctx.request, c).await;
        }
        if !remove || self.in_use(&pvc).await? {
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
