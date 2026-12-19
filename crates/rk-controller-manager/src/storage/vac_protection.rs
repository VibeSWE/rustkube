//! `VolumeAttributesClass` in-use protection controller (upstream
//! `pkg/controller/volume/vacprotection/vac_protection_controller.go`,
//! Kubernetes v1.37.3).
//!
//! Adds `kubernetes.io/vac-protection` to every live `VolumeAttributesClass`
//! that lacks it, and removes the finalizer once a deleting class is no longer
//! referenced by any `PersistentVolumeClaim` (`spec.volumeAttributesClassName`,
//! `status.currentVolumeAttributesClassName`, or
//! `status.modifyVolumeStatus.targetVolumeAttributesClassName`) or
//! `PersistentVolume` (`spec.volumeAttributesClassName`) — checked against the
//! informer caches AND a live quorum `LIST` so a freshly created claim can
//! never lose the class it references.

use std::collections::BTreeSet;
use std::sync::Arc;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim};
use rk_api_meta::ObjectMeta;
use rk_api_storage::VolumeAttributesClass;
use rk_client_api::{ListOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, LiveWriteSink, ReconcileAction,
    ReconcileContext, Reconciler, RuntimeClock, WriteSink,
};
use rk_informer::{
    FactoryHandle, InformerConfig, InformerEvent, Lister, ObjectKey, SharedIndexInformer,
    SharedInformerFactory, ShutdownController,
};
use tokio::task::JoinHandle;

use super::{PodObj, PvObj, PvProtectionController, PvcObj, PvcProtectionController, VacObj};
use crate::resource::{ApiKind, Kube};
use crate::util::{ControllerContext, client_err, is_not_found};

/// Upstream `volumeutil.VACProtectionFinalizer`.
pub const VAC_PROTECTION_FINALIZER: &str = "kubernetes.io/vac-protection";

fn has_finalizer(meta: &ObjectMeta, finalizer: &str) -> bool {
    meta.finalizers.iter().any(|f| f == finalizer)
}

fn with_finalizer(vac: &VolumeAttributesClass, add: bool) -> VolumeAttributesClass {
    let mut c = vac.clone();
    let m = c.meta_mut();
    if add {
        m.finalizers.push(VAC_PROTECTION_FINALIZER.to_owned());
    } else {
        m.finalizers.retain(|f| f != VAC_PROTECTION_FINALIZER);
    }
    c
}

/// All `VolumeAttributesClass` names referenced by `pvc` (upstream
/// `getPVCReferencedVACNames`).
#[must_use]
pub fn pvc_referenced_vac_names(pvc: &PersistentVolumeClaim) -> Vec<String> {
    let mut names = BTreeSet::new();
    if let Some(name) = pvc
        .spec
        .volume_attributes_class_name
        .as_deref()
        .filter(|n| !n.is_empty())
    {
        names.insert(name.to_owned());
    }
    if let Some(name) = pvc
        .status
        .current_volume_attributes_class_name
        .as_deref()
        .filter(|n| !n.is_empty())
    {
        names.insert(name.to_owned());
    }
    if let Some(status) = pvc.status.modify_volume_status.as_deref() {
        if !status.target_volume_attributes_class_name.is_empty() {
            names.insert(status.target_volume_attributes_class_name.clone());
        }
    }
    names.into_iter().collect()
}

/// All `VolumeAttributesClass` names referenced by `pv` (upstream
/// `getPVReferencedVACNames`).
#[must_use]
pub fn pv_referenced_vac_names(pv: &PersistentVolume) -> Vec<String> {
    pv.spec
        .volume_attributes_class_name
        .as_deref()
        .filter(|n| !n.is_empty())
        .map(|n| vec![n.to_owned()])
        .unwrap_or_default()
}

fn pvc_references_vac(pvc: &PersistentVolumeClaim, vac_name: &str) -> bool {
    pvc.spec.volume_attributes_class_name.as_deref() == Some(vac_name)
        || pvc.status.current_volume_attributes_class_name.as_deref() == Some(vac_name)
        || pvc
            .status
            .modify_volume_status
            .as_deref()
            .is_some_and(|s| s.target_volume_attributes_class_name == vac_name)
}

fn pv_references_vac(pv: &PersistentVolume, vac_name: &str) -> bool {
    pv.spec.volume_attributes_class_name.as_deref() == Some(vac_name)
}

/// The `kubernetes.io/vac-protection` controller (keyed by VAC name).
pub struct VacProtectionController<C, S> {
    ctx: ControllerContext<C, S>,
    vacs: Lister<VacObj>,
    pvcs: Lister<PvcObj>,
    pvs: Lister<PvObj>,
}

impl<C, S> core::fmt::Debug for VacProtectionController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VacProtectionController")
            .finish_non_exhaustive()
    }
}

impl<C, S> VacProtectionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over shared VAC, PVC and PV caches.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        vacs: &SharedIndexInformer<VacObj>,
        pvcs: &SharedIndexInformer<PvcObj>,
        pvs: &SharedIndexInformer<PvObj>,
    ) -> Self {
        Self {
            ctx,
            vacs: vacs.lister(),
            pvcs: pvcs.lister(),
            pvs: pvs.lister(),
        }
    }

    /// Builds the informer-wired [`Controller`]: VAC events, plus PVC / PV
    /// update & delete events for every VAC name whose reference was dropped.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        vacs: &SharedIndexInformer<VacObj>,
        pvcs: &SharedIndexInformer<PvcObj>,
        pvs: &SharedIndexInformer<PvObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(vacs, |ev: &InformerEvent<VacObj>| {
            let vac = ev.object();
            let deleting = vac.metadata.deletion_timestamp.is_some();
            let has = has_finalizer(&vac.metadata, VAC_PROTECTION_FINALIZER);
            ((!deleting && !has) || (deleting && has))
                .then(|| ObjectKey::cluster(&vac.metadata.name))
        });
        ctrl.watch_informer_many(pvcs, |ev: &InformerEvent<PvcObj>| match ev {
            InformerEvent::Deleted(pvc) => pvc_referenced_vac_names(pvc)
                .into_iter()
                .map(|n| ObjectKey::cluster(&n))
                .collect(),
            InformerEvent::Modified { old, new } => {
                let keep: BTreeSet<String> = pvc_referenced_vac_names(new).into_iter().collect();
                pvc_referenced_vac_names(old)
                    .into_iter()
                    .filter(|n| !keep.contains(n))
                    .map(|n| ObjectKey::cluster(&n))
                    .collect()
            }
            InformerEvent::Added(_) | InformerEvent::Resync(_) => Vec::new(),
        });
        ctrl.watch_informer_many(pvs, |ev: &InformerEvent<PvObj>| match ev {
            InformerEvent::Deleted(pv) => pv_referenced_vac_names(pv)
                .into_iter()
                .map(|n| ObjectKey::cluster(&n))
                .collect(),
            InformerEvent::Modified { old, new } => {
                let keep: BTreeSet<String> = pv_referenced_vac_names(new).into_iter().collect();
                pv_referenced_vac_names(old)
                    .into_iter()
                    .filter(|n| !keep.contains(n))
                    .map(|n| ObjectKey::cluster(&n))
                    .collect()
            }
            InformerEvent::Added(_) | InformerEvent::Resync(_) => Vec::new(),
        });
        Ok(ctrl)
    }

    async fn is_being_used(&self, vac_name: &str) -> Result<bool, ControllerError> {
        if self
            .pvs
            .list_all()
            .iter()
            .any(|pv| pv_references_vac(pv, vac_name))
        {
            return Ok(true);
        }
        if self
            .pvcs
            .list_all()
            .iter()
            .any(|pvc| pvc_references_vac(pvc, vac_name))
        {
            return Ok(true);
        }
        let live_pvs = self
            .ctx
            .client
            .list_typed::<PvObj>(
                &self.ctx.request,
                NamespaceScope::Cluster,
                &ListOptions::default(),
            )
            .await
            .map_err(client_err)?;
        if live_pvs
            .items
            .iter()
            .any(|pv| pv_references_vac(pv, vac_name))
        {
            return Ok(true);
        }
        let live_pvcs = self
            .ctx
            .client
            .list_typed::<PvcObj>(
                &self.ctx.request,
                NamespaceScope::Cluster,
                &ListOptions::default(),
            )
            .await
            .map_err(client_err)?;
        Ok(live_pvcs
            .items
            .iter()
            .any(|pvc| pvc_references_vac(pvc, vac_name)))
    }

    async fn write_vac(
        &self,
        vac: VolumeAttributesClass,
    ) -> Result<ReconcileAction, ControllerError> {
        match self
            .ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(vac),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
            Err(e) => Err(e),
        }
    }

    async fn sync(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(vac) = self.vacs.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        let deleting = vac.metadata.deletion_timestamp.is_some();
        let has = has_finalizer(&vac.metadata, VAC_PROTECTION_FINALIZER);
        if !deleting && !has {
            return self.write_vac(with_finalizer(&vac.0, true)).await;
        }
        if !deleting || !has || self.is_being_used(name).await? {
            return Ok(ReconcileAction::Done);
        }
        self.write_vac(with_finalizer(&vac.0, false)).await
    }
}

impl<C, S> Reconciler<ObjectKey> for VacProtectionController<C, S>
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

/// Running handle for the standalone storage-object protection controllers
/// (`pvc-protection`, `pv-protection`, `volumeattributesclass-protection`).
pub struct StorageProtectionHandle<C: RkClient + Clone + 'static> {
    stop: ShutdownController,
    tasks: Vec<JoinHandle<()>>,
    informers: FactoryHandle,
    _factory: SharedInformerFactory<C>,
    alive: Arc<std::sync::atomic::AtomicBool>,
}

struct ProtectionAliveGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for ProtectionAliveGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

impl<C: RkClient + Clone + 'static> core::fmt::Debug for StorageProtectionHandle<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StorageProtectionHandle")
            .finish_non_exhaustive()
    }
}

impl<C: RkClient + Clone + 'static> StorageProtectionHandle<C> {
    /// Live liveness flag (`true` while all three storage-protection tasks are
    /// running, `false` once any task exits or shuts down).
    #[must_use]
    pub fn liveness(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.alive)
    }

    /// Stops all three protection controllers and drains their informers.
    pub async fn shutdown(self) {
        self.stop.shutdown();
        for task in self.tasks {
            drop(task.await);
        }
        drop(self.informers.shutdown_and_join().await);
    }
}

/// Starts the three storage-object-in-use protection controllers
/// (`pvc-protection`, `pv-protection`, `volumeattributesclass-protection`)
/// over a dedicated [`SharedInformerFactory`] that watches only `pods`,
/// `persistentvolumeclaims`, `persistentvolumes` and
/// `volumeattributesclasses`.
///
/// # Errors
/// [`ControllerError`] if informer or controller construction fails.
pub fn start_storage_protection<C: RkClient + Clone + 'static>(
    client: C,
    request: RequestContext,
) -> Result<StorageProtectionHandle<C>, ControllerError> {
    let base_cfg = InformerConfig::default()
        .with_request_context(request.clone())
        .with_strip_managed_fields(true);
    let factory = SharedInformerFactory::with_default_config(client.clone(), base_cfg.clone());
    let pods: SharedIndexInformer<PodObj> =
        factory.informer_with_transform::<PodObj>(base_cfg, Arc::new(super::strip_storage_pod))?;
    let pvcs: SharedIndexInformer<PvcObj> = factory.informer()?;
    let pvs: SharedIndexInformer<PvObj> = factory.informer()?;
    let vacs: SharedIndexInformer<VacObj> = factory.informer()?;

    let sink = LiveWriteSink::new(client.clone());
    let ctx = ControllerContext::new(client, sink, request, RuntimeClock::System);

    let pvc_ctrl = PvcProtectionController::new(ctx.clone(), &pvcs, &pods).into_controller(
        ControllerConfig::new("persistentvolumeclaim-protection-controller"),
        &pvcs,
        &pods,
    )?;
    let pv_ctrl = PvProtectionController::new(ctx.clone(), &pvs).into_controller(
        ControllerConfig::new("persistentvolume-protection-controller"),
        &pvs,
    )?;
    let vac_ctrl = VacProtectionController::new(ctx, &vacs, &pvcs, &pvs).into_controller(
        ControllerConfig::new("volumeattributesclass-protection-controller"),
        &vacs,
        &pvcs,
        &pvs,
    )?;

    let informers = factory.start()?;
    let stop = ShutdownController::new();
    let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (a1, a2, a3) = (Arc::clone(&alive), Arc::clone(&alive), Arc::clone(&alive));
    let s1 = stop.signal();
    let s2 = stop.signal();
    let s3 = stop.signal();
    let tasks = vec![
        tokio::spawn(async move {
            let _guard = ProtectionAliveGuard(a1);
            drop(pvc_ctrl.run(s1).await);
        }),
        tokio::spawn(async move {
            let _guard = ProtectionAliveGuard(a2);
            drop(pv_ctrl.run(s2).await);
        }),
        tokio::spawn(async move {
            let _guard = ProtectionAliveGuard(a3);
            drop(vac_ctrl.run(s3).await);
        }),
    ];
    Ok(StorageProtectionHandle {
        stop,
        tasks,
        informers,
        _factory: factory,
        alive,
    })
}
