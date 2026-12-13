//! Standalone start of the PV / PVC binder
//! (`persistentvolume-binder-controller`) and the CSI attach-detach
//! controller (`persistentvolume-attach-detach-controller`) under their own
//! request identity, on a dedicated [`SharedInformerFactory`].
//!
//! The factory watches only what the two controllers read
//! (`persistentvolumes`, `persistentvolumeclaims`, `pods`, `nodes`,
//! `storageclasses`, `csidrivers`, `csinodes`, `volumeattachments`), so the
//! identity they run as needs no grant beyond the controllers' own — the
//! same shape as [`super::vac_protection::start_storage_protection`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_client_api::{RequestContext, RkClient};
use rk_controller_runtime::{ControllerConfig, ControllerError, LiveWriteSink, RuntimeClock};
use rk_informer::{
    FactoryHandle, InformerConfig, SharedIndexInformer, SharedInformerFactory, ShutdownController,
};
use tokio::task::JoinHandle;

use super::{
    AttachDetachController, AttachDetachInformers, ClassObj, CsiNodeObj,
    DEFAULT_AMBIGUOUS_CREATE_FENCE, DEFAULT_MAX_WAIT_FOR_UNMOUNT, DriverObj, NodeObj,
    PersistentVolumeController, PodObj, PvObj, PvcObj, VaObj,
};
use crate::manager::ControllerName;
use crate::util::ControllerContext;

/// Tuning of [`start_volume_controllers`] (upstream defaults).
#[derive(Clone, Copy, Debug)]
pub struct VolumeControllersConfig {
    /// Attach-detach: how long a pod's volume may stay mounted on an
    /// unhealthy node before it is force-detached.
    pub max_wait_for_unmount: Duration,
    /// Attach-detach: fence after an ambiguous `VolumeAttachment` create or
    /// delete.
    pub ambiguous_create_fence: Duration,
}

impl Default for VolumeControllersConfig {
    fn default() -> Self {
        Self {
            max_wait_for_unmount: DEFAULT_MAX_WAIT_FOR_UNMOUNT,
            ambiguous_create_fence: DEFAULT_AMBIGUOUS_CREATE_FENCE,
        }
    }
}

/// Running handle of [`start_volume_controllers`].
pub struct VolumeControllersHandle<C: RkClient + Clone + 'static> {
    stop: ShutdownController,
    tasks: Vec<JoinHandle<()>>,
    informers: FactoryHandle,
    _factory: SharedInformerFactory<C>,
    alive: Arc<AtomicBool>,
}

struct AliveGuard(Arc<AtomicBool>);

impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<C: RkClient + Clone + 'static> core::fmt::Debug for VolumeControllersHandle<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VolumeControllersHandle")
            .finish_non_exhaustive()
    }
}

impl<C: RkClient + Clone + 'static> VolumeControllersHandle<C> {
    /// Live liveness flag (`true` while both controller tasks run, `false`
    /// once either exits or shuts down).
    #[must_use]
    pub fn liveness(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.alive)
    }

    /// Stops both controllers and drains their informers.
    pub async fn shutdown(self) {
        self.stop.shutdown();
        for task in self.tasks {
            drop(task.await);
        }
        drop(self.informers.shutdown_and_join().await);
    }
}

/// Starts the PV / PVC binder and the CSI attach-detach controller over a
/// dedicated [`SharedInformerFactory`] that lists / watches as `request`
/// (the identity both controllers also write with).
///
/// # Errors
/// [`ControllerError`] if informer or controller construction fails.
pub fn start_volume_controllers<C: RkClient + Clone + 'static>(
    client: C,
    request: RequestContext,
    cfg: VolumeControllersConfig,
) -> Result<VolumeControllersHandle<C>, ControllerError> {
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::default()
            .with_request_context(request.clone())
            .with_strip_managed_fields(true),
    );
    let pvs: SharedIndexInformer<PvObj> = factory.informer()?;
    let pvcs: SharedIndexInformer<PvcObj> = factory.informer()?;
    let classes: SharedIndexInformer<ClassObj> = factory.informer()?;
    let attach = AttachDetachInformers {
        nodes: factory.informer::<NodeObj>()?,
        pods: factory.informer::<PodObj>()?,
        pvcs: pvcs.clone(),
        pvs: pvs.clone(),
        drivers: factory.informer::<DriverObj>()?,
        csi_nodes: factory.informer::<CsiNodeObj>()?,
        attachments: factory.informer::<VaObj>()?,
    };

    let sink = LiveWriteSink::new(client.clone());
    let ctx = ControllerContext::new(client, sink, request, RuntimeClock::System);

    let binder = PersistentVolumeController::new(ctx.clone(), &pvs, &pvcs, &classes)
        .into_controller(
            ControllerConfig::new(ControllerName::PersistentVolumeBinder.as_str()),
            &pvs,
            &pvcs,
            &classes,
        )?;
    let attach_detach = AttachDetachController::new(ctx, &attach)
        .with_max_wait_for_unmount(cfg.max_wait_for_unmount)
        .with_ambiguous_create_fence(cfg.ambiguous_create_fence)
        .into_controller(
            ControllerConfig::new(ControllerName::AttachDetach.as_str()),
            &attach,
        )?;

    let informers = factory.start()?;
    let stop = ShutdownController::new();
    let alive = Arc::new(AtomicBool::new(true));
    let (a1, a2) = (Arc::clone(&alive), Arc::clone(&alive));
    let (s1, s2) = (stop.signal(), stop.signal());
    let tasks = vec![
        tokio::spawn(async move {
            let _guard = AliveGuard(a1);
            drop(binder.run(s1).await);
        }),
        tokio::spawn(async move {
            let _guard = AliveGuard(a2);
            drop(attach_detach.run(s2).await);
        }),
    ];
    Ok(VolumeControllersHandle {
        stop,
        tasks,
        informers,
        _factory: factory,
        alive,
    })
}
