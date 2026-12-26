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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_api_core::PersistentVolume;
use rk_client_api::{RequestContext, RkClient};
use rk_controller_runtime::{
    ControllerConfig, ControllerError, LiveWriteSink, RuntimeClock, rk_workqueue::QueueMetricsSink,
};
use rk_informer::{
    FactoryHandle, InformerConfig, Lister, SharedIndexInformer, SharedInformerFactory,
    ShutdownController,
};
use rk_volume_binding::{
    attach_required, claim_class, claim_is_for_pod, csi_unique_volume_name, pod_claim_names,
    pod_is_terminal,
};
use tokio::task::JoinHandle;

use super::{
    AttachDetachController, AttachDetachInformers, ClassObj, CsiNodeObj,
    DEFAULT_AMBIGUOUS_CREATE_FENCE, DEFAULT_MAX_WAIT_FOR_UNMOUNT,
    DEFAULT_NON_ATTACHABLE_DETACH_GRACE, DriverObj, NodeObj, PersistentVolumeController, PodObj,
    PvObj, PvcObj, VaObj,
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
    /// Attach-detach: bounded grace period holding an existing
    /// `VolumeAttachment` on a healthy node after `CSIDriver.attachRequired`
    /// flips `true -> false` while a live consumer pod is still `Pending`.
    pub non_attachable_detach_grace: Duration,
}

impl Default for VolumeControllersConfig {
    fn default() -> Self {
        Self {
            max_wait_for_unmount: DEFAULT_MAX_WAIT_FOR_UNMOUNT,
            ambiguous_create_fence: DEFAULT_AMBIGUOUS_CREATE_FENCE,
            non_attachable_detach_grace: DEFAULT_NON_ATTACHABLE_DETACH_GRACE,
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
    pvs: Lister<PvObj>,
    pvcs: Lister<PvcObj>,
    pods: Lister<PodObj>,
    drivers: Lister<DriverObj>,
    nodes: Lister<NodeObj>,
    attachments: Lister<VaObj>,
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

    /// Computes the scrape-time storage controller gauge snapshot from the
    /// controllers' informer listers (no locks on controller state).
    #[must_use]
    pub fn metric_snapshot(&self) -> rk_metrics::StorageSnapshot {
        storage_snapshot(
            &self.pvs,
            &self.pvcs,
            &self.pods,
            &self.drivers,
            &self.nodes,
            &self.attachments,
        )
    }

    /// Returns a cloneable scrape-time snapshot producer capturing the informer
    /// listers (for the controller-manager `/metrics` listener).
    #[must_use]
    pub fn metric_source(
        &self,
    ) -> Arc<dyn Fn() -> rk_metrics::StorageSnapshot + Send + Sync + 'static> {
        let pvs = self.pvs.clone();
        let pvcs = self.pvcs.clone();
        let pods = self.pods.clone();
        let drivers = self.drivers.clone();
        let nodes = self.nodes.clone();
        let attachments = self.attachments.clone();
        Arc::new(move || storage_snapshot(&pvs, &pvcs, &pods, &drivers, &nodes, &attachments))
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
    let base_cfg = InformerConfig::default()
        .with_request_context(request.clone())
        .with_strip_managed_fields(true);
    let factory = SharedInformerFactory::with_default_config(client.clone(), base_cfg.clone());
    let pvs: SharedIndexInformer<PvObj> = factory.informer()?;
    let pvcs: SharedIndexInformer<PvcObj> = factory.informer()?;
    let classes: SharedIndexInformer<ClassObj> = factory.informer()?;
    let attach = AttachDetachInformers {
        nodes: factory.informer_with_transform::<NodeObj>(
            base_cfg.clone(),
            Arc::new(super::strip_storage_node),
        )?,
        pods: factory
            .informer_with_transform::<PodObj>(base_cfg, Arc::new(super::strip_storage_pod))?,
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
            ControllerConfig::new(ControllerName::PersistentVolumeBinder.as_str()).with_metrics(
                QueueMetricsSink::global(ControllerName::PersistentVolumeBinder.as_str()),
            ),
            &pvs,
            &pvcs,
            &classes,
        )?;
    PersistentVolumeController::watch_recycler_pods(&binder, &attach.pods);
    let attach_detach = AttachDetachController::new(ctx, &attach)
        .with_max_wait_for_unmount(cfg.max_wait_for_unmount)
        .with_ambiguous_create_fence(cfg.ambiguous_create_fence)
        .with_non_attachable_detach_grace(cfg.non_attachable_detach_grace)
        .into_controller(
            ControllerConfig::new(ControllerName::AttachDetach.as_str()).with_metrics(
                QueueMetricsSink::global(ControllerName::AttachDetach.as_str()),
            ),
            &attach,
        )?;
    let snapshot_listers = (
        pvs.lister(),
        pvcs.lister(),
        attach.pods.lister(),
        attach.drivers.lister(),
        attach.nodes.lister(),
        attach.attachments.lister(),
    );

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
        pvs: snapshot_listers.0,
        pvcs: snapshot_listers.1,
        pods: snapshot_listers.2,
        drivers: snapshot_listers.3,
        nodes: snapshot_listers.4,
        attachments: snapshot_listers.5,
    })
}

fn pv_plugin_name(pv: &PersistentVolume) -> String {
    if let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() {
        super::qualified_plugin_name("kubernetes.io/csi", Some(&csi.driver))
    } else if pv.spec.persistent_volume_source.host_path.is_some() {
        "kubernetes.io/host-path".to_owned()
    } else if pv.spec.persistent_volume_source.local.is_some() {
        "kubernetes.io/local".to_owned()
    } else if pv.spec.persistent_volume_source.nfs.is_some() {
        "kubernetes.io/nfs".to_owned()
    } else if let Some(flex) = pv.spec.persistent_volume_source.flex_volume.as_deref() {
        super::qualified_plugin_name("kubernetes.io/flexvolume", Some(&flex.driver))
    } else {
        "N/A".to_owned()
    }
}

#[allow(clippy::too_many_lines)]
fn storage_snapshot(
    pvs: &Lister<PvObj>,
    pvcs: &Lister<PvcObj>,
    pods: &Lister<PodObj>,
    drivers: &Lister<DriverObj>,
    nodes: &Lister<NodeObj>,
    attachments: &Lister<VaObj>,
) -> rk_metrics::StorageSnapshot {
    let mut snapshot = rk_metrics::StorageSnapshot::default();

    // ---- PV collector metrics ----
    let mut total_pv: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut bound_pv: BTreeMap<String, u64> = BTreeMap::new();
    let mut unbound_pv: BTreeMap<String, u64> = BTreeMap::new();
    for pv in pvs.list_all() {
        let pv = &pv.0;
        let plugin = pv_plugin_name(pv);
        let mode = pv
            .spec
            .volume_mode
            .clone()
            .unwrap_or_else(|| "Filesystem".to_owned());
        *total_pv.entry((plugin, mode)).or_insert(0) += 1;
        let class = pv.spec.storage_class_name.clone();
        if pv.status.phase == "Bound" {
            *bound_pv.entry(class).or_insert(0) += 1;
        } else {
            *unbound_pv.entry(class).or_insert(0) += 1;
        }
    }
    snapshot.total_pv_count = total_pv
        .into_iter()
        .map(
            |((plugin_name, volume_mode), count)| rk_metrics::TotalPvCount {
                plugin_name,
                volume_mode,
                count,
            },
        )
        .collect();
    snapshot.bound_pv_count = bound_pv
        .into_iter()
        .map(|(storage_class, count)| rk_metrics::StorageClassPvCount {
            storage_class,
            count,
        })
        .collect();
    snapshot.unbound_pv_count = unbound_pv
        .into_iter()
        .map(|(storage_class, count)| rk_metrics::StorageClassPvCount {
            storage_class,
            count,
        })
        .collect();

    let mut bound_pvc: BTreeMap<(String, String, String), u64> = BTreeMap::new();
    let mut unbound_pvc: BTreeMap<(String, String, String), u64> = BTreeMap::new();
    for pvc in pvcs.list_all() {
        let pvc = &pvc.0;
        let key = (
            pvc.metadata.namespace.clone(),
            claim_class(pvc).to_owned(),
            pvc.spec
                .volume_attributes_class_name
                .clone()
                .unwrap_or_default(),
        );
        if pvc.status.phase == "Bound" {
            *bound_pvc.entry(key).or_insert(0) += 1;
        } else {
            *unbound_pvc.entry(key).or_insert(0) += 1;
        }
    }
    snapshot.bound_pvc_count = bound_pvc
        .into_iter()
        .map(
            |((namespace, storage_class, volume_attributes_class), count)| rk_metrics::PvcCount {
                namespace,
                storage_class,
                volume_attributes_class,
                count,
            },
        )
        .collect();
    snapshot.unbound_pvc_count = unbound_pvc
        .into_iter()
        .map(
            |((namespace, storage_class, volume_attributes_class), count)| rk_metrics::PvcCount {
                namespace,
                storage_class,
                volume_attributes_class,
                count,
            },
        )
        .collect();

    // ---- Attach/Detach controller total volumes ----
    // Volume key: unique CSI volume name (`kubernetes.io/csi/<driver>^<handle>`).
    let mut desired: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut running_keys: BTreeSet<String> = BTreeSet::new();
    for pod in pods.list_all() {
        let pod = &pod.0;
        if pod_is_terminal(pod) {
            continue;
        }
        let node = pod.spec.node_name.as_str();
        if node.is_empty() {
            continue;
        }
        let ns = pod.metadata.namespace.as_str();
        for c in pod_claim_names(pod) {
            let Some(pvc) = pvcs.get(ns, &c.claim) else {
                continue;
            };
            if (c.ephemeral && !claim_is_for_pod(pod, &pvc)) || pvc.spec.volume_name.is_empty() {
                continue;
            }
            let Some(pv) = pvs.get_cluster(&pvc.spec.volume_name) else {
                continue;
            };
            let both_bound = pvc.status.phase == "Bound"
                && !pvc.metadata.uid.is_empty()
                && pvc.spec.volume_name == pv.metadata.name
                && pv.spec.claim_ref.as_deref().is_some_and(|r| {
                    r.namespace == pvc.metadata.namespace
                        && r.name == pvc.metadata.name
                        && r.uid == pvc.metadata.uid
                });
            if !both_bound {
                continue;
            }
            let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() else {
                continue;
            };
            let plugin = super::qualified_plugin_name("kubernetes.io/csi", Some(&csi.driver));
            let key = csi_unique_volume_name(&csi.driver, &csi.volume_handle);
            desired.entry(plugin).or_default().insert(key.clone());
            let driver_obj = drivers.get_cluster(&csi.driver);
            if !attach_required(driver_obj.as_deref().map(|d| &d.0)) {
                running_keys.insert(key);
            }
        }
    }
    let mut actual: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // Observed attached volumes from `VolumeAttachment.status.attached`.
    for va in attachments.list_all() {
        let va = &va.0;
        if !va.status.attached || va.metadata.deletion_timestamp.is_some() {
            continue;
        }
        let Some(pv_name) = va.spec.source.persistent_volume_name.as_deref() else {
            continue;
        };
        let Some(pv) = pvs.get_cluster(pv_name) else {
            continue;
        };
        let Some(csi) = pv.spec.persistent_volume_source.csi.as_deref() else {
            continue;
        };
        let plugin = super::qualified_plugin_name("kubernetes.io/csi", Some(&csi.driver));
        actual
            .entry(plugin)
            .or_default()
            .insert(csi_unique_volume_name(&csi.driver, &csi.volume_handle));
    }
    // Observed attached volumes reported by Nodes.
    for node in nodes.list_all() {
        for v in &node.status.volumes_attached {
            if let Some(rest) = v.name.strip_prefix("kubernetes.io/csi/") {
                if let Some((driver, _handle)) = rest.split_once('^') {
                    let plugin = super::qualified_plugin_name("kubernetes.io/csi", Some(driver));
                    actual.entry(plugin).or_default().insert(v.name.clone());
                }
            }
        }
    }
    // Non-attachable CSI drivers (attachRequired=false) report actual state once
    // their consuming pod is running (the volume manager publishes directly).
    for (plugin, keys) in &desired {
        for key in keys {
            if running_keys.contains(key) {
                actual
                    .entry(plugin.clone())
                    .or_default()
                    .insert(key.clone());
            }
        }
    }
    for (plugin, keys) in &desired {
        snapshot
            .attachdetach_total_volumes
            .push(rk_metrics::AttachDetachVolumeCount {
                plugin_name: plugin.clone(),
                state: "desired_state_of_world",
                count: keys.len() as u64,
            });
    }
    for (plugin, keys) in &actual {
        snapshot
            .attachdetach_total_volumes
            .push(rk_metrics::AttachDetachVolumeCount {
                plugin_name: plugin.clone(),
                state: "actual_state_of_world",
                count: keys.len() as u64,
            });
    }
    snapshot
}
