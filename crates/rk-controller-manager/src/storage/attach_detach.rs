//! CSI attach / detach controller (upstream
//! `pkg/controller/volume/attachdetach`, CSI attacher), keyed by node.
//!
//! * **Desired state** (rebuilt from live caches on every sync, so a restart
//!   loses nothing): for each non-terminal pod scheduled to the node, each
//!   claim → bound PV → CSI source whose `CSIDriver.attachRequired` is not
//!   `false` needs `VolumeAttachment`
//!   `csi-<sha256(handle + driver + node)>` (`spec.attacher` = driver,
//!   `spec.source.persistentVolumeName`). A deleted node desires nothing.
//! * **Actual state**: the node's `VolumeAttachment` objects.
//! * **Attach**: create missing attachments, never exceeding the node's
//!   `CSINode` driver `allocatable.count` (counting existing attachments of
//!   that driver).
//! * **Detach**: delete an attachment no pod needs any more — but only once
//!   the kubelet stopped reporting the volume in `Node.status.volumesInUse`
//!   (confirmed by a live quorum read of the node, never a stale cache),
//!   unless the node carries the `node.kubernetes.io/out-of-service` taint
//!   (immediate force detach) or is not `Ready` and the detach has been
//!   pending for `max_wait_for_unmount` (6 minutes). A healthy node that
//!   still mounts the volume is never force-detached.
//! * **Report**: `Node.status.volumesAttached` lists the attachments whose
//!   `status.attached` is true (`kubernetes.io/csi/<driver>^<handle>`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::{Node, PersistentVolume, Pod};
use rk_api_meta::{DeleteOptions, write_json_string};
use rk_api_storage::{VolumeAttachment, VolumeAttachmentSource, VolumeAttachmentSpec};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, PatchBody, PatchOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    RuntimeInstant, WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{
    TAINT_OUT_OF_SERVICE, attach_required, claim_is_for_pod, csi_unique_volume_name,
    pod_claim_names, pod_is_terminal, pod_references_claim, volume_attachment_name,
};

use super::{CsiNodeObj, DriverObj, NodeObj, PodObj, PvObj, PvcObj, VaObj};
use crate::resource::Kube;
use crate::util::{ControllerContext, client_err, is_already_exists, is_not_found};

/// Upstream `maxWaitForUnmountDuration`.
pub const DEFAULT_MAX_WAIT_FOR_UNMOUNT: Duration =
    Duration::from_secs(rk_volume_binding::MAX_WAIT_FOR_UNMOUNT_SECS);

/// One desired attachment.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Desired {
    pv: String,
    driver: String,
}

/// Detach verdict for one stale attachment.
enum Detach {
    Now,
    /// Wait; `Some(d)`: re-check after `d` (force-detach deadline).
    Wait(Option<Duration>),
}

/// Shared informers the controller reads.
#[derive(Clone, Debug)]
pub struct AttachDetachInformers {
    /// Nodes.
    pub nodes: SharedIndexInformer<NodeObj>,
    /// Pods.
    pub pods: SharedIndexInformer<PodObj>,
    /// Claims.
    pub pvcs: SharedIndexInformer<PvcObj>,
    /// Volumes.
    pub pvs: SharedIndexInformer<PvObj>,
    /// CSI drivers.
    pub drivers: SharedIndexInformer<DriverObj>,
    /// CSI nodes.
    pub csi_nodes: SharedIndexInformer<CsiNodeObj>,
    /// Volume attachments.
    pub attachments: SharedIndexInformer<VaObj>,
}

/// The attach / detach controller.
pub struct AttachDetachController<C, S> {
    ctx: ControllerContext<C, S>,
    nodes: Lister<NodeObj>,
    pods: Lister<PodObj>,
    pvcs: Lister<PvcObj>,
    pvs: Lister<PvObj>,
    drivers: Lister<DriverObj>,
    csi_nodes: Lister<CsiNodeObj>,
    attachments: Lister<VaObj>,
    /// Attachment name → when its detach was first wanted while the
    /// volume was still in use.
    detach_wanted: Mutex<BTreeMap<String, RuntimeInstant>>,
    max_wait: Duration,
}

impl<C, S> core::fmt::Debug for AttachDetachController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttachDetachController")
            .field("max_wait", &self.max_wait)
            .finish_non_exhaustive()
    }
}

fn node_key(name: &str) -> Option<ObjectKey> {
    (!name.is_empty()).then(|| ObjectKey::cluster(name))
}

fn node_ready(node: &Node) -> bool {
    node.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

fn out_of_service(node: &Node) -> bool {
    node.spec
        .taints
        .iter()
        .any(|t| t.key == TAINT_OUT_OF_SERVICE)
}

/// CSI `(driver, handle)` of a PV.
fn csi_of(pv: &PersistentVolume) -> Option<(&str, &str)> {
    pv.spec
        .persistent_volume_source
        .csi
        .as_deref()
        .map(|c| (c.driver.as_str(), c.volume_handle.as_str()))
}

/// Merge patch replacing `status.volumesAttached`.
fn volumes_attached_patch(names: &[String]) -> Vec<u8> {
    let mut out = br#"{"status":{"volumesAttached":["#.to_vec();
    for (i, n) in names.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"name":"#);
        write_json_string(n, &mut out);
        out.extend_from_slice(br#","devicePath":""}"#);
    }
    out.extend_from_slice(b"]}}");
    out
}

impl<C, S> AttachDetachController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller over the shared caches.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, inf: &AttachDetachInformers) -> Self {
        Self {
            ctx,
            nodes: inf.nodes.lister(),
            pods: inf.pods.lister(),
            pvcs: inf.pvcs.lister(),
            pvs: inf.pvs.lister(),
            drivers: inf.drivers.lister(),
            csi_nodes: inf.csi_nodes.lister(),
            attachments: inf.attachments.lister(),
            detach_wanted: Mutex::new(BTreeMap::new()),
            max_wait: DEFAULT_MAX_WAIT_FOR_UNMOUNT,
        }
    }

    /// Overrides the unhealthy-node force-detach timeout.
    #[must_use]
    pub fn with_max_wait_for_unmount(mut self, d: Duration) -> Self {
        self.max_wait = d;
        self
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &AttachDetachInformers,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let (pods, nodes) = (self.pods.clone(), self.nodes.clone());
        let pods2 = self.pods.clone();
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(&inf.nodes, |ev: &InformerEvent<NodeObj>| {
            node_key(&ev.object().metadata.name)
        });
        ctrl.watch_informer(&inf.pods, |ev: &InformerEvent<PodObj>| {
            node_key(&ev.object().spec.node_name)
        });
        ctrl.watch_informer(&inf.attachments, |ev: &InformerEvent<VaObj>| {
            node_key(&ev.object().spec.node_name)
        });
        ctrl.watch_informer(&inf.csi_nodes, |ev: &InformerEvent<CsiNodeObj>| {
            node_key(&ev.object().metadata.name)
        });
        ctrl.watch_informer_many(&inf.pvcs, move |ev: &InformerEvent<PvcObj>| {
            let m = &ev.object().metadata;
            nodes_using_claim(&pods, &m.namespace, &m.name)
        });
        ctrl.watch_informer_many(&inf.pvs, move |ev: &InformerEvent<PvObj>| {
            ev.object()
                .spec
                .claim_ref
                .as_deref()
                .map(|r| nodes_using_claim(&pods2, &r.namespace, &r.name))
                .unwrap_or_default()
        });
        ctrl.watch_informer_many(&inf.drivers, move |_ev: &InformerEvent<DriverObj>| {
            nodes
                .list_all()
                .iter()
                .map(|n| ObjectKey::cluster(&n.metadata.name))
                .collect::<Vec<_>>()
        });
        Ok(ctrl)
    }

    /// Attachments the pods scheduled to `node` need.
    fn desired(&self, node: &str) -> BTreeMap<String, Desired> {
        let mut out = BTreeMap::new();
        for pod in self.pods.list_all() {
            if pod.spec.node_name != node || pod_is_terminal(&pod) {
                continue;
            }
            self.pod_attachments(&pod, node, &mut out);
        }
        out
    }

    fn pod_attachments(&self, pod: &Pod, node: &str, out: &mut BTreeMap<String, Desired>) {
        let ns = &pod.metadata.namespace;
        for c in pod_claim_names(pod) {
            let Some(pvc) = self.pvcs.get(ns, &c.claim) else {
                continue;
            };
            if (c.ephemeral && !claim_is_for_pod(pod, &pvc)) || pvc.spec.volume_name.is_empty() {
                continue;
            }
            let Some(pv) = self.pvs.get_cluster(&pvc.spec.volume_name) else {
                continue;
            };
            let Some((driver, handle)) = csi_of(&pv) else {
                continue;
            };
            let d = self.drivers.get_cluster(driver);
            if !attach_required(d.as_deref().map(|d| &d.0)) {
                continue;
            }
            out.insert(
                volume_attachment_name(handle, driver, node),
                Desired {
                    pv: pv.metadata.name.clone(),
                    driver: driver.to_owned(),
                },
            );
        }
    }

    /// `kubernetes.io/csi/<driver>^<handle>` of an attachment.
    fn unique_name(&self, va: &VolumeAttachment) -> Option<String> {
        let src = &va.spec.source;
        let handle = match (&src.persistent_volume_name, &src.inline_volume_spec) {
            (Some(pv), _) => {
                let pv = self.pvs.get_cluster(pv)?;
                csi_of(&pv)?.1.to_owned()
            }
            (None, Some(spec)) => spec
                .persistent_volume_source
                .csi
                .as_deref()?
                .volume_handle
                .clone(),
            (None, None) => return None,
        };
        Some(csi_unique_volume_name(&va.spec.attacher, &handle))
    }

    fn may_detach(
        &self,
        node: Option<&Node>,
        va: &VolumeAttachment,
        now: RuntimeInstant,
    ) -> Detach {
        let Some(node) = node else {
            return Detach::Now;
        };
        let in_use = self
            .unique_name(va)
            .is_some_and(|u| node.status.volumes_in_use.contains(&u));
        if !in_use || out_of_service(node) {
            return Detach::Now;
        }
        let mut wanted = self
            .detach_wanted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let since = *wanted.entry(va.metadata.name.clone()).or_insert(now);
        drop(wanted);
        if node_ready(node) {
            // Never force-detach from a healthy node; a `volumesInUse`
            // change re-triggers the sync.
            return Detach::Wait(None);
        }
        let waited = now.saturating_duration_since(since);
        if waited >= self.max_wait {
            Detach::Now
        } else {
            Detach::Wait(Some(self.max_wait.saturating_sub(waited)))
        }
    }

    fn forget_wanted(&self, name: &str) {
        self.detach_wanted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    async fn sync(&self, node_name: &str) -> Result<ReconcileAction, ControllerError> {
        let node = self.nodes.get_cluster(node_name);
        let desired = if node.is_some() {
            self.desired(node_name)
        } else {
            BTreeMap::new()
        };
        let actual: Vec<Arc<VaObj>> = self
            .attachments
            .list_all()
            .into_iter()
            .filter(|va| va.spec.node_name == node_name)
            .collect();
        let detach_requeue = Box::pin(self.detach_stale(
            node_name,
            node.as_deref().map(|n| &n.0),
            &actual,
            &desired,
        ))
        .await?;
        if node.is_some() {
            Box::pin(self.attach_missing(node_name, &actual, &desired)).await?;
        }
        if let Some(n) = &node {
            Box::pin(self.report_attached(n, &actual)).await?;
        }
        Ok(detach_requeue.map_or(ReconcileAction::Done, ReconcileAction::RequeueAfter))
    }

    /// Deletes attachments nothing needs once safe; returns the earliest
    /// force-detach re-check. A detach the cache allows is confirmed
    /// against a live quorum `GET` of the node first: the pod deletion may
    /// be observed before the kubelet's `volumesInUse` update reaches the
    /// node cache, and a mounted volume must never be detached on a stale
    /// read.
    async fn detach_stale(
        &self,
        node_name: &str,
        node: Option<&Node>,
        actual: &[Arc<VaObj>],
        desired: &BTreeMap<String, Desired>,
    ) -> Result<Option<Duration>, ControllerError> {
        let now = self.ctx.clock.now_monotonic();
        let mut requeue: Option<Duration> = None;
        let mut live: Option<Option<Node>> = None;
        for va in actual {
            let name = &va.metadata.name;
            if desired.contains_key(name) {
                self.forget_wanted(name);
                continue;
            }
            if va.metadata.deletion_timestamp.is_some() {
                continue;
            }
            let mut verdict = self.may_detach(node, va, now);
            if matches!(verdict, Detach::Now) {
                if live.is_none() {
                    live = Some(self.live_node(node_name).await?);
                }
                verdict = self.may_detach(live.as_ref().and_then(Option::as_ref), va, now);
            }
            match verdict {
                Detach::Wait(d) => {
                    requeue = match (requeue, d) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                }
                Detach::Now => self.delete_attachment(name).await?,
            }
        }
        Ok(requeue)
    }

    /// Quorum read of `name` (`None`: deleted).
    async fn live_node(&self, name: &str) -> Result<Option<Node>, ControllerError> {
        match self
            .ctx
            .client
            .get_typed::<NodeObj>(
                &self.ctx.request,
                NamespaceScope::cluster(),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(n) => Ok(Some(n.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(client_err(e)),
        }
    }

    async fn delete_attachment(&self, name: &str) -> Result<(), ControllerError> {
        let res = self
            .ctx
            .sink
            .delete_typed::<VaObj>(
                &self.ctx.request,
                NamespaceScope::cluster(),
                name,
                &DeleteOptions::default(),
            )
            .await;
        match res {
            Ok(_) => {}
            Err(e) if is_not_found(&e) => {}
            Err(e) => return Err(e),
        }
        self.forget_wanted(name);
        Ok(())
    }

    /// `allocatable.count` of `driver` on `node` (`None`: unlimited).
    fn attach_limit(&self, node: &str, driver: &str) -> Option<usize> {
        let csi = self.csi_nodes.get_cluster(node)?;
        let d = csi
            .spec
            .drivers
            .as_deref()?
            .iter()
            .find(|d| d.name == driver)?;
        let count = d.allocatable.as_deref()?.count?;
        Some(usize::try_from(count).unwrap_or(0))
    }

    async fn attach_missing(
        &self,
        node: &str,
        actual: &[Arc<VaObj>],
        desired: &BTreeMap<String, Desired>,
    ) -> Result<(), ControllerError> {
        let mut per_driver: BTreeMap<&str, usize> = BTreeMap::new();
        for va in actual {
            *per_driver.entry(va.spec.attacher.as_str()).or_default() += 1;
        }
        for (name, d) in desired {
            if actual.iter().any(|va| va.metadata.name == *name) {
                continue;
            }
            let used = per_driver.get(d.driver.as_str()).copied().unwrap_or(0);
            if self
                .attach_limit(node, &d.driver)
                .is_some_and(|limit| used >= limit)
            {
                // CSINode limit reached: an attachment deletion re-syncs.
                continue;
            }
            let va = VolumeAttachment {
                metadata: rk_api_meta::ObjectMeta {
                    name: name.clone(),
                    ..Default::default()
                },
                spec: VolumeAttachmentSpec {
                    attacher: d.driver.clone(),
                    source: VolumeAttachmentSource {
                        persistent_volume_name: Some(d.pv.clone()),
                        inline_volume_spec: None,
                    },
                    node_name: node.to_owned(),
                },
                ..Default::default()
            };
            match self
                .ctx
                .sink
                .create_typed(&self.ctx.request, &Kube::new(va), &CreateOptions::default())
                .await
            {
                Ok(_) => {}
                Err(e) if is_already_exists(&e) => {}
                Err(e) => return Err(e),
            }
            *per_driver.entry(d.driver.as_str()).or_default() += 1;
        }
        Ok(())
    }

    /// Patches `Node.status.volumesAttached` when it differs.
    async fn report_attached(
        &self,
        node: &Node,
        actual: &[Arc<VaObj>],
    ) -> Result<(), ControllerError> {
        let mut names: Vec<String> = actual
            .iter()
            .filter(|va| va.status.attached)
            .filter_map(|va| self.unique_name(va))
            .collect();
        names.sort_unstable();
        names.dedup();
        let mut current: Vec<&str> = node
            .status
            .volumes_attached
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        current.sort_unstable();
        if current.iter().copied().eq(names.iter().map(String::as_str)) {
            return Ok(());
        }
        let patch = PatchBody::merge_patch(volumes_attached_patch(&names));
        match self
            .ctx
            .sink
            .patch_status::<NodeObj>(
                &self.ctx.request,
                NamespaceScope::cluster(),
                &node.metadata.name,
                patch,
                &PatchOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Nodes of the pods referencing claim `ns/name`.
fn nodes_using_claim(pods: &Lister<PodObj>, ns: &str, name: &str) -> Vec<ObjectKey> {
    let mut out: Vec<ObjectKey> = pods
        .list_namespace(ns)
        .iter()
        .filter(|p| !p.spec.node_name.is_empty() && pod_references_claim(p, name))
        .map(|p| ObjectKey::cluster(&p.spec.node_name))
        .collect();
    out.dedup();
    out
}

impl<C, S> Reconciler<ObjectKey> for AttachDetachController<C, S>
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
