//! CSI attach / detach controller (upstream
//! `pkg/controller/volume/attachdetach`, CSI attacher), keyed by node.
//!
//! * **Desired state** (rebuilt from live caches on every sync, so a restart
//!   loses nothing): for each non-terminal pod scheduled to the node, each
//!   claim that is **fully bound** (`status.phase == Bound`,
//!   `spec.volumeName` names the PV, and the PV's `claimRef` carries the
//!   claim's namespace, name and non-empty UID) → CSI source whose
//!   `CSIDriver.attachRequired` is not `false` needs `VolumeAttachment`
//!   `csi-<sha256(handle + driver + node)>` (`spec.attacher` = driver,
//!   `spec.source.persistentVolumeName`). A deleted node desires nothing.
//! * **Actual state**: the node's `VolumeAttachment` objects.
//! * **Identity**: every attachment's CSI `(driver, handle)` is resolved
//!   from (1) the in-process cache, (2) the node's `volumesInUse` /
//!   `volumesAttached` entries whose hash matches the attachment name,
//!   (3) the PV, (4) the inline spec. Sources (3) and (4) are only trusted
//!   when their driver is `spec.attacher` AND their `(driver, handle)`
//!   hashes to the attachment name on its node: a PV recreated under the
//!   same name with another handle never lends its handle to the old
//!   attachment. An attachment whose identity stays unknown is treated as
//!   **mounted**: it is never detached from a `Ready` node (only
//!   force-detached once the node is unhealthy for `max_wait_for_unmount`,
//!   out of service, or gone), and never reported in `volumesAttached`.
//! * **Attach**: create missing attachments, never exceeding the node's
//!   `CSINode` driver `allocatable.count` (counting existing attachments of
//!   that driver). A single-node volume (`ReadWriteOnce` /
//!   `ReadWriteOncePod`) is coordinated globally by `(driver, handle)`: it
//!   is never attached to a node while ANY attachment (pending, attached
//!   or deleting) of it exists on another node, or another node still
//!   lists it in `volumesInUse` / `volumesAttached`. A worker's handle
//!   reservation is pinned while its `VolumeAttachment` create is in
//!   flight: another node's worker never steals it on a `404` until the
//!   owner's create returned.
//! * **Detach**: an attachment no pod needs any more is detached only once
//!   the kubelet stopped reporting the volume in `Node.status.volumesInUse`
//!   (confirmed by a live quorum read of the node, never a stale cache),
//!   unless the node carries the `node.kubernetes.io/out-of-service` taint
//!   (immediate force detach) or is not `Ready` and the detach has been
//!   pending for `max_wait_for_unmount` (6 minutes). A detach (1) removes
//!   the volume from `Node.status.volumesAttached` (a
//!   `resourceVersion`-preconditioned status write that must succeed), (2)
//!   re-reads the node and aborts if the kubelet started using the volume
//!   meanwhile, (3) deletes the exact attachment (`preconditions.uid`).
//! * **Report**: `Node.status.volumesAttached` lists the attachments whose
//!   `status.attached` is true and that are neither deleting (observed
//!   `deletionTimestamp`, OR an exact `(name, uid)` this process issued the
//!   DELETE for — remembered until the informer shows it gone or replaced,
//!   so a lagging cache never re-advertises it when a new pod wants the
//!   volume again) nor being detached (`kubernetes.io/csi/<driver>^<handle>`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::{AttachedVolume, Node, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_meta::{DeleteOptions, Preconditions, write_json_string};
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
use crate::util::{ControllerContext, client_err, is_already_exists, is_conflict, is_not_found};

/// Upstream `maxWaitForUnmountDuration`.
pub const DEFAULT_MAX_WAIT_FOR_UNMOUNT: Duration =
    Duration::from_secs(rk_volume_binding::MAX_WAIT_FOR_UNMOUNT_SECS);

/// Re-check interval while a single-node volume is still attached (or
/// attaching / detaching) elsewhere.
pub const ATTACH_ELSEWHERE_RETRY: Duration = Duration::from_secs(1);

/// CSI identity of a volume.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct VolumeId {
    driver: String,
    handle: String,
}

impl VolumeId {
    fn new(driver: &str, handle: &str) -> Self {
        Self {
            driver: driver.to_owned(),
            handle: handle.to_owned(),
        }
    }

    /// `kubernetes.io/csi/<driver>^<handle>`.
    fn unique(&self) -> String {
        csi_unique_volume_name(&self.driver, &self.handle)
    }

    /// The deterministic attachment name of this volume on `node`.
    fn attachment_on(&self, node: &str) -> String {
        volume_attachment_name(&self.handle, &self.driver, node)
    }

    /// Parses `kubernetes.io/csi/<driver>^<handle>`.
    fn parse(unique: &str) -> Option<Self> {
        let rest = unique.strip_prefix("kubernetes.io/csi/")?;
        let (driver, handle) = rest.split_once('^')?;
        Some(Self::new(driver, handle))
    }
}

/// One desired attachment.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Desired {
    pv: String,
    id: VolumeId,
    /// `ReadWriteOnce` / `ReadWriteOncePod` (no multi-node mode).
    single_node: bool,
}

/// Detach verdict for one stale attachment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Detach {
    /// Detach now; `force`: skip the "kubelet still mounts it" guard
    /// (out of service, unhealthy past the unmount timeout, node gone).
    Now { force: bool },
    /// Wait; `Some(d)`: re-check after `d` (force-detach deadline).
    Wait(Option<Duration>),
}

/// One single-node volume's handle reservation (see
/// [`AttachDetachController::attached_elsewhere`]).
#[derive(Clone, Debug, Eq, PartialEq)]
struct Reservation {
    node: String,
    attachment: String,
    /// The owner's `VolumeAttachment` create is in flight (not known to be
    /// committed or failed): the reservation must not be stolen.
    in_flight: bool,
}

type Reservations = Mutex<BTreeMap<VolumeId, Reservation>>;

/// Clears its reservation's `in_flight` flag on drop (create returned, or
/// the attaching future was cancelled mid-create).
struct InFlight<'a> {
    claims: &'a Reservations,
    id: VolumeId,
    node: String,
    attachment: String,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = claims.get_mut(&self.id) {
            if r.node == self.node && r.attachment == self.attachment {
                r.in_flight = false;
            }
        }
    }
}

/// Result of [`AttachDetachController::detach_stale`].
#[derive(Debug, Default)]
struct DetachPass {
    requeue: Option<Duration>,
    /// Attachments deleted (or being deleted) by this pass.
    detached: BTreeSet<String>,
    /// The latest live node read by this pass, if any (`Some(None)`: gone).
    live: Option<Option<Node>>,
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
    /// Attachment name → `(node, identity)`, recorded when this process
    /// creates it or verifies its identity against the name hash, so an
    /// attachment whose PV disappears keeps a known identity.
    ids: Mutex<BTreeMap<String, (String, VolumeId)>>,
    /// Single-node volume → reservation of the node this process attached
    /// it to (or is attaching it to): closes the window before the
    /// attachment reaches the informer cache, so two node workers never
    /// attach it twice.
    claims: Reservations,
    /// `(name, uid)` of the attachments this process issued a DELETE for,
    /// until the informer shows them gone or replaced: never re-reported
    /// in `volumesAttached` (the cache may still show them live).
    deleting: Mutex<BTreeSet<(String, String)>>,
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

/// `true` unless the PV allows multi-node access (`ReadOnlyMany` /
/// `ReadWriteMany`) without `ReadWriteOncePod`.
fn single_node_volume(pv: &PersistentVolume) -> bool {
    let has = |m: &str| pv.spec.access_modes.iter().any(|x| x == m);
    has("ReadWriteOncePod") || !(has("ReadOnlyMany") || has("ReadWriteMany"))
}

/// `pvc` and `pv` are bound to each other: claim phase `Bound`,
/// `spec.volumeName == pv`, and `pv.spec.claimRef` matches the claim's
/// namespace, name and (non-empty) UID.
fn fully_bound(pvc: &PersistentVolumeClaim, pv: &PersistentVolume) -> bool {
    pvc.status.phase == "Bound"
        && !pvc.metadata.uid.is_empty()
        && pvc.spec.volume_name == pv.metadata.name
        && pv.spec.claim_ref.as_deref().is_some_and(|r| {
            r.namespace == pvc.metadata.namespace
                && r.name == pvc.metadata.name
                && r.uid == pvc.metadata.uid
        })
}

/// Whether `node` lists `unique` in `volumesInUse` or `volumesAttached`.
fn node_lists(node: &Node, unique: &str) -> bool {
    node.status.volumes_in_use.iter().any(|u| u == unique)
        || node
            .status
            .volumes_attached
            .iter()
            .any(|v| v.name == unique)
}

/// Merge patch replacing `status.volumesAttached`; with `rv`, the write is
/// preconditioned on the node's `resourceVersion`.
fn volumes_attached_patch(rv: Option<&str>, entries: &[AttachedVolume]) -> Vec<u8> {
    let mut out = b"{".to_vec();
    if let Some(rv) = rv {
        out.extend_from_slice(br#""metadata":{"resourceVersion":"#);
        write_json_string(rv, &mut out);
        out.extend_from_slice(b"},");
    }
    out.extend_from_slice(br#""status":{"volumesAttached":["#);
    for (i, v) in entries.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"name":"#);
        write_json_string(&v.name, &mut out);
        out.extend_from_slice(br#","devicePath":"#);
        write_json_string(&v.device_path, &mut out);
        out.push(b'}');
    }
    out.extend_from_slice(b"]}}");
    out
}

fn merge_requeue(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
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
            ids: Mutex::new(BTreeMap::new()),
            claims: Mutex::new(BTreeMap::new()),
            deleting: Mutex::new(BTreeSet::new()),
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
        let (pods2, pods3, pvs3) = (self.pods.clone(), self.pods.clone(), self.pvs.clone());
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(&inf.nodes, |ev: &InformerEvent<NodeObj>| {
            node_key(&ev.object().metadata.name)
        });
        ctrl.watch_informer(&inf.pods, |ev: &InformerEvent<PodObj>| {
            node_key(&ev.object().spec.node_name)
        });
        // An attachment change re-syncs its node AND every node whose pods
        // use the same volume (a deleted attachment unblocks a
        // single-node volume waiting elsewhere).
        ctrl.watch_informer_many(&inf.attachments, move |ev: &InformerEvent<VaObj>| {
            let va = ev.object();
            let mut out: Vec<ObjectKey> = node_key(&va.spec.node_name).into_iter().collect();
            let claim = va
                .spec
                .source
                .persistent_volume_name
                .as_deref()
                .and_then(|n| pvs3.get_cluster(n))
                .and_then(|pv| pv.spec.claim_ref.as_deref().cloned());
            if let Some(r) = claim {
                for k in nodes_using_claim(&pods3, &r.namespace, &r.name) {
                    if !out.contains(&k) {
                        out.push(k);
                    }
                }
            }
            out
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
            // Only a claim bound in BOTH directions (and `Bound`) is ever
            // attached: a half-bound or stolen PV never reaches a node.
            if !fully_bound(&pvc, &pv) {
                continue;
            }
            let Some((driver, handle)) = csi_of(&pv) else {
                continue;
            };
            let d = self.drivers.get_cluster(driver);
            if !attach_required(d.as_deref().map(|d| &d.0)) {
                continue;
            }
            let id = VolumeId::new(driver, handle);
            out.insert(
                id.attachment_on(node),
                Desired {
                    pv: pv.metadata.name.clone(),
                    single_node: single_node_volume(&pv),
                    id,
                },
            );
        }
    }

    /// CSI identity of `va`, or `None` when it cannot be established.
    fn identity(&self, va: &VolumeAttachment, node: Option<&Node>) -> Option<VolumeId> {
        let name = &va.metadata.name;
        let mut ids = self.ids.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((n, id)) = ids.get(name) {
            if *n == va.spec.node_name && id.driver == va.spec.attacher {
                return Some(id.clone());
            }
        }
        let id = self.resolve_identity(va, node)?;
        ids.insert(name.clone(), (va.spec.node_name.clone(), id.clone()));
        Some(id)
    }

    /// The identity of `va`, always verified against the name hash: an
    /// identity whose driver is not `spec.attacher` or whose
    /// `(driver, handle)` does not hash to `va`'s name on its node (e.g. a
    /// PV recreated with another handle) is never returned.
    fn resolve_identity(&self, va: &VolumeAttachment, node: Option<&Node>) -> Option<VolumeId> {
        let attacher = &va.spec.attacher;
        let hashed = |id: &VolumeId| id.attachment_on(&va.spec.node_name) == va.metadata.name;
        // The node's own reports: an entry hashing to this attachment name
        // IS this attachment's volume (even when its PV is gone).
        if let Some(n) = node {
            let reported = n
                .status
                .volumes_in_use
                .iter()
                .chain(n.status.volumes_attached.iter().map(|v| &v.name));
            for u in reported {
                if let Some(id) = VolumeId::parse(u) {
                    if id.driver == *attacher && hashed(&id) {
                        return Some(id);
                    }
                }
            }
        }
        let src = &va.spec.source;
        let from_pv = src
            .persistent_volume_name
            .as_deref()
            .and_then(|pv| self.pvs.get_cluster(pv))
            .and_then(|pv| csi_of(&pv).map(|(d, h)| VolumeId::new(d, h)));
        let from_inline = src
            .inline_volume_spec
            .as_deref()
            .and_then(|s| s.persistent_volume_source.csi.as_deref())
            .map(|c| VolumeId::new(&c.driver, &c.volume_handle));
        [from_pv, from_inline]
            .into_iter()
            .flatten()
            .find(|id| id.driver == *attacher && hashed(id))
    }

    fn may_detach(
        &self,
        node: Option<&Node>,
        va: &VolumeAttachment,
        now: RuntimeInstant,
    ) -> Detach {
        let Some(node) = node else {
            return Detach::Now { force: true };
        };
        if out_of_service(node) {
            return Detach::Now { force: true };
        }
        // An attachment whose volume identity is unknown is treated as
        // mounted: never detach a disk we cannot prove is unused.
        let in_use = self
            .identity(va, Some(node))
            .is_none_or(|id| node.status.volumes_in_use.contains(&id.unique()));
        if !in_use {
            return Detach::Now { force: false };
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
            Detach::Now { force: true }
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
        self.prune_deleting();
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
        let pass = Box::pin(self.detach_stale(
            node_name,
            node.as_deref().map(|n| &n.0),
            &actual,
            &desired,
        ))
        .await?;
        let mut requeue = pass.requeue;
        if node.is_some() && Box::pin(self.attach_missing(node_name, &actual, &desired)).await? {
            requeue = merge_requeue(requeue, Some(ATTACH_ELSEWHERE_RETRY));
        }
        // Report from the freshest node view (the live read when the
        // detach pass made one).
        let latest = match pass.live {
            Some(live) => live,
            None => node.as_deref().map(|n| n.0.clone()),
        };
        if let Some(n) = &latest {
            Box::pin(self.report_attached(n, &actual, &pass.detached)).await?;
        }
        self.prune_ids(node_name, &actual, &desired);
        Ok(requeue.map_or(ReconcileAction::Done, ReconcileAction::RequeueAfter))
    }

    /// Forgets issued DELETEs whose attachment the informer shows gone or
    /// replaced by another incarnation (a different UID).
    fn prune_deleting(&self) {
        self.deleting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(name, uid)| {
                self.attachments
                    .get_cluster(name)
                    .is_some_and(|va| va.metadata.uid == *uid)
            });
    }

    /// `true` while this process's DELETE of exactly `va` is pending.
    fn is_deleting(&self, va: &VolumeAttachment) -> bool {
        self.deleting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(va.metadata.name.clone(), va.metadata.uid.clone()))
    }

    /// Drops cached identities of `node`'s attachments that no longer
    /// exist and are not wanted.
    fn prune_ids(&self, node: &str, actual: &[Arc<VaObj>], desired: &BTreeMap<String, Desired>) {
        self.ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|name, (n, _)| {
                n != node
                    || desired.contains_key(name)
                    || actual.iter().any(|va| va.metadata.name == *name)
            });
    }

    /// Detaches the attachments nothing needs once safe. A detach the
    /// cache allows is confirmed against a live quorum `GET` of the node
    /// first: the pod deletion may be observed before the kubelet's
    /// `volumesInUse` update reaches the node cache, and a mounted volume
    /// must never be detached on a stale read.
    async fn detach_stale(
        &self,
        node_name: &str,
        node: Option<&Node>,
        actual: &[Arc<VaObj>],
        desired: &BTreeMap<String, Desired>,
    ) -> Result<DetachPass, ControllerError> {
        let now = self.ctx.clock.now_monotonic();
        let mut pass = DetachPass::default();
        for va in actual {
            let name = &va.metadata.name;
            if desired.contains_key(name) {
                self.forget_wanted(name);
                continue;
            }
            if va.metadata.deletion_timestamp.is_some() || self.is_deleting(va) {
                continue;
            }
            let mut verdict = self.may_detach(node, va, now);
            if matches!(verdict, Detach::Now { .. }) {
                if pass.live.is_none() {
                    pass.live = Some(self.live_node(node_name).await?);
                }
                verdict = self.may_detach(pass.live.as_ref().and_then(Option::as_ref), va, now);
            }
            match verdict {
                Detach::Wait(d) => pass.requeue = merge_requeue(pass.requeue, d),
                Detach::Now { force } => {
                    if Box::pin(self.detach(node_name, &mut pass.live, va, force)).await? {
                        pass.detached.insert(name.clone());
                    }
                }
            }
        }
        Ok(pass)
    }

    /// One detach: withdraw from `volumesAttached` (must succeed), re-read
    /// the node and abort if the kubelet uses the volume (unless `force`),
    /// then delete the exact attachment. Returns `false` when aborted.
    async fn detach(
        &self,
        node_name: &str,
        live: &mut Option<Option<Node>>,
        va: &VolumeAttachment,
        force: bool,
    ) -> Result<bool, ControllerError> {
        let current = live.as_ref().and_then(Option::as_ref);
        if let (Some(n), Some(id)) = (current, self.identity(va, current)) {
            let unique = id.unique();
            if n.status.volumes_attached.iter().any(|v| v.name == unique) {
                let keep: Vec<AttachedVolume> = n
                    .status
                    .volumes_attached
                    .iter()
                    .filter(|v| v.name != unique)
                    .cloned()
                    .collect();
                // The kubelet only mounts a volume listed here: withdraw it
                // first, preconditioned on the node version we checked.
                Box::pin(self.write_volumes_attached(n, Some(&n.metadata.resource_version), &keep))
                    .await?;
                *live = Some(self.live_node(node_name).await?);
            }
            let fresh = live.as_ref().and_then(Option::as_ref);
            if !force && fresh.is_some_and(|n| n.status.volumes_in_use.contains(&unique)) {
                // A mount started before the withdrawal landed: keep it
                // (the report re-lists it; a `volumesInUse` change
                // re-triggers the sync).
                return Ok(false);
            }
        }
        Box::pin(self.delete_attachment(va)).await?;
        Ok(true)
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

    /// Deletes exactly `va` (UID precondition): a same-name replacement is
    /// never deleted on the strength of its predecessor's checks.
    async fn delete_attachment(&self, va: &VolumeAttachment) -> Result<(), ControllerError> {
        let name = &va.metadata.name;
        let opts = DeleteOptions {
            preconditions: (!va.metadata.uid.is_empty()).then(|| {
                Box::new(Preconditions {
                    uid: Some(va.metadata.uid.clone()),
                    resource_version: None,
                })
            }),
            ..DeleteOptions::default()
        };
        let res = self
            .ctx
            .sink
            .delete_typed::<VaObj>(&self.ctx.request, NamespaceScope::cluster(), name, &opts)
            .await;
        match res {
            Ok(_) => {
                // Held by a finalizer (external attacher), the attachment
                // may stay visible -- without `deletionTimestamp` -- in the
                // cache for a while: never re-advertise it meanwhile.
                self.deleting
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert((name.clone(), va.metadata.uid.clone()));
            }
            Err(e) if is_not_found(&e) || is_conflict(&e) => {}
            Err(e) => return Err(e),
        }
        self.forget_wanted(name);
        let id = self
            .ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
            .map(|(_, id)| id);
        if let Some(id) = id {
            self.release_claim(&id, &va.spec.node_name, name);
        }
        Ok(())
    }

    fn release_claim(&self, id: &VolumeId, node: &str, name: &str) {
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        if claims
            .get(id)
            .is_some_and(|r| r.node == node && r.attachment == name)
        {
            claims.remove(id);
        }
    }

    /// Reserves `id` for `node` with its create in flight.
    fn reserve(
        claims: &mut BTreeMap<VolumeId, Reservation>,
        id: &VolumeId,
        node: &str,
        name: &str,
    ) {
        claims.insert(
            id.clone(),
            Reservation {
                node: node.to_owned(),
                attachment: name.to_owned(),
                in_flight: true,
            },
        );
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

    /// Whether single-node volume `d` is attached, attaching, detaching or
    /// still in use on a node other than `node` (cache, node reports and
    /// this process's in-flight attaches). Otherwise reserves it for `node`
    /// with the create **in flight**: the caller must hold an [`InFlight`]
    /// guard over its create. Another node's reservation is only taken
    /// over when its owner's create is NOT in flight and the server says
    /// the owner's attachment does not exist (`404`).
    async fn attached_elsewhere(
        &self,
        node: &str,
        name: &str,
        d: &Desired,
    ) -> Result<bool, ControllerError> {
        let unique = d.id.unique();
        let elsewhere = self.attachments.list_all().into_iter().any(|va| {
            va.spec.node_name != node
                && va.spec.attacher == d.id.driver
                && (va.spec.source.persistent_volume_name.as_deref() == Some(d.pv.as_str())
                    || va.metadata.name == d.id.attachment_on(&va.spec.node_name)
                    || self.identity(&va, None).as_ref() == Some(&d.id))
        });
        if elsewhere
            || self
                .nodes
                .list_all()
                .iter()
                .any(|n| n.metadata.name != node && node_lists(n, &unique))
        {
            return Ok(true);
        }
        let held = {
            let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
            match claims.get(&d.id) {
                // The owner's create may commit any moment: never race it.
                Some(r) if r.node != node && r.in_flight => return Ok(true),
                Some(r) if r.node != node => Some((r.node.clone(), r.attachment.clone())),
                _ => {
                    Self::reserve(&mut claims, &d.id, node, name);
                    None
                }
            }
        };
        let Some((other, other_va)) = held else {
            return Ok(false);
        };
        // Another worker attached it, but the attachment is not cached:
        // ask the server whether it still exists.
        match self
            .ctx
            .client
            .get_typed::<VaObj>(
                &self.ctx.request,
                NamespaceScope::cluster(),
                &other_va,
                &GetOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if e.is_not_found() => {
                let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
                // Only an idle (not in-flight) reservation that is still
                // the one the `404` was about may be taken over.
                let stale = match claims.get(&d.id) {
                    None => true,
                    Some(r) => r.node == other && r.attachment == other_va && !r.in_flight,
                };
                if stale {
                    Self::reserve(&mut claims, &d.id, node, name);
                    Ok(false)
                } else {
                    Ok(true)
                }
            }
            Err(e) => Err(client_err(e)),
        }
    }

    /// Creates the missing attachments; returns `true` when a single-node
    /// volume waits for its attachment elsewhere to go away.
    async fn attach_missing(
        &self,
        node: &str,
        actual: &[Arc<VaObj>],
        desired: &BTreeMap<String, Desired>,
    ) -> Result<bool, ControllerError> {
        let mut blocked = false;
        let mut per_driver: BTreeMap<&str, usize> = BTreeMap::new();
        for va in actual {
            *per_driver.entry(va.spec.attacher.as_str()).or_default() += 1;
        }
        for (name, d) in desired {
            if actual.iter().any(|va| va.metadata.name == *name) {
                continue;
            }
            let used = per_driver.get(d.id.driver.as_str()).copied().unwrap_or(0);
            if self
                .attach_limit(node, &d.id.driver)
                .is_some_and(|limit| used >= limit)
            {
                // CSINode limit reached: an attachment deletion re-syncs.
                continue;
            }
            if d.single_node && Box::pin(self.attached_elsewhere(node, name, d)).await? {
                blocked = true;
                continue;
            }
            // Pins the reservation while the create is in flight; dropped
            // (even on cancellation) once the create returned.
            let _in_flight = d.single_node.then(|| InFlight {
                claims: &self.claims,
                id: d.id.clone(),
                node: node.to_owned(),
                attachment: name.clone(),
            });
            self.ids
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(name.clone(), (node.to_owned(), d.id.clone()));
            let va = VolumeAttachment {
                metadata: rk_api_meta::ObjectMeta {
                    name: name.clone(),
                    ..Default::default()
                },
                spec: VolumeAttachmentSpec {
                    attacher: d.id.driver.clone(),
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
                Err(e) => {
                    self.release_claim(&d.id, node, name);
                    return Err(e);
                }
            }
            *per_driver.entry(d.id.driver.as_str()).or_default() += 1;
        }
        Ok(blocked)
    }

    /// Writes `Node.status.volumesAttached`.
    async fn write_volumes_attached(
        &self,
        node: &Node,
        rv: Option<&str>,
        entries: &[AttachedVolume],
    ) -> Result<(), ControllerError> {
        let patch = PatchBody::merge_patch(volumes_attached_patch(rv, entries));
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
            Err(e) if is_not_found(&e) && rv.is_none() => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Patches `Node.status.volumesAttached` when it differs. Deleting
    /// attachments and the ones this pass detached are never (re-)listed.
    async fn report_attached(
        &self,
        node: &Node,
        actual: &[Arc<VaObj>],
        detached: &BTreeSet<String>,
    ) -> Result<(), ControllerError> {
        let mut names: Vec<String> = actual
            .iter()
            .filter(|va| {
                va.status.attached
                    && va.metadata.deletion_timestamp.is_none()
                    && !detached.contains(&va.metadata.name)
                    && !self.is_deleting(va)
            })
            .filter_map(|va| self.identity(va, Some(node)).map(|id| id.unique()))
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
        let entries: Vec<AttachedVolume> = names
            .into_iter()
            .map(|name| {
                let device_path = node
                    .status
                    .volumes_attached
                    .iter()
                    .find(|v| v.name == name)
                    .map(|v| v.device_path.clone())
                    .unwrap_or_default();
                AttachedVolume { name, device_path }
            })
            .collect();
        Box::pin(self.write_volumes_attached(node, None, &entries)).await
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
