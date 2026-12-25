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
//! * **Ownership**: only an attachment named like the CSI attacher names
//!   its objects (`csi-` + 64 lowercase hex, `controller_owned`) is ever
//!   detached. Upstream detaches by recomputing that name from the
//!   volume's `(handle, driver, node)`, so a user-created or external
//!   `VolumeAttachment` (e.g. `surface-va` on a node that does not exist)
//!   is never deleted -- not even when its node is gone.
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
//!   owner's create returned. Every reservation AND every create attempt
//!   of the owner carries a fresh `attempt_gen`; a takeover on a `404`
//!   only succeeds when the reservation is still exactly the
//!   `(node, attachment, attempt_gen)` observed before the `GET` was
//!   issued (a stale `404` racing an owner's retry never steals it). A
//!   create that failed ambiguously (transport / timeout / `5xx` / decode
//!   error, or cancellation) KEEPS the reservation (idle) and marks it
//!   `had_ambiguous` for its whole lifetime: it may have committed, so
//!   another node only takes over after a live `404`. A definitive
//!   non-commit rejection (`400` / `403` / `404` / `405` / `422`) only
//!   releases a reservation that never had an ambiguous attempt. Detaching
//!   the owner's attachment never drops a reservation that is in flight or
//!   still fenced: another node waits out the fence and a live `404`. An
//!   attempt
//!   that ended WITHOUT a server answer (timeout / transport / `5xx` /
//!   cancellation: the server may still be processing the POST) also
//!   fences the reservation for `ambiguous_create_fence` (65 s, beyond the
//!   apiserver's 60 s `--request-timeout`): until then no takeover is
//!   attempted, not even on a live `404`, because the outstanding write
//!   may still commit after it.
//! * **Detach**: an attachment no pod needs any more is detached only once
//!   the kubelet stopped reporting the volume in `Node.status.volumesInUse`
//!   (confirmed by a live quorum read of the node, never a stale cache),
//!   unless the node carries the `node.kubernetes.io/out-of-service` taint
//!   (immediate force detach) or is not `Ready` and the detach has been
//!   pending for `max_wait_for_unmount` (6 minutes). A detach (1) removes
//!   the volume from `Node.status.volumesAttached` (a
//!   `resourceVersion`-preconditioned status write that must succeed), (2)
//!   re-reads the node and aborts if the kubelet started using the volume
//!   meanwhile, (3) records the exact `(name, uid)` as deleting, THEN
//!   deletes the exact attachment (`preconditions.uid`). The record is
//!   kept on success, `404`, `409` (UID precondition mismatch: the
//!   recorded incarnation is gone or replaced) and any ambiguous error (the
//!   DELETE may have committed); only a definitive non-delete (`400`,
//!   `403`, `405`, `422`) of a FIRST attempt rolls it back -- a retry never
//!   does, since an earlier ambiguous attempt may have committed.
//! * **Retry**: an attachment already recorded as deleting is re-checked
//!   against the live eligibility rules on every sync (wanted, node
//!   readiness, `volumesInUse`, force-detach timeout). Still eligible: the
//!   UID-preconditioned DELETE is re-issued. No longer eligible: no DELETE;
//!   a live `GET` decides -- the exact incarnation still there without
//!   `deletionTimestamp` proves the earlier DELETE did not commit (record
//!   dropped, the attachment is handled normally); a `404`, another UID or
//!   a `deletionTimestamp` keeps the record. A DELETE attempt that ended
//!   WITHOUT a server answer (timeout / transport / `5xx` / cancellation)
//!   fences its record for `ambiguous_create_fence`: until then the record
//!   is never resolved (no `GET`, the attachment stays unreported), since
//!   the outstanding DELETE may still commit against the same UID after a
//!   live read showed it alive.
//! * **Report**: `Node.status.volumesAttached` lists the attachments whose
//!   `status.attached` is true and that are neither deleting (observed
//!   `deletionTimestamp`, OR an exact `(name, uid)` this process issued the
//!   DELETE for — remembered until the informer shows it gone or replaced,
//!   so a lagging cache never re-advertises it when a new pod wants the
//!   volume again) nor being detached (`kubernetes.io/csi/<driver>^<handle>`).
//!   A deleting record is owned by its attachment's node and only pruned by
//!   that node's (serialized) sync, and the report is computed from a FRESH
//!   attachment snapshot taken after every attach / detach call of the
//!   sync: an older snapshot can never re-advertise a deleted attachment.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::{AttachedVolume, Node, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_meta::{DeleteOptions, Preconditions};
use rk_api_storage::{VolumeAttachment, VolumeAttachmentSource, VolumeAttachmentSpec};
use rk_client_api::{
    ClientErrorKind, CreateOptions, GetOptions, NamespaceScope, PatchBody, PatchOptions, RkClient,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    RuntimeClock, RuntimeInstant, WriteSink,
};
use rk_informer::{IndexDef, InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{
    TAINT_OUT_OF_SERVICE, attach_required, claim_is_for_pod, csi_unique_volume_name,
    pod_claim_names, pod_is_terminal, pod_references_claim, single_node_volume,
    volume_attachment_name,
};

use super::{CsiNodeObj, DriverObj, NodeObj, PodObj, PvObj, PvcObj, VaObj};
use crate::resource::Kube;
use crate::util::{
    ControllerContext, client_err, ensure_pod_node_name_index, is_already_exists, is_conflict,
    is_not_found,
};
use crate::workloads::nodelifecycle::POD_NODE_NAME_INDEX;

mod iscsi;
mod report;

use report::volumes_attached_patch;

/// Secondary index mapping `VolumeAttachment.spec.nodeName` -> `VolumeAttachment`s.
pub const VA_NODE_NAME_INDEX: &str = "rk-attachdetach-va-node-name";

/// Upstream `maxWaitForUnmountDuration`.
pub const DEFAULT_MAX_WAIT_FOR_UNMOUNT: Duration =
    Duration::from_secs(rk_volume_binding::MAX_WAIT_FOR_UNMOUNT_SECS);

/// Re-check interval while a single-node volume is still attached (or
/// attaching / detaching) elsewhere.
pub const ATTACH_ELSEWHERE_RETRY: Duration = Duration::from_secs(1);

/// How long a reservation whose create ended without a server answer
/// (timeout / transport / `5xx` / cancellation) refuses any takeover: longer
/// than the apiserver's default 60 s `--request-timeout`, so a POST still
/// being processed can no longer commit once it elapsed.
pub const DEFAULT_AMBIGUOUS_CREATE_FENCE: Duration = Duration::from_secs(65);

/// How long an existing `VolumeAttachment` on a healthy `Ready` node is held
/// after `CSIDriver.spec.attachRequired` flips `true -> false` while a live
/// non-terminal, non-deleting consumer pod is still `Pending` (not yet
/// `Running`), matching upstream `DesiredStateOfWorldPopulatorLoopSleepPeriod`.
/// Lets an in-flight `ControllerPublishVolume` + `NodeStageVolume` finish
/// before cleanup, while still bounding cleanup if the pod never starts.
pub const DEFAULT_NON_ATTACHABLE_DETACH_GRACE: Duration = Duration::from_secs(60);

const _: () = assert!(DEFAULT_AMBIGUOUS_CREATE_FENCE.as_secs() > 60);

/// Pre-indexed attachments & node volume reports on nodes other than the one
/// currently syncing, tagged with informer snapshot generations so awaited
/// operations never consult stale placement data.
struct ElsewhereIndex {
    attachments_gen: u64,
    nodes_gen: u64,
    va_pvs: HashSet<(String, String)>,
    va_ids: BTreeSet<VolumeId>,
    unresolved_by_driver: HashMap<String, Vec<Arc<VaObj>>>,
    node_volumes: HashSet<String>,
}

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

/// Desired attachment state for one node.
#[derive(Default)]
struct DesiredNode {
    /// Attachments required by live pods (`attachRequired != false`).
    attach: BTreeMap<String, Desired>,
    /// Existing attachment names whose CSI driver now has
    /// `attachRequired == false` while at least one live non-terminal,
    /// non-deleting consumer pod on the node has not reached `Running` yet.
    pending_non_attachable: BTreeSet<String>,
    /// `iscsi` volumes: unique name to whether only one node may have it.
    iscsi: BTreeMap<String, bool>,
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
    /// Monotonic generation, bumped on every new reservation AND every
    /// create attempt of the owner: a takeover is only valid against the
    /// exact generation observed before its `404` `GET` was issued.
    attempt_gen: u64,
    /// Some create attempt of this reservation ended ambiguously (it may
    /// have committed). Monotonic for the reservation's lifetime (kept
    /// across the owner's retries): a later definitive rejection never
    /// releases it, so another node must see a live `404` first.
    had_ambiguous: bool,
    /// An attempt ended without a server answer (the POST may still be
    /// processed and commit later): no takeover before this instant.
    takeover_not_before: Option<RuntimeInstant>,
}

impl Reservation {
    /// `true` while a takeover is fenced off at `now`.
    fn fenced(&self, now: RuntimeInstant) -> bool {
        self.takeover_not_before.is_some_and(|until| now < until)
    }
}

type Reservations = Mutex<BTreeMap<VolumeId, Reservation>>;

/// How a single-node `VolumeAttachment` create attempt ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CreateOutcome {
    /// No server answer was observed: the attaching future was dropped
    /// (cancelled) mid-create; the POST may still commit.
    Unanswered,
    /// Committed (`2xx`, or `AlreadyExists`).
    Committed,
    /// Definitively rejected before anything was committed.
    Rejected,
    /// The server answered (`server_finished`), but whether the create
    /// committed is unknown (e.g. an undecodable success body).
    AmbiguousFinished,
    /// Ambiguous AND the server may still be processing the POST
    /// (timeout / transport / `5xx` / unknown error).
    AmbiguousPending,
}

/// Classifies a create error.
fn create_outcome(e: &ControllerError) -> CreateOutcome {
    if create_definitely_not_committed(e) {
        CreateOutcome::Rejected
    } else if server_finished(e) {
        CreateOutcome::AmbiguousFinished
    } else {
        CreateOutcome::AmbiguousPending
    }
}

/// `true` when `e` carries a complete server answer (an API status below
/// `500`, or a response body that failed to decode): the request's server
/// handler is done and can no longer commit later.
fn server_finished(e: &ControllerError) -> bool {
    e.client_error().is_some_and(|c| match c.kind() {
        ClientErrorKind::ApiStatus => c.status_code().is_some_and(|s| s < 500),
        ClientErrorKind::Codec => true,
        _ => false,
    })
}

/// Settles its reservation's create attempt on drop (create returned, or
/// the attaching future was cancelled mid-create): clears `in_flight`,
/// then per [`CreateOutcome`] keeps it idle, marks it `had_ambiguous` (and
/// fences takeovers for `fence` when the server may still commit), or
/// releases it (a definitive rejection of a reservation that never had an
/// ambiguous attempt).
struct InFlight<'a> {
    claims: &'a Reservations,
    clock: &'a RuntimeClock,
    fence: Duration,
    id: VolumeId,
    node: String,
    attachment: String,
    attempt_gen: u64,
    /// Set from the server's answer before the guard drops; stays
    /// [`CreateOutcome::Unanswered`] on cancellation.
    outcome: CreateOutcome,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let now = self.clock.now_monotonic();
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = claims.get_mut(&self.id) else {
            return;
        };
        if r.node != self.node
            || r.attachment != self.attachment
            || r.attempt_gen != self.attempt_gen
        {
            return;
        }
        r.in_flight = false;
        match self.outcome {
            CreateOutcome::Committed => {}
            CreateOutcome::Rejected => {
                // An earlier ambiguous attempt may have committed: keep the
                // (idle) reservation so a takeover needs a live `404`.
                if !r.had_ambiguous {
                    claims.remove(&self.id);
                }
            }
            CreateOutcome::AmbiguousFinished => r.had_ambiguous = true,
            CreateOutcome::Unanswered | CreateOutcome::AmbiguousPending => {
                r.had_ambiguous = true;
                let until = now.saturating_add(self.fence);
                r.takeover_not_before = Some(r.takeover_not_before.map_or(until, |u| u.max(until)));
            }
        }
    }
}

/// Outcome of [`AttachDetachController::attached_elsewhere`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Placement {
    /// Attached / attaching / detaching / in use elsewhere: wait.
    Blocked,
    /// Reserved for this node with its create in flight at this
    /// generation.
    Reserved(u64),
}

/// `true` only when a create error proves nothing was committed (the
/// server rejected the request before persisting it). Transport errors,
/// timeouts, `5xx`, decode errors of a committed response and unknown
/// errors are ambiguous: the attachment may exist.
fn create_definitely_not_committed(e: &ControllerError) -> bool {
    e.client_error().is_some_and(|c| {
        c.is_bad_request()
            || c.is_forbidden()
            || c.is_not_found()
            || c.is_method_not_allowed()
            || c.is_invalid()
    })
}

/// `true` only when a DELETE error proves the attachment was NOT deleted
/// (and is not being deleted) by this request: `400`, `403`, `405`, `422`.
/// Success, `404` (already gone), `409` (UID precondition mismatch: the
/// recorded incarnation is gone or replaced) and ambiguous errors never
/// roll the deleting record back.
fn delete_definitely_not_applied(e: &ControllerError) -> bool {
    e.client_error().is_some_and(|c| {
        c.is_bad_request() || c.is_forbidden() || c.is_method_not_allowed() || c.is_invalid()
    })
}

/// `(attachment name, uid)` of an issued DELETE.
type DeletingKey = (String, String);

/// Record of an issued DELETE (see [`AttachDetachController::deleting`]).
#[derive(Clone, Debug, Eq, PartialEq)]
struct Deleting {
    /// Owning node: only its (serialized) sync prunes the record.
    node: String,
    /// Some attempt ended without a server answer (timeout / transport /
    /// `5xx` / cancellation): it may still commit until this instant, so a
    /// live read showing the incarnation alive proves nothing before it.
    resolve_not_before: Option<RuntimeInstant>,
}

type DeletingMap = Mutex<BTreeMap<DeletingKey, Deleting>>;

/// Settles one DELETE attempt on drop: unless the server answered
/// (`answered`, set from the response before the guard drops; stays
/// `false` on cancellation), the record's resolve fence is extended to
/// `now + fence` (monotonic: never shortened).
struct DeleteInFlight<'a> {
    deleting: &'a DeletingMap,
    clock: &'a RuntimeClock,
    fence: Duration,
    key: DeletingKey,
    answered: bool,
}

impl Drop for DeleteInFlight<'_> {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        let until = self.clock.now_monotonic().saturating_add(self.fence);
        let mut deleting = self.deleting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(d) = deleting.get_mut(&self.key) {
            d.resolve_not_before = Some(d.resolve_not_before.map_or(until, |u| u.max(until)));
        }
    }
}

fn deleting_key(va: &VolumeAttachment) -> DeletingKey {
    (va.metadata.name.clone(), va.metadata.uid.clone())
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
    /// Attachment name → `(node, since)` when detach was first held off after
    /// `CSIDriver.spec.attachRequired` became `false` while a live consumer
    /// pod on `node` was still `Pending`.
    pending_non_attachable_since: Mutex<BTreeMap<String, (String, RuntimeInstant)>>,
    /// Attachment name → `(node, identity)`, recorded when this process
    /// creates it or verifies its identity against the name hash, so an
    /// attachment whose PV disappears keeps a known identity.
    ids: Mutex<BTreeMap<String, (String, VolumeId)>>,
    /// Single-node volume → reservation of the node this process attached
    /// it to (or is attaching it to): closes the window before the
    /// attachment reaches the informer cache, so two node workers never
    /// attach it twice.
    claims: Reservations,
    /// Source of [`Reservation::attempt_gen`] (monotonic, never reused).
    attempt_seq: AtomicU64,
    /// `(name, uid)` → record of the attachments this process issued (or
    /// is issuing) a DELETE for, until the owning node's sync sees the
    /// informer show them gone or replaced: never re-reported in
    /// `volumesAttached` (the cache may still show them live).
    deleting: DeletingMap,
    /// The nodes that hold `iscsi` volumes.
    iscsi: iscsi::Holders,
    max_wait: Duration,
    /// See [`DEFAULT_AMBIGUOUS_CREATE_FENCE`].
    create_fence: Duration,
    /// See [`DEFAULT_NON_ATTACHABLE_DETACH_GRACE`].
    non_attachable_grace: Duration,
}

impl<C, S> core::fmt::Debug for AttachDetachController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttachDetachController")
            .field("max_wait", &self.max_wait)
            .field("create_fence", &self.create_fence)
            .field("non_attachable_grace", &self.non_attachable_grace)
            .finish_non_exhaustive()
    }
}

/// `true` when `name` has the shape of an attachment the CSI attacher
/// creates: `csi-<sha256(handle + driver + node)>` (64 lowercase hex
/// digits, upstream `getAttachmentName`). Any other attachment belongs to
/// a user or another controller and is never detached here.
fn controller_owned(name: &str) -> bool {
    name.strip_prefix("csi-").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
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
        ensure_pod_node_name_index(&inf.pods);
        if let Ok(def) = IndexDef::new(VA_NODE_NAME_INDEX, |va: &VaObj, out| {
            if !va.spec.node_name.is_empty() {
                out.push(va.spec.node_name.clone());
            }
        }) {
            drop(inf.attachments.add_index(def));
        }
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
            pending_non_attachable_since: Mutex::new(BTreeMap::new()),
            ids: Mutex::new(BTreeMap::new()),
            claims: Mutex::new(BTreeMap::new()),
            attempt_seq: AtomicU64::new(0),
            deleting: Mutex::new(BTreeMap::new()),
            iscsi: iscsi::Holders::default(),
            max_wait: DEFAULT_MAX_WAIT_FOR_UNMOUNT,
            create_fence: DEFAULT_AMBIGUOUS_CREATE_FENCE,
            non_attachable_grace: DEFAULT_NON_ATTACHABLE_DETACH_GRACE,
        }
    }

    /// Overrides the unhealthy-node force-detach timeout.
    #[must_use]
    pub fn with_max_wait_for_unmount(mut self, d: Duration) -> Self {
        self.max_wait = d;
        self
    }

    /// Overrides [`DEFAULT_AMBIGUOUS_CREATE_FENCE`] (measured on the
    /// controller's [`RuntimeClock`]).
    #[must_use]
    pub fn with_ambiguous_create_fence(mut self, d: Duration) -> Self {
        self.create_fence = d;
        self
    }

    /// Overrides [`DEFAULT_NON_ATTACHABLE_DETACH_GRACE`] (measured on the
    /// controller's [`RuntimeClock`]).
    #[must_use]
    pub fn with_non_attachable_detach_grace(mut self, d: Duration) -> Self {
        self.non_attachable_grace = d;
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
    fn desired(&self, node: &str) -> DesiredNode {
        let mut out = DesiredNode::default();
        let pods = self
            .pods
            .by_index(POD_NODE_NAME_INDEX, node)
            .unwrap_or_else(|_| self.pods.list_all());
        for pod in pods {
            if pod.spec.node_name != node || pod_is_terminal(&pod) {
                continue;
            }
            self.pod_attachments(&pod, node, &mut out);
        }
        out
    }

    fn pod_attachments(&self, pod: &Pod, node: &str, out: &mut DesiredNode) {
        let ns = &pod.metadata.namespace;
        let pod_starting =
            pod.metadata.deletion_timestamp.is_none() && pod.status.phase != "Running";
        out.add_inline_iscsi(pod);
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
            out.add_iscsi(&pv);
            let Some((driver, handle)) = csi_of(&pv) else {
                continue;
            };
            let id = VolumeId::new(driver, handle);
            let d = self.drivers.get_cluster(driver);
            if !attach_required(d.as_deref().map(|d| &d.0)) {
                if pod_starting {
                    out.pending_non_attachable.insert(id.attachment_on(node));
                }
                continue;
            }
            out.attach.insert(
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
        pending_non_attachable: bool,
        now: RuntimeInstant,
    ) -> Detach {
        // Require verified volume identity (cached from this controller,
        // reported on the node, or matching the PV / inline CSI spec hash)
        // before authorizing any detach, including force-detach on a missing,
        // out-of-service, or unhealthy node.
        let Some(id) = self.identity(va, node) else {
            return Detach::Wait(None);
        };
        let Some(node) = node else {
            return Detach::Now { force: true };
        };
        if out_of_service(node) {
            return Detach::Now { force: true };
        }
        if node_ready(node) && pending_non_attachable && !self.non_attachable_grace.is_zero() {
            let mut held = self
                .pending_non_attachable_since
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let (_, since) = *held
                .entry(va.metadata.name.clone())
                .or_insert_with(|| (va.spec.node_name.clone(), now));
            drop(held);
            let waited = now.saturating_duration_since(since);
            if waited < self.non_attachable_grace {
                return Detach::Wait(Some(self.non_attachable_grace.saturating_sub(waited)));
            }
        }
        self.unused_verdict(node, va.metadata.name.clone(), &id.unique(), now)
    }

    /// Whether the kubelet of `node` is done with `volume` (or not coming
    /// back); `key` names the wait for it.
    fn unused_verdict(
        &self,
        node: &Node,
        key: String,
        volume: &str,
        now: RuntimeInstant,
    ) -> Detach {
        if !node.status.volumes_in_use.iter().any(|v| v == volume) {
            return Detach::Now { force: false };
        }
        let mut wanted = self
            .detach_wanted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let since = *wanted.entry(key).or_insert(now);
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

    fn forget_pending_hold(&self, name: &str) {
        self.pending_non_attachable_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    /// The node's attachments in the informer cache now.
    fn node_attachments(&self, node_name: &str) -> Vec<Arc<VaObj>> {
        if let Ok(indexed) = self.attachments.by_index(VA_NODE_NAME_INDEX, node_name) {
            return indexed;
        }
        self.attachments
            .list_all()
            .into_iter()
            .filter(|va| va.spec.node_name == node_name)
            .collect()
    }

    async fn sync(&self, node_name: &str) -> Result<ReconcileAction, ControllerError> {
        self.prune_deleting(node_name);
        let node = self.nodes.get_cluster(node_name);
        let desired = if node.is_some() {
            self.desired(node_name)
        } else {
            DesiredNode::default()
        };
        let actual = self.node_attachments(node_name);
        let mut pass = Box::pin(self.detach_stale(
            node_name,
            node.as_deref().map(|n| &n.0),
            &actual,
            &desired,
        ))
        .await?;
        let mut requeue = pass.requeue;
        if node.is_some()
            && Box::pin(self.attach_missing(node_name, &actual, &desired.attach)).await?
        {
            requeue = merge_requeue(requeue, Some(ATTACH_ELSEWHERE_RETRY));
        }
        let cached = node.as_deref().map(|n| &n.0);
        let iscsi =
            Box::pin(self.iscsi_entries(node_name, cached, &desired.iscsi, &mut pass)).await?;
        requeue = merge_requeue(requeue, pass.requeue);
        // Report from the freshest views, read only now -- after every
        // attach / detach call of this sync completed: the live node read
        // when the detach pass made one (else the node cache), and a FRESH
        // attachment snapshot filtered by the deleting records, so a
        // deletion observed (and its record pruned) while this sync awaited
        // can never be re-advertised from the sync's older snapshot.
        let latest = match pass.live {
            Some(live) => live,
            None => self.nodes.get_cluster(node_name).map(|n| n.0.clone()),
        };
        let fresh = self.node_attachments(node_name);
        if let Some(n) = &latest {
            let again = Box::pin(self.report(n, &fresh, &pass.detached, &iscsi)).await?;
            requeue = merge_requeue(requeue, again);
        }
        self.prune_ids(node_name, &fresh, &desired.attach);
        Ok(requeue.map_or(ReconcileAction::Done, ReconcileAction::RequeueAfter))
    }

    /// Forgets `node`'s issued DELETEs whose attachment the informer shows
    /// gone or replaced by another incarnation (a different UID). Only the
    /// owning node's sync prunes its records (node syncs are serialized
    /// per node): another node's sync never drops a record this node may
    /// still be reporting from an older snapshot.
    fn prune_deleting(&self, node: &str) {
        self.deleting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(name, uid), d| {
                d.node != node
                    || self
                        .attachments
                        .get_cluster(name)
                        .is_some_and(|va| va.metadata.uid == *uid)
            });
    }

    /// `true` while this process's DELETE of exactly `va` is pending.
    fn is_deleting(&self, va: &VolumeAttachment) -> bool {
        self.deleting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&deleting_key(va))
    }

    /// Drops cached identities and pending-hold timers of `node`'s
    /// attachments that no longer exist and are not wanted.
    fn prune_ids(&self, node: &str, actual: &[Arc<VaObj>], desired: &BTreeMap<String, Desired>) {
        self.ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|name, (n, _)| {
                n != node
                    || desired.contains_key(name)
                    || actual.iter().any(|va| va.metadata.name == *name)
            });
        self.pending_non_attachable_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|name, (n, _)| n != node || actual.iter().any(|va| va.metadata.name == *name));
    }

    /// Detaches the controller-owned (`controller_owned`) attachments
    /// nothing needs once safe; any other attachment is left alone. A detach the
    /// cache allows is confirmed against a live quorum `GET` of the node
    /// first: the pod deletion may be observed before the kubelet's
    /// `volumesInUse` update reaches the node cache, and a mounted volume
    /// must never be detached on a stale read.
    async fn detach_stale(
        &self,
        node_name: &str,
        node: Option<&Node>,
        actual: &[Arc<VaObj>],
        desired: &DesiredNode,
    ) -> Result<DetachPass, ControllerError> {
        let now = self.ctx.clock.now_monotonic();
        let mut pass = DetachPass::default();
        for va in actual {
            let name = &va.metadata.name;
            // Never touch an attachment this controller does not own.
            if !controller_owned(name) {
                continue;
            }
            if va.metadata.deletion_timestamp.is_none()
                && self.is_deleting(va)
                && Box::pin(self.retry_delete(node_name, node, va, desired, now, &mut pass)).await?
            {
                continue;
            }
            if desired.attach.contains_key(name) {
                self.forget_wanted(name);
                self.forget_pending_hold(name);
                continue;
            }
            if va.metadata.deletion_timestamp.is_some() {
                self.forget_pending_hold(name);
                continue;
            }
            let pending_non_attachable = desired.pending_non_attachable.contains(name);
            if !pending_non_attachable {
                self.forget_pending_hold(name);
            }
            let verdict = Box::pin(self.detach_verdict(
                node_name,
                node,
                va,
                pending_non_attachable,
                now,
                &mut pass,
            ))
            .await?;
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

    /// The detach verdict for unwanted `va`: the cache's, confirmed against
    /// a live node read (once per pass) when it allows the detach.
    async fn detach_verdict(
        &self,
        node_name: &str,
        node: Option<&Node>,
        va: &VolumeAttachment,
        pending_non_attachable: bool,
        now: RuntimeInstant,
        pass: &mut DetachPass,
    ) -> Result<Detach, ControllerError> {
        let verdict = self.may_detach(node, va, pending_non_attachable, now);
        if !matches!(verdict, Detach::Now { .. }) {
            return Ok(verdict);
        }
        if pass.live.is_none() {
            pass.live = Some(self.live_node(node_name).await?);
        }
        Ok(self.may_detach(
            pass.live.as_ref().and_then(Option::as_ref),
            va,
            pending_non_attachable,
            now,
        ))
    }

    /// `va`'s DELETE was issued earlier (it is already withdrawn) but no
    /// `deletionTimestamp` is observed: the cache lags, or the DELETE
    /// failed ambiguously -- it may or may not have committed. The live
    /// eligibility rules are NEVER bypassed for it:
    ///
    /// * still eligible for detach (unwanted, and the node rules allow it,
    ///   confirmed live): the full detach -- ending in the
    ///   UID-preconditioned DELETE -- is re-run;
    /// * otherwise (wanted again, or the volume is mounted on a `Ready`
    ///   node): no DELETE; a live `GET` decides whether the earlier one
    ///   committed. The exact incarnation still present without
    ///   `deletionTimestamp` proves it did not: the record is dropped and
    ///   `false` returned (handle `va` normally -- it stays attached and
    ///   reported). A `404`, another UID or a `deletionTimestamp` proves it
    ///   did: the record stays. While an unanswered attempt may still
    ///   commit (its resolve fence has not elapsed) no `GET` is issued: the
    ///   record stays, so the volume is not re-advertised under a DELETE
    ///   that can still land on the same UID.
    ///
    /// Returns `true` when `va` stays deleting (it is then in
    /// `pass.detached`, never re-advertised by this sync).
    async fn retry_delete(
        &self,
        node_name: &str,
        node: Option<&Node>,
        va: &VolumeAttachment,
        desired: &DesiredNode,
        now: RuntimeInstant,
        pass: &mut DetachPass,
    ) -> Result<bool, ControllerError> {
        let name = &va.metadata.name;
        if !desired.attach.contains_key(name) {
            let pending_non_attachable = desired.pending_non_attachable.contains(name);
            if !pending_non_attachable {
                self.forget_pending_hold(name);
            }
            match Box::pin(self.detach_verdict(
                node_name,
                node,
                va,
                pending_non_attachable,
                now,
                pass,
            ))
            .await?
            {
                Detach::Now { force } => {
                    if Box::pin(self.detach(node_name, &mut pass.live, va, force)).await? {
                        pass.detached.insert(name.clone());
                        return Ok(true);
                    }
                }
                Detach::Wait(d) => pass.requeue = merge_requeue(pass.requeue, d),
            }
        }
        let at = self.ctx.clock.now_monotonic();
        let fenced = self
            .deleting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&deleting_key(va))
            .and_then(|d| d.resolve_not_before)
            .filter(|&until| at < until);
        if let Some(until) = fenced {
            pass.detached.insert(name.clone());
            pass.requeue = merge_requeue(pass.requeue, Some(until.saturating_duration_since(at)));
            return Ok(true);
        }
        let live = match self
            .ctx
            .client
            .get_typed::<VaObj>(
                &self.ctx.request,
                NamespaceScope::cluster(),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(live) => Some(live),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(client_err(e)),
        };
        let not_committed = live.is_some_and(|l| {
            l.metadata.uid == va.metadata.uid && l.metadata.deletion_timestamp.is_none()
        });
        if not_committed {
            self.deleting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&deleting_key(va));
            return Ok(false);
        }
        pass.detached.insert(name.clone());
        Ok(true)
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
        let identity = self.identity(va, current);
        let driver = identity
            .as_ref()
            .map_or_else(|| va.spec.attacher.clone(), |id| id.driver.clone());
        if let (Some(n), Some(id)) = (current, identity) {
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
        let op_started = self.ctx.clock.now_monotonic();
        let res = Box::pin(self.delete_attachment(va)).await;
        let plugin = super::qualified_plugin_name("kubernetes.io/csi", Some(&driver));
        super::observe_storage_operation(
            &plugin,
            "volume_detach",
            res.is_ok(),
            self.ctx
                .clock
                .now_monotonic()
                .saturating_duration_since(op_started),
        );
        res?;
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
    /// never deleted on the strength of its predecessor's checks. The
    /// `(name, uid)` is recorded as deleting BEFORE the DELETE is issued
    /// and kept on success, `404`, `409` (UID precondition mismatch: this
    /// incarnation is gone or replaced) and ambiguous errors (lost
    /// response, timeout, `5xx`): the attachment may be gone or going
    /// while the cache still shows it attached, so it is never
    /// re-advertised. Only a definitive non-delete rejection of a FIRST
    /// attempt rolls the record back: on a retry an earlier ambiguous
    /// DELETE may have committed, so the record stays until the informer
    /// (or a live `GET`, see [`Self::retry_delete`]) settles it. An
    /// attempt without a server answer fences the record (see
    /// [`DeleteInFlight`]).
    async fn delete_attachment(&self, va: &VolumeAttachment) -> Result<(), ControllerError> {
        let name = &va.metadata.name;
        let key = deleting_key(va);
        let was_already_marked = {
            let mut deleting = self.deleting.lock().unwrap_or_else(PoisonError::into_inner);
            let marked = deleting.contains_key(&key);
            deleting.entry(key.clone()).or_insert_with(|| Deleting {
                node: va.spec.node_name.clone(),
                resolve_not_before: None,
            });
            marked
        };
        // Fences the record on drop unless the server answered (even when
        // this future is cancelled mid-DELETE).
        let mut attempt = DeleteInFlight {
            deleting: &self.deleting,
            clock: &self.ctx.clock,
            fence: self.create_fence,
            key: key.clone(),
            answered: false,
        };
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
        attempt.answered = res.as_ref().err().is_none_or(server_finished);
        drop(attempt);
        match res {
            // Held by a finalizer (external attacher), the attachment may
            // stay visible -- without `deletionTimestamp` -- in the cache
            // for a while (and a `404` means it is already gone while the
            // cache may lag): the record stays, never re-advertise it.
            Ok(_) => {}
            Err(e) if is_not_found(&e) || is_conflict(&e) => {}
            Err(e) if !was_already_marked && delete_definitely_not_applied(&e) => {
                self.deleting
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&key);
                return Err(e);
            }
            // Ambiguous, or a rejected retry after an earlier attempt that
            // may have committed: keep the record.
            Err(e) => return Err(e),
        }
        self.forget_wanted(name);
        self.forget_pending_hold(name);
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

    /// Releases `node`'s reservation of `id` for attachment `name` -- unless
    /// a create attempt of it may still commit (in flight, or fenced by an
    /// unanswered attempt): it then stays (idle), so another node stays
    /// blocked until the fence elapsed and must still see a live `404`.
    fn release_claim(&self, id: &VolumeId, node: &str, name: &str) {
        let now = self.ctx.clock.now_monotonic();
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        if claims.get(id).is_some_and(|r| {
            r.node == node && r.attachment == name && !r.in_flight && !r.fenced(now)
        }) {
            claims.remove(id);
        }
    }

    /// Reserves `id` for `node` with its create in flight, under a fresh
    /// generation (returned). A retry of `node`'s own reservation keeps its
    /// `had_ambiguous` mark and takeover fence.
    fn reserve(
        &self,
        claims: &mut BTreeMap<VolumeId, Reservation>,
        id: &VolumeId,
        node: &str,
        name: &str,
    ) -> u64 {
        let attempt_gen = self.attempt_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (had_ambiguous, takeover_not_before) = claims
            .get(id)
            .filter(|r| r.node == node && r.attachment == name)
            .map_or((false, None), |r| (r.had_ambiguous, r.takeover_not_before));
        claims.insert(
            id.clone(),
            Reservation {
                node: node.to_owned(),
                attachment: name.to_owned(),
                in_flight: true,
                attempt_gen,
                had_ambiguous,
                takeover_not_before,
            },
        );
        attempt_gen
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
    /// with the create **in flight** (a fresh generation, also on a retry
    /// of `node`'s own reservation): the caller must hold an [`InFlight`]
    /// guard over its create. Another node's reservation is only taken
    /// over when its owner's create is NOT in flight, the server says the
    /// owner's attachment does not exist (`404`), AND the reservation is
    /// still exactly the `(node, attachment, attempt_gen)` captured before
    /// the `GET` was issued (an owner retry meanwhile -- which may have
    /// committed -- bumps the generation and voids the stale `404`). A
    /// reservation fenced by an unanswered create attempt is never taken
    /// over before its fence elapsed (checked before the `GET` and again
    /// after its `404`): the owner's POST may still commit until then.
    /// Pre-indexed snapshot of attachments and node volume reports on nodes
    /// other than `node`, built lazily at most once per `attach_missing` pass
    /// to avoid O(V * (N_nodes + N_vas)) `list_all()` scans inside the
    /// per-volume loop.
    fn build_elsewhere_index(&self, node: &str) -> ElsewhereIndex {
        let va_snap = self.attachments.snapshot();
        let node_snap = self.nodes.snapshot();
        let attachments_gen = va_snap.generation();
        let nodes_gen = node_snap.generation();
        let mut va_pvs: HashSet<(String, String)> = HashSet::new();
        let mut va_ids: BTreeSet<VolumeId> = BTreeSet::new();
        let mut unresolved_by_driver: HashMap<String, Vec<Arc<VaObj>>> = HashMap::new();
        for va in va_snap.list_all() {
            if va.spec.node_name == node {
                continue;
            }
            if let Some(pv) = va.spec.source.persistent_volume_name.as_ref() {
                va_pvs.insert((va.spec.attacher.clone(), pv.clone()));
            }
            if let Some(id) = self.identity(&va, None) {
                va_ids.insert(id);
            } else {
                unresolved_by_driver
                    .entry(va.spec.attacher.clone())
                    .or_default()
                    .push(va);
            }
        }
        let mut node_volumes: HashSet<String> = HashSet::new();
        for n in node_snap.list_all() {
            if n.metadata.name == node {
                continue;
            }
            for u in &n.status.volumes_in_use {
                node_volumes.insert(u.clone());
            }
            for v in &n.status.volumes_attached {
                node_volumes.insert(v.name.clone());
            }
        }
        ElsewhereIndex {
            attachments_gen,
            nodes_gen,
            va_pvs,
            va_ids,
            unresolved_by_driver,
            node_volumes,
        }
    }

    async fn attached_elsewhere(
        &self,
        node: &str,
        name: &str,
        d: &Desired,
        elsewhere_idx: &ElsewhereIndex,
    ) -> Result<Placement, ControllerError> {
        let unique = d.id.unique();
        let elsewhere = elsewhere_idx.node_volumes.contains(&unique)
            || elsewhere_idx.va_ids.contains(&d.id)
            || elsewhere_idx
                .va_pvs
                .contains(&(d.id.driver.clone(), d.pv.clone()))
            || elsewhere_idx
                .unresolved_by_driver
                .get(&d.id.driver)
                .is_some_and(|vas| {
                    vas.iter()
                        .any(|va| va.metadata.name == d.id.attachment_on(&va.spec.node_name))
                });
        if elsewhere {
            return Ok(Placement::Blocked);
        }
        let held = {
            let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
            let now = self.ctx.clock.now_monotonic();
            match claims.get(&d.id) {
                // The owner's create may commit any moment: never race it.
                Some(r) if r.node != node && (r.in_flight || r.fenced(now)) => {
                    return Ok(Placement::Blocked);
                }
                Some(r) if r.node != node => {
                    Err((r.node.clone(), r.attachment.clone(), r.attempt_gen))
                }
                _ => Ok(self.reserve(&mut claims, &d.id, node, name)),
            }
        };
        let (other, other_va, seen_gen) = match held {
            Ok(attempt_gen) => return Ok(Placement::Reserved(attempt_gen)),
            Err(h) => h,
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
            Ok(_) => Ok(Placement::Blocked),
            Err(e) if e.is_not_found() => {
                let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
                let now = self.ctx.clock.now_monotonic();
                // Only an idle (not in-flight), unfenced reservation that is
                // still EXACTLY the attempt the `404` was about may be taken
                // over; a vanished or re-generated one is re-evaluated on
                // the next pass (from the cache first).
                let stale = claims.get(&d.id).is_some_and(|r| {
                    r.node == other
                        && r.attachment == other_va
                        && r.attempt_gen == seen_gen
                        && !r.in_flight
                        && !r.fenced(now)
                });
                if stale {
                    Ok(Placement::Reserved(self.reserve(
                        &mut claims,
                        &d.id,
                        node,
                        name,
                    )))
                } else {
                    Ok(Placement::Blocked)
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
        let mut elsewhere_idx: Option<ElsewhereIndex> = None;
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
            let attempt_gen = if d.single_node {
                let cur_va_gen = self.attachments.snapshot().generation();
                let cur_node_gen = self.nodes.snapshot().generation();
                let stale = elsewhere_idx.as_ref().is_none_or(|idx| {
                    idx.attachments_gen != cur_va_gen || idx.nodes_gen != cur_node_gen
                });
                if stale {
                    elsewhere_idx = Some(self.build_elsewhere_index(node));
                }
                let idx = elsewhere_idx.get_or_insert_with(|| self.build_elsewhere_index(node));
                match Box::pin(self.attached_elsewhere(node, name, d, idx)).await? {
                    Placement::Blocked => {
                        blocked = true;
                        continue;
                    }
                    Placement::Reserved(g) => Some(g),
                }
            } else {
                None
            };
            // Pins the reservation while the create is in flight; settled on
            // drop (even on cancellation: `Unanswered`) per the outcome.
            let mut in_flight = attempt_gen.map(|attempt_gen| InFlight {
                claims: &self.claims,
                clock: &self.ctx.clock,
                fence: self.create_fence,
                id: d.id.clone(),
                node: node.to_owned(),
                attachment: name.clone(),
                attempt_gen,
                outcome: CreateOutcome::Unanswered,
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
            let op_started = self.ctx.clock.now_monotonic();
            let res = self
                .ctx
                .sink
                .create_typed(&self.ctx.request, &Kube::new(va), &CreateOptions::default())
                .await;
            let attach_success = match &res {
                Ok(_) => true,
                Err(e) => is_already_exists(e),
            };
            let plugin = super::qualified_plugin_name("kubernetes.io/csi", Some(&d.id.driver));
            super::observe_storage_operation(
                &plugin,
                "volume_attach",
                attach_success,
                self.ctx
                    .clock
                    .now_monotonic()
                    .saturating_duration_since(op_started),
            );
            let outcome = match &res {
                Err(e) if !is_already_exists(e) => create_outcome(e),
                _ => CreateOutcome::Committed,
            };
            if let Some(f) = in_flight.as_mut() {
                f.outcome = outcome;
            }
            // Settle the reservation (see [`InFlight`]) before returning.
            drop(in_flight);
            if let Err(e) = res {
                if !is_already_exists(&e) {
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
    /// Returns whether it wrote.
    async fn report_attached(
        &self,
        node: &Node,
        actual: &[Arc<VaObj>],
        detached: &BTreeSet<String>,
        iscsi: &iscsi::Entries,
    ) -> Result<bool, ControllerError> {
        let mut names: Vec<String> = actual
            .iter()
            .filter(|va| {
                va.status.attached
                    && va.metadata.deletion_timestamp.is_none()
                    && !detached.contains(&va.metadata.name)
                    && !self.is_deleting(va)
            })
            .filter_map(|va| self.identity(va, Some(node)).map(|id| id.unique()))
            .chain(iscsi.names.iter().cloned())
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
            return Ok(false);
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
        let version = iscsi
            .guarded
            .then_some(node.metadata.resource_version.as_str());
        Box::pin(self.write_volumes_attached(node, version, &entries)).await?;
        Ok(true)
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

#[cfg(test)]
mod tests {
    use rk_client_api::ClientError;
    use rk_controller_runtime::ManualRuntimeClock;

    use super::*;

    const FENCE: Duration = Duration::from_secs(65);

    fn id() -> VolumeId {
        VolumeId::new("csi.example.com", "h")
    }

    fn reserved(claims: &Reservations, had_ambiguous: bool) {
        claims.lock().unwrap().insert(
            id(),
            Reservation {
                node: "a".to_owned(),
                attachment: "va".to_owned(),
                in_flight: true,
                attempt_gen: 7,
                had_ambiguous,
                takeover_not_before: None,
            },
        );
    }

    /// Drops an [`InFlight`] guard of the reservation with `outcome`.
    fn settle(claims: &Reservations, clock: &RuntimeClock, outcome: CreateOutcome) {
        drop(InFlight {
            claims,
            clock,
            fence: FENCE,
            id: id(),
            node: "a".to_owned(),
            attachment: "va".to_owned(),
            attempt_gen: 7,
            outcome,
        });
    }

    fn manual() -> (Arc<ManualRuntimeClock>, RuntimeClock) {
        let m = ManualRuntimeClock::paused();
        (Arc::clone(&m), RuntimeClock::Manual(m))
    }

    fn err(e: ClientError) -> ControllerError {
        ControllerError::from(e)
    }

    fn status(code: i32, reason: &str) -> ClientError {
        ClientError::from_status(rk_api_meta::Status {
            status: "Failure".to_owned(),
            reason: reason.to_owned(),
            code,
            ..rk_api_meta::Status::default()
        })
    }

    #[test]
    fn only_csi_attacher_names_are_controller_owned() {
        let owned = VolumeId::new("csi.example.com", "vol-1").attachment_on("node-a");
        assert!(controller_owned(&owned));
        for foreign in [
            "surface-va",
            "csi-orphan",
            "csi-",
            "pv-csi-664f93e6befe920d56b73708bbb3eb1888cad5fb3e7203b1b501f466d0bea90f",
            "csi-664F93E6BEFE920D56B73708BBB3EB1888CAD5FB3E7203B1B501F466D0BEA90F",
            "csi-664f93e6befe920d56b73708bbb3eb1888cad5fb3e7203b1b501f466d0bea90",
            "csi-664f93e6befe920d56b73708bbb3eb1888cad5fb3e7203b1b501f466d0bea90f0",
        ] {
            assert!(!controller_owned(foreign), "{foreign}");
        }
    }

    #[test]
    fn create_errors_are_classified_by_whether_the_server_finished() {
        assert_eq!(
            create_outcome(&err(status(403, "Forbidden"))),
            CreateOutcome::Rejected
        );
        assert_eq!(
            create_outcome(&err(status(422, "Invalid"))),
            CreateOutcome::Rejected
        );
        assert_eq!(
            create_outcome(&err(ClientError::codec("undecodable"))),
            CreateOutcome::AmbiguousFinished
        );
        assert_eq!(
            create_outcome(&err(status(429, "TooManyRequests"))),
            CreateOutcome::AmbiguousFinished
        );
        for pending in [
            status(500, "InternalError"),
            status(504, "Timeout"),
            ClientError::timeout("t"),
            ClientError::transport("t"),
            ClientError::cancelled("t"),
        ] {
            assert_eq!(
                create_outcome(&err(pending)),
                CreateOutcome::AmbiguousPending
            );
        }
    }

    #[test]
    fn delete_conflict_never_rolls_back_the_deleting_record() {
        assert!(!delete_definitely_not_applied(&err(status(
            409, "Conflict"
        ))));
        assert!(delete_definitely_not_applied(&err(status(
            403,
            "Forbidden"
        ))));
        assert!(!delete_definitely_not_applied(&err(status(
            500,
            "InternalError"
        ))));
    }

    /// A cancelled create (guard dropped without a server answer) fences
    /// takeovers for the full fence window, measured on the injected clock.
    #[test]
    fn cancelled_create_fences_the_reservation() {
        let (m, clock) = manual();
        let claims: Reservations = Mutex::new(BTreeMap::new());
        reserved(&claims, false);
        m.advance(Duration::from_secs(10));
        settle(&claims, &clock, CreateOutcome::Unanswered);
        let r = claims.lock().unwrap().get(&id()).cloned().unwrap();
        assert!(!r.in_flight && r.had_ambiguous);
        assert!(r.fenced(clock.now_monotonic()));
        m.advance(FENCE - Duration::from_secs(1));
        assert!(r.fenced(clock.now_monotonic()));
        m.advance(Duration::from_secs(1));
        assert!(!r.fenced(clock.now_monotonic()));
    }

    /// The fence only ever grows: a later unanswered attempt extends it, a
    /// later answered one never shortens it.
    #[test]
    fn fence_is_monotonic_across_attempts() {
        let (m, clock) = manual();
        let claims: Reservations = Mutex::new(BTreeMap::new());
        reserved(&claims, false);
        settle(&claims, &clock, CreateOutcome::AmbiguousPending);
        m.advance(Duration::from_secs(30));
        claims.lock().unwrap().get_mut(&id()).unwrap().in_flight = true;
        settle(&claims, &clock, CreateOutcome::AmbiguousPending);
        claims.lock().unwrap().get_mut(&id()).unwrap().in_flight = true;
        settle(&claims, &clock, CreateOutcome::AmbiguousFinished);
        let r = claims.lock().unwrap().get(&id()).cloned().unwrap();
        m.advance(FENCE - Duration::from_secs(1));
        assert!(
            r.fenced(clock.now_monotonic()),
            "fence extended to 30s + 65s"
        );
    }

    /// An unanswered DELETE attempt fences its record for the full window
    /// (monotonically); an answered one never touches the fence.
    #[test]
    fn unanswered_delete_fences_the_record() {
        let (m, clock) = manual();
        let deleting: DeletingMap = Mutex::new(BTreeMap::new());
        let key: DeletingKey = ("va".to_owned(), "u".to_owned());
        deleting.lock().unwrap().insert(
            key.clone(),
            Deleting {
                node: "a".to_owned(),
                resolve_not_before: None,
            },
        );
        let attempt = |answered: bool| {
            drop(DeleteInFlight {
                deleting: &deleting,
                clock: &clock,
                fence: FENCE,
                key: key.clone(),
                answered,
            });
        };
        let fence = || {
            deleting
                .lock()
                .unwrap()
                .get(&key)
                .unwrap()
                .resolve_not_before
        };
        attempt(true);
        assert!(fence().is_none(), "an answered DELETE never fences");
        m.advance(Duration::from_secs(10));
        attempt(false);
        let until = fence().unwrap();
        assert!(clock.now_monotonic() < until);
        m.advance(Duration::from_secs(5));
        attempt(true);
        assert!(
            fence() == Some(until),
            "an answered retry never shortens it"
        );
        m.advance(FENCE - Duration::from_secs(5));
        assert!(clock.now_monotonic() >= until);
    }

    /// A definitive rejection releases a fresh reservation, but never one
    /// with an earlier ambiguous attempt.
    #[test]
    fn rejection_only_releases_a_never_ambiguous_reservation() {
        let (_m, clock) = manual();
        let claims: Reservations = Mutex::new(BTreeMap::new());
        reserved(&claims, false);
        settle(&claims, &clock, CreateOutcome::Rejected);
        assert!(claims.lock().unwrap().is_empty());
        reserved(&claims, true);
        settle(&claims, &clock, CreateOutcome::Rejected);
        let r = claims.lock().unwrap().get(&id()).cloned().unwrap();
        assert!(!r.in_flight && r.had_ambiguous);
        assert!(
            !r.fenced(clock.now_monotonic()),
            "a finished answer never fences"
        );
    }
}
